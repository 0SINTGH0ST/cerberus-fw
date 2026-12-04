"""Thin wrapper over ipset/iptables. Everything is dry-run unless apply=True."""
import os
import pathlib
import re
import shutil
import subprocess
import sys

from . import pf

# macOS/BSD use pf tables instead of ipset + iptables. CERBERUS_BACKEND=pf forces it (tests).
IS_PF = sys.platform == "darwin" or os.environ.get("CERBERUS_BACKEND") == "pf"

CHAIN = "CERBERUS"
SET_ALLOW = "cf_allow"
SET_BLOCK = "cf_block"   # decisions (log engine, manual bans)
SET_FEED = "cf_feed"     # threat feeds, rebuilt atomically on update
SET_MAC = "cf_mac"
SET_GEO = "cf_geo"      # country blocks, rebuilt atomically on geo update

# IPv6 twins of the sets (ipset family inet6) and an ip6tables chain with the same name.
SETS6 = {SET_ALLOW: "cf_allow6", SET_BLOCK: "cf_block6", SET_FEED: "cf_feed6", SET_GEO: "cf_geo6"}
PRIVATE_ALLOW6 = ["::1/128", "fe80::/10", "fc00::/7"]


def is_v6(target):
    return ":" in target and not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", target)


def fam_set(name, target):
    """Set name for the address family of `target`."""
    return SETS6.get(name, name) if is_v6(target) else name


PRIVATE_ALLOW = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


class Runner:
    def __init__(self, apply=False, quiet=False):
        self.apply = apply
        self.quiet = quiet

    def run(self, *cmd, input=None, check=False):
        if not self.apply:
            if not self.quiet:
                print("[dry-run]", " ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        try:
            r = subprocess.run(cmd, input=input, capture_output=True, text=True)
        except FileNotFoundError:
            raise RuntimeError(f"'{cmd[0]}' is not installed (apt install {cmd[0]})") from None
        if check and r.returncode:
            raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
        return r

    def probe(self, *cmd):
        """Read-only command; always executed. A missing binary yields an empty result."""
        try:
            return subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError:
            return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: not found")


def sshd_ports(runner):
    """Ports sshd really listens on (custom SSH ports included), always with 22."""
    ports = {22}
    for line in runner.probe("ss", "-Hltnp").stdout.splitlines():
        if '"sshd' in line:
            cols = line.split()
            if len(cols) >= 4 and cols[3].rpartition(":")[2].isdigit():
                ports.add(int(cols[3].rpartition(":")[2]))
    return sorted(ports)


def ssh_peers(runner):
    if IS_PF:
        return pf.ssh_peers(runner)
    """IPs of currently established SSH sessions, so init can never lock you out."""
    if not shutil.which("ss"):
        return []
    ports = sshd_ports(runner)
    filt = "( " + " or ".join(f"sport = :{p}" for p in ports) + " )"
    out = runner.probe("ss", "-Htn", "state", "established", filt).stdout
    peers = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            ip = re.sub(r":\d+$", "", cols[-1]).strip("[]")
            peers.add(ip)
    return sorted(peers)


OUT_CHAIN = "CERBERUS_OUT"


def set_outbound(runner, on):
    if IS_PF:
        return pf.set_outbound(runner, on)
    """Drop OUTBOUND connections to banned/feed IPs (allowlisted and private destinations always pass)."""
    r = runner.run
    if on:
        r("iptables", "-N", OUT_CHAIN)
        r("iptables", "-F", OUT_CHAIN)
        r("iptables", "-A", OUT_CHAIN, "-m", "set", "--match-set", SET_ALLOW, "dst", "-j", "RETURN")
        for s_ in (SET_BLOCK, SET_FEED):
            r("iptables", "-A", OUT_CHAIN, "-m", "set", "--match-set", s_, "dst", "-j", "DROP")
        if runner.probe("iptables", "-C", "OUTPUT", "-j", OUT_CHAIN).returncode != 0:
            r("iptables", "-I", "OUTPUT", "1", "-j", OUT_CHAIN)
        r("ip6tables", "-N", OUT_CHAIN)
        r("ip6tables", "-F", OUT_CHAIN)
        r("ip6tables", "-A", OUT_CHAIN, "-m", "set", "--match-set", SETS6[SET_ALLOW], "dst", "-j", "RETURN")
        for s_ in (SET_BLOCK, SET_FEED):
            r("ip6tables", "-A", OUT_CHAIN, "-m", "set", "--match-set", SETS6[s_], "dst", "-j", "DROP")
        if runner.probe("ip6tables", "-C", "OUTPUT", "-j", OUT_CHAIN).returncode != 0:
            r("ip6tables", "-I", "OUTPUT", "1", "-j", OUT_CHAIN)
    else:
        if runner.apply:
            while runner.probe("iptables", "-C", "OUTPUT", "-j", OUT_CHAIN).returncode == 0:
                r("iptables", "-D", "OUTPUT", "-j", OUT_CHAIN)
        else:
            r("iptables", "-D", "OUTPUT", "-j", OUT_CHAIN)
        r("iptables", "-F", OUT_CHAIN)
        r("iptables", "-X", OUT_CHAIN)
        while runner.apply and runner.probe("ip6tables", "-C", "OUTPUT", "-j", OUT_CHAIN).returncode == 0:
            r("ip6tables", "-D", "OUTPUT", "-j", OUT_CHAIN)
        r("ip6tables", "-F", OUT_CHAIN)
        r("ip6tables", "-X", OUT_CHAIN)


def init(runner, extra_allow=(), outbound=True):
    if IS_PF:
        return pf.init(runner, extra_allow, outbound)
    r = runner.run
    r("ipset", "create", "-exist", SET_ALLOW, "hash:net")
    r("ipset", "create", "-exist", SET_BLOCK, "hash:net", "maxelem", "500000", "timeout", "0")
    r("ipset", "create", "-exist", SET_FEED, "hash:net", "maxelem", "500000")
    r("ipset", "create", "-exist", SET_MAC, "hash:mac", "timeout", "0")
    r("ipset", "create", "-exist", SET_GEO, "hash:net", "maxelem", "500000")
    for net in list(PRIVATE_ALLOW) + ssh_peers(runner) + list(extra_allow):
        r("ipset", "add", "-exist", SET_ALLOW, net)

    r("iptables", "-N", CHAIN)  # fails harmlessly if it already exists
    r("iptables", "-F", CHAIN)
    r("iptables", "-A", CHAIN, "-m", "set", "--match-set", SET_ALLOW, "src", "-j", "RETURN")
    r("iptables", "-A", CHAIN, "-m", "set", "--match-set", SET_MAC, "src", "-j", "DROP")
    for s in (SET_BLOCK, SET_FEED, SET_GEO):
        r("iptables", "-A", CHAIN, "-m", "set", "--match-set", s, "src",
          "-m", "limit", "--limit", "5/min", "-j", "LOG", "--log-prefix", "CERBERUS-DROP ")
        r("iptables", "-A", CHAIN, "-m", "set", "--match-set", s, "src", "-j", "DROP")
    have = runner.probe("iptables", "-C", "INPUT", "-j", CHAIN).returncode == 0
    if not have:
        r("iptables", "-I", "INPUT", "1", "-j", CHAIN)
    # IPv6: same sets and chain (best effort: skipped silently when ip6tables is missing)
    for nm, v6 in SETS6.items():
        if nm == SET_ALLOW:
            r("ipset", "create", "-exist", v6, "hash:net", "family", "inet6")
        else:
            r("ipset", "create", "-exist", v6, "hash:net", "family", "inet6", "maxelem", "500000",
              *(("timeout", "0") if nm == SET_BLOCK else ()))
    for net in PRIVATE_ALLOW6 + [a for a in list(extra_allow) + ssh_peers(runner) if is_v6(a)]:
        r("ipset", "add", "-exist", SETS6[SET_ALLOW], net)
    r("ip6tables", "-N", CHAIN)
    r("ip6tables", "-F", CHAIN)
    r("ip6tables", "-A", CHAIN, "-m", "set", "--match-set", SETS6[SET_ALLOW], "src", "-j", "RETURN")
    for s in (SET_BLOCK, SET_FEED, SET_GEO):
        r("ip6tables", "-A", CHAIN, "-m", "set", "--match-set", SETS6[s], "src", "-j", "DROP")
    if runner.probe("ip6tables", "-C", "INPUT", "-j", CHAIN).returncode != 0:
        r("ip6tables", "-I", "INPUT", "1", "-j", CHAIN)
    set_outbound(runner, outbound)


def teardown(runner):
    if IS_PF:
        return pf.teardown(runner)
    """Remove Cerberus from the packet path. Sets are left in place."""
    r = runner.run
    if runner.apply:
        while runner.probe("iptables", "-C", "INPUT", "-j", CHAIN).returncode == 0:
            r("iptables", "-D", "INPUT", "-j", CHAIN)
    else:
        r("iptables", "-D", "INPUT", "-j", CHAIN)
    r("iptables", "-F", CHAIN)
    r("iptables", "-X", CHAIN)
    while runner.apply and runner.probe("ip6tables", "-C", "INPUT", "-j", CHAIN).returncode == 0:
        r("ip6tables", "-D", "INPUT", "-j", CHAIN)
    r("ip6tables", "-F", CHAIN)
    r("ip6tables", "-X", CHAIN)
    set_outbound(runner, False)
    from . import ddos      # imported late: ddos imports this module
    ddos.remove(runner)
    from . import strict
    strict.remove_rules(runner)


ALL_SETS = (SET_ALLOW, SET_BLOCK, SET_FEED, SET_MAC, SET_GEO)
ALL_SETS6 = tuple(SETS6.values())


def save_snapshot(runner, path):
    if IS_PF:
        return pf.save_snapshot(runner, path)
    """Write the feed + country sets to disk so a reboot can restore them before the network is up."""
    text = "".join(runner.probe("ipset", "save", s).stdout for s in (SET_FEED, SET_GEO, SETS6[SET_FEED], SETS6[SET_GEO]))
    if not text:
        return 0
    if runner.apply:
        p = pathlib.Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(text)
        tmp.replace(p)
    return sum(1 for ln in text.splitlines() if ln.startswith("add "))


def load_snapshot(runner, path):
    if IS_PF:
        return pf.load_snapshot(runner, path)
    p = pathlib.Path(path)
    if not p.exists():
        return 0
    text = p.read_text()
    runner.run("ipset", "restore", "-exist", input=text)
    return sum(1 for ln in text.splitlines() if ln.startswith("add "))


def bulk_del(runner, targets):
    if IS_PF:
        return pf.bulk(runner, SET_BLOCK, "delete", targets)
    lines = "".join(f"del -exist {fam_set(SET_BLOCK, x)} {x}\n" for x in targets)
    if lines:
        runner.run("ipset", "restore", "-exist", input=lines)


def destroy_sets(runner):
    if IS_PF:
        return pf.destroy_sets(runner)
    for s in ALL_SETS + ALL_SETS6:
        runner.run("ipset", "destroy", s)


def set_add(runner, kind, target, secs):
    if IS_PF:
        if kind != "ip":
            raise RuntimeError("MAC bans are not available on macOS (pf has no MAC tables); ban the IP instead")
        return pf.table(runner, SET_BLOCK, "add", target)
    name = fam_set(SET_BLOCK, target) if kind == "ip" else SET_MAC
    cmd = ["ipset", "add", "-exist", name, target, "timeout", str(int(secs) if secs else 0)]
    return runner.run(*cmd)


def bulk_add(runner, targets, secs=None):
    if IS_PF:
        return pf.bulk(runner, SET_BLOCK, "add", targets)
    """Add many IPs/CIDRs to the block set in one ipset call (used by `blacklist import`)."""
    t = f" timeout {int(secs)}" if secs else " timeout 0"
    lines = "".join(f"add -exist {fam_set(SET_BLOCK, x)} {x}{t}\n" for x in targets)
    if lines:
        runner.run("ipset", "restore", "-exist", input=lines)


def set_del(runner, target):
    if IS_PF:
        return pf.table(runner, SET_BLOCK, "delete", target)
    if is_v6(target):
        return runner.run("ipset", "del", SETS6[SET_BLOCK], target)
    runner.run("ipset", "del", SET_BLOCK, target)
    runner.run("ipset", "del", SET_MAC, target)


def replace_set(runner, nets, name, family="inet"):
    if IS_PF:
        return pf.bulk(runner, name, "replace", sorted(nets))
    """Atomically swap in a fresh copy of set `name` (no window with an empty list)."""
    tmp = name + "_new"
    fam = ("family", family)
    runner.run("ipset", "create", "-exist", name, "hash:net", *fam, "maxelem", "500000")
    runner.run("ipset", "create", "-exist", tmp, "hash:net", *fam, "maxelem", "500000")
    runner.run("ipset", "flush", tmp)
    lines = "".join(f"add -exist {tmp} {n}\n" for n in sorted(nets))
    if lines:
        runner.run("ipset", "restore", "-exist", input=lines)
    runner.run("ipset", "swap", tmp, name)
    runner.run("ipset", "destroy", tmp)


def replace_feed(runner, nets, nets6=()):
    replace_set(runner, nets, SET_FEED)
    if not IS_PF:
        replace_set(runner, nets6, SETS6[SET_FEED], "inet6")


def gateway_mac(runner):
    if IS_PF:
        return None
    out = runner.probe("ip", "route", "show", "default").stdout.split()
    if "via" not in out:
        return None
    gw = out[out.index("via") + 1]
    neigh = runner.probe("ip", "neigh", "show", gw).stdout.split()
    return neigh[neigh.index("lladdr") + 1].lower() if "lladdr" in neigh else None


def allow_add(runner, target):
    if IS_PF:
        return pf.table(runner, SET_ALLOW, "add", target)
    return runner.run("ipset", "add", "-exist", fam_set(SET_ALLOW, target), target)


def allow_del(runner, target):
    if IS_PF:
        return pf.table(runner, SET_ALLOW, "delete", target)
    return runner.run("ipset", "del", fam_set(SET_ALLOW, target), target)
