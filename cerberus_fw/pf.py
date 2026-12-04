"""macOS (and BSD) backend: the same jobs ipset+iptables do on Linux, done with pf tables in an anchor.

Everything lives in the pf anchor "cerberus". Hooking it in takes two lines in /etc/pf.conf, added between
marker comments after a one-time backup, and removed again by `teardown`. pf.conf is never overwritten.
"""
import os
import pathlib
import re
import tempfile

ANCHOR = "cerberus"
ANCHOR_FILE = "/etc/pf.anchors/cerberus"
PF_CONF = "/etc/pf.conf"
BEGIN = "# BEGIN cerberus-fw (managed block; removed by `cerberus-fw teardown`)"
END = "# END cerberus-fw"
TABLES = ("cf_allow", "cf_block", "cf_feed", "cf_geo")
PRIVATE_ALLOW = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


STRICT_PORTS = []     # set by strict.apply(); ports only <cf_allow> may reach


def ruleset(outbound=True):
    rules = [f"table <{t}> persist" for t in TABLES]
    rules += ["pass in quick from <cf_allow>"]
    if STRICT_PORTS:
        rules += [f"block drop in quick proto tcp from ! <cf_allow> to any port {{ {' '.join(map(str, STRICT_PORTS))} }}"]
    rules += [
              "block drop in quick proto tcp all flags /FSRAUPEW",          # NULL scan
              "block drop in quick proto tcp all flags FPU/FSRAUPEW",       # XMAS scan
              "block drop in quick proto tcp all flags SF/SF",              # SYN+FIN
              "block drop in quick proto tcp all flags SR/SR",              # SYN+RST
              "block drop in quick proto tcp all flags FR/FR",              # FIN+RST,
              # port-scan rate: 40 new connections in 10s to non-web ports -> source goes into the block table (until the next sync)
              "pass in proto tcp to any port != { 22 80 443 } flags S/SA keep state (max-src-conn-rate 40/10, overload <cf_block> flush global)",
              "block drop in quick from { <cf_block> <cf_feed> <cf_geo> }"]
    if outbound:
        rules += ["pass out quick to <cf_allow>",
                  "block drop out quick to { <cf_block> <cf_feed> }"]
    return "\n".join(rules) + "\n"


def conf_block():
    return f'{BEGIN}\nanchor "{ANCHOR}"\nload anchor "{ANCHOR}" from "{ANCHOR_FILE}"\n{END}\n'


def strip_block(conf):
    return re.sub(rf"\n?{re.escape(BEGIN)}.*?{re.escape(END)}\n?", "\n", conf, flags=re.S)


def table(runner, name, *args):
    return runner.run("pfctl", "-a", ANCHOR, "-t", name, "-T", *args)


def bulk(runner, name, verb, targets):
    """add / delete / replace many entries with one pfctl call (through a temp file)."""
    targets = list(targets)
    if verb == "replace" and not targets:
        return table(runner, name, "flush")
    if not targets:
        return None
    if not runner.apply:
        return runner.run("pfctl", "-a", ANCHOR, "-t", name, "-T", verb, "-f", f"<{len(targets)} entries>")
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("\n".join(targets) + "\n")
    try:
        return table(runner, name, verb, "-f", f.name)
    finally:
        os.unlink(f.name)


def write_anchor(runner, outbound=True):
    text = ruleset(outbound)
    if not runner.apply:
        print(f"[dry-run] write {ANCHOR_FILE}:\n{text}")
        return
    p = pathlib.Path(ANCHOR_FILE)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def install_hook(runner):
    """Add the anchor to /etc/pf.conf (backed up once) and load it."""
    p = pathlib.Path(PF_CONF)
    conf = p.read_text() if p.exists() else ""
    if BEGIN in conf:
        runner.run("pfctl", "-f", PF_CONF)
        return False
    if not runner.apply:
        print(f"[dry-run] back up {PF_CONF} to {PF_CONF}.cerberus-backup, then append:\n{conf_block()}")
        runner.run("pfctl", "-f", PF_CONF)
        return True
    backup = pathlib.Path(PF_CONF + ".cerberus-backup")
    if not backup.exists():
        backup.write_text(conf)
    p.write_text(conf.rstrip("\n") + "\n\n" + conf_block())
    runner.run("pfctl", "-f", PF_CONF)
    return True


def init(runner, extra_allow=(), outbound=True):
    write_anchor(runner, outbound)
    install_hook(runner)
    runner.run("pfctl", "-e")          # "already enabled" is harmless
    bulk(runner, "cf_allow", "add", list(PRIVATE_ALLOW) + ssh_peers(runner) + list(extra_allow))


def set_outbound(runner, on):
    write_anchor(runner, on)
    runner.run("pfctl", "-a", ANCHOR, "-f", ANCHOR_FILE)


def teardown(runner):
    """Take Cerberus out of the packet path. pf itself is left as it was; tables stay until `uninstall`."""
    p = pathlib.Path(PF_CONF)
    if p.exists() and BEGIN in p.read_text():
        if runner.apply:
            p.write_text(strip_block(p.read_text()))
        else:
            print(f"[dry-run] remove the cerberus block from {PF_CONF}")
        runner.run("pfctl", "-f", PF_CONF)
    runner.run("pfctl", "-a", ANCHOR, "-F", "rules")


def destroy_sets(runner):
    for t in TABLES:
        table(runner, t, "kill")


def show(runner, name):
    out = runner.probe("pfctl", "-a", ANCHOR, "-t", name, "-T", "show").stdout
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def totals(runner):
    """(banned single IPs, ranges) across block + feed + country tables, or None if pf is unreadable."""
    ips = ranges = 0
    for name in ("cf_block", "cf_feed", "cf_geo"):
        r = runner.probe("pfctl", "-a", ANCHOR, "-t", name, "-T", "show")
        if r.returncode != 0 and not r.stdout:
            return None
        for ln in r.stdout.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            if "/" in ln and not ln.endswith("/32") or name == "cf_geo":
                ranges += 1
            else:
                ips += 1
    return {"ips": ips, "ranges": ranges}


def blocked_packets(runner):
    """(inbound, outbound) packets dropped, from `pfctl -s rules -v` counters."""
    out = runner.probe("pfctl", "-a", ANCHOR, "-s", "rules", "-v").stdout
    inb = outb = 0
    direction = None
    for line in out.splitlines():
        if re.match(r"\s*(?:@\d+\s+)?block", line):
            direction = "out" if " out " in line else "in"
        m = re.search(r"Packets:\s*(\d+)", line)
        if m and direction:
            if direction == "in":
                inb += int(m.group(1))
            else:
                outb += int(m.group(1))
            direction = None
    return inb, outb


def save_snapshot(runner, path):
    lines = [f"{t} {e}" for t in ("cf_feed", "cf_geo") for e in show(runner, t)]
    if lines and runner.apply:
        p = pathlib.Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n")
        tmp.replace(p)
    return len(lines)


def load_snapshot(runner, path):
    p = pathlib.Path(path)
    if not p.exists():
        return 0
    groups, n = {}, 0
    for ln in p.read_text().splitlines():
        parts = ln.split()
        if len(parts) == 2 and parts[0] in TABLES:
            groups.setdefault(parts[0], []).append(parts[1])
            n += 1
    for name, entries in groups.items():
        bulk(runner, name, "replace", entries)
    return n


def ssh_peers(runner):
    """Remote IPs of established SSH sessions (so init can never lock you out)."""
    out = runner.probe("netstat", "-an", "-p", "tcp").stdout
    peers = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 6 and cols[-1] == "ESTABLISHED" and re.search(r"\.22$", cols[3]):
            peers.add(re.sub(r"\.\d+$", "", cols[4]))
    return sorted(peers)
