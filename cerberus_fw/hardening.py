"""Host hardening: SSH audit (suggest only, never changes sshd), file-integrity watch, VPN abuse profile, burst alerts."""
import hashlib
import json
import pathlib
import re
import threading
import time

from . import engine, notify

WATCH = ["/root/.ssh/authorized_keys", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/passwd", "/etc/shadow",
         "/etc/crontab", "/etc/ld.so.preload", "/etc/hosts", "/etc/resolv.conf"]
WATCH_DIRS = ["/etc/cron.d", "/etc/sudoers.d", "/etc/ssh/sshd_config.d", "/home/*/.ssh/authorized_keys",
              "/etc/systemd/system", "/var/spool/cron/crontabs"]
BASELINE = "/var/lib/cerberus-fw/integrity.json"


# ---------------------------------------------------------------- SSH audit
def ssh_audit(config_text):
    """Returns [(severity, message)] from sshd_config text. Only reads; never edits."""
    opts = {}
    for line in config_text.splitlines():
        line = line.split("#")[0].strip()
        if line:
            k, _, v = line.partition(" ")
            opts.setdefault(k.lower(), v.strip().lower())
    out = []
    if opts.get("passwordauthentication", "yes") != "no":
        out.append(("HIGH", "password logins are on: set PasswordAuthentication no (use keys)"))
    if opts.get("permitrootlogin", "prohibit-password") == "yes":
        out.append(("HIGH", "root login with a password is allowed: set PermitRootLogin prohibit-password (or no)"))
    if opts.get("permitemptypasswords", "no") == "yes":
        out.append(("HIGH", "empty passwords are allowed: set PermitEmptyPasswords no"))
    if opts.get("port", "22") == "22":
        out.append(("LOW", "sshd is on port 22: a different port cuts bot noise (not real security). Keep your current session open when changing it"))
    if opts.get("x11forwarding", "no") == "yes":
        out.append(("LOW", "X11Forwarding is on: set it to no unless you need it"))
    if int(opts.get("maxauthtries", "6") or 6) > 4:
        out.append(("LOW", "MaxAuthTries is above 4: set MaxAuthTries 3"))
    if "allowusers" not in opts and "allowgroups" not in opts:
        out.append(("LOW", "no AllowUsers/AllowGroups: restrict who may log in over SSH"))
    return out


def run_ssh_audit():
    def rd(path):
        try:
            return pathlib.Path(path).read_text()
        except OSError:
            return ""
    text = rd("/etc/ssh/sshd_config")
    if not text:
        print("(cannot read /etc/ssh/sshd_config: run this one with sudo)")
    try:
        drops = sorted(pathlib.Path("/etc/ssh/sshd_config.d").glob("*.conf"))
    except OSError:
        drops = []
    for d in drops:
        text = rd(d) + "\n" + text          # drop-ins win over the main file
    res = ssh_audit(text)
    for sev, msg in res:
        print(f"[{sev}] {msg}")
    if not res:
        print("ssh: no problems found")
    print("(suggestions only: Cerberus never edits sshd for you)")
    return res


# ---------------------------------------------------------------- integrity watch
def _hash(path):
    try:
        return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
    except (OSError, PermissionError):
        return None


def files(extra=()):
    out = set(WATCH) | set(extra)
    for pat in WATCH_DIRS:
        base = pathlib.Path(pat.split("*")[0].rstrip("/") if "*" in pat else pat)
        if "*" in pat:
            out |= {str(x) for x in pathlib.Path("/").glob(pat.lstrip("/"))}
        elif base.is_dir():
            out |= {str(x) for x in base.rglob("*") if x.is_file()}
        else:
            out.add(pat)
    return sorted(out)


def snapshot(extra=()):
    return {f: h for f in files(extra) if (h := _hash(f))}


def diff(old, new):
    changes = []
    for f in sorted(set(old) | set(new)):
        if f not in old:
            changes.append(("NEW", f))
        elif f not in new:
            changes.append(("REMOVED", f))
        elif old[f] != new[f]:
            changes.append(("CHANGED", f))
    return changes


def integrity(cfg, accept=False, apply=True):
    path = pathlib.Path(cfg.get("integrity_file", BASELINE))
    new = snapshot(cfg.get("integrity_extra", []))
    try:
        have = path.exists()
    except PermissionError:
        raise ValueError("integrity needs root to read its baseline: run it with sudo")
    if not have or accept:
        if apply:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(new))
        return None, len(new)
    return diff(json.loads(path.read_text()), new), len(new)


# ---------------------------------------------------------------- burst alert
class Burst:
    """Counts bans; fires one alert when N+ happen inside the window."""
    def __init__(self, limit=50, window=60, clock=time.time):
        self.limit, self.window, self.clock, self.hits, self.armed = limit, window, clock, [], True

    def add(self):
        now = self.clock()
        self.hits = [t for t in self.hits if now - t < self.window] + [now]
        if len(self.hits) >= self.limit and self.armed:
            self.armed = False
            return True
        if len(self.hits) < self.limit // 2:
            self.armed = True
        return False


# ---------------------------------------------------------------- VPN abuse profile
# Customers of a VPN must not use it to scan, spam, or attack. Counts NEW outbound connections per source and bans the abuser.
VPN_RULES = [
    ("-p", "tcp", "--dport", "25"),                 # spam via SMTP
    ("-p", "tcp", "--dport", "465"), ("-p", "tcp", "--dport", "587"),
    ("-p", "tcp", "--dport", "23"),                 # telnet scanning
    ("-p", "tcp", "--dport", "445"), ("-p", "tcp", "--dport", "139"),     # SMB scanning
    ("-p", "tcp", "--dport", "3389"), ("-p", "tcp", "--dport", "5900"),   # RDP / VNC scanning
]


def vpn_apply(runner, cfg):
    """FORWARD-chain rules for VPN traffic: drop SMTP/telnet/SMB/RDP/VNC and log it with CERBERUS-VPN-ABUSE
    (the vpn-abuse jail then bans repeat offenders). Subnet = config vpn_subnet, e.g. 10.8.0.0/24."""
    net = cfg.get("vpn_subnet")
    if not net:
        raise ValueError('set "vpn_subnet" in the config first (the VPN client range, e.g. "10.8.0.0/24")')
    chain = "CERBERUS_VPN"
    r = runner.run
    r("iptables", "-N", chain)
    r("iptables", "-F", chain)
    for rule in VPN_RULES:
        r("iptables", "-A", chain, *rule, "-m", "limit", "--limit", "10/min", "-j", "LOG", "--log-prefix", "CERBERUS-VPN-ABUSE ")
        r("iptables", "-A", chain, *rule, "-j", "DROP")
    r("iptables", "-A", chain, "-p", "tcp", "--syn", "-m", "hashlimit", "--hashlimit-above", "300/min",
      "--hashlimit-mode", "srcip", "--hashlimit-name", "cf_vpn_flow", "-j", "DROP")
    if runner.probe("iptables", "-C", "FORWARD", "-s", net, "-j", chain).returncode != 0:
        r("iptables", "-I", "FORWARD", "1", "-s", net, "-j", chain)
    return len(VPN_RULES)


def vpn_remove(runner, cfg):
    net, chain = cfg.get("vpn_subnet"), "CERBERUS_VPN"
    if net:
        while runner.apply and runner.probe("iptables", "-C", "FORWARD", "-s", net, "-j", chain).returncode == 0:
            runner.run("iptables", "-D", "FORWARD", "-s", net, "-j", chain)
    runner.run("iptables", "-F", chain)
    runner.run("iptables", "-X", chain)


VPN_JAIL = {"name": "vpn-abuse", "log": ["/var/log/kern.log", "/var/log/messages", "journal:kernel"],
            "regex": r"CERBERUS-VPN-ABUSE .*?SRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3})", "threshold": 5, "window": 300,
            "bantime": 86400}


# ---------------------------------------------------------------- integrity daemon + burst hook
def _hook_burst(cfg):
    b = Burst(cfg.get("burst_limit", 50), 60)
    tg = notify.Telegram(cfg["telegram_file"]) if cfg.get("telegram_file") else None

    def hook(ip, dur, reason):
        if b.add() and tg:
            tg.alert(f"⚠️ {notify.host()}: {b.limit}+ bans in under a minute (under attack or a bad feed?)", "auto")
    return hook


def start(decisions, cfg):
    engine.Decisions.ban_hooks.append(_hook_burst(cfg))
    if not cfg.get("integrity", True):
        return
    tg = notify.Telegram(cfg["telegram_file"]) if cfg.get("telegram_file") else None

    def loop():
        while True:
            try:
                ch, _ = integrity(cfg)
                if ch:
                    msg = "; ".join(f"{k} {f}" for k, f in ch[:8])
                    print(f"integrity: {msg}")
                    if tg:
                        tg.alert(f"🛡 {notify.host()}: system files changed: {msg}\n(run `cerberus integrity accept` if this was you)", "auto")
                    integrity(cfg, accept=True)     # alert once per change
            except Exception as e:  # noqa: BLE001
                print(f"integrity: {e}")
            time.sleep(cfg.get("integrity_secs", 300))
    threading.Thread(target=loop, daemon=True).start()


engine.extra_services.append(start)
