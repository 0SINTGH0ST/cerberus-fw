"""DDoS filter: per-IP SYN, connection, UDP and ICMP flood limits.

This protects a server from floods it can absorb (SYN/connection/request floods, ping and UDP floods from
a handful or a few thousand IPs). It cannot stop a flood that fills the network link itself: that needs
the hosting provider's protection or a CDN in front.

Modes: off (no rules), log (count + log what WOULD be dropped, drop nothing), block (drop + ban offenders).
"""
import re
import threading
import time

from . import backend, engine

CHAIN = "CERBERUS_DDOS"
ACT = "CERBERUS_DDOS_ACT"
WATCH_PREFIX = "CERBERUS-DDOS-WATCH "
BLOCK_PREFIX = "CERBERUS-DDOS-BLOCK "
SCAN_ACT = "CERBERUS_DDOS_SCAN"
SCAN_WATCH = "CERBERUS-SCAN-WATCH "
SCAN_BLOCK = "CERBERUS-SCAN-BLOCK "
# TCP flag combinations that no real client sends: the signatures of nmap NULL/FIN/XMAS/Maimon/etc. scans.
SCAN_FLAGS = [("ALL", "NONE"), ("ALL", "ALL"), ("ALL", "FIN,URG,PSH"), ("SYN,FIN", "SYN,FIN"), ("SYN,RST", "SYN,RST"),
              ("FIN,RST", "FIN,RST"), ("ACK,FIN", "FIN"), ("ACK,PSH", "PSH"), ("ACK,URG", "URG")]
MODES = ("off", "log", "block")

# Generous on purpose: VPN nodes put many users behind one IP.
DEFAULTS = {
    "mode": "log",
    "syn": 200,          # new TCP connections per second, per source IP
    "syn_burst": 400,
    "conn": 1500,        # concurrent TCP connections, per source IP
    "udp": 3000,         # UDP packets per second, per source IP
    "icmp": 20,          # pings per second, per source IP
    "exempt_udp": [51820],   # e.g. WireGuard; never rate-limited
    "exempt_tcp": [22, 80, 443],   # busy services: new connections to these never count towards port-scan detection
    "scan_hits": 40,     # new TCP connections to non-exempt ports within 10s from one IP = port scan
    "alert_pps": 100,    # Telegram alert when this many packets/s hit a limit
}
INT_KEYS = ("syn", "syn_burst", "conn", "udp", "icmp", "alert_pps", "scan_hits")


def get(cfg):
    return {**DEFAULTS, **(cfg.get("ddos") or {})}


def validate(key, value):
    if key == "mode":
        if value not in MODES:
            raise ValueError(f"ddos mode must be one of {', '.join(MODES)}")
        return value
    if key in ("exempt_udp", "exempt_tcp"):
        ports = [p for p in re.split(r"[,\s]+", str(value)) if p]
        if not all(p.isdigit() and 0 < int(p) < 65536 for p in ports):
            raise ValueError(f"{key}: comma-separated ports, e.g. 51820,443")
        return [int(p) for p in ports]
    if key in INT_KEYS:
        if not str(value).isdigit() or int(value) < 1:
            raise ValueError(f"{key}: a positive number")
        return int(value)
    raise ValueError(f"unknown ddos setting '{key}' (use: mode, {', '.join(INT_KEYS)}, exempt_udp, exempt_tcp)")


def rules(d):
    """iptables rules (as arg lists) for the CERBERUS_DDOS chain, in order."""
    def hl(name, rate, burst=None):
        a = ["-m", "hashlimit", "--hashlimit-above", f"{rate}/second", "--hashlimit-mode", "srcip",
             "--hashlimit-name", name, "--hashlimit-htable-expire", "10000"]
        return a + (["--hashlimit-burst", str(burst)] if burst else [])

    def jump(comment, match):
        return [*match, "-m", "comment", "--comment", comment, "-j", ACT]

    out = [["-m", "set", "--match-set", backend.SET_ALLOW, "src", "-j", "RETURN"]]
    out.append(jump("syn-rate", ["-p", "tcp", "--syn", *hl("cf_syn", d["syn"], d["syn_burst"])]))
    out.append(jump("conn-limit", ["-p", "tcp", "--syn", "-m", "connlimit", "--connlimit-above", str(d["conn"]),
                                   "--connlimit-mask", "32"]))
    udp = ["-p", "udp"]
    if d["exempt_udp"]:
        udp += ["-m", "multiport", "!", "--dports", ",".join(str(p) for p in d["exempt_udp"])]
    out.append(jump("udp-rate", [*udp, *hl("cf_udp", d["udp"])]))
    out.append(jump("icmp-rate", ["-p", "icmp", "--icmp-type", "echo-request", *hl("cf_icmp", d["icmp"])]))
    return out


def _input_rules(runner):
    out = runner.probe("iptables", "-S", "INPUT").stdout
    return sum(1 for ln in out.splitlines() if ln.startswith("-A INPUT"))


def remove(runner):
    """Take the DDoS filter out of the packet path."""
    r = runner.run
    if runner.apply:
        while runner.probe("iptables", "-C", "INPUT", "-j", CHAIN).returncode == 0:
            r("iptables", "-D", "INPUT", "-j", CHAIN)
    else:
        r("iptables", "-D", "INPUT", "-j", CHAIN)
    for c in (CHAIN, ACT, SCAN_ACT):
        r("iptables", "-F", c)
        r("iptables", "-X", c)


def apply(runner, cfg):
    """(Re)build the filter for the configured mode. Returns the list of rules that failed to load."""
    d = get(cfg)
    if d["mode"] == "off":
        remove(runner)
        return []
    failed = []

    def run(*cmd):
        res = runner.run(*cmd)
        if runner.apply and getattr(res, "returncode", 0) and "-N" not in cmd:
            failed.append(" ".join(cmd) + f"  ({(res.stderr or '').strip()})")
        return res

    for c in (CHAIN, ACT, SCAN_ACT):
        runner.run("iptables", "-N", c)    # exists already is fine
        run("iptables", "-F", c)
    if d["mode"] == "block":
        run("iptables", "-A", ACT, "-m", "limit", "--limit", "30/min", "--limit-burst", "10",
            "-j", "LOG", "--log-prefix", BLOCK_PREFIX)
        run("iptables", "-A", ACT, "-j", "DROP")
        runner.run("sysctl", "-w", "net.ipv4.tcp_syncookies=1")
    else:
        run("iptables", "-A", ACT, "-m", "limit", "--limit", "30/min", "--limit-burst", "10",
            "-j", "LOG", "--log-prefix", WATCH_PREFIX)
        run("iptables", "-A", ACT, "-j", "RETURN")
    # Scan packets are never legitimate, so they are dropped (and the sender banned) in every mode except off.
    run("iptables", "-A", SCAN_ACT, "-m", "limit", "--limit", "30/min", "--limit-burst", "10",
        "-j", "LOG", "--log-prefix", SCAN_BLOCK)
    run("iptables", "-A", SCAN_ACT, "-j", "DROP")
    for rule in rules(d):
        run("iptables", "-A", CHAIN, *rule)
    # Port-scan detector: many NEW connections to ports other than the busy ones, from one source, within 10s.
    syn = ["-p", "tcp", "--syn"]
    if d["exempt_tcp"]:
        syn += ["-m", "multiport", "!", "--dports", ",".join(str(p) for p in d["exempt_tcp"])]
    run("iptables", "-A", CHAIN, *syn, "-m", "recent", "--name", "cf_scan", "--rsource", "--set")
    run("iptables", "-A", CHAIN, *syn, "-m", "recent", "--name", "cf_scan", "--rsource", "--update",
        "--seconds", "10", "--hitcount", str(d["scan_hits"]), "-m", "comment", "--comment", "port-scan-rate", "-j", SCAN_ACT)
    for flags, mask in SCAN_FLAGS:
        run("iptables", "-A", CHAIN, "-p", "tcp", "--tcp-flags", flags, mask,
            "-m", "comment", "--comment", "port-scan-flags", "-j", SCAN_ACT)
    if runner.probe("iptables", "-C", "INPUT", "-j", CHAIN).returncode != 0:
        pos = min(2, _input_rules(runner) + 1)
        run("iptables", "-I", "INPUT", str(pos), "-j", CHAIN)
    return failed


def parse_hits(text):
    """{comment: packets} for the rules of `iptables -L CERBERUS_DDOS -nvx`."""
    hits = {}
    for line in text.splitlines():
        cols = line.split()
        if len(cols) > 3 and cols[0].isdigit() and cols[2] in (ACT, SCAN_ACT):
            m = re.search(r"/\*\s*(\S+)\s*\*/", line)
            hits[m.group(1) if m else "rule"] = int(cols[0])
    return hits


def hits(runner):
    return parse_hits(runner.probe("iptables", "-L", CHAIN, "-nvx").stdout)


def status(cfg, runner):
    d = get(cfg)
    lines = [f"DDoS filter: {d['mode'].upper()}" + {
        "off": "   (no rules loaded)",
        "log": "   (counting only: nothing is dropped; switch with `ddos block`)",
        "block": "   (dropping + banning flood sources for 1h)"}[d["mode"]],
        f"  SYN flood      > {d['syn']}/s per IP (burst {d['syn_burst']})",
        f"  connections    > {d['conn']} open per IP",
        f"  UDP flood      > {d['udp']}/s per IP   (exempt ports: {', '.join(map(str, d['exempt_udp'])) or 'none'})",
        f"  ping flood     > {d['icmp']}/s per IP",
        f"  port scans     scan-flag packets (NULL/XMAS/FIN...) and > {d['scan_hits']} new connections in 10s to ports other than {', '.join(map(str, d['exempt_tcp'])) or 'none'}:",
        "                 dropped, sender banned for 1 day (all modes except off)",
        f"  alert          Telegram when > {d['alert_pps']} packets/s exceed a limit",
        "  Whitelisted IPs are never limited. Adjust with: ddos set KEY VALUE"]
    h = hits(runner)
    if h:
        lines.append("  packets over a limit so far: " + ", ".join(f"{k} {v}" for k, v in h.items()))
    elif d["mode"] != "off":
        lines.append("  packets over a limit so far: none seen (or rules not loaded)")
    return "\n".join(lines)


class Monitor:
    """Turns packet counters into 'flood started' / 'flood ended' events."""
    CALM_SECS = 60

    def __init__(self, alert_pps):
        self.alert_pps = alert_pps
        self.last = None            # (time, total)
        self.active_since = None
        self.calm_since = None
        self.peak = 0.0

    def step(self, total, now):
        events = []
        if self.last is not None:
            dt = max(now - self.last[0], 1e-6)
            pps = max(total - self.last[1], 0) / dt
            if pps >= self.alert_pps:
                self.calm_since = None
                if self.active_since is None:
                    self.active_since, self.peak = now, pps
                    events.append(f"🌊 Flood detected: {pps:.0f} packets/s are exceeding the per-IP limits")
                self.peak = max(self.peak, pps)
            elif self.active_since is not None:
                self.calm_since = self.calm_since or now
                if now - self.calm_since >= self.CALM_SECS:
                    events.append(f"✅ Flood over after {int(now - self.active_since)}s (peak {self.peak:.0f} packets/s)")
                    self.active_since = self.calm_since = None
        self.last = (now, total)
        return events


def start(decisions, cfg, interval=10):
    d = get(cfg)
    if d["mode"] == "off":
        return
    mon = Monitor(d["alert_pps"])

    def loop():
        while True:
            try:
                for msg in mon.step(sum(hits(decisions.runner).values()), time.time()):
                    print(msg)
                    if decisions.notifier:
                        decisions.notifier.alert(msg, "auto")
            except Exception as exc:  # noqa: BLE001 - the monitor must never take the daemon down
                print(f"ddos monitor: {exc}")
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True).start()
    print(f"ddos filter: {d['mode']} mode, monitoring")


engine.extra_services.append(start)
