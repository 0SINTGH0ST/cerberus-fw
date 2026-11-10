"""`why <ip|domain>`: every reason something is blocked (or not), in one place."""
import ipaddress
import os
import pathlib
import re
import time

from . import backend, dns, feeds
from .engine import effective_jails, resolve_logs
from .state import State, read_list

TAIL_BYTES = 2_000_000


def allow_reason(target, allow_file):
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return None
    if net.is_loopback or net.is_private or net.is_link_local or net.is_unspecified:
        return "private/loopback address (always allowed)"
    for entry in read_list(allow_file):
        try:
            a = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if a.version == net.version and net.subnet_of(a):
            return f"whitelisted by {entry}"
    return None


def in_set(runner, name, ip):
    r = runner.probe("ipset", "test", name, ip)
    text = (r.stdout + r.stderr).lower()
    if "is in set" in text:
        return True
    if "is not in set" in text:
        return False
    return None      # ipset missing, not root, or set not created


def tail_lines(path, limit=TAIL_BYTES):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            fh.seek(max(0, size - limit))
            return fh.read().decode(errors="ignore").splitlines()
    except OSError:
        return []


def _ago(ts, now):
    s = int(now - ts)
    return f"{s // 86400}d ago" if s >= 86400 else (f"{s // 3600}h ago" if s >= 3600 else f"{max(s // 60, 0)}m ago")


def explain_ip(cfg, runner, ip, now=None):
    now = now or time.time()
    data = State(cfg["state_file"], readonly=True).load()
    out, blocked_by = [f"WHY {ip}", ""], []
    allowed = allow_reason(ip, cfg["allow_file"])
    out.append(f"allowlist : {allowed or 'not whitelisted'}")
    ts = data.get("trusted", {}).get(ip)
    if ts:
        days = cfg.get("trust_days", 14)
        out.append(f"trusted   : logged in successfully {_ago(ts, now)}"
                   f"{'' if now - ts <= days * 86400 else ' (expired)'}; jails skip trusted IPs")
    ban = data.get("bans", {}).get(ip)
    if ban and (ban["expires"] is None or ban["expires"] > now):
        left = "PERMANENT" if ban["expires"] is None else f"{int(ban['expires'] - now)}s left"
        out.append(f"ban       : {ban['reason']}, {_ago(ban['since'], now)}, {left}, "
                   f"offense #{data.get('offenses', {}).get(ip, 1)}")
        blocked_by.append(f"ban ({ban['reason']})")
    else:
        out.append("ban       : no active ban" + (f" (past offenses: {data['offenses'][ip]})"
                                                   if data.get("offenses", {}).get(ip) else ""))
    for label, name in (("feeds", backend.SET_FEED), ("countries", backend.SET_GEO), ("ban set", backend.SET_BLOCK)):
        res = in_set(runner, name, ip)
        out.append(f"{label:<10}: " + {True: f"YES, in {name}", False: "no", None: "unknown (need root + ipset)"}[res])
        if res and name != backend.SET_BLOCK:
            blocked_by.append(label.rstrip("s") if label == "feeds" else "country block")
    # evidence in the logs
    evidence = False
    for j in effective_jails(cfg, data):
        rx = re.compile(j["regex"])
        hits = []
        for path in resolve_logs(j["log"]):
            hits += [(path, ln) for ln in tail_lines(path) if ip in ln and (m := rx.search(ln)) and m.group("ip") == ip]
        if hits:
            if not evidence:
                out.append("\nLOG EVIDENCE (recent):")
                evidence = True
            out.append(f"  jail {j['name']}: {len(hits)} matching lines (trips at {j['threshold']} in {j['window']}s)")
            for _, ln in hits[-2:]:
                out.append(f"     {ln.strip()[:150]}")
    if allowed:
        verdict = "NOT blocked: " + allowed
    elif blocked_by:
        verdict = "BLOCKED: " + ", ".join(dict.fromkeys(blocked_by))
    else:
        verdict = "not blocked right now"
    out.append(f"\nVERDICT: {verdict}")
    return "\n".join(out)


def explain_domain(cfg, name):
    d = dns.normalize_domain(name)
    out = [f"WHY {d}", ""]
    allow = read_list(cfg["domain_allow_file"])
    custom = read_list(cfg["domain_block_file"])
    cache = os.path.join(cfg["dns_dir"], "feed_domains.txt")
    feed = set(pathlib.Path(cache).read_text().split()) if os.path.exists(cache) else set()
    a = [x for x in allow if dns.covered(d, {x})]
    c = [x for x in custom if dns.covered(d, {x})]
    f = [x for x in feed if dns.covered(d, {x})]
    out.append(f"allowed   : {'yes, ' + a[0] if a else 'no'}")
    out.append(f"your list : {'yes, ' + c[0] if c else 'no'}")
    out.append(f"feeds     : {'yes, matches ' + min(f, key=len) if f else ('no' if feed else 'no feed cache yet (run update)')}")
    out.append("\nVERDICT: " + ("NOT sinkholed (allowlist wins)" if a else
                                "SINKHOLED" if (c or f) else "not blocked"))
    return "\n".join(out)


def explain(cfg, runner, target):
    try:
        ipaddress.ip_address(target)
        return explain_ip(cfg, runner, target)
    except ValueError:
        return explain_domain(cfg, target)
