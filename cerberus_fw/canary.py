"""DNS -> firewall link. A client that looks up a known-malware domain is flagged (and, if you opt in,
quarantined by MAC). On a plain server the 'client' is a process on the box itself, so a hit there
means: something on this server is talking to malware."""
import pathlib
import re
import threading
import time

from . import dns, engine, feeds
from .state import State

HIT_LOG_MAX = 100
DEDUPE_SECS = 3600


def cache_path(cfg):
    return pathlib.Path(cfg["dns_dir"]) / "canary_domains.txt"


def custom(cfg):
    return set(State(cfg["state_file"], readonly=True).load().get("canary", {}).get("domains", []))


def domains(cfg):
    p = cache_path(cfg)
    base = set(p.read_text().split()) if p.exists() else set()
    return base | custom(cfg)


def mode(cfg):
    return State(cfg["state_file"], readonly=True).load().get("canary", {}).get("mode", "alert")


def refresh(cfg, runner_apply=True):
    got = feeds.collect_domains(cfg.get("canary_feeds", []))
    if got and runner_apply:
        p = cache_path(cfg)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(sorted(got)) + "\n")
    return len(got)


def match(domain, dset):
    """Exact domain or any parent of it ('a.b.evil.com' matches 'evil.com')."""
    parts = domain.lower().rstrip(".").split(".")
    return next((".".join(parts[i:]) for i in range(len(parts) - 1) if ".".join(parts[i:]) in dset), None)


def client_mac(runner, ip):
    out = runner.probe("ip", "neigh", "show", ip).stdout
    m = re.search(r"lladdr ([0-9a-f:]{17})", out, re.I)
    return m.group(1).lower() if m else None


def handle_query(decisions, cfg, domain, client, dset, seen, now=None):
    """Returns a short description when this query was a canary hit, else None."""
    now = now or time.time()
    hit = match(domain, dset)
    if not hit or now - seen.get((client, hit), 0) < DEDUPE_SECS:
        return None
    seen[(client, hit)] = now
    if len(seen) > 5000:
        seen.clear()
    decisions.state.update(lambda d: d.setdefault("canary_hits", []).append(
        {"ts": int(now), "client": client, "domain": domain, "matched": hit}) or
        d.__setitem__("canary_hits", d["canary_hits"][-HIT_LOG_MAX:]))
    action = "logged"
    if mode(cfg) == "quarantine" and client not in ("127.0.0.1", "::1") and client.count(".") == 3:
        mac = client_mac(decisions.runner, client)
        if mac:
            decisions.ban(mac, "mac", cfg.get("canary_quarantine_secs", 3600), f"canary:{hit}")
            action = f"quarantined MAC {mac}"
        else:
            action = "no MAC found, not quarantined"
    where = "this server" if client in ("127.0.0.1", "::1") else client
    msg = f"⚠️ {where} looked up malware domain {domain} ({action})"
    print("canary:", msg)
    if decisions.notifier:
        decisions.notifier.alert(msg, "auto")
    return msg


def start(decisions, cfg):
    if not domains(cfg):
        return
    log = pathlib.Path(cfg["dns_dir"]) / "queries.log"
    seen, dset = {}, domains(cfg)

    def loop():
        import subprocess
        pathlib.Path(cfg["dns_dir"]).mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(["tail", "-q", "-n0", "-F", str(log)], stdout=subprocess.PIPE, text=True)
        print(f"canary: watching DNS queries against {len(dset)} malware domains (mode: {mode(cfg)})")
        for line in proc.stdout:
            m = dns.QUERY_RE.search(line)
            if m:
                try:
                    handle_query(decisions, cfg, m.group(1).lower(), m.group(2), dset, seen)
                except Exception as e:  # noqa: BLE001
                    print(f"canary: {e}")
    threading.Thread(target=loop, daemon=True).start()


engine.extra_services.append(start)
