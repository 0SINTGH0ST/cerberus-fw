"""DNS sinkhole layer (Diversion-style) built on dnsmasq.

Safety: this layer listens on 127.0.0.1:<dns_port> (default 5353) and NEVER edits
/etc/resolv.conf or touches port 53. Point resolvers at it yourself, after testing.
"""
import collections
import os
import pathlib
import re
import signal
import subprocess
import time

from . import feeds
from .state import State, read_list

QUERY_RE = re.compile(r"query\[\w+\] (\S+) from (\S+)")
BLOCK_RE = re.compile(r"(?:config|reply) (\S+) is (?:0\.0\.0\.0|::)(?:\s|$)")


def normalize_domain(text):
    """'https://*.Ads.Example.com/path' -> 'ads.example.com'. Raises ValueError if not a domain."""
    d = re.sub(r"^[a-z]+://", "", text.strip().lower())
    d = d.split("/")[0].lstrip("*.").rstrip(".")
    if not feeds.DOMAIN_RE.match(d):
        raise ValueError(f"not a valid domain: {text!r}")
    return d


def covered(domain, allowed):
    """True if `domain` equals, or is a subdomain of, any entry in `allowed`."""
    return any(domain == a or domain.endswith("." + a) for a in allowed)


def build(cfg, extra_feeds=(), refresh=True, log=print):
    """Write the dnsmasq config + blocklist. refresh=False reuses the last downloaded feeds."""
    d = pathlib.Path(cfg["dns_dir"])
    d.mkdir(parents=True, exist_ok=True)
    cache = d / "feed_domains.txt"
    urls = list(cfg["domain_feeds"]) + [u for u in extra_feeds if u not in cfg["domain_feeds"]]
    if refresh or not cache.exists():
        feed_doms = feeds.collect_domains(urls)
        if feed_doms:
            cache.write_text("\n".join(sorted(feed_doms)) + "\n")
        elif cache.exists():
            log("dns: all feeds failed, keeping the last good copy")
            feed_doms = set(cache.read_text().split())
    else:
        feed_doms = set(cache.read_text().split())
    custom = set(read_list(cfg["domain_block_file"]))
    allow = set(read_list(cfg["domain_allow_file"]))
    can = d / "canary_domains.txt"
    canary = set(can.read_text().split()) if can.exists() else set()
    canary |= set(State(cfg["state_file"], readonly=True).load().get("canary", {}).get("domains", []))
    doms = {x for x in (feed_doms | custom | canary) if not covered(x, allow)}
    hosts = d / "blocked.conf"
    hosts.write_text("".join(f"address=/{x}/0.0.0.0\naddress=/{x}/::\n" for x in sorted(doms)))
    conf = d / "dnsmasq.conf"
    lines = [
        f"port={cfg['dns_port']}",
        "listen-address=127.0.0.1",
        "bind-interfaces",
        "no-resolv",
        "no-hosts",
        "cache-size=10000",
        "log-queries=extra",
        f"log-facility={d}/queries.log",
    ]
    lines += [f"server={u}" for u in cfg["dns_upstreams"]]
    lines.append(f"conf-file={hosts}")
    conf.write_text("\n".join(lines) + "\n")
    log(f"dns: {len(doms)} blocked domains ({len(feed_doms)} feed, {len(custom)} custom, "
        f"{len(allow)} allowlisted) -> {hosts}")
    return len(doms)


def conf_path(cfg):
    return str(pathlib.Path(cfg["dns_dir"]) / "dnsmasq.conf")


def test(cfg):
    r = subprocess.run(["dnsmasq", "--test", "-C", conf_path(cfg)], capture_output=True, text=True)
    print((r.stdout + r.stderr).strip())
    return r.returncode == 0


def running(cfg):
    try:
        os.kill(int(pathlib.Path(cfg["dns_pid_file"]).read_text().strip()), 0)
        return True
    except (OSError, ValueError):
        return False


def start(cfg, apply):
    cmd = ["dnsmasq", "-C", conf_path(cfg), f"--pid-file={cfg['dns_pid_file']}"]
    if not apply:
        print("[dry-run]", " ".join(cmd))
        return
    subprocess.run(cmd, check=True)


def stop(cfg, apply):
    pidf = pathlib.Path(cfg["dns_pid_file"])
    if not pidf.exists():
        print("dns: not running")
        return
    pid = int(pidf.read_text().strip())
    if not apply:
        print(f"[dry-run] kill {pid}")
        return
    os.kill(pid, signal.SIGTERM)


def restart(cfg, apply):
    """Restart the sinkhole so a rebuilt blocklist takes effect. No-op if it isn't running."""
    if not running(cfg):
        print("dns: not running; start it with `dns start` to use the new list")
        return
    stop(cfg, apply)
    if apply:
        time.sleep(0.5)
    start(cfg, apply)


def check(name, port):
    """Resolve `name` via the sinkhole (needs `dig`). Returns the answer text."""
    r = subprocess.run(
        ["dig", "+short", "+time=2", "+tries=1", "-p", str(port), "@127.0.0.1", name],
        capture_output=True, text=True,
    )
    return r.stdout.strip() or "(no answer)"


# ---- query statistics (Diversion-style "top blocked / top clients")

def parse_log(lines):
    queried, blocked, clients = collections.Counter(), collections.Counter(), collections.Counter()
    for line in lines:
        m = QUERY_RE.search(line)
        if m:
            queried[m.group(1).lower()] += 1
            clients[m.group(2)] += 1
            continue
        m = BLOCK_RE.search(line)
        if m:
            blocked[m.group(1).lower()] += 1
    return queried, blocked, clients


def render_top(queried, blocked, clients, n=10):
    total, hits = sum(queried.values()), sum(blocked.values())
    pct = f"{100 * hits / total:.1f}%" if total else "n/a"
    out = [f"DNS queries: {total}   blocked: {hits} ({pct})   unique domains: {len(queried)}", ""]
    for title, counter in (("TOP BLOCKED", blocked), ("TOP QUERIED", queried), ("TOP CLIENTS", clients)):
        out.append(title)
        rows = counter.most_common(n)
        if not rows:
            out.append("   (none yet)")
        top = rows[0][1] if rows else 0
        for name, count in rows:
            out.append(f"   {name:<45} {count:>6} {'#' * max(1, int(20 * count / top))}")
        out.append("")
    return "\n".join(out).rstrip()


def top(cfg, n=10, max_lines=200000):
    log = pathlib.Path(cfg["dns_dir"]) / "queries.log"
    if not log.exists():
        return "dns: no query log yet (start the sinkhole and send it some queries)"
    with log.open(errors="ignore") as fh:
        tail = collections.deque(fh, maxlen=max_lines)
    return render_top(*parse_log(tail), n=n)
