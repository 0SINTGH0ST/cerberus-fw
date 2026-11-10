"""Hub client: report what this machine bans to YOUR Cerberus Hub and pull every other node's bans (permanent).

The hub speaks the CrowdSec Local API stream protocol, so this node is both an agent (reports) and a bouncer (pulls).
"""
import json
import os
import pathlib
import ssl
import threading
import time
import urllib.error
import urllib.request

from . import backend, engine, lists
from .state import State

INTERVAL = 30
HUB_FILE = "/etc/cerberus-fw/hub.json"


def _path(cfg):
    return pathlib.Path(cfg.get("hub_file", HUB_FILE))


def load(cfg):
    try:
        return json.loads(_path(cfg).read_text())
    except (OSError, ValueError):
        return {}


def save(cfg, data):
    p = _path(cfg)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)


def _ctx(h):
    """TLS context for https hubs: trust only the hub's own certificate (`ca`), optionally present a client cert (mutual TLS)."""
    if not h["url"].lower().startswith("https"):
        return None
    ctx = ssl.create_default_context(cafile=h.get("ca") or None)
    if h.get("cert"):
        ctx.load_cert_chain(h["cert"], h.get("clientkey"))
    return ctx


def _get(h, path, timeout=20):
    req = urllib.request.Request(h["url"].rstrip("/") + path, headers={"X-Api-Key": h["key"]})
    with urllib.request.urlopen(req, timeout=timeout, context=_ctx(h)) as r:
        return json.loads(r.read())


def parse_stream(msg):
    """(new_targets, deleted_targets) from a CrowdSec-style stream answer. Only IP/Range bans."""
    def pick(items):
        return [i["value"] for i in (items or []) if i.get("type") == "ban" and str(i.get("scope", "")).lower() in ("ip", "range")]
    return pick(msg.get("new")), pick(msg.get("deleted"))


def pull(decisions, cfg, first=False):
    h = load(cfg)
    if not h.get("url"):
        return None
    st = State(cfg["state_file"], readonly=not decisions.runner.apply)
    started = st.load().get("hub", {}).get("started")
    msg = _get(h, "/v1/decisions/stream?startup=" + ("false" if started and not first else "true"))
    new, gone = parse_stream(msg)
    if new:
        decisions.bulk_ban(new, reason="hub")          # permanent
    if gone:
        decisions.bulk_unban(gone)
    try:                                                # whitelist is shared too, so nodes never ban your own IPs
        for w in _get(h, "/v1/whitelist").get("whitelist", []):
            if decisions.runner.apply:
                lists.wl_add(cfg["allow_file"], w)
            backend.allow_add(decisions.runner, w)
    except (urllib.error.URLError, OSError, ValueError):
        pass
    st.update(lambda d: d.setdefault("hub", {}).__setitem__("started", True))
    return len(new), len(gone)


def report(cfg, ip, scenario):
    h = load(cfg)
    if not h.get("url"):
        return
    body = json.dumps({"ip": ip, "scenario": scenario}).encode()
    req = urllib.request.Request(h["url"].rstrip("/") + "/v1/report", data=body, method="POST",
                                 headers={"X-Api-Key": h["key"], "Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10, context=_ctx(h)).read()
    except (urllib.error.URLError, OSError) as e:
        print(f"hub: report failed ({type(e).__name__})")


def on_ban(cfg):
    def hook(ip, dur, reason):
        if reason.startswith(("hub", "fleet:")) or reason == "manual":     # never echo what the hub sent; manual stays local
            return
        threading.Thread(target=report, args=(cfg, ip, reason.split(":")[-1]), daemon=True).start()
    return hook


def start(decisions, cfg):
    h = load(cfg)
    if not h.get("url"):
        return
    engine.Decisions.ban_hooks.append(on_ban(cfg))

    def loop():
        first = True
        while True:
            try:
                r = pull(decisions, cfg, first)
                if r and (first or r[0] or r[1]):
                    print(f"hub: +{r[0]} bans, -{r[1]} removed")
                first = False
            except (urllib.error.URLError, OSError, ValueError) as e:
                print(f"hub: sync failed ({type(e).__name__})")
            time.sleep(INTERVAL)
    threading.Thread(target=loop, daemon=True).start()
    print(f"hub: connected to {h['url']} (reports your bans, pulls everyone's, permanent)")


engine.extra_services.append(start)
