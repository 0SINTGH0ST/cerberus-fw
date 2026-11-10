#!/usr/bin/env python3
"""Cerberus Hub - your own CrowdSec.

A tiny self-hosted server (Python standard library only). Your Cerberus nodes (Linux, Mac, Windows, Merlin routers) report
the attackers they ban; the hub shares them with every node. It speaks the same /v1/decisions/stream protocol as the CrowdSec
Local API, so any CrowdSec firewall bouncer can also read from it. All bans are permanent until you remove them.
Run it on a private network (WireGuard) or behind HTTPS: API keys are sent in a header.

  python3 hub.py serve --bind 10.0.0.1 --port 8480
  python3 hub.py key add vps1                 (a node key: may report and read)
  python3 hub.py key add merlin --bouncer     (a bouncer key: read only)
  python3 hub.py ban 1.2.3.4 | unban 1.2.3.4 | list | whitelist add IP | blacklist add IP | import FILE | consensus 2
"""
import argparse
import collections
import html
import fcntl
import http.server
import ipaddress
import json
import os
import pathlib
import re
import base64
import secrets
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
import threading
import time

DB = pathlib.Path(os.environ.get("CERBERUS_HUB_DB", "/var/lib/cerberus-hub/hub.json"))
FOREVER = "87600h0m0s"           # CrowdSec has no 'permanent': ten years is how clients read 'forever'
MAX_BODY = 4096
TOMB_KEEP = 7 * 86400
PRIVATE = [ipaddress.ip_network(n) for n in
           ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.168.0.0/16", "224.0.0.0/3")]
SAFE = re.compile(r"[^A-Za-z0-9:_.\-/]")


# Resolvers and big public services a permanent ban must never hit, even if a node is fooled or compromised.
NEVER = [ipaddress.ip_network(n) for n in
         ("1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32",
          "208.67.222.222/32", "208.67.220.220/32", "2606:4700:4700::1111/128", "2606:4700:4700::1001/128",
          "2001:4860:4860::8888/128", "2001:4860:4860::8844/128")]


def parse_target(text):
    """Return a normalized public IPv4 (/8 or longer) or IPv6 (/32 or longer) address/CIDR string, or None."""
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    if net.version == 6:
        if net.prefixlen < 32 or not net.is_global or net.is_multicast:
            return None
    else:
        if net.prefixlen < 8 or any(net.overlaps(p) for p in PRIVATE):
            return None
    if any(net.version == n.version and net.overlaps(n) for n in NEVER):
        return None
    full = 32 if net.version == 4 else 128
    return str(net.network_address) if net.prefixlen == full else str(net)


class Limiter:
    """Sliding-window limits: per API key, and per client address for failed logins (stops key guessing)."""
    def __init__(self, clock=time.time):
        self.clock, self.hits, self.lock = clock, collections.defaultdict(list), threading.Lock()

    def allow(self, bucket, limit, window=60):
        now = self.clock()
        with self.lock:
            q = [t for t in self.hits[bucket] if now - t < window]
            ok = len(q) < limit
            if ok:
                q.append(now)
            self.hits[bucket] = q
            return ok

    def count(self, bucket, window=60):
        now = self.clock()
        with self.lock:
            return len([t for t in self.hits[bucket] if now - t < window])


class Audit:
    """Append-only JSON-lines log: who reported what, every auth failure, every admin change."""
    def __init__(self, path):
        self.path, self.lock = pathlib.Path(path), threading.Lock()

    def log(self, who, action, target="", result="", **extra):
        rec = {"ts": int(time.time()), "who": who, "action": action, "target": target, "result": result, **extra}
        try:
            with self.lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a") as fh:
                    fh.write(json.dumps(rec) + "\n")
        except OSError:
            pass

    def tail(self, n=50):
        try:
            return self.path.read_text().splitlines()[-n:]
        except OSError:
            return []


class Alerts:
    """Telegram alerts from the hub: each consensus ban, and a burst warning. Flood-limited."""
    def __init__(self, hub, limiter):
        self.hub, self.limiter = hub, limiter

    def send(self, text, bucket="alert", limit=5):
        t = self.hub.data.get("telegram") or {}
        if not t.get("token") or not t.get("chat") or not self.limiter.allow(bucket, limit):
            return False
        def go():
            try:
                body = urllib.parse.urlencode({"chat_id": t["chat"], "text": text}).encode()
                urllib.request.urlopen(f"https://api.telegram.org/bot{t['token']}/sendMessage", data=body, timeout=10).read()
            except Exception:  # noqa: BLE001  alerts must never break the hub
                pass
        threading.Thread(target=go, daemon=True).start()
        return True

    def banned(self, ip, scenario, nodes):
        self.send(f"Cerberus Hub: banned {ip} permanently [{scenario}] reported by {', '.join(nodes)}")
        if self.limiter.count("bans", 60) >= 20 and self.limiter.allow("burst-alert", 1, 600):
            self.send("Cerberus Hub: 20+ new bans in a minute. Under attack, or a node is sending bad data?", "burst", 2)


REPORT_LIMIT = 120      # reports per minute per node key
READ_LIMIT = 60         # stream/whitelist reads per minute per key
NEW_IPS_PER_HOUR = 500  # distinct new IPs one node may report per hour (a compromised node cannot flood the list)
AUTH_FAILS = 10         # failed keys per client address per 5 minutes


class Hub:
    def __init__(self, path=DB):
        self.path = pathlib.Path(path)
        self.lock = threading.Lock()
        self._mtime = None
        self.data = None
        self.load()
        self.limiter = Limiter()
        self.audit = Audit(os.environ.get("CERBERUS_HUB_AUDIT", str(self.path.with_name("audit.log"))))
        self.alerts = Alerts(self, self.limiter)

    # ---- storage (the CLI edits the same file; the server reloads when it changes)
    def load(self):
        base = {"seq": 0, "consensus": 1, "keys": {}, "decisions": {}, "tombs": [], "whitelist": [], "blacklist": [], "bouncers": {}}
        try:
            base.update(json.loads(self.path.read_text()))
            self._mtime = self.path.stat().st_mtime_ns
        except (OSError, ValueError):
            pass
        self.data = base

    def reload_if_changed(self):
        try:
            if self.path.stat().st_mtime_ns != self._mtime:
                self.load()
        except OSError:
            pass

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(self.data, fh, indent=1)
        os.replace(tmp, self.path)
        self._mtime = self.path.stat().st_mtime_ns

    def transaction(self):
        return _Txn(self)

    # ---- helpers
    def whitelisted(self, target):
        net = ipaddress.ip_network(target, strict=False)
        for w in self.data["whitelist"]:
            wn = ipaddress.ip_network(w, strict=False)
            if wn.version == net.version and net.overlaps(wn):
                return True
        return False

    def _bump(self):
        self.data["seq"] += 1
        return self.data["seq"]

    # ---- keys
    def add_key(self, name, role):
        key = secrets.token_hex(24)
        self.data["keys"][key] = {"name": name, "role": role, "created": int(time.time())}
        return key

    def auth(self, key):
        return self.data["keys"].get(key or "")

    def node_throttled(self, node):
        """True when this node already reported too many distinct new IPs this hour."""
        return self.limiter.count("new:" + node, 3600) >= NEW_IPS_PER_HOUR

    # ---- decisions
    def add_decision(self, target, scenario="manual", origin="hub", reporters=()):
        t = parse_target(target)
        if t is None:
            raise ValueError(f"'{target}' is not a public IPv4 address or CIDR")
        if self.whitelisted(t):
            raise ValueError(f"{t} is whitelisted")
        cur = self.data["decisions"].get(t)
        if cur:
            return cur
        d = {"last_hit": int(time.time()), "hits": 0, "value": t, "scope": "Range" if "/" in t else "Ip", "type": "ban", "origin": origin, "scenario": scenario,
             "since": int(time.time()), "seq": self._bump(), "reporters": list(reporters)}
        self.data["decisions"][t] = d
        return d

    def remove_decision(self, target):
        t = parse_target(target) or target
        d = self.data["decisions"].pop(t, None)
        if d:
            self.data["tombs"].append({"value": t, "scope": d["scope"], "seq": self._bump(), "ts": int(time.time())})
        return bool(d)

    def report(self, node, ip, scenario):
        """A node saw an attack. Becomes a permanent decision once enough distinct nodes agree."""
        t = parse_target(ip)
        if t is None or self.whitelisted(t):
            return "ignored"
        st = self.data.setdefault("nodes", {}).setdefault(node, {"reports": 0, "bans": 0, "first": int(time.time())})
        st["reports"] += 1
        st["last_seen"] = int(time.time())
        cur = self.data["decisions"].get(t)
        if t in self.data["blacklist"] or cur:
            if cur:
                cur["hits"] = cur.get("hits", 0) + 1
                cur["last_hit"] = int(time.time())
            return "known"
        if t not in self.data.get("pending", {}):
            if self.node_throttled(node):
                return "throttled"
            self.limiter.allow("new:" + node, NEW_IPS_PER_HOUR, 3600)
        pend = self.data.setdefault("pending", {})
        rec = pend.setdefault(t, {"nodes": [], "scenario": SAFE.sub("", scenario)[:40] or "report", "ts": int(time.time())})
        if node not in rec["nodes"]:
            rec["nodes"].append(node)
        if len(rec["nodes"]) >= int(self.data["consensus"]):
            self.add_decision(t, rec["scenario"], "node", rec["nodes"])
            for n_ in rec["nodes"]:
                self.data["nodes"].setdefault(n_, {"reports": 0, "bans": 0, "first": int(time.time())})["bans"] += 1
            pend.pop(t, None)
            self.limiter.allow("bans", 10 ** 6)
            self.alerts.banned(t, rec["scenario"], rec["nodes"])
            return "banned"
        return "pending"

    def stream(self, bouncer, startup):
        """CrowdSec-style {'new': [...], 'deleted': [...]} for a bouncer."""
        last = 0 if startup else self.data["bouncers"].get(bouncer, 0)
        new = [self._wire(d) for d in self.data["decisions"].values() if d["seq"] > last]
        gone = [{"value": t["value"], "scope": t["scope"], "type": "ban", "origin": "hub", "scenario": "removed",
                 "duration": "0s"} for t in self.data["tombs"] if t["seq"] > last] if not startup else []
        self.data["bouncers"][bouncer] = self.data["seq"]
        return {"new": new or None, "deleted": gone or None}

    @staticmethod
    def _wire(d):
        return {"duration": FOREVER, "origin": d["origin"], "scenario": d["scenario"], "scope": d["scope"],
                "type": "ban", "value": d["value"], "id": d["seq"]}

    def stale(self, days):
        """Permanent bans nobody has re-reported for `days` days (candidates to review; see README for the caveat)."""
        cut = int(time.time()) - days * 86400
        return [d for d in self.data["decisions"].values()
                if d.get("last_hit", d["since"]) < cut and d["origin"] != "cscli"]

    def summary(self):
        d = self.data
        sc = collections.Counter(x["scenario"] for x in d["decisions"].values())
        recent = sorted(d["decisions"].values(), key=lambda x: -x["seq"])[:25]
        return {"decisions": len(d["decisions"]), "pending": len(d.get("pending", {})), "whitelist": len(d["whitelist"]),
                "blacklist": len(d["blacklist"]), "consensus": d["consensus"], "scenarios": sc.most_common(10),
                "nodes": d.get("nodes", {}), "recent": recent, "stale90": len(self.stale(90))}

    def prune(self):
        cut = int(time.time()) - TOMB_KEEP
        self.data["tombs"] = [t for t in self.data["tombs"] if t["ts"] >= cut]
        self.data["pending"] = {k: v for k, v in self.data.get("pending", {}).items() if v["ts"] >= cut}


class _Txn:
    """Exclusive file lock + reload + save: safe against the server and other CLI calls."""
    def __init__(self, hub):
        self.hub = hub

    def __enter__(self):
        self.hub.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.hub.path.with_suffix(".lock"), "w")
        fcntl.flock(self.fh, fcntl.LOCK_EX)
        self.hub.lock.acquire()
        self.hub.load()
        return self.hub

    def __exit__(self, et, ev, tb):
        try:
            if et is None:
                self.hub.prune()
                self.hub.save()
        finally:
            self.hub.lock.release()
            fcntl.flock(self.fh, fcntl.LOCK_UN)
            self.fh.close()


# ---------------------------------------------------------------- HTTP
DASH = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv=refresh content=30><title>Cerberus Hub</title>
<style>body{font:14px system-ui;background:#0b0e14;color:#d6deeb;margin:0;padding:16px}h1{font-size:18px}
.k{display:flex;flex-wrap:wrap;gap:10px}.c{background:#131a26;border-radius:8px;padding:10px 14px;min-width:110px}
.c b{display:block;font-size:22px}table{border-collapse:collapse;width:100%%;margin:8px 0 18px}td,th{text-align:left;padding:4px 8px;border-bottom:1px solid #202a3a}
th{color:#7f8ea8;font-weight:500}.w{color:#ffb454}</style>
<h1>Cerberus Hub</h1><div class=k>%(cards)s</div>
<h2>Nodes</h2><table><tr><th>node<th>reports<th>bans caused<th>last seen</tr>%(nodes)s</table>
<h2>Top scenarios</h2><table>%(scen)s</table>
<h2>Latest bans</h2><table><tr><th>target<th>scenario<th>origin<th>reported by<th>since</tr>%(recent)s</table>"""


def _ago(ts):
    if not ts:
        return "never"
    d = int(time.time()) - ts
    return f"{d}s ago" if d < 120 else f"{d // 60}m ago" if d < 7200 else f"{d // 3600}h ago" if d < 172800 else f"{d // 86400}d ago"


def render_dashboard(hub):
    sm, e = hub.summary(), html.escape
    cards = "".join(f"<div class=c><b>{v}</b>{k}</div>" for k, v in
                    (("permanent bans", sm["decisions"]), ("pending", sm["pending"]), ("whitelist", sm["whitelist"]),
                     ("blacklist", sm["blacklist"]), ("consensus", sm["consensus"]), ("stale 90d", sm["stale90"])))
    nodes = "".join(f"<tr><td>{e(n)}<td>{v.get('reports', 0)}<td>{v.get('bans', 0)}<td "
                    f"{'class=w' if int(time.time()) - v.get('last_seen', 0) > 3600 else ''}>{_ago(v.get('last_seen'))}</tr>"
                    for n, v in sorted(sm["nodes"].items())) or "<tr><td colspan=4>(no reports yet)</tr>"
    scen = "".join(f"<tr><td>{e(k)}<td>{v}</tr>" for k, v in sm["scenarios"]) or "<tr><td>(none)</tr>"
    recent = "".join(f"<tr><td>{e(d['value'])}<td>{e(d['scenario'])}<td>{e(d['origin'])}<td>{e(','.join(d['reporters']) or '-')}<td>{_ago(d['since'])}</tr>"
                     for d in sm["recent"]) or "<tr><td colspan=5>(none)</tr>"
    return (DASH % {"cards": cards, "nodes": nodes, "scen": scen, "recent": recent}).encode()


def make_handler(hub):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj, ctype="application/json", extra=()):
            body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _client(self):
            return self.client_address[0]

        def _key(self):
            key = self.headers.get("X-Api-Key")
            auth = self.headers.get("Authorization", "")
            if not key and auth.startswith("Basic "):          # browsers: any user name, the dashboard key as password
                try:
                    key = base64.b64decode(auth[6:]).decode().partition(":")[2]
                except (ValueError, UnicodeDecodeError):
                    key = None
            return key

        def _auth(self):
            hub.reload_if_changed()
            if hub.limiter.count("fail:" + self._client(), 300) >= AUTH_FAILS:
                self._send(429, {"message": "too many failed logins, wait 5 minutes"})
                return False
            who = hub.auth(self._key())
            if not who:
                hub.limiter.allow("fail:" + self._client(), 10 ** 6)
                hub.audit.log(self._client(), "auth-failed", self.path.split("?")[0], "403")
                self._send(403, {"message": "bad api key"}, extra=[("WWW-Authenticate", 'Basic realm="Cerberus Hub"')]
                           if self.path.startswith("/dashboard") else ())
                return False
            return who

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path == "/health":
                return self._send(200, {"ok": True})
            who = self._auth()
            if not who:
                return
            if path == "/dashboard":
                if who["role"] not in ("dashboard", "node", "bouncer"):
                    return self._send(403, {"message": "no access"})
                return self._send(200, render_dashboard(hub), "text/html; charset=utf-8")
            if who["role"] == "dashboard":
                return self._send(403, {"message": "dashboard keys can only open /dashboard"})
            if not hub.limiter.allow("read:" + who["name"], READ_LIMIT):
                return self._send(429, {"message": "slow down"})
            if path == "/v1/decisions/stream":
                startup = "startup=true" in query
                with hub.transaction() as h:
                    out = h.stream(who["name"], startup)
                return self._send(200, out)
            if path == "/v1/whitelist":
                return self._send(200, {"whitelist": hub.data["whitelist"]})
            self._send(404, {"message": "not found"})

        def do_POST(self):
            who = self._auth()
            if not who:
                return
            if self.path != "/v1/report" or who["role"] != "node":
                hub.audit.log(who["name"], "denied", self.path, "403")
                return self._send(403, {"message": "this key cannot report"})
            if not hub.limiter.allow("rep:" + who["name"], REPORT_LIMIT):
                hub.audit.log(who["name"], "rate-limited", "", "429")
                return self._send(429, {"message": "slow down"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._send(413, {"message": "too big"})
            try:
                msg = json.loads(self.rfile.read(n))
                ip, scenario = str(msg["ip"]), str(msg.get("scenario", "report"))
            except (ValueError, KeyError):
                return self._send(400, {"message": "bad json"})
            with hub.transaction() as h:
                res = h.report(who["name"], ip, scenario)
            hub.audit.log(who["name"], "report", ip, res, scenario=scenario[:40])
            self._send(200, {"result": res})
    return H


def serve(hub, bind, port, cert=None, key=None, client_ca=None):
    """HTTP, or HTTPS when cert+key are given; with client_ca every node must also present a certificate (mutual TLS)."""
    srv = http.server.ThreadingHTTPServer((bind, port), make_handler(hub))
    srv.daemon_threads = True
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        if client_ca:
            ctx.load_verify_locations(client_ca)
            ctx.verify_mode = ssl.CERT_REQUIRED
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def make_cert(directory, host):
    """Self-signed server certificate with openssl. Copy server.crt to each node and set it as the hub's `ca`."""
    d = pathlib.Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    san = "IP:" + host if re.fullmatch(r"[0-9.:]+", host) else "DNS:" + host
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "825", "-subj", f"/CN={host}",
                    "-addext", f"subjectAltName={san}", "-keyout", str(d / "server.key"), "-out", str(d / "server.crt")],
                   check=True, capture_output=True)
    os.chmod(d / "server.key", 0o600)
    return d / "server.crt", d / "server.key"


# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description="Cerberus Hub: your own CrowdSec")
    ap.add_argument("--db", default=str(DB))
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve"); s.add_argument("--bind", default="127.0.0.1"); s.add_argument("--port", type=int, default=8480)
    s.add_argument("--cert"); s.add_argument("--key"); s.add_argument("--client-ca", help="require a client certificate signed by this CA (mutual TLS)")
    k = sub.add_parser("key"); k.add_argument("action", choices=["add", "list", "revoke"]); k.add_argument("name", nargs="?"); k.add_argument("--bouncer", action="store_true"); k.add_argument("--dashboard", action="store_true")
    for name in ("ban", "unban"):
        b = sub.add_parser(name); b.add_argument("target"); b.add_argument("--scenario", default="manual")
    sub.add_parser("list")
    for name in ("whitelist", "blacklist"):
        w = sub.add_parser(name); w.add_argument("action", choices=["add", "remove", "list"]); w.add_argument("target", nargs="?")
    i = sub.add_parser("import"); i.add_argument("file")
    c = sub.add_parser("consensus"); c.add_argument("n", type=int)
    sub.add_parser("stats")
    ce = sub.add_parser("cert", help="make a self-signed HTTPS certificate with openssl"); ce.add_argument("host"); ce.add_argument("--dir", default="/etc/cerberus-hub/tls")
    au = sub.add_parser("audit", help="show the audit log"); au.add_argument("-n", type=int, default=30)
    sl = sub.add_parser("stale", help="permanent bans nobody re-reported for N days (review list)"); sl.add_argument("--days", type=int, default=90); sl.add_argument("--remove", action="store_true")
    tg = sub.add_parser("telegram", help="hub alerts to Telegram"); tg.add_argument("action", choices=["set", "off", "status"]); tg.add_argument("token", nargs="?"); tg.add_argument("chat", nargs="?")
    a = ap.parse_args(argv)
    hub = Hub(a.db)
    out = print
    if a.cmd == "serve":
        srv = serve(hub, a.bind, a.port, a.cert, a.key, a.client_ca)
        proto = "HTTPS" if a.cert else "HTTP (use WireGuard, or --cert/--key)"
        print(f"Cerberus Hub listening on {a.bind}:{a.port} {proto} (keys: {len(hub.data['keys'])}, decisions: {len(hub.data['decisions'])})")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    if a.cmd == "cert":
        crt, key = make_cert(a.dir, a.host)
        print(f"wrote {crt} and {key}\nstart:  hub.py serve --bind 0.0.0.0 --port 8480 --cert {crt} --key {key}\n"
              f"nodes:  copy {crt} to each node, then  cerberus hub set https://{a.host}:8480 KEY --ca /etc/cerberus-fw/hub-ca.crt")
        return 0
    if a.cmd == "audit":
        print("\n".join(hub.audit.tail(a.n)) or "(empty)")
        return 0
    with hub.transaction() as h:
        d = h.data
        if a.cmd == "key":
            if a.action == "add":
                if not a.name:
                    sys.exit("key add NAME [--bouncer]")
                role = "dashboard" if a.dashboard else "bouncer" if a.bouncer else "node"
                key = h.add_key(a.name, role)
                hub.audit.log("cli", "key-add", a.name, role)
                out(f"{a.name} ({role}) key: {key}")
                if role == "dashboard":
                    out("open  https://HUB:8480/dashboard  in a browser; user name anything, password = this key")
            elif a.action == "list":
                for kk, v in d["keys"].items():
                    out(f"{v['name']:<16} {v['role']:<8} {kk[:6]}...")
            else:
                for kk in [x for x, v in d["keys"].items() if v["name"] == a.name]:
                    d["keys"].pop(kk)
                out(f"revoked {a.name}")
        elif a.cmd == "stale":
            old = h.stale(a.days)
            for v in old:
                out(f"{v['value']:<22} {v['scenario']:<18} since {_ago(v['since'])}  hits {v.get('hits', 0)}")
            if a.remove:
                for v in old:
                    h.remove_decision(v["value"])
                hub.audit.log("cli", "stale-remove", f"{len(old)} bans", f"older than {a.days}d")
            out(f"{len(old)} stale (no node re-reported them in {a.days} days)" + ("; removed" if a.remove else ""))
        elif a.cmd == "telegram":
            if a.action == "set":
                if not (a.token and a.chat):
                    sys.exit("telegram set BOT_TOKEN CHAT_ID")
                d["telegram"] = {"token": a.token, "chat": a.chat}
                out("hub alerts on")
            elif a.action == "off":
                d.pop("telegram", None); out("hub alerts off")
            else:
                out("alerts " + ("on" if d.get("telegram") else "off"))
        elif a.cmd == "ban":
            r = h.add_decision(a.target, a.scenario, "cscli"); out(f"banned {r['value']} permanently")
        elif a.cmd == "unban":
            out("removed" if h.remove_decision(a.target) else "not banned")
        elif a.cmd == "list":
            for v in sorted(d["decisions"].values(), key=lambda x: x["seq"]):
                out(f"{v['value']:<20} {v['origin']:<6} {v['scenario']:<20} reporters: {','.join(v['reporters']) or '-'}")
        elif a.cmd in ("whitelist", "blacklist"):
            lst = d[a.cmd]
            if a.action == "list":
                out("\n".join(lst) or "(empty)")
            else:
                t = parse_target(a.target or "")
                if t is None:
                    sys.exit("give a public IPv4 or CIDR")
                if a.action == "add":
                    if t not in lst:
                        lst.append(t)
                    if a.cmd == "whitelist":
                        for v in [x for x in list(d["decisions"]) if ipaddress.ip_network(x, strict=False).overlaps(ipaddress.ip_network(t, strict=False))]:
                            h.remove_decision(v)
                    else:
                        h.remove_decision(t)
                        h.add_decision(t, "blacklist", "cscli")
                else:
                    if t in lst:
                        lst.remove(t)
                    if a.cmd == "blacklist":
                        h.remove_decision(t)
                out(f"{a.cmd} {a.action}: {t}")
        elif a.cmd == "import":
            n = bad = 0
            for line in pathlib.Path(a.file).read_text().splitlines():
                tok = line.split("#")[0].strip().split()
                if not tok:
                    continue
                try:
                    h.add_decision(tok[0], "import", "cscli"); n += 1
                except ValueError:
                    bad += 1
            out(f"imported {n}, skipped {bad}")
        elif a.cmd == "consensus":
            d["consensus"] = max(1, a.n)
            out(f"a reported IP is banned once {d['consensus']} different node(s) report it")
        elif a.cmd == "stats":
            out(f"decisions {len(d['decisions'])}, pending {len(d.get('pending', {}))}, whitelist {len(d['whitelist'])}, "
                f"blacklist {len(d['blacklist'])}, nodes/bouncers {len(d['keys'])}, consensus {d['consensus']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
