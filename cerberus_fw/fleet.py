"""Fleet sync: share bans between your own servers, signed and self-hosted (no cloud, no account).

Every request is HMAC-SHA256 signed with a shared key; stale and replayed requests are rejected.
Peers are automatically whitelisted so nodes can never ban each other.
Traffic is signed, not encrypted: run it over a private network (WireGuard/VPN) or a firewalled port.
"""
import getpass
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request

from . import engine
from .lists import validate_ip

DEFAULT_PORT = 7946
MAX_BODY = 2048
SKEW = 60
NONCE_TTL = 300
MAX_REMOTE_SECS = 30 * 86400
SAFE_REASON = re.compile(r"[^A-Za-z0-9:_.\-]")


# ------------------------------------------------------------------ storage
def paths(cfg):
    return pathlib.Path(cfg["fleet_file"]), pathlib.Path(cfg["fleet_key_file"])


def _write_private(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


def load(cfg):
    f, _ = paths(cfg)
    base = {"enabled": False, "listen": "", "port": DEFAULT_PORT, "peers": [], "share": "auto",
            "node": socket.gethostname()}
    try:
        base.update(json.loads(f.read_text()))
    except (OSError, ValueError):
        pass
    return base


def save(cfg, data):
    _write_private(paths(cfg)[0], json.dumps(data, indent=1))


def load_key(cfg):
    try:
        return paths(cfg)[1].read_text().strip()
    except OSError:
        return ""


def new_key(cfg):
    key = secrets.token_hex(32)
    _write_private(paths(cfg)[1], key + "\n")
    return key


def set_key(cfg, key):
    key = key.strip()
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("key must be the 64-character hex key made by `fleet init` on your first node")
    _write_private(paths(cfg)[1], key + "\n")


# ------------------------------------------------------------------ signing
def sign(key, body):
    return hmac.new(key.encode(), body, hashlib.sha256).hexdigest()


def make_request(key, node, fields):
    body = json.dumps(dict(fields, node=node, ts=int(time.time()), nonce=secrets.token_hex(8)),
                      separators=(",", ":")).encode()
    return body, sign(key, body)


def split_peer(peer):
    host, _, port = peer.partition(":")
    return host, int(port) if port else DEFAULT_PORT


def post(peer, path, body, sig, timeout=5):
    host, port = split_peer(peer)
    req = urllib.request.Request(f"http://{host}:{port}{path}", data=body,
                                 headers={"X-Cerberus-Sig": sig, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


# ------------------------------------------------------------------ peers
_peer_cache = {"at": 0, "ips": [], "sig": None}


def peer_ips(cfg):
    """IPs of all peers (literal or resolved), cached for a minute. Used as a never-ban list."""
    data = load(cfg)
    sig = tuple(data["peers"])
    if time.time() - _peer_cache["at"] < 60 and _peer_cache["sig"] == sig:
        return _peer_cache["ips"]
    ips = []
    for peer in data["peers"]:
        host = split_peer(peer)[0]
        try:
            ips += [ai[4][0] for ai in socket.getaddrinfo(host, None, socket.AF_INET)]
        except OSError:
            pass
    _peer_cache.update(at=time.time(), ips=sorted(set(ips)), sig=sig)
    return _peer_cache["ips"]


engine.Decisions.allow_providers.append(peer_ips)


# ------------------------------------------------------------------ receiving
class Receiver:
    def __init__(self, decisions, cfg):
        self.decisions, self.cfg = decisions, cfg
        self.nonces = {}
        self.lock = threading.Lock()

    def verify(self, body, sig):
        key = load_key(self.cfg)
        if not key or not sig or not hmac.compare_digest(sign(key, body), sig):
            return None
        try:
            msg = json.loads(body)
        except ValueError:
            return None
        now = time.time()
        if abs(now - int(msg.get("ts", 0))) > SKEW:
            return None
        with self.lock:
            self.nonces = {n: t for n, t in self.nonces.items() if now - t < NONCE_TTL}
            n = str(msg.get("nonce", ""))
            if not n or n in self.nonces or len(self.nonces) > 10000:
                return None
            self.nonces[n] = now
        return msg

    def apply(self, path, msg):
        if path == "/ping":
            return True
        ip = validate_ip(str(msg.get("ip", "")))
        if "/" in ip:
            raise ValueError("single IPs only")
        node = SAFE_REASON.sub("", str(msg.get("node", "?")))[:30] or "?"
        if path == "/ban":
            secs = msg.get("secs")
            secs = "perm" if secs == "perm" else min(max(int(secs), 60), MAX_REMOTE_SECS)
            reason = SAFE_REASON.sub("", str(msg.get("reason", "")))[:40]
            self.decisions.ban(ip, "ip", secs, f"fleet:{node}:{reason}")
            return True
        if path == "/unban":
            self.decisions.unban(ip)
            return True
        raise ValueError("unknown path")


def make_handler(receiver):
    class H(http.server.BaseHTTPRequestHandler):
        timeout = 10                        # drop slow/stalled clients
        def log_message(self, *a):          # keep the daemon log quiet
            pass

        def _reply(self, code):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 0 < n <= MAX_BODY:
                    return self._reply(413)
                body = self.rfile.read(n)
                msg = receiver.verify(body, self.headers.get("X-Cerberus-Sig", ""))
                if msg is None:
                    return self._reply(403)     # same answer for bad sig / stale / replay: no oracle
                receiver.apply(self.path, msg)
                self._reply(200)
            except (ValueError, KeyError, TypeError):
                self._reply(400)
            except Exception as e:  # noqa: BLE001
                print(f"fleet: {e}")
                self._reply(500)
    return H


def serve(decisions, cfg, bind, port):
    srv = http.server.ThreadingHTTPServer((bind, port), make_handler(Receiver(decisions, cfg)))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ------------------------------------------------------------------ sending
def broadcast(cfg, path, fields):
    data = load(cfg)
    key = load_key(cfg)
    if not (data["enabled"] and key and data["peers"]):
        return
    body, sig = make_request(key, data["node"], fields)

    def one(peer):
        for attempt in (1, 2):
            try:
                post(peer, path, body, sig)
                return
            except (urllib.error.URLError, OSError) as e:
                if attempt == 2:
                    print(f"fleet: {peer} unreachable ({type(e).__name__})")
                time.sleep(1)
    for peer in data["peers"]:
        threading.Thread(target=one, args=(peer,), daemon=True).start()


def on_ban(cfg):
    def hook(ip, dur, reason):
        if reason.startswith("fleet:"):          # never re-share what a peer sent us (no loops)
            return
        share = load(cfg)["share"]
        if reason == "manual" and share != "all":
            return
        broadcast(cfg, "/ban", {"ip": ip, "secs": "perm" if dur is None else dur, "reason": reason.split(":")[0]})
    return hook


def start(decisions, cfg):
    data = load(cfg)
    if not data["enabled"]:
        return
    if not load_key(cfg):
        print("fleet: enabled but no key (run `fleet init`)")
        return
    if not data["listen"]:
        print("fleet: set the address to listen on first: fleet listen <private-ip> (e.g. your WireGuard IP)")
        return
    try:
        serve(decisions, cfg, data["listen"], data["port"])
    except OSError as e:
        print(f"fleet: cannot listen on {data['listen']}:{data['port']} ({e.strerror or e})")
        return
    engine.Decisions.ban_hooks.append(on_ban(cfg))
    engine.Decisions.unban_hooks.append(
        lambda ip: load(cfg)["share"] == "all" and broadcast(cfg, "/unban", {"ip": ip}))
    print(f"fleet: listening on {data['listen']}:{data['port']}, {len(data['peers'])} peers, sharing {data['share']} bans")


engine.extra_services.append(start)


# ------------------------------------------------------------------ CLI helpers
def ask_key(prompt="Paste the fleet key (hidden): ", getter=getpass.getpass):
    return getter(prompt)
