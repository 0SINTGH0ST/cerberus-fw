"""Open-port watcher: alert (or lock down) when a NEW port starts listening on this machine.

A new listener is how most compromises show themselves: a bind shell, a miner's control port, a
forgotten dev server or a package that opened an admin panel. The daemon compares what is listening
with a saved baseline every `interval` seconds.

modes
  alert   Telegram + log line for every new listener (default)
  strict  same, and new TCP ports are added to the strict ports automatically, so only
          whitelisted / LAN addresses can reach them (anyone else is dropped and banned)
  off     do nothing

Loopback-only listeners (127.0.0.1, ::1) cannot be reached from the network and are ignored.
Ports in `public` (default 80, 443) are never auto-stricted: they only alert.
"""
import re
import shutil
import threading
import time

from . import backend, engine, notify, strict
from .state import State, read_list

MODES = ("alert", "strict", "off")
DEFAULT_PUBLIC = [80, 443]
DEFAULT_INTERVAL = 30
_SS_PROC = re.compile(r'users:\(\("([^"]+)"')


def _is_loopback(addr):
    a = addr.strip("[]").split("%", 1)[0]
    return a.startswith("127.") or a in ("::1", "localhost") or addr.endswith("%lo")


def _split_addr(local):
    """'0.0.0.0:22' / '[::]:22' / '*:68' / '127.0.0.53%lo:53' -> (addr, port) or None."""
    if ":" not in local:
        return None
    addr, _, port = local.rpartition(":")
    return (addr, int(port)) if port.isdigit() else None


def parse_ss(out):
    """Parse `ss -Hltunp` (Linux)."""
    found = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0] not in ("tcp", "udp"):
            continue
        hit = _split_addr(cols[4])
        if not hit:
            continue
        m = _SS_PROC.search(line)
        found.append({"proto": cols[0], "addr": hit[0], "port": hit[1], "proc": m.group(1) if m else "?"})
    return found


def parse_lsof(out):
    """Parse `lsof -nP -iTCP -sTCP:LISTEN -iUDP` (macOS)."""
    found = []
    for line in out.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 9 or cols[7] not in ("TCP", "UDP"):
            continue
        if cols[7] == "TCP" and "(LISTEN)" not in line:
            continue
        hit = _split_addr(cols[8])
        if hit:
            found.append({"proto": cols[7].lower(), "addr": hit[0], "port": hit[1], "proc": cols[0]})
    return found


def listeners(runner):
    """Every listening socket reachable from the network, deduplicated as proto/port."""
    if backend.IS_PF or not shutil.which("ss"):
        raw = parse_lsof(runner.probe("lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP").stdout)
    else:
        raw = parse_ss(runner.probe("ss", "-Hltunp").stdout)
    out = {}
    for s in raw:
        if _is_loopback(s["addr"]):
            continue
        key = f"{s['proto']}/{s['port']}"
        out.setdefault(key, s)
    return out


def config(cfg):
    d = State(cfg["state_file"], readonly=True).load().get("portwatch", {})
    return {"mode": d.get("mode", "alert"), "baseline": list(d.get("baseline", [])),
            "public": list(d.get("public", DEFAULT_PUBLIC)), "interval": int(d.get("interval", DEFAULT_INTERVAL))}


def _update(cfg, runner, fn):
    return State(cfg["state_file"], readonly=not runner.apply).update(lambda d: fn(d.setdefault("portwatch", {})))


def set_mode(cfg, runner, mode):
    if mode not in MODES:
        raise ValueError(f"ports mode {'|'.join(MODES)}")
    _update(cfg, runner, lambda pw: pw.__setitem__("mode", mode))


def baseline(cfg, runner):
    """Accept everything listening right now as known. Returns the keys saved."""
    keys = sorted(listeners(runner))
    _update(cfg, runner, lambda pw: pw.__setitem__("baseline", keys))
    return keys


def accept(cfg, runner, ports):
    keys = []
    for p in ports:
        p = str(p).lower()
        if "/" not in p:
            keys += [f"tcp/{p}", f"udp/{p}"]
        else:
            keys.append(p)
    for k in keys:
        if not re.fullmatch(r"(tcp|udp)/\d{1,5}", k) or not 1 <= int(k.split("/")[1]) <= 65535:
            raise ValueError(f"{k}: give a port like 8080 or tcp/8080")

    def fn(pw):
        cur = set(pw.get("baseline", []))
        cur.update(keys)
        pw["baseline"] = sorted(cur)
    _update(cfg, runner, fn)
    return keys


def set_public(cfg, runner, action, ports):
    nums = strict._check(ports)

    def fn(pw):
        cur = set(pw.get("public", DEFAULT_PUBLIC))
        cur = cur | set(nums) if action == "add" else cur - set(nums)
        pw["public"] = sorted(cur)
        return pw["public"]
    return _update(cfg, runner, fn)


def new_listeners(cfg, now_listening):
    """Listeners that are not in the baseline (and not our own tripwire decoys)."""
    known = set(config(cfg)["baseline"])
    decoys = set(State(cfg["state_file"], readonly=True).load().get("tripwire", {}).get("ports", []))
    return {k: s for k, s in now_listening.items() if k not in known and not (s["proto"] == "tcp" and s["port"] in decoys)}


def _lock_down(cfg, runner, port):
    """Put one TCP port under strict rules (only whitelisted / LAN may connect)."""
    strict.add(cfg, runner, [port])
    strict.apply(runner, cfg)
    if backend.IS_PF and runner.apply:
        backend.init(runner, extra_allow=read_list(cfg["allow_file"]), outbound=cfg.get("outbound", True))


def check(cfg, runner, notifier=None, say=print):
    """One pass: report new listeners, lock them down in strict mode, add them to the baseline.
    Returns a list of (key, info, action)."""
    c = config(cfg)
    if c["mode"] == "off":
        return []
    found = new_listeners(cfg, listeners(runner))
    done = []
    for key, s in sorted(found.items()):
        action = "alert"
        if c["mode"] == "strict" and s["proto"] == "tcp" and s["port"] not in c["public"]:
            if s["port"] in strict.config(cfg):
                action = "already strict"
            else:
                try:
                    _lock_down(cfg, runner, s["port"])
                    action = "locked to whitelist/LAN"
                except ValueError as e:              # e.g. strict port limit reached
                    action = f"NOT locked ({e})"
        msg = f"NEW open port on {notify.host()}: {key} ({s['proc']}, {s['addr']}) -> {action}"
        say(f"ports: {msg}")
        if notifier and runner.apply:
            notifier.alert(f"🔓 {msg}", "auto")
        done.append((key, s, action))
    if found:
        accept(cfg, runner, list(found))           # alert once per new port, not every pass
    return done


def start(decisions, cfg):
    c = config(cfg)
    if c["mode"] == "off":
        print("ports: watcher off")
        return
    runner = decisions.runner
    if not c["baseline"]:
        keys = baseline(cfg, runner)
        print(f"ports: first run, {len(keys)} listening ports saved as the baseline")
    print(f"ports: watching for new listeners every {c['interval']}s (mode {c['mode']})")

    def loop():
        while True:
            time.sleep(max(10, c["interval"]))
            try:
                check(cfg, runner, decisions.notifier)
            except Exception as e:  # noqa: BLE001  the watcher must never kill the daemon
                print(f"ports: {e}")
    threading.Thread(target=loop, daemon=True).start()


def render(cfg, runner):
    c = config(cfg)
    now = listeners(runner)
    sp, known = set(strict.config(cfg)), set(c["baseline"])
    lines = [f"open-port watcher: mode {c['mode']}, every {c['interval']}s, public (never auto-strict): "
             f"{', '.join(map(str, c['public'])) or 'none'}"]
    for key, s in sorted(now.items(), key=lambda kv: (kv[1]["port"], kv[0])):
        tags = ["known" if key in known else "NEW"]
        if s["proto"] == "tcp" and s["port"] in sp:
            tags.append("strict")
        lines.append(f"  {key:<10} {s['addr']:<16} {s['proc']:<18} {', '.join(tags)}")
    if not now:
        lines.append("  (nothing reachable from the network is listening)")
    return "\n".join(lines)


engine.extra_services.append(start)
