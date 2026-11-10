"""Tripwire ports: decoy listeners nobody legitimate ever touches. Connect once = banned."""
import socket
import threading
import time

from . import engine
from .jails import parse_time
from .state import State

PROTECTED = {22, 53, 80, 443, 853}      # never used as decoys
MAX_PORTS = 24
# Ports that scanners and worms probe first. Anything that touches one is almost certainly a scanner.
SCAN_PRESET = [21, 23, 135, 139, 445, 1433, 1521, 2323, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8888, 9200, 11211, 27017, 5060]


def _listening_ports(runner):
    out = runner.probe("ss", "-Htln").stdout
    ports = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4 and ":" in cols[3]:
            try:
                ports.add(int(cols[3].rsplit(":", 1)[1]))
            except ValueError:
                pass
    return ports


def config(cfg):
    data = State(cfg["state_file"], readonly=True).load().get("tripwire", {})
    return data.get("ports", []), data.get("bantime", cfg.get("tripwire_bantime", 86400))


def add(cfg, runner, ports):
    ports = [int(p) for p in ports]
    busy = _listening_ports(runner)
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError(f"port {p}: out of range")
        if p in PROTECTED or p in busy:
            raise ValueError(f"port {p} is {'protected' if p in PROTECTED else 'already in use by a real service'}"
                             " and cannot be a decoy")
    st = State(cfg["state_file"], readonly=not runner.apply)

    def mutate(d):
        tw = d.setdefault("tripwire", {})
        cur = tw.setdefault("ports", [])
        for p in ports:
            if p not in cur:
                cur.append(p)
        if len(cur) > MAX_PORTS:
            raise ValueError(f"at most {MAX_PORTS} tripwire ports")
        cur.sort()
        return cur
    return st.update(mutate)


def preset(cfg, runner):
    """Add the common scanner-bait ports that are free on this machine. Returns (added, skipped)."""
    busy = _listening_ports(runner)
    free = [p for p in SCAN_PRESET if p not in busy and p not in PROTECTED]
    skipped = [p for p in SCAN_PRESET if p not in free]
    if free:
        add(cfg, runner, free)
    return free, skipped


def remove(cfg, runner, ports):
    st = State(cfg["state_file"], readonly=not runner.apply)
    gone = {int(p) for p in ports}
    return st.update(lambda d: d.setdefault("tripwire", {}).__setitem__(
        "ports", [p for p in d["tripwire"].get("ports", []) if p not in gone]))


def set_bantime(cfg, runner, value):
    v = parse_time(value)
    State(cfg["state_file"], readonly=not runner.apply).update(
        lambda d: d.setdefault("tripwire", {}).__setitem__("bantime", v))
    return v


def serve_port(port, on_hit, bind="0.0.0.0", stop=None):
    """Listen on one port; call on_hit(ip, port) for each connection. Returns the bound socket."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(16)
    s.settimeout(1.0)

    def loop():
        recent = {}                              # ip -> last hit, so a flood costs one ban call per minute
        while not (stop and stop.is_set()):
            try:
                conn, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.close()                         # say nothing, give nothing away
            now = time.time()
            if now - recent.get(addr[0], 0) > 60:
                recent[addr[0]] = now
                try:
                    on_hit(addr[0], s.getsockname()[1])
                except Exception as e:  # noqa: BLE001
                    print(f"tripwire: {e}")
            if len(recent) > 5000:
                recent.clear()
    threading.Thread(target=loop, daemon=True).start()
    return s


def start(decisions, cfg):
    ports, bantime = config(cfg)
    if not ports:
        return
    for p in ports:
        try:
            serve_port(p, lambda ip, port: decisions.ban(ip, "ip", bantime, f"tripwire:{port}"))
            print(f"tripwire: listening on port {p}")
        except OSError as e:
            print(f"tripwire: port {p} skipped ({e.strerror or e})")


engine.extra_services.append(start)
