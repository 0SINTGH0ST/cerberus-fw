"""Persistent ban state (survives reboots) and allowlist checks."""
import ipaddress
import json
import pathlib
import threading
import time

_lock = threading.Lock()


class State:
    def __init__(self, path, readonly=False):
        self.path = pathlib.Path(path)
        self.readonly = readonly  # dry-run: compute changes but never write

    def load(self):
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {"bans": {}, "offenses": {}}

    def save(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1))
        tmp.replace(self.path)

    def update(self, fn):
        """Atomic read-modify-write under a lock."""
        with _lock:
            data = self.load()
            result = fn(data)
            if not self.readonly:
                self.save(data)
            return result

    def active_bans(self, now=None):
        now = now or time.time()
        data = self.load()
        return {
            k: v for k, v in data["bans"].items()
            if v["expires"] is None or v["expires"] > now
        }


def read_list(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines():
        line = line.split("#")[0].strip()
        if line:
            out.append(line)
    return out


def is_allowed(target, allow_file, extra=()):
    """True if `target` (IP or CIDR) must never be banned: private/loopback, or fully
    covered by an allowlist entry. Unparseable input is never acted on."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return True
    if net.is_loopback or net.is_private or net.is_link_local or net.is_unspecified:
        return True
    for entry in list(read_list(allow_file)) + list(extra):
        try:
            allowed = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if allowed.version == net.version and net.subnet_of(allowed):
            return True
    return False
