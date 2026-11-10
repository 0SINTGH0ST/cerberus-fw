"""fail2ban-style jails: a named rule = log file + regex + maxretry/findtime/bantime."""
import collections
import pathlib
import re
import subprocess

from .engine import effective_jails, journal_units, resolve_logs
from .state import State

KEYS = {"maxretry": "threshold", "findtime": "window", "bantime": "bantime", "log": "log", "regex": "regex"}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")


def parse_time(text):
    """'600', '10m', '1h', '2d', 'perm', 'auto' -> int seconds | 'perm' | 'auto'."""
    t = str(text).strip().lower()
    if t in ("perm", "permanent", "auto"):
        return "perm" if t.startswith("perm") else "auto"
    m = re.fullmatch(r"(\d+)([smhdw]?)", t)
    if not m:
        raise ValueError(f"bad time {text!r} (use 600, 10m, 1h, 2d, perm or auto)")
    n = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    if n <= 0:
        raise ValueError("time must be positive")
    return n


def check_regex(rx):
    try:
        compiled = re.compile(rx)
    except re.error as e:
        raise ValueError(f"bad regex: {e}")
    if "ip" not in compiled.groupindex:
        raise ValueError("regex must contain a named group for the address: (?P<ip>(?:\\d{1,3}\\.){3}\\d{1,3})")
    return compiled


def _fmt(v):
    return v if isinstance(v, str) else f"{v}s"


def listing(cfg):
    data = State(cfg["state_file"], readonly=True).load()
    bans = State(cfg["state_file"], readonly=True).active_bans()
    rows = []
    for j in effective_jails(cfg, data):
        banned = sum(1 for v in bans.values() if v.get("reason") == f"scenario:{j['name']}")
        found = resolve_logs(j["log"]) or [f"journald:{u}" for u in journal_units(j["log"])][:1]
        state = "off" if not j["enabled"] else ("WATCHING" if found else "no log")
        rows.append(f"{state:<8} {j['name']:<16} retry {j['threshold']:<3} in {_fmt(j['window']):<6} "
                    f"ban {_fmt(j['bantime']):<6} banned {banned:<3} {', '.join(found) if found else 'no matching log on this machine'}")
    return "\n".join(rows)


def _find(cfg, state, name):
    for j in effective_jails(cfg, state.load()):
        if j["name"] == name:
            return j
    raise ValueError(f"no jail named {name!r} (see `jail list`)")


def set_enabled(cfg, runner, name, on):
    st = State(cfg["state_file"], readonly=not runner.apply)
    _find(cfg, st, name)
    st.update(lambda d: d.setdefault("jails", {}).setdefault(name, {}).update(enabled=on))


def set_value(cfg, runner, name, key, value):
    if key not in ("maxretry", "findtime", "bantime"):
        raise ValueError("key must be maxretry, findtime or bantime")
    st = State(cfg["state_file"], readonly=not runner.apply)
    _find(cfg, st, name)
    v = int(value) if key == "maxretry" else parse_time(value)
    if key == "maxretry" and v < 1:
        raise ValueError("maxretry must be at least 1")
    st.update(lambda d: d.setdefault("jails", {}).setdefault(name, {}).update({KEYS[key]: v}))


def add(cfg, runner, name, log, regex, maxretry=5, findtime="10m", bantime="auto"):
    if not NAME_RE.match(name):
        raise ValueError("jail name: lowercase letters, digits, - and _ (max 40)")
    check_regex(regex)
    st = State(cfg["state_file"], readonly=not runner.apply)
    if any(j["name"] == name and not j["custom"] for j in effective_jails(cfg, st.load())):
        raise ValueError(f"{name!r} is a built-in jail; pick another name")
    log = [x.strip() for x in log.split(",")] if "," in log else log
    jail = {"log": log, "regex": regex, "threshold": int(maxretry),
            "window": parse_time(findtime), "bantime": parse_time(bantime), "enabled": True}
    st.update(lambda d: d.setdefault("jails_custom", {}).update({name: jail}))


def remove(cfg, runner, name):
    st = State(cfg["state_file"], readonly=not runner.apply)
    if not st.update(lambda d: d.setdefault("jails_custom", {}).pop(name, None) is not None):
        raise ValueError("only jails you added can be removed (built-ins can be disabled)")


def test(cfg, name, path, limit=10):
    """Like fail2ban-regex: how many lines of FILE would this jail match, and which IPs?"""
    j = _find(cfg, State(cfg["state_file"], readonly=True), name)
    rx = check_regex(j["regex"])
    ips, total = collections.Counter(), 0
    with open(path, errors="ignore") as fh:
        for line in fh:
            total += 1
            m = rx.search(line)
            if m:
                ips[m.group("ip")] += 1
    hit = sum(ips.values())
    lines = [f"{name}: {hit} of {total} lines match; {len(ips)} unique IPs"]
    lines += [f"   {ip:<16} {n:>5}{'   <- would be banned' if n >= j['threshold'] else ''}"
              for ip, n in ips.most_common(limit)]
    return "\n".join(lines)


def reload_daemon(apply):
    """The daemon reads jails at start; poke it if it is running (no-op otherwise)."""
    if apply:
        subprocess.run(["systemctl", "try-restart", "cerberus-fw.service"], check=False,
                       capture_output=True)
