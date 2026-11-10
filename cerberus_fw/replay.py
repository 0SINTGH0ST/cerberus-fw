"""Replay mode: run the jails over old logs and show who WOULD have been banned. Bans nothing."""
import calendar
import collections
import datetime
import gzip
import os
import re
import time

from .engine import Bucket, effective_jails, resolve_logs
from .state import State, is_allowed

MONTHS = {m: i for i, m in enumerate(calendar.month_abbr) if m}
TS_RES = [
    (re.compile(r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})"), "dmy"),            # nginx/apache access
    (re.compile(r"(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}):(\d{2}):(\d{2})"), "ymd"),     # ISO, nginx error
    (re.compile(r"\[\w{3} (\w{3}) (\d{2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? (\d{4})\]"), "apache"),
    (re.compile(r"^(\w{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})"), "syslog"),               # Nov  7 20:00:01
]


def parse_ts(line, now=None):
    """Best-effort epoch seconds for a log line (timezone ignored; only gaps matter). None if unknown."""
    for rx, kind in TS_RES:
        m = rx.search(line)
        if not m:
            continue
        try:
            g = m.groups()
            if kind == "dmy":
                d = datetime.datetime(int(g[2]), MONTHS[g[1]], int(g[0]), int(g[3]), int(g[4]), int(g[5]))
            elif kind == "ymd":
                d = datetime.datetime(*(int(x) for x in g))
            elif kind == "apache":
                d = datetime.datetime(int(g[5]), MONTHS[g[0]], int(g[1]), int(g[2]), int(g[3]), int(g[4]))
            else:
                now_dt = datetime.datetime.fromtimestamp(now or time.time())
                d = datetime.datetime(now_dt.year, MONTHS[g[0]], int(g[1]), int(g[2]), int(g[3]), int(g[4]))
                if d > now_dt + datetime.timedelta(days=1):       # December log read in January
                    d = d.replace(year=d.year - 1)
            return calendar.timegm(d.timetuple())
        except (KeyError, ValueError):
            return None
    return None


def log_files(spec):
    """Current logs plus their rotated siblings (.1 and .N.gz), oldest first."""
    out = []
    for path in resolve_logs(spec):
        sib = [f"{path}.{n}.gz" for n in range(7, 0, -1)] + [f"{path}.1", path]
        out += [p for p in sib if os.path.exists(p) and p not in out]
    return out


def _lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="ignore") as fh:
        yield from fh


def replay_jail(cfg, jail, files, trust_rx, allow_file, trust_days):
    rx = re.compile(jail["regex"])
    clock = [0.0]
    bucket = Bucket(jail["threshold"], jail["window"], clock=lambda: clock[0])
    trusted, trips, last_ts, lines, stamped = {}, [], None, 0, 0
    for path in files:
        for line in _lines(path):
            lines += 1
            ts = parse_ts(line)
            if ts is not None:
                stamped += 1
                last_ts = ts
            clock[0] = last_ts if last_ts is not None else float(lines)   # no timestamps: 1 line = 1 s
            for t in trust_rx:
                tm = t.search(line)
                if tm:
                    trusted[tm.group("ip")] = clock[0]
            m = rx.search(line)
            if m and bucket.add(m.group("ip")):
                ip = m.group("ip")
                note = ""
                if is_allowed(ip, allow_file):
                    note = "allowlisted/private, would be skipped"
                elif trust_days > 0 and ip in trusted and clock[0] - trusted[ip] <= trust_days * 86400:
                    note = "recent successful login, would be skipped"
                trips.append((ip, clock[0], note))
    return trips, lines, stamped


def run(cfg, only=None, file=None):
    st = State(cfg["state_file"], readonly=True)
    jails = [j for j in effective_jails(cfg, st.load()) if only in (None, j["name"])]
    if only and not jails:
        raise ValueError(f"no jail named {only!r} (see `jail list`)")
    trust_rx = [re.compile(t["regex"]) for t in cfg.get("trust_scenarios", [])]
    out, total = [], collections.Counter()
    for j in jails:
        files = [file] if file else log_files(j["log"])
        if not files:
            if only:
                out.append(f"{j['name']}: no log found")
            continue
        trips, lines, stamped = replay_jail(cfg, j, files, trust_rx, cfg["allow_file"], cfg.get("trust_days", 14))
        would = [t for t in trips if not t[2]]
        for ip, _, _ in would:
            total[ip] += 1
        clock_note = "" if stamped else "  (no timestamps found: counted 1 line = 1 second)"
        out.append(f"{j['name']}: {lines} lines, {len(trips)} trips, {len(would)} would ban{clock_note}")
        for ip, ts, note in trips[:15]:
            when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts)) if stamped else "-"
            out.append(f"   {ip:<16} {when}  {note}")
        if len(trips) > 15:
            out.append(f"   ... and {len(trips) - 15} more")
    if not out:
        return "nothing to replay: none of the jails has a log on this machine (try `jail replay NAME FILE`)"
    out.append(f"\nTOTAL: {len(total)} distinct IPs would have been banned. Nothing was changed.")
    return "\n".join(out)
