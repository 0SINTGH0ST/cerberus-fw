"""CrowdSec-style engine: log lines -> scenarios (leaky buckets) -> decisions."""
import collections
import glob
import os
import pathlib
import re
import shutil
import subprocess
import threading
import time

from . import backend, notify
from .state import State, is_allowed


class Bucket:
    """Sliding-window counter per key. add() returns True when the threshold trips."""

    def __init__(self, threshold, window, clock=time.time):
        self.threshold, self.window, self.clock = threshold, window, clock
        self.hits = collections.defaultdict(collections.deque)

    def add(self, key):
        q, now = self.hits[key], self.clock()
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.threshold:
            q.clear()
            return True
        return False


class Decisions:
    def __init__(self, cfg, runner):
        self.cfg, self.runner = cfg, runner
        self.state = State(cfg["state_file"], readonly=not runner.apply)
        self._gw_mac = None
        self.notifier = notify.Telegram(cfg["telegram_file"]) if cfg.get("telegram_file") else None

    def extra_allow(self):
        """Dynamic never-ban addresses (fleet peers); other modules extend this list."""
        out = []
        for fn in self.allow_providers:
            try:
                out += list(fn(self.cfg))
            except Exception:  # noqa: BLE001  a broken provider must never block banning logic
                pass
        return out

    allow_providers = []

    def duration_for(self, offenses):
        esc = self.cfg["escalation"]
        return esc[min(offenses, len(esc) - 1)]

    def mark_trusted(self, ip, now=None):
        """Remember an IP that just logged in successfully. Writes at most once per 10 minutes per IP."""
        now = int(now or time.time())
        keep = self.cfg.get("trust_days", 14) * 86400 * 2

        def mutate(data):
            tr = data.setdefault("trusted", {})
            if now - tr.get(ip, 0) < 600:
                return False
            tr[ip] = now
            for k in [k for k, t in tr.items() if now - t > keep]:   # prune stale entries
                del tr[k]
            return True

        return self.state.update(mutate)

    def is_trusted(self, ip, now=None):
        days = self.cfg.get("trust_days", 14)
        if days <= 0:
            return False
        ts = self.state.load().get("trusted", {}).get(ip)
        return bool(ts) and (now or time.time()) - ts <= days * 86400

    def ban(self, target, kind="ip", secs="auto", reason="manual"):
        """secs: int seconds | 'perm' | 'auto' (escalate by offense count)."""
        target = target.lower() if kind == "mac" else target
        if kind == "ip" and is_allowed(target, self.cfg["allow_file"], self.extra_allow()):
            print(f"skip (allowlisted/private): {target}")
            return None
        if kind == "ip" and reason.startswith(("scenario:", "fleet:")) and self.is_trusted(target):
            print(f"skip (recent successful login, trusted): {target} [{reason}]")
            return None
        if kind == "mac":
            self._gw_mac = self._gw_mac or backend.gateway_mac(self.runner)
            if target == self._gw_mac:
                print("refusing to ban the default gateway's MAC")
                return None

        def mutate(data):
            n = data["offenses"].get(target, 0)
            if self.cfg.get("permanent_bans", True) and not (reason == "manual" and secs not in ("auto", "perm")):
                dur = None                      # automatic bans are permanent (unban or whitelist to undo)
            else:
                dur = self.duration_for(n) if secs == "auto" else (None if secs == "perm" else int(secs))
            _now = int(time.time())
            _cur = data["bans"].get(target)
            if _cur and (_cur.get("expires") is None or _cur["expires"] > _now):
                _new = None if dur is None else _now + dur
                if _cur.get("expires") is None or (_new is not None and _new <= _cur["expires"]):
                    return None   # already banned at least this long: no recount, no alert, no hook
            data["offenses"][target] = n + 1
            data["bans"][target] = {
                "kind": kind, "reason": reason, "since": int(time.time()),
                "expires": None if dur is None else int(time.time()) + dur,
            }
            return n + 1, dur

        res = self.state.update(mutate)
        if res is None:
            return None
        count, dur = res
        backend.set_add(self.runner, kind, target, dur)
        if self.notifier and self.runner.apply:
            self.notifier.alert(
                f"🚫 {notify.host()}: banned {target} "
                f"{'PERMANENT' if dur is None else f'for {dur}s'} [{reason}] offense #{count}",
                "manual" if reason == "manual" else "auto")
        print(f"BAN {kind} {target} {'PERMANENT' if dur is None else f'{dur}s'} "
              f"[{reason}] offense #{count}")
        if kind == "ip" and self.runner.apply:
            for hook in self.ban_hooks:         # e.g. fleet sync
                try:
                    hook(target, dur, reason)
                except Exception as e:  # noqa: BLE001
                    print(f"hook error: {e}")
        return dur

    ban_hooks = []
    unban_hooks = []

    def unban(self, target, announce=False):
        target = target.lower()

        def mutate(data):
            data["bans"].pop(target, None)
            data["bans"].pop(target.upper(), None)
            data["offenses"].pop(target, None)

        self.state.update(mutate)
        backend.set_del(self.runner, target)
        print(f"UNBAN {target}")
        if announce and self.runner.apply:
            for hook in self.unban_hooks:
                try:
                    hook(target)
                except Exception as e:  # noqa: BLE001
                    print(f"hook error: {e}")

    def expire(self):
        """Remove timed-out IP bans from the block table (pf only; ipset expires them itself)."""
        now = time.time()
        gone = [t for t, b in self.state.load()["bans"].items()
                if b["expires"] is not None and b["expires"] <= now and b["kind"] == "ip"]
        if gone:
            backend.bulk_del(self.runner, gone)

            def mutate(data):
                for t in gone:
                    data["bans"].pop(t, None)
            self.state.update(mutate)
        return len(gone)

    def bulk_unban(self, targets):
        """Remove many IPs/CIDRs from the ban set with one state write and one ipset call."""
        targets = list(dict.fromkeys(targets))

        def mutate(data):
            n = 0
            for t in targets:
                n += data["bans"].pop(t, None) is not None
                data["offenses"].pop(t, None)
            return n

        n = self.state.update(mutate)
        backend.bulk_del(self.runner, targets)
        return n

    def custom_feeds(self, kind):
        return list(self.state.load().get("feeds", {}).get(kind, []))

    def add_feed(self, kind, url):
        def mutate(data):
            lst = data.setdefault("feeds", {}).setdefault(kind, [])
            if url not in lst:
                lst.append(url)
            return list(lst)
        return self.state.update(mutate)

    def remove_feed(self, kind, url):
        def mutate(data):
            lst = data.setdefault("feeds", {}).setdefault(kind, [])
            had = url in lst
            data["feeds"][kind] = [u for u in lst if u != url]
            return had
        return self.state.update(mutate)

    def bulk_ban(self, targets, reason="import", secs=None):
        """Ban many IPs/CIDRs with one state write and one ipset call. Returns (added, skipped)."""
        keep = [t for t in dict.fromkeys(targets) if not is_allowed(t, self.cfg["allow_file"], self.extra_allow())]
        now = int(time.time())

        def mutate(data):
            for t in keep:
                data["offenses"][t] = data["offenses"].get(t, 0) + 1
                data["bans"][t] = {"kind": "ip", "reason": reason, "since": now,
                                   "expires": None if not secs else now + int(secs)}

        self.state.update(mutate)
        backend.bulk_add(self.runner, keep, secs)
        return len(keep), len(set(targets)) - len(keep)

    def countries(self):
        return sorted(self.state.load().get("countries", []))

    def add_countries(self, codes):
        def mutate(data):
            data["countries"] = sorted(set(data.get("countries", [])) | set(codes))
            return data["countries"]
        return self.state.update(mutate)

    def remove_countries(self, codes):
        def mutate(data):
            data["countries"] = sorted(set(data.get("countries", [])) - set(codes))
            return data["countries"]
        return self.state.update(mutate)

    def restore(self):
        """Re-apply saved bans (run at boot, after `init`)."""
        now, keep = time.time(), 0
        for target, b in self.state.active_bans(now).items():
            secs = None if b["expires"] is None else int(b["expires"] - now)
            backend.set_add(self.runner, b["kind"], target, secs)
            keep += 1

        def prune(data):
            data["bans"] = {k: v for k, v in data["bans"].items()
                            if v["expires"] is None or v["expires"] > now}

        self.state.update(prune)
        print(f"restored {keep} bans")


def effective_jails(cfg, data):
    """Built-in scenarios + user-added jails, with per-jail overrides from state applied."""
    base = {sc["name"]: dict(sc, custom=False) for sc in cfg["log_scenarios"]}
    for name, sc in data.get("jails_custom", {}).items():
        base[name] = dict(sc, name=name, custom=True)
    out = []
    for name, j in base.items():
        j.update(data.get("jails", {}).get(name, {}))
        j.setdefault("enabled", True)
        j.setdefault("bantime", "auto")   # auto = escalate 1h, 1d, 7d, permanent
        out.append(j)
    return out


def resolve_logs(spec):
    """`spec` is a path, a glob, or a list of either. Returns the files that exist right now."""
    out = []
    for item in ([spec] if isinstance(spec, str) else list(spec)):
        if item.startswith(("journal:", "macos:")):
            continue
        hits = sorted(glob.glob(item)) if any(ch in item for ch in "*?[") else ([item] if os.path.exists(item) else [])
        out += [h for h in hits if h not in out]
    return out


def journal_units(spec):
    """'journal:ssh' entries: systemd units to follow when the box has no plain log file
    (Ubuntu cloud images often have journald only). Used only if no file log exists."""
    items = [spec] if isinstance(spec, str) else list(spec)
    return [i.split(":", 1)[1] for i in items if i.startswith("journal:")]


def follow_cmd(spec, label):
    """Command that streams new log lines for `spec` (files first, journald as fallback), or None."""
    paths = resolve_logs(spec)
    units = journal_units(spec) if not paths else []
    if paths:
        print(f"{label}: watching {', '.join(paths)}")
        return ["tail", "-q", "-n0", "-F", *paths]
    if units and shutil.which("journalctl"):
        print(f"{label}: watching journald ({', '.join(units)})")
        args = []
        for u in units:
            args += ["-k"] if u == "kernel" else ["-u", u]   # journal:kernel = the kernel log (firewall LOG lines)
        return ["journalctl", "-f", "-n", "0", "-o", "short"] + args
    procs = [i.split(":", 1)[1] for i in ([spec] if isinstance(spec, str) else list(spec)) if i.startswith("macos:")]
    if procs and backend.IS_PF and shutil.which("log"):
        print(f"{label}: watching the macOS unified log ({', '.join(procs)})")
        pred = " or ".join(f'process == "{p}"' for p in procs)
        return ["log", "stream", "--style", "syslog", "--predicate", pred]
    print(f"{label}: idle, no log found")
    return None


def iter_log(spec, label):
    cmd = follow_cmd(spec, label)
    if not cmd:
        return
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    yield from proc.stdout


def _watch(decisions, sc):
    rx = re.compile(sc["regex"])
    bucket = Bucket(sc["threshold"], sc["window"])
    for line in iter_log(sc["log"], f"jail {sc['name']}"):
        m = rx.search(line)
        if m and bucket.add(m.group("ip")):
            decisions.ban(m.group("ip"), "ip", sc.get("bantime", "auto"), f"scenario:{sc['name']}")


def _watch_trust(decisions, sc):
    """Successful logins mark an IP as a real user, so jails will not ban it."""
    rx = re.compile(sc["regex"])
    for line in iter_log(sc["log"], f"trust {sc['name']}"):
        m = rx.search(line)
        if m:
            decisions.mark_trusted(m.group("ip"))


def run_forever(decisions, cfg):
    decisions.restore()
    if decisions.notifier:
        decisions.notifier.alert(f"🐕 Cerberus started on {notify.host()}", "auto")
    for sc in effective_jails(cfg, decisions.state.load()):
        if not sc["enabled"]:
            print(f"jail {sc['name']}: disabled")
            continue
        threading.Thread(target=_watch, args=(decisions, sc), daemon=True).start()
    if cfg.get("trust_days", 0) > 0:
        for sc in cfg.get("trust_scenarios", []):
            threading.Thread(target=_watch_trust, args=(decisions, sc), daemon=True).start()
    for starter in extra_services:      # tripwire / canary / fleet register themselves here
        starter(decisions, cfg)
    while True:
        time.sleep(60)
        if backend.IS_PF:      # pf tables have no per-entry timeout, so expire bans ourselves
            decisions.expire()


extra_services = []
