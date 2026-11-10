"""Live numbers for the dashboard: banned IPs / ranges and blocked packets (inbound / outbound)."""
import re

from . import backend, pf
from .state import State

OUT_CHAIN = "CERBERUS_OUT"


def entry_counts(save_text, names):
    """(single IPs, ranges) across the given sets, from `ipset save` text."""
    ips = ranges = 0
    for line in save_text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "add" and parts[1] in names:
            target = parts[2]
            if "/" in target and not target.endswith("/32"):
                ranges += 1
            else:
                ips += 1
    return ips, ranges


def totals(runner):
    """Banned IPs and ranges right now. Country ranges count as ranges, like Skynet. None if unreadable."""
    if backend.IS_PF:
        return pf.totals(runner)
    r = runner.probe("ipset", "save")
    if r.returncode != 0 or not r.stdout:
        return None
    ip1, rg1 = entry_counts(r.stdout, {backend.SET_BLOCK, backend.SET_FEED})
    ip2, rg2 = entry_counts(r.stdout, {backend.SET_GEO})
    return {"ips": ip1 + ip2, "ranges": rg1 + rg2}


def blocked_packets(runner):
    """(inbound, outbound) packets dropped by Cerberus, from the iptables rule counters."""
    if backend.IS_PF:
        return pf.blocked_packets(runner)

    def drops(chain):
        out = runner.probe("iptables", "-L", chain, "-nvx").stdout
        return sum(int(m.group(1)) for m in re.finditer(r"^\s*(\d+)\s+\d+\s+DROP\s", out, re.M))
    return drops(backend.CHAIN), drops(OUT_CHAIN)


def bank(cfg, runner):
    """Add the current drop counters to the lifetime totals. Call before rules are flushed
    (init / restart / disable / teardown), because flushing resets the kernel counters."""
    if not runner.apply:
        return
    pin, pout = blocked_packets(runner)
    if not (pin or pout):
        return

    def mutate(d):
        c = d.setdefault("counts", {})
        c["base_in"] = c.get("base_in", 0) + pin
        c["base_out"] = c.get("base_out", 0) + pout
    State(cfg["state_file"]).update(mutate)


def lifetime(cfg, runner):
    """(inbound, outbound) blocked since install = banked totals + counters of the rules now loaded."""
    c = State(cfg["state_file"], readonly=True).load().get("counts", {})
    pin, pout = blocked_packets(runner)
    return c.get("base_in", 0) + pin, c.get("base_out", 0) + pout


def rotate(cfg, runner):
    """Remember the totals after an update, so the dashboard can show the change as (+N)."""
    now = totals(runner)
    if now is None or not runner.apply:
        return now

    def mutate(d):
        c = d.setdefault("counts", {})
        c["prev"] = c.get("last", now)
        c["last"] = now
    State(cfg["state_file"]).update(mutate)
    return now


def deltas(cfg):
    c = State(cfg["state_file"], readonly=True).load().get("counts", {})
    last, prev = c.get("last"), c.get("prev")
    if not (last and prev):
        return 0, 0
    return last["ips"] - prev["ips"], last["ranges"] - prev["ranges"]


def status_line(cfg, runner, color=False):
    g, off = ("\033[1;32m", "\033[0m") if color else ("", "")
    t = totals(runner)
    din, drg = deltas(cfg)
    fmt = lambda n: f"+{n}" if n >= 0 else str(n)  # noqa: E731
    pin, pout = lifetime(cfg, runner)
    if t is None:
        return f"{g}(counters need root + ipset: run `cerberus-fw init` first){off}"
    return (f"{g}{t['ips']} IPs ({fmt(din)}) -- {t['ranges']} Ranges Banned ({fmt(drg)}) || "
            f"{pin} Inbound -- {pout} Outbound Connections Blocked!{off}")


def breakdown(cfg, runner):
    """Banned IPs / ranges / MACs split by where they came from (your bans, feeds, countries)."""
    def split(entries):
        ips = sum(1 for e in entries if "/" not in e or e.endswith("/32"))
        return ips, len(entries) - ips

    if backend.IS_PF:
        sets = {n: pf.show(runner, n) for n in (backend.SET_BLOCK, backend.SET_FEED, backend.SET_GEO)}
        readable = any(sets.values()) or runner.probe("pfctl", "-s", "info").returncode == 0
    else:
        r = runner.probe("ipset", "save")
        readable = r.returncode == 0 and bool(r.stdout)
        sets = {n: [ln.split()[2] for ln in r.stdout.splitlines()
                    if ln.startswith("add ") and ln.split()[1] == n and len(ln.split()) > 2]
                for n in (backend.SET_BLOCK, backend.SET_FEED, backend.SET_GEO)}
    st = State(cfg["state_file"], readonly=True)
    bans = st.active_bans()
    data = st.load()
    mine_ips, mine_rg = split(sets[backend.SET_BLOCK]) if readable else split([t for t, v in bans.items() if v["kind"] == "ip"])
    return {
        "readable": readable,
        "bans": {"ips": mine_ips, "ranges": mine_rg, "macs": sum(1 for v in bans.values() if v["kind"] == "mac"),
                 "permanent": sum(1 for v in bans.values() if v["expires"] is None)},
        "feeds": dict(zip(("ips", "ranges"), split(sets[backend.SET_FEED]))),
        "countries": {"codes": list(data.get("countries", [])), "ranges": len(sets[backend.SET_GEO])},
    }


def render_breakdown(b, whitelist=0, color=False):
    g, off = ("\033[32m", "\033[0m") if color else ("", "")
    note = "" if b["readable"] else "   (live counts need root: showing saved bans only)"
    rows = [
        ("Your bans (manual + jails)", f"{b['bans']['ips']} IPs   {b['bans']['ranges']} ranges   {b['bans']['macs']} MACs"
                                      f"   ({b['bans']['permanent']} permanent)"),
        ("Threat feeds", f"{b['feeds']['ips']} IPs   {b['feeds']['ranges']} ranges"),
        ("Country blocks", f"{b['countries']['ranges']} ranges   ({', '.join(c.upper() for c in b['countries']['codes']) or 'none'})"),
        ("Whitelist", f"{whitelist} entries"),
    ]
    out = [f"{g}BLACKLIST{note}{off}"]
    out += [f"{g}  {k:<28}{v}{off}" for k, v in rows]
    return "\n".join(out)
