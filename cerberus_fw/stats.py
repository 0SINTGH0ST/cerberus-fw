"""Live connection statistics: inbound vs outbound, top peers, and firewall drop counters."""
import collections
import json
import re
import subprocess
import time

from . import backend


def _split(addr):
    """'1.2.3.4:22' / '[::1]:22' / '*:80' -> (host, port)."""
    host, _, port = addr.rpartition(":")
    return host.strip("[]"), port


def _clean(host):
    host = host.split("%")[0]
    return host[7:] if host.startswith("::ffff:") else host


def listening_ports(ss_listen_text):
    ports = set()
    for line in ss_listen_text.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            ports.add(_split(cols[3])[1])
    return ports


def _is_loopback(host):
    return host == "::1" or host.startswith("127.")


def classify(ss_all_text, listen, include_local=False):
    """Split TCP sockets into inbound/outbound by whether the local port is a listener.
    Loopback peers are skipped unless include_local is set."""
    res = {"inbound": [], "outbound": []}
    for line in ss_all_text.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0] == "LISTEN":
            continue
        state, local, peer = cols[0], cols[3], cols[4]
        lhost, lport = _split(local)
        phost, pport = _split(peer)
        phost = _clean(phost)
        if phost in ("", "*", "0.0.0.0", "::"):
            continue
        if not include_local and _is_loopback(phost):
            continue
        direction = "inbound" if lport in listen else "outbound"
        res[direction].append({"state": state, "peer": phost, "lport": lport, "pport": pport})
    return res


def summarize(conns, banned=()):
    out = {}
    for d, rows in conns.items():
        peers = collections.Counter(r["peer"] for r in rows)
        ports = collections.Counter(r["lport"] if d == "inbound" else r["pport"] for r in rows)
        states = collections.Counter(r["state"] for r in rows)
        out[d] = {
            "total": len(rows),
            "unique_peers": len(peers),
            "states": dict(states),
            "top_peers": [{"ip": ip, "conns": n, "banned": ip in banned} for ip, n in peers.most_common(5)],
            "top_ports": [{"port": p, "conns": n} for p, n in ports.most_common(5)],
        }
    return out


def parse_drops(iptables_text):
    """Per-set packet/byte drop counters from `iptables -L CERBERUS -nvx`."""
    drops = {}
    for line in iptables_text.splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+DROP\s.*match-set (\S+) src", line)
        if m:
            drops[m.group(3)] = {"packets": int(m.group(1)), "bytes": int(m.group(2))}
    return drops


def collect(banned=(), include_local=False):
    def sh(*c):
        try:
            return subprocess.run(c, capture_output=True, text=True).stdout
        except FileNotFoundError:
            raise RuntimeError(f"'{c[0]}' is not installed (apt install iproute2 iptables)") from None

    listen = listening_ports(sh("ss", "-Htln"))
    conns = classify(sh("ss", "-Htan"), listen, include_local)
    return {
        "time": int(time.time()),
        "connections": summarize(conns, set(banned)),
        "listening_ports": sorted(listen, key=lambda p: int(p) if p.isdigit() else 0),
        "firewall_drops": parse_drops(sh("iptables", "-L", backend.CHAIN, "-nvx")),
    }


def _bar(n, top, width=20):
    return "#" * max(1 if n else 0, int(width * n / top)) if top else ""


def render(data):
    lines = []
    for d, arrow in (("inbound", "<-"), ("outbound", "->")):
        c = data["connections"][d]
        lines.append(f"{d.upper():9} {arrow} {c['total']} conns, {c['unique_peers']} unique peers")
        if c["states"]:
            lines.append("   states: " + ", ".join(f"{k}={v}" for k, v in sorted(c["states"].items())))
        top = c["top_peers"][0]["conns"] if c["top_peers"] else 0
        for p in c["top_peers"]:
            flag = "  [BANNED]" if p["banned"] else ""
            lines.append(f"   {p['ip']:<40} {p['conns']:>4} {_bar(p['conns'], top)}{flag}")
        if c["top_ports"]:
            lines.append("   ports:  " + ", ".join(f"{p['port']}({p['conns']})" for p in c["top_ports"]))
        lines.append("")
    drops = data["firewall_drops"]
    if drops:
        lines.append("BLOCKED BY CERBERUS")
        for name, v in drops.items():
            lines.append(f"   {name:<10} {v['packets']:>10} pkts  {v['bytes']:>12} bytes")
    else:
        lines.append("BLOCKED BY CERBERUS: no counters (run `init --apply` first)")
    lines.append(f"\nlistening ports: {', '.join(data['listening_ports']) or 'none'}")
    return "\n".join(lines)


def run(banned=(), as_json=False, watch=0, include_local=False):
    while True:
        data = collect(banned, include_local)
        if as_json:
            print(json.dumps(data, indent=1))
        else:
            if watch:
                print("\033[2J\033[H", end="")
            print(render(data))
        if not watch:
            return
        time.sleep(watch)
