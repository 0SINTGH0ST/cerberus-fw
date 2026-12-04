"""Strict ports: ports that only whitelisted addresses may touch (SSH, databases, admin panels).

Anyone else who sends a connection to a strict port is dropped and (Linux) banned by the `strict-port` jail.
Established sessions keep working, LAN/private ranges are always allowed (they are in the allow set),
and the SSH sessions open right now are whitelisted when you add a port, so you cannot lock yourself out.
"""
from . import backend, lists
from .state import State

CHAIN = "CERBERUS_STRICT"
ACT = "CERBERUS_STRICT_ACT"
PREFIX = "CERBERUS-STRICT "
MAX_PORTS = 20


def config(cfg):
    return State(cfg["state_file"], readonly=True).load().get("strict", {}).get("ports", [])


def _check(ports):
    for p in ports:
        if not str(p).isdigit() or not 1 <= int(p) <= 65535:
            raise ValueError(f"port {p}: out of range")
    return [int(p) for p in ports]


def add(cfg, runner, ports):
    ports = _check(ports)
    peers = [] if backend.IS_PF else backend.ssh_peers(runner)
    if backend.IS_PF:
        peers = backend.ssh_peers(runner)
    for ip in peers:                       # never lock out the sessions that are open right now
        if runner.apply:
            lists.wl_add(cfg["allow_file"], ip)
        backend.allow_add(runner, ip)
    st = State(cfg["state_file"], readonly=not runner.apply)

    def mutate(d):
        cur = d.setdefault("strict", {}).setdefault("ports", [])
        for p in ports:
            if p not in cur:
                cur.append(p)
        if len(cur) > MAX_PORTS:
            raise ValueError(f"at most {MAX_PORTS} strict ports")
        cur.sort()
        return cur
    st.update(mutate)
    return peers


def remove(cfg, runner, ports):
    gone = set(_check(ports))
    State(cfg["state_file"], readonly=not runner.apply).update(
        lambda d: d.setdefault("strict", {}).__setitem__("ports", [p for p in d["strict"].get("ports", []) if p not in gone]))


def rules(ports, allow_set=None):
    ps = ",".join(str(p) for p in ports)
    return [["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"],
            ["-p", "tcp", "-m", "multiport", "--dports", ps, "-m", "set", "!", "--match-set", allow_set or backend.SET_ALLOW, "src",
             "-j", ACT]]


def remove_rules(runner):
    r = runner.run
    for ipt in ("iptables", "ip6tables"):
        if runner.apply:
            while runner.probe(ipt, "-C", "INPUT", "-j", CHAIN).returncode == 0:
                r(ipt, "-D", "INPUT", "-j", CHAIN)
        else:
            r(ipt, "-D", "INPUT", "-j", CHAIN)
        for c in (CHAIN, ACT):
            r(ipt, "-F", c)
            r(ipt, "-X", c)


def apply(runner, cfg):
    """(Re)build the strict-port rules (Linux). pf gets them through pf.ruleset()."""
    ports = config(cfg)
    if backend.IS_PF:
        from . import pf
        pf.STRICT_PORTS = list(ports)
        return
    if not ports:
        remove_rules(runner)
        return
    # IPv4 and IPv6 twins: the v6 chain uses the v6 allow set (LAN fe80::/10 + fc00::/7, whitelist, SSH peers)
    for ipt, allow in (("iptables", backend.SET_ALLOW), ("ip6tables", backend.SETS6[backend.SET_ALLOW])):
        for c in (CHAIN, ACT):
            runner.run(ipt, "-N", c)
            runner.run(ipt, "-F", c)
        runner.run(ipt, "-A", ACT, "-m", "limit", "--limit", "30/min", "--limit-burst", "10",
                   "-j", "LOG", "--log-prefix", PREFIX)
        runner.run(ipt, "-A", ACT, "-j", "DROP")
        for rule in rules(ports, allow):
            runner.run(ipt, "-A", CHAIN, *rule)
        if runner.probe(ipt, "-C", "INPUT", "-j", CHAIN).returncode != 0:
            runner.run(ipt, "-I", "INPUT", "2", "-j", CHAIN)
