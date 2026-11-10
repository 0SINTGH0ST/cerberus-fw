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


def rules(ports):
    ps = ",".join(str(p) for p in ports)
    return [["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"],
            ["-p", "tcp", "-m", "multiport", "--dports", ps, "-m", "set", "!", "--match-set", backend.SET_ALLOW, "src",
             "-j", ACT]]


def remove_rules(runner):
    r = runner.run
    if runner.apply:
        while runner.probe("iptables", "-C", "INPUT", "-j", CHAIN).returncode == 0:
            r("iptables", "-D", "INPUT", "-j", CHAIN)
    else:
        r("iptables", "-D", "INPUT", "-j", CHAIN)
    for c in (CHAIN, ACT):
        r("iptables", "-F", c)
        r("iptables", "-X", c)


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
    for c in (CHAIN, ACT):
        runner.run("iptables", "-N", c)
        runner.run("iptables", "-F", c)
    runner.run("iptables", "-A", ACT, "-m", "limit", "--limit", "30/min", "--limit-burst", "10",
               "-j", "LOG", "--log-prefix", PREFIX)
    runner.run("iptables", "-A", ACT, "-j", "DROP")
    for rule in rules(ports):
        runner.run("iptables", "-A", CHAIN, *rule)
    if runner.probe("iptables", "-C", "INPUT", "-j", CHAIN).returncode != 0:
        runner.run("iptables", "-I", "INPUT", "2", "-j", CHAIN)
