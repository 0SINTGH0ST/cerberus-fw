"""Threat-feed download and parsing."""
import ipaddress
import re
import urllib.request

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$")
SKIP_DOMAINS = {"localhost", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"}


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "cerberus-fw"})
    try:
        return urllib.request.urlopen(req, timeout=timeout).read().decode(errors="ignore")
    except Exception as exc:  # network errors must never crash an update
        print(f"feed failed: {url}: {exc}")
        return ""


def parse_ips(text):
    """Valid, public IPv4 addresses/CIDRs found in feed text."""
    out = set()
    for token in IP_RE.findall(text):
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if net.is_private or net.is_loopback or net.is_multicast or net.is_unspecified:
            continue
        out.add(str(net.network_address) if net.prefixlen == 32 else str(net))
    return out


V6_RE = re.compile(r"(?<![0-9a-fA-F:.])[0-9a-fA-F:]{3,39}(?:/\d{1,3})?(?![0-9a-fA-F:.])")


def parse_ips6(text):
    """Valid, public IPv6 addresses/prefixes found in feed text."""
    out = set()
    for token in V6_RE.findall(text):
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if net.version == 6 and net.is_global and net.prefixlen >= 16:
            out.add(str(net))
    return out


def parse_domains(text):
    """Domains from hosts-format or plain one-per-line lists."""
    out = set()
    for line in text.splitlines():
        parts = line.split("#")[0].strip().split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
            cand = parts[1]
        elif len(parts) == 1:
            cand = parts[0]
        else:
            continue
        cand = cand.lower().rstrip(".")
        if cand not in SKIP_DOMAINS and DOMAIN_RE.match(cand):
            out.add(cand)
    return out


def collect_ips(urls):
    nets = set()
    for u in urls:
        nets |= parse_ips(fetch(u))
    return nets


def collect_ips_both(urls):
    """(ipv4 set, ipv6 set) from the same feeds."""
    v4, v6 = set(), set()
    for u in urls:
        t = fetch(u)
        v4 |= parse_ips(t)
        v6 |= parse_ips6(t)
    return v4, v6


def collect_domains(urls):
    doms = set()
    for u in urls:
        doms |= parse_domains(fetch(u))
    return doms
