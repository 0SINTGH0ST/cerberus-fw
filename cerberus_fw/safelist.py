"""Never-ban list: addresses a permanent ban must not hit (DNS resolvers, your gateway, CDNs, payment webhooks, the hub).

A permanent ban on the wrong address is the main risk of permanent bans, so these are added to the allow set and the
ban logic refuses to ban them. Extend with `safelist add CIDR`, or add feed URLs in config `safe_feeds`.
"""
import ipaddress
import pathlib
import re

from . import backend, engine, feeds

DNS_RESOLVERS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
                 "208.67.222.222", "208.67.220.220", "2606:4700:4700::1111", "2606:4700:4700::1001",
                 "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"]
SAFE_FEEDS = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6",
              "https://stripe.com/files/ips/ips_webhooks.txt", "https://stripe.com/files/ips/ips_api.txt"]
TOKEN = re.compile(r"[0-9a-fA-F:.]+(?:/\d{1,3})?")


def parse(text):
    out = set()
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        for tok in TOKEN.findall(line):
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if net.is_global and net.num_addresses <= 2 ** 24 * (1 if net.version == 4 else 2 ** 90):
                out.add(str(net))
    return out


def _cache(cfg):
    return pathlib.Path(cfg.get("safe_file", "/var/lib/cerberus-fw/safe.txt"))


def resolvers():
    ips = []
    try:
        for line in pathlib.Path("/etc/resolv.conf").read_text().splitlines():
            if line.startswith("nameserver"):
                ips.append(line.split()[1])
    except (OSError, IndexError):
        pass
    return ips


def hub_host(cfg):
    try:
        import json
        from urllib.parse import urlparse
        h = json.loads(pathlib.Path(cfg.get("hub_file", "/etc/cerberus-fw/hub.json")).read_text())
        host = urlparse(h["url"]).hostname
        ipaddress.ip_address(host)
        return [host]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def addresses(cfg):
    """Every address that must never be banned (cheap: no network access)."""
    out = list(DNS_RESOLVERS) + resolvers() + hub_host(cfg) + list(cfg.get("safe_ranges", []))
    try:
        out += _cache(cfg).read_text().split()
    except OSError:
        pass
    return out


def refresh(cfg, runner):
    """Download the CDN / payment ranges, cache them and add them to the allow set. Returns how many."""
    nets = set()
    for url in cfg.get("safe_feeds", SAFE_FEEDS):
        nets |= parse(feeds.fetch(url))
    if nets and runner.apply:
        p = _cache(cfg)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(sorted(nets)) + "\n")
    for n in sorted(nets) + list(addresses(cfg)):
        backend.allow_add(runner, n)
    return len(nets)


def apply(runner, cfg):
    for n in addresses(cfg):
        backend.allow_add(runner, n)


engine.Decisions.allow_providers.append(addresses)
