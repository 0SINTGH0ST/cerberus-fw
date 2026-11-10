"""Country blocking. Country IP ranges come from public RIR-derived lists."""
import re

from . import feeds

# Heavy-abuse source countries. This is what pushes the range count toward ~20k.
# It also drops legitimate visitors from these countries: review before enabling on a VPN/customer server.
PRESETS = {
    "skynet": ["cn", "ru", "kp", "ir", "by", "sy", "pk", "bd", "vn", "id", "in", "br", "tr", "ua"],
}


def valid(code):
    return bool(re.fullmatch(r"[a-z]{2}", code))


def fetch_country(code, templates):
    """Ranges for one country. Tries each URL template until one returns data."""
    for tpl in templates:
        nets = feeds.parse_ips(feeds.fetch(tpl.format(cc=code)))
        if nets:
            return nets
    return set()


def collect(codes, templates):
    allnets = set()
    for cc in codes:
        nets = fetch_country(cc, templates)
        print(f"geo: {cc.upper()} -> {len(nets)} ranges" + ("" if nets else "  (NO DATA: check the code or network)"))
        allnets |= nets
    return allnets
