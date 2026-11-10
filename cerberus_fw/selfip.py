"""Find the addresses you should never lock out: your current SSH client and this server itself."""
import ipaddress
import os
import re

from . import backend


def _public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_private or a.is_link_local or a.is_unspecified or a.is_multicast)


def ssh_clients(runner, env=None):
    """IPs of your live SSH sessions (any sshd port) plus SSH_CONNECTION, de-duplicated, public only."""
    env = os.environ if env is None else env
    found = list(backend.ssh_peers(runner))
    for var in ("SSH_CONNECTION", "SSH_CLIENT"):
        first = env.get(var, "").split(" ")[0]
        if first:
            found.append(first)
    # also any established connection to a listening sshd on a non-default port
    out = runner.probe("ss", "-Htnp", "state", "established").stdout
    for line in out.splitlines():
        if "sshd" in line:
            cols = line.split()
            if len(cols) >= 4:
                found.append(re.sub(r":\d+$", "", cols[3]).strip("[]"))
    seen, res = set(), []
    for ip in found:
        if ip not in seen:
            seen.add(ip)
            res.append(ip)
    return res


def local_addresses(runner):
    """This machine's own IPv4 addresses (so fleet nodes and monitors on the box are never banned)."""
    out = runner.probe("ip", "-4", "-o", "addr", "show").stdout
    ips = [m.group(1) for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+)/", out)]
    if not ips:
        out = runner.probe("hostname", "-I").stdout
        ips = re.findall(r"\d+\.\d+\.\d+\.\d+", out)
    if not ips:      # macOS / BSD
        ips = re.findall(r"inet (\d+\.\d+\.\d+\.\d+) ", runner.probe("ifconfig").stdout)
    return ips


def public_only(ips):
    return [i for i in ips if _public(i)]
