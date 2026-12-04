"""Whitelist file helpers, MAC detection, and the command cheat sheet."""
import ipaddress
import pathlib
import re

MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


def is_mac(text):
    return bool(MAC_RE.match(text))


def normalize_mac(text):
    return text.lower().replace("-", ":")


def validate_ip(text):
    """Return the normalized IP/CIDR string or raise ValueError."""
    return str(ipaddress.ip_network(text, strict=False)) if "/" in text else str(ipaddress.ip_address(text))


def wl_entries(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    return [ln.split("#")[0].strip() for ln in p.read_text().splitlines() if ln.split("#")[0].strip()]


def wl_add(path, target):
    """Append `target` to the whitelist file. Returns False if already present."""
    if target in wl_entries(path):
        return False
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a") as fh:
        fh.write(target + "\n")
    return True


def wl_remove(path, target):
    """Remove `target` from the whitelist file. Returns False if it wasn't there."""
    p = pathlib.Path(path)
    if target not in wl_entries(path):
        return False
    kept = [ln for ln in p.read_text().splitlines() if ln.split("#")[0].strip() != target]
    p.write_text("\n".join(kept) + ("\n" if kept else ""))
    return True


CHEATSHEET = """\
CERBERUS COMMANDS   (add --apply before the command to change anything; default is dry-run)

SETUP
  mode live | safe | status    live = every command acts immediately (no --apply); safe = preview first
  autostart on | off | status    protect automatically at every boot (recommended)
  init [--rollback SECS]     create sets + firewall chain (rollback = auto-undo timer)
  confirm                    cancel the rollback timer, keep the rules
  teardown                   remove Cerberus from the packet path
  run                        restore bans + watch logs (the daemon)

SKYNET-STYLE MENU  (type cerberus-fw, then the number)
  save                       write feed + country sets to disk (reloaded at boot)
  restart                    re-apply rules, bans and saved sets
  disable [MINUTES]          switch the firewall off (re-enables itself after MINUTES)
  enable                     switch it back on
  setup                      install: rules + lists + boot service + auto-update
  uninstall --yes            remove rules, sets, service (keeps config + bans)
  debug info|rules|sets|log|selftest
  outbound on|off|status     block OUTBOUND connections to banned IPs
  settings [set KEY VALUE]   mode, outbound, trust_days, ...
  blacklist import FILE|URL  ban a whole list     blacklist deport FILE|URL  un-ban a whole list
  unban all                  clear every manual/jail ban
  geo preset skynet          block a heavy-abuse country list (~20k ranges)

DDOS FILTER
  ddos status | log | block | off      log = count only (default), block = drop + 1h ban, off = remove
  ddos set KEY VALUE         syn, syn_burst, conn, udp, icmp, alert_pps, exempt_udp (e.g. 51820,443)

UPDATE
  update                     refresh IP feeds, DNS blocklist and country lists
  autoupdate on [hours]      do it automatically (default every 6h, survives reboot)
  autoupdate off | status

BLACKLIST (ban)
  blacklist add <ip|cidr|mac> [secs|perm]    default: permanent
  blacklist remove <ip|cidr|mac>
  blacklist list
  blacklist import <file> [secs|perm]    bulk-ban one IP/CIDR per line
  (ban / unban are shortcuts)

WHITELIST (never ban)
  whitelist add <ip|cidr>
  whitelist remove <ip|cidr>
  whitelist list
  whitelist me               add the IP you are SSH'd in from (do this first on a server)
  whitelist self             add this server's own addresses

JAILS (like fail2ban: log + pattern -> ban)
  jail list                  every jail: on/off, retries, window, ban time, banned now
  jail enable|disable <name>
  jail set <name> maxretry|findtime|bantime <value>     e.g. 3 / 10m / 1h / perm / auto
  jail add <name> <logfile> <regex> [maxretry] [findtime] [bantime]
  jail remove <name>         (your own jails only)
  jail test <name> <file>    dry-run a jail's pattern against a log file
  jail replay [name] [file]  run jails over OLD logs: who would have been banned? (bans nothing)

FLEET (share bans between your own servers; signed, no cloud)
  fleet init                 first node: create the shared key
  fleet key show | set       copy the key to your other nodes (set = hidden paste)
  fleet listen <private-ip> [port]    where to receive (use your VPN/WireGuard address)
  fleet peer add|remove <host[:port]> | peer list    peers are auto-whitelisted
  fleet on | off | status | test       share auto|all (auto = jail/tripwire bans only)

CANARY (a DNS lookup of malware = alarm)
  canary list | hits | refresh
  canary add|remove <domain>  your own tripwire domains
  canary mode alert|quarantine   alert only (default) or also ban the device's MAC for 1h

TRIPWIRE (decoy ports: one connection = banned)
  tripwire add <port> [...]    e.g. 23 2323 3389 5900   (never real service ports)
  strict add <port> [...]     only whitelisted IPs may touch these ports (e.g. 22 3306); anyone else is dropped + banned
  ports                      every listening port: known / NEW / strict
  ports mode alert|strict|off   NEW listening ports: alert only, or also lock them to whitelist/LAN automatically
  ports accept <port> | baseline   mark a port (or everything now) as expected
  ports public add|remove <port>   ports that only alert, never auto-strict (default 80 443)
  hub set URL KEY | sync | status | forget    join your own CrowdSec hub (--ca FILE for https)
  safelist list | add IP | remove IP | update  addresses that are never banned (DNS, CDN, Stripe, hub)
  sshaudit                   check sshd settings and suggest fixes (never edits sshd)
  integrity [check|accept]   alert when SSH keys, sudoers, cron, passwd change
  vpn on | off | status      block spam/scan ports from VPN customers (set vpn_subnet first)
  bots                        turn on every bot defence at once (scan filter + bait ports) and list them
  tripwire preset             add ~20 common scanner-bait ports that are free on this machine
  tripwire remove <port> | list | bantime <1d|perm|auto>

TRUSTED (real users are not banned by jails)
  trusted list               IPs that logged in successfully in the last 14 days
  trusted add|remove <ip>    trusted clear

TELEGRAM ALERTS
  telegram setup             paste the bot token (hidden) + link your chat
  telegram test | status | on | off | forget
  telegram auto | all        alert on automatic bans only (default) / every ban

COUNTRY BLOCKS
  geo add <cc> [<cc>...]     e.g. geo add cn ru
  geo remove <cc> [...]
  geo list
  geo update                 re-download country ranges

DOMAINS (sinkhole, blocks subdomains too)
  domain block <domain>      domain unblock <domain>
  domain allow <domain>      domain unallow <domain>   (allow beats every feed)
  domain import <file>       domain list

FEEDS (standard lists are built in: Spamhaus DROP, Feodo, FireHOL L1,
       StevenBlack hosts, AdAway)
  feed add ip|domain <url>   feed remove ip|domain <url>   feed list

DNS SINKHOLE (127.0.0.1:5353)
  dns build | test | start | stop | restart | check [domain]
  dns top                    top blocked / queried domains + clients

INFO
  why <ip|domain>            every reason it is blocked (or why it is not)
  stats [--watch N] [--json] [--all]    inbound/outbound connections + drop counters
  status | list | export
  menu                       interactive menu
  commands                   this sheet
"""
