# Cerberus Firewall (`cerberus-fw`)

A three-headed firewall for Linux servers, in one small Python package with no dependencies.

| Head | Inspired by | What it does |
|------|-------------|--------------|
| **IP / MAC bans** | Skynet | ipset + iptables. Threat-feed blocklists, manual bans, permanent bans, MAC bans |
| **DNS sinkhole** | Diversion | dnsmasq blocklists resolve malware/ad/tracker domains to `0.0.0.0` |
| **Country blocks** | Skynet | `geo add cn ru` blocks whole countries via ipset |
| **Log engine** | CrowdSec | Tails logs, detects attacks with leaky-bucket scenarios, auto-bans with escalation |

Repeat offenders escalate: **1h → 24h → 7d → permanent**. Bans are saved to disk and restored on boot.

## Safety first

Firewalls can lock you out. Cerberus is built to make that hard:

- **Dry-run by default.** Nothing changes unless you pass `--apply`.
- **Allowlist wins.** Private ranges, loopback, your allowlist, and every IP with a live SSH session at `init` time are never banned.
- **Rollback timer.** `init --rollback 300` removes the rules after 5 minutes unless you run `confirm`.
- **DNS never touches your resolver.** The sinkhole listens on `127.0.0.1:5353` only. It does not edit `/etc/resolv.conf` or bind port 53.
- **Gateway MAC protection.** It refuses to ban your default gateway's MAC.

Try it on a throwaway VPS before a production server.

## Install

```bash
git clone https://github.com/OSINTGH0ST/cerberus-fw && cd cerberus-fw
sudo ./install.sh          # copies files, creates config, enables nothing
```

Requires: Linux, Python 3.8+, `ipset`, `iptables`, `dnsmasq` (for the DNS head), `iproute2`.

On Ubuntu/Debian, `apt install dnsmasq` also enables a system `dnsmasq` service on port 53.
Cerberus runs its own instance, so disable the system one: `sudo systemctl disable --now dnsmasq`.

Tested on WSL2 Ubuntu 24.04 (ipset bans, feeds, DNS sinkhole).

## Quick start

```bash
# 1. Allowlist yourself
echo "YOUR.HOME.IP" | sudo tee -a /etc/cerberus-fw/allow_ips.txt

# 2. Preview, then apply, with a 5-minute safety net
sudo cerberus-fw init
sudo cerberus-fw --apply init --rollback 300
# ...open a NEW ssh session to confirm you still have access, then:
sudo cerberus-fw --apply confirm

# 3. Load threat feeds + build the DNS blocklist
sudo cerberus-fw --apply update

# 4. Start the log engine
sudo systemctl enable --now cerberus-fw.service
sudo systemctl enable --now cerberus-fw-update.timer
```

## Commands

Run `cerberus-fw commands` for the full cheat sheet, or `cerberus-fw menu` for an interactive menu.

```bash
# blacklist (IPs, CIDRs and MACs; MACs are auto-detected; default is permanent)
cerberus-fw [--apply] blacklist add 45.9.9.9
cerberus-fw [--apply] blacklist add 45.9.9.0/24 3600     # 1 hour
cerberus-fw [--apply] blacklist add aa:bb:cc:dd:ee:ff    # MAC (same LAN only)
cerberus-fw [--apply] blacklist remove 45.9.9.9
cerberus-fw blacklist list

# whitelist (never banned, wins over every block list, including countries)
cerberus-fw [--apply] whitelist add 198.51.100.7
cerberus-fw [--apply] whitelist remove 198.51.100.7
cerberus-fw whitelist list

# country blocks (2-letter codes)
cerberus-fw [--apply] geo add cn ru
cerberus-fw [--apply] geo remove ru
cerberus-fw geo list
cerberus-fw [--apply] geo update

# update everything (IP feeds + DNS blocklist + country ranges)
cerberus-fw [--apply] update

cerberus-fw stats [--watch 2] [--json] [--all]   # inbound/outbound conns, top peers, blocked counters
cerberus-fw status | list | export               # export = permanent IP bans, one per line
cerberus-fw dns build|test|start|stop|check
```

`ban`, `unban` and `allow` still work as shortcuts.

### Country blocks: read this first

- Ranges come from public RIR-derived lists (ipverse, with ipdeny as a fallback). Country data is never 100% accurate,
  and VPN/CDN users can appear to come from anywhere.
- Whitelisted IPs and your live SSH sessions are exempt, but **do not block your own country** unless you have
  whitelisted yourself. Test with `--rollback` first.
- Blocking is IPv4 only in v0.1.

### MAC bans: what they can and cannot do

A server only sees a client's real MAC when the client is on the **same Layer-2 network** (LAN/VLAN).
For internet traffic the source MAC is your upstream router. Banning it would cut off everyone, so
Cerberus refuses to ban the default gateway's MAC. Use MAC bans on LANs, gateways, and hosting VLANs.

### Using the DNS head

```bash
sudo cerberus-fw dns build && sudo cerberus-fw dns test
sudo cerberus-fw --apply dns start
cerberus-fw dns check doubleclick.net     # expect 0.0.0.0
cerberus-fw dns check github.com          # expect a real IP
```

Once it works, point clients or your local resolver at `127.0.0.1:5353` yourself.
Cerberus deliberately does not do that for you.

## Configuration

`/etc/cerberus-fw/config.json` overrides any key from [`cerberus_fw/config.py`](cerberus_fw/config.py):
feeds (`ip_feeds`, `domain_feeds`), escalation ladder, upstream DNS, and log scenarios.
A feed that fails to download is skipped with a `feed failed` message; it never aborts an update. A scenario is a regex with a named `ip` group,
a threshold, and a window:

```json
{
  "log_scenarios": [
    {"name": "ssh-bruteforce", "log": "/var/log/auth.log",
     "regex": "Failed password.*?(?P<ip>(?:\\d{1,3}\\.){3}\\d{1,3})",
     "threshold": 5, "window": 300}
  ]
}
```

## Limitations (v0.1)

- IPv4 only. IPv6 is next.
- iptables backend only. nftables is planned.
- Single host. Fleet sync (sharing bans across servers) is planned.

## License

MIT. See [LICENSE](LICENSE). Security issues: see [SECURITY.md](SECURITY.md).

## Domains, feeds and import

Standard lists are on by default (Spamhaus DROP, Feodo, FireHOL Level 1, StevenBlack hosts, AdAway).

```
cerberus-fw --apply domain block ads.example.com     # also blocks subdomains
cerberus-fw --apply domain allow good.example.com    # allowlist beats every feed
cerberus-fw --apply feed add domain <url>            # your own lists
cerberus-fw --apply feed add ip <url>
cerberus-fw --apply update                           # download everything
cerberus-fw --apply blacklist import ips.txt         # bulk ban
cerberus-fw dns top                                  # top blocked / queried / clients
```

## Platforms

- **Ubuntu / Debian servers** (primary): `apt install ipset iptables`. Works with ufw/firewalld side by side
  (Cerberus has its own chain, `CERBERUS`, at the top of INPUT). SSH jails fall back to journald when the box
  has no `/var/log/auth.log` (common on cloud images).
- **Other Linux** with iptables + ipset: same, log paths for RHEL-style systems are included.
- **ASUSWRT-Merlin routers** (via Entware `python3`, `ipset`, `iptables`): a Dropbear SSH jail reads
  `/tmp/syslog.log`. There is no systemd on Merlin, so start Cerberus from `/jffs/scripts/services-start`
  and refresh with `cru`. *Not yet tested on a router.*

## Jails (fail2ban-style)

Built in: ssh-bruteforce, ssh-preauth, dropbear-ssh, nginx-http-auth, nginx-limit-req, apache-auth,
wordpress-brute, http-scan-404, http-bad-paths, http-401-flood, mysql-auth, postfix-sasl, dovecot-auth, vsftpd.
`jail list` shows which ones have a log on this machine. Repeat offenders escalate 1h, 1d, 7d, then permanent
(`jail set <name> bantime perm` makes the first ban permanent).

## What no other firewall here does

- **Fleet sync** (`fleet`): bans spread across your own servers, HMAC-signed with a shared key, no cloud and no
  account. Peers are auto-whitelisted. Traffic is signed, not encrypted: run it over WireGuard/a private network.
  Anyone holding the key can ban IPs on every node, so treat it like an SSH key.
- **Trusted users**: an IP that logged in successfully in the last 14 days is not banned by jails
  (CGNAT/VPN customers share IPs). `trusted list`. Disable with `"trust_days": 0`.
- **Tripwire ports** (`tripwire add 23 2323 3389`): decoy listeners; one connection = ban.
- **Canary** (`canary`): a DNS lookup of a malware domain raises an alert (and optionally quarantines the
  device by MAC). On a plain server the "device" is a process on the box itself.
- **`why <ip|domain>`**: every reason something is blocked, with log evidence.
- **`jail replay`**: run all jails over your old logs and see who *would* have been banned. Bans nothing.
- **`whitelist me` / `whitelist self`**: like fail2ban's ignoreip, but it finds your SSH IP for you.

## Install the short command

```
sudo ./install.sh          # installs `cerberus-fw` and `cerberus` (no pip needed)
cerberus-fw                # opens the menu
cerberus-fw whitelist me
cerberus-fw stats
cerberus-fw mode live      # commands act immediately, like Skynet (use --dry-run to preview)
```

Typed as a normal user, the command re-runs itself under `sudo` for you. In the default *safe* mode,
commands only preview until you add `--apply`.


## Skynet-style menu
Type `cerberus-fw` for a green dashboard (IPs / ranges banned with +change since the last update,
inbound / outbound connections blocked) and the numbered menu:
`[1]` Unban `[2]` Ban `[3]` Malware Blacklist `[4]` Whitelist `[5]` Import IP List `[6]` Deport IP List
`[7]` Save `[8]` Restart `[9]` Temporarily Disable `[10]` Update `[11]` Settings `[12]` Debug `[13]` Stats
`[14]` Install `[15]` Uninstall, then Cerberus extras `[16]`-`[29]`: country blocks, DNS sinkhole, domains,
feeds, auto-update, autostart, jails, Telegram, why, tripwire, canary, fleet, trusted users, status.

Default feeds load roughly 44k IPs and 6.5k ranges. Country blocks add ranges
(`geo preset skynet` brings the total to roughly 20k+). Outbound blocking is on by default
(`outbound off` to disable).

## DDoS filter
`cerberus-fw ddos` limits floods per source IP: new TCP connections per second, open connections, UDP packets
and pings. It starts in **log** mode (counts what it would drop, drops nothing); `ddos block` turns on dropping and a
1-hour ban of flood sources, and sends a Telegram alert when a flood starts and ends. Limits are generous because VPN
nodes put many users behind one IP; whitelisted IPs and the WireGuard port are exempt. It stops floods a server can absorb.
It cannot stop a flood that fills your network link: that needs your host's DDoS protection or a CDN.

## Bot catchers
Jails http-bad-bots, http-exploit-probes, http-garbage and http-flood ban scanner tools, exploit probes, garbage requests and floods seen in nginx/Apache access logs.
See [`windows/`](../windows/) (PowerShell, Windows Firewall).

## Port scanners
- Run `cerberus ddos block`: packets with impossible TCP flags (nmap NULL/XMAS/FIN/Maimon scans) are dropped and the sender banned for 1 day (jail portscan-flags). macOS drops them in pf.
- Run `cerberus tripwire preset`: opens ~20 free scanner-bait ports (21, 23, 3306, 5900 ...). Any connection = ban.
## One command for all bot defences
    sudo cerberus bots --apply     scan filter on, scanner-bait ports added, lists every defence
    sudo cerberus restart          bait ports start listening
Port-scan detector (Linux): more than 40 new connections in 10s to ports other than 22/80/443 = banned for a day. Add your busy service ports with: ddos set exempt_tcp 22,80,443,8443
## Strict ports: only your IPs may touch them
    sudo cerberus strict add 22 3306 --apply      whitelists your open SSH sessions first, then drops + bans everyone else on those ports
    sudo cerberus strict list | remove 3306
Whitelist your other admin IPs BEFORE adding a port (whitelist add IP). LAN ranges and established sessions keep working. Linux bans via jail strict-port; macOS drops only.
The SSH sessions that are open right now are whitelisted first, including a custom SSH port (e.g. 56777).
## Open-port watcher: new listening ports
    sudo cerberus ports                       every listening port: known / NEW / strict (loopback-only ports are ignored)
    sudo cerberus ports mode strict --apply   NEW TCP ports are locked to your whitelist/LAN automatically (default: alert)
    sudo cerberus ports accept 8080 | baseline | public add 8443 | mode off
The daemon checks every 30 s. The first run saves what is listening as the baseline; after that every new listener
(a bind shell, a miner, a forgotten dev server) sends a Telegram alert. In strict mode it is also put under strict
ports, so only your whitelist and LAN can reach it. Ports in `public` (default 80 443) and UDP ports only alert.

## Permanent bans + your own CrowdSec (Cerberus Hub)
Automatic bans are permanent (config permanent_bans: false for timed). Whitelist always wins; `blacklist`/`whitelist` commands exist as before.
    cerberus hub set http://HUB:8480 NODE_KEY | sync | status | forget
Hub server lives in [`hub/`](../hub/). Use WireGuard/HTTPS.
## More protection (v2)
- Never-ban list: `safelist list|add|remove|update`. DNS resolvers, your gateway/resolvers, the hub, Cloudflare and Stripe ranges can never be banned (permanent bans make a wrong ban expensive).
- IPv6: bans, feeds and the allow list now have IPv6 twins (cf_*6 sets, ip6tables). DDoS/strict-port/geo rules are still IPv4 only.
- C2 feeds: botnet command-and-control IPs (abuse.ch SSLBL, C2-Tracker) are blocked inbound and outbound (`c2_feeds` in config).
- `sshaudit`: reads sshd_config and suggests fixes (password logins, root login, port, MaxAuthTries). Never edits sshd.
- `integrity [check|accept]`: watches authorized_keys, sshd_config, sudoers, passwd/shadow, cron, systemd units; the daemon checks every 5 minutes and alerts on Telegram.
- `vpn on|off` (Linux, set `vpn_subnet` first): drops SMTP/telnet/SMB/RDP/VNC and SYN floods from VPN customers, and the vpn-abuse jail bans repeat offenders. Protects your IP reputation.
- Burst alert: Telegram warning when `burst_limit` (50) bans happen in a minute.
