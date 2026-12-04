# Cerberus Firewall - macOS edition

Skynet-style firewall on pf. Type `cerberus-fw` for the menu.

## Install and use
Cerberus runs on macOS with a `pf` backend (same commands, same menu). Needs Python 3 (`xcode-select --install`).

    sudo ./install.sh          # installs the cerberus-fw command; changes nothing else
    sudo cerberus-fw init      # PREVIEW: shows the exact lines it would add to /etc/pf.conf
    sudo cerberus-fw --apply init

- Everything lives in the pf anchor `cerberus`. `/etc/pf.conf` gets one marked block (backed up once to
  `/etc/pf.conf.cerberus-backup`); `teardown` removes exactly that block.
- pf tables hold the full feed list (tens of thousands of entries) with no slowdown.
- Autostart and auto-update use launchd. SSH brute-force detection reads the macOS unified log.
- Bans expire through the daemon (pf has no per-entry timeouts).
- Not on macOS yet: MAC bans, the DDoS filter, canary quarantine-by-MAC. A macOS update can replace
  `/etc/pf.conf`; the boot service re-adds the block on the next start.
- Not tested on a real Mac yet: start with the preview, then `--apply`, and report anything odd.

## Commands
Run `cerberus-fw commands`. Linux-only items (DDoS filter, MAC bans) do not apply here.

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
## Open-port watcher: new listening ports
    sudo cerberus ports                       every listening port: known / NEW / strict (uses lsof)
    sudo cerberus ports mode strict --apply   NEW TCP ports are locked to your whitelist/LAN automatically (default: alert)
    sudo cerberus ports accept 8080 | baseline | public add 8443 | mode off
Fixed in 0.2: the pf port-scan rule and the block rule were glued into one line, so pf rejected the anchor.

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
macOS: IPv6 sets, vpn on/off and ssh iptables rules are Linux only; safelist, C2 feeds, integrity, sshaudit, burst alerts and hub TLS work.
