# Cerberus Firewall - Windows edition

PowerShell version of Cerberus. It uses Windows Firewall block rules (groups `Cerberus-feed` and `Cerberus-bans`).
It never touches DNS, adapters or your other firewall rules.

## Install (once, as Administrator)
    powershell -ExecutionPolicy Bypass -File .\cerberus.ps1 install            # preview only
    powershell -ExecutionPolicy Bypass -File .\cerberus.ps1 install -Apply     # really install

Then open a NEW PowerShell window and type `cerberus` (menu) or `cerberus status`, `cerberus ban 1.2.3.4`, ...

## Safe by default
Every command only previews until you add `-Apply`, or run `cerberus mode live`.

## Commands
menu, status, update, ban IP [secs|perm], unban IP|all, list, whitelist add|remove|list|me, import FILE|URL,
deport FILE|URL, watch, install, uninstall yes, disable [minutes], enable, restart, debug, mode live|safe,
settings [set KEY VALUE]

## What it does
- Loads threat-feed IPs/ranges into Windows Firewall (inbound AND outbound), capped at `maxEntries` (default 10000)
  because Windows Firewall gets slow with huge lists.
- Watches failed logons (Security event 4625: RDP, SMB, etc.): 5 failures in 5 minutes = ban, escalating
  1 hour, 1 day, 7 days, permanent. Install turns on Logon failure auditing for this.
- Never bans LAN addresses, this PC's own addresses, your live RDP/SSH peers or your whitelist.

## Tripwire (decoy ports)
`cerberus tripwire add 23 2323 3306 5900` makes Cerberus listen on those ports; anyone who connects is banned
(default 1 day; `tripwire bantime perm`). It opens those ports in Windows Firewall on purpose, so only add ports
you want to use as bait. Real Windows service ports (22, 53, 80, 135, 139, 443, 445, 3389, 5985, 5986) are refused.
It only sees traffic that can reach this PC (a server, a port forward, or your LAN). LAN addresses are logged, not banned.
Hits are logged to `C:\ProgramData\Cerberus\tripwire.log` (`tripwire hits`).

## Not in the Windows edition
DNS sinkhole, DDoS filter, canary, fleet sync, Telegram. Windows Firewall also has no
ipset equivalent, so there is no 40,000-entry list: expect up to about 10,000.

## Remove
    cerberus uninstall yes     (add -Apply or be in live mode)

## New: country blocks, Telegram, trusted users, why, bait files

    cerberus geo add cn ru        block whole countries (own rule group, limit geoMax = 5000 ranges)
    cerberus geo list | remove cn | update
    cerberus telegram setup       paste a BotFather token (hidden), message your bot, done
    cerberus telegram test | on | off | forget
    cerberus trusted list         IPs that logged in successfully (protected from the logon jail for trustDays = 14)
    cerberus trusted add IP | remove IP | clear
    cerberus why 162.243.103.246  shows which ban, feed or country blocks an IP
    cerberus bait add [folder]    creates decoy files (passwords-backup.txt ...) and alerts when opened
    cerberus bait list | hits | remove

Telegram alerts fire on automatic bans, logon brute force, tripwire hits (including LAN ones) and bait file opens (max 10 per minute).
The token is stored in C:\ProgramData\Cerberus\telegram.json, readable only by SYSTEM and Administrators.
Bait files need the Cerberus Watch task running. Menu items 17-21 cover the same features.

## New: ransomware shield, panic/guard, dashboard

    cerberus shield on                  watch Documents, Desktop, Pictures for mass file changes
    cerberus shield add D:\Data | remove | limit 40 | hits | status
    cerberus shield action alert        default: Telegram + log only
    cerberus shield action lockdown     also blocks outbound Internet for 10 min, then releases itself
    cerberus shield release             end a lockdown now
    cerberus panic                      remove ALL Cerberus firewall rules and pause its tasks (cerberus enable restores)
    cerberus guard 5                    dead-man switch: auto-panic in 5 min unless you run: cerberus confirm
    cerberus confirm                    cancel the guard, keep your changes
    cerberus dashboard                  open a local HTML dashboard (refreshed every 5 min by the watch task)

The shield trips on 40 changed files or 15 renamed-extension files within 10s. Big copies or installers inside watched folders can false-alarm; raise it with: shield limit 100.
Lockdown also cuts RDP over the Internet until it auto-releases. Menu items 22-24.

## Web bot jail
The watch task also reads IIS / nginx / Apache logs on this PC (edit the list with: settings set webLogs ...) and bans scanner tools
(sqlmap, nikto, masscan ...), exploit probes (.env, wp-config, boaform ...), 404 scans and request floods. See hits with: cerberus webbots

## Port scanners
The watch task reads the Windows firewall drop log: an outside IP that hits 12 or more different closed ports gets banned (escalating) as 'port-scan'.
Change the number with: settings set scanPorts N.  Caught scans: cerberus portscans.
Also: cerberus tripwire preset  adds ~16 common scanner-bait ports (21, 23, 3306, 5900 ...) that are free on this PC.

## Strict ports
    cerberus strict add 3389 445 5985   only your whitelist, LAN and recently-logged-in (trusted) addresses can reach these ports; anyone else is blocked and banned
    cerberus strict list | remove 3389
Your open RDP/SSH sessions are whitelisted automatically when you add. Try  cerberus guard 5  first for an automatic undo. Menu item 25.

## Port guard (new open ports)
    cerberus ports baseline -Apply     save the ports this PC exposes right now as trusted (do it when everything is normal)
    cerberus ports on -Apply           alert (console, ports.log, Telegram) when a NEW port opens to the network
    cerberus ports block -Apply        also add an inbound Block rule (group Cerberus-ports) for that port and program
    cerberus ports status | list | hits | alert | off
    cerberus ports allow 8000 [C:\path\app.exe] -Apply   trust a new listener
    cerberus ports unblock 8000|all -Apply
Loopback-only listeners and Cerberus's own tripwire ports are ignored; dynamic ports (49152+) are tracked per program. Nothing is killed. panic, disable and uninstall remove the port guard rules too. Menu item 31.
    cerberus ports strict -Apply       new TCP ports open only to your whitelist, LAN and trusted logons (added to strict ports)
    cerberus ports public add 8443 -Apply   ports that only alert, never auto-strict (default 80 443)
    cerberus ports strictudp on -Apply  strict mode also locks new fixed UDP ports (49152+ and public ports only alert)
    cerberus ports audit               every listening program: signer, folder, in the baseline or not (menu 35)
New ports are checked every 5 seconds.

## Strict ports: UDP, IPv6 and trusted-LAN mode
    cerberus strict udp add 1900 -Apply | udp remove 1900
    cerberus strict lan on -Apply      only the LAN devices you trust (plus this PC, whitelist, trusted logons) may reach strict ports
    cerberus strict lan trust 192.168.50.20 -Apply | untrust IP | off
Strict ports also block Internet IPv6 (2000::/3) except your own network's /64 and open IPv6 RDP/SSH sessions;
LAN link-local and fd00:: addresses stay allowed (so 'trusted LAN only' applies to IPv4). Trusted mode always keeps
Tailscale (100.64.0.0/10); trust your router's VPN subnet yourself if you come in over it.
`strict lan on` arms the 5-minute safety guard: if you lose access, everything is undone by itself; otherwise run  cerberus confirm.

## Outbound guard: new programs talking to the Internet
    cerberus outguard on -Apply        learn your normal programs for 60 min (open the apps you use), then report new ones
    cerberus outguard block -Apply     also cut off NEW programs that are not signed (blocks are kept across panic / disable)
    cerberus outguard list | status | hits | alert | off
    cerberus outguard allow "C:\path\app.exe" -Apply | unblock "C:\path\app.exe"|all -Apply
Checked every 10 s. Each alert shows the program, where it connects, its signer and any risk (no signature,
Temp/Downloads folder, AppData). Signed programs (and Microsoft Store apps) are only reported, never blocked.
Updates do not count as new programs (version numbers in the path are ignored). Menu 34.

## DNS blocker (hosts file)
    cerberus dns on -Apply             download ad/tracker/malware/phishing lists and block them for the whole PC
    cerberus dns status | update | test example.com | lists
    cerberus dns block bad.example -Apply | unblock | allow good.example | unallow
    cerberus dns off -Apply            take the block out again
Written into the Windows hosts file between two marked lines; your own entries are never changed and the original
file is backed up once (ProgramData\Cerberus\dns\hosts.original) and the previous version before every change
(etc\hosts.cerberus-prev). Up to 80,000 domains, one per line, rewritten only when the list really changed. Refreshed by the update task about once a day.
Windows Update, Defender and Microsoft sign-in domains are never blocked. Browsers with "secure DNS" (DNS over
HTTPS) can skip the hosts file: turn that off or point it at your router. panic, disable and uninstall remove it. Menu 32.

## Flood filter
    cerberus flood status | hits | on | off | block | alert -Apply
    cerberus flood set conn 150 | syn 40 | total 500 -Apply
On by default in alert mode (Telegram + flood.log); `flood block -Apply` bans automatically. Every 10 s the watch task counts inbound TCP connections per remote IP to your listening
ports: more than `conn` open or `syn` half-open connections = reported (block mode: banned as 'flood'). `total` half-open connections in
all = Telegram alert (SYN flood). LAN, whitelist, trusted logons and the never-ban list are never banned. Menu 33.

## Permanent bans, blacklist, your own hub
Automatic bans (logon brute force, bait, web/scan jails, hub) are permanent. Set "permanentBans": false in config.json for timed bans. A manual ban with a time is respected.
    .\cerberus.ps1 blacklist add 1.2.3.4 | remove 1.2.3.4 | import FILE|URL | deport FILE|URL | list
    .\cerberus.ps1 hub set http://HUB:8480 NODE_KEY | sync | status | forget
The hub is pulled every 30 s and your bans are reported to it. Whitelist always wins. Use WireGuard or HTTPS to the hub. Not tested on real Windows (no PowerShell in my sandbox): run without -Apply first.

## More protection (v2)
- Never-ban list: `safelist list|add|remove|update`. DNS resolvers, your gateway/resolvers, the hub, Cloudflare and Stripe ranges can never be banned (permanent bans make a wrong ban expensive).
- IPv6: bans, feeds and the allow list now have IPv6 twins (cf_*6 sets, ip6tables). DDoS/strict-port/geo rules are still IPv4 only.
- C2 feeds: botnet command-and-control IPs (abuse.ch Feodo Tracker; SSLBL is deprecated and was removed) are blocked inbound and outbound (`c2_feeds` in config).
- `sshaudit`: reads sshd_config and suggests fixes (password logins, root login, port, MaxAuthTries). Never edits sshd.
- `integrity [check|accept]`: watches authorized_keys, sshd_config, sudoers, passwd/shadow, cron, systemd units; the daemon checks every 5 minutes and alerts on Telegram.
- `vpn on|off` (Linux, set `vpn_subnet` first): drops SMTP/telnet/SMB/RDP/VNC and SYN floods from VPN customers, and the vpn-abuse jail bans repeat offenders. Protects your IP reputation.
- Burst alert: Telegram warning when `burst_limit` (50) bans happen in a minute.
Windows specifics: `safelist [list|update]`, `integrity [check|accept]` (admins group, autoruns, scheduled tasks, startup folder, hosts, RDP flag, DNS servers; checked every 5 minutes), `audit` (RDP/NLA, SMB1, Defender, firewall profiles, Guest, auto-logon, default Administrator). IPv6, `sshaudit` and `vpn` are Linux only.
