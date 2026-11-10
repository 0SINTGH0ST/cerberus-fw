# Cerberus Hub - your own CrowdSec

A small self-hosted decision server speaking the CrowdSec LAPI stream protocol. Nodes report attackers; when N distinct nodes report the same IP (default 1) it becomes a PERMANENT ban that every node pulls. Whitelist always wins. Python 3 stdlib only.

    python3 hub.py key add vps1            # node key (reports + pulls)
    python3 hub.py key add router --bouncer  # pull-only key (Merlin / real bouncers)
    python3 hub.py serve --bind 10.0.0.1 --port 8480
    python3 hub.py consensus 2             # require 2 distinct reporters
    python3 hub.py ban 1.2.3.4 | unban 1.2.3.4 | list | stats
    python3 hub.py whitelist add 203.0.113.9 | blacklist add 198.51.100.0/24 | import FILE

Nodes:  `cerberus hub set http://HUB:8480 KEY` (Linux/Mac/Windows/Merlin).
Run it over WireGuard or behind HTTPS: keys travel in a header. DB: /var/lib/cerberus-hub/hub.json (override CERBERUS_HUB_DB). Only public IPv4 and CIDR /8 or longer are accepted.
Systemd: ExecStart=/usr/bin/python3 /opt/cerberus-hub/hub.py serve --bind 10.0.0.1 --port 8480

## Hardening (v2)
    python3 hub.py cert HUB_IP_OR_NAME                         self-signed HTTPS cert (openssl); then
    python3 hub.py serve --bind 0.0.0.0 --port 8480 --cert server.crt --key server.key [--client-ca ca.pem]   (--client-ca = mutual TLS)
    cerberus hub set https://HUB:8480 KEY --ca /etc/cerberus-fw/hub-ca.crt [--cert node.crt --clientkey node.key]
- Rate limits: 120 reports/min and 60 reads/min per key; one node may report at most 500 NEW IPs per hour (a stolen node key cannot flood the list); 10 wrong keys from one address locks it out for 5 minutes.
- Never banned by the hub, whatever a node says: 1.1.1.1, 8.8.8.8, 9.9.9.9, OpenDNS, private ranges, your whitelist. IPv4 and IPv6 (/32 or longer) are accepted.
- Audit log (JSON lines next to the DB, or CERBERUS_HUB_AUDIT): every report and result, every failed key, key changes. View: `python3 hub.py audit -n 50`.
- Dashboard: `python3 hub.py key add me --dashboard`, then open https://HUB:8480/dashboard (user name anything, password = that key). Shows bans, nodes (reports, bans caused, last seen), top scenarios, latest bans. A dashboard key can open nothing else.
- Review list: `python3 hub.py stale --days 90 [--remove]` lists permanent bans that no node has re-reported for N days (your own manual bans are never listed). Caveat: once a node has the ban it blocks the address before its jails can see it, so "stale" means "old and quiet", not "safe to remove". Review before removing.
- Alerts: `python3 hub.py telegram set BOT_TOKEN CHAT_ID` -> a message for each consensus ban (max 5/min) and a warning when 20+ bans arrive in a minute.
