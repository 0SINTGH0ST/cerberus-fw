# Cerberus Firewall - ASUS Merlin edition

Skynet (ipset bans + feeds + country blocks) + Diversion (DNS sinkhole) + CrowdSec (scenarios -> decisions -> a bouncer that can also pull from a real CrowdSec LAPI) + IoT firewall, in one script.

One shell script (ipset + iptables). Skynet-style bans and threat feeds, router login jail, Telegram alerts and an IoT firewall.

## Install (nothing is changed until you say yes)
1. Router: Administration > System > enable "JFFS custom scripts and configs", enable SSH, reboot.
2. From your PC:  scp cerberus.sh admin@192.168.50.1:/tmp/cerberus.sh   (use your router IP and SSH port)
3. On the router:
       sh /tmp/cerberus.sh install          (shows exactly what it will do)
       sh /tmp/cerberus.sh install yes
It never touches DNS, DHCP, Wi-Fi or port forwards. Hooks: /jffs/scripts/firewall-start (re-applies after every firewall restart) and services-start (cron).

## Everyday
    cerberus status | update | ban IP [30m|12h|7d|perm] | unban IP|all | whitelist add IP | mac ban MAC
    cerberus telegram setup
    cerberus guard 5      safety net: removes all rules after 5 min unless you run: cerberus confirm
    cerberus panic        remove all Cerberus rules at once (cerberus init brings them back)

## IoT firewall
    cerberus iot discover                      list devices (from DHCP leases)
    cerberus iot add <mac|ip|hostname> cloud   Internet only on ports 53,80,123,443,8883,8443; never to bad IPs; no new connections into your LAN subnets
    cerberus iot add <...> local               no Internet at all (cameras that must not phone home)
    cerberus iot add <...> block               quarantined
    cerberus iot ports 443,8883                change the allowed cloud ports
    cerberus iot newdevices block              any brand-new device is quarantined until:  cerberus iot approve <mac> [cloud|local]
    cerberus iot log                           what was dropped
Limit, honestly: a router can only filter traffic that crosses it. Devices on the same Wi-Fi/LAN subnet talk through the switch and bypass it.
For real isolation put IoT devices on the Guest Network (or a separate VLAN): their traffic to your main LAN then goes through these rules.

## Login jail
Every minute it reads /tmp/syslog.log: 5 failed SSH (dropbear) or web-UI logins from one outside IP = ban 1h, then 1d, 7d, permanent.

Status line counts packets dropped by the bad-IP rules (inbound and outbound). Feeds refresh every 6 hours. Unverified on real hardware: tested with mocked ipset/iptables only, so paste any error.

## Scanners, bots and floods are banned automatically
- Port scans (impossible TCP flags, or 20+ new connections in 10s to ports other than 22/80/443/your port forwards) -> logged -> banned 1 day (scenario `portscan`).
- Decoy ports (21, 23, 135, 139, 445, 1433, 2323, 3306, 3389, 5900, 5060, 8080; any port you forward is skipped) -> touch one = banned 1 day (scenario `bait-port`).
- SYN floods from one IP above 200/s are dropped. Failed SSH/web-UI logins -> escalating ban 1h/1d/7d/permanent.
- Scenarios are a plain file, CrowdSec style:  cerberus scenarios | scenarios add NAME 'regex' 5 300 86400 | scenarios remove NAME

## Strict ports: only your IPs may connect from the Internet
    cerberus strict add 56777 8443     Internet -> these ports: whitelist only; anyone else is dropped and banned (scenario strict-port)
    cerberus strict list | remove 8443
Works for the router's own services AND your port forwards (the rule runs before NAT). Your LAN is never affected.
The SSH address you are connected from right now is whitelisted first. Whitelist your other remote IPs: whitelist add IP.

## Open-port watcher: new listeners and port forwards
    cerberus ports                       router listeners + Internet port forwards (incl. UPnP): known / NEW / strict
    cerberus ports mode strict           NEW TCP listeners / forwards are locked to your whitelist automatically (default: alert)
    cerberus ports accept 8080 | baseline | public add 8443 | check | mode off
Checked every minute. The first run saves the baseline; then every new listening port or port forward sends a
Telegram alert (a new SSH port like 53282 on an ASUS router is a known backdoor sign). Ports in PORTS_PUBLIC
(default 80,443) and UDP only alert. Menu items 22 and 23.
Checked twice a minute; `cerberus ports audit` shows which program owns each port and flags programs running
from writable folders (/tmp, /jffs, /opt), deleted program files and the known ASUS backdoor port 53282.

## UDP and IPv6 strict ports
    cerberus strict udp add 1194 | udp remove 1194 | udp auto on   (auto = new UDP port forwards are locked too)
Every strict port is also dropped for Internet IPv6 traffic. Keep your WireGuard port out of the UDP list.

## LAN admin lock: router SSH and web UI only from your own devices
    cerberus strict lan on              trusts the device you are connected from, then locks SSH + web UI ports to trusted devices
    cerberus strict lan trust <mac|ip|hostname> | untrust X | ports 56777,8443 | list | off
DNS, AiMesh and everything else keep working for every device. `strict lan on` arms the 5-minute guard:
check the web UI from your PC, then `cerberus confirm`. Blocked attempts send a Telegram alert. Menu 24.

## UPnP guard
    cerberus upnp mode approved         only approved devices may open port forwards (others: blocked + alert)
    cerberus upnp approve <mac|ip|hostname> | remove X | status | mode off | mode all
`all` (default) still blocks UPnP for IoT devices. In approved/off mode, forwards that unapproved devices
already opened are removed within a minute. Menu 25.

## Country blocks (Skynet style)
    cerberus geo add cn ru ir      inbound AND outbound (GEO_OUT=0 in the config file for inbound only)
    cerberus geo list | remove cn | update          (refreshed daily; your whitelist, router and LAN are never blocked)

## DNS sinkhole (Diversion style)
    cerberus dns on                 shows exactly what it will change; then:  cerberus dns on yes
    cerberus dns update | block D | allow D | test D | off
Adds one `addn-hosts` line to /jffs/configs/dnsmasq.conf.add and restarts dnsmasq, tests DNS, and UNDOES itself if lookups fail. Your upstream DNS (NextDNS/stubby) is untouched.
`dns force on` redirects every device's DNS to the router and drops DNS-over-TLS; it refuses to run unless `cerberus guard 5` is armed first.

## CrowdSec bouncer
    cerberus lapi set http://YOUR-CROWDSEC:8080 BOUNCER_KEY     (on the CrowdSec machine: cscli bouncers add merlin)
    cerberus lapi sync | status | insecure (accept a self-signed cert) | forget
Streams decisions (bans for IPs and ranges, new and deleted) every minute, like crowdsec-firewall-bouncer. It does not send alerts back to CrowdSec.
`cerberus decisions` lists active bans with origin/scenario, `why IP` explains a block, `audit` checks the router for exposed services.

## Permanent bans, blacklist, your own hub
All automatic bans (jails, scanners, bait ports, hub, CrowdSec) are permanent by default. Set PERMANENT=0 in the config file for timed bans. A manual ban with an explicit time is respected.
    cerberus blacklist add IP|CIDR | remove IP | import FILE|URL | deport FILE|URL | list
    cerberus allow IP        whitelist always wins over every ban source
    cerberus hub set http://HUB:8480 NODE_KEY | sync | status | forget       (alias of `lapi`; works with Cerberus Hub or real CrowdSec)
With a Cerberus Hub the router also REPORTS what its jails catch. Permanent bans can lock out shared/CGNAT addresses: use `unban` or `allow`.

## More protection (v2)
    cerberus safelist [update|list]     DNS resolvers, your hub, Cloudflare + Stripe ranges are never banned
    cerberus integrity [check|accept]   alerts if /jffs scripts/configs, SSH keys or security settings change (checked every 5 min)
    cerberus audit                      now also checks SSH password login, SSH port 22, default admin name, WPS
- Botnet command-and-control feeds are added to your feed list automatically (blocked inbound and outbound).
- 30+ automatic bans in one minute sends a Telegram warning. IPv6 is not covered on Merlin.
