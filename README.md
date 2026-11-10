# Cerberus Firewall

Open-source, Skynet-style firewall for servers, routers and desktops. Three heads in one tool:
IP and MAC bans (ipset / pf / Windows Firewall), DNS sinkhole, and CrowdSec-style log auto-bans
with jails. Nodes can share bans through a self-hosted hub.

Part of the OSINTGH0ST toolkit. Licensed AGPL-3.0-or-later.

## Editions

| Edition | Folder | Backend | Docs |
|---|---|---|---|
| Linux / Ubuntu servers | repo root (`cerberus_fw/`) | ipset + iptables, systemd | [docs/linux.md](docs/linux.md) |
| macOS | repo root (same package) | pf, launchd | [docs/macos.md](docs/macos.md) |
| Windows | [windows/](windows/) | PowerShell + Windows Firewall | [windows/README.md](windows/README.md) |
| ASUS Merlin routers | [merlin/](merlin/) | one shell script, ipset + iptables | [merlin/README.md](merlin/README.md) |
| Hub (self-hosted ban sharing) | [hub/](hub/) | Python, CrowdSec-compatible API | [hub/README.md](hub/README.md) |

## Features

- Permanent automatic bans, plus whitelist and blacklist on every edition; the whitelist always wins
- Threat feeds, country blocks, botnet C2 feeds (inbound and outbound)
- Log-based jails for SSH, nginx and other services; DDoS filter (Linux)
- Telegram alerts, burst alerts, never-ban safelist (DNS resolvers, CDNs, your own nodes)
- Integrity watch (SSH keys, cron, sudoers, startup items) and a security audit
- `guard` safety net that reverts changes if you lose access

## Quick start (Linux)

```bash
git clone <this repo>
cd cerberus-fw
sudo ./install.sh        # copies files only; changes no rules
cerberus-fw              # menu
cerberus-fw commands     # cheat sheet
```

Always preview before applying, and keep a second SSH session open the first time.

## Status and honesty

- Linux, Windows and Merlin are used on the author's own hardware. macOS is less tested.
- The Linux/macOS test suite lives in `tests/` (`python3 -m unittest discover -s tests`). One test
  writes to the real `/etc/cerberus-fw`, so run the suite as root or in a container for now.
- Permanent auto-bans can lock out shared or mobile (CGNAT) IPs. Use `unban` / `allow`, or turn
  permanent bans off in the config.
- Hub keys travel in a header: run the hub over WireGuard or HTTPS.
- A firewall is a sharp tool. Test in preview mode first. No warranty, see the license.

## Security

See [SECURITY.md](SECURITY.md) to report vulnerabilities privately.

## License

GNU Affero General Public License v3.0 or later. If you run a modified version as a network
service, you must offer its source to the users of that service.
