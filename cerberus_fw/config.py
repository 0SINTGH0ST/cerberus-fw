"""Configuration loading. JSON only, so there are no third-party dependencies."""
import copy
import json
import pathlib

CONFIG_PATH = "/etc/cerberus-fw/config.json"

WEB_ACCESS = ["/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log", "/var/log/httpd/*access_log",
              "/opt/homebrew/var/log/nginx/access.log", "/usr/local/var/log/nginx/access.log", "/var/log/apache2/access_log"]

# Scanner / attack-tool user agents and exploit probes (shared by the web bot jails).
BAD_AGENTS = ("sqlmap|nikto|masscan|zgrab|nmap|nuclei|gobuster|dirbuster|wpscan|acunetix|havij|netsparker|"
              "libwww-perl|ffuf|hydra|jaeles|commix|metasploit|censys|python-urllib|fuzz faster|l9explore|l9tcpid")
EXPLOIT_PATHS = (r"boaform|HNAP1|actuator/|vendor/phpunit|jndi:|\$\{jndi|solr/admin|/\.aws|/\.ssh|"
                 r"wp-admin/setup-config|/cgi-bin/\.%2e|/\.DS_Store|/server-status|/console/login|/manager/html|"
                 r"/owa/auth|/autodiscover/autodiscover|/ecp/|/remote/login|/\.vscode|/config\.json")

DEFAULT = {
    "state_file": "/var/lib/cerberus-fw/state.json",
    "allow_file": "/etc/cerberus-fw/allow_ips.txt",
    "domain_allow_file": "/etc/cerberus-fw/allow_domains.txt",
    "domain_block_file": "/etc/cerberus-fw/block_domains.txt",
    "telegram_file": "/etc/cerberus-fw/telegram.json",
    # An IP that logged in successfully in the last N days is not banned by jails (0 = off).
    "trust_days": 14,
    "trust_scenarios": [
        {"name": "ssh-login", "log": ["/var/log/auth.log", "/var/log/secure", "journal:ssh", "journal:sshd"],
         "regex": r"Accepted (?:publickey|password|keyboard-interactive/pam|hostbased) for \S+ from (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})"},
        {"name": "dropbear-login", "log": ["/tmp/syslog.log", "/var/log/messages", "/var/log/syslog"],
         "regex": r"dropbear\[\d+\]: (?:Password|Pubkey) auth succeeded for .*? from (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})"},
    ],
    # Malware-specific domain lists. A DNS lookup of one of these raises a canary alert.
    "canary_feeds": [
        "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt",
        "https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt",
    ],
    "canary_quarantine_secs": 3600,
    "fleet_file": "/etc/cerberus-fw/fleet.json",
    "fleet_key_file": "/etc/cerberus-fw/fleet.key",
    # Every automatic ban (jails, tripwire, scans, hub, fleet) is permanent until you unban it. false = use `escalation` / jail bantimes.
    "permanent_bans": True,
    "hub_file": "/etc/cerberus-fw/hub.json",
    # Botnet command-and-control IPs. Outbound blocking is on, so a compromised box cannot phone home.
    "c2_feeds": [
        "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
        "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/all.txt",
    ],
    # Never banned (DNS resolvers, your gateway, hub are always safe). Cloudflare/Stripe ranges are fetched on update.
    "safe_ranges": [],
    "vpn_subnet": None,        # e.g. "10.8.0.0/24": your VPN client range, for `vpn on`
    "integrity": True,         # alert when SSH keys, sudoers, cron, passwd etc change
    "burst_limit": 50,         # alert when this many bans happen inside one minute
    "safe_file": "/var/lib/cerberus-fw/safe.txt",
    "outbound": True,        # also drop OUTBOUND connections to banned/feed IPs (Skynet does both ways)
    "snapshot_file": "/var/lib/cerberus-fw/sets.save",
    "dns_dir": "/etc/cerberus-fw/dns",
    "dns_pid_file": "/run/cerberus-fw-dns.pid",
    "dns_port": 5353,
    "dns_upstreams": ["9.9.9.9", "1.1.1.1"],
    # Seconds for 1st, 2nd, 3rd... offense. null = permanent.
    "escalation": [3600, 86400, 604800, None],
    "ip_feeds": [
        "https://www.spamhaus.org/drop/drop.txt",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level3.netset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/blocklist_de.ipset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/ciarmy.ipset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/greensnow.ipset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/bruteforceblocker.ipset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/dshield.netset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/spamhaus_edrop.netset",
    ],
    "domain_feeds": [
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt",
    ],
    # {cc} = lowercase 2-letter country code. Tried in order until one returns ranges.
    "geo_urls": [
        "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/{cc}/ipv4-aggregated.txt",
        "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone",
    ],
    # Built-in jails (fail2ban-style). `log` may be a path, a glob, or a list of either; every
    # match is watched. A jail whose logs don't exist on this machine simply stays idle.
    "log_scenarios": [
        # VPN customers scanning/spamming through your node (rules from `vpn on`; idle otherwise)
        {"name": "vpn-abuse", "log": ["/var/log/kern.log", "/var/log/messages", "journal:kernel"],
         "regex": r"CERBERUS-VPN-ABUSE .*?SRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3})", "threshold": 5, "window": 300, "bantime": 86400},
        # fed by the DDoS filter (block mode only; in log mode no such lines exist). 1h ban: flood sources may be spoofed.
        {"name": "ddos-flood", "log": ["/var/log/kern.log", "/var/log/messages", "journal:kernel"],
         "regex": r"CERBERUS-DDOS-BLOCK .*?SRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})",
         "threshold": 3, "window": 60, "bantime": 3600},
        # nmap-style scans: packets with impossible TCP flags (fed by the DDoS filter in block mode)
        {"name": "portscan-flags", "log": ["/var/log/kern.log", "/var/log/messages", "journal:kernel"],
         "regex": r"CERBERUS-SCAN-BLOCK .*?SRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})",
         "threshold": 2, "window": 60, "bantime": 86400},
        # a non-whitelisted address touched a strict port (fed by `strict add`)
        {"name": "strict-port", "log": ["/var/log/kern.log", "/var/log/messages", "journal:kernel"],
         "regex": r"CERBERUS-STRICT .*?SRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})",
         "threshold": 1, "window": 60},
        {"name": "ssh-bruteforce", "log": ["/var/log/auth.log", "/var/log/secure", "journal:ssh", "journal:sshd", "macos:sshd"],
         "regex": r"(?:Failed password|Invalid user|authentication failure).*?(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})",
         "threshold": 5, "window": 300},
        {"name": "ssh-preauth", "log": ["/var/log/auth.log", "/var/log/secure", "journal:ssh", "journal:sshd", "macos:sshd"],
         "regex": r"(?:Connection closed by|Connection reset by|Did not receive identification string from)(?: invalid user \S+| authenticating user \S+)? (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}).*?(?:\[preauth\])?$",
         "threshold": 10, "window": 60},
        # ASUSWRT-Merlin routers log Dropbear SSH to the syslog (/tmp/syslog.log)
        {"name": "dropbear-ssh", "log": ["/tmp/syslog.log", "/var/log/messages", "/var/log/syslog"],
         "regex": r"dropbear\[\d+\]: (?:Bad password attempt for .*? from |Login attempt for nonexistent user from |Exit before auth from <)(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})",
         "threshold": 5, "window": 300},
        {"name": "nginx-http-auth", "log": ["/var/log/nginx/*error*.log"],
         "regex": r'user "[^"]*"(?: was not found in "[^"]*"|: password mismatch), client: (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})',
         "threshold": 5, "window": 300},
        {"name": "nginx-limit-req", "log": ["/var/log/nginx/*error*.log"],
         "regex": r"limiting (?:requests|connections).*?client: (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})",
         "threshold": 10, "window": 60},
        {"name": "apache-auth", "log": ["/var/log/apache2/*error*.log", "/var/log/httpd/*error_log"],
         "regex": r"\[client (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})(?::\d+)?\].*?\b(?:AH01617|AH01618)\b",
         "threshold": 5, "window": 300},
        {"name": "wordpress-brute", "log": WEB_ACCESS,
         "regex": r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) .*?"POST /(?:wp-login\.php|xmlrpc\.php)',
         "threshold": 6, "window": 60},
        {"name": "http-scan-404", "log": WEB_ACCESS,
         "regex": r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) .*?" 404 ',
         "threshold": 15, "window": 60},
        {"name": "http-bad-paths", "log": WEB_ACCESS,
         "regex": r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) .*?"(?:GET|POST|HEAD) [^"]*(?:\.env|wp-config|phpmyadmin|\.git/|/etc/passwd|\.\./\.\.|cgi-bin/\.%2e)',
         "threshold": 2, "window": 600},
        {"name": "http-401-flood", "log": WEB_ACCESS,
         "regex": r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) .*?" 401 ',
         "threshold": 10, "window": 60},
        # --- bot catchers: scanner user agents, exploit probes, TLS/garbage probes and request floods ---
        {"name": "http-bad-bots", "log": WEB_ACCESS,
         "regex": r'(?i)^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) .*?"[^"]*(?:' + BAD_AGENTS + r')[^"]*"\s*$',
         "threshold": 1, "window": 60},
        {"name": "http-exploit-probes", "log": WEB_ACCESS,
         "regex": r'(?i)^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) .*?"(?:GET|POST|HEAD|PUT) [^"]*(?:' + EXPLOIT_PATHS + r')',
         "threshold": 2, "window": 600},
        {"name": "http-garbage", "log": WEB_ACCESS,
         "regex": r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) .*?"(?:\\x[0-9A-Fa-f]{2}|CONNECT |PROPFIND |SSH-|MGLNDD|\\x16)',
         "threshold": 2, "window": 300},
        {"name": "http-flood", "log": WEB_ACCESS,
         "regex": r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}) ',
         "threshold": 400, "window": 60},
        {"name": "mysql-auth", "log": ["/var/log/mysql/error.log", "/var/log/mariadb/mariadb.log", "journal:mysql", "journal:mariadb"],
         "regex": r"Access denied for user '[^']*'@'(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})'",
         "threshold": 5, "window": 300},
        {"name": "postfix-sasl", "log": ["/var/log/mail.log", "/var/log/maillog", "journal:postfix"],
         "regex": r"warning: [^\[]*\[(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})\]: SASL .*authentication failed",
         "threshold": 4, "window": 600},
        {"name": "dovecot-auth", "log": ["/var/log/mail.log", "/var/log/maillog", "/var/log/dovecot.log", "journal:dovecot"],
         "regex": r"(?:auth failed|authentication failure).*?rip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})",
         "threshold": 5, "window": 600},
        {"name": "vsftpd", "log": ["/var/log/vsftpd.log"],
         "regex": r'FAIL LOGIN: Client "(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})"',
         "threshold": 4, "window": 600},
    ],
}


def load(path=None):
    """Return DEFAULT merged with the JSON file at `path` (if it exists)."""
    cfg = copy.deepcopy(DEFAULT)
    p = pathlib.Path(path or CONFIG_PATH)
    try:
        if p.exists():
            cfg.update(json.loads(p.read_text()))
    except PermissionError:
        pass            # not root: read-only commands (sshaudit, safelist list...) still work with the defaults
    return cfg
