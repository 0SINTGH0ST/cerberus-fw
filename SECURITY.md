# Security Policy

Please report vulnerabilities privately (a private security advisory on the site hosting this
repository, or a direct message to the maintainer, OSINTGH0ST), not in public issues. Include the version, steps to reproduce, and impact.

Scope notes:
- Cerberus runs as root because it manages firewall state. Treat `/etc/cerberus-fw/` and
  `/var/lib/cerberus-fw/` as root-owned and not writable by other users.
- Threat feeds are fetched over HTTPS and parsed strictly (only valid public IPv4 and well-formed
  domains are accepted), but feed contents are third-party data.
