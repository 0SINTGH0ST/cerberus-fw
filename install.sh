#!/usr/bin/env bash
# Installs the `cerberus-fw` command (and `cerberus` shortcut). Needs no pip.
# It copies files only: it does NOT start services or change firewall/DNS state.
#   sudo ./install.sh              install / upgrade
#   sudo ./install.sh --uninstall  remove the command (keeps /etc/cerberus-fw and your saved bans)
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
ETC="${ETC:-/etc/cerberus-fw}"
UNITS="${UNITS:-/etc/systemd/system}"
LIB="$PREFIX/lib/cerberus-fw"

if [[ $EUID -ne 0 ]]; then echo "run as root: sudo ./install.sh"; exit 1; fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -f "$PREFIX/bin/cerberus-fw" "$PREFIX/bin/cerberus"
  rm -rf "$LIB"
  echo "Removed the command. Config and bans in $ETC are untouched."
  exit 0
fi

PY="$(command -v python3 || true)"
if [[ "$(uname)" == "Darwin" ]]; then
  [[ -n "$PY" ]] || { echo "python3 is required: run  xcode-select --install  and try again"; exit 1; }
  command -v pfctl >/dev/null || echo "warning: pfctl not found (it ships with macOS)"
else
  [[ -n "$PY" ]] || { echo "python3 is required (apt install python3)"; exit 1; }
  for bin in ipset iptables; do
    command -v "$bin" >/dev/null || echo "warning: '$bin' not found (apt install ipset iptables)"
  done
fi
command -v dnsmasq >/dev/null || echo "note: dnsmasq not found (only needed for the DNS head)"

install -d -m 0755 "$LIB" "$PREFIX/bin"
rm -rf "$LIB/cerberus_fw"
cp -r "$here/cerberus_fw" "$LIB/cerberus_fw"
find "$LIB" -name '__pycache__' -type d -prune -exec rm -rf {} +

cat > "$PREFIX/bin/cerberus-fw" <<WRAP
#!/bin/sh
exec env PYTHONPATH="$LIB" "$PY" -m cerberus_fw "\$@"
WRAP
chmod 0755 "$PREFIX/bin/cerberus-fw"
ln -sf cerberus-fw "$PREFIX/bin/cerberus"

mkdir -p /var/lib/cerberus-fw && chmod 0750 /var/lib/cerberus-fw 2>/dev/null || true
install -d -m 0750 "$ETC"
[[ -e "$ETC/allow_ips.txt" ]] || printf '# one IP or CIDR per line; these are never banned\n' > "$ETC/allow_ips.txt"
[[ -e "$ETC/allow_domains.txt" ]] || printf '# domains never to sinkhole\n' > "$ETC/allow_domains.txt"
[[ -e "$ETC/config.json" ]] || echo '{}' > "$ETC/config.json"

if [[ -d "$here/systemd" && -d "$UNITS" ]]; then
  install -m 0644 "$here"/systemd/*.service "$here"/systemd/*.timer "$UNITS"/
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null; then systemctl daemon-reload; fi
fi

echo
echo "Installed. Nothing has been started or changed."
echo "Now just type:   cerberus-fw            (menu)"
echo "                 cerberus-fw whitelist me"
echo "                 cerberus-fw stats"
echo "Tip: 'cerberus-fw mode live' makes commands act immediately, like Skynet."
