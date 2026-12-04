#!/bin/sh
# Cerberus Firewall - ASUS Merlin edition (ipset + iptables). POSIX sh / busybox ash.
# Skynet-style IP bans and threat feeds + SSH/web-UI login jail + IoT firewall + Telegram alerts.
VERSION="1.2-merlin"
BASE="${CERBERUS_DIR:-/jffs/addons/cerberus}"
SELF="$BASE/cerberus.sh"
CONF="$BASE/config"
LOG="${CERBERUS_SYSLOG:-/tmp/syslog.log}"
LEASES="${CERBERUS_LEASES:-/var/lib/misc/dnsmasq.leases}"
ARPF="${CERBERUS_ARP:-/proc/net/arp}"

# ---- defaults (override in $BASE/config as KEY=value lines)
MAXELEM=200000
THRESHOLD=5
WINDOW=300
IOT_PORTS="53,80,123,443,8883,8443"
NEWDEV_MODE="alert"          # alert | cloud | block  (what happens to a device that joins for the first time)
GEO_MAX=150000               # most country ranges loaded at once
GEO_OUT=1                    # also block outbound connections to blocked countries
SCAN_EXEMPT="22,80,443"      # ports that never count towards port-scan detection (port forwards are added automatically)
BAIT_PORTS="21,23,135,139,445,1433,2323,3306,3389,5900,5060,8080"   # decoy ports: touching one = ban (port forwards are skipped)
DDOS_SYN=200                 # new TCP connections per second per source IP from the Internet (0 = off)
DNS_MAX=300000               # most blocked domains
PERMANENT=1                  # 1 = every automatic ban is permanent (unban/whitelist to undo)
DNS_FORCE=0                  # 1 = redirect all LAN DNS lookups to the router (needs: dns force on)
PORTWATCH="alert"            # new listening ports / port forwards: alert | strict (also lock them to whitelist) | off
PORTS_PUBLIC="80,443"        # ports the watcher never locks automatically (they only alert)
PORTWATCH_UDP=0              # 1 = new UDP port forwards are locked too (needs PORTWATCH=strict)
STRICT_LAN=0                 # 1 = router SSH / web UI only from trusted LAN devices (strict lan on)
LAN_ADMIN_PORTS=""           # ports covered by STRICT_LAN (empty = SSH + web UI ports, read from the router)
UPNP_MODE="all"              # all (IoT devices excluded) | approved (only upnp.txt devices) | off
[ -r "$CONF" ] && . "$CONF"

say() { printf '%s\n' "$*"; }
have() { # is a program installed? (some router shells have no 'command' builtin)
  which "$1" >/dev/null 2>&1 && return 0
  for hv_d in /usr/sbin /sbin /usr/bin /bin /opt/bin /opt/sbin; do [ -x "$hv_d/$1" ] && return 0; done
  return 1
}
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
nlines() { [ -r "$1" ] && wc -l < "$1" || echo 0; }
# root check: uid 0, or any account that can talk to ipset (needs root privileges; renamed admin accounts differ)
need_root() { [ "$(id -u 2>/dev/null)" = "0" ] || ipset list -n >/dev/null 2>&1 || die "run as admin over SSH"; }

wan_if() {
  w=$(nvram get wan0_gw_ifname 2>/dev/null)
  [ -z "$w" ] && w=$(nvram get wan0_ifname 2>/dev/null)
  [ -z "$w" ] && w=eth0
  echo "$w"
}

valid_target() {
  echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$' || return 1
  echo "$1" | awk -F'[./]' '{ for (i=1;i<=4;i++) if ($i>255) exit 1; if (NF==5 && ($5>32 || $5<8)) exit 1 }'
}

is_private() {
  echo "$1" | grep -Eq '^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|22[4-9]\.|2[3-5][0-9]\.)'
}

valid_mac() { echo "$1" | grep -Eqi '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'; }
lower() { echo "$1" | tr 'A-Z' 'a-z'; }

secs_of() {
  case "$1" in
    perm|permanent|0|"") echo 0 ;;
    *[0-9]m) echo $(( ${1%m} * 60 )) ;;
    *[0-9]h) echo $(( ${1%h} * 3600 )) ;;
    *[0-9]d) echo $(( ${1%d} * 86400 )) ;;
    *[!0-9]*) die "duration: perm, 30m, 12h, 7d or seconds" ;;
    *) echo "$1" ;;
  esac
}

# ---------------------------------------------------------------- telegram
tg_send() {
  [ -r "$BASE/telegram" ] || return 0
  . "$BASE/telegram"
  [ -n "$TOKEN" ] && [ -n "$CHAT" ] && [ "$TG_ON" != "0" ] || return 0
  tg_m=$(date +%Y%m%d%H%M); tg_n=0
  [ -r "$BASE/tg.rate" ] && { read -r tg_pm tg_pn < "$BASE/tg.rate"; [ "$tg_pm" = "$tg_m" ] && tg_n=$tg_pn; }
  [ "$tg_n" -ge 10 ] && return 0
  echo "$tg_m $((tg_n + 1))" > "$BASE/tg.rate"
  curl -s -m 15 "https://api.telegram.org/bot$TOKEN/sendMessage" --data-urlencode "chat_id=$CHAT" \
    --data-urlencode "text=[Cerberus] $1 ($(nvram get computer_name 2>/dev/null || hostname))" >/dev/null 2>&1 &
}

cmd_telegram() {
  case "$1" in
    setup)
      need_root
      printf 'Bot token from @BotFather: '; stty -echo 2>/dev/null; read -r tok; stty echo 2>/dev/null; echo
      echo "$tok" | grep -Eq '^[0-9]+:[A-Za-z0-9_-]{20,}$' || die "that does not look like a bot token"
      printf 'Now send your bot any message in Telegram, then press Enter here: '; read -r _
      chat=$(curl -s -m 20 "https://api.telegram.org/bot$tok/getUpdates" | grep -o '"chat":{"id":-\{0,1\}[0-9]*' | head -1 | grep -o -- '-\{0,1\}[0-9]*$')
      [ -n "$chat" ] || die "no message found: message your bot first, then run telegram setup again"
      umask 077; printf 'TOKEN=%s\nCHAT=%s\nTG_ON=1\n' "$tok" "$chat" > "$BASE/telegram"
      tg_send "connected"; say "saved (file readable by admin only). Test message sent." ;;
    test) [ -r "$BASE/telegram" ] || die "run: telegram setup"; tg_send "test message"; say "sent" ;;
    off) [ -r "$BASE/telegram" ] && sed -i 's/^TG_ON=.*/TG_ON=0/' "$BASE/telegram"; say "telegram alerts OFF" ;;
    on) [ -r "$BASE/telegram" ] && sed -i 's/^TG_ON=.*/TG_ON=1/' "$BASE/telegram"; say "telegram alerts ON" ;;
    forget) rm -f "$BASE/telegram"; say "token removed" ;;
    *) if [ -r "$BASE/telegram" ]; then . "$BASE/telegram"; [ "$TG_ON" = "0" ] && say "telegram: configured, OFF" || say "telegram: configured, ON"; else say "telegram: not set up (run: telegram setup)"; fi ;;
  esac
}

# ---------------------------------------------------------------- sets and rules
mk_sets() {
  ipset create -exist cf_allow hash:net
  ipset create -exist cf_block hash:net maxelem 100000 timeout 0
  ipset create -exist cf_feed hash:net maxelem "$MAXELEM"
  ipset create -exist cf_mac hash:mac
  ipset create -exist cf_geo hash:net maxelem "$GEO_MAX"
  ipset create -exist cf_iot_cloud hash:mac
  ipset create -exist cf_iot_local hash:mac
  ipset create -exist cf_iot_block hash:mac
  ipset create -exist cf_lan_mac hash:mac
  ipset create -exist cf_lan_ip hash:net
  ipset create -exist cf_upnp_mac hash:mac
}

load_allow() {
  ipset flush cf_allow
  for la_ip in "$(nvram get lan_ipaddr 2>/dev/null)" "$(nvram get wan0_ipaddr 2>/dev/null)" $(nvram get wan0_dns 2>/dev/null); do
    valid_target "$la_ip" && ipset add -exist cf_allow "$la_ip"
  done
  [ -r "$BASE/allow.txt" ] && while read -r la_ip _; do valid_target "$la_ip" && ipset add -exist cf_allow "$la_ip"; done < "$BASE/allow.txt"
  # never-ban list: public DNS resolvers, your hub, and the CDN / payment ranges fetched by `safelist update`
  for la_ip in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220; do ipset add -exist cf_allow "$la_ip"; done
  [ -r "$BASE/lapi" ] && { la_h=$( ( URL=; . "$BASE/lapi"; echo "$URL" ) | sed -E 's#^[a-z]+://([^:/]+).*#\1#'); valid_target "$la_h" && ipset add -exist cf_allow "$la_h"; }
  [ -r "$BASE/safe.txt" ] && while read -r la_ip _; do valid_target "$la_ip" && ipset add -exist cf_allow "$la_ip"; done < "$BASE/safe.txt"
  return 0
}

cmd_safelist() { # update | list: addresses that are never banned (add your own with: whitelist add IP)
  case "$1" in
    update)
      sl_tmp="$BASE/safe.new"; : > "$sl_tmp"
      for sl_u in https://www.cloudflare.com/ips-v4 https://stripe.com/files/ips/ips_webhooks.txt https://stripe.com/files/ips/ips_api.txt; do
        curl -fsL -m 40 "$sl_u" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?' >> "$sl_tmp"
      done
      if [ -s "$sl_tmp" ]; then sort -u "$sl_tmp" > "$BASE/safe.txt"; load_allow; say "safelist: $(wc -l < "$BASE/safe.txt") CDN/payment ranges are never banned"; else say "safelist: download failed, keeping the old list"; fi
      rm -f "$sl_tmp" ;;
    *) say "never banned: DNS resolvers (1.1.1.1 8.8.8.8 9.9.9.9 ...), your LAN/WAN/DNS, the hub, $(nlines "$BASE/safe.txt") CDN/payment ranges, and your whitelist:"; cat "$BASE/allow.txt" 2>/dev/null ;;
  esac
}

load_feed_cache() {
  [ -s "$BASE/feed.txt" ] || return 0
  { echo "create cf_feed_new hash:net family inet maxelem $MAXELEM -exist"; echo "flush cf_feed_new"
    sed 's/^/add cf_feed_new /' "$BASE/feed.txt"; } > "$BASE/feed.restore"
  ipset restore -! -f "$BASE/feed.restore" && ipset swap cf_feed_new cf_feed
  ipset destroy cf_feed_new 2>/dev/null
  rm -f "$BASE/feed.restore"
}

save_bans() { ipset save cf_block > "$BASE/bans.save" 2>/dev/null; ipset save cf_mac > "$BASE/macs.save" 2>/dev/null; }
load_bans() {
  [ -s "$BASE/bans.save" ] && ipset restore -! -f "$BASE/bans.save"
  [ -s "$BASE/macs.save" ] && ipset restore -! -f "$BASE/macs.save"
  return 0
}

load_iot() {
  ipset flush cf_iot_cloud; ipset flush cf_iot_local; ipset flush cf_iot_block
  [ -r "$BASE/iot.txt" ] || return 0
  while read -r lm_mac lm_mode _; do
    valid_mac "$lm_mac" || continue
    case "$lm_mode" in cloud|local|block) ipset add -exist "cf_iot_$lm_mode" "$lm_mac" ;; esac
  done < "$BASE/iot.txt"
  return 0
}

chain_reset() { # table chain
  iptables -t "$1" -N "$2" 2>/dev/null
  iptables -t "$1" -F "$2"
}

build_rules() { # one rebuild at a time
  br_i=0; while ! mkdir /tmp/cerberus.build.lock 2>/dev/null; do      # /tmp: gone after a reboot, never stale
    br_i=$((br_i + 1)); [ "$br_i" -ge 20 ] && { rmdir /tmp/cerberus.build.lock 2>/dev/null; continue; }; sleep 1
  done
  build_rules_run; rmdir /tmp/cerberus.build.lock 2>/dev/null; return 0
}
build_rules_run() {
  WAN=$(wan_if)
  # --- bad IPs and banned MACs (raw table: dropped before conntrack, cheap)
  chain_reset raw CERBERUS_IN
  iptables -t raw -A CERBERUS_IN -m set --match-set cf_allow src -j RETURN
  iptables -t raw -A CERBERUS_IN -m set --match-set cf_block src -j DROP
  iptables -t raw -A CERBERUS_IN -m set --match-set cf_feed src -j DROP
  iptables -t raw -A CERBERUS_IN -m set --match-set cf_geo src -j DROP
  # --- strict ports: only whitelisted addresses may open a connection from the Internet (LAN is never affected)
  chain_reset raw CERBERUS_STRICT
  iptables -t raw -A CERBERUS_STRICT -m limit --limit 30/min --limit-burst 10 -j LOG --log-prefix "CERBERUS-STRICT "
  iptables -t raw -A CERBERUS_STRICT -j DROP
  for sp_chunk in $(port_chunks "$(strict_list)"); do
    iptables -t raw -A CERBERUS_IN -p tcp --syn -m multiport --dports "$sp_chunk" -j CERBERUS_STRICT
  done
  # --- port scans, decoy ports and floods from the Internet (LOG lines are turned into bans by the login jail scenarios)
  chain_reset raw CERBERUS_SCAN
  iptables -t raw -A CERBERUS_SCAN -m limit --limit 30/min --limit-burst 10 -j LOG --log-prefix "CERBERUS-SCAN "
  iptables -t raw -A CERBERUS_SCAN -j DROP
  chain_reset raw CERBERUS_BAIT
  iptables -t raw -A CERBERUS_BAIT -m limit --limit 30/min --limit-burst 10 -j LOG --log-prefix "CERBERUS-BAIT "
  iptables -t raw -A CERBERUS_BAIT -j DROP
  for f in "ALL NONE" "ALL ALL" "ALL FIN,URG,PSH" "SYN,FIN SYN,FIN" "SYN,RST SYN,RST" "FIN,RST FIN,RST" "ACK,FIN FIN" "ACK,PSH PSH" "ACK,URG URG"; do
    iptables -t raw -A CERBERUS_IN -p tcp --tcp-flags $f -j CERBERUS_SCAN
  done
  nat=$(nat_ports)
  bait=$(minus_ports "$BAIT_PORTS" "$nat")
  exempt="$SCAN_EXEMPT${nat:+,$nat}"
  [ -n "$bait" ] && iptables -t raw -A CERBERUS_IN -p tcp --syn -m multiport --dports "$bait" -j CERBERUS_BAIT
  if [ "$DDOS_SYN" -gt 0 ] 2>/dev/null; then
    iptables -t raw -A CERBERUS_IN -p tcp --syn -m hashlimit --hashlimit-name cf_syn --hashlimit-above "$DDOS_SYN/second" \
      --hashlimit-burst $((DDOS_SYN * 2)) --hashlimit-mode srcip --hashlimit-htable-expire 10000 -j DROP 2>/dev/null
  fi
  iptables -t raw -A CERBERUS_IN -p tcp --syn -m multiport ! --dports "$exempt" -m recent --name cf_scan --rsource --set 2>/dev/null
  iptables -t raw -A CERBERUS_IN -p tcp --syn -m multiport ! --dports "$exempt" -m recent --name cf_scan --rsource --update --seconds 10 --hitcount 20 -j CERBERUS_SCAN 2>/dev/null
  chain_reset raw CERBERUS_OUT
  iptables -t raw -A CERBERUS_OUT -m set --match-set cf_mac src -j DROP
  iptables -t raw -A CERBERUS_OUT -m set --match-set cf_allow dst -j RETURN
  iptables -t raw -A CERBERUS_OUT -m set --match-set cf_block dst -j DROP
  iptables -t raw -A CERBERUS_OUT -m set --match-set cf_feed dst -j DROP
  [ "$GEO_OUT" = 1 ] && iptables -t raw -A CERBERUS_OUT -m set --match-set cf_geo dst -j DROP
  iptables -t raw -D PREROUTING -i "$WAN" -j CERBERUS_IN 2>/dev/null
  iptables -t raw -I PREROUTING 1 -i "$WAN" -j CERBERUS_IN
  iptables -t raw -D PREROUTING -i 'br+' -j CERBERUS_OUT 2>/dev/null
  iptables -t raw -I PREROUTING 1 -i 'br+' -j CERBERUS_OUT
  # --- IoT firewall (filter table, FORWARD): only traffic that crosses the router
  chain_reset filter CERBERUS_IOT_DROP
  iptables -A CERBERUS_IOT_DROP -m limit --limit 10/min --limit-burst 5 -j LOG --log-prefix "CERBERUS-IOT "
  iptables -A CERBERUS_IOT_DROP -j DROP
  chain_reset filter CERBERUS_IOT
  iptables -A CERBERUS_IOT -m set --match-set cf_iot_block src -j CERBERUS_IOT_DROP
  iptables -A CERBERUS_IOT -m set --match-set cf_iot_local src -o "$WAN" -j CERBERUS_IOT_DROP
  for set in cf_iot_cloud cf_iot_local; do
    for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
      iptables -A CERBERUS_IOT -m set --match-set "$set" src -d "$net" -m conntrack --ctstate NEW -j CERBERUS_IOT_DROP
    done
  done
  iptables -A CERBERUS_IOT -m set --match-set cf_iot_cloud src -o "$WAN" -m conntrack --ctstate NEW -p tcp \
    -m multiport ! --dports "$IOT_PORTS" -j CERBERUS_IOT_DROP
  iptables -A CERBERUS_IOT -m set --match-set cf_iot_cloud src -o "$WAN" -m conntrack --ctstate NEW -p udp \
    -m multiport ! --dports 53,123,443 -j CERBERUS_IOT_DROP
  iptables -D FORWARD -j CERBERUS_IOT 2>/dev/null
  iptables -I FORWARD 1 -j CERBERUS_IOT
  build_extra
  build_dns_force
}

remove_rules() {
  WAN=$(wan_if)
  iptables -t raw -D PREROUTING -i "$WAN" -j CERBERUS_IN 2>/dev/null
  iptables -t raw -D PREROUTING -i 'br+' -j CERBERUS_OUT 2>/dev/null
  iptables -D FORWARD -j CERBERUS_IOT 2>/dev/null
  iptables -t nat -D PREROUTING -i 'br+' -j CERBERUS_DNS 2>/dev/null
  iptables -t nat -F CERBERUS_DNS 2>/dev/null; iptables -t nat -X CERBERUS_DNS 2>/dev/null
  iptables -D FORWARD -j CERBERUS_DOT 2>/dev/null; iptables -F CERBERUS_DOT 2>/dev/null; iptables -X CERBERUS_DOT 2>/dev/null
  for c in CERBERUS_IN CERBERUS_OUT CERBERUS_SCAN CERBERUS_BAIT CERBERUS_STRICT; do iptables -t raw -F $c 2>/dev/null; iptables -t raw -X $c 2>/dev/null; done
  for c in CERBERUS_IOT CERBERUS_IOT_DROP; do iptables -F $c 2>/dev/null; iptables -X $c 2>/dev/null; done
  remove_extra
}

cmd_init() {  # called by firewall-start after the router rebuilds its firewall
  if [ -f "$BASE/lan.pending" ]; then        # LAN lock never confirmed: leave it off (never lock you out after a restart)
    set_conf STRICT_LAN 0; STRICT_LAN=0; rm -f "$BASE/lan.pending" "$BASE/guard.armed"; : > "$BASE/lan.reverted"
    logger -t cerberus "LAN admin lock was not confirmed: left off" 2>/dev/null
  fi
  mk_sets; load_allow; load_bans; load_blacklist; load_feed_cache; load_geo; load_iot; load_trusted; build_rules
}

# ---------------------------------------------------------------- bans
hub_report() { # ip scenario -> your Cerberus Hub (node key), in the background
  [ -r "$BASE/lapi" ] || return 0
  ( URL=; KEY=; . "$BASE/lapi"; curl -s -m 10 ${INSECURE:+-k} -H "X-Api-Key: $KEY" -H "Content-Type: application/json" \
      -d "{\"ip\":\"$1\",\"scenario\":\"$2\"}" "$URL/v1/report" >/dev/null 2>&1 ) &
}
do_ban() { # ip secs origin scenario
  case "$3" in manual|blacklist) ;; *) ipset test cf_allow "$1" 2>/dev/null && return 0 ;; esac   # automatic bans never hit the never-ban list
  ipset add -exist cf_block "$1" timeout "$2"; save_bans
  db_now=$(date +%s)
  echo "$db_now|$1|$2|$3|$4" >> "$BASE/bans.log"
  case "$3" in manual|blacklist|lapi) ;; *)     # burst alert: 30+ automatic bans in one minute
    db_n=$(tail -n 60 "$BASE/bans.log" | awk -F'|' -v t="$db_now" '$1>=t-60{c++} END{print c+0}')
    if [ "$db_n" -ge 30 ] && [ "$(cat "$BASE/burst.ts" 2>/dev/null || echo 0)" -lt $((db_now - 600)) ]; then echo "$db_now" > "$BASE/burst.ts"; tg_send "$db_n bans in one minute: under attack, or a bad feed?"; fi ;;
  esac
  case "$3" in jail) hub_report "$1" "$4" ;; esac
  [ "$(nlines "$BASE/bans.log")" -gt 3000 ] && { tail -n 1500 "$BASE/bans.log" > "$BASE/bans.tmp"; mv "$BASE/bans.tmp" "$BASE/bans.log"; }
  return 0
}
cmd_ban() {
  t="$1"; secs=$(secs_of "$2")
  valid_target "$t" || die "give a valid public IPv4 or CIDR (/8../32)"
  is_private "$t" && die "$t is a private/LAN address: never banned"
  ipset test cf_allow "${t%%/*}" 2>/dev/null && die "$t is whitelisted"
  do_ban "$t" "$secs" cerberus manual
  say "banned $t $([ "$secs" = 0 ] && echo permanently || echo "for ${secs}s")"
}
cmd_unban() {
  if [ "$1" = "all" ]; then ipset flush cf_block; save_bans; say "all bans removed"; return; fi
  [ -r "$BASE/blacklist.txt" ] && { grep -vx "$1" "$BASE/blacklist.txt" > "$BASE/bl.tmp"; mv "$BASE/bl.tmp" "$BASE/blacklist.txt"; }
  ipset del cf_block "$1" 2>/dev/null && say "unbanned $1" || say "$1 was not banned"; save_bans
}
cmd_whitelist() {
  case "$1" in
    add) valid_target "$2" || die "valid IPv4/CIDR please"; grep -qx "$2" "$BASE/allow.txt" 2>/dev/null || echo "$2" >> "$BASE/allow.txt"
         ipset add -exist cf_allow "$2"; ipset del cf_block "$2" 2>/dev/null; say "whitelisted $2" ;;
    remove) [ -r "$BASE/allow.txt" ] && grep -vx "$2" "$BASE/allow.txt" > "$BASE/allow.tmp"; mv "$BASE/allow.tmp" "$BASE/allow.txt" 2>/dev/null
            ipset del cf_allow "$2" 2>/dev/null; say "removed $2" ;;
    *) cat "$BASE/allow.txt" 2>/dev/null; say "(the router, its DNS servers and your LAN are always allowed)" ;;
  esac
}
cmd_mac() {
  case "$1" in
    ban) valid_mac "$2" || die "mac like aa:bb:cc:dd:ee:ff"; ipset add -exist cf_mac "$(lower "$2")"; save_bans; say "MAC $2 banned: it can no longer reach the router or the Internet" ;;
    unban) ipset del cf_mac "$(lower "$2")" 2>/dev/null; save_bans; say "MAC $2 unbanned" ;;
    *) ipset save cf_mac | awk '$1=="add"{print $3}' ;;
  esac
}

# ---------------------------------------------------------------- blacklist (your own permanent list) and whitelist
load_blacklist() {
  [ -r "$BASE/blacklist.txt" ] || return 0
  while read -r bl_ip _; do valid_target "$bl_ip" && ipset add -exist cf_block "$bl_ip" timeout 0; done < "$BASE/blacklist.txt"
  return 0
}
cmd_blacklist() {
  sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    add) valid_target "$1" || die "blacklist add <ip|cidr>"; is_private "$1" && die "$1 is a private/LAN address"
         ipset test cf_allow "${1%%/*}" 2>/dev/null && die "$1 is whitelisted: remove it from the whitelist first"
         grep -qx "$1" "$BASE/blacklist.txt" 2>/dev/null || echo "$1" >> "$BASE/blacklist.txt"
         do_ban "$1" 0 blacklist manual; say "blacklisted $1 permanently" ;;
    remove) [ -r "$BASE/blacklist.txt" ] && { grep -vx "$1" "$BASE/blacklist.txt" > "$BASE/bl.tmp"; mv "$BASE/bl.tmp" "$BASE/blacklist.txt"; }
            ipset del cf_block "$1" 2>/dev/null; save_bans; say "removed $1" ;;
    import) [ -r "$1" ] || { [ -n "$1" ] && curl -fsL -m 60 "$1" > "$BASE/bl.import" 2>/dev/null && set -- "$BASE/bl.import"; }
            [ -r "$1" ] || die "blacklist import <file|url> (one IP/CIDR per line)"
            grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?' "$1" | while read -r bl_ip; do
              valid_target "$bl_ip" && ! is_private "$bl_ip" && { grep -qx "$bl_ip" "$BASE/blacklist.txt" 2>/dev/null || echo "$bl_ip" >> "$BASE/blacklist.txt"; }
            done; rm -f "$BASE/bl.import"; load_blacklist; save_bans; say "imported: $(wc -l < "$BASE/blacklist.txt") entries now" ;;
    deport) [ -r "$1" ] || die "blacklist deport <file> (IPs to remove)"
            grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?' "$1" | while read -r bl_ip; do cmd_blacklist remove "$bl_ip" >/dev/null; done; say "removed the listed entries" ;;
    list|"") cat "$BASE/blacklist.txt" 2>/dev/null; say "($(nlines "$BASE/blacklist.txt") entries, all permanent)" ;;
    *) die "blacklist add|remove|list|import FILE|URL|deport FILE" ;;
  esac
}

# ---------------------------------------------------------------- feeds
default_feeds() {
cat <<'EOF'
https://www.spamhaus.org/drop/drop.txt
https://feodotracker.abuse.ch/downloads/ipblocklist.txt
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/blocklist_de.ipset
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/ciarmy.ipset
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/greensnow.ipset
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/dshield.netset
EOF
  c2_feeds
}
c2_feeds() { # botnet command-and-control IPs: devices on your LAN cannot phone home to them (outbound is blocked too)
cat <<'EOF'
https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt
EOF
}

cmd_update() {
  [ -s "$BASE/feeds.txt" ] || default_feeds > "$BASE/feeds.txt"
  c2_feeds | while read -r cf_u; do grep -qx "$cf_u" "$BASE/feeds.txt" || echo "$cf_u" >> "$BASE/feeds.txt"; done
  tmp="$BASE/feed.new"; : > "$tmp"
  while read -r url _; do
    case "$url" in http*) ;; *) continue ;; esac
    n=$(curl -fsL -m 90 "$url" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?' | tee -a "$tmp" | wc -l)
    say "feed: $n entries from $url"
  done < "$BASE/feeds.txt"
  grep -vE '^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|22[4-9]\.|2[3-5][0-9]\.)|/[0-7]$' "$tmp" | sort -u > "$BASE/feed.sorted"
  rm -f "$tmp"
  total=$(wc -l < "$BASE/feed.sorted")
  [ "$total" -gt 1000 ] || { rm -f "$BASE/feed.sorted"; die "feeds returned only $total entries (no Internet?): keeping the old list"; }
  if [ "$total" -gt "$MAXELEM" ]; then head -n "$MAXELEM" "$BASE/feed.sorted" > "$BASE/feed.txt"; say "capped at $MAXELEM entries"; else mv "$BASE/feed.sorted" "$BASE/feed.txt"; fi
  rm -f "$BASE/feed.sorted"
  mk_sets; load_allow; load_feed_cache
  ( cmd_safelist update ) >/dev/null 2>&1
  say "feeds loaded: $(wc -l < "$BASE/feed.txt") entries"
  grep -q '# Cerberus DNS' "$DNSMASQ_ADD" 2>/dev/null && { ( dns_build ) && dns_reload; }
}

# ---------------------------------------------------------------- counters and status
rule_pkts() { # table chain setname
  iptables -t "$1" -L "$2" -nvx 2>/dev/null | awk -v s="$3" '$3=="DROP" && index($0,"match-set " s " ")>0 {t+=$1} END{print t+0}'
}
count_update() {
  ci=$(( $(rule_pkts raw CERBERUS_IN cf_block) + $(rule_pkts raw CERBERUS_IN cf_feed) ))
  co=$(( $(rule_pkts raw CERBERUS_OUT cf_block) + $(rule_pkts raw CERBERUS_OUT cf_feed) ))
  bi=0; bo=0; li=0; lo=0
  [ -r "$BASE/counts" ] && read -r bi bo li lo < "$BASE/counts"
  if [ "$ci" -ge "$li" ]; then bi=$((bi + ci - li)); else bi=$((bi + ci)); fi     # a lower number means the rules were rebuilt
  if [ "$co" -ge "$lo" ]; then bo=$((bo + co - lo)); else bo=$((bo + co)); fi
  echo "$bi $bo $ci $co" > "$BASE/counts"
  BLK_IN=$bi; BLK_OUT=$bo
}
iot_drops() { iptables -L CERBERUS_IOT_DROP -nvx 2>/dev/null | awk '$3=="DROP"{t+=$1} END{print t+0}'; }
count_sets() { ipset save "$1" 2>/dev/null | awk '$1=="add"{ if ($3 ~ /\//) r++; else i++ } END{print i+0, r+0}'; }

cmd_status() {
  count_update
  set -- $(count_sets cf_feed); fi_=$1; fr_=$2
  set -- $(count_sets cf_block); bi_=$1; br_=$2
  green "+----------------------------------------------------------------------+"
  green "| Cerberus Firewall (Merlin) $VERSION"
  green "+----------------------------------------------------------------------+"
  say "WAN interface : $(wan_if)    rules: $(iptables -t raw -S 2>/dev/null | grep -c CERBERUS) loaded"
  say "Bans          : $((bi_ + br_)) active   Whitelist: $(ipset save cf_allow 2>/dev/null | grep -c '^add')   MAC bans: $(ipset save cf_mac 2>/dev/null | grep -c '^add')"
  say "IoT devices   : cloud $(ipset save cf_iot_cloud 2>/dev/null | grep -c '^add'), local-only $(ipset save cf_iot_local 2>/dev/null | grep -c '^add'), quarantined $(ipset save cf_iot_block 2>/dev/null | grep -c '^add')   dropped: $(iot_drops)   new devices: $NEWDEV_MODE"
  say "Countries     : $(ls "$BASE/geo" 2>/dev/null | sed -n 's/\.txt$//p' | tr a-z A-Z | tr '\n' ' ')  | $(cmd_dns status) | $(cmd_lapi status)"
  st_l=$(strict_list); st_u=$(strict_udp_list); say "Ports         : strict ${st_l:-none}${st_u:+ udp $st_u}   open-port watcher: $PORTWATCH   LAN admin lock: $([ "$STRICT_LAN" = 1 ] && echo ON || echo off)   UPnP guard: $UPNP_MODE"
  say "Telegram      : $([ -r "$BASE/telegram" ] && echo configured || echo 'not set up')   guard: $([ -f "$BASE/guard.armed" ] && echo ARMED || echo off)"
  say ""
  say "$((fi_ + bi_)) IPs -- $((fr_ + br_)) Ranges Banned || $BLK_IN Inbound -- $BLK_OUT Outbound Connections Blocked!"
}

# ---------------------------------------------------------------- login jail and scenarios
jail_level_secs() { case "$1" in 0) echo 3600 ;; 1) echo 86400 ;; 2) echo 604800 ;; *) echo 0 ;; esac; }
# ---------------------------------------------------------------- helpers for scan/bait rules
nat_ports() { # destination ports of your port forwards, comma separated (never used as decoys, never counted as scans)
  iptables -t nat -S 2>/dev/null | grep -- '-j DNAT' | grep -oE -- '--dports? [0-9:,]+' | awk '{print $2}' | tr '\n' ',' | sed 's/,$//; s/:/-/g'
}
minus_ports() { # list1 list2 -> list1 without any port that appears in list2
  echo "$1" | tr ',' '\n' | while read -r mp_p; do
    [ -n "$mp_p" ] || continue
    echo ",$2," | grep -q ",$mp_p," || echo "$mp_p"
  done | tr '\n' ',' | sed 's/,$//'
}

# ---------------------------------------------------------------- country blocks
GEO_URLS="https://raw.githubusercontent.com/ipverse/rir-ip/master/country/@/ipv4-aggregated.txt https://www.ipdeny.com/ipblocks/data/aggregated/@-aggregated.zone"
load_geo() {
  mkdir -p "$BASE/geo"
  set -- "$BASE"/geo/*.txt
  [ -e "$1" ] || { ipset flush cf_geo 2>/dev/null; return 0; }
  { echo "create cf_geo_new hash:net family inet maxelem $GEO_MAX -exist"; echo "flush cf_geo_new"
    cat "$@" | head -n "$GEO_MAX" | sed 's/^/add cf_geo_new /'; } > "$BASE/geo.restore"
  ipset restore -! -f "$BASE/geo.restore" && ipset swap cf_geo_new cf_geo
  ipset destroy cf_geo_new 2>/dev/null; rm -f "$BASE/geo.restore"
}
geo_fetch() { # cc
  gf_cc=$(lower "$1"); : > "$BASE/geo/$gf_cc.tmp"
  for gf_u in $GEO_URLS; do
    curl -fsL -m 60 "$(echo "$gf_u" | sed "s/@/$gf_cc/")" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?' > "$BASE/geo/$gf_cc.tmp"
    [ -s "$BASE/geo/$gf_cc.tmp" ] && break
  done
  [ -s "$BASE/geo/$gf_cc.tmp" ] || { rm -f "$BASE/geo/$gf_cc.tmp"; return 1; }
  grep -vE '^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|22[4-9]\.|2[3-5][0-9]\.)|/[0-7]$' "$BASE/geo/$gf_cc.tmp" | sort -u > "$BASE/geo/$gf_cc.txt"
  rm -f "$BASE/geo/$gf_cc.tmp"
}
cmd_geo() {
  mkdir -p "$BASE/geo"; sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    add|update)
      [ "$sub" = update ] && set -- $(ls "$BASE/geo" 2>/dev/null | sed -n 's/\.txt$//p')
      [ $# -gt 0 ] || die "usage: geo add cn ru"
      for g_cc in "$@"; do
        echo "$g_cc" | grep -Eqi '^[a-z]{2}$' || die "country code like cn ru ir (2 letters)"
        if geo_fetch "$g_cc"; then say "geo: $(echo "$g_cc" | tr a-z A-Z) -> $(wc -l < "$BASE/geo/$(lower "$g_cc").txt") ranges"
        else say "geo: no data for $g_cc (check the code and your Internet)"; fi
      done
      total=$(cat "$BASE"/geo/*.txt 2>/dev/null | wc -l)
      [ "$total" -le "$GEO_MAX" ] || { say "warning: $total ranges is over GEO_MAX=$GEO_MAX, only the first $GEO_MAX are loaded"; }
      load_geo; say "country blocks active: $(ls "$BASE/geo" | sed -n 's/\.txt$//p' | tr a-z A-Z | tr '\n' ' ')" ;;
    remove) for g_cc in "$@"; do rm -f "$BASE/geo/$(lower "$g_cc").txt"; done; load_geo; say "removed: $*" ;;
    list|"") say "blocked countries: $(ls "$BASE/geo" 2>/dev/null | sed -n 's/\.txt$//p' | tr a-z A-Z | tr '\n' ' ')"; say "(your whitelist, router and LAN are never blocked; blocks apply inbound and outbound)" ;;
    *) die "geo list | add cc.. | remove cc.. | update" ;;
  esac
}

# ---------------------------------------------------------------- CrowdSec-style scenarios (parsers + scenarios -> decisions)
scen_default() {
cat <<'EOF'
# name~regex (ERE, case-insensitive, matched against the router log)~threshold~window seconds~ban seconds ("-" = escalating 1h/1d/7d/perm)
ssh-bf~dropbear.*(Bad password|nonexistent user|Exit before auth|Login attempt)~5~300~-
webui-bf~httpd.*(fail|invalid).*(login|auth)~5~300~-
portscan~CERBERUS-SCAN~1~60~0
bait-port~CERBERUS-BAIT~1~60~0
strict-port~CERBERUS-STRICT~1~60~0
EOF
}
SCEN_NEW="strict-port"         # built-in scenarios added after 1.0: given to older installs once (a later 'scenarios remove' sticks)
scen_ensure() {
  [ -s "$BASE/scenarios.conf" ] || { scen_default > "$BASE/scenarios.conf"; echo "$SCEN_NEW" | tr ' ' '\n' > "$BASE/scenarios.migrated"; return 0; }
  for se_name in $SCEN_NEW; do
    grep -qx "$se_name" "$BASE/scenarios.migrated" 2>/dev/null && continue
    grep -q "^$se_name~" "$BASE/scenarios.conf" || scen_default | grep "^$se_name~" >> "$BASE/scenarios.conf"
    echo "$se_name" >> "$BASE/scenarios.migrated"
  done
}
cmd_scenarios() {
  scen_ensure
  case "$1" in
    add) [ -n "$2" ] && [ -n "$3" ] || die "usage: scenarios add NAME 'regex' [threshold] [window] [bansecs]"
         echo "$2~$3~${4:-5}~${5:-300}~${6:--}" >> "$BASE/scenarios.conf"; say "added scenario $2" ;;
    remove) grep -v "^$2~" "$BASE/scenarios.conf" > "$BASE/sc.tmp"; mv "$BASE/sc.tmp" "$BASE/scenarios.conf"; say "removed $2" ;;
    *) grep -v '^#' "$BASE/scenarios.conf" | awk -F'~' '{printf "%-12s %s  (>=%s in %ss, ban %s)\n",$1,$2,$3,$4,$5}' ;;
  esac
}
cmd_jail() {
  [ -r "$LOG" ] || return 0
  scen_ensure
  size=$(wc -c < "$LOG"); off=0; [ -r "$BASE/jail.off" ] && read -r off < "$BASE/jail.off"
  [ "$size" -lt "$off" ] && off=0
  echo "$size" > "$BASE/jail.off"
  tail -c +$((off + 1)) "$LOG" > "$BASE/jail.chunk" 2>/dev/null
  [ -s "$BASE/jail.chunk" ] || return 0
  now=$(date +%s)
  while IFS='~' read -r sc_name sc_re sc_thr sc_win sc_ban; do
    case "$sc_name" in ''|'#'*) continue ;; esac
    grep -iE "$sc_re" "$BASE/jail.chunk" 2>/dev/null \
      | awk '{ if (match($0,/SRC=[0-9.]+/)) print substr($0,RSTART+4,RLENGTH-4); else if (match($0,/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) print substr($0,RSTART,RLENGTH) }' \
      | sort | uniq -c | while read -r j_n j_ip; do
        valid_target "$j_ip" || continue
        is_private "$j_ip" && continue
        ipset test cf_allow "$j_ip" 2>/dev/null && continue
        ipset test cf_block "$j_ip" 2>/dev/null && continue
        j_prev=0; j_first=$now
        j_line=$(grep "^$sc_name $j_ip " "$BASE/jail.counts" 2>/dev/null)
        [ -n "$j_line" ] && { set -- $j_line; j_prev=$3; j_first=$4; }
        [ $((now - j_first)) -gt "$sc_win" ] && { j_prev=0; j_first=$now; }
        j_total=$((j_prev + j_n))
        grep -v "^$sc_name $j_ip " "$BASE/jail.counts" > "$BASE/jail.tmp" 2>/dev/null
        echo "$sc_name $j_ip $j_total $j_first" >> "$BASE/jail.tmp"; mv "$BASE/jail.tmp" "$BASE/jail.counts"
        [ "$j_total" -ge "$sc_thr" ] || continue
        if [ "$sc_ban" = "-" ]; then
          j_lvl=0; j_h=$(grep "^$j_ip " "$BASE/history" 2>/dev/null); [ -n "$j_h" ] && { set -- $j_h; j_lvl=$2; }
          j_secs=$(jail_level_secs "$j_lvl")
          grep -v "^$j_ip " "$BASE/history" > "$BASE/history.tmp" 2>/dev/null; echo "$j_ip $((j_lvl + 1))" >> "$BASE/history.tmp"; mv "$BASE/history.tmp" "$BASE/history"
        else j_secs=$sc_ban; fi
        [ "$PERMANENT" = 1 ] && j_secs=0
        do_ban "$j_ip" "$j_secs" jail "$sc_name"
        grep -v "^$sc_name $j_ip " "$BASE/jail.counts" > "$BASE/jail.tmp"; mv "$BASE/jail.tmp" "$BASE/jail.counts"
        say "BAN $j_ip [$sc_name] $j_total hits, $([ "$j_secs" = 0 ] && echo permanent || echo "${j_secs}s")"
        tg_send "BAN $j_ip ($sc_name, $j_total hits)"
      done
  done < "$BASE/scenarios.conf"
  lan_alerts
  rm -f "$BASE/jail.chunk"
}
# ---------------------------------------------------------------- CrowdSec bouncer: pull decisions from a CrowdSec Local API
lapi_parse() { # $1 = part (new|deleted), JSON on stdin -> ipset restore lines
  awk -v part="$1" '
    function get(key,   re) { re = "\"" key "\":\"[^\"]*\""; if (match($0, re)) return substr($0, RSTART + length(key) + 4, RLENGTH - length(key) - 5); return "" }
    function secs(d,   s) { s = 0; if (match(d, /[0-9]+h/)) s += substr(d, RSTART, RLENGTH - 1) * 3600; if (match(d, /[0-9]+m/)) s += substr(d, RSTART, RLENGTH - 1) * 60; if (match(d, /[0-9.]+s/)) s += int(substr(d, RSTART, RLENGTH - 1)); return s }
    BEGIN { RS = "}," }
    { v = get("value"); t = get("type"); sc = get("scope"); if (v == "" || t != "ban") next
      if (sc != "Ip" && sc != "ip" && sc != "Range" && sc != "range") next
      if (v ~ /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.)/) next
      if (part == "new") { n = secs(get("duration")); if (n < 1) n = 60; if (n >= 31536000) n = 0; print "add cf_block " v " timeout " n " -exist" }
      else print "del cf_block " v }'
}
cmd_lapi() {
  case "$1" in
    set) [ -n "$2" ] && [ -n "$3" ] || die "usage: lapi set http://LAPI:8080 BOUNCER_API_KEY   (create the key on the CrowdSec machine: cscli bouncers add merlin)"
         umask 077; printf 'URL=%s\nKEY=%s\n' "${2%/}" "$3" > "$BASE/lapi"; rm -f "$BASE/lapi.started"; say "saved. Test it: lapi sync" ;;
    insecure) [ -r "$BASE/lapi" ] || die "run lapi set first"; grep -q '^INSECURE=' "$BASE/lapi" || echo "INSECURE=1" >> "$BASE/lapi"; say "self-signed HTTPS certificates accepted" ;;
    forget) rm -f "$BASE/lapi" "$BASE/lapi.started"; say "CrowdSec connection removed" ;;
    sync)
      [ -r "$BASE/lapi" ] || { [ -n "$2" ] || return 0; die "run lapi set first"; }
      INSECURE=; . "$BASE/lapi"
      q="startup=false"; [ -f "$BASE/lapi.started" ] || q="startup=true"
      json=$(curl -fsS -m 40 ${INSECURE:+-k} -H "X-Api-Key: $KEY" "$URL/v1/decisions/stream?$q&scopes=Ip,Range" 2>&1) || { say "lapi: request failed: $json"; return 1; }
      one=$(printf '%s' "$json" | tr -d '\n')
      printf '%s' "$one" | sed 's/"new":/\n@NEW@/g; s/"deleted":/\n@DEL@/g' > "$BASE/lapi.json"      # CrowdSec lists "deleted" before "new"
      grep '^@NEW@' "$BASE/lapi.json" | sed 's/^@NEW@//' | lapi_parse new > "$BASE/lapi.restore"
      grep '^@DEL@' "$BASE/lapi.json" | sed 's/^@DEL@//' | lapi_parse deleted >> "$BASE/lapi.restore"
      rm -f "$BASE/lapi.json"
      nb=$(grep -c '^add' "$BASE/lapi.restore"); nd=$(grep -c '^del' "$BASE/lapi.restore")
      [ -s "$BASE/lapi.restore" ] && ipset restore -! -f "$BASE/lapi.restore" && save_bans
      rm -f "$BASE/lapi.restore"; : > "$BASE/lapi.started"
      curl -fsS -m 20 ${INSECURE:+-k} -H "X-Api-Key: $KEY" "$URL/v1/whitelist" 2>/dev/null | grep -oE '"[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?"' | tr -d '"' | while read -r hw; do
        valid_target "$hw" && ipset add -exist cf_allow "$hw"; done
      [ "$q" = "startup=true" ] && say "lapi: loaded $nb decisions" || { [ "$nb$nd" != "00" ] && say "lapi: +$nb new, -$nd removed"; } ;;
    status|"") if [ -r "$BASE/lapi" ]; then . "$BASE/lapi"; say "CrowdSec LAPI: $URL ($([ -f "$BASE/lapi.started" ] && echo 'streaming' || echo 'not synced yet'))"; else say "CrowdSec LAPI: not connected (lapi set URL KEY)"; fi ;;
    *) die "lapi set URL KEY | insecure | sync | status | forget" ;;
  esac
}

# ---------------------------------------------------------------- Diversion-style DNS sinkhole (dnsmasq addn-hosts)
DNSD="$BASE/dns"
DNSMASQ_ADD=/jffs/configs/dnsmasq.conf.add
dns_lists() {
cat <<'EOF'
https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt
https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt
https://urlhaus.abuse.ch/downloads/hostfile/
https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt
https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt
EOF
}
dns_build() {
  mkdir -p "$DNSD"; [ -s "$DNSD/lists.txt" ] || dns_lists > "$DNSD/lists.txt"
  : > "$DNSD/raw.txt"
  while read -r d_url _; do
    case "$d_url" in http*) ;; *) continue ;; esac
    d_n=$(curl -fsL -m 90 "$d_url" 2>/dev/null | tee -a "$DNSD/raw.txt" | wc -l); say "dns list: $d_n lines from $d_url"
  done < "$DNSD/lists.txt"
  [ -r "$DNSD/block.txt" ] && cat "$DNSD/block.txt" >> "$DNSD/raw.txt"
  touch "$DNSD/allow.txt"
  awk -v af="$DNSD/allow.txt" 'FILENAME == af { allow[tolower($1)] = 1; next }
       { sub(/\r$/, ""); if ($0 ~ /^[ \t]*#/ || $0 == "") next
         d = ""; if (NF >= 2 && ($1 == "0.0.0.0" || $1 == "127.0.0.1")) d = $2; else if (NF == 1 && $1 ~ /\./ && $1 !~ /^[0-9.]+$/) d = $1
         d = tolower(d); if (d == "" || d ~ /^(localhost|local|broadcasthost|ip6-.*)$/ || d !~ /^[a-z0-9._-]+$/ || (d in allow)) next
         if (!(d in seen)) { seen[d] = 1; print "0.0.0.0 " d } }' "$DNSD/allow.txt" "$DNSD/raw.txt" | head -n "$DNS_MAX" > "$DNSD/blocklist.new"
  rm -f "$DNSD/raw.txt"
  d_total=$(wc -l < "$DNSD/blocklist.new")
  [ "$d_total" -gt 1000 ] || { rm -f "$DNSD/blocklist.new"; die "DNS lists returned only $d_total domains (no Internet?): keeping the old list"; }
  mv "$DNSD/blocklist.new" "$DNSD/blocklist.hosts"; say "dns: $d_total domains blocked"
}
dns_reload() { killall -HUP dnsmasq 2>/dev/null; }
dns_resolves() { nslookup "$1" "$(nvram get lan_ipaddr 2>/dev/null || echo 127.0.0.1)" 2>/dev/null | awk '/^Address/ && !/#/ {f=1} END{exit !f}'; }
cmd_dns() {
  mkdir -p "$DNSD"; sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    on)
      [ "$1" = yes ] || { say "This adds ONE line to $DNSMASQ_ADD (addn-hosts=$DNSD/blocklist.hosts) and restarts dnsmasq."
        say "Upstream DNS (NextDNS/stubby/DoT), DHCP and forwarding are not touched. It tests DNS after the restart and removes the line again by itself if lookups fail."
        say "Run:  cerberus dns on yes"; return; }
      need_root; [ -s "$DNSD/blocklist.hosts" ] || dns_build
      mkdir -p /jffs/configs; touch "$DNSMASQ_ADD" 2>/dev/null || die "cannot write $DNSMASQ_ADD (is 'JFFS custom scripts and configs' enabled?). Nothing was changed."
      grep -q "# Cerberus DNS" "$DNSMASQ_ADD" || echo "addn-hosts=$DNSD/blocklist.hosts # Cerberus DNS" >> "$DNSMASQ_ADD"
      grep -q "# Cerberus DNS" "$DNSMASQ_ADD" 2>/dev/null || die "could not write the dnsmasq line to $DNSMASQ_ADD. Nothing was changed."
      service restart_dnsmasq >/dev/null 2>&1; sleep 6
      if dns_resolves example.com; then
        if nslookup doubleclick.net "$(nvram get lan_ipaddr 2>/dev/null || echo 127.0.0.1)" 2>/dev/null | grep -q '0\.0\.0\.0'; then
          say "DNS blocking is ON ($(wc -l < "$DNSD/blocklist.hosts") domains) and verified: doubleclick.net answers 0.0.0.0."
        else say "dnsmasq restarted and normal lookups work, but the block did not take effect yet. Wait 30 seconds, then run: cerberus dns test doubleclick.net"; fi
      else sed -i '/# Cerberus DNS/d' "$DNSMASQ_ADD"; service restart_dnsmasq >/dev/null 2>&1; die "DNS lookups failed after the change, so it was undone automatically. Nothing is blocked."; fi ;;
    off) sed -i '/# Cerberus DNS/d' "$DNSMASQ_ADD" 2>/dev/null; service restart_dnsmasq >/dev/null 2>&1; say "DNS blocking OFF (line removed, dnsmasq restarted)" ;;
    update) dns_build; dns_reload ;;
    block) [ -n "$1" ] || die "dns block <domain>"; echo "0.0.0.0 $(lower "$1")" >> "$DNSD/block.txt"; echo "0.0.0.0 $(lower "$1")" >> "$DNSD/blocklist.hosts"; dns_reload; say "blocked $1" ;;
    allow) [ -n "$1" ] || die "dns allow <domain>"; echo "$(lower "$1")" >> "$DNSD/allow.txt"; grep -v " $(lower "$1")\$" "$DNSD/blocklist.hosts" > "$DNSD/b.tmp"; mv "$DNSD/b.tmp" "$DNSD/blocklist.hosts"; dns_reload; say "allowed $1 (kept out of every list)" ;;
    test) [ -n "$1" ] || die "dns test <domain>"
      if grep -q " $(lower "$1")\$" "$DNSD/blocklist.hosts" 2>/dev/null; then say "$1 is in the block list"; else say "$1 is not in the block list"; fi
      ans=$(nslookup "$1" "$(nvram get lan_ipaddr 2>/dev/null || echo 127.0.0.1)" 2>/dev/null | awk '/^Address/ && !/#/ {print $NF; exit}')
      if [ "$ans" = "0.0.0.0" ]; then say "the router answers 0.0.0.0 (blocked)"; elif [ -n "$ans" ]; then say "the router answers $ans (not blocked)"; else say "the router gives no answer"; fi ;;
    force)
      case "$1" in
        on) [ -f "$BASE/guard.armed" ] || die "forcing DNS can cut off devices that use their own DNS. Arm the safety net first:  cerberus guard 5   then run dns force on again"
            sed -i '/^DNS_FORCE=/d' "$CONF" 2>/dev/null; echo "DNS_FORCE=1" >> "$CONF"; DNS_FORCE=1; build_dns_force
            say "all LAN DNS lookups now go through the router. If something broke, wait for the guard or run: cerberus dns force off. If all is fine: cerberus confirm" ;;
        off) sed -i '/^DNS_FORCE=/d' "$CONF" 2>/dev/null; DNS_FORCE=0; build_dns_force; say "DNS forcing OFF" ;;
        *) die "dns force on|off" ;;
      esac ;;
    status|"") say "DNS blocking: $(grep -q '# Cerberus DNS' "$DNSMASQ_ADD" 2>/dev/null && echo ON || echo off), $(nlines "$DNSD/blocklist.hosts") domains, force router DNS: $([ "$DNS_FORCE" = 1 ] && echo ON || echo off)" ;;
    *) die "dns on yes | off | update | block D | allow D | test D | force on|off | status" ;;
  esac
}
build_dns_force() {
  iptables -t nat -D PREROUTING -i 'br+' -j CERBERUS_DNS 2>/dev/null
  iptables -t nat -F CERBERUS_DNS 2>/dev/null; iptables -t nat -X CERBERUS_DNS 2>/dev/null
  iptables -D FORWARD -j CERBERUS_DOT 2>/dev/null; iptables -F CERBERUS_DOT 2>/dev/null; iptables -X CERBERUS_DOT 2>/dev/null
  [ "$DNS_FORCE" = 1 ] || return 0
  lan=$(nvram get lan_ipaddr 2>/dev/null); [ -n "$lan" ] || return 0
  iptables -t nat -N CERBERUS_DNS
  iptables -t nat -A CERBERUS_DNS -d "$lan" -j RETURN
  iptables -t nat -A CERBERUS_DNS -p udp --dport 53 -j DNAT --to-destination "$lan"
  iptables -t nat -A CERBERUS_DNS -p tcp --dport 53 -j DNAT --to-destination "$lan"
  iptables -t nat -I PREROUTING 1 -i 'br+' -j CERBERUS_DNS
  iptables -N CERBERUS_DOT 2>/dev/null
  iptables -A CERBERUS_DOT -i 'br+' -p tcp --dport 853 -j REJECT --reject-with tcp-reset
  iptables -I FORWARD 1 -j CERBERUS_DOT
}

# ---------------------------------------------------------------- why, decisions, audit
cmd_why() {
  w="$1"; valid_target "$w" || die "why <ip>"
  say "Why: $w"
  is_private "$w" && { say "  private/LAN address: never blocked"; return; }
  ipset test cf_allow "$w" 2>/dev/null && say "  ALLOWED: it is on the whitelist / is the router or its DNS"
  ipset test cf_block "$w" 2>/dev/null && { say "  BANNED: $(grep "|$w|" "$BASE/bans.log" 2>/dev/null | tail -1 | awk -F'|' '{d = ($3 == 0) ? "PERMANENTLY" : "for " $3 "s"; cmd = "date -d @" $1 " 2>/dev/null"; cmd | getline t; close(cmd); printf "by %s (%s) %s, since %s", $4, $5, d, (t != "" ? t : $1)}')"; hit=1; }
  ipset test cf_feed "$w" 2>/dev/null && { say "  BLOCKED by a threat feed (inside the feed list)"; hit=1; }
  ipset test cf_geo "$w" 2>/dev/null && { say "  BLOCKED by a country block"; hit=1; }
  [ -z "$hit" ] && say "  not blocked by anything Cerberus has loaded"
}
cmd_decisions() {
  case "$1" in
    add) shift; cmd_ban "$@" ;;
    delete) shift; cmd_unban "$@" ;;
    *) printf '%-18s %-10s %-10s %-12s %s\n' VALUE TYPE ORIGIN SCENARIO LEFT
       ipset save cf_block 2>/dev/null | awk '$1=="add"{t=0; for(i=4;i<=NF;i++) if($i=="timeout") t=$(i+1); print $3, t}' | head -n 200 | while read -r dv dt; do
         dl=$(grep "|$dv|" "$BASE/bans.log" 2>/dev/null | tail -1)
         printf '%-18s %-10s %-10s %-12s %s\n' "$dv" ban "$(echo "$dl" | awk -F'|' '{print ($4==""?"crowdsec":$4)}')" "$(echo "$dl" | awk -F'|' '{print ($5==""?"-":$5)}')" "$([ "$dt" = 0 ] && echo forever || echo "${dt}s")"
       done ;;
  esac
}
integrity_dump() { # one line per watched file / setting: HASH NAME
  for in_f in /jffs/scripts/* /jffs/configs/*; do [ -f "$in_f" ] && md5sum "$in_f" 2>/dev/null; done
  for in_k in sshd_authkeys sshd_enable sshd_wan sshd_port sshd_pass misc_http_x telnetd_enable upnp_enable wan_dns1_x wan_dns2_x dnsfilter_enable ddns_hostname_x; do
    echo "$(nvram get "$in_k" 2>/dev/null | md5sum | cut -d' ' -f1)  nvram:$in_k"
  done
}
cmd_integrity() { # check | accept: alert when scripts, configs, SSH keys or security settings change
  in_cur="$BASE/integrity.now"; integrity_dump | sort -k2 > "$in_cur"
  if [ ! -s "$BASE/integrity.base" ] || [ "$1" = "accept" ]; then mv "$in_cur" "$BASE/integrity.base"; say "integrity baseline saved: $(wc -l < "$BASE/integrity.base") items watched"; return 0; fi
  in_diff=$(diff "$BASE/integrity.base" "$in_cur" | awk '/^[<>]/{print $3}' | sort -u | tr '\n' ' ')
  if [ -n "$in_diff" ]; then
    say "CHANGED: $in_diff"; tg_send "router files/settings changed: $in_diff"
    mv "$in_cur" "$BASE/integrity.base"      # alert once per change
  else say "integrity: no changes ($(wc -l < "$in_cur") items watched)"; rm -f "$in_cur"; fi
}

cmd_audit() {
  say "Router self-check (things attackers use):"
  chk() { v=$(nvram get "$1" 2>/dev/null); [ "$v" = "$2" ] && say "  WARNING: $3  ($1=$2)" || say "  ok: $4"; }
  chk misc_http_x 1 "router admin page is reachable from the Internet" "admin page is not exposed to the Internet"
  chk sshd_wan 1 "SSH is reachable from the Internet" "SSH is not exposed to the Internet"
  chk telnetd_enable 1 "telnet is on" "telnet is off"
  chk upnp_enable 1 "UPnP is on (devices can open ports on their own)" "UPnP is off"
  chk misc_ping_x 1 "the router answers pings from the Internet" "no ping from the Internet"
  chk wan_ping 1 "the router answers pings from the Internet" "no ping from the Internet"
  chk fw_enable_x 0 "the Asus firewall is OFF" "the Asus firewall is on"
  chk sshd_pass 1 "SSH accepts passwords (use keys, then turn password login off)" "SSH password login is off"
  chk sshd_port 22 "SSH is on the default port 22 (a different port cuts bot noise)" "SSH is not on port 22"
  chk http_username admin "the admin account is still named admin (rename it)" "admin account was renamed"
  chk wps_enable 1 "WPS is on (weak; turn it off)" "WPS is off"
}

# ---------------------------------------------------------------- IoT firewall
mac_of_ip() {
  m=$(awk -v ip="$1" '$3==ip{print $2; exit}' "$LEASES" 2>/dev/null)
  [ -z "$m" ] && m=$(awk -v ip="$1" '$1==ip && $4!="00:00:00:00:00:00"{print $4; exit}' "$ARPF" 2>/dev/null)
  lower "$m"
}
name_of_mac() { awk -v m="$1" 'tolower($2)==m{print ($4=="*"?"-":$4); exit}' "$LEASES" 2>/dev/null; }
ip_of_mac() { awk -v m="$1" 'tolower($2)==m{print $3; exit}' "$LEASES" 2>/dev/null; }
iot_mode_of() { awk -v m="$1" '$1==m{print $2; exit}' "$BASE/iot.txt" 2>/dev/null; }

iot_resolve() { # mac | ip | hostname -> mac
  if valid_mac "$1"; then lower "$1"; return; fi
  if valid_target "$1"; then mac_of_ip "$1"; return; fi
  awk -v h="$1" 'tolower($4)==tolower(h){print tolower($2); exit}' "$LEASES" 2>/dev/null
}

iot_set() { # mac mode name
  [ -f "$BASE/iot.txt" ] || : > "$BASE/iot.txt"
  grep -v "^$1 " "$BASE/iot.txt" > "$BASE/iot.tmp"; mv "$BASE/iot.tmp" "$BASE/iot.txt"
  echo "$1 $2 $3" >> "$BASE/iot.txt"
  load_iot
}

cmd_iot() {
  sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    add|mode)
      [ -n "$1" ] || die "usage: iot add <mac|ip|hostname> [cloud|local|block] [name]"
      mac=$(iot_resolve "$1"); valid_mac "$mac" || die "could not find a MAC for '$1' (is the device connected? try: iot discover)"
      mode="${2:-cloud}"; case "$mode" in cloud|local|block) ;; *) die "mode must be cloud, local or block" ;; esac
      nm="${3:-$(name_of_mac "$mac")}"; [ -n "$nm" ] || nm="-"
      iot_set "$mac" "$mode" "$nm"; mark_known "$mac"
      case "$mode" in
        cloud) say "$mac ($nm): CLOUD - Internet only on ports $IOT_PORTS, never to bad IPs, no new connections into your LAN subnets (routed)" ;;
        local) say "$mac ($nm): LOCAL ONLY - no Internet at all" ;;
        block) say "$mac ($nm): QUARANTINED - no Internet and no routed LAN access" ;;
      esac ;;
    remove|approve)
      mac=$(iot_resolve "$1"); valid_mac "$mac" || die "unknown device '$1'"
      if [ "$sub" = approve ] && [ -n "$2" ]; then iot_set "$mac" "$2" "$(name_of_mac "$mac")"; mark_known "$mac"; say "approved $mac as $2"; return; fi
      [ -f "$BASE/iot.txt" ] && { grep -v "^$mac " "$BASE/iot.txt" > "$BASE/iot.tmp"; mv "$BASE/iot.tmp" "$BASE/iot.txt"; }
      load_iot; mark_known "$mac"; say "$mac is now a normal device (only the global bad-IP blocks apply)" ;;
    list|"")
      [ -s "$BASE/iot.txt" ] || say "(no IoT devices yet)  add one: iot add <mac|ip|hostname> cloud"
      while read -r mac mode nm; do printf '%-18s %-6s %-16s %s\n' "$mac" "$mode" "$(ip_of_mac "$mac")" "$nm"; done < "$BASE/iot.txt" 2>/dev/null ;;
    discover)
      say "Devices on your network (* = has an IoT policy):"
      while read -r _ mac ip host _; do
        mk=" "; [ -n "$(iot_mode_of "$(lower "$mac")")" ] && mk="*"
        printf '%s %-18s %-16s %s\n' "$mk" "$(lower "$mac")" "$ip" "$host"
      done < "$LEASES" 2>/dev/null ;;
    ports) [ -n "$1" ] || die "usage: iot ports 53,80,123,443,8883"; echo "$1" | grep -Eq '^[0-9,]+$' || die "numbers separated by commas"
           sed -i '/^IOT_PORTS=/d' "$CONF" 2>/dev/null; echo "IOT_PORTS=\"$1\"" >> "$CONF"; IOT_PORTS="$1"; build_rules; say "cloud devices may use TCP ports: $1" ;;
    newdevices) case "$1" in alert|cloud|block) sed -i '/^NEWDEV_MODE=/d' "$CONF" 2>/dev/null; echo "NEWDEV_MODE=\"$1\"" >> "$CONF"; say "new devices: $1" ;; *) die "iot newdevices alert|cloud|block" ;; esac ;;
    log) grep CERBERUS-IOT "$LOG" 2>/dev/null | tail -n 30 ;;
    *) die "iot list | add | mode | remove | approve | discover | ports | newdevices | log" ;;
  esac
}

mark_known() { grep -qx "$1" "$BASE/known.txt" 2>/dev/null || echo "$1" >> "$BASE/known.txt"; }

cmd_newdevices() {  # every minute: tell me about devices that joined
  [ -r "$LEASES" ] || return 0
  first=0; [ -f "$BASE/known.txt" ] || { first=1; : > "$BASE/known.txt"; }
  while read -r _ mac ip host _; do
    m=$(lower "$mac"); valid_mac "$m" || continue
    if [ "$first" = 1 ]; then mark_known "$m"; continue; fi
    grep -qx "$m" "$BASE/known.txt" && continue
    mark_known "$m"
    case "$NEWDEV_MODE" in
      block) iot_set "$m" block "NEW-$host"; tg_send "NEW device $m $ip $host QUARANTINED. Approve with: iot approve $m" ;;
      cloud) iot_set "$m" cloud "$host"; tg_send "NEW device $m $ip $host joined (cloud-only policy applied)" ;;
      *) tg_send "NEW device $m $ip $host joined your network" ;;
    esac
    say "new device: $m $ip $host ($NEWDEV_MODE)"
  done < "$LEASES"
}

# ---------------------------------------------------------------- strict ports and open-port watcher
STRICTF="$BASE/strict.txt"
valid_port() { echo "$1" | grep -Eq '^[0-9]{1,5}$' && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
strict_list() { [ -r "$STRICTF" ] && grep -E '^[0-9]+$' "$STRICTF" | sort -n -u | tr '\n' ',' | sed 's/,$//'; }
port_chunks() { # "a,b,c,..." -> one comma list per line, at most 15 ports each (iptables multiport limit)
  echo "$1" | tr ',' '\n' | grep -E '^[0-9]+$' | awk '{ l = (n % 15 == 0) ? $0 : l "," $0; n++; if (n % 15 == 0) print l } END { if (n % 15) print l }'
}
set_conf() { sed -i "/^$1=/d" "$CONF" 2>/dev/null; echo "$1=\"$2\"" >> "$CONF"; }
strict_add() { # port.. (no rebuild)
  for sa_p in "$@"; do valid_port "$sa_p" || die "port $sa_p: give numbers 1-65535"; done
  for sa_p in "$@"; do
    grep -qx "$sa_p" "$STRICTF" 2>/dev/null && continue
    [ "$(nlines "$STRICTF")" -lt 60 ] || die "at most 60 strict ports"
    echo "$sa_p" >> "$STRICTF"
  done
  return 0
}
cmd_strict() {
  sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    add)
      [ $# -gt 0 ] || die "usage: strict add 22 8443 ...   (Internet connections only from whitelisted IPs)"
      need_root
      for sc_p in "$@"; do valid_port "$sc_p" || die "port $sc_p: give numbers 1-65535"; done
      sc_me=$(echo "$SSH_CLIENT" | awk '{print $1}')        # never lock out the remote session you are using now
      if valid_target "$sc_me" && ! is_private "$sc_me"; then
        awk -v ip="$sc_me" '$1==ip{f=1} END{exit !f}' "$BASE/allow.txt" 2>/dev/null || echo "$sc_me" >> "$BASE/allow.txt"; ipset add -exist cf_allow "$sc_me"
        say "whitelisted your current SSH address $sc_me so you stay connected"
      fi
      strict_add "$@"; build_rules
      say "strict ports: $(strict_list). From the Internet only whitelisted IPs may connect; anyone else is dropped and banned."
      say "Your LAN is never affected. Whitelist your other remote IPs first:  whitelist add IP" ;;
    remove)
      [ $# -gt 0 ] || die "usage: strict remove PORT.."
      for sr_p in "$@"; do valid_port "$sr_p" || die "port $sr_p: give numbers 1-65535"; done
      for sr_p in "$@"; do grep -vx "$sr_p" "$STRICTF" > "$STRICTF.tmp" 2>/dev/null; mv "$STRICTF.tmp" "$STRICTF"; done
      build_rules; say "strict ports: $(strict_list)" ;;
    udp)
      su_a="$1"; [ $# -gt 0 ] && shift
      case "$su_a" in
        add) [ $# -gt 0 ] || die "usage: strict udp add PORT.."
             for su_p in "$@"; do valid_port "$su_p" || die "port $su_p: give numbers 1-65535"; done
             for su_p in "$@"; do grep -qx "$su_p" "$BASE/strict_udp.txt" 2>/dev/null || echo "$su_p" >> "$BASE/strict_udp.txt"; done
             build_rules; say "strict UDP ports: $(strict_udp_list)   (new UDP flows from non-whitelisted IPs are dropped; replies to your own traffic pass. Keep WireGuard 51820 out unless every VPN client is whitelisted)" ;;
        remove) for su_p in "$@"; do valid_port "$su_p" || die "port $su_p: give numbers 1-65535"; done
             for su_p in "$@"; do grep -vx "$su_p" "$BASE/strict_udp.txt" > "$BASE/su.tmp" 2>/dev/null; mv "$BASE/su.tmp" "$BASE/strict_udp.txt"; done
             build_rules; say "strict UDP ports: $(strict_udp_list)" ;;
        auto) case "$1" in on) set_conf PORTWATCH_UDP 1 ;; off) set_conf PORTWATCH_UDP 0 ;; *) die "strict udp auto on|off" ;; esac
             say "new UDP port forwards are $([ "$1" = on ] && echo 'locked automatically (strict mode)' || echo 'only reported')" ;;
        *) say "strict UDP ports: $(strict_udp_list)   auto-lock new UDP forwards: $([ "$PORTWATCH_UDP" = 1 ] && echo on || echo off)" ;;
      esac ;;
    lan) cmd_lan "$@" ;;
    list|"") say "strict ports: $(strict_list)   UDP: $(strict_udp_list)"; say "(Internet -> these ports: whitelist only, others dropped + banned. IPv6: dropped. LAN unaffected.)"
             [ -z "$(strict_list)" ] || say "connections dropped so far: $(iptables -t raw -L CERBERUS_STRICT -nvx 2>/dev/null | awk '$3=="DROP"{t+=$1} END{print t+0}')" ;;
    *) die "strict list | add PORT.. | remove PORT.. | udp add|remove|auto | lan on|off|list|trust|untrust|ports" ;;
  esac
}

pw_now() { # every listener not bound to loopback (proto/port) + every Internet port forward (fwd/proto/port)
  # TCP listeners only (UDP sockets come and go all the time); short-lived ones are filtered out by pw_check
  { netstat -lnt 2>/dev/null | awk '$1 ~ /^tcp/ && $6 == "LISTEN" { a = $4; p = a; sub(/.*:/, "", p); h = a; sub(/:[^:]*$/, "", h)
        if (h ~ /^127\./ || h == "::1" || h == "::ffff:127.0.0.1") next
        print "tcp/" p }'
    iptables -t nat -S 2>/dev/null | grep -E '^-A (VSERVER|VUPNP) ' | awk '{ pr = "tcp"; ps = ""
        for (i = 1; i <= NF; i++) { if ($i == "-p") pr = $(i + 1); if ($i == "--dport" || $i == "--dports") ps = $(i + 1) }
        if (ps == "") next; t = ($2 == "VUPNP") ? "upnp/" : "fwd/"; n = split(ps, a, ","); for (j = 1; j <= n; j++) print t pr "/" a[j] }'
  } | sort -u
}
pw_desc() { # key -> human text
  case "$1" in
    fwd/*) echo "port forward $(echo "$1" | cut -d/ -f2-) (Internet -> LAN device)" ;;
    upnp/*) echo "UPnP port forward $(echo "$1" | cut -d/ -f2-) (opened by a LAN device by itself)" ;;
    *) echo "router listener $1" ;;
  esac
}
pw_check() { # one check at a time (tick runs it twice a minute)
  mkdir "$BASE/pw.lock" 2>/dev/null || { [ -n "$(find "$BASE/pw.lock" -mmin +5 2>/dev/null)" ] && rmdir "$BASE/pw.lock"; return 0; }
  pw_check_run; rmdir "$BASE/pw.lock" 2>/dev/null; return 0
}
pw_check_run() { # alert on new listeners / forwards; in strict mode lock new TCP ones (and UDP forwards if PORTWATCH_UDP=1)
  [ "$PORTWATCH" = off ] && return 0
  pw_now > "$BASE/ports.now" 2>/dev/null
  [ -s "$BASE/ports.base" ] || { cp "$BASE/ports.now" "$BASE/ports.base"; rm -f "$BASE/ports.now"; return 0; }   # first run = baseline
  pw_rebuild=0; : > "$BASE/ports.seen"
  while read -r pw_k; do
    grep -qx "$pw_k" "$BASE/ports.base" && continue
    echo "$pw_k" >> "$BASE/ports.seen"
    grep -qx "$pw_k" "$BASE/ports.pending" 2>/dev/null || continue   # must still be open one minute later (skips throw-away sockets)
    echo "$pw_k" >> "$BASE/ports.base"                    # alert once per new port
    pw_p=${pw_k##*/}; pw_act="alert"
    case "$pw_k" in tcp/*|fwd/tcp/*)
      if [ "$PORTWATCH" = strict ] && valid_port "$pw_p" && ! echo ",$PORTS_PUBLIC," | grep -q ",$pw_p,"; then
        if grep -qx "$pw_p" "$STRICTF" 2>/dev/null; then pw_act="already strict"
        elif ( strict_add "$pw_p" ) >/dev/null 2>&1; then strict_add "$pw_p"; pw_rebuild=1; pw_act="locked to whitelist"
        else pw_act="NOT locked (strict list full)"; fi
      fi ;;
    fwd/udp/*)
      if [ "$PORTWATCH" = strict ] && [ "$PORTWATCH_UDP" = 1 ] && valid_port "$pw_p" && ! echo ",$PORTS_PUBLIC," | grep -q ",$pw_p,"; then
        grep -qx "$pw_p" "$BASE/strict_udp.txt" 2>/dev/null || { echo "$pw_p" >> "$BASE/strict_udp.txt"; pw_rebuild=1; }
        pw_act="locked to whitelist (UDP)"
      fi ;;
    esac
    say "NEW open port: $(pw_desc "$pw_k") -> $pw_act"
    logger -t cerberus "NEW open port: $pw_k -> $pw_act" 2>/dev/null
    tg_send "NEW open port: $(pw_desc "$pw_k") -> $pw_act"
  done < "$BASE/ports.now"
  mv "$BASE/ports.seen" "$BASE/ports.pending"; rm -f "$BASE/ports.now"
  # rebuild only when Cerberus's rules are in place: never undo panic or the guard's rollback
  [ "$pw_rebuild" = 1 ] && iptables -t raw -C PREROUTING -i "$(wan_if)" -j CERBERUS_IN 2>/dev/null && build_rules
  return 0
}
cmd_ports() {
  sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    list|"")
      say "open-port watcher: $PORTWATCH   public (never auto-locked): ${PORTS_PUBLIC:-none}   strict: $(strict_list)"
      pw_now | while read -r pl_k; do
        pl_t="known"; grep -qx "$pl_k" "$BASE/ports.base" 2>/dev/null || pl_t="NEW"
        grep -qx "${pl_k##*/}" "$STRICTF" 2>/dev/null && case "$pl_k" in tcp/*|fwd/tcp/*|upnp/tcp/*) pl_t="$pl_t, strict" ;; esac
        printf '  %-18s %s\n' "$pl_k" "$pl_t"
      done ;;
    check) [ -d "$BASE/pw.lock" ] && say "a check is already running; try again in a few seconds"; pw_check ;;
    audit) cmd_ports_audit ;;
    baseline) pw_now > "$BASE/ports.base"; say "baseline: $(nlines "$BASE/ports.base") listeners/forwards accepted as known" ;;
    accept)
      [ $# -gt 0 ] || die "usage: ports accept PORT.."
      for pa_p in "$@"; do
        valid_port "$pa_p" || die "port $pa_p: give numbers 1-65535"
        for pa_k in tcp/$pa_p fwd/tcp/$pa_p fwd/udp/$pa_p upnp/tcp/$pa_p upnp/udp/$pa_p; do grep -qx "$pa_k" "$BASE/ports.base" 2>/dev/null || echo "$pa_k" >> "$BASE/ports.base"; done
      done; say "accepted: $*" ;;
    mode)
      case "$1" in
        alert|strict|off) set_conf PORTWATCH "$1"; PORTWATCH="$1"; say "open-port watcher: $1" ;;
        "") say "open-port watcher: $PORTWATCH  (alert | strict | off)" ;;
        *) die "ports mode alert|strict|off" ;;
      esac
      [ "$1" != strict ] || say "new TCP listeners and port forwards are now locked to your whitelist automatically (UPnP forwards only alert; LAN unaffected)" ;;
    public)
      pp_a="$1"; [ $# -gt 0 ] && shift
      case "$pp_a" in add|remove) ;; *) die "ports public add|remove PORT.." ;; esac
      pp_l=$(echo "$PORTS_PUBLIC" | tr ',' '\n')
      for pp_p in "$@"; do
        valid_port "$pp_p" || die "port $pp_p: give numbers 1-65535"
        pp_l=$(echo "$pp_l" | grep -vx "$pp_p"); [ "$pp_a" = add ] && pp_l="$pp_l
$pp_p"
      done
      PORTS_PUBLIC=$(echo "$pp_l" | grep -E '^[0-9]+$' | sort -n -u | tr '\n' ',' | sed 's/,$//')
      set_conf PORTS_PUBLIC "$PORTS_PUBLIC"; say "public ports (alert only): ${PORTS_PUBLIC:-none}" ;;
    *) die "ports list | check | audit | baseline | accept PORT.. | mode alert|strict|off | public add|remove PORT.." ;;
  esac
}

# ---------------------------------------------------------------- LAN admin lock, UPnP guard, UDP + IPv6 strict
# lan.txt  : trusted LAN devices (MAC or IP per line) that may use the router admin ports when STRICT_LAN=1
# upnp.txt : devices (MAC per line) that may ask the router for port forwards when UPNP_MODE=approved
admin_ports() { # SSH + web UI ports of the router (LAN_ADMIN_PORTS overrides)
  if [ -n "$LAN_ADMIN_PORTS" ]; then echo "$LAN_ADMIN_PORTS"; return; fi
  for ap_p in "$(nvram get sshd_port 2>/dev/null)" "$(nvram get http_lanport 2>/dev/null)" "$(nvram get https_lanport 2>/dev/null)"; do
    valid_port "$ap_p" && echo "$ap_p"
  done | sort -n -u | tr '\n' ',' | sed 's/,$//'
}
strict_udp_list() { [ -r "$BASE/strict_udp.txt" ] && grep -E '^[0-9]+$' "$BASE/strict_udp.txt" | sort -n -u | tr '\n' ',' | sed 's/,$//'; }
load_trusted() { # lan.txt -> cf_lan_mac / cf_lan_ip, upnp.txt -> cf_upnp_mac
  ipset flush cf_lan_mac 2>/dev/null; ipset flush cf_lan_ip 2>/dev/null; ipset flush cf_upnp_mac 2>/dev/null
  [ -r "$BASE/lan.txt" ] && while read -r lt_x _; do
    if valid_mac "$lt_x"; then ipset add -exist cf_lan_mac "$(lower "$lt_x")"; elif valid_target "$lt_x"; then ipset add -exist cf_lan_ip "$lt_x"; fi
  done < "$BASE/lan.txt"
  [ -r "$BASE/upnp.txt" ] && while read -r lt_x _; do valid_mac "$lt_x" && ipset add -exist cf_upnp_mac "$(lower "$lt_x")"; done < "$BASE/upnp.txt"
  return 0
}
upnp_http_port() { netstat -lntp 2>/dev/null | awk '/miniupnpd/ { p = $4; sub(/.*:/, "", p); print p; exit }'; }
upnp_refresh() { # miniupnpd picks a new control port when it restarts: keep the guard on it
  ur_p=$(upnp_http_port); valid_port "$ur_p" || return 0
  iptables -S CERBERUS_LAN_IN 2>/dev/null | grep -- '-p tcp' | grep -- '-j CERBERUS_UPNP' | grep -v -- "--dport $ur_p " | sed 's/^-A /-D /' |
    while read -r ur_r; do eval "iptables $ur_r" 2>/dev/null; done              # old control ports
  iptables -C CERBERUS_LAN_IN -p tcp --dport "$ur_p" -j CERBERUS_UPNP 2>/dev/null || iptables -A CERBERUS_LAN_IN -p tcp --dport "$ur_p" -j CERBERUS_UPNP
}

build_extra() { # called from build_rules
  WAN=${WAN:-$(wan_if)}
  # --- UDP strict ports: NEW flows only (replies to your own traffic pass), logged but never banned
  iptables -t mangle -D PREROUTING -i "$WAN" -j CERBERUS_STRICTU 2>/dev/null
  chain_reset mangle CERBERUS_STRICTU
  if [ -n "$(strict_udp_list)" ]; then
    iptables -t mangle -A CERBERUS_STRICTU -m set --match-set cf_allow src -j RETURN
    for su_chunk in $(port_chunks "$(strict_udp_list)"); do
      iptables -t mangle -A CERBERUS_STRICTU -p udp -m conntrack --ctstate NEW -m multiport --dports "$su_chunk" \
        -m limit --limit 10/min --limit-burst 5 -j LOG --log-prefix "CERBERUS-UDPLOCK "
      iptables -t mangle -A CERBERUS_STRICTU -p udp -m conntrack --ctstate NEW -m multiport --dports "$su_chunk" -j DROP
    done
    iptables -t mangle -I PREROUTING 1 -i "$WAN" -j CERBERUS_STRICTU
  fi
  # --- IPv6 twin of the strict ports (no IPv6 whitelist on the router: every Internet source is dropped)
  if have ip6tables; then
    ip6tables -t mangle -D PREROUTING -i "$WAN" -j CERBERUS_STRICT6 2>/dev/null
    ip6tables -t mangle -N CERBERUS_STRICT6 2>/dev/null; ip6tables -t mangle -F CERBERUS_STRICT6 2>/dev/null
    s6_rules=0
    for s6_chunk in $(port_chunks "$(strict_list)"); do
      ip6tables -t mangle -A CERBERUS_STRICT6 -p tcp -m conntrack --ctstate NEW -m multiport --dports "$s6_chunk" -j DROP 2>/dev/null && s6_rules=1
    done
    for s6_chunk in $(port_chunks "$(strict_udp_list)"); do
      ip6tables -t mangle -A CERBERUS_STRICT6 -p udp -m conntrack --ctstate NEW -m multiport --dports "$s6_chunk" -j DROP 2>/dev/null && s6_rules=1
    done
    [ "$s6_rules" = 1 ] && ip6tables -t mangle -I PREROUTING 1 -i "$WAN" -j CERBERUS_STRICT6 2>/dev/null
  fi
  # --- LAN admin lock: router SSH / web UI only from trusted LAN devices (STRICT_LAN=1)
  iptables -D INPUT -i 'br+' -j CERBERUS_LAN_IN 2>/dev/null
  chain_reset filter CERBERUS_LAN_IN; chain_reset filter CERBERUS_LAN
  # IPv6 LAN lock: always remove every old jump first (lock off, or admin ports changed)
  ip6tables -S INPUT 2>/dev/null | grep -- '-j CERBERUS_LAN6' | sed 's/^-A /-D /' | while read -r rx_r; do eval "ip6tables $rx_r" 2>/dev/null; done
  ip6tables -F CERBERUS_LAN6 2>/dev/null
  if [ "$STRICT_LAN" = 1 ] && [ -n "$(admin_ports)" ]; then
    iptables -A CERBERUS_LAN -m set --match-set cf_lan_mac src -j RETURN
    iptables -A CERBERUS_LAN -m set --match-set cf_lan_ip src -j RETURN
    iptables -A CERBERUS_LAN -m limit --limit 10/min --limit-burst 5 -j LOG --log-prefix "CERBERUS-LAN "
    iptables -A CERBERUS_LAN -j DROP
    iptables -A CERBERUS_LAN_IN -p tcp --syn -m multiport --dports "$(admin_ports)" -j CERBERUS_LAN
    if have ip6tables; then          # same lock over IPv6 (link-local / ULA): trusted MACs only
      ip6tables -N CERBERUS_LAN6 2>/dev/null; ip6tables -F CERBERUS_LAN6 2>/dev/null
      if ip6tables -A CERBERUS_LAN6 -m set --match-set cf_lan_mac src -j RETURN 2>/dev/null; then   # no trusted-MAC rule = no DROP
        ip6tables -A CERBERUS_LAN6 -j DROP 2>/dev/null
        ip6tables -I INPUT 1 -i 'br+' -p tcp --syn -m multiport --dports "$(admin_ports)" -j CERBERUS_LAN6 2>/dev/null
      fi
    fi
  fi
  # --- UPnP guard: who may ask the router for port forwards (SSDP 1900, NAT-PMP/PCP 5351, miniupnpd HTTP)
  chain_reset filter CERBERUS_UPNP
  case "$UPNP_MODE" in
    approved|off)
      [ "$UPNP_MODE" = approved ] && iptables -A CERBERUS_UPNP -m set --match-set cf_upnp_mac src -j RETURN
      iptables -A CERBERUS_UPNP -m limit --limit 10/min --limit-burst 5 -j LOG --log-prefix "CERBERUS-UPNP "
      iptables -A CERBERUS_UPNP -j DROP ;;
    *)  # all: every device may use UPnP, except IoT devices (they never need port forwards)
      for up_s in cf_iot_cloud cf_iot_local cf_iot_block; do iptables -A CERBERUS_UPNP -m set --match-set "$up_s" src -j DROP; done ;;
  esac
  iptables -A CERBERUS_LAN_IN -p udp -m multiport --dports 1900,5351 -j CERBERUS_UPNP
  up_p=$(upnp_http_port); valid_port "$up_p" && iptables -A CERBERUS_LAN_IN -p tcp --dport "$up_p" -j CERBERUS_UPNP
  iptables -I INPUT 1 -i 'br+' -j CERBERUS_LAN_IN
}
remove_extra() {
  WAN=${WAN:-$(wan_if)}
  ip6tables -t mangle -D PREROUTING -i "$WAN" -j CERBERUS_STRICT6 2>/dev/null
  ip6tables -t mangle -F CERBERUS_STRICT6 2>/dev/null; ip6tables -t mangle -X CERBERUS_STRICT6 2>/dev/null
  ip6tables -S INPUT 2>/dev/null | grep -- '-j CERBERUS_LAN6' | sed 's/^-A /-D /' | while read -r rx_r; do eval "ip6tables $rx_r" 2>/dev/null; done
  ip6tables -F CERBERUS_LAN6 2>/dev/null; ip6tables -X CERBERUS_LAN6 2>/dev/null
  iptables -t mangle -D PREROUTING -i "$WAN" -j CERBERUS_STRICTU 2>/dev/null
  iptables -t mangle -F CERBERUS_STRICTU 2>/dev/null; iptables -t mangle -X CERBERUS_STRICTU 2>/dev/null
  iptables -D INPUT -i 'br+' -j CERBERUS_LAN_IN 2>/dev/null
  for c in CERBERUS_LAN_IN CERBERUS_LAN CERBERUS_UPNP; do iptables -F $c 2>/dev/null; iptables -X $c 2>/dev/null; done
}

upnp_prune() { # UPNP_MODE approved/off: remove forwards that unapproved devices already made
  case "$UPNP_MODE" in approved|off) ;; *) return 0 ;; esac
  iptables -C INPUT -i 'br+' -j CERBERUS_LAN_IN 2>/dev/null || return 0      # panic / rollback: hands off
  upnp_refresh
  iptables -t nat -S VUPNP 2>/dev/null | grep '^-A VUPNP ' | grep -- '-j DNAT' | while read -r up_rule; do
    up_ip=$(echo "$up_rule" | grep -oE -- '--to-destination [0-9.]+' | awk '{print $2}')
    [ -n "$up_ip" ] || continue
    up_mac=$(mac_of_ip "$up_ip")
    if [ "$UPNP_MODE" = approved ]; then
      [ -n "$up_mac" ] || continue                     # device asleep / unknown right now: never remove on a guess
      awk -v m="$up_mac" 'tolower($1)==m{f=1} END{exit !f}' "$BASE/upnp.txt" 2>/dev/null && continue
    fi
    eval "iptables -t nat $(echo "$up_rule" | sed 's/^-A /-D /')" 2>/dev/null || continue
    up_pt=$(echo "$up_rule" | grep -oE -- '--dport [0-9]+' | awk '{print $2}')
    say "UPnP: removed port forward $up_pt -> $up_ip ($(name_of_mac "$up_mac")) (device not approved)"
    tg_send "UPnP: removed port forward $up_pt -> $up_ip $(name_of_mac "$up_mac") (not approved for UPnP)"
  done
  return 0
}

lan_alerts() { # new CERBERUS-LAN / CERBERUS-UPNP lines in the current jail chunk -> one Telegram line per device
  [ -s "$BASE/jail.chunk" ] || return 0
  grep -E "CERBERUS-(LAN|UPNP) " "$BASE/jail.chunk" 2>/dev/null | awk '{ t = ($0 ~ /CERBERUS-LAN /) ? "LAN" : "UPNP"
      if (match($0, /SRC=[0-9.]+/)) print t, substr($0, RSTART + 4, RLENGTH - 4) }' | sort -u | head -n 5 | while read -r la_t la_ip; do
    la_m=$(mac_of_ip "$la_ip"); la_n=$(name_of_mac "$la_m")
    if [ "$la_t" = LAN ]; then tg_send "LAN device $la_ip $la_m ${la_n:--} tried the router admin ports (blocked: not a trusted device)"
    else tg_send "LAN device $la_ip $la_m ${la_n:--} asked for a UPnP port forward (blocked: not approved)"; fi
  done
}

cmd_lan() { # strict lan on|off|list|trust X|untrust X|ports P,P
  sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    trust|untrust)
      [ -n "$1" ] || die "usage: strict lan $sub <mac|ip|hostname>"
      lt_m=$(iot_resolve "$1"); [ -n "$lt_m" ] || { valid_target "$1" && lt_m="$1"; }
      [ -n "$lt_m" ] || die "could not find '$1' (is it connected? try: iot discover)"
      if [ "$sub" = trust ]; then awk -v x="$(lower "$lt_m")" 'tolower($1)==x{f=1} END{exit !f}' "$BASE/lan.txt" 2>/dev/null || echo "$lt_m $(name_of_mac "$lt_m")" >> "$BASE/lan.txt"; say "trusted: $lt_m $(name_of_mac "$lt_m")"
      else awk -v x="$(lower "$lt_m")" 'tolower($1) != x' "$BASE/lan.txt" > "$BASE/lan.tmp" 2>/dev/null; mv "$BASE/lan.tmp" "$BASE/lan.txt"; say "removed: $lt_m"; fi
      load_trusted ;;
    on)
      need_root
      me_ip=$(echo "$SSH_CLIENT" | awk '{print $1}'); me_m=""
      [ -n "$me_ip" ] && is_private "$me_ip" && me_m=$(mac_of_ip "$me_ip")
      if valid_mac "$me_m"; then awk -v x="$me_m" 'tolower($1)==x{f=1} END{exit !f}' "$BASE/lan.txt" 2>/dev/null || echo "$me_m $(name_of_mac "$me_m") (added automatically: you)" >> "$BASE/lan.txt"; say "trusted this device automatically: $me_ip $me_m"; fi
      [ -s "$BASE/lan.txt" ] || die "no trusted device yet: run  strict lan trust <your PC's mac|ip|hostname>  first (or run this over SSH from your PC)"
      rm -f "$BASE/lan.reverted"; : > "$BASE/lan.pending"; set_conf STRICT_LAN 1; STRICT_LAN=1; load_trusted; build_rules; cmd_guard 5
      say "LAN admin lock ON: router ports $(admin_ports) only from: $(awk '{print $1}' "$BASE/lan.txt" | tr '\n' ' ')"
      say "Open the router web UI from your PC now. If it works, run: cerberus confirm" ;;
    off) set_conf STRICT_LAN 0; STRICT_LAN=0; build_rules; say "LAN admin lock OFF: every LAN device can reach the router admin ports again" ;;
    ports) echo "$1" | grep -Eq '^[0-9]+(,[0-9]+)*$' || die "usage: strict lan ports 56777,8443   (empty = SSH + web UI automatically)"
           set_conf LAN_ADMIN_PORTS "$1"; LAN_ADMIN_PORTS="$1"; build_rules; say "LAN admin ports: $1" ;;
    list|"") say "LAN admin lock: $([ "$STRICT_LAN" = 1 ] && echo ON || echo OFF)   admin ports: $(admin_ports)"
             say "trusted devices:"; cat "$BASE/lan.txt" 2>/dev/null || say "  (none)" ;;
    *) die "strict lan on|off|list|trust X|untrust X|ports P,P" ;;
  esac
}

cmd_upnp() {
  sub="$1"; [ $# -gt 0 ] && shift
  case "$sub" in
    mode)
      case "$1" in all|approved|off) ;; *) die "upnp mode all|approved|off" ;; esac
      set_conf UPNP_MODE "$1"; UPNP_MODE="$1"; load_trusted; build_rules; upnp_prune
      case "$1" in
        approved) say "UPnP: only approved devices may open port forwards ($(nlines "$BASE/upnp.txt") approved). Approve one: upnp approve <mac|ip|host>" ;;
        off) say "UPnP: no device may open port forwards (also turn UPnP off in the router GUI: WAN > Internet Connection)" ;;
        *) say "UPnP: every device except IoT devices may open port forwards" ;;
      esac ;;
    approve|remove)
      [ -n "$1" ] || die "usage: upnp $sub <mac|ip|hostname>"
      ua_m=$(iot_resolve "$1"); valid_mac "$ua_m" || die "could not find a MAC for '$1'"
      if [ "$sub" = approve ]; then awk -v x="$ua_m" 'tolower($1)==x{f=1} END{exit !f}' "$BASE/upnp.txt" 2>/dev/null || echo "$ua_m $(name_of_mac "$ua_m")" >> "$BASE/upnp.txt"; say "UPnP approved: $ua_m $(name_of_mac "$ua_m")"
      else awk -v x="$ua_m" 'tolower($1) != x' "$BASE/upnp.txt" > "$BASE/upnp.tmp" 2>/dev/null; mv "$BASE/upnp.tmp" "$BASE/upnp.txt"; say "UPnP approval removed: $ua_m"; upnp_prune; fi
      load_trusted ;;
    list|status|"")
      say "UPnP guard: $UPNP_MODE   (router UPnP: $([ "$(nvram get wan0_upnp_enable 2>/dev/null)" = 1 ] && echo on || echo off))"
      say "approved devices:"; cat "$BASE/upnp.txt" 2>/dev/null || say "  (none)"
      say "current UPnP port forwards:"
      iptables -t nat -S VUPNP 2>/dev/null | grep -- '-j DNAT' | awk '{ pr = ""; pt = ""; to = ""; for (i = 1; i <= NF; i++) { if ($i == "-p") pr = $(i+1); if ($i == "--dport") pt = $(i+1); if ($i == "--to-destination") to = $(i+1) } print "  " pr "/" pt " -> " to }' ;;
    *) die "upnp status | mode all|approved|off | approve <mac|ip|host> | remove <mac|ip|host>" ;;
  esac
}

cmd_ports_audit() { # every router listener: which program, where it runs from, anything odd
  say "router listeners (program and where it runs from):"
  netstat -lntup 2>/dev/null | awk '$1 ~ /^(tcp|udp)/ { a = $4; p = a; sub(/.*:/, "", p); h = a; sub(/:[^:]*$/, "", h)
      if (h ~ /^127\./ || h == "::1") next; pp = $NF; if (pp !~ /^[0-9]+\//) pp = $(NF); print $1, p, pp }' | sort -u |
  while read -r au_pr au_p au_pp; do
    au_pid=${au_pp%%/*}; au_nm=${au_pp#*/}; au_exe=""
    echo "$au_pid" | grep -Eq '^[0-9]+$' && au_exe=$(readlink "/proc/$au_pid/exe" 2>/dev/null)
    au_f="ok"
    case "$au_exe" in
      "") au_f="?" ;;
      *" (deleted)") au_f="SUSPICIOUS: program file was deleted while running" ;;
      /tmp/*|/var/*|/jffs/*|/opt/*|/mnt/*|/dev/*|/root/*) au_f="CHECK: runs from a writable folder" ;;
    esac
    [ "$au_p" = 53282 ] && au_f="SUSPICIOUS: known ASUS backdoor port"
    grep -qx "$au_pr/$au_p" "$BASE/ports.base" 2>/dev/null || case "$au_pr" in tcp) au_f="$au_f, not in baseline" ;; esac
    printf '  %-4s %-6s %-14s %-28s %s\n' "$au_pr" "$au_p" "$au_nm" "${au_exe:--}" "$au_f"
  done
  say "router SSH: $([ "$(nvram get sshd_enable 2>/dev/null)" = 1 ] && echo 'LAN + WAN (Internet!)' || echo 'LAN only or off')   port $(nvram get sshd_port 2>/dev/null)"
  say "authorized SSH keys: $(nvram get sshd_authkeys 2>/dev/null | grep -oE 'ssh-[a-z0-9]+|ecdsa-[a-z0-9-]+' | wc -l)   web UI from WAN: $([ "$(nvram get misc_http_x 2>/dev/null)" = 1 ] && echo 'ON (Internet!)' || echo off)"
}

# ---------------------------------------------------------------- safety: panic and guard
cmd_panic() { remove_rules; rm -f "$BASE/guard.armed"; say "PANIC: all Cerberus rules removed (sets and lists kept). Bring them back with: cerberus init"; }
cmd_guard() {
  m="${1:-5}"; echo "$m" | grep -Eq '^[0-9]+$' || die "minutes please"
  : > "$BASE/guard.armed"
  # nohup: the timer must survive closing or reconnecting the SSH session you are testing with
  if have nohup; then
    nohup sh -c "sleep $((m * 60)); [ -f '$BASE/guard.armed' ] && sh '$SELF' rollback" >/dev/null 2>&1 &
  else
    ( trap '' HUP; sleep $((m * 60)); [ -f "$BASE/guard.armed" ] && sh "$SELF" rollback ) >/dev/null 2>&1 &
  fi
  say "SAFETY NET ARMED: if you do not run 'cerberus confirm' within $m min, every Cerberus rule is removed (a reboot re-applies them)."
}
cmd_rollback() { # guard timer ran out: unconfirmed LAN lock off for good, all rules out
  rm -f "$BASE/guard.armed"
  [ -f "$BASE/lan.pending" ] && { set_conf STRICT_LAN 0; STRICT_LAN=0; rm -f "$BASE/lan.pending"; }
  remove_rules; logger -t cerberus "guard: not confirmed in time, rules removed" 2>/dev/null; tg_send "guard: not confirmed in time, all Cerberus rules removed (run: cerberus init)"
}
cmd_confirm() {
  if [ -f "$BASE/lan.pending" ] || [ -f "$BASE/guard.armed" ]; then say "guard cancelled: your changes stay"
  else say "nothing to confirm (no guard armed)"; fi
  rm -f "$BASE/guard.armed" "$BASE/lan.pending"
  [ -f "$BASE/lan.reverted" ] && say "note: the LAN admin lock is OFF (a firewall restart during the guard window turned it off). Turn it on again: cerberus strict lan on"
  rm -f "$BASE/lan.reverted"
}

# ---------------------------------------------------------------- install
ensure_hook() { # file line
  f="$1"; line="$2"
  [ -f "$f" ] || { printf '#!/bin/sh\n' > "$f"; chmod 755 "$f"; }
  grep -qF "$line" "$f" || echo "$line" >> "$f"
  chmod 755 "$f"
}
cmd_cron() {
  cru d CerberusTick 2>/dev/null; cru d CerberusUpdate 2>/dev/null; cru d CerberusGeo 2>/dev/null
  cru a CerberusTick "* * * * * $SELF tick"
  cru a CerberusUpdate "17 */6 * * * $SELF update"
  cru a CerberusGeo "41 4 * * * $SELF geo update"
}
cmd_install() {
  if [ "$1" != "yes" ]; then
    say "Cerberus will: copy itself to $BASE; add one line to /jffs/scripts/firewall-start and services-start;"
    say "add two cron jobs (every minute: jail+counters+new devices; every 6h: feeds); load threat feeds; apply the rules."
    say "It does NOT touch DNS, DHCP, Wi-Fi or port forwards. Run:  sh $0 install yes"
    return
  fi
  need_root
  [ -d /jffs/scripts ] || die "/jffs/scripts is missing: enable 'JFFS custom scripts and configs' in Administration > System, reboot, retry"
  mkdir -p "$BASE"; [ "$0" != "$SELF" ] && cp "$0" "$SELF"; chmod 755 "$SELF"
  ensure_hook /jffs/scripts/firewall-start "$SELF init # Cerberus"
  ensure_hook /jffs/scripts/services-start "$SELF cron # Cerberus"
  [ -d /opt/bin ] && ln -sf "$SELF" /opt/bin/cerberus
  mkdir -p /jffs/configs; grep -qs 'alias cerberus=' /jffs/configs/profile.add || echo "alias cerberus='sh $SELF'" >> /jffs/configs/profile.add
  [ -s "$BASE/feeds.txt" ] || default_feeds > "$BASE/feeds.txt"
  cmd_init; cmd_cron; ( cmd_update ) || true
  say "installed. Use: sh $SELF   (or 'cerberus' after you log in again)"
}
cmd_uninstall() {
  [ "$1" = yes ] || die "uninstall removes all rules, hooks and cron jobs. Run: uninstall yes"
  remove_rules; cru d CerberusTick 2>/dev/null; cru d CerberusUpdate 2>/dev/null
  for f in /jffs/scripts/firewall-start /jffs/scripts/services-start; do [ -f "$f" ] && sed -i '/# Cerberus$/d' "$f"; done
  rm -f /opt/bin/cerberus; sed -i '/alias cerberus=/d' /jffs/configs/profile.add 2>/dev/null
  for s in cf_allow cf_block cf_feed cf_geo cf_mac cf_iot_cloud cf_iot_local cf_iot_block cf_lan_mac cf_lan_ip cf_upnp_mac; do ipset destroy $s 2>/dev/null; done
  say "uninstalled. Your files stay in $BASE (delete the folder to remove them)."
}

cmd_tick() {
  cmd_jail; cmd_newdevices; pw_check; upnp_prune; count_update; ( cmd_lapi sync ) >/dev/null 2>&1
  ( sleep 30; pw_check ) >/dev/null 2>&1 &         # second port check half a minute later: new ports are caught within ~1 min
  [ $(( $(date +%M) % 5 )) -eq 0 ] && ( cmd_integrity check ) >/dev/null 2>&1
  return 0
}

# ---------------------------------------------------------------- menu
cmd_menu() {
  while true; do
    echo; cmd_status; echo
    green "Select Menu Option"
    cat <<'EOF'
[1]  --> Unban                      [9]  --> Temporarily disable (panic)
[2]  --> Ban                        [10] --> Update feeds now
[3]  --> Malware blacklist update   [11] --> IoT devices (list)
[4]  --> Whitelist                  [12] --> IoT: add device
[5]  --> Ban a MAC                  [13] --> IoT: discover devices
[6]  --> Telegram                   [14] --> Safety guard (5 min)
[7]  --> Login jail run now         [15] --> Uninstall
[8]  --> Restart rules              [16] --> Country blocks
[17] --> DNS sinkhole            [18] --> CrowdSec connection
[19] --> Why is this blocked?    [20] --> Router self-check
[21] --> Decisions (bans)        [22] --> Strict ports
[23] --> Open-port watcher       [24] --> LAN admin lock
[25] --> UPnP guard              [26] --> Port audit
[e]  --> Exit
EOF
    printf 'Option: '; read -r c
    case "$c" in
      1) printf 'IP/CIDR or all: '; read -r a; cmd_unban "$a" ;;
      2) printf 'IP/CIDR: '; read -r a; printf 'duration [perm]: '; read -r d; cmd_ban "$a" "${d:-perm}" ;;
      3|10) cmd_update ;;
      4) printf 'add/remove/list: '; read -r a; if [ "$a" = list ] || [ -z "$a" ]; then cmd_whitelist list; else printf 'IP: '; read -r b; cmd_whitelist "$a" "$b"; fi ;;
      5) printf 'MAC: '; read -r a; cmd_mac ban "$a" ;;
      6) cmd_telegram setup ;;
      7) cmd_jail ;;
      8) cmd_init ;;
      9) cmd_panic ;;
      11) cmd_iot list ;;
      12) printf 'mac/ip/hostname: '; read -r a; printf 'mode cloud/local/block [cloud]: '; read -r m; cmd_iot add "$a" "${m:-cloud}" ;;
      13) cmd_iot discover ;;
      14) cmd_guard 5 ;;
      15) printf 'type yes: '; read -r a; cmd_uninstall "$a" ;;
      16) printf 'geo list/add/remove/update: '; read -r a; if [ "$a" = add ] || [ "$a" = remove ]; then printf 'country codes (cn ru): '; read -r b; cmd_geo "$a" $b; else cmd_geo "${a:-list}"; fi ;;
      17) printf 'dns status/on/off/update/block/allow/test: '; read -r a; case "$a" in block|allow|test) printf 'domain: '; read -r b; cmd_dns "$a" "$b" ;; *) cmd_dns "${a:-status}" ;; esac ;;
      18) printf 'lapi status/set/sync/forget: '; read -r a; if [ "$a" = set ]; then printf 'LAPI URL: '; read -r b; printf 'API key: '; read -r c; cmd_lapi set "$b" "$c"; else cmd_lapi "${a:-status}" x; fi ;;
      19) printf 'IP: '; read -r a; cmd_why "$a" ;;
      20) cmd_audit ;;
      21) cmd_decisions list ;;
      22) printf 'strict list/add/remove: '; read -r a; case "$a" in add|remove) printf 'ports (22 8443): '; read -r b; cmd_strict "$a" $b ;; *) cmd_strict list ;; esac ;;
      23) printf 'ports list/check/baseline/accept/mode/public: '; read -r a; case "$a" in accept|mode|public) printf 'arguments (8080 | strict | add 8443): '; read -r b; cmd_ports "$a" $b ;; *) cmd_ports "${a:-list}" ;; esac ;;
      24) printf 'strict lan list/on/off/trust/untrust: '; read -r a; case "$a" in trust|untrust) printf 'mac/ip/hostname: '; read -r b; cmd_lan "$a" "$b" ;; *) cmd_lan "${a:-list}" ;; esac ;;
      25) printf 'upnp status/mode/approve/remove: '; read -r a; case "$a" in mode|approve|remove) printf 'value (approved | mac/ip/host): '; read -r b; cmd_upnp "$a" "$b" ;; *) cmd_upnp status ;; esac ;;
      26) cmd_ports_audit ;;
      e|q|exit) return ;;
    esac
  done
}

cmd_help() {
cat <<'EOF'
cerberus [menu]                 status | update | init | tick | jail
  blacklist add|remove|list|import FILE|deport FILE | ban IP [30m|12h|7d|perm] | unban IP|all | whitelist add|remove|list IP | mac ban|unban MAC
  iot list | add <mac|ip|host> [cloud|local|block] [name] | remove | approve <mac> [mode] | discover | ports 53,443 | newdevices alert|cloud|block | log
  geo add|remove|list|update cc.. | dns on yes|off|update|block|allow|test|force | lapi set URL KEY|sync|status | scenarios list|add|remove
  hub set URL KEY (= lapi: your own CrowdSec hub: reports your bans, pulls everyone's) | blacklist add|remove|list|import|deport
  safelist [update|list] (never-ban DNS/CDN/Stripe/hub) | integrity [check|accept] (alert if scripts, configs, SSH keys or settings change)
  strict add|remove|list PORT.. (Internet -> port: whitelist only) | strict udp add|remove|auto on|off | strict lan on|off|trust X|untrust X|ports P,P
  ports [list|check|audit|baseline|accept PORT|mode alert|strict|off|public add|remove PORT] | upnp status|mode all|approved|off|approve X|remove X
  why IP | decisions [list|add|delete] | audit | telegram setup|test|on|off|forget | panic | guard [minutes] | confirm | install yes | uninstall yes
IoT modes:  cloud = Internet only on safe ports, never to bad IPs, no new routed connections into your LAN
            local = no Internet at all   block = quarantined
EOF
}

mkdir -p "$BASE" 2>/dev/null
cmd="${1:-menu}"; [ $# -gt 0 ] && shift
case "$cmd" in
  menu) cmd_menu ;; status|stats) cmd_status ;; init|restart) cmd_init ;; update) cmd_update ;; tick) cmd_tick ;; jail) cmd_jail ;;
  geo) cmd_geo "$@" ;; scenarios) cmd_scenarios "$@" ;; lapi|crowdsec) cmd_lapi "$@" ;; dns) cmd_dns "$@" ;; why) cmd_why "$@" ;; decisions) cmd_decisions "$@" ;; audit) cmd_audit ;;
  strict) cmd_strict "$@" ;; ports) cmd_ports "$@" ;; upnp) cmd_upnp "$@" ;; rollback) cmd_rollback ;;
  blacklist) cmd_blacklist "$@" ;; hub) cmd_lapi "$@" ;; safelist) cmd_safelist "$@" ;; integrity) cmd_integrity "$@" ;;
  ban) cmd_ban "$@" ;; unban) cmd_unban "$@" ;; whitelist) cmd_whitelist "$@" ;; mac) cmd_mac "$@" ;;
  iot) cmd_iot "$@" ;; telegram) cmd_telegram "$@" ;; panic) cmd_panic ;; guard) cmd_guard "$@" ;; confirm) cmd_confirm ;;
  install) cmd_install "$@" ;; uninstall) cmd_uninstall "$@" ;; cron) cmd_cron ;; help|-h|--help) cmd_help ;;
  *) die "unknown command '$cmd'. Try: help" ;;
esac
