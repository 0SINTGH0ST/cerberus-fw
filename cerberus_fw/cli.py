"""cerberus-fw command line. Dry-run by default; add --apply to change anything."""
import argparse
import json
import os
import re
import socket
import pathlib
import shutil
import sys
import time

from . import hardening, safelist, hubclient, strict, __version__, ddos as ddosmod, pf as pfmod, counts, fleet, canary, tripwire, portwatch, replay, selfip, why, jails, notify, autostart, autoupdate, backend, banner, config, dns, feeds, geo, lists, menu, stats
from .engine import Decisions, run_forever
from .state import State, read_list

ROLLBACK_UNIT = "cerberus-fw-rollback"
REENABLE_UNIT = "cerberus-fw-reenable"
BANNER_CMDS = ("setup", "restart", "init", "run", "update", "status", "autostart", "autoupdate", "teardown", "confirm")


def build_parser():
    p = argparse.ArgumentParser(prog="cerberus-fw", description=__doc__)
    p.add_argument("--apply", action="store_true", help="actually run commands (default: dry-run)")
    p.add_argument("--config", help=f"config file (default {config.CONFIG_PATH})")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--dry-run", action="store_true", help="preview only, even when live mode is on")
    p.add_argument("--no-banner", action="store_true", help="hide the startup banner")
    sub = p.add_subparsers(dest="cmd")

    i = sub.add_parser("init", help="create ipsets + iptables chain")
    i.add_argument("--rollback", type=int, metavar="SECS",
                   help="auto-remove firewall rules after SECS unless `confirm` is run")
    sub.add_parser("confirm", help="cancel a pending rollback timer")
    sub.add_parser("teardown", help="remove Cerberus from the packet path")
    sub.add_parser("update", help="refresh IP feeds, DNS blocklist and country lists")
    sub.add_parser("run", help="restore bans and watch logs (daemon)")
    sub.add_parser("restore", help="re-apply saved bans (boot)")
    sub.add_parser("status", help="show counts and active bans")
    sub.add_parser("list", help="list active bans")
    sub.add_parser("export", help="print permanent IP bans, one per line")
    sub.add_parser("menu", help="interactive menu")
    sub.add_parser("commands", help="command cheat sheet")
    st = sub.add_parser("stats", help="inbound/outbound connections, top peers, drop counters")
    st.add_argument("--watch", type=int, metavar="SECS", help="refresh every SECS seconds")
    st.add_argument("--json", action="store_true", help="machine-readable output")
    st.add_argument("--all", action="store_true", help="include loopback connections")

    bl = sub.add_parser("blacklist", help="add/remove/list banned IPs, CIDRs and MACs")
    bl.add_argument("action", choices=["add", "remove", "list", "import", "deport"])
    bl.add_argument("target", nargs="?", help="IP/CIDR/MAC, or a file path / http(s) URL for `import` and `deport`")
    bl.add_argument("duration", nargs="?", default="perm", help="seconds or 'perm' (default perm)")
    wl = sub.add_parser("whitelist", help="add/remove/list IPs that are never banned")
    wl.add_argument("action", choices=["add", "remove", "list", "me", "self"],
                    help="me = your current SSH client IP; self = this server's own addresses")
    wl.add_argument("target", nargs="?")
    g = sub.add_parser("geo", help="country blocks")
    g.add_argument("action", choices=["add", "remove", "list", "update", "preset"])
    g.add_argument("codes", nargs="*", help="2-letter country codes, e.g. cn ru (for `preset`: a preset name)")

    b = sub.add_parser("ban", help="shortcut for `blacklist add`")
    b.add_argument("target")
    b.add_argument("duration", nargs="?", default="perm")
    b.add_argument("--mac", action="store_true", help="(optional) target is a MAC; auto-detected")
    u = sub.add_parser("unban", help="shortcut for `blacklist remove`")
    u.add_argument("target")
    a = sub.add_parser("allow", help="shortcut for `whitelist add`")
    a.add_argument("target")

    d = sub.add_parser("dns", help="DNS sinkhole (dnsmasq on 127.0.0.1:5353)")
    d.add_argument("action", choices=["build", "test", "start", "stop", "restart", "check", "top"])
    d.add_argument("name", nargs="?", default="doubleclick.net")
    dm = sub.add_parser("domain", help="sinkhole domains (blocks subdomains too)")
    dm.add_argument("action", choices=["block", "unblock", "allow", "unallow", "list", "import"])
    dm.add_argument("target", nargs="?", help="domain, or a file path for `import`")
    au = sub.add_parser("autoupdate", help="refresh all lists automatically on a schedule")
    au.add_argument("action", choices=["on", "off", "status"])
    au.add_argument("hours", nargs="?", type=int, default=6, help="interval in hours (default 6)")
    ast = sub.add_parser("autostart", help="protect automatically at every boot (service + auto-update)")
    ast.add_argument("action", choices=["on", "off", "status"])
    jl = sub.add_parser("jail", help="fail2ban-style jails (log file + pattern -> ban)")
    jl.add_argument("action", choices=["list", "enable", "disable", "set", "add", "remove", "test", "status", "replay"])
    jl.add_argument("args", nargs="*", help="name [key value] | name log regex [maxretry findtime bantime] | name file")
    tg = sub.add_parser("telegram", help="Telegram ban alerts (bot token kept in a root-only file)")
    tg.add_argument("action", choices=["setup", "test", "on", "off", "all", "auto", "status", "forget"])
    tr = sub.add_parser("trusted", help="IPs that logged in successfully (jails will not ban them)")
    tr.add_argument("action", choices=["list", "add", "remove", "clear"])
    tr.add_argument("target", nargs="?")
    tw = sub.add_parser("tripwire", help="decoy ports: anyone who connects is banned")
    tw.add_argument("action", choices=["add", "remove", "list", "bantime", "preset"])
    tw.add_argument("values", nargs="*", help="ports, or a duration for `bantime`")
    cn = sub.add_parser("canary", help="DNS->firewall link: alert/quarantine on malware-domain lookups")
    cn.add_argument("action", choices=["list", "add", "remove", "mode", "hits", "refresh"])
    cn.add_argument("value", nargs="?")
    st = sub.add_parser("strict", help="ports only whitelisted IPs may touch; anyone else is dropped and banned")
    st.add_argument("action", choices=["add", "remove", "list"])
    st.add_argument("values", nargs="*", help="ports, e.g. 22 3306")
    po = sub.add_parser("ports", help="open-port watcher: alert or lock down NEW listening ports")
    po.add_argument("action", nargs="?", default="list", choices=["list", "check", "baseline", "accept", "mode", "public"])
    po.add_argument("values", nargs="*", help="accept PORT.. | mode alert|strict|off | public add|remove PORT..")
    hb = sub.add_parser("hub", help="connect to YOUR Cerberus Hub (own CrowdSec): report bans, pull everyone's bans")
    hb.add_argument("action", choices=["set", "sync", "status", "forget"])
    hb.add_argument("url", nargs="?")
    hb.add_argument("key", nargs="?")
    hb.add_argument("--ca", help="hub's certificate file (https hubs with a self-signed cert)")
    hb.add_argument("--cert", help="your client certificate (mutual TLS)")
    hb.add_argument("--clientkey", help="private key of --cert")
    sl = sub.add_parser("safelist", help="addresses that are never banned (DNS, CDN, Stripe, hub, your own list)")
    sl.add_argument("action", choices=["list", "add", "remove", "update"])
    sl.add_argument("value", nargs="?")
    sub.add_parser("sshaudit", help="check sshd settings and suggest fixes (never edits sshd)")
    ig = sub.add_parser("integrity", help="watch SSH keys, sudoers, cron, passwd: alert on change")
    ig.add_argument("action", nargs="?", choices=["check", "accept"], default="check")
    vp = sub.add_parser("vpn", help="VPN abuse profile: block spam/scan ports from customers and ban abusers")
    vp.add_argument("action", choices=["on", "off", "status"])
    sub.add_parser("bots", help="turn on every bot defence at once and show what is protecting you")
    md = sub.add_parser("mode", help="live = commands act immediately (like Skynet); safe = dry-run unless --apply")
    md.add_argument("action", choices=["live", "safe", "status"])
    fl = sub.add_parser("fleet", help="share bans between your own servers (signed, self-hosted)")
    fl.add_argument("action", choices=["init", "key", "listen", "peer", "share", "on", "off", "status", "test"])
    fl.add_argument("values", nargs="*")
    wy = sub.add_parser("why", help="explain why an IP or domain is blocked (or not)")
    wy.add_argument("target")
    fd = sub.add_parser("feed", help="custom blocklist feeds (on top of the built-in standard ones)")
    fd.add_argument("action", choices=["add", "remove", "list"])
    fd.add_argument("kind", nargs="?", choices=["ip", "domain"])
    fd.add_argument("url", nargs="?")
    dd = sub.add_parser("ddos", help="DDoS filter: per-IP SYN / connection / UDP / ping flood limits")
    dd.add_argument("action", nargs="?", default="status", choices=["status", "log", "block", "off", "set"])
    dd.add_argument("key", nargs="?")
    dd.add_argument("value", nargs="?")
    sub.add_parser("save", help="save feed + country sets to disk (restored at boot)")
    sub.add_parser("restart", help="re-apply the firewall rules, bans and saved sets")
    ds = sub.add_parser("disable", help="temporarily switch the firewall off (re-enables itself after MINUTES)")
    ds.add_argument("minutes", nargs="?", type=int)
    sub.add_parser("enable", help="switch the firewall back on after `disable`")
    sub.add_parser("setup", help="install: rules + feeds + boot service + auto-update")
    un = sub.add_parser("uninstall", help="remove rules, sets, boot service and auto-update (keeps config + state)")
    un.add_argument("--yes", action="store_true", help="required when really uninstalling")
    dbg = sub.add_parser("debug", help="diagnostics: info / rules / sets / log / selftest")
    dbg.add_argument("action", nargs="?", default="info", choices=["info", "rules", "sets", "log", "selftest"])
    ob = sub.add_parser("outbound", help="block OUTBOUND connections to banned IPs (on / off / status)")
    ob.add_argument("action", nargs="?", default="status", choices=["on", "off", "status"])
    se = sub.add_parser("settings", help="show or change common settings")
    se.add_argument("action", nargs="?", default="list", choices=["list", "set"])
    se.add_argument("key", nargs="?")
    se.add_argument("value", nargs="?")
    return p


def _reexec_as_root(argv):
    """Typing `cerberus-fw ...` as a normal user re-runs itself under sudo, so you never type sudo."""
    if os.geteuid() == 0 or os.environ.get("CERBERUS_NO_SUDO") or not shutil.which("sudo"):
        return
    if argv and argv[0] in ("commands", "--version", "-h", "--help"):
        return
    exe = shutil.which("cerberus-fw")
    if exe and os.path.realpath(sys.argv[0]) == os.path.realpath(exe):
        cmd = [exe, *argv]
    else:
        root = str(pathlib.Path(__file__).resolve().parent.parent)
        cmd = ["env", f"PYTHONPATH={root}", sys.executable, "-m", "cerberus_fw", *argv]
    os.execvp("sudo", ["sudo", *cmd])


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
        _reexec_as_root(argv)
    args = build_parser().parse_args(argv)
    if args.cmd is None:          # bare `cerberus-fw` opens the menu, like Skynet
        args.cmd = "menu"
    try:
        return _dispatch(args)
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:  # Ctrl+C is the normal way to leave `stats --watch` / `run`
        print(file=sys.stderr)
        return 130


def _dispatch(args):
    cfg = config.load(args.config)
    if cfg.get("live") and not args.dry_run:      # `mode live`: act immediately, no --apply needed
        args.apply = True
    if args.dry_run:
        args.apply = False
    runner = backend.Runner(apply=args.apply)
    dec = Decisions(cfg, runner)
    c = args.cmd
    if (c in BANNER_CMDS) and not args.no_banner:
        banner.line(args.apply, len(State(cfg["state_file"]).active_bans()))

    if c == "init":
        _init(cfg, runner)
        counts.rotate(cfg, runner)
        if args.rollback:
            _arm_rollback(runner, args.rollback)
    elif c == "confirm":
        runner.run("systemctl", "stop", f"{ROLLBACK_UNIT}.timer")
        print("rollback cancelled")
    elif c == "teardown":
        counts.bank(cfg, runner)
        backend.teardown(runner)
    elif c == "update":
        _update(cfg, runner, dec, args)
    elif c == "ddos":
        _ddos(cfg, runner, args)
    elif c == "save":
        n = backend.save_snapshot(runner, cfg["snapshot_file"])
        print(f"saved {n} feed/country entries to {cfg['snapshot_file']} (bans live in the state file already)")
    elif c in ("restart", "enable"):
        _restart(cfg, runner, dec)
        if c == "enable":
            runner.run("systemctl", "stop", f"{REENABLE_UNIT}.timer")
    elif c == "disable":
        _disable(runner, args.minutes, cfg)
    elif c == "setup":
        _setup(cfg, runner, dec, args)
    elif c == "uninstall":
        _uninstall(cfg, runner, args)
    elif c == "debug":
        _debug(cfg, runner, args)
    elif c == "outbound":
        _outbound(cfg, runner, args)
    elif c == "settings":
        _settings(cfg, runner, args)
    elif c == "run":
        run_forever(dec, cfg)
    elif c == "restore":
        n = backend.load_snapshot(runner, cfg["snapshot_file"])
        if n:
            print(f"loaded {n} saved feed/country entries")
        dec.restore()
    elif c in ("blacklist", "ban", "unban"):
        _blacklist(cfg, dec, args)
    elif c in ("whitelist", "allow"):
        _whitelist(cfg, runner, dec, args)
    elif c == "geo":
        _geo(cfg, runner, dec, args)
    elif c == "stats":
        if not args.json:
            col = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
            print(counts.status_line(cfg, runner, col))
            print()
            print(counts.render_breakdown(counts.breakdown(cfg, backend.Runner(apply=False, quiet=True)),
                                          len(lists.wl_entries(cfg["allow_file"])), col))
            print()
        stats.run(State(cfg["state_file"]).active_bans().keys(), args.json, args.watch or 0, args.all)
    elif c in ("list", "status"):
        _show(cfg, c == "status")
    elif c == "export":
        for t, v in State(cfg["state_file"]).active_bans().items():
            if v["kind"] == "ip" and v["expires"] is None:
                print(t)
    elif c == "dns":
        _dns(cfg, args, dec)
    elif c == "autoupdate":
        if args.action == "on":
            autoupdate.enable(args.apply, args.hours, args.config)
        elif args.action == "off":
            autoupdate.disable(args.apply)
        else:
            print(autoupdate.status())
    elif c == "autostart":
        if args.action == "on":
            autostart.enable(args.apply, args.config)
        elif args.action == "off":
            autostart.disable(args.apply)
        else:
            print(autostart.status())
    elif c == "mode":
        _mode(cfg, args)
    elif c == "fleet":
        _fleet(cfg, runner, args)
    elif c == "canary":
        _canary(cfg, runner, args)
    elif c == "tripwire":
        _tripwire(cfg, runner, args)
    elif c == "hub":
        _hub(cfg, runner, dec, args)
    elif c == "safelist":
        _safelist(cfg, runner, args)
    elif c == "sshaudit":
        hardening.run_ssh_audit()
    elif c == "integrity":
        ch, n = hardening.integrity(cfg, accept=args.action == "accept", apply=runner.apply)
        if ch is None:
            print(f"baseline {'saved' if runner.apply else '(dry-run, not saved)'}: {n} files")
        else:
            print("\n".join(f"{k} {f}" for k, f in ch) or f"no changes ({n} files watched)")
    elif c == "vpn":
        if backend.IS_PF:
            raise ValueError("the VPN abuse profile needs Linux iptables (not available on macOS)")
        if args.action == "on":
            n = hardening.vpn_apply(runner, cfg)
            print(f"VPN abuse profile on: {n} port rules + flow limit for {cfg.get('vpn_subnet')}; repeat offenders are banned by the vpn-abuse jail")
        elif args.action == "off":
            hardening.vpn_remove(runner, cfg)
            print("VPN abuse profile off")
        else:
            print(f"vpn_subnet: {cfg.get('vpn_subnet') or '(not set)'}")
    elif c == "strict":
        _strict(cfg, runner, args)
    elif c == "ports":
        _ports(cfg, runner, dec, args)
    elif c == "bots":
        _bots(cfg, runner)
    elif c == "why":
        print(why.explain(cfg, runner, args.target))
    elif c == "jail":
        _jail(cfg, runner, args)
    elif c == "trusted":
        _trusted(cfg, runner, dec, args)
    elif c == "telegram":
        _telegram(cfg, runner, args)
    elif c == "domain":
        _domain(cfg, runner, dec, args)
    elif c == "feed":
        _feed(cfg, runner, dec, args)
    elif c == "commands":
        print(lists.CHEATSHEET)
    elif c == "menu":
        menu.run(args.apply, args.config, main)
    return 0


def _arm_rollback(runner, secs):
    exe = shutil.which("cerberus-fw") or sys.argv[0]
    runner.run("systemd-run", f"--unit={ROLLBACK_UNIT}", f"--on-active={secs}",
               exe, "--apply", "teardown")
    print(f"rollback armed: rules auto-removed in {secs}s. Run `cerberus-fw --apply confirm` to keep them.")


def _blacklist(cfg, dec, args):
    action = getattr(args, "action", None) or ("remove" if args.cmd == "unban" else "add")
    if action == "list":
        return _show(cfg, False)
    if action in ("import", "deport"):
        return _import_ips(cfg, dec, args, remove=(action == "deport"))
    if not args.target:
        raise ValueError(f"blacklist {action}: a target IP, CIDR or MAC is required")
    if action == "remove" and args.target.lower() == "all":
        ips = [t for t, v in State(cfg["state_file"]).active_bans().items() if v["kind"] == "ip"]
        print(f"unbanned {dec.bulk_unban(ips)} IPs/ranges (feed + country blocks are untouched)")
        return
    if lists.is_mac(args.target):
        target, kind = lists.normalize_mac(args.target), "mac"
    else:
        target, kind = lists.validate_ip(args.target), "ip"
    if action == "remove":
        return dec.unban(target, announce=True)
    dur = getattr(args, "duration", "perm")
    dec.ban(target, kind, "perm" if dur == "perm" else int(dur), "manual")


def _whitelist(cfg, runner, dec, args):
    action = getattr(args, "action", None) or "add"
    path = cfg["allow_file"]
    if action == "list":
        entries = lists.wl_entries(path)
        print("\n".join(entries) if entries else "(whitelist file is empty)")
        print("built-in (always allowed): " + ", ".join(backend.PRIVATE_ALLOW))
        return
    if action in ("me", "self"):
        ips = selfip.public_only(selfip.ssh_clients(runner) if action == "me" else selfip.local_addresses(runner))
        if not ips:
            print("no public address found" + (" (are you logged in over SSH? otherwise use "
                  "`whitelist add <ip>`)" if action == "me" else "") +
                  ". Private/loopback addresses are always allowed anyway.")
            return
        for ip in ips:
            if runner.apply:
                lists.wl_add(path, ip)
            else:
                print(f"[dry-run] add {ip} to {path}")
            backend.allow_add(runner, ip)
            dec.unban(ip)
            print(f"whitelisted {ip} ({'your SSH client' if action == 'me' else 'this server'})")
        return
    if not args.target:
        raise ValueError(f"whitelist {action}: a target IP or CIDR is required")
    target = lists.validate_ip(args.target)
    if action == "add":
        if runner.apply:
            lists.wl_add(path, target)
        else:
            print(f"[dry-run] add {target} to {path}")
        backend.allow_add(runner, target)
        dec.unban(target)
    else:
        if runner.apply:
            if not lists.wl_remove(path, target):
                print(f"{target} was not in {path}")
        else:
            print(f"[dry-run] remove {target} from {path}")
        backend.allow_del(runner, target)


def _geo_refresh(cfg, runner, codes):
    nets = geo.collect(codes, cfg["geo_urls"]) if codes else set()
    backend.replace_set(runner, nets, backend.SET_GEO)
    print(f"geo: {len(codes)} countries blocked, {len(nets)} ranges loaded")


def _geo(cfg, runner, dec, args):
    if args.action == "list":
        codes = dec.countries()
        print(", ".join(c.upper() for c in codes) if codes else "(no countries blocked)")
        return
    codes = [c.lower() for c in args.codes]
    if args.action == "preset":
        name = codes[0] if codes else ""
        if name not in geo.PRESETS:
            raise ValueError(f"geo preset: choose one of {', '.join(geo.PRESETS)}")
        codes = list(geo.PRESETS[name])
        print(f"preset '{name}': {' '.join(c.upper() for c in codes)}  "
              "(remove any with `geo remove <cc>`; VPN/customer traffic from these countries will be dropped)")
        args.action = "add"
    bad = [c for c in codes if not geo.valid(c)]
    if bad:
        raise ValueError(f"invalid country code(s): {', '.join(bad)} (use 2-letter codes, e.g. cn ru)")
    if args.action == "update":
        return _geo_refresh(cfg, runner, dec.countries())
    if not codes:
        raise ValueError(f"geo {args.action}: give at least one country code")
    if args.action == "add":
        print("note: whitelisted IPs and your live SSH sessions are exempt, but make sure you are "
              "not blocking your own country or your users.")
        updated = dec.add_countries(codes)
    else:
        updated = dec.remove_countries(codes)
    _geo_refresh(cfg, runner, updated)


def _show(cfg, summary):
    bans = State(cfg["state_file"]).active_bans()
    now = time.time()
    if summary:
        perm = sum(1 for v in bans.values() if v["expires"] is None)
        macs = sum(1 for v in bans.values() if v["kind"] == "mac")
        countries = State(cfg["state_file"]).load().get("countries", [])
        print(f"active bans: {len(bans)} (permanent {perm}, mac {macs}); "
              f"countries blocked: {', '.join(c.upper() for c in countries) or 'none'}")
    for t, v in sorted(bans.items()):
        left = "PERMANENT" if v["expires"] is None else f"{int(v['expires'] - now)}s left"
        print(f"{v['kind']:3} {t:22} {left:>14}  {v['reason']}")


def _telegram(cfg, runner, args):
    tg = notify.Telegram(cfg["telegram_file"])
    a = args.action
    if a == "status":
        print(tg.status())
    elif a == "setup":
        notify.setup(tg, runner.apply)
    elif a == "test":
        if not tg.send(f"🐕 Cerberus test alert from {notify.host()}", force=True):
            raise ValueError("telegram is not set up yet (run `telegram setup`)")
        print("test message sent")
    elif a in ("on", "off"):
        notify.set_flag(tg, runner.apply, enabled=(a == "on"))
        print(f"telegram alerts {a.upper()}")
    elif a in ("all", "auto"):
        notify.set_flag(tg, runner.apply, notify=a)
        print("alerts for: " + ("every ban, including manual ones" if a == "all" else "automatic bans only (jails/feeds)"))
    elif a == "forget":
        if runner.apply:
            tg.forget()
            print("telegram token deleted")
        else:
            print("[dry-run] would delete the saved token")


def _mode(cfg, args):
    path = pathlib.Path(args.config or config.CONFIG_PATH)
    if args.action == "status":
        print("mode: " + ("LIVE (commands act immediately; add --dry-run to preview)" if cfg.get("live")
                          else "SAFE (commands only preview; add --apply, or run `mode live`)"))
        return
    try:
        data = json.loads(path.read_text()) if path.exists() else {}
    except ValueError:
        raise ValueError(f"{path} is not valid JSON; fix it first")
    data["live"] = args.action == "live"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + "\n")
    print(f"mode: {args.action.upper()}" + (" - commands now act immediately" if data["live"] else ""))


def _fleet(cfg, runner, args):
    a, v = args.action, args.values
    data = fleet.load(cfg)

    def save(**kv):
        data.update(kv)
        if runner.apply:
            fleet.save(cfg, data)
        else:
            print(f"[dry-run] would save {kv}")

    if a == "init":
        if fleet.load_key(cfg):
            print("a fleet key already exists (use `fleet key show` to copy it to your other nodes)")
        elif runner.apply:
            fleet.new_key(cfg)
            fleet.save(cfg, data)
            print("fleet key created (0600). On your OTHER nodes run `fleet key set` and paste it.\n"
                  "Show it once with:  fleet key show")
        else:
            print("[dry-run] would create a fleet key")
    elif a == "key":
        sub_a = v[0] if v else ""
        if sub_a == "show":
            key = fleet.load_key(cfg)
            print(key or "(no key yet: run `fleet init`)")
        elif sub_a == "set":
            if runner.apply:
                fleet.set_key(cfg, fleet.ask_key())
                print("key saved (0600)")
            else:
                print("[dry-run] would read the key (hidden) and save it")
        else:
            raise ValueError("fleet key show|set")
    elif a == "listen":
        if not v:
            raise ValueError("fleet listen <ip> [port]   (use a private/VPN address, e.g. your WireGuard IP)")
        ip = lists.validate_ip(v[0])
        save(listen=ip, port=int(v[1]) if len(v) > 1 else fleet.DEFAULT_PORT)
    elif a == "peer":
        sub_a = v[0] if v else ""
        if sub_a == "list":
            print("\n".join(data["peers"]) or "(no peers)")
            return
        if sub_a not in ("add", "remove") or len(v) < 2:
            raise ValueError("fleet peer add|remove <host[:port]>  |  fleet peer list")
        host, port = fleet.split_peer(v[1])
        if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
            raise ValueError("bad host name")
        entry = f"{host}:{port}"
        peers = [x for x in data["peers"] if x != entry]
        if sub_a == "add":
            peers.append(entry)
            try:
                ips = [ai[4][0] for ai in socket.getaddrinfo(host, None, socket.AF_INET)]
            except OSError:
                ips = []
            for ip in ips:                    # peers can never be banned by this node
                if runner.apply:
                    lists.wl_add(cfg["allow_file"], ip)
                backend.allow_add(runner, ip)
        save(peers=peers)
    elif a == "share":
        if not v or v[0] not in ("auto", "all"):
            raise ValueError("fleet share auto|all   (auto = jail/tripwire bans only; all = also your manual bans + unbans)")
        save(share=v[0])
    elif a in ("on", "off"):
        if a == "on":
            if not fleet.load_key(cfg):
                raise ValueError("no key yet: run `fleet init` (first node) or `fleet key set` (other nodes)")
            if not data["listen"]:
                raise ValueError("choose where to listen first: fleet listen <private-ip>")
        save(enabled=(a == "on"))
        jails.reload_daemon(runner.apply)
    elif a == "status":
        print(f"fleet: {'ON' if data['enabled'] else 'OFF'}   listen {data['listen'] or '(not set)'}:{data['port']}   "
              f"key: {'yes' if fleet.load_key(cfg) else 'NO'}   sharing: {data['share']}")
        print("peers: " + (", ".join(data["peers"]) or "(none)"))
    elif a == "test":
        key = fleet.load_key(cfg)
        if not (key and data["peers"]):
            raise ValueError("need a key and at least one peer")
        for peer in data["peers"]:
            body, sig = fleet.make_request(key, data["node"], {})
            try:
                fleet.post(peer, "/ping", body, sig)
                print(f"{peer}: OK")
            except Exception as e:  # noqa: BLE001
                print(f"{peer}: FAILED ({type(e).__name__}); check the address, port, key and firewall")


def _canary(cfg, runner, args):
    a, v = args.action, args.value
    st = State(cfg["state_file"], readonly=not runner.apply)
    if a == "list":
        print(f"mode: {canary.mode(cfg)}   malware domains: {len(canary.domains(cfg))} "
              f"({len(canary.custom(cfg))} yours)   feeds: {len(cfg.get('canary_feeds', []))}")
    elif a == "refresh":
        print(f"canary: {canary.refresh(cfg, runner.apply)} malware domains downloaded")
        dns.build(cfg, refresh=False)
    elif a == "hits":
        hits = st.load().get("canary_hits", [])
        if not hits:
            print("(no canary hits)")
        for h in hits[-20:]:
            print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(h['ts']))}  {h['client']:<16} {h['domain']}")
    elif a == "mode":
        if v not in ("alert", "quarantine"):
            raise ValueError("canary mode alert|quarantine  (quarantine bans the device's MAC for 1h)")
        st.update(lambda d: d.setdefault("canary", {}).__setitem__("mode", v))
        print(f"canary mode: {v}" if runner.apply else f"[dry-run] canary mode {v}")
    else:
        if not v:
            raise ValueError(f"canary {a}: a domain is required")
        dom = dns.normalize_domain(v)
        if a == "add":
            st.update(lambda d: d.setdefault("canary", {}).setdefault("domains", []).append(dom)
                      if dom not in d.setdefault("canary", {}).get("domains", []) else None)
        else:
            st.update(lambda d: d.setdefault("canary", {}).__setitem__(
                "domains", [x for x in d["canary"].get("domains", []) if x != dom]))
        print(f"{a} {dom}" if runner.apply else f"[dry-run] {a} {dom}")
    if a in ("add", "remove", "mode"):
        jails.reload_daemon(runner.apply)


def _tripwire(cfg, runner, args):
    a, vals = args.action, args.values
    if a == "list":
        ports, bt = tripwire.config(cfg)
        print(f"decoy ports: {', '.join(map(str, ports)) or '(none)'}   ban time: {bt if isinstance(bt, str) else f'{bt}s'}")
        return
    if a == "preset":
        added, skipped = tripwire.preset(cfg, runner)
        print(f"scanner bait ports: {', '.join(map(str, added)) or 'none'}" + (f"   (skipped, in use: {', '.join(map(str, skipped))})" if skipped else ""))
        print(("done" if runner.apply else "[dry-run] nothing changed") + ". Restart the service to start listening.")
        jails.reload_daemon(runner.apply)
        return
    if not vals:
        raise ValueError(f"tripwire {a}: " + ("a duration like 1d / perm / auto" if a == "bantime" else "give one or more ports"))
    if a == "bantime":
        tripwire.set_bantime(cfg, runner, vals[0])
    elif a == "add":
        tripwire.add(cfg, runner, vals)
        print("note: if you use ufw/firewalld, allow these ports so the decoy can be reached "
              "(e.g. `ufw allow " + vals[0] + "/tcp`). Restart the service to start listening.")
    else:
        tripwire.remove(cfg, runner, vals)
    print(("done" if runner.apply else "[dry-run] nothing changed") + f": tripwire {a} {' '.join(vals)}")
    jails.reload_daemon(runner.apply)


def _trusted(cfg, runner, dec, args):
    st = State(cfg["state_file"], readonly=not runner.apply)
    days, now = cfg.get("trust_days", 14), int(time.time())
    if args.action == "list":
        tr = st.load().get("trusted", {})
        if not tr:
            print(f"(no trusted IPs yet; trust window {days} days"
                  f"{', DISABLED' if days <= 0 else ''}. They are learned from successful logins.)")
        for ip, ts in sorted(tr.items(), key=lambda kv: -kv[1]):
            left = days * 86400 - (now - ts)
            print(f"{ip:<16} last login {(now - ts) // 3600}h ago   "
                  f"{'trusted ' + str(max(left, 0) // 86400) + 'd left' if left > 0 else 'expired'}")
        return
    if args.action == "clear":
        st.update(lambda d: d.__setitem__("trusted", {}))
        print("trusted list cleared" if runner.apply else "[dry-run] would clear the trusted list")
        return
    if not args.target:
        raise ValueError(f"trusted {args.action}: an IP is required")
    ip = lists.validate_ip(args.target)
    if args.action == "add":
        st.update(lambda d: d.setdefault("trusted", {}).__setitem__(ip, now))
    else:
        st.update(lambda d: d.setdefault("trusted", {}).pop(ip, None))
    print(f"{args.action} {ip}" if runner.apply else f"[dry-run] {args.action} {ip}")


def _jail(cfg, runner, args):
    a, rest = args.action, args.args
    need = {"enable": 1, "disable": 1, "remove": 1, "set": 3, "add": 3, "test": 2}
    if a in ("list", "status"):
        print(jails.listing(cfg))
        return
    if a == "replay":      # jail replay [NAME] [FILE]
        print(replay.run(cfg, rest[0] if rest else None, rest[1] if len(rest) > 1 else None))
        return
    if len(rest) < need[a]:
        raise ValueError({"enable": "jail enable NAME", "disable": "jail disable NAME",
                          "remove": "jail remove NAME", "set": "jail set NAME maxretry|findtime|bantime VALUE",
                          "add": "jail add NAME LOGFILE REGEX [maxretry] [findtime] [bantime]",
                          "test": "jail test NAME FILE"}[a])
    if a == "test":
        print(jails.test(cfg, rest[0], rest[1]))
        return
    if a in ("enable", "disable"):
        jails.set_enabled(cfg, runner, rest[0], a == "enable")
    elif a == "set":
        jails.set_value(cfg, runner, rest[0], rest[1], rest[2])
    elif a == "add":
        jails.add(cfg, runner, *rest[:6])
    else:
        jails.remove(cfg, runner, rest[0])
    print(("done" if runner.apply else "[dry-run] nothing changed") + f": jail {a} {rest[0]}")
    jails.reload_daemon(runner.apply)


def _read_source(src):
    """Text of a local file or an http(s) URL."""
    if re.match(r"https?://", src):
        text = feeds.fetch(src)
        if not text:
            raise ValueError(f"nothing downloaded from {src}")
        return text
    try:
        return pathlib.Path(src).read_text(errors="ignore")
    except OSError as e:
        raise ValueError(f"cannot read {src}: {e}")


def _import_ips(cfg, dec, args, remove=False):
    verb = "deport" if remove else "import"
    if not args.target:
        raise ValueError(f"blacklist {verb}: give a file or http(s) URL with one IP/CIDR per line")
    text = _read_source(args.target)
    targets, bad = [], 0
    for line in text.splitlines():
        tok = line.split("#")[0].strip().split(",")[0].strip()
        if not tok:
            continue
        try:
            targets.append(lists.validate_ip(tok))
        except ValueError:
            bad += 1
    if remove:
        n = dec.bulk_unban(targets)
        print(f"deport: {n} removed from the blacklist, {bad} unparseable lines")
        return
    dur = getattr(args, "duration", "perm")
    added, skipped = dec.bulk_ban(targets, "import", None if dur == "perm" else int(dur))
    print(f"import: {added} banned, {skipped} skipped (whitelisted/private), {bad} unparseable lines")


def _domain(cfg, runner, dec, args):
    a = args.action
    blk, alw = cfg["domain_block_file"], cfg["domain_allow_file"]
    if a == "list":
        for label, path in (("BLOCKED (custom)", blk), ("ALLOWED", alw)):
            items = lists.wl_entries(path)
            print(f"{label}: " + (", ".join(items) if items else "(none)"))
        return
    if not args.target:
        raise ValueError(f"domain {a}: a domain (or file for import) is required")
    if a == "import":
        try:
            text = open(args.target, errors="ignore").read()
        except OSError as e:
            raise ValueError(f"cannot read {args.target}: {e}")
        names = []
        for line in text.splitlines():
            tok = line.split("#")[0].split()
            if tok:
                try:
                    names.append(dns.normalize_domain(tok[-1]))
                except ValueError:
                    pass
        if runner.apply:
            for n in names:
                lists.wl_add(blk, n)
        print(f"domain import: {len(names)} domains" + ("" if runner.apply else " [dry-run]"))
    else:
        name = dns.normalize_domain(args.target)
        path = blk if a in ("block", "unblock") else alw
        if not runner.apply:
            print(f"[dry-run] {a} {name} ({path})")
            return
        if a in ("block", "allow"):
            lists.wl_add(path, name)
        elif not lists.wl_remove(path, name):
            print(f"{name} was not listed")
    dns.build(cfg, extra_feeds=dec.custom_feeds("domain"), refresh=False)
    dns.restart(cfg, runner.apply)


def _feed(cfg, runner, dec, args):
    if args.action == "list":
        for kind, key in (("ip", "ip_feeds"), ("domain", "domain_feeds")):
            for u in cfg[key]:
                print(f"{kind:6} built-in  {u}")
            for u in dec.custom_feeds(kind):
                print(f"{kind:6} custom    {u}")
        return
    if not (args.kind and args.url):
        raise ValueError(f"feed {args.action}: usage: feed {args.action} ip|domain URL")
    if not args.url.startswith(("http://", "https://")):
        raise ValueError("feed URL must start with http:// or https://")
    if not runner.apply:
        print(f"[dry-run] feed {args.action} {args.kind} {args.url}")
    elif args.action == "add":
        dec.add_feed(args.kind, args.url)
        print("added; run `update` to download it")
    elif not dec.remove_feed(args.kind, args.url):
        print("not a custom feed (built-in feeds are changed in config.json)")


def _dns(cfg, args, dec):
    if args.action == "build":
        dns.build(cfg, extra_feeds=dec.custom_feeds("domain"))
    elif args.action == "restart":
        dns.restart(cfg, args.apply)
    elif args.action == "top":
        print(dns.top(cfg))
    elif args.action == "test":
        sys.exit(0 if dns.test(cfg) else 1)
    elif args.action == "start":
        dns.start(cfg, args.apply)
    elif args.action == "stop":
        dns.stop(cfg, args.apply)
    elif args.action == "check":
        print(args.name, "->", dns.check(args.name, cfg["dns_port"]))


if __name__ == "__main__":
    sys.exit(main())


def _update(cfg, runner, dec, args):
    v4, v6 = feeds.collect_ips_both(cfg["ip_feeds"] + cfg.get("c2_feeds", []) + dec.custom_feeds("ip"))
    backend.replace_feed(runner, v4, v6)
    safelist.refresh(cfg, runner)
    counts.rotate(cfg, runner)
    canary.refresh(cfg, args.apply)
    dns.build(cfg, extra_feeds=dec.custom_feeds("domain"))
    dns.restart(cfg, args.apply)
    if dec.countries():
        _geo_refresh(cfg, runner, dec.countries())
    backend.save_snapshot(runner, cfg["snapshot_file"])


def _restart(cfg, runner, dec):
    counts.bank(cfg, runner)
    backend.teardown(runner)
    _init(cfg, runner)
    dec.restore()
    counts.rotate(cfg, runner)
    if runner.probe("systemctl", "is-active", "cerberus-fw.service").stdout.strip() == "active":
        runner.run("systemctl", "restart", "cerberus-fw.service")
    print("restarted: rules re-applied")


def _disable(runner, minutes, cfg=None):
    if cfg is not None:
        counts.bank(cfg, runner)
    backend.teardown(runner)
    if minutes:
        exe = shutil.which("cerberus-fw") or sys.argv[0]
        runner.run("systemd-run", f"--unit={REENABLE_UNIT}", f"--on-active={minutes * 60}",
                   exe, "--apply", "enable")
        print(f"Cerberus is OFF for {minutes} min, then switches itself back on.")
    else:
        print("Cerberus is OFF until you run `cerberus-fw enable` (menu option 9 or 10).")
    print("(your bans and lists are kept; only the packet rules were removed)")


def _setup(cfg, runner, dec, args):
    _init(cfg, runner)
    dec.restore()
    _update(cfg, runner, dec, args)
    autostart.enable(args.apply, args.config)
    autoupdate.enable(args.apply, 6, args.config)
    print("installed: rules loaded, lists updated, starts at boot, refreshes every 6 hours")


def _uninstall(cfg, runner, args):
    if runner.apply and not args.yes:
        raise ValueError("uninstall removes the rules, sets, boot service and auto-update. "
                         "Re-run with --yes to confirm (your config and ban history are kept).")
    autoupdate.disable(args.apply)
    autostart.disable(args.apply)
    backend.teardown(runner)
    backend.destroy_sets(runner)
    print("uninstalled. Config and ban history are kept in /etc/cerberus-fw and /var/lib/cerberus-fw.")


def _write_config(args, **kv):
    path = pathlib.Path(args.config or config.CONFIG_PATH)
    try:
        data = json.loads(path.read_text()) if path.exists() else {}
    except ValueError:
        raise ValueError(f"{path} is not valid JSON; fix it first")
    data.update(kv)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + "\n")


def _outbound(cfg, runner, args):
    if args.action == "status":
        print("outbound blocking: " + ("ON (connections to banned/feed IPs are dropped)"
                                       if cfg.get("outbound", True) else "OFF"))
        return
    on = args.action == "on"
    if runner.apply:
        _write_config(args, outbound=on)
    backend.set_outbound(runner, on)
    print(f"outbound blocking: {'ON' if on else 'OFF'}")


SETTINGS = {"live": bool, "outbound": bool, "trust_days": int, "canary_quarantine_secs": int, "dns_port": int}


def _settings(cfg, runner, args):
    if args.action == "list":
        for k in SETTINGS:
            print(f"{k:<24} {cfg.get(k, False) if k == 'live' else cfg.get(k)}")
        print("change one:  cerberus-fw settings set KEY VALUE")
        return
    if args.key not in SETTINGS or args.value is None:
        raise ValueError(f"settings set KEY VALUE; KEY is one of: {', '.join(SETTINGS)}")
    if SETTINGS[args.key] is bool:
        if args.value.lower() not in ("on", "off", "true", "false", "yes", "no"):
            raise ValueError(f"{args.key}: use on or off")
        val = args.value.lower() in ("on", "true", "yes")
    else:
        val = int(args.value)
    if runner.apply:
        _write_config(args, **{args.key: val})
    else:
        print(f"[dry-run] would set {args.key} = {val}")
        return
    print(f"{args.key} = {val}")
    if args.key == "outbound":
        backend.set_outbound(runner, val)


def _debug(cfg, runner, args):
    probe = runner.probe

    def show(title, *cmd):
        print(f"--- {title}")
        r = probe(*cmd)
        print((r.stdout or r.stderr).rstrip() or "(empty)")

    a = args.action
    if backend.IS_PF and a != "info":
        if a == "rules":
            show("anchor rules", "pfctl", "-a", "cerberus", "-s", "rules", "-v")
            show("pf status", "pfctl", "-s", "info")
        elif a == "sets":
            for t_ in ("cf_allow", "cf_block", "cf_feed", "cf_geo"):
                print(f"--- {t_}: {len(pfmod.show(runner, t_))} entries")
        elif a == "log":
            show("last 30 log lines", "tail", "-n", "30", "/var/log/cerberus-fw.log")
        else:
            checks = [("pfctl", shutil.which("pfctl")), ("netstat", shutil.which("netstat")),
                      ("launchctl", shutil.which("launchctl")), ("running as root", os.geteuid() == 0),
                      ("anchor hooked into pf.conf", "BEGIN cerberus-fw" in (pathlib.Path("/etc/pf.conf").read_text()
                                                                         if pathlib.Path("/etc/pf.conf").exists() else ""))]
            for name, ok in checks:
                print(f"[{'ok' if ok else 'MISSING'}] {name}")
        return
    if a == "info":
        print(f"cerberus-fw {__version__}  python {sys.version.split()[0]}")
        print(f"config: {args.config or config.CONFIG_PATH}   state: {cfg['state_file']}")
        print(f"mode: {'LIVE' if cfg.get('live') else 'SAFE'}   outbound: {cfg.get('outbound', True)}")
        for u in ("cerberus-fw.service", "cerberus-fw-update.timer"):
            print(f"{u}: {probe('systemctl', 'is-active', u).stdout.strip() or 'n/a'} / "
                  f"{probe('systemctl', 'is-enabled', u).stdout.strip() or 'n/a'}")
    elif a == "rules":
        show("INPUT chain", "iptables", "-S", backend.CHAIN)
        show("OUTBOUND chain", "iptables", "-S", backend.OUT_CHAIN)
        show("packet counters", "iptables", "-L", backend.CHAIN, "-nv")
    elif a == "sets":
        for s_ in backend.ALL_SETS:
            show(s_, "ipset", "list", "-t", s_)
    elif a == "log":
        show("last 30 log lines", "journalctl", "-u", "cerberus-fw", "-n", "30", "--no-pager")
    else:
        checks = [("iptables", shutil.which("iptables")), ("ipset", shutil.which("ipset")),
                  ("ss", shutil.which("ss")), ("systemctl", shutil.which("systemctl")),
                  ("dnsmasq", shutil.which("dnsmasq")), ("running as root", os.geteuid() == 0),
                  ("INPUT jump present", probe("iptables", "-C", "INPUT", "-j", backend.CHAIN).returncode == 0)]
        for name, ok in checks:
            print(f"[{'ok' if ok else 'MISSING'}] {name}")


def _init(cfg, runner):
    """Base rules + outbound chain + DDoS filter."""
    counts.bank(cfg, runner)
    if backend.IS_PF:
        strict.apply(runner, cfg)      # sets pf.STRICT_PORTS before the anchor is written
    backend.init(runner, extra_allow=read_list(cfg["allow_file"]) + safelist.addresses(cfg), outbound=cfg.get("outbound", True))
    if backend.IS_PF:
        return
    strict.apply(runner, cfg)
    failed = ddosmod.apply(runner, cfg)
    for f in failed:
        print(f"ddos: could not load rule: {f}")


def _safelist(cfg, runner, args):
    a, v = args.action, args.value
    if a == "update":
        print(f"safelist: {safelist.refresh(cfg, runner)} CDN/payment ranges fetched")
    elif a in ("add", "remove"):
        if not v:
            raise ValueError(f"safelist {a} IP|CIDR")
        ranges = list(cfg.get("safe_ranges", []))
        ranges = ranges + [v] if a == "add" and v not in ranges else [x for x in ranges if x != v] if a == "remove" else ranges
        cfg["safe_ranges"] = ranges
        if runner.apply:
            cp = pathlib.Path(args.config or CONFIG_FILE_FALLBACK)
            data = json.loads(cp.read_text()) if cp.exists() else {}
            data["safe_ranges"] = ranges
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps(data, indent=2))
            (backend.allow_add if a == "add" else backend.allow_del)(runner, v)
        print(f"safelist {a}: {v}")
    else:
        for x in sorted(set(safelist.addresses(cfg))):
            print(x)


CONFIG_FILE_FALLBACK = config.CONFIG_PATH


def _hub(cfg, runner, dec, args):
    a = args.action
    if a == "set":
        if not args.url or not args.key:
            raise ValueError("hub set http://HUB:8480 NODE_KEY   (create the key on the hub: python3 hub.py key add NAME)")
        if runner.apply:
            hubclient.save(cfg, {k: v for k, v in {"url": args.url, "key": args.key, "ca": args.ca, "cert": args.cert, "clientkey": args.clientkey}.items() if v})
        print("saved" if runner.apply else "[dry-run] would save the hub address and key (root-only file)")
        print("Restart the service to start reporting and pulling: cerberus restart")
    elif a == "forget":
        if runner.apply:
            pathlib.Path(cfg.get("hub_file", hubclient.HUB_FILE)).unlink(missing_ok=True)
        print("hub connection removed")
    elif a == "sync":
        r = hubclient.pull(dec, cfg, first=True)
        print("hub not configured (hub set URL KEY)" if r is None else f"hub: +{r[0]} bans added, -{r[1]} removed")
    else:
        h = hubclient.load(cfg)
        print(f"hub: {h['url']}" if h.get("url") else "hub: not connected (hub set URL KEY)")


def _strict(cfg, runner, args):
    a, vals = args.action, args.values
    if a == "list":
        ports = strict.config(cfg)
        print(f"strict ports: {', '.join(map(str, ports)) or '(none)'}   (only whitelisted/LAN addresses may connect; others are dropped and banned)")
        return
    if not vals:
        raise ValueError(f"strict {a}: give one or more ports, e.g. strict add 22 3306")
    if a == "add":
        peers = strict.add(cfg, runner, vals)
        print(f"whitelisted your open SSH sessions so you stay connected: {', '.join(peers) or '(none found)'}")
        print("Anyone else who connects to these ports is dropped. Whitelist your other admin IPs first:  whitelist add <ip>")
    else:
        strict.remove(cfg, runner, vals)
    strict.apply(runner, dict(cfg, **{}))
    if backend.IS_PF and runner.apply:
        backend.init(runner, extra_allow=read_list(cfg["allow_file"]), outbound=cfg.get("outbound", True))
    print(("done" if runner.apply else "[dry-run] nothing changed") + f": strict {a} {' '.join(vals)}")
    jails.reload_daemon(runner.apply)


def _ports(cfg, runner, dec, args):
    a, vals = args.action, args.values
    if a == "list":
        print(portwatch.render(cfg, runner))
        return
    if a == "check":
        hits = portwatch.check(cfg, runner, dec.notifier)
        print(f"{len(hits)} new listening port(s)" if hits else "no new listening ports")
    elif a == "baseline":
        keys = portwatch.baseline(cfg, runner)
        print(f"baseline: {len(keys)} listening ports accepted as known: {', '.join(keys) or '(none)'}")
    elif a == "accept":
        if not vals:
            raise ValueError("ports accept PORT [PORT..]   (e.g. 8080 or tcp/8080)")
        print(f"accepted: {', '.join(portwatch.accept(cfg, runner, vals))}")
    elif a == "mode":
        if not vals:
            print(f"ports mode: {portwatch.config(cfg)['mode']}   (alert | strict | off)")
            return
        portwatch.set_mode(cfg, runner, vals[0])
        print(f"ports mode: {vals[0]}" + ("   new TCP ports are locked to whitelisted/LAN addresses automatically"
                                          if vals[0] == "strict" else ""))
        jails.reload_daemon(runner.apply)
    elif a == "public":
        if len(vals) < 2 or vals[0] not in ("add", "remove"):
            raise ValueError("ports public add|remove PORT [PORT..]   (public ports only alert, never auto-strict)")
        print(f"public ports: {', '.join(map(str, portwatch.set_public(cfg, runner, vals[0], vals[1:]))) or '(none)'}")
    if not runner.apply:
        print("[dry-run] nothing saved")


def _bots(cfg, runner):
    """One command: scan filter + bait ports on, then list every bot defence."""
    if not backend.IS_PF:
        for f in ddosmod.apply(runner, cfg):
            print(f"ddos: could not load rule: {f}")
    added, skipped = tripwire.preset(cfg, runner)
    jails.reload_daemon(runner.apply)
    names = [j["name"] for j in cfg["log_scenarios"]]
    bot = [n for n in names if n.startswith(("http-", "portscan", "ssh-", "wordpress", "nginx-", "apache-", "ddos"))]
    print("Bot defences:")
    print("  threat feeds     known bad IPs blocked in and out")
    print("  log jails        " + ", ".join(bot))
    print("  scan filter      " + ("pf drops NULL/XMAS/SYN+FIN scans; 40 new connections/10s to non-web ports is overloaded into the block table"
                                   if backend.IS_PF else "invalid-flag scans dropped + banned; > scan_hits new connections in 10s to non-web ports banned"))
    print(f"  bait ports       {', '.join(map(str, tripwire.config(cfg)[0] + added)) or 'none'}" + ("" if runner.apply else "   (dry-run: not saved)"))
    if skipped:
        print(f"                   skipped (in use): {', '.join(map(str, skipped))}")
    print("Restart the service so the bait ports start listening: cerberus restart")


def _ddos(cfg, runner, args):
    if backend.IS_PF:
        raise ValueError("the DDoS filter is not available on macOS yet (it needs iptables)")
    a = args.action
    if a == "status":
        print(ddosmod.status(cfg, runner))
        return
    d = dict(cfg.get("ddos") or {})
    if a == "set":
        if not args.key or args.value is None:
            raise ValueError("ddos set KEY VALUE   e.g. ddos set conn 3000   or   ddos set exempt_udp 51820,443")
        d[args.key] = ddosmod.validate(args.key, args.value)
    else:
        d["mode"] = a
    if runner.apply:
        _write_config(args, ddos=d)
    cfg = dict(cfg, ddos=d)
    failed = ddosmod.apply(runner, cfg)
    for f in failed:
        print(f"ddos: could not load rule: {f}")
    if a in ("log", "block", "off"):
        print({"log": "DDoS filter: LOG mode. Counting what would be dropped; nothing is blocked yet.",
               "block": "DDoS filter: BLOCK mode. Flood sources are dropped and banned for 1h.",
               "off": "DDoS filter: OFF."}[a])
        if a != "off":
            print("The running daemon picks up new alert settings on its next restart (`restart`).")
    elif runner.apply:
        print(f"ddos {args.key} = {d[args.key]}")
