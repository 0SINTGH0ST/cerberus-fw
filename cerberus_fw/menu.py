"""Interactive menu in the Skynet layout. Every choice just calls the normal CLI."""
import os
import shlex
import sys

from . import banner, dashboard, lists

GREEN = "\033[32m"
BRIGHT = "\033[1;32m"
OFF = "\033[0m"

MAIN = [
    ("1", "Unban"), ("2", "Ban"), ("3", "Malware Blacklist"), ("4", "Whitelist"),
    ("5", "Import IP List"), ("6", "Deport IP List"), ("7", "Save"), ("8", "Restart Cerberus"),
    ("9", "Temporarily Disable Cerberus"), ("10", "Update Cerberus"), ("11", "Settings"),
    ("12", "Debug Options"), ("13", "Stats"), ("14", "Install Cerberus"), ("15", "Uninstall"),
]
EXTRAS = [
    ("16", "Country Blocks"), ("17", "DNS Sinkhole"), ("18", "Domains"), ("19", "Custom Feeds"),
    ("20", "Auto-update"), ("21", "Autostart at boot"), ("22", "Jails"), ("23", "Telegram Alerts"),
    ("24", "Why is this blocked?"), ("25", "Tripwire Ports"), ("26", "Canary (DNS)"),
    ("27", "Fleet Sync"), ("28", "Trusted Users"), ("29", "Status"), ("30", "DDoS Filter"),
    ("31", "Strict Ports"), ("32", "Open-Port Watcher"),
]


def _color():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def render_menu(color=False):
    g, b, off = (GREEN, BRIGHT, OFF) if color else ("", "", "")
    rows = [f"{b}Select Menu Option{off}"]
    rows += [f"{g}[{n}]{' ' * (3 - len(n))}--> {label}{off}" for n, label in MAIN]
    rows.append("")
    rows.append(f"{b}Cerberus extras{off}")
    rows += [f"{g}[{n}]{' ' * (3 - len(n))}--> {label}{off}" for n, label in EXTRAS]
    rows.append("")
    rows.append(f"{g}[c]   --> Commands cheat sheet{off}")
    rows.append(f"{g}[e]   --> Exit{off}")
    return "\n".join(rows)


def run(apply, config, main, input_fn=input, out=print):
    """`main` is cli.main, injected to avoid a circular import."""
    base = ["--no-banner"] + (["--apply"] if apply else []) + (["--config", config] if config else [])
    color = _color()
    mode = "LIVE" if apply else "DRY-RUN (type: mode live, or restart with --apply)"

    def call(*argv):
        try:
            main(base + list(argv))
        except SystemExit:
            pass

    def ask(prompt, default=""):
        try:
            val = input_fn(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
        except EOFError:
            return "e"
        return val or default

    def sub(title, options):
        """A small numbered submenu; returns the chosen key or ''."""
        out(f"\n{title}")
        for key, label in options:
            out(f"  [{key}] --> {label}")
        pick = ask("Choose", "")
        return pick if pick in dict(options) else ""

    banner.show(apply, force=False)
    while True:
        out(dashboard.panel(config, apply, color))
        out(f"\n mode: {mode}\n")
        out(render_menu(color))
        choice = ask("\nOption").lower()
        if choice in ("e", "exit", "q", "quit"):
            return 0
        if choice == "":
            continue
        if choice in ("c", "commands", "help", "?"):
            out(lists.CHEATSHEET)
            continue

        if choice == "1":
            k = sub("Unban", [("1", "IP / range / MAC"), ("2", "Domain"), ("3", "Country"), ("4", "All bans")])
            if k == "1":
                t = ask("IP, CIDR or MAC")
                t and call("unban", t)
            elif k == "2":
                t = ask("domain")
                t and call("domain", "unblock", t)
            elif k == "3":
                t = ask("country code(s)")
                t and call("geo", "remove", *t.split())
            elif k == "4":
                if ask("remove ALL manual/jail bans? type yes") == "yes":
                    call("unban", "all")
        elif choice == "2":
            k = sub("Ban", [("1", "IP / range / MAC"), ("2", "Domain"), ("3", "Country"),
                            ("4", "Country preset (heavy-abuse list)")])
            if k == "1":
                t = ask("IP, CIDR or MAC")
                t and call("ban", t, ask("seconds or perm", "perm"))
            elif k == "2":
                t = ask("domain")
                t and call("domain", "block", t)
            elif k == "3":
                t = ask("country code(s), e.g. cn ru")
                t and call("geo", "add", *t.split())
            elif k == "4":
                if ask("blocks ~14 countries incl. VPN customers there. type yes") == "yes":
                    call("geo", "preset", "skynet")
        elif choice == "3":
            k = sub("Malware Blacklist", [("1", "Update lists now"), ("2", "Show feeds"), ("3", "Add feed"),
                                          ("4", "Remove feed"), ("5", "Block counts / status")])
            if k == "1":
                call("update")
            elif k == "2":
                call("feed", "list")
            elif k in ("3", "4"):
                kind, url = ask("type (ip/domain)", "ip"), ask("feed URL")
                url and call("feed", "add" if k == "3" else "remove", kind, url)
            elif k == "5":
                call("status")
        elif choice == "4":
            k = sub("Whitelist", [("1", "Add IP / range"), ("2", "Remove"), ("3", "List"),
                                  ("4", "Whitelist me (my SSH IP)"), ("5", "Whitelist this server"),
                                  ("6", "Allow a domain")])
            if k == "1":
                t = ask("IP or CIDR")
                t and call("whitelist", "add", t)
            elif k == "2":
                t = ask("IP or CIDR")
                t and call("whitelist", "remove", t)
            elif k == "3":
                call("whitelist", "list")
            elif k == "4":
                call("whitelist", "me")
            elif k == "5":
                call("whitelist", "self")
            elif k == "6":
                t = ask("domain")
                t and call("domain", "allow", t)
        elif choice == "5":
            t = ask("file or URL with one IP/CIDR per line")
            t and call("blacklist", "import", t, ask("seconds or perm", "perm"))
        elif choice == "6":
            t = ask("file or URL with the IP/CIDRs to remove")
            t and call("blacklist", "deport", t)
        elif choice == "7":
            call("save")
        elif choice == "8":
            call("restart")
        elif choice == "9":
            k = sub("Temporarily Disable", [("1", "Disable for N minutes"), ("2", "Disable until I enable it"),
                                            ("3", "Enable now")])
            if k == "1":
                call("disable", ask("minutes", "10"))
            elif k == "2":
                call("disable")
            elif k == "3":
                call("enable")
        elif choice == "10":
            call("update")
        elif choice == "11":
            k = sub("Settings", [("1", "Mode (live / safe)"), ("2", "Outbound blocking"), ("3", "Auto-update"),
                                 ("4", "Autostart at boot"), ("5", "Telegram"), ("6", "Show all settings"),
                                 ("7", "Change a setting")])
            if k == "1":
                call("mode", ask("live or safe", "live"))
            elif k == "2":
                call("outbound", ask("on / off / status", "status"))
            elif k == "3":
                act = ask("on / off / status", "status")
                call("autoupdate", act, *([ask("every how many hours", "6")] if act == "on" else []))
            elif k == "4":
                call("autostart", ask("on / off / status", "status"))
            elif k == "5":
                call("telegram", ask("setup / test / on / off / status", "status"))
            elif k == "6":
                call("settings")
            elif k == "7":
                parts = ask("KEY VALUE, e.g. trust_days 30").split()
                len(parts) == 2 and call("settings", "set", *parts)
        elif choice == "12":
            k = sub("Debug Options", [("1", "Info"), ("2", "Firewall rules"), ("3", "Sets"), ("4", "Log"),
                                      ("5", "Self-test")])
            names = {"1": "info", "2": "rules", "3": "sets", "4": "log", "5": "selftest"}
            if k:
                call("debug", names[k])
        elif choice == "13":
            call("stats")
        elif choice == "14":
            if ask("install: load rules, lists, boot service, auto-update. type yes") == "yes":
                call("setup")
        elif choice == "15":
            if ask("uninstall removes rules, sets, service. type yes") == "yes":
                call("uninstall", "--yes")
        elif choice == "16":
            act = ask("geo action (add/remove/list/update/preset)", "list")
            if act in ("list", "update"):
                call("geo", act)
            elif act == "preset":
                call("geo", "preset", ask("preset", "skynet"))
            elif act in ("add", "remove"):
                codes = ask("country code(s), e.g. cn ru").split()
                codes and call("geo", act, *codes)
        elif choice == "17":
            act = ask("dns action (build/test/start/stop/restart/check/top)", "check")
            if act == "check":
                call("dns", "check", ask("domain", "doubleclick.net"))
            elif act in ("build", "test", "start", "stop", "restart", "top"):
                call("dns", act)
        elif choice == "18":
            act = ask("domain action (block/unblock/allow/unallow/list)", "list")
            if act == "list":
                call("domain", "list")
            elif act in ("block", "unblock", "allow", "unallow"):
                name = ask("domain")
                name and call("domain", act, name)
        elif choice == "19":
            act = ask("feed action (add/remove/list)", "list")
            if act == "list":
                call("feed", "list")
            elif act in ("add", "remove"):
                kind, url = ask("type (ip/domain)", "domain"), ask("feed URL")
                url and call("feed", act, kind, url)
        elif choice == "20":
            act = ask("autoupdate (on/off/status)", "status")
            call("autoupdate", act, *([ask("every how many hours", "6")] if act == "on" else []))
        elif choice == "21":
            call("autostart", ask("autostart (on/off/status)", "status"))
        elif choice == "22":
            act = ask("jail action (list/enable/disable/set/test)", "list")
            if act == "list":
                call("jail", "list")
            elif act in ("enable", "disable"):
                name = ask("jail name")
                name and call("jail", act, name)
            elif act in ("set", "test"):
                parts = ask("args (set: name key value | test: name file)").split()
                parts and call("jail", act, *parts)
        elif choice == "23":
            call("telegram", ask("telegram (setup/test/on/off/auto/all/status/forget)", "status"))
        elif choice == "24":
            t = ask("IP or domain")
            t and call("why", t)
        elif choice == "25":
            act = ask("tripwire (list/add/remove/bantime)", "list")
            call("tripwire", act, *(ask("ports or duration").split() if act != "list" else []))
        elif choice == "26":
            act = ask("canary (list/hits/refresh/add/remove/mode)", "list")
            call("canary", act, *(ask("value").split() if act in ("add", "remove", "mode") else []))
        elif choice == "27":
            act = ask("fleet (status/init/key/listen/peer/share/on/off/test)", "status")
            extra = ask("arguments, e.g. 'show' or 'add 10.0.0.2'").split() if act in ("key", "listen", "peer", "share") else []
            call("fleet", act, *extra)
        elif choice == "28":
            act = ask("trusted (list/add/remove/clear)", "list")
            call("trusted", act, *(ask("IP").split() if act in ("add", "remove") else []))
        elif choice == "29":
            call("status")
        elif choice == "30":
            act = ask("ddos (status/log/block/off/set)", "status")
            if act == "set":
                parts = ask("KEY VALUE, e.g. conn 3000").split()
                len(parts) == 2 and call("ddos", "set", *parts)
            else:
                call("ddos", act)
        elif choice == "31":
            act = ask("strict (list/add/remove)", "list")
            call("strict", act, *(ask("ports, e.g. 22 3306").split() if act != "list" else []))
        elif choice == "32":
            act = ask("ports (list/check/baseline/accept/mode/public)", "list")
            extra = ask("arguments, e.g. 'strict' or '8080' or 'add 8443'").split() if act in ("accept", "mode", "public") else []
            call("ports", act, *extra)
        else:
            try:
                call(*shlex.split(choice))  # typed a real command, e.g. "geo list"
            except ValueError:
                out("unknown choice")
