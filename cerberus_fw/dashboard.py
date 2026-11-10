"""Skynet-style dashboard: a System box and the one-line counters, all green."""
import os
import pathlib
import platform
import re
import shutil
import socket
import subprocess

from . import launchd, ddos, __version__, backend, counts, fleet, lists, notify
from . import config as cfgmod
from .state import State

WIDTH = 86
LABEL = 20
GREEN, BRIGHT, OFF = "\033[32m", "\033[1;92m", "\033[0m"


def _unit(name):
    if backend.IS_PF:
        label = launchd.SERVICE if name.endswith(".service") else launchd.UPDATE
        return "ON" if launchd.is_loaded(label) else "OFF"
    try:
        r = subprocess.run(["systemctl", "is-enabled", name], capture_output=True, text=True, timeout=5)
        return "ON" if r.stdout.strip() == "enabled" else "OFF"
    except (OSError, subprocess.SubprocessError):
        return "n/a"


def _first_line(runner, *cmd):
    try:
        out = runner.probe(*cmd)
        return (out.stdout or out.stderr).strip().splitlines()[0][:60] if (out.stdout or out.stderr).strip() else "not installed"
    except (IndexError, OSError):
        return "not installed"


def _os_name():
    try:
        for line in pathlib.Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip('"')
    except OSError:
        pass
    return platform.system()


def _server_ip(runner):
    m = re.search(r"dev (\S+) src (\S+)", runner.probe("ip", "-4", "route", "get", "1.1.1.1").stdout)
    return f"{m.group(2)}  ({m.group(1)})" if m else "unknown"


def rows(cfg, runner, apply):
    st = State(cfg["state_file"], readonly=True).load()
    countries = " ".join(c for c in st.get("countries", [])) or "none"
    tg = notify.Telegram(cfg["telegram_file"]).load()
    fl = fleet.load(cfg)
    wl_ips = len(lists.wl_entries(cfg["allow_file"]))
    live = apply or cfg.get("live")
    return [
        ("Host", socket.gethostname()),
        ("Cerberus Version", f"v{__version__}   mode: {'LIVE' if live else 'SAFE (preview, add --apply)'}"),
        ("Install Dir", str(pathlib.Path(__file__).resolve().parent.parent)),
        ("OS", f"{_os_name()} (Kernel {platform.release()})"),
        *([("pf", "pfctl " + ("found" if shutil.which("pfctl") else "NOT FOUND") + "   anchor: cerberus")]
          if backend.IS_PF else
          [("iptables", _first_line(runner, "iptables", "--version")),
           ("ipset", _first_line(runner, "ipset", "version"))]),
        ("Server IP", _server_ip(runner)),
        ("Whitelist", f"{wl_ips} IPs   trusted users: {len(st.get('trusted', {}))}"),
        ("Outbound Blocking", "ON" if cfg.get("outbound", True) else "OFF"),
        ("DDoS Filter", "n/a on macOS" if backend.IS_PF else ddos.get(cfg)["mode"].upper()),
        ("Automatic", f"boot service {_unit('cerberus-fw.service')}   auto-update {_unit('cerberus-fw-update.timer')}"),
        ("Alerts / Fleet", f"telegram {'ON' if tg.get('token') and tg.get('enabled', True) else 'OFF'}   "
                           f"fleet {'ON, ' + str(len(fl['peers'])) + ' peers' if fl['enabled'] else 'OFF'}"),
        ("Banned Countries", countries),
    ]


def render(cfg, runner, apply=False, color=False):
    g, b, off = (GREEN, BRIGHT, OFF) if color else ("", "", "")
    val_w = WIDTH - LABEL - 5
    out = [f"{g}╔═════ System " + "═" * (WIDTH - 15) + f"╗{off}"]
    for label, value in rows(cfg, runner, apply):
        value = (value[: val_w - 1] + "…") if len(value) > val_w else value
        hi = b if label == "Banned Countries" else g
        out.append(f"{g}║ {label:<{LABEL - 2}} │{off} {hi}{value:<{val_w}}{off}{g}║{off}")
    out.append(f"{g}╚" + "═" * (LABEL) + "╧" + "═" * (WIDTH - LABEL - 3) + f"╝{off}")
    out.append("")
    out.append(counts.status_line(cfg, runner, color))
    return "\n".join(out)


def panel(config_path, apply=False, color=False):
    """Never raises: a broken dashboard must not break the menu."""
    try:
        cfg = cfgmod.load(config_path)
        return render(cfg, backend.Runner(apply=False, quiet=True), apply, color)
    except Exception as exc:  # noqa: BLE001
        return f" (dashboard unavailable: {exc})"
