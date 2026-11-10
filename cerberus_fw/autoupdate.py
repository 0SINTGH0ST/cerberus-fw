"""Scheduled `update` with no clicking: a systemd timer, or /etc/cron.d when systemd isn't running."""
import os
import pathlib
import shlex
import shutil
import subprocess
import sys

from . import backend, launchd

UNIT_DIR = pathlib.Path("/etc/systemd/system")
CRON_FILE = pathlib.Path("/etc/cron.d/cerberus-fw")
NAME = "cerberus-fw-update"


def have_systemd():
    return os.path.isdir("/run/systemd/system")


def command(config=None, sub="update", replace_shell=False):
    """Shell-safe command line that runs `--apply update`, wherever Cerberus is installed."""
    exe = shutil.which("cerberus-fw")
    cfg = f" --config {shlex.quote(config)}" if config else ""
    if exe:
        return f"{'exec ' if replace_shell else ''}{shlex.quote(exe)}{cfg} --apply --no-banner {sub}"
    root = pathlib.Path(__file__).resolve().parent.parent
    return (f"cd {shlex.quote(str(root))} && {'exec ' if replace_shell else ''}{shlex.quote(sys.executable)} -m cerberus_fw"
            f"{cfg} --apply --no-banner {sub}")


def service_text(cmd):
    return ("[Unit]\nDescription=Cerberus Firewall: refresh threat feeds and DNS blocklist\n"
            "After=network-online.target\nWants=network-online.target\n\n"
            f"[Service]\nType=oneshot\nExecStart=/bin/sh -c {shlex.quote(cmd)}\n")


def timer_text(hours):
    return ("[Unit]\nDescription=Refresh Cerberus feeds every {h}h\n\n[Timer]\nOnBootSec=5min\n"
            "OnUnitActiveSec={h}h\nPersistent=true\nRandomizedDelaySec=300\n\n"
            "[Install]\nWantedBy=timers.target\n").format(h=hours)


def cron_text(cmd, hours):
    return ("# Cerberus Firewall auto-update\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            f"7 */{hours} * * * root {cmd} >> /var/log/cerberus-fw-update.log 2>&1\n")


def _run(*argv):
    subprocess.run(argv, check=True)


def status():
    if backend.IS_PF:
        return launchd.status_update()
    if have_systemd() and (UNIT_DIR / f"{NAME}.timer").exists():
        r = subprocess.run(["systemctl", "list-timers", f"{NAME}.timer", "--no-pager"],
                           capture_output=True, text=True)
        return r.stdout.strip() or "timer installed (not scheduled)"
    if CRON_FILE.exists():
        return f"cron job installed: {CRON_FILE}"
    return "auto-update is OFF"


def enable(apply, hours=6, config=None):
    if backend.IS_PF:
        return launchd.enable_update(apply, hours, config)
    if not 1 <= hours <= 168:
        raise ValueError("hours must be between 1 and 168")
    cmd = command(config)
    if have_systemd():
        files = {UNIT_DIR / f"{NAME}.service": service_text(cmd),
                 UNIT_DIR / f"{NAME}.timer": timer_text(hours)}
        how = f"systemd timer every {hours}h"
    else:
        if not pathlib.Path("/etc/cron.d").is_dir():
            raise RuntimeError("no systemd and no /etc/cron.d here; install cron or enable systemd")
        files = {CRON_FILE: cron_text(cmd, hours)}
        how = f"cron job every {hours}h (systemd not running)"
    if not apply:
        for path, text in files.items():
            print(f"[dry-run] write {path}:\n{text}")
        print(f"[dry-run] would enable: {how}")
        return
    for path, text in files.items():
        path.write_text(text)
    if have_systemd():
        _run("systemctl", "daemon-reload")
        _run("systemctl", "enable", "--now", f"{NAME}.timer")
    print(f"auto-update ON: {how}. Runs `update` by itself; first run 5 min after boot.")


def disable(apply):
    if backend.IS_PF:
        return launchd.disable_update(apply)
    if not apply:
        print("[dry-run] would remove the auto-update timer/cron job")
        return
    if have_systemd() and (UNIT_DIR / f"{NAME}.timer").exists():
        subprocess.run(["systemctl", "disable", "--now", f"{NAME}.timer"], check=False)
        for ext in ("timer", "service"):
            (UNIT_DIR / f"{NAME}.{ext}").unlink(missing_ok=True)
        _run("systemctl", "daemon-reload")
    CRON_FILE.unlink(missing_ok=True)
    print("auto-update OFF")
