"""Always-on protection: a boot service that rebuilds the firewall by itself (no clicking)."""
import pathlib
import subprocess

from . import autoupdate, backend, launchd

UNIT = pathlib.Path("/etc/systemd/system/cerberus-fw.service")
WSL_HELP = """\
This machine is not running systemd, so nothing can start Cerberus at boot.
On a normal server this does not apply. On WSL, enable systemd once:

  sudo sh -c 'printf "[boot]\\nsystemd=true\\n" >> /etc/wsl.conf'
  (then in Windows PowerShell:  wsl --shutdown )

then run this command again."""


def service_text(config=None):
    sh = lambda sub, rep=False: autoupdate.command(config, sub, rep)  # noqa: E731
    q = autoupdate.shlex.quote
    return f"""[Unit]
Description=Cerberus Firewall: IP/MAC bans, feeds, country blocks, log auto-bans
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
TimeoutStartSec=300
ExecStartPre=/bin/sh -c {q(sh("init"))}
ExecStartPre=-/bin/sh -c {q(sh("update"))}
ExecStart=/bin/sh -c {q(sh("run", True))}
Restart=on-failure
RestartSec=30
StartLimitIntervalSec=600
StartLimitBurst=5

[Install]
WantedBy=multi-user.target
"""


def status():
    if backend.IS_PF:
        return launchd.status_service()
    if not autoupdate.have_systemd():
        return "autostart is OFF (systemd not running)"
    r = subprocess.run(["systemctl", "is-enabled", "cerberus-fw.service"], capture_output=True, text=True)
    a = subprocess.run(["systemctl", "is-active", "cerberus-fw.service"], capture_output=True, text=True)
    return f"cerberus-fw.service: enabled={r.stdout.strip() or 'no'} active={a.stdout.strip() or 'no'}"


def enable(apply, config=None, hours=6):
    if backend.IS_PF:
        launchd.enable_service(apply, config)
        launchd.enable_update(apply, hours, config)
        return
    if not autoupdate.have_systemd():
        print(WSL_HELP)
        return
    text = service_text(config)
    if not apply:
        print(f"[dry-run] write {UNIT}:\n{text}\n[dry-run] enable --now cerberus-fw.service + auto-update every {hours}h")
        return
    UNIT.write_text(text)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "cerberus-fw.service"], check=True)
    autoupdate.enable(True, hours, config)
    print("autostart ON: Cerberus now rebuilds its sets, firewall chain, feeds and bans at every boot.")


def disable(apply):
    if backend.IS_PF:
        launchd.disable_service(apply)
        launchd.disable_update(apply)
        return
    if not apply:
        print("[dry-run] would stop and remove cerberus-fw.service (firewall rules stay until teardown)")
        return
    if autoupdate.have_systemd():
        subprocess.run(["systemctl", "disable", "--now", "cerberus-fw.service"], check=False)
        UNIT.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
    autoupdate.disable(True)
    print("autostart OFF. Existing rules remain until `--apply teardown`.")
