"""macOS boot service + scheduled update via launchd (the systemd/cron equivalent)."""
import pathlib
import plistlib
import subprocess

from . import autoupdate

SERVICE = "com.cerberus-fw"
UPDATE = "com.cerberus-fw.update"
DIR = pathlib.Path("/Library/LaunchDaemons")


def plist_path(label):
    return DIR / f"{label}.plist"


def service_plist(config=None):
    sh = lambda sub, rep=False: autoupdate.command(config, sub, rep)  # noqa: E731
    script = f"{sh('init')}; {sh('update')}; {sh('run', True)}"
    return {"Label": SERVICE, "ProgramArguments": ["/bin/sh", "-c", script], "RunAtLoad": True,
            "KeepAlive": True, "ThrottleInterval": 30,
            "StandardOutPath": "/var/log/cerberus-fw.log", "StandardErrorPath": "/var/log/cerberus-fw.log"}


def update_plist(hours, config=None):
    return {"Label": UPDATE, "ProgramArguments": ["/bin/sh", "-c", autoupdate.command(config)],
            "StartInterval": int(hours) * 3600, "RunAtLoad": False,
            "StandardOutPath": "/var/log/cerberus-fw-update.log", "StandardErrorPath": "/var/log/cerberus-fw-update.log"}


def is_loaded(label):
    try:
        return subprocess.run(["launchctl", "print", f"system/{label}"], capture_output=True).returncode == 0
    except OSError:
        return False


def _install(apply, label, data, what):
    path = plist_path(label)
    if not apply:
        print(f"[dry-run] write {path}:\n{plistlib.dumps(data).decode()}\n[dry-run] launchctl bootstrap system {path}  ({what})")
        return
    path.write_bytes(plistlib.dumps(data))
    path.chmod(0o644)
    subprocess.run(["launchctl", "bootout", f"system/{label}"], capture_output=True)
    subprocess.run(["launchctl", "bootstrap", "system", str(path)], check=True)


def _remove(apply, label):
    if not apply:
        print(f"[dry-run] launchctl bootout system/{label} and delete {plist_path(label)}")
        return
    subprocess.run(["launchctl", "bootout", f"system/{label}"], capture_output=True)
    plist_path(label).unlink(missing_ok=True)


def enable_service(apply, config=None):
    _install(apply, SERVICE, service_plist(config), "starts at every boot")
    if apply:
        print("autostart ON: Cerberus rebuilds its tables, feeds and bans at every boot.")


def disable_service(apply):
    _remove(apply, SERVICE)


def enable_update(apply, hours, config=None):
    if not 1 <= hours <= 168:
        raise ValueError("hours must be between 1 and 168")
    _install(apply, UPDATE, update_plist(hours, config), f"every {hours}h")
    if apply:
        print(f"auto-update ON: every {hours}h.")


def disable_update(apply):
    _remove(apply, UPDATE)


def status_service():
    return f"{SERVICE}: " + ("loaded" if is_loaded(SERVICE) else "not loaded")


def status_update():
    return f"{UPDATE}: " + ("loaded" if is_loaded(UPDATE) else "not loaded")
