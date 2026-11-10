"""Telegram alerts. The bot token lives in its own root-only file (0600), never in config.json,
never on a command line, and is never printed back."""
import getpass
import json
import os
import pathlib
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

TOKEN_RE = re.compile(r"^\d{6,12}:[A-Za-z0-9_-]{30,50}$")
API = "https://api.telegram.org/bot{token}/{method}"
MAX_PER_MINUTE = 20


class Telegram:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        self._sent, self._dropped = [], 0
        self._lock = threading.Lock()

    # ---- storage
    def load(self):
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def save(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # never world-readable
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.path)

    def forget(self):
        self.path.unlink(missing_ok=True)

    def status(self):
        d = self.load()
        if not d.get("token"):
            return "telegram: not set up (run `telegram setup`)"
        return (f"telegram: {'ON' if d.get('enabled', True) else 'OFF'}  bot ...{d['token'][-4:]}  "
                f"chat {d.get('chat_id', '(not set)')}  alerts: {d.get('notify', 'auto')}")

    # ---- API
    def _call(self, method, params=None, token=None, timeout=10):
        token = token or self.load().get("token")
        if not token:
            raise RuntimeError("no Telegram token (run `telegram setup`)")
        body = urllib.parse.urlencode(params or {}).encode()
        req = urllib.request.Request(API.format(token=token, method=method), data=body)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Telegram rejected the request (HTTP {e.code}); check the token") from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise RuntimeError(f"cannot reach Telegram: {type(e).__name__}") from None
        if not data.get("ok"):
            raise RuntimeError(f"Telegram error: {data.get('description', 'unknown')}")
        return data["result"]

    def find_chat(self, token):
        """After you message the bot, getUpdates shows your chat id."""
        for upd in reversed(self._call("getUpdates", token=token)):
            chat = (upd.get("message") or upd.get("channel_post") or {}).get("chat")
            if chat:
                return str(chat["id"])
        return None

    def send(self, text, force=False):
        d = self.load()
        if not d.get("token") or not d.get("chat_id") or not (d.get("enabled", True) or force):
            return False
        self._call("sendMessage", {"chat_id": d["chat_id"], "text": text[:3500],
                                   "disable_web_page_preview": "true"})
        return True

    # ---- fire-and-forget alerts used by the daemon
    def alert(self, text, kind="auto"):
        d = self.load()
        if not d.get("token") or not d.get("enabled", True):
            return
        if kind == "manual" and d.get("notify", "auto") != "all":
            return
        now = time.time()
        with self._lock:
            self._sent = [t for t in self._sent if now - t < 60]
            if len(self._sent) >= MAX_PER_MINUTE:
                self._dropped += 1          # flood guard: a scan must not spam you or hit API limits
                return
            self._sent.append(now)
            if self._dropped:
                text += f"\n(+{self._dropped} more alerts suppressed in the last minute)"
                self._dropped = 0
        threading.Thread(target=self._safe_send, args=(text,), daemon=True).start()

    def _safe_send(self, text):
        try:
            self.send(text)
        except RuntimeError as e:
            print(f"telegram: {e}")


def host():
    return socket.gethostname()


def setup(tg, apply, ask_token=getpass.getpass, ask=input, out=print):
    out("1) In Telegram open @BotFather -> /newbot -> copy the token it gives you.")
    token = ask_token("Paste the bot token (hidden, not shown): ").strip()
    if not TOKEN_RE.match(token):
        raise ValueError("that does not look like a bot token (expected 123456789:AA...)")
    out("2) Open your new bot in Telegram and send it any message (e.g. 'hi'), then press Enter here.")
    ask("")
    chat = tg.find_chat(token) if apply else None
    if not chat:
        chat = ask("Could not find the chat automatically. Type your chat id (or leave empty to stop): ").strip()
        if not chat:
            raise ValueError("no chat id; send the bot a message and run `telegram setup` again")
    if not re.fullmatch(r"-?\d{3,20}", chat):
        raise ValueError("chat id should be a number")
    if not apply:
        out("[dry-run] would save the token (0600) and chat id. Re-run with --apply.")
        return
    tg.save({"token": token, "chat_id": chat, "enabled": True, "notify": "auto"})
    tg.send(f"✅ Cerberus connected on {host()}. You will get ban alerts here.", force=True)
    out("saved. A test message was sent to your Telegram.")


def set_flag(tg, apply, **kv):
    d = tg.load()
    if not d.get("token"):
        raise ValueError("telegram is not set up yet (run `telegram setup`)")
    if apply:
        d.update(kv)
        tg.save(d)
    else:
        print(f"[dry-run] would set {kv}")
