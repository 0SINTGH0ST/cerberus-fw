import io
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout

os.environ["CERBERUS_NO_BANNER"] = "1"
os.environ["CERBERUS_NO_SUDO"] = "1"  # keep test output clean
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from unittest import mock  # noqa: E402

from cerberus_fw import backend, banner, cli, config, feeds, geo, lists, menu, stats  # noqa: E402
from cerberus_fw.engine import Bucket, Decisions  # noqa: E402
from cerberus_fw.state import State, is_allowed  # noqa: E402


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Recorder(backend.Runner):
    """Runner that records commands instead of executing them."""

    def __init__(self):
        super().__init__(apply=True, quiet=True)  # apply=True so state persists; nothing executes
        self.calls = []

    def run(self, *cmd, input=None, check=False):
        import subprocess
        self.calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def probe(self, *cmd):
        import subprocess
        return subprocess.CompletedProcess(cmd, 1, "", "")


def make_cfg(tmp):
    cfg = config.load("/nonexistent")
    cfg["state_file"] = str(pathlib.Path(tmp) / "state.json")
    cfg["allow_file"] = str(pathlib.Path(tmp) / "allow.txt")
    return cfg


class TestBucket(unittest.TestCase):
    def test_trips_at_threshold(self):
        clock = FakeClock()
        b = Bucket(3, 60, clock)
        self.assertFalse(b.add("1.2.3.4"))
        self.assertFalse(b.add("1.2.3.4"))
        self.assertTrue(b.add("1.2.3.4"))

    def test_window_expiry(self):
        clock = FakeClock()
        b = Bucket(3, 60, clock)
        b.add("x"); b.add("x")
        clock.t += 120
        self.assertFalse(b.add("x"))

    def test_keys_independent(self):
        b = Bucket(2, 60, FakeClock())
        self.assertFalse(b.add("a"))
        self.assertFalse(b.add("b"))
        self.assertTrue(b.add("a"))


class TestAllow(unittest.TestCase):
    def test_private_and_loopback(self):
        for ip in ("127.0.0.1", "10.1.2.3", "192.168.1.5", "169.254.1.1", "not-an-ip"):
            self.assertTrue(is_allowed(ip, "/nonexistent"), ip)

    def test_public_not_allowed_unless_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = pathlib.Path(tmp) / "allow.txt"
            f.write_text("# me\n45.9.9.0/24\n")
            self.assertTrue(is_allowed("45.9.9.9", str(f)))
            self.assertFalse(is_allowed("45.8.8.9", str(f)))


class TestFeeds(unittest.TestCase):
    def test_parse_ips_filters_private_and_junk(self):
        text = "; comment\n1.2.3.0/24 ; SBL1\n10.0.0.1\n999.1.1.1\n8.8.8.8\n"
        self.assertEqual(feeds.parse_ips(text), {"1.2.3.0/24", "8.8.8.8"})

    def test_parse_domains_hosts_and_plain(self):
        text = "127.0.0.1 localhost\n0.0.0.0 ads.example.com # x\nevil.test.org\nbad line here\n"
        self.assertEqual(feeds.parse_domains(text), {"ads.example.com", "evil.test.org"})


class TestDecisions(unittest.TestCase):
    def test_escalation_to_permanent(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Decisions({**make_cfg(tmp), "permanent_bans": False}, Recorder())
            ip = "45.9.9.50"
            durations = []
            for _ in range(5):
                with redirect_stdout(io.StringIO()):
                    durations.append(d.ban(ip, "ip", "auto", "test"))
            self.assertEqual(durations, [3600, 86400, 604800, None, None])
            self.assertIsNone(d.state.active_bans()[ip]["expires"])

    def test_automatic_bans_are_permanent_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Decisions(make_cfg(tmp), Recorder())
            with redirect_stdout(io.StringIO()):
                self.assertIsNone(d.ban("45.9.9.51", "ip", "auto", "scenario:ssh"))
                self.assertIsNone(d.ban("45.9.9.52", "ip", 3600, "tripwire:23"))      # jail/tripwire time limits are overridden
                self.assertEqual(d.ban("45.9.9.53", "ip", 600, "manual"), 600)       # an explicit manual time is respected
            self.assertIsNone(d.state.active_bans()["45.9.9.51"]["expires"])

    def test_hub_stream_parsing(self):
        from cerberus_fw import hubclient
        msg = {"new": [{"type": "ban", "scope": "Ip", "value": "5.5.5.5"}, {"type": "captcha", "scope": "Ip", "value": "6.6.6.6"},
                       {"type": "ban", "scope": "Range", "value": "9.9.0.0/16"}], "deleted": [{"type": "ban", "scope": "Ip", "value": "7.7.7.7"}]}
        self.assertEqual(hubclient.parse_stream(msg), (["5.5.5.5", "9.9.0.0/16"], ["7.7.7.7"]))
        self.assertEqual(hubclient.parse_stream({"new": None, "deleted": None}), ([], []))

    def test_repeat_ban_of_banned_ip_does_not_recount_alert_or_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Recorder()
            d = Decisions(make_cfg(tmp), rec)
            hooked = []
            d.ban_hooks = [lambda *a: hooked.append(a)]
            with redirect_stdout(io.StringIO()):
                d.ban("45.9.9.77", "ip", "auto", "scenario:http-bad-paths")
                n_calls, n_hooks = len(rec.calls), len(hooked)
                for _ in range(12):             # a 12-line scanner burst against an already-banned IP
                    self.assertIsNone(d.ban("45.9.9.77", "ip", "auto", "scenario:http-bad-paths"))
            self.assertEqual(d.state.load()["offenses"]["45.9.9.77"], 1)
            self.assertEqual(len(rec.calls), n_calls)
            self.assertEqual(len(hooked), n_hooks)

    def test_longer_ban_still_upgrades_a_timed_ban(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Decisions(make_cfg(tmp), Recorder())
            with redirect_stdout(io.StringIO()):
                d.ban("45.9.9.78", "ip", 600, "manual")
                d.ban("45.9.9.78", "ip", "perm", "manual")
            self.assertIsNone(d.state.active_bans()["45.9.9.78"]["expires"])
            self.assertEqual(d.state.load()["offenses"]["45.9.9.78"], 2)

    def test_private_ip_never_banned(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Recorder()
            d = Decisions(make_cfg(tmp), rec)
            with redirect_stdout(io.StringIO()):
                self.assertIsNone(d.ban("192.168.1.10", "ip", "perm", "t"))
            self.assertEqual(rec.calls, [])

    def test_unban_clears_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Decisions(make_cfg(tmp), Recorder())
            with redirect_stdout(io.StringIO()):
                d.ban("45.9.9.7", "ip", "perm", "t")
                d.unban("45.9.9.7")
            self.assertNotIn("45.9.9.7", d.state.active_bans())

    def test_mac_ban_uses_mac_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Recorder()
            d = Decisions(make_cfg(tmp), rec)
            d._gw_mac = "00:00:00:00:00:01"
            with redirect_stdout(io.StringIO()):
                d.ban("AA:BB:CC:DD:EE:FF", "mac", "perm", "t")
                self.assertIsNone(d.ban("00:00:00:00:00:01", "mac", "perm", "t"))
            self.assertIn(("ipset", "add", "-exist", backend.SET_MAC, "aa:bb:cc:dd:ee:ff", "timeout", "0"), rec.calls)

    def test_restore_skips_expired(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Recorder()
            d = Decisions(make_cfg(tmp), rec)
            d.state.save({"offenses": {}, "bans": {
                "45.9.9.1": {"kind": "ip", "reason": "x", "since": 0, "expires": 1},
                "45.9.9.2": {"kind": "ip", "reason": "x", "since": 0, "expires": None},
            }})
            with redirect_stdout(io.StringIO()):
                d.restore()
            targets = [c[4] for c in rec.calls if c[0] == "ipset" and c[1] == "add"]
            self.assertEqual(targets, ["45.9.9.2"])
            self.assertNotIn("45.9.9.1", State(d.cfg["state_file"]).load()["bans"])


SS_LISTEN = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 511 *:443 *:*\n"
SS_ALL = """ESTAB 0 0 10.0.0.5:22 45.9.9.9:51000
ESTAB 0 0 10.0.0.5:22 45.9.9.9:51001
ESTAB 0 0 10.0.0.5:443 [::ffff:8.8.4.4]:40000
ESTAB 0 0 10.0.0.5:48000 140.82.114.4:443
TIME-WAIT 0 0 10.0.0.5:48001 140.82.114.4:443
LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
"""
IPT = """Chain CERBERUS (1 references)
    pkts      bytes target     prot opt in     out     source               destination
       0          0 RETURN     0    --  *      *       0.0.0.0/0            0.0.0.0/0            match-set cf_allow src
      12        960 DROP       0    --  *      *       0.0.0.0/0            0.0.0.0/0            match-set cf_block src
    3400     204000 DROP       0    --  *      *       0.0.0.0/0            0.0.0.0/0            match-set cf_feed src
"""


class TestStats(unittest.TestCase):
    def test_direction_split(self):
        c = stats.classify(SS_ALL, stats.listening_ports(SS_LISTEN))
        self.assertEqual(len(c["inbound"]), 3)
        self.assertEqual(len(c["outbound"]), 2)
        self.assertIn("8.8.4.4", [r["peer"] for r in c["inbound"]])  # ::ffff: stripped

    def test_loopback_hidden_unless_all(self):
        text = SS_ALL + "ESTAB 0 0 127.0.0.1:50000 127.0.0.1:8088\nESTAB 0 0 [::1]:50001 [::1]:8088\n"
        listen = stats.listening_ports(SS_LISTEN)
        base = stats.classify(text, listen)
        full = stats.classify(text, listen, include_local=True)
        self.assertEqual(len(base["outbound"]), 2)
        self.assertEqual(len(full["outbound"]), 4)

    def test_summary_flags_banned(self):
        c = stats.classify(SS_ALL, stats.listening_ports(SS_LISTEN))
        s = stats.summarize(c, banned={"45.9.9.9"})
        top = s["inbound"]["top_peers"][0]
        self.assertEqual((top["ip"], top["conns"], top["banned"]), ("45.9.9.9", 2, True))
        self.assertEqual(s["outbound"]["top_ports"][0]["port"], "443")

    def test_parse_drops(self):
        d = stats.parse_drops(IPT)
        self.assertEqual(d["cf_block"], {"packets": 12, "bytes": 960})
        self.assertEqual(d["cf_feed"]["packets"], 3400)
        self.assertNotIn("cf_allow", d)

    def test_render_has_sections(self):
        c = stats.classify(SS_ALL, stats.listening_ports(SS_LISTEN))
        data = {"connections": stats.summarize(c, {"45.9.9.9"}), "listening_ports": ["22", "443"],
                "firewall_drops": stats.parse_drops(IPT)}
        out = stats.render(data)
        for needle in ("INBOUND", "OUTBOUND", "[BANNED]", "BLOCKED BY CERBERUS", "cf_feed"):
            self.assertIn(needle, out)


class TestLists(unittest.TestCase):
    def test_mac_detection(self):
        self.assertTrue(lists.is_mac("AA:BB:CC:DD:EE:FF"))
        self.assertTrue(lists.is_mac("aa-bb-cc-dd-ee-ff"))
        self.assertFalse(lists.is_mac("45.9.9.9"))
        self.assertEqual(lists.normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")

    def test_whitelist_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = str(pathlib.Path(tmp) / "sub" / "allow.txt")
            self.assertTrue(lists.wl_add(f, "45.8.8.8"))
            self.assertFalse(lists.wl_add(f, "45.8.8.8"))      # no duplicates
            self.assertTrue(lists.wl_add(f, "45.7.0.0/16"))
            self.assertEqual(lists.wl_entries(f), ["45.8.8.8", "45.7.0.0/16"])
            self.assertTrue(lists.wl_remove(f, "45.8.8.8"))
            self.assertFalse(lists.wl_remove(f, "45.8.8.8"))
            self.assertEqual(lists.wl_entries(f), ["45.7.0.0/16"])

    def test_validate_ip(self):
        self.assertEqual(lists.validate_ip("45.9.9.9"), "45.9.9.9")
        self.assertEqual(lists.validate_ip("45.9.9.0/24"), "45.9.9.0/24")
        with self.assertRaises(ValueError):
            lists.validate_ip("not-an-ip")


class TestGeo(unittest.TestCase):
    def test_valid_codes(self):
        for ok in ("cn", "ru", "us"):
            self.assertTrue(geo.valid(ok))
        for bad in ("CN", "usa", "c", "1a", ""):
            self.assertFalse(geo.valid(bad))

    def test_fetch_falls_back_to_second_source(self):
        calls = []

        def fake_fetch(url):
            calls.append(url)
            return "" if "first" in url else "# Country\n45.1.0.0/16\n45.2.0.0/16\n"

        with mock.patch.object(feeds, "fetch", fake_fetch):
            nets = geo.fetch_country("zz", ["https://first/{cc}", "https://second/{cc}"])
        self.assertEqual(nets, {"45.1.0.0/16", "45.2.0.0/16"})
        self.assertEqual(calls, ["https://first/zz", "https://second/zz"])

    def test_country_state_add_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Decisions(make_cfg(tmp), Recorder())
            self.assertEqual(d.add_countries(["ru", "cn"]), ["cn", "ru"])
            self.assertEqual(d.add_countries(["cn"]), ["cn", "ru"])
            self.assertEqual(d.remove_countries(["ru"]), ["cn"])
            self.assertEqual(d.countries(), ["cn"])


class TestBanner(unittest.TestCase):
    def test_border_credit_and_uniform_width(self):
        lines = banner.render(False, 5, color=False).splitlines()
        self.assertEqual(len({len(l) for l in lines}), 1)               # perfect rectangle
        self.assertTrue(set(lines[0]) == {"#"} and set(lines[-1]) == {"#"})
        self.assertTrue(all(l.startswith("## ") and l.endswith(" ##") for l in lines[1:-1]))
        text = "\n".join(lines)
        self.assertIn("coded by OSINTGH0ST", text)
        self.assertIn("(@)_(@)", text)

    def test_color_does_not_break_layout(self):
        plain = banner.render(True, 0, color=False)
        colored = banner.render(True, 0, color=True)
        import re
        self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", colored), plain)


class TestBannerAnimation(unittest.TestCase):
    def test_every_frame_keeps_the_rectangle(self):
        import re
        for poses in banner.FRAMES:
            for color in (False, True):
                lines = banner.render(True, 0, color, poses).splitlines()
                plain = [re.sub(r"\x1b\[[0-9;]*m", "", l) for l in lines]
                self.assertEqual(len({len(l) for l in plain}), 1, poses)

    def test_poses_change_eyes_per_head(self):
        text = banner.render(False, 0, False, ("open", "sleep", "growl"))
        self.assertIn("(@)_(@)", text)
        self.assertIn("(-)_(-)", text)
        self.assertIn("(>)_(<)", text)
        self.assertEqual(banner.FRAMES[-1], ("open",) * 3)

    def test_animation_plays_on_tty(self):
        import io
        class TTY(io.StringIO):
            def isatty(self):
                return True
        import shutil as sh
        old, banner.FRAME_DELAY = banner.FRAME_DELAY, 0
        real = sh.get_terminal_size
        try:
            sh.get_terminal_size = lambda d=None: os.terminal_size((100, 60))
            s = TTY()
            banner.show(True, 0, stream=s, force=True)
            sh.get_terminal_size = lambda d=None: os.terminal_size((100, 20))
            short = TTY()
            banner.show(True, 0, stream=short, force=True)
        finally:
            banner.FRAME_DELAY = old
            sh.get_terminal_size = real
        self.assertGreater(s.getvalue().count("A\033") + s.getvalue().count("\033["), len(banner.FRAMES))
        self.assertIn("coded by OSINTGH0ST", s.getvalue())
        self.assertEqual(short.getvalue().count("coded by OSINTGH0ST"), 1)  # short window: printed once


class TestAutoUpdate(unittest.TestCase):
    def test_texts(self):
        from cerberus_fw import autoupdate as au
        cmd = au.command()
        self.assertIn("--apply", cmd)
        self.assertIn("update", cmd)
        self.assertIn("OnUnitActiveSec=3h", au.timer_text(3))
        self.assertIn("*/3", au.cron_text(cmd, 3))
        self.assertIn("ExecStart=/bin/sh -c", au.service_text(cmd))

    def test_bad_interval_and_dry_run(self):
        from cerberus_fw import autoupdate as au
        with self.assertRaises(ValueError):
            au.enable(False, 0)
        au.enable(False, 6)  # dry-run writes nothing


class TestAutostart(unittest.TestCase):
    def test_service_text(self):
        from cerberus_fw import autostart
        t = autostart.service_text()
        for want in ("init", "update", "run", "Restart=on-failure", "WantedBy=multi-user.target"):
            self.assertIn(want, t)
        self.assertNotIn("exec cd", t)       # regression: `exec cd` crashed the service in a loop
        self.assertRegex(t, r"ExecStart=/bin/sh -c .*exec .*python.* run")
        self.assertIn("StartLimitBurst", t)
        self.assertIn("ExecStartPre=-", t)   # a failed feed download must not stop the firewall

    def test_dry_run_and_no_systemd(self):
        from cerberus_fw import autostart
        autostart.enable(False)  # prints; writes nothing


class TestPanelAndDefault(unittest.TestCase):
    def test_panel_never_raises_and_is_green_on_a_tty(self):
        import tempfile
        from cerberus_fw import dashboard
        d = pathlib.Path(tempfile.mkdtemp())
        (d / "a.txt").write_text("1.2.3.4\n5.6.7.8\n")
        f = d / "c.json"
        f.write_text(json.dumps({"state_file": str(d / "s.json"), "allow_file": str(d / "a.txt"),
                                 "domain_allow_file": str(d / "da"), "domain_block_file": str(d / "db")}))
        plain = dashboard.panel(str(f))
        self.assertIn("Whitelist", plain)
        self.assertIn("2 IPs", plain)
        self.assertNotIn("\033[", plain)
        self.assertIn("\033[32m", dashboard.panel(str(f), color=True))
        self.assertIsInstance(dashboard.panel(str(d / "missing-dir" / "x.json")), str)

    def test_bare_command_opens_menu(self):
        seen = []
        with mock.patch.object(cli.menu, "run", lambda *a, **k: seen.append(a) or 0):
            cli.main(["--no-banner"])
        self.assertEqual(len(seen), 1)


class TestJails(unittest.TestCase):
    def _cfg(self):
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg.update(state_file=str(d / "s.json"), allow_file=str(d / "a.txt"))
        return cfg, d

    def test_parse_time(self):
        from cerberus_fw import jails
        self.assertEqual(jails.parse_time("10m"), 600)
        self.assertEqual(jails.parse_time("2d"), 172800)
        self.assertEqual(jails.parse_time("perm"), "perm")
        with self.assertRaises(ValueError):
            jails.parse_time("soon")

    def test_enable_set_add_remove_and_effective(self):
        from cerberus_fw import jails
        from cerberus_fw.engine import effective_jails
        from cerberus_fw.state import State
        cfg, d = self._cfg()
        r = backend.Runner(apply=True, quiet=True) if False else mock.Mock(apply=True)
        jails.set_enabled(cfg, r, "ssh-bruteforce", False)
        jails.set_value(cfg, r, "ssh-bruteforce", "maxretry", "3")
        jails.set_value(cfg, r, "ssh-bruteforce", "bantime", "1h")
        jails.add(cfg, r, "my-app", "/var/log/app.log", r"fail from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})", 4, "5m", "perm")
        by = {j["name"]: j for j in effective_jails(cfg, State(cfg["state_file"]).load())}
        self.assertFalse(by["ssh-bruteforce"]["enabled"])
        self.assertEqual((by["ssh-bruteforce"]["threshold"], by["ssh-bruteforce"]["bantime"]), (3, 3600))
        self.assertEqual((by["my-app"]["window"], by["my-app"]["bantime"]), (300, "perm"))
        self.assertIn("my-app", jails.listing(cfg))
        jails.remove(cfg, r, "my-app")
        with self.assertRaises(ValueError):
            jails.remove(cfg, r, "ssh-bruteforce")   # built-ins can only be disabled

    def test_regex_must_name_ip_and_builtin_name_protected(self):
        from cerberus_fw import jails
        cfg, d = self._cfg()
        r = mock.Mock(apply=True)
        with self.assertRaises(ValueError):
            jails.add(cfg, r, "x", "/l", r"no group here")
        with self.assertRaises(ValueError):
            jails.add(cfg, r, "ssh-bruteforce", "/l", r"(?P<ip>\d+)")

    def test_regex_tester(self):
        from cerberus_fw import jails
        cfg, d = self._cfg()
        log = d / "auth.log"
        log.write_text("\n".join(["sshd: Failed password for root from 45.9.9.9 port 22"] * 6 + ["ok line"]))
        out = jails.test(cfg, "ssh-bruteforce", str(log))
        self.assertIn("6 of 7 lines match", out)
        self.assertIn("would be banned", out)


class TestTelegram(unittest.TestCase):
    TOKEN = "123456789:" + "A" * 35

    def _tg(self):
        import tempfile
        from cerberus_fw import notify
        return notify.Telegram(pathlib.Path(tempfile.mkdtemp()) / "tg.json")

    def test_token_file_is_private_and_never_printed(self):
        from cerberus_fw import notify
        tg = self._tg()
        tg.save({"token": self.TOKEN, "chat_id": "42", "enabled": True})
        self.assertEqual(oct(tg.path.stat().st_mode & 0o777), "0o600")
        self.assertNotIn(self.TOKEN, tg.status())
        self.assertIn("AAAA", tg.status())          # only the last 4 characters
        tg.forget()
        self.assertFalse(tg.path.exists())

    def test_setup_validates_token_and_saves(self):
        from cerberus_fw import notify
        tg = self._tg()
        with self.assertRaises(ValueError):
            notify.setup(tg, True, ask_token=lambda _p: "not-a-token", ask=lambda _p: "", out=lambda *_: None)
        calls = []
        with mock.patch.object(notify.Telegram, "find_chat", lambda self, t: "777"), \
             mock.patch.object(notify.Telegram, "_call", lambda self, m, p=None, token=None, timeout=10: calls.append((m, p))):
            notify.setup(tg, True, ask_token=lambda _p: self.TOKEN, ask=lambda _p: "", out=lambda *_: None)
        self.assertEqual(tg.load()["chat_id"], "777")
        self.assertEqual(calls[0][0], "sendMessage")

    def test_alert_respects_off_manual_and_flood_limit(self):
        from cerberus_fw import notify
        tg = self._tg()
        sent = []
        tg._safe_send = lambda text: sent.append(text)
        tg.save({"token": self.TOKEN, "chat_id": "1", "enabled": True, "notify": "auto"})
        tg.alert("manual ban", "manual")
        self.assertEqual(sent, [])                    # manual bans are quiet by default
        for _ in range(notify.MAX_PER_MINUTE + 5):
            tg.alert("auto ban", "auto")
        import time as _t; _t.sleep(0.05)
        self.assertEqual(tg._dropped, 5)              # flood guard
        tg.save({"token": self.TOKEN, "chat_id": "1", "enabled": False})
        n = len(sent)
        tg.alert("x", "auto")
        self.assertEqual(len(sent), n)

    def test_http_error_hides_token(self):
        import urllib.error
        tg = self._tg()
        tg.save({"token": self.TOKEN, "chat_id": "1"})
        err = urllib.error.HTTPError("https://api.telegram.org/bot" + self.TOKEN, 401, "no", {}, None)
        with mock.patch("urllib.request.urlopen", side_effect=err):
            with self.assertRaises(RuntimeError) as cm:
                tg.send("hi")
        self.assertNotIn(self.TOKEN, str(cm.exception))


class TestSelfIp(unittest.TestCase):
    def test_ssh_clients_from_env_and_local_addresses(self):
        from cerberus_fw import selfip
        r = mock.Mock()
        r.probe.return_value = mock.Mock(stdout="", returncode=0)
        with mock.patch("cerberus_fw.backend.ssh_peers", return_value=["45.9.9.9"]):
            got = selfip.ssh_clients(r, {"SSH_CONNECTION": "45.8.8.8 5555 10.0.0.2 22"})
        self.assertEqual(got, ["45.9.9.9", "45.8.8.8"])
        self.assertEqual(selfip.public_only(["10.0.0.1", "127.0.0.1", "45.9.9.9", "junk"]), ["45.9.9.9"])
        r.probe.return_value = mock.Mock(stdout="2: eth0    inet 45.7.7.7/24 brd x scope global eth0\n1: lo inet 127.0.0.1/8", returncode=0)
        self.assertEqual(selfip.local_addresses(r), ["45.7.7.7", "127.0.0.1"])


class TestTrust(unittest.TestCase):
    def _dec(self):
        import tempfile
        from cerberus_fw.engine import Decisions
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg.update(state_file=str(d / "s.json"), allow_file=str(d / "a.txt"), telegram_file=str(d / "t.json"))
        rec = mock.Mock(apply=True)
        return Decisions(cfg, rec), rec

    def test_trusted_ip_is_not_banned_by_a_jail_but_is_by_hand_or_tripwire(self):
        dec, rec = self._dec()
        dec.mark_trusted("45.9.9.9")
        dec.ban("45.9.9.9", "ip", "auto", "scenario:ssh-bruteforce")
        self.assertNotIn("45.9.9.9", dec.state.load()["bans"])            # jail: skipped
        dec.ban("45.9.9.9", "ip", "perm", "manual")
        self.assertIn("45.9.9.9", dec.state.load()["bans"])               # by hand: banned
        dec.unban("45.9.9.9")
        dec.ban("45.9.9.9", "ip", "perm", "tripwire:23")
        self.assertIn("45.9.9.9", dec.state.load()["bans"])               # tripwire: banned

    def test_trust_expires_and_can_be_disabled(self):
        dec, rec = self._dec()
        dec.mark_trusted("45.9.9.9", now=time.time() - 15 * 86400)
        self.assertFalse(dec.is_trusted("45.9.9.9"))           # older than 14 days
        dec.mark_trusted("45.8.8.8")
        dec.cfg["trust_days"] = 0
        self.assertFalse(dec.is_trusted("45.8.8.8"))

    def test_trust_writes_are_throttled_and_pruned(self):
        dec, rec = self._dec()
        self.assertTrue(dec.mark_trusted("45.9.9.9", now=1_000_000))
        self.assertFalse(dec.mark_trusted("45.9.9.9", now=1_000_100))   # within 10 minutes
        dec.mark_trusted("45.8.8.8", now=1_000_000 + 40 * 86400)
        self.assertNotIn("45.9.9.9", dec.state.load()["trusted"])        # pruned


class TestWhyAndReplay(unittest.TestCase):
    def _cfg(self):
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg.update(state_file=str(d / "s.json"), allow_file=str(d / "a.txt"),
                   domain_allow_file=str(d / "da"), domain_block_file=str(d / "db"), dns_dir=str(d / "dns"))
        return cfg, d

    def test_parse_ts_formats(self):
        from cerberus_fw import replay
        a = replay.parse_ts('45.9.9.9 - - [07/Nov/2026:20:00:00 +0000] "GET / HTTP/1.1" 200')
        b = replay.parse_ts("2026/11/07 20:00:30 [error] x")
        c = replay.parse_ts("2026-11-07T20:01:00 sshd")
        self.assertEqual((b - a, c - a), (30, 60))
        self.assertIsNotNone(replay.parse_ts("Nov  7 20:00:01 host sshd[1]: x"))
        self.assertIsNone(replay.parse_ts("no timestamp here"))

    def test_replay_trips_fast_attacker_not_slow_one_and_skips_trusted(self):
        from cerberus_fw import replay
        cfg, d = self._cfg()
        log = d / "auth.log"
        lines = []
        for s in range(6):   # 45.9.9.9: 6 failures in 6 seconds -> trips
            lines.append(f"Nov  7 20:00:0{s} h sshd[1]: Failed password for root from 45.9.9.9 port 22 ssh2")
        for m in range(6):   # 45.8.8.8: one failure every 10 minutes -> never trips
            lines.append(f"Nov  7 2{m % 3}:{m}0:00 h sshd[1]: Failed password for a from 45.8.8.8 port 22 ssh2")
        lines.append("Nov  7 19:00:00 h sshd[1]: Accepted publickey for bob from 45.7.7.7 port 22 ssh2")
        for s in range(6):   # 45.7.7.7 logged in earlier, then 6 failures -> trips but trusted
            lines.append(f"Nov  7 20:10:0{s} h sshd[1]: Failed password for bob from 45.7.7.7 port 22 ssh2")
        log.write_text("\n".join(lines) + "\n")
        out = replay.run(cfg, "ssh-bruteforce", str(log))
        self.assertIn("45.9.9.9", out)
        self.assertNotIn("45.8.8.8", out)
        self.assertIn("recent successful login", out)
        self.assertIn("1 distinct IPs would have been banned", out)

    def test_why_ip_ban_and_allowlist(self):
        from cerberus_fw import why
        from cerberus_fw.state import State
        cfg, d = self._cfg()
        State(cfg["state_file"]).update(lambda s: s.setdefault("bans", {}).update(
            {"45.9.9.9": {"kind": "ip", "reason": "scenario:ssh-bruteforce", "since": int(time.time()) - 3600, "expires": None}}))
        r = mock.Mock()
        r.probe.return_value = mock.Mock(stdout="", stderr="Kernel error received: Operation not permitted", returncode=1)
        out = why.explain(cfg, r, "45.9.9.9")
        self.assertIn("scenario:ssh-bruteforce", out)
        self.assertIn("PERMANENT", out)
        self.assertIn("BLOCKED", out)
        (d / "a.txt").write_text("45.9.9.0/24\n")
        self.assertIn("NOT blocked: whitelisted by 45.9.9.0/24", why.explain(cfg, r, "45.9.9.9"))
        r.probe.return_value = mock.Mock(stdout="", stderr="45.9.9.9 is in set cf_feed.", returncode=0)
        self.assertEqual(why.in_set(r, "cf_feed", "45.9.9.9"), True)

    def test_why_domain(self):
        from cerberus_fw import why
        cfg, d = self._cfg()
        (d / "dns").mkdir()
        (d / "dns" / "feed_domains.txt").write_text("ads.example.com\n")
        (d / "da").write_text("good.ads.example.com\n")
        self.assertIn("SINKHOLED", why.explain(cfg, mock.Mock(), "tracker.ads.example.com"))
        self.assertIn("allowlist wins", why.explain(cfg, mock.Mock(), "good.ads.example.com"))


class TestTripwire(unittest.TestCase):
    def _cfg(self):
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg.update(state_file=str(d / "s.json"))
        return cfg

    def test_listener_reports_connections_once_per_minute(self):
        import socket, threading
        from cerberus_fw import tripwire
        hits, stop = [], threading.Event()
        s = tripwire.serve_port(0, lambda ip, port: hits.append((ip, port)), bind="127.0.0.1", stop=stop)
        port = s.getsockname()[1]
        for _ in range(3):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        time.sleep(0.4)
        stop.set(); s.close()
        self.assertEqual(hits, [("127.0.0.1", port)])     # three connects, one ban call

    def test_add_validates_and_refuses_real_ports(self):
        from cerberus_fw import tripwire
        cfg = self._cfg()
        r = mock.Mock(apply=True)
        r.probe.return_value = mock.Mock(stdout="LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n")
        self.assertEqual(tripwire.add(cfg, r, ["2323", "23"]), [23, 2323])
        for bad in (["22"], ["8080"], ["0"], ["70000"]):
            with self.assertRaises(ValueError):
                tripwire.add(cfg, r, bad)
        tripwire.set_bantime(cfg, r, "2d")
        self.assertEqual(tripwire.config(cfg), ([23, 2323], 172800))
        tripwire.remove(cfg, r, ["23"])
        self.assertEqual(tripwire.config(cfg)[0], [2323])


class TestCanary(unittest.TestCase):
    def _setup(self, mode="alert"):
        import tempfile
        from cerberus_fw.engine import Decisions
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg.update(state_file=str(d / "s.json"), allow_file=str(d / "a.txt"),
                   telegram_file=str(d / "t.json"), dns_dir=str(d / "dns"))
        (d / "dns").mkdir()
        (d / "dns" / "canary_domains.txt").write_text("evil-c2.example\n")
        r = mock.Mock(apply=True)
        r.probe.return_value = mock.Mock(stdout="192.168.1.50 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE", stderr="", returncode=0)
        dec = Decisions(cfg, r)
        dec.state.update(lambda s: s.setdefault("canary", {}).__setitem__("mode", mode))
        return dec, cfg

    def test_match_subdomains_not_lookalikes(self):
        from cerberus_fw import canary
        s = {"evil-c2.example"}
        self.assertEqual(canary.match("beacon.evil-c2.example", s), "evil-c2.example")
        self.assertIsNone(canary.match("notevil-c2.example", s))
        self.assertIsNone(canary.match("example", s))

    def test_alert_mode_logs_but_never_bans_and_dedupes(self):
        from cerberus_fw import canary
        dec, cfg = self._setup("alert")
        dset, seen = canary.domains(cfg), {}
        self.assertIn("this server", canary.handle_query(dec, cfg, "x.evil-c2.example", "127.0.0.1", dset, seen))
        self.assertIsNone(canary.handle_query(dec, cfg, "x.evil-c2.example", "127.0.0.1", dset, seen))
        self.assertEqual(len(dec.state.load()["canary_hits"]), 1)
        self.assertEqual(dec.state.load()["bans"], {})

    def test_quarantine_bans_lan_device_mac_but_not_loopback(self):
        from cerberus_fw import canary
        dec, cfg = self._setup("quarantine")
        dset, seen = canary.domains(cfg), {}
        canary.handle_query(dec, cfg, "evil-c2.example", "127.0.0.1", dset, seen)
        self.assertEqual(dec.state.load()["bans"], {})
        with mock.patch("cerberus_fw.backend.gateway_mac", return_value="aa:bb:cc:00:00:01"):
            canary.handle_query(dec, cfg, "evil-c2.example", "192.168.1.50", dset, seen)
        self.assertIn("aa:bb:cc:dd:ee:01", dec.state.load()["bans"])


class TestFleet(unittest.TestCase):
    KEY = "ab" * 32

    def setUp(self):
        import tempfile
        from cerberus_fw import fleet
        from cerberus_fw.engine import Decisions
        self.fleet = fleet
        d = pathlib.Path(tempfile.mkdtemp())
        self.cfg = config.load(None)
        self.cfg.update(state_file=str(d / "s.json"), allow_file=str(d / "a.txt"), telegram_file=str(d / "t.json"),
                        fleet_file=str(d / "fleet.json"), fleet_key_file=str(d / "fleet.key"))
        fleet.set_key(self.cfg, self.KEY)
        self.dec = Decisions(self.cfg, mock.Mock(apply=True))
        self.srv = fleet.serve(self.dec, self.cfg, "127.0.0.1", 0)
        self.peer = f"127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _send(self, path, fields, key=None, mutate=None):
        import urllib.error
        body, sig = self.fleet.make_request(key or self.KEY, "nodeA", fields)
        if mutate:
            body = mutate(body)
        try:
            return self.fleet.post(self.peer, path, body, sig)
        except urllib.error.HTTPError as e:
            return e.code

    def test_valid_signed_ban_is_applied_and_tagged_with_origin(self):
        self.assertEqual(self._send("/ban", {"ip": "45.9.9.9", "secs": 3600, "reason": "scenario"}), 200)
        ban = self.dec.state.load()["bans"]["45.9.9.9"]
        self.assertEqual(ban["reason"], "fleet:nodeA:scenario")

    def test_bad_signature_wrong_key_stale_and_replay_are_rejected(self):
        self.assertEqual(self._send("/ban", {"ip": "45.9.9.9", "secs": 60}, key="cd" * 32), 403)
        self.assertEqual(self._send("/ban", {"ip": "45.9.9.9", "secs": 60},
                                    mutate=lambda b: b.replace(b"45.9.9.9", b"45.9.9.8")), 403)   # tampered
        old = json.dumps({"ip": "45.9.9.9", "secs": 60, "node": "n", "ts": int(time.time()) - 600, "nonce": "x1"}).encode()
        with mock.patch.object(self.fleet, "make_request", lambda k, n, f: (old, self.fleet.sign(k, old))):
            self.assertEqual(self._send("/ban", {}), 403)                                       # stale
        body, sig = self.fleet.make_request(self.KEY, "nodeA", {"ip": "45.9.9.9", "secs": 60})
        self.assertEqual(self.fleet.post(self.peer, "/ban", body, sig), 200)
        import urllib.error
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.fleet.post(self.peer, "/ban", body, sig)                                       # replay
        self.assertEqual(cm.exception.code, 403)
        self.assertEqual(self.dec.state.load()["bans"].get("45.9.9.8"), None)

    def test_garbage_input_is_refused_and_remote_duration_is_capped(self):
        self.assertEqual(self._send("/ban", {"ip": "not-an-ip", "secs": 60}), 400)
        self.assertEqual(self._send("/ban", {"ip": "45.9.0.0/16", "secs": 60}), 400)      # no ranges from peers
        self.dec.cfg["permanent_bans"] = False
        self._send("/ban", {"ip": "45.9.9.7", "secs": 10**9, "reason": "x y;rm -rf"})
        ban = self.dec.state.load()["bans"]["45.9.9.7"]
        self.assertLessEqual(ban["expires"] - ban["since"], self.fleet.MAX_REMOTE_SECS)
        self.assertEqual(ban["reason"], "fleet:nodeA:xyrm-rf")                            # sanitised

    def test_peers_are_never_banned_and_bans_are_not_rebroadcast(self):
        self.fleet.save(self.cfg, {**self.fleet.load(self.cfg), "peers": ["45.6.6.6:7946"], "enabled": True})
        self.fleet._peer_cache.update(at=0)
        self.assertIn("45.6.6.6", self.dec.extra_allow())
        self.dec.ban("45.6.6.6", "ip", "perm", "manual")
        self.assertNotIn("45.6.6.6", self.dec.state.load()["bans"])
        hook = self.fleet.on_ban(self.cfg)
        with mock.patch.object(self.fleet, "broadcast") as bc:
            hook("45.9.9.9", 3600, "fleet:nodeA:scenario")
            self.assertFalse(bc.called)                                                   # no loops
            hook("45.9.9.9", 3600, "scenario:ssh-bruteforce")
            self.assertTrue(bc.called)
            bc.reset_mock()
            hook("45.9.9.9", None, "manual")
            self.assertFalse(bc.called)                                                   # manual: share=auto

    def test_key_file_is_private_and_key_format_checked(self):
        self.assertEqual(oct(self.fleet.paths(self.cfg)[1].stat().st_mode & 0o777), "0o600")
        with self.assertRaises(ValueError):
            self.fleet.set_key(self.cfg, "short")


class TestLiveMode(unittest.TestCase):
    def test_live_mode_applies_without_flag_and_dry_run_overrides(self):
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        cf = d / "c.json"
        cf.write_text(json.dumps({"state_file": str(d / "s.json"), "allow_file": str(d / "a.txt"), "live": True}))
        base = ["--no-banner", "--config", str(cf)]
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch("cerberus_fw.backend.Runner.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            cli.main(base + ["trusted", "add", "45.9.9.9"])
            cli.main(base + ["--dry-run", "trusted", "add", "45.8.8.8"])
        st = json.loads((d / "s.json").read_text())
        self.assertIn("45.9.9.9", st["trusted"])               # live: saved with no --apply
        self.assertNotIn("45.8.8.8", st["trusted"])            # --dry-run: previewed only

    def test_mode_command_writes_config(self):
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        cf = d / "c.json"
        with redirect_stdout(io.StringIO()):
            cli.main(["--no-banner", "--config", str(cf), "mode", "live"])
        self.assertTrue(json.loads(cf.read_text())["live"])
        with redirect_stdout(io.StringIO()):
            cli.main(["--no-banner", "--config", str(cf), "mode", "safe"])
        self.assertFalse(json.loads(cf.read_text())["live"])


class TestCountsAndOutbound(unittest.TestCase):
    SAVE = "\n".join([
        "create cf_feed hash:net family inet",
        "add cf_feed 45.9.9.1", "add cf_feed 45.9.9.2", "add cf_feed 45.9.8.0/24", "add cf_feed 45.7.0.0/16",
        "add cf_block 45.6.6.6 timeout 0", "add cf_geo 5.5.0.0/16", "add cf_geo 5.6.0.0/16",
        "add cf_mac aa:bb:cc:dd:ee:ff", "add cf_allow 10.0.0.0/8"])

    def test_totals_count_ips_and_ranges_like_skynet(self):
        from cerberus_fw import counts
        r = mock.Mock()
        r.probe.return_value = mock.Mock(stdout=self.SAVE, returncode=0)
        self.assertEqual(counts.totals(r), {"ips": 3, "ranges": 4})     # mac + allow sets are not counted
        r.probe.return_value = mock.Mock(stdout="", returncode=1)
        self.assertIsNone(counts.totals(r))

    def test_blocked_packets_and_status_line_with_deltas(self):
        from cerberus_fw import counts
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg["state_file"] = str(d / "s.json")
        def probe(*cmd):
            if cmd[0] == "ipset":
                return mock.Mock(stdout=self.SAVE, returncode=0)
            chain = cmd[2]
            rows = {"CERBERUS": "  100  5000 DROP  all -- * * 0.0.0.0/0 0.0.0.0/0 match-set cf_feed src\n"
                                "   20  1000 DROP  all -- * * 0.0.0.0/0 0.0.0.0/0 match-set cf_geo src\n"
                                "    9   900 LOG   all -- * * 0.0.0.0/0 0.0.0.0/0 limit: avg 5/min",
                    "CERBERUS_OUT": "    7   500 DROP  all -- * * 0.0.0.0/0 0.0.0.0/0 match-set cf_block dst"}
            return mock.Mock(stdout=rows[chain], returncode=0)
        r = mock.Mock(apply=True)
        r.probe.side_effect = probe
        self.assertEqual(counts.blocked_packets(r), (120, 7))
        counts.rotate(cfg, r)
        counts.rotate(cfg, r)
        State = __import__("cerberus_fw.state", fromlist=["State"]).State
        State(cfg["state_file"]).update(lambda s: s["counts"]["prev"].update(ips=2, ranges=1))
        line = counts.status_line(cfg, r)
        self.assertEqual(line, "3 IPs (+1) -- 4 Ranges Banned (+3) || 120 Inbound -- 7 Outbound Connections Blocked!")

    def test_outbound_chain_has_allow_first_and_is_removed_on_teardown(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["--no-banner", "init"])
            cli.main(["--no-banner", "teardown"])
        lines = [ln for ln in out.getvalue().splitlines()]
        outl = [ln for ln in lines if "iptables -A CERBERUS_OUT" in ln]
        self.assertIn("cf_allow dst -j RETURN", outl[0])
        self.assertTrue(all("DROP" in ln for ln in outl[1:]))
        self.assertTrue(any("-I OUTPUT 1 -j CERBERUS_OUT" in ln for ln in lines))
        self.assertTrue(any("-D OUTPUT -j CERBERUS_OUT" in ln for ln in lines))
        self.assertTrue(any("-X CERBERUS_OUT" in ln for ln in lines))


class TestMenu(unittest.TestCase):
    def _run(self, inputs, apply=True):
        it = iter(inputs)
        calls, out = [], []
        menu.run(apply, None, lambda argv: calls.append(argv), input_fn=lambda _p: next(it), out=out.append)
        return calls, out

    def test_menu_has_skynet_options_in_order(self):
        text = menu.render_menu()
        labels = ["Unban", "Ban", "Malware Blacklist", "Whitelist", "Import IP List", "Deport IP List", "Save",
                  "Restart", "Temporarily Disable", "Update", "Settings", "Debug Options", "Stats", "Install",
                  "Uninstall"]
        last = -1
        for n, lab in enumerate(labels, 1):
            line = next(ln for ln in text.splitlines() if ln.startswith(f"[{n}] "))
            self.assertIn(lab, line)
            self.assertGreater(text.index(line), last)
            last = text.index(line)
        self.assertIn("[e]   --> Exit", text)
        self.assertNotIn("\033[", text)
        self.assertIn("\033[32m", menu.render_menu(color=True))

    def test_skynet_choices_route_to_cli(self):
        calls, _ = self._run([
            "1", "1", "45.9.9.1",                 # unban ip
            "2", "1", "45.9.9.9", "3600",         # ban ip
            "2", "3", "cn ru",                    # ban country
            "4", "1", "45.8.8.8",                 # whitelist add
            "5", "https://x.test/l.txt", "perm",  # import
            "6", "/tmp/l.txt",                    # deport
            "7", "8", "9", "1", "15",             # save, restart, disable 15 min
            "10", "13",                           # update, stats
            "12", "5",                            # debug selftest
            "14", "yes", "15", "yes", "e"])       # install, uninstall
        b = ["--no-banner", "--apply"]
        for want in (["unban", "45.9.9.1"], ["ban", "45.9.9.9", "3600"], ["geo", "add", "cn", "ru"],
                     ["whitelist", "add", "45.8.8.8"], ["blacklist", "import", "https://x.test/l.txt", "perm"],
                     ["blacklist", "deport", "/tmp/l.txt"], ["save"], ["restart"], ["disable", "15"],
                     ["update"], ["stats"], ["debug", "selftest"], ["setup"], ["uninstall", "--yes"]):
            self.assertIn(b + want, calls, want)

    def test_install_and_uninstall_need_a_yes(self):
        calls, _ = self._run(["14", "no", "15", "", "e"])
        self.assertEqual(calls, [])

    def test_extras_still_reachable(self):
        calls, _ = self._run(["16", "list", "22", "list", "29", "e"])
        self.assertIn(["--no-banner", "--apply", "geo", "list"], calls)
        self.assertIn(["--no-banner", "--apply", "jail", "list"], calls)
        self.assertIn(["--no-banner", "--apply", "status"], calls)

    def test_c_shows_commands_and_typed_command_runs(self):
        inputs = iter(["c", "domain list", "e"])
        calls, out = [], []
        menu.run(False, None, lambda argv: calls.append(argv), input_fn=lambda _p: next(inputs), out=out.append)
        self.assertTrue(any("WHITELIST" in str(o) for o in out))
        self.assertIn(["--no-banner", "domain", "list"], calls)

    def test_blank_input_redraws_without_error(self):
        inputs = iter(["", "", "e"])
        out = []
        menu.run(False, None, lambda a: None, input_fn=lambda _p: next(inputs), out=out.append)
        self.assertFalse(any("unknown choice" in str(o) for o in out))

    def test_menu_quits_on_eof(self):
        def eof(_p):
            raise EOFError
        self.assertEqual(menu.run(False, None, lambda a: None, input_fn=eof, out=lambda *_: None), 0)


class TestDnsStats(unittest.TestCase):
    def test_parse_and_render(self):
        from cerberus_fw import dns
        lines = [
            "Nov  7 20:00:01 dnsmasq[1]: query[A] ads.example.com from 127.0.0.1",
            "Nov  7 20:00:01 dnsmasq[1]: config ads.example.com is 0.0.0.0",
            "Nov  7 20:00:02 dnsmasq[1]: query[A] good.org from 10.0.0.5",
            "Nov  7 20:00:02 dnsmasq[1]: forwarded good.org to 9.9.9.9",
        ]
        q, b, c = dns.parse_log(lines)
        self.assertEqual(sum(q.values()), 2)
        self.assertEqual(b["ads.example.com"], 1)
        self.assertIn("blocked: 1 (50.0%)", dns.render_top(q, b, c))

    def test_normalize_and_covered(self):
        from cerberus_fw import dns
        self.assertEqual(dns.normalize_domain("https://*.Ads.Example.com/x"), "ads.example.com")
        with self.assertRaises(ValueError):
            dns.normalize_domain("not a domain")
        self.assertTrue(dns.covered("a.b.com", {"b.com"}))
        self.assertFalse(dns.covered("notb.com", {"b.com"}))


class TestDomainCLI(unittest.TestCase):
    def test_block_allow_and_build(self):
        import json, tempfile, pathlib
        from cerberus_fw import cli, dns
        d = pathlib.Path(tempfile.mkdtemp())
        cfgf = d / "c.json"
        cfgf.write_text(json.dumps({
            "state_file": str(d / "s.json"), "allow_file": str(d / "a.txt"),
            "domain_allow_file": str(d / "da.txt"), "domain_block_file": str(d / "db.txt"),
            "dns_dir": str(d / "dns"), "dns_pid_file": str(d / "pid"),
            "ip_feeds": [], "domain_feeds": []}))
        base = ["--no-banner", "--apply", "--config", str(cfgf)]
        cli.main(base + ["domain", "block", "Evil.Example.com"])
        cli.main(base + ["domain", "block", "ok.example.org"])
        cli.main(base + ["domain", "allow", "ok.example.org"])
        conf = (d / "dns" / "blocked.conf").read_text()
        self.assertIn("address=/evil.example.com/0.0.0.0", conf)
        self.assertNotIn("ok.example.org", conf)
        cli.main(base + ["feed", "add", "domain", "https://example.com/h.txt"])
        self.assertEqual(json.loads((d / "s.json").read_text())["feeds"]["domain"], ["https://example.com/h.txt"])


class TestCLI(unittest.TestCase):
    def _run(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.main(list(argv))
        return buf.getvalue()

    def _err(self, *argv):
        buf = io.StringIO()
        from contextlib import redirect_stderr
        with redirect_stderr(buf):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def test_blacklist_mac_autodetect_uses_mac_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfgf = pathlib.Path(tmp) / "c.json"
            cfgf.write_text(json.dumps({"state_file": str(pathlib.Path(tmp) / "s.json"),
                                        "allow_file": str(pathlib.Path(tmp) / "a.txt")}))
            out = self._run("--config", str(cfgf), "blacklist", "add", "AA:BB:CC:DD:EE:FF")
            self.assertIn("ipset add -exist cf_mac aa:bb:cc:dd:ee:ff timeout 0", out)

    def test_bad_input_returns_error_not_traceback(self):
        self.assertEqual(self._err("whitelist", "add", "banana")[0], 1)
        self.assertEqual(self._err("blacklist", "add")[0], 1)
        code, err = self._err("geo", "add", "usa")
        self.assertEqual(code, 1)
        self.assertIn("invalid country", err)

    def test_geo_add_dry_run_loads_and_swaps_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfgf = pathlib.Path(tmp) / "c.json"
            cfgf.write_text(json.dumps({"state_file": str(pathlib.Path(tmp) / "s.json")}))
            with mock.patch.object(geo, "fetch_country", lambda cc, t: {"45.1.0.0/16"}):
                out = self._run("--config", str(cfgf), "geo", "add", "RU")
            self.assertIn("geo: 1 countries blocked, 1 ranges loaded", out)
            self.assertIn("ipset swap cf_geo_new cf_geo", out)

    def test_ctrl_c_exits_quietly(self):
        def boom(*a, **k):
            raise KeyboardInterrupt
        with mock.patch.object(stats, "run", boom):
            code, err = self._err("--no-banner", "stats", "--watch", "2")
        self.assertEqual(code, 130)
        self.assertNotIn("Traceback", err)

    def test_commands_cheatsheet(self):
        out = self._run("commands")
        for word in ("BLACKLIST", "WHITELIST", "COUNTRY BLOCKS", "UPDATE", "geo add"):
            self.assertIn(word, out)

    def test_init_includes_geo_set_and_rule(self):
        out = self._run("init")
        self.assertIn("ipset create -exist cf_geo hash:net", out)
        self.assertIn("--match-set cf_geo src -j DROP", out)

    def test_dry_run_does_not_write_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            sf = pathlib.Path(tmp) / "s.json"
            cfgf = pathlib.Path(tmp) / "c.json"
            cfgf.write_text(json.dumps({"state_file": str(sf), "allow_file": str(pathlib.Path(tmp) / "a.txt")}))
            self._run("--config", str(cfgf), "ban", "45.9.9.9")
            self.assertFalse(sf.exists())

    def test_dry_run_prints_commands_and_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfgf = pathlib.Path(tmp) / "c.json"
            cfgf.write_text(json.dumps({"state_file": str(pathlib.Path(tmp) / "s.json"),
                                        "allow_file": str(pathlib.Path(tmp) / "a.txt")}))
            out = self._run("--config", str(cfgf), "ban", "45.9.9.9")
            self.assertIn("[dry-run] ipset add -exist cf_block 45.9.9.9 timeout 0", out)

    def test_init_dry_run_has_allow_rule_before_drops(self):
        out = self._run("init")
        lines = [ln for ln in out.splitlines() if "iptables -A CERBERUS " in ln]
        self.assertIn("RETURN", lines[0])
        self.assertTrue(all("DROP" in ln or "LOG" in ln for ln in lines[1:]))

    def test_export_only_permanent_ips(self):
        with tempfile.TemporaryDirectory() as tmp:
            sf = pathlib.Path(tmp) / "s.json"
            sf.write_text(json.dumps({"offenses": {}, "bans": {
                "45.9.9.1": {"kind": "ip", "reason": "", "since": 0, "expires": None},
                "45.9.9.2": {"kind": "ip", "reason": "", "since": 0, "expires": 9999999999},
                "aa:bb:cc:dd:ee:ff": {"kind": "mac", "reason": "", "since": 0, "expires": None},
            }}))
            cfgf = pathlib.Path(tmp) / "c.json"
            cfgf.write_text(json.dumps({"state_file": str(sf)}))
            self.assertEqual(self._run("--config", str(cfgf), "export").split(), ["45.9.9.1"])


if __name__ == "__main__":
    unittest.main()


class TestSkynetCommands(unittest.TestCase):
    def _setup(self):
        d = pathlib.Path(tempfile.mkdtemp())
        cf = d / "c.json"
        cf.write_text(json.dumps({"state_file": str(d / "s.json"), "allow_file": str(d / "a.txt"),
                                  "snapshot_file": str(d / "sets.save"), "domain_allow_file": str(d / "da"),
                                  "domain_block_file": str(d / "db")}))
        return d, ["--no-banner", "--config", str(cf)]

    def _cli(self, base, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(base + list(argv))
        return rc, buf.getvalue()

    def test_deport_and_unban_all(self):
        d, base = self._setup()
        lst = d / "l.txt"
        lst.write_text("45.9.9.1\n45.9.9.2 # c\nbad\n45.9.9.3\n")
        with mock.patch("cerberus_fw.backend.Runner.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            self._cli(base, "--apply", "blacklist", "import", str(lst))
            self.assertEqual(len(State(str(d / "s.json")).active_bans()), 3)
            _, out = self._cli(base, "--apply", "blacklist", "deport", str(lst))
            self.assertIn("3 removed", out)
            self.assertEqual(len(State(str(d / "s.json")).active_bans()), 0)
            self._cli(base, "--apply", "ban", "45.9.9.9")
            self._cli(base, "--apply", "unban", "all")
            self.assertEqual(len(State(str(d / "s.json")).active_bans()), 0)

    def test_import_from_url(self):
        d, base = self._setup()
        with mock.patch("cerberus_fw.backend.Runner.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                mock.patch("cerberus_fw.feeds.fetch", return_value="45.9.9.1\n45.9.9.2\n"):
            _, out = self._cli(base, "--apply", "blacklist", "import", "https://x.test/list.txt")
        self.assertIn("2 banned", out)

    def test_geo_preset(self):
        d, base = self._setup()
        with mock.patch("cerberus_fw.backend.Runner.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                mock.patch("cerberus_fw.geo.collect", return_value={"5.5.0.0/16"}) as col:
            self._cli(base, "--apply", "geo", "preset", "skynet")
        self.assertEqual(sorted(col.call_args[0][0]), sorted(geo.PRESETS["skynet"]))
        rc, _ = self._cli(base, "geo", "preset")  # name missing -> handled error
        self.assertEqual(rc, 1)

    def test_snapshot_roundtrip(self):
        d, _ = self._setup()
        r = Recorder()
        r.probe = lambda *c: mock.Mock(stdout="create cf_feed hash:net\nadd cf_feed 45.9.9.1\nadd cf_feed 45.9.9.2\n")
        self.assertEqual(backend.save_snapshot(r, str(d / "sets.save")), 8)   # feed + geo + their IPv6 twins all answer
        self.assertEqual(backend.load_snapshot(r, str(d / "sets.save")), 8)
        self.assertEqual(r.calls[-1][:3], ("ipset", "restore", "-exist"))
        self.assertEqual(backend.load_snapshot(r, str(d / "none")), 0)

    def test_disable_enable_restart_setup_dryrun_plans(self):
        d, base = self._setup()
        _, out = self._cli(base, "disable", "5")
        self.assertIn("systemd-run", out)
        self.assertIn("--on-active=300", out)
        self.assertIn("iptables -X CERBERUS", out)
        _, out = self._cli(base, "restart")
        self.assertIn("ipset create -exist cf_feed", out)
        _, out = self._cli(base, "setup")
        self.assertIn("iptables -I INPUT 1 -j CERBERUS", out)

    def test_uninstall_requires_yes_when_applying(self):
        d, base = self._setup()
        rc, _ = self._cli(base, "--apply", "uninstall")
        self.assertEqual(rc, 1)
        with mock.patch("cerberus_fw.backend.Runner.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as run:
            rc, out = self._cli(base, "--apply", "uninstall", "--yes")
        self.assertEqual(rc, 0)
        self.assertTrue(any(c.args[:2] == ("ipset", "destroy") for c in run.call_args_list))

    def test_outbound_and_settings_write_config(self):
        d, base = self._setup()
        cf = pathlib.Path(base[-1])
        with mock.patch("cerberus_fw.backend.Runner.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            self._cli(base, "--apply", "outbound", "off")
            self.assertFalse(json.loads(cf.read_text())["outbound"])
            self._cli(base, "--apply", "settings", "set", "trust_days", "30")
            self.assertEqual(json.loads(cf.read_text())["trust_days"], 30)
            rc, _ = self._cli(base, "--apply", "settings", "set", "bogus", "1")
            self.assertEqual(rc, 1)
        _, out = self._cli(base, "outbound")
        self.assertIn("OFF", out)

    def test_debug_selftest_runs(self):
        d, base = self._setup()
        _, out = self._cli(base, "debug", "selftest")
        self.assertIn("iptables", out)


class TestDdos(unittest.TestCase):
    def _cfg(self, **dd):
        cfg = config.load(None)
        cfg["ddos"] = dd
        return cfg

    def test_rules_cover_syn_conn_udp_icmp_and_skip_allowlist(self):
        from cerberus_fw import ddos
        rs = ddos.rules(ddos.get(self._cfg()))
        flat = [" ".join(r) for r in rs]
        self.assertIn("cf_allow", flat[0])
        self.assertTrue(any("--syn" in f and "hashlimit" in f for f in flat))
        self.assertTrue(any("connlimit-above 1500" in f for f in flat))
        self.assertTrue(any("-p udp" in f and "! --dports 51820" in f for f in flat))
        self.assertTrue(any("icmp-type echo-request" in f for f in flat))

    def test_log_mode_never_drops_block_mode_does(self):
        from cerberus_fw import ddos
        r = Recorder()
        r.probe = lambda *c: mock.Mock(stdout="-A INPUT -j CERBERUS\n", returncode=1)
        ddos.apply(r, self._cfg(mode="log"))
        acts = [c for c in r.calls if c[:4] == ("iptables", "-A", ddos.ACT, "-j")]
        self.assertEqual(acts[0][-1], "RETURN")
        self.assertFalse(any("DROP" in c for c in acts))
        self.assertTrue(any(ddos.WATCH_PREFIX in " ".join(c) for c in r.calls))
        r.calls.clear()
        ddos.apply(r, self._cfg(mode="block"))
        self.assertTrue(any(c[-1] == "DROP" and c[2] == ddos.ACT for c in r.calls))
        self.assertTrue(any(c[0] == "sysctl" for c in r.calls))
        self.assertIn(("iptables", "-I", "INPUT", "2", "-j", ddos.CHAIN), r.calls)   # right after CERBERUS

    def test_scan_flag_rules_and_preset(self):
        from cerberus_fw import ddos, tripwire
        r = Recorder()
        r.probe = lambda *c: mock.Mock(stdout="-A INPUT -j CERBERUS\n", returncode=1)
        ddos.apply(r, self._cfg(mode="block"))
        flat = [" ".join(c) for c in r.calls]
        self.assertTrue(any("--tcp-flags ALL NONE" in f and ddos.SCAN_ACT in f for f in flat))
        self.assertTrue(any("--tcp-flags SYN,FIN SYN,FIN" in f for f in flat))
        self.assertTrue(any(c[-1] == "DROP" and c[2] == ddos.SCAN_ACT for c in r.calls))
        self.assertTrue(any("--name cf_scan" in f and "--hitcount 40" in f for f in flat))
        r.calls.clear()
        ddos.apply(r, self._cfg(mode="log"))                       # scans are dropped in log mode too
        self.assertTrue(any(c[-1] == "DROP" and c[2] == ddos.SCAN_ACT for c in r.calls))
        self.assertIn(22, tripwire.PROTECTED)
        self.assertNotIn(22, tripwire.SCAN_PRESET)
        self.assertLessEqual(len(tripwire.SCAN_PRESET), tripwire.MAX_PORTS)

    def test_strict_rules(self):
        from cerberus_fw import strict
        rs = [" ".join(r) for r in strict.rules([22, 3306])]
        self.assertIn("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN", rs[0])
        self.assertIn("--dports 22,3306", rs[1])
        self.assertIn("! --match-set", rs[1])
        self.assertTrue(rs[1].endswith(strict.ACT))
        with self.assertRaises(ValueError):
            strict._check(["99999"])

    def test_off_removes_and_teardown_removes(self):
        from cerberus_fw import ddos
        r = Recorder()
        r.probe = lambda *c: mock.Mock(stdout="", returncode=1)
        ddos.apply(r, self._cfg(mode="off"))
        self.assertIn(("iptables", "-X", ddos.CHAIN), r.calls)
        r.calls.clear()
        backend.teardown(r)
        self.assertIn(("iptables", "-X", ddos.ACT), r.calls)

    def test_failed_rule_is_reported(self):
        import subprocess
        from cerberus_fw import ddos
        r = Recorder()
        r.probe = lambda *c: mock.Mock(stdout="", returncode=1)
        r.run = lambda *cmd, **k: subprocess.CompletedProcess(cmd, 1 if "hashlimit" in cmd else 0, "", "no such match")
        failed = ddos.apply(r, self._cfg(mode="log"))
        self.assertTrue(failed and "hashlimit" in failed[0])

    def test_validate(self):
        from cerberus_fw import ddos
        self.assertEqual(ddos.validate("exempt_udp", "51820, 443"), [51820, 443])
        self.assertEqual(ddos.validate("conn", "3000"), 3000)
        for k, v in (("mode", "nuke"), ("conn", "-1"), ("exempt_udp", "99999"), ("bogus", "1")):
            with self.assertRaises(ValueError):
                ddos.validate(k, v)

    def test_parse_hits_and_monitor_alert_cycle(self):
        from cerberus_fw import ddos
        text = ("Chain CERBERUS_DDOS (1 references)\n pkts bytes target prot opt in out source destination\n"
                "    0     0 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 match-set cf_allow src\n"
                "  500 30000 CERBERUS_DDOS_ACT tcp -- * * 0.0.0.0/0 0.0.0.0/0 tcp flags:0x17/0x02 /* syn-rate */\n"
                "   20  1000 CERBERUS_DDOS_ACT icmp -- * * 0.0.0.0/0 0.0.0.0/0 /* icmp-rate */\n")
        self.assertEqual(ddos.parse_hits(text), {"syn-rate": 500, "icmp-rate": 20})
        m = ddos.Monitor(alert_pps=100)
        self.assertEqual(m.step(0, 0), [])
        self.assertIn("Flood detected", m.step(5000, 10)[0])      # 500 pps
        self.assertEqual(m.step(10000, 20), [])                    # still flooding: no repeat alert
        self.assertEqual(m.step(10000, 30), [])                    # calm, not long enough yet
        self.assertIn("Flood over", m.step(10000, 100)[0])
        self.assertEqual(m.step(10000, 110), [])

    def test_ddos_jail_matches_kernel_log_line(self):
        import re
        sc = next(s for s in config.DEFAULT["log_scenarios"] if s["name"] == "ddos-flood")
        line = "Nov  7 21:40:01 host kernel: CERBERUS-DDOS-BLOCK IN=eth0 OUT= SRC=45.9.9.9 DST=10.0.0.1 PROTO=TCP"
        self.assertEqual(re.search(sc["regex"], line).group("ip"), "45.9.9.9")
        self.assertIsNone(re.search(sc["regex"], line.replace("BLOCK", "WATCH")))
        from cerberus_fw import engine
        self.assertIn("-k", engine.follow_cmd(["journal:kernel"], "t") or [])

    def test_cli_ddos_modes_write_config_and_menu_entry(self):
        d = pathlib.Path(tempfile.mkdtemp())
        cf = d / "c.json"
        base = ["--no-banner", "--config", str(cf), "--apply"]
        with redirect_stdout(io.StringIO()) as buf, mock.patch(
                "cerberus_fw.backend.Runner.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            cli.main(base + ["ddos", "block"])
            cli.main(base + ["ddos", "set", "conn", "3000"])
            rc = cli.main(base + ["ddos", "set", "conn", "abc"])
        self.assertEqual(rc, 1)
        data = json.loads(cf.read_text())["ddos"]
        self.assertEqual((data["mode"], data["conn"]), ("block", 3000))
        self.assertIn(("30", "DDoS Filter"), menu.EXTRAS)


class TestPfBackend(unittest.TestCase):
    """macOS/BSD backend: pf tables in an anchor. Runs on Linux by faking the commands."""

    def setUp(self):
        from cerberus_fw import pf
        self.pf = pf
        self.d = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(backend, "IS_PF", True),
                        mock.patch.object(pf, "PF_CONF", str(self.d / "pf.conf")),
                        mock.patch.object(pf, "ANCHOR_FILE", str(self.d / "cerberus.anchor"))]
        for p in self.patches:
            p.start()
        (self.d / "pf.conf").write_text('scrub-anchor "com.apple/*"\nanchor "com.apple/*"\n')
        self.r = Recorder()
        self.r.probe = lambda *c: mock.Mock(stdout="", returncode=0)

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_init_hooks_pf_conf_once_with_backup_and_teardown_removes_it(self):
        backend.init(self.r, extra_allow=["9.9.9.9"], outbound=True)
        conf = (self.d / "pf.conf").read_text()
        self.assertIn('anchor "cerberus"', conf)
        self.assertIn('anchor "com.apple/*"', conf)                       # original lines kept
        self.assertEqual((self.d / "pf.conf.cerberus-backup").read_text(),
                         'scrub-anchor "com.apple/*"\nanchor "com.apple/*"\n')
        rules = (self.d / "cerberus.anchor").read_text()
        self.assertIn("block drop in quick from { <cf_block> <cf_feed> <cf_geo> }", rules)
        self.assertIn("block drop out quick", rules)
        self.assertIn(("pfctl", "-e"), self.r.calls)
        backend.init(self.r, extra_allow=[], outbound=False)               # second init: no duplicate block
        self.assertEqual((self.d / "pf.conf").read_text().count(self.pf.BEGIN), 1)
        self.assertNotIn("block drop out", (self.d / "cerberus.anchor").read_text())
        backend.teardown(self.r)
        self.assertEqual((self.d / "pf.conf").read_text().strip(),
                         'scrub-anchor "com.apple/*"\nanchor "com.apple/*"')

    def test_dry_run_changes_nothing(self):
        r = backend.Runner(apply=False, quiet=True)
        r.probe = lambda *c: mock.Mock(stdout="", returncode=0)
        before = (self.d / "pf.conf").read_text()
        with redirect_stdout(io.StringIO()):
            backend.init(r)
        self.assertEqual((self.d / "pf.conf").read_text(), before)
        self.assertFalse((self.d / "cerberus.anchor").exists())

    def test_bans_bulk_replace_and_allow(self):
        backend.set_add(self.r, "ip", "45.9.9.9", 3600)
        backend.allow_add(self.r, "45.8.8.8")
        backend.allow_del(self.r, "45.8.8.8")
        backend.replace_feed(self.r, {"45.7.0.0/16", "45.7.1.1"})
        backend.replace_set(self.r, set(), backend.SET_GEO)
        c = self.r.calls
        self.assertIn(("pfctl", "-a", "cerberus", "-t", "cf_block", "-T", "add", "45.9.9.9"), c)
        self.assertIn(("pfctl", "-a", "cerberus", "-t", "cf_allow", "-T", "add", "45.8.8.8"), c)
        self.assertIn(("pfctl", "-a", "cerberus", "-t", "cf_allow", "-T", "delete", "45.8.8.8"), c)
        self.assertTrue(any(x[6:8] == ("replace", "-f") and x[5] == "-T" and x[4] == "cf_feed" for x in c))
        self.assertIn(("pfctl", "-a", "cerberus", "-t", "cf_geo", "-T", "flush"), c)
        with self.assertRaises(RuntimeError):
            backend.set_add(self.r, "mac", "aa:bb:cc:dd:ee:ff", None)

    def test_counts_and_blocked_packets_parse_pf_output(self):
        from cerberus_fw import counts
        tables = {"cf_block": "   45.9.9.9\n", "cf_feed": "   45.7.0.0/16\n   45.7.1.1\n   45.7.2.2/32\n",
                  "cf_geo": "   5.5.0.0/16\n"}
        rules = ("@0 block drop in quick from { <cf_block> <cf_feed> <cf_geo> }\n"
                 "  [ Evaluations: 10 Packets: 7 Bytes: 400 States: 0 ]\n"
                 "@1 block drop out quick to { <cf_block> <cf_feed> }\n"
                 "  [ Evaluations: 5 Packets: 3 Bytes: 100 States: 0 ]\n")

        def probe(*c):
            if "-T" in c:
                return mock.Mock(stdout=tables[c[c.index("-t") + 1]], returncode=0)
            return mock.Mock(stdout=rules, returncode=0)
        r = mock.Mock(probe=probe)
        self.assertEqual(counts.totals(r), {"ips": 3, "ranges": 2})
        self.assertEqual(counts.blocked_packets(r), (7, 3))

    def test_snapshot_roundtrip(self):
        self.r.probe = lambda *c: mock.Mock(stdout="  45.7.0.0/16\n  45.7.1.1\n", returncode=0)
        f = str(self.d / "sets.save")
        self.assertEqual(backend.save_snapshot(self.r, f), 4)       # feed + geo each answer with 2 lines
        self.r.calls.clear()
        self.assertEqual(backend.load_snapshot(self.r, f), 4)
        self.assertTrue(any("replace" in x for x in self.r.calls))

    def test_expire_removes_timed_out_bans(self):
        from cerberus_fw.engine import Decisions
        cfg = config.load(None)
        cfg.update(state_file=str(self.d / "s.json"), allow_file=str(self.d / "a.txt"))
        dec = Decisions(cfg, self.r)
        clock = FakeClock()
        with mock.patch("time.time", clock):
            dec.ban("45.9.9.9", "ip", 60, "manual")
            dec.ban("45.9.9.8", "ip", "perm", "manual")
            clock.t += 120
            self.assertEqual(dec.expire(), 1)
        self.assertIn("45.9.9.8", State(cfg["state_file"]).load()["bans"])
        self.assertNotIn("45.9.9.9", State(cfg["state_file"]).load()["bans"])

    def test_ssh_peers_and_launchd_plists(self):
        from cerberus_fw import launchd
        net = ("tcp4  0  0  192.168.1.5.22  203.0.113.7.51234  ESTABLISHED\n"
               "tcp4  0  0  192.168.1.5.443  198.51.100.9.40000  ESTABLISHED\n")
        self.r.probe = lambda *c: mock.Mock(stdout=net, returncode=0)
        self.assertEqual(self.pf.ssh_peers(self.r), ["203.0.113.7"])
        self.assertTrue(launchd.service_plist()["RunAtLoad"])
        self.assertEqual(launchd.update_plist(6)["StartInterval"], 21600)
        self.assertIn("--apply", launchd.service_plist()["ProgramArguments"][2])

    def test_macos_log_source_and_ddos_message(self):
        from cerberus_fw import engine
        with mock.patch("shutil.which", return_value="/usr/bin/log"):
            cmd = engine.follow_cmd(["/nonexistent/auth.log", "macos:sshd"], "t")
        self.assertEqual(cmd[:3], ["log", "stream", "--style"])
        self.assertIn('process == "sshd"', cmd)
        base = ["--no-banner", "--config", str(self.d / "c.json")]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(base + ["ddos", "status"]), 1)


class TestBannerOncePerRun(unittest.TestCase):
    def test_commands_print_one_line_not_the_big_banner(self):
        class Tty(io.StringIO):
            def isatty(self):
                return True
        s = Tty()
        with mock.patch.dict(os.environ, {"CERBERUS_NO_BANNER": ""}, clear=False):
            os.environ.pop("CERBERUS_NO_BANNER", None)
            banner.line(True, 3, stream=s)
        out = s.getvalue()
        self.assertEqual(out.count("\n"), 1)
        self.assertIn("coded by OSINTGH0ST", out)
        self.assertNotIn("/\\_______/\\", out)


class TestStatsBreakdown(unittest.TestCase):
    def test_breakdown_splits_bans_feeds_and_countries(self):
        from cerberus_fw import counts
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg.update(state_file=str(d / "s.json"))
        save = "\n".join(["add cf_block 45.9.9.9 timeout 0", "add cf_block 45.9.8.0/24 timeout 0",
                          "add cf_feed 45.7.0.0/16", "add cf_feed 45.7.1.1", "add cf_feed 45.7.1.2",
                          "add cf_geo 5.5.0.0/16", "add cf_geo 5.6.0.0/16"])
        r = mock.Mock(probe=lambda *c: mock.Mock(stdout=save, returncode=0))
        State(cfg["state_file"]).update(lambda data: data["bans"].update(
            {"aa:bb:cc:dd:ee:ff": {"kind": "mac", "expires": None, "reason": "x"}}) or data.update(countries=["li"]))
        b = counts.breakdown(cfg, r)
        self.assertEqual(b["bans"], {"ips": 1, "ranges": 1, "macs": 1, "permanent": 1})
        self.assertEqual(b["feeds"], {"ips": 2, "ranges": 1})
        self.assertEqual(b["countries"], {"codes": ["li"], "ranges": 2})
        text = counts.render_breakdown(b, 3)
        for want in ("1 IPs", "1 MACs", "2 IPs", "2 ranges", "(LI)", "3 entries"):
            self.assertIn(want, text)

    def test_stats_command_prints_breakdown_first(self):
        d = pathlib.Path(tempfile.mkdtemp())
        cf = d / "c.json"
        cf.write_text(json.dumps({"state_file": str(d / "s.json"), "allow_file": str(d / "a.txt")}))
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch("cerberus_fw.stats.run") as run:
            cli.main(["--no-banner", "--config", str(cf), "stats"])
        self.assertIn("BLACKLIST", buf.getvalue())
        self.assertTrue("Ranges Banned" in buf.getvalue() or "counters need root" in buf.getvalue())
        run.assert_called_once()


class TestLifetimeBlockedTotals(unittest.TestCase):
    def test_counters_survive_a_flush(self):
        from cerberus_fw import counts
        d = pathlib.Path(tempfile.mkdtemp())
        cfg = config.load(None)
        cfg.update(state_file=str(d / "s.json"))
        live = {"in": 7, "out": 3}
        r = Recorder()
        with mock.patch.object(counts, "blocked_packets", lambda _r: (live["in"], live["out"])):
            counts.bank(cfg, r)                       # init is about to flush the chain
            live.update({"in": 2, "out": 0})          # counters restart from zero after the flush
            self.assertEqual(counts.lifetime(cfg, r), (9, 3))
            counts.bank(cfg, r)
            live.update({"in": 1, "out": 1})
            self.assertEqual(counts.lifetime(cfg, r), (10, 4))
        dry = backend.Runner(apply=False, quiet=True)
        with mock.patch.object(counts, "blocked_packets", lambda _r: (99, 99)):
            counts.bank(cfg, dry)                     # dry-run never banks
            self.assertEqual(counts.lifetime(cfg, dry), (9 + 99, 3 + 99))   # base unchanged by the dry run


class TestHardening(unittest.TestCase):
    def test_ssh_audit_flags_defaults(self):
        from cerberus_fw import hardening
        bad = hardening.ssh_audit("PasswordAuthentication yes\nPermitRootLogin yes\n")
        self.assertTrue(any(s == "HIGH" and "password" in m for s, m in bad))
        self.assertTrue(any("root" in m for _, m in bad))
        good = hardening.ssh_audit("PasswordAuthentication no\nPermitRootLogin no\nPort 2222\nMaxAuthTries 3\nAllowUsers me\nX11Forwarding no\n")
        self.assertEqual(good, [])

    def test_integrity_diff_and_baseline(self):
        from cerberus_fw import hardening
        old = {"/a": "1", "/b": "2"}
        self.assertEqual(hardening.diff(old, {"/a": "1", "/b": "9", "/c": "3"}), [("CHANGED", "/b"), ("NEW", "/c")])
        self.assertEqual(hardening.diff(old, {"/a": "1"}), [("REMOVED", "/b")])

    def test_burst_fires_once(self):
        from cerberus_fw import hardening
        t = [0.0]
        b = hardening.Burst(3, 60, clock=lambda: t[0])
        self.assertEqual([b.add(), b.add(), b.add(), b.add()], [False, False, True, False])

    def test_safelist_parse_and_never_banned(self):
        from cerberus_fw import safelist, engine
        nets = safelist.parse("173.245.48.0/20\n2400:cb00::/32\n10.0.0.0/8\nnot an ip\n")
        self.assertIn("173.245.48.0/20", nets)
        self.assertIn("2400:cb00::/32", nets)
        self.assertNotIn("10.0.0.0/8", nets)
        from cerberus_fw.state import is_allowed
        self.assertTrue(is_allowed("1.1.1.1", "/nonexistent", safelist.DNS_RESOLVERS))
        self.assertTrue(is_allowed("2606:4700:4700::1111", "/nonexistent", safelist.DNS_RESOLVERS))

    def test_ipv6_goes_to_v6_sets(self):
        from cerberus_fw import backend
        r = Recorder()
        backend.set_add(r, "ip", "2001:db8::bad", None)
        backend.set_add(r, "ip", "1.2.3.4", None)
        calls = [" ".join(c) for c in r.calls] if hasattr(r, "calls") else []
        self.assertTrue(any("cf_block6" in c and "2001:db8::bad" in c for c in calls), calls)
        self.assertTrue(any(" cf_block " in c and "1.2.3.4" in c for c in calls), calls)
        self.assertTrue(backend.is_v6("2001:db8::1"))
        self.assertFalse(backend.is_v6("aa:bb:cc:dd:ee:ff"))

    def test_v6_feed_parse(self):
        from cerberus_fw import feeds
        self.assertEqual(feeds.parse_ips6("2a0b:1::/32\n1.2.3.4\nfe80::1\n"), {"2a0b:1::/32"})


class TestHubTLS(unittest.TestCase):
    def test_https_context_only_for_https(self):
        from cerberus_fw import hubclient
        self.assertIsNone(hubclient._ctx({"url": "http://10.0.0.1:8480", "key": "k"}))
        self.assertIsNotNone(hubclient._ctx({"url": "https://hub:8480", "key": "k"}))
