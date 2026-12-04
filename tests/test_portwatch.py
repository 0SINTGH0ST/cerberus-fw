import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ["CERBERUS_NO_BANNER"] = "1"
os.environ["CERBERUS_NO_SUDO"] = "1"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from cerberus_fw import backend, config, pf, portwatch, strict  # noqa: E402
from cerberus_fw.state import State  # noqa: E402

SS = """\
tcp   LISTEN 0      128          0.0.0.0:56777      0.0.0.0:*    users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      511          0.0.0.0:443        0.0.0.0:*    users:(("nginx",pid=900,fd=6))
tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=500,fd=14))
tcp   LISTEN 0      128        127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=700,fd=5))
tcp   LISTEN 0      128             [::]:56777         [::]:*    users:(("sshd",pid=812,fd=4))
udp   UNCONN 0      0            0.0.0.0:51820      0.0.0.0:*
"""

LSOF = """\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
launchd     1 root   10u  IPv6 0x1      0t0  TCP *:22 (LISTEN)
rapportd  400 me     4u   IPv4 0x2      0t0  TCP *:49152 (LISTEN)
cupsd     300 root   5u   IPv4 0x3      0t0  TCP 127.0.0.1:631 (LISTEN)
Chrome    500 me     30u  IPv4 0x4      0t0  TCP 192.168.1.5:50000->1.2.3.4:443 (ESTABLISHED)
mDNSRespo 200 root   7u   IPv4 0x5      0t0  UDP *:5353
"""


class Fake(backend.Runner):
    def __init__(self, ss=SS):
        super().__init__(apply=True, quiet=True)
        self.ss, self.calls = ss, []

    def run(self, *cmd, input=None, check=False):
        self.calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def probe(self, *cmd):
        out = self.ss if cmd[:2] == ("ss", "-Hltunp") else ""
        return subprocess.CompletedProcess(cmd, 1 if cmd[0] in ("iptables", "ip6tables") else 0, out, "")


def cfg_in(tmp):
    cfg = config.load("/nonexistent")
    cfg["state_file"] = str(pathlib.Path(tmp) / "state.json")
    cfg["allow_file"] = str(pathlib.Path(tmp) / "allow.txt")
    return cfg


@mock.patch.object(backend, "IS_PF", False)
@mock.patch("shutil.which", lambda name: "/usr/bin/" + name)
class TestPortWatch(unittest.TestCase):
    def test_parse_ss_skips_loopback_and_dedupes(self):
        got = portwatch.listeners(Fake())
        self.assertEqual(sorted(got), ["tcp/443", "tcp/56777", "udp/51820"])
        self.assertEqual(got["tcp/56777"]["proc"], "sshd")

    def test_parse_lsof_macos(self):
        got = {f"{s['proto']}/{s['port']}" for s in portwatch.parse_lsof(LSOF) if not portwatch._is_loopback(s["addr"])}
        self.assertEqual(got, {"tcp/22", "tcp/49152", "udp/5353"})

    def test_new_port_alerts_once_in_alert_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, r = cfg_in(tmp), Fake()
            portwatch.baseline(cfg, r)
            r.ss += 'tcp   LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* users:(("nc",pid=1,fd=3))\n'
            msgs = []
            hits = portwatch.check(cfg, r, say=msgs.append)
            self.assertEqual([(k, a) for k, _, a in hits], [("tcp/4444", "alert")])
            self.assertIn("nc", msgs[0])
            self.assertEqual(strict.config(cfg), [])                 # alert mode never locks anything
            self.assertEqual(portwatch.check(cfg, r, say=msgs.append), [])   # no repeat alert

    def test_strict_mode_locks_new_tcp_port_but_not_public_or_udp(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, r = cfg_in(tmp), Fake(ss="")
            portwatch.baseline(cfg, r)
            portwatch.set_mode(cfg, r, "strict")
            r.ss = ('tcp LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* users:(("nc",pid=1,fd=3))\n'
                    'tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=2,fd=3))\n'
                    'udp UNCONN 0 0 0.0.0.0:9999 0.0.0.0:*\n')
            hits = {k: a for k, _, a in portwatch.check(cfg, r, say=lambda m: None)}
            self.assertEqual(hits["tcp/4444"], "locked to whitelist/LAN")
            self.assertEqual(hits["tcp/80"], "alert")
            self.assertEqual(hits["udp/9999"], "alert")
            self.assertEqual(strict.config(cfg), [4444])
            self.assertTrue(any(c[:3] == ("iptables", "-A", strict.CHAIN) for c in r.calls))

    def test_tripwire_decoys_are_not_new_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, r = cfg_in(tmp), Fake(ss="")
            portwatch.baseline(cfg, r)
            State(cfg["state_file"]).update(lambda d: d.setdefault("tripwire", {}).__setitem__("ports", [2323]))
            r.ss = 'tcp LISTEN 0 16 0.0.0.0:2323 0.0.0.0:* users:(("python3",pid=1,fd=3))\n'
            self.assertEqual(portwatch.check(cfg, r, say=lambda m: None), [])

    def test_off_mode_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, r = cfg_in(tmp), Fake()
            portwatch.set_mode(cfg, r, "off")
            self.assertEqual(portwatch.check(cfg, r), [])
            with self.assertRaises(ValueError):
                portwatch.set_mode(cfg, r, "loud")
            with self.assertRaises(ValueError):
                portwatch.accept(cfg, r, ["99999"])
            self.assertEqual(portwatch.accept(cfg, r, ["8080"]), ["tcp/8080", "udp/8080"])
            self.assertEqual(portwatch.set_public(cfg, r, "add", ["8443"]), [80, 443, 8443])

    def test_render_marks_new_and_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, r = cfg_in(tmp), Fake()
            State(cfg["state_file"]).update(lambda d: d.setdefault("strict", {}).__setitem__("ports", [56777]))
            text = portwatch.render(cfg, r)
            self.assertIn("NEW", text)
            self.assertRegex(text, r"tcp/56777 .*strict")


class TestSafetyFixes(unittest.TestCase):
    def test_ssh_peers_follow_custom_sshd_port(self):
        class R(Fake):
            def probe(self, *cmd):
                self.calls.append(cmd)
                if cmd[:2] == ("ss", "-Hltnp"):
                    return subprocess.CompletedProcess(cmd, 0, 'LISTEN 0 128 0.0.0.0:56777 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n', "")
                return subprocess.CompletedProcess(cmd, 0, "0 0 10.0.0.5:56777 203.0.113.7:51000\n", "")
        r = R()
        with mock.patch.object(backend, "IS_PF", False), mock.patch("shutil.which", lambda n: "/usr/bin/" + n):
            self.assertEqual(backend.sshd_ports(r), [22, 56777])
            self.assertEqual(backend.ssh_peers(r), ["203.0.113.7"])
        self.assertIn("sport = :56777", " ".join(r.calls[-1]))

    def test_strict_rules_have_an_ipv6_twin(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(backend, "IS_PF", False):
            cfg, r = cfg_in(tmp), Fake(ss="")
            State(cfg["state_file"]).update(lambda d: d.setdefault("strict", {}).__setitem__("ports", [22]))
            strict.apply(r, cfg)
            v6 = [c for c in r.calls if c[0] == "ip6tables" and strict.CHAIN in c]
            self.assertTrue(any("cf_allow6" in c for c in v6), v6)
            self.assertTrue(any(c[1:3] == ("-I", "INPUT") for c in v6))

    def test_pf_ruleset_has_no_glued_rules(self):
        for line in pf.ruleset().splitlines():
            self.assertLessEqual(line.count("block drop") + line.count("pass in"), 1, line)


if __name__ == "__main__":
    unittest.main()
