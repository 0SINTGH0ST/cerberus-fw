import json, os, sys, tempfile, threading, unittest, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import hub as H


def call(url, key, method="GET", body=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None, method=method, headers={"X-Api-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.hub = H.Hub(os.path.join(self.d, "hub.json"))

    def test_parse_target(self):
        self.assertEqual(H.parse_target("1.2.3.4/32"), "1.2.3.4")
        self.assertEqual(H.parse_target("9.8.9.0/24"), "9.8.9.0/24")
        for bad in ("10.1.1.1", "192.168.0.0/16", "8.0.0.0/4", "nope", "::1", "1.2.3.4/33"):
            self.assertIsNone(H.parse_target(bad), bad)

    def test_consensus_and_permanent(self):
        with self.hub.transaction() as h:
            h.data["consensus"] = 2
            self.assertEqual(h.report("a", "5.5.5.5", "ssh-bf"), "pending")
            self.assertEqual(h.report("a", "5.5.5.5", "ssh-bf"), "pending")      # same node twice does not count
            self.assertEqual(h.report("b", "5.5.5.5", "ssh-bf"), "banned")
        out = self.hub.stream("m", True)
        self.assertEqual(out["new"][0]["value"], "5.5.5.5")
        self.assertEqual(out["new"][0]["duration"], H.FOREVER)

    def test_whitelist_wins_and_private_ignored(self):
        with self.hub.transaction() as h:
            h.data["whitelist"].append("7.7.7.0/24")
            self.assertEqual(h.report("a", "7.7.7.7", "x"), "ignored")
            self.assertEqual(h.report("a", "192.168.1.5", "x"), "ignored")
            with self.assertRaises(ValueError):
                h.add_decision("7.7.7.9")

    def test_stream_incremental_and_deleted(self):
        with self.hub.transaction() as h:
            h.add_decision("5.1.1.1"); h.add_decision("2.2.2.2")
        with self.hub.transaction() as h:
            first = h.stream("m", True)
        self.assertEqual(len(first["new"]), 2)
        with self.hub.transaction() as h:
            self.assertEqual(h.stream("m", False), {"new": None, "deleted": None})
            h.remove_decision("5.1.1.1"); h.add_decision("3.3.3.3")
        with self.hub.transaction() as h:
            inc = h.stream("m", False)
        self.assertEqual([x["value"] for x in inc["new"]], ["3.3.3.3"])
        self.assertEqual([x["value"] for x in inc["deleted"]], ["5.1.1.1"])

    def test_http_roundtrip_and_roles(self):
        with self.hub.transaction() as h:
            nk = h.add_key("vps1", "node"); bk = h.add_key("merlin", "bouncer")
        srv = H.serve(self.hub, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            self.assertEqual(call(base + "/v1/decisions/stream?startup=true", "nope")[0], 403)
            self.assertEqual(call(base + "/v1/report", bk, "POST", {"ip": "6.6.6.6"})[0], 403)   # bouncers cannot report
            self.assertEqual(call(base + "/v1/report", nk, "POST", {"ip": "6.6.6.6", "scenario": "ssh-bf"}), (200, {"result": "banned"}))
            code, out = call(base + "/v1/decisions/stream?startup=true", bk)
            self.assertEqual((code, out["new"][0]["value"]), (200, "6.6.6.6"))
        finally:
            srv.shutdown()

    def test_ipv6_and_never_ban_resolvers(self):
        self.assertEqual(H.parse_target("2a0b:1::/32"), "2a0b:1::/32")
        self.assertEqual(H.parse_target("2a0b:1::5"), "2a0b:1::5")
        for bad in ("2a0b:1::/16", "fe80::1", "::1", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "9.9.9.0/24"):
            self.assertIsNone(H.parse_target(bad), bad)

    def test_node_cannot_flood(self):
        H.NEW_IPS_PER_HOUR = 3
        try:
            with self.hub.transaction() as h:
                res = [h.report("bad", f"5.5.5.{i}", "x") for i in range(1, 6)]
            self.assertEqual(res, ["banned", "banned", "banned", "throttled", "throttled"])
        finally:
            H.NEW_IPS_PER_HOUR = 500

    def test_limits_audit_dashboard(self):
        with self.hub.transaction() as h:
            nk = h.add_key("vps1", "node"); dk = h.add_key("me", "dashboard")
        srv = H.serve(self.hub, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            for _ in range(H.AUTH_FAILS):
                self.assertEqual(call(base + "/v1/whitelist", "wrong")[0], 403)
            self.assertEqual(call(base + "/v1/whitelist", nk)[0], 429)            # this client is locked out for a while
            self.hub.limiter.hits.clear()
            call(base + "/v1/report", nk, "POST", {"ip": "6.6.6.6", "scenario": "ssh-bf"})
            import base64
            req = urllib.request.Request(base + "/dashboard", headers={"Authorization": "Basic " + base64.b64encode(b"x:" + dk.encode()).decode()})
            page = urllib.request.urlopen(req, timeout=5).read().decode()
            self.assertIn("Cerberus Hub", page)
            self.assertIn("6.6.6.6", page)
            self.assertEqual(call(base + "/v1/whitelist", dk)[0], 403)            # dashboard keys cannot read the API
        finally:
            srv.shutdown()
        log = "\n".join(self.hub.audit.tail(50))
        self.assertIn("auth-failed", log)
        self.assertIn('"report"', log)

    def test_stale_review(self):
        with self.hub.transaction() as h:
            h.add_decision("5.6.7.8", "ssh-bf", "node", ["a"])
            h.data["decisions"]["5.6.7.8"]["last_hit"] = 1
            h.add_decision("5.6.7.9", "manual", "cscli")
            h.data["decisions"]["5.6.7.9"]["last_hit"] = 1
            self.assertEqual([d["value"] for d in h.stale(30)], ["5.6.7.8"])      # your own manual bans are never listed

    def test_tls(self):
        import shutil, ssl
        if not shutil.which("openssl"):
            self.skipTest("no openssl")
        crt, key = H.make_cert(os.path.join(self.d, "tls"), "127.0.0.1")
        with self.hub.transaction() as h:
            nk = h.add_key("v", "node")
        srv = H.serve(self.hub, "127.0.0.1", 0, str(crt), str(key))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            ctx = ssl.create_default_context(cafile=str(crt))
            req = urllib.request.Request(f"https://127.0.0.1:{srv.server_address[1]}/v1/whitelist", headers={"X-Api-Key": nk})
            self.assertEqual(urllib.request.urlopen(req, timeout=5, context=ctx).status, 200)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
