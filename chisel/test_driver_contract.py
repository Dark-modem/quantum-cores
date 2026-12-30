import json, os, re, unittest

HERE = os.path.dirname(__file__)
CONTRACT = os.environ.get("CONTRACT", os.path.join(HERE, "driver-contract.v1.json"))
MANIFEST = os.environ.get("MANIFEST", os.path.join(HERE, "MANIFEST.json"))

def health(iran_ok, foreign_ok, fresh=True, desired_on=True):
    """Reference evaluation of the contract health rule."""
    if not desired_on:
        return "disabled"
    if not fresh:
        return "unknown"
    if iran_ok and foreign_ok:
        return "up"
    if iran_ok or foreign_ok:
        return "degraded"
    return "down"

class TestDriverContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(CONTRACT) as f: cls.doc = json.load(f)
        with open(MANIFEST) as f: cls.manifest = json.load(f)
    def test_schema_gate_and_no_server(self):
        d = self.doc
        self.assertEqual(d["schema"], "chisel-driver-contract.v1")
        self.assertEqual(d["task"], "TW-CORE-11")
        self.assertEqual(d["based_on"], "TW-CORE-09")
        self.assertEqual(d["qa_followup"], "TW-CORE-14")
        self.assertIs(d["can_enable"], False)
        self.assertTrue(d["block_reason"])
        self.assertIs(d["server_test_executed"], False)
    def test_manifest_binding(self):
        m = self.manifest
        self.assertEqual(m["core"], "chisel")
        self.assertEqual(self.doc["version"], m["latest"])
        self.assertEqual(len(m["methods"]), 1)
        row = m["methods"][0]
        self.assertEqual(self.doc["method"], {
            "id": row["id"], "name": row["name"],
            "needs_port": row["needs_port"], "transport": row["transport"],
            "userspace": row["userspace"]})
        # Bind to the version row matching latest, not list position.
        rows = [v for v in m["versions"] if v["tag"] == "chisel-v" + m["latest"]]
        self.assertEqual(len(rows), 1)
        assets = rows[0]["assets"]
        self.assertEqual(set(assets), {"linux-amd64", "linux-arm64"})
        for a in assets.values():
            self.assertRegex(a["sha256"], r"^[0-9a-f]{64}$")
    def test_interface_and_config_complete(self):
        self.assertEqual(self.doc["interface"]["methods"],
            ["Validate", "EnsureBinary", "Start", "Stop", "Reload",
             "Health", "Counters", "Uninstall"])
        for field in ("method_id", "method", "endpoint_label", "port",
                      "secret_ref", "tls_fingerprint_ref", "arch"):
            self.assertIn(field, self.doc["config"])
            self.assertTrue(self.doc["config"][field]["rule"])
        self.assertTrue(self.doc["config"]["port"]["required"])
        self.assertTrue(self.doc["config"]["arch"]["required"])
        # TW-CORE-12: auth and TLS pinning are mandatory, not optional.
        self.assertTrue(self.doc["config"]["secret_ref"]["required"])
        self.assertTrue(self.doc["config"]["tls_fingerprint_ref"]["required"])
        # TW-CORE-14: plain ASCII label, no IP-with-port or numeric label.
        self.assertIn("plain ASCII label", self.doc["config"]["endpoint_label"]["rule"])
        self.assertIn("all-numeric", self.doc["config"]["endpoint_label"]["rule"])
    def test_lifecycle_transitions_consistent(self):
        states = set(self.doc["lifecycle"]["states"])
        transitions = self.doc["lifecycle"]["transitions"]
        self.assertEqual(set(transitions), states)
        for src, dsts in transitions.items():
            for dst in dsts:
                self.assertIn(dst, states)
                self.assertNotEqual(src, dst)
        self.assertEqual(transitions["uninstalled"], [])
        self.assertIn("running", transitions["installed"])
        # Uninstall while running is forbidden.
        self.assertNotIn("uninstalled", transitions["running"])
        # TW-CORE-12: enable gate guard is explicit while can_enable=false.
        self.assertIn("can_enable=false", self.doc["lifecycle"]["guards"]["enable_gate"])
        # TW-CORE-14: reload only from installed/running.
        self.assertIn("installed or running", self.doc["lifecycle"]["guards"]["reload_state"])
    def test_health_truth_table(self):
        self.assertEqual(set(self.doc["health"]["states"]),
                         {"up", "degraded", "down", "unknown", "disabled"})
        self.assertEqual(health(True, True), "up")
        self.assertEqual(health(True, False), "degraded")
        self.assertEqual(health(False, True), "degraded")
        self.assertEqual(health(False, False), "down")
        self.assertEqual(health(True, True, fresh=False), "unknown")
        self.assertEqual(health(True, True, desired_on=False), "disabled")
        # Desired off wins over stale observation.
        self.assertEqual(health(True, True, fresh=False, desired_on=False), "disabled")
        self.assertIn("disabled regardless", self.doc["health"]["precedence"])
        # TW-CORE-14: one stale end is unknown even if the other is ok.
        self.assertIn("either end is unknown", self.doc["health"]["precedence"])
    def test_cleanup_rollback_log_present(self):
        self.assertGreaterEqual(len(self.doc["cleanup"]), 3)
        self.assertGreaterEqual(len(self.doc["rollback"]), 3)
        self.assertIn("endpoint_label", self.doc["log"]["fields"])
        self.assertNotIn("secret_ref", self.doc["log"]["fields"])
    def test_unrun_tests_explicit(self):
        self.assertTrue(self.doc["tests_not_run"])
        for t in self.doc["tests_not_run"]:
            self.assertTrue(t["test"]); self.assertTrue(t["reason"])
    def test_no_embedded_secret_or_ip(self):
        text = json.dumps(self.doc)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))

if __name__ == "__main__":
    unittest.main()
