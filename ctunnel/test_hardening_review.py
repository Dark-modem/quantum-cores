import json, os, re, unittest

HERE = os.path.dirname(__file__)
REVIEW = os.environ.get("REVIEW", os.path.join(HERE, "hardening-review.v1.json"))
MANIFEST = os.environ.get("MANIFEST", os.path.join(HERE, "MANIFEST.json"))

class TestHardeningReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(REVIEW) as f: cls.doc = json.load(f)
        with open(MANIFEST) as f: cls.manifest = json.load(f)
    def test_schema_and_gate(self):
        self.assertEqual(self.doc["schema"], "ctunnel-hardening-review.v1")
        self.assertEqual(self.doc["task"], "TW-CORE-08")
        self.assertIs(self.doc["server_test_executed"], False)
    def test_manifest_facts(self):
        m = self.manifest
        self.assertEqual(m["core"], "ctunnel")
        self.assertEqual(m["latest"], "2.0.0")
        ids = [x["id"] for x in m["methods"]]
        self.assertEqual(sorted(ids), list(range(1, 50)))
        self.assertEqual(len({x["name"] for x in m["methods"]}), 49)
        self.assertEqual(sum(1 for x in m["methods"] if not x["needs_port"]), 18)
        assets = m["versions"][-1]["assets"]
        self.assertEqual(set(assets), {"linux-amd64", "linux-arm64"})
        for row in assets.values():
            self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
    def test_findings_complete(self):
        ids = {f["id"] for f in self.doc["findings"]}
        self.assertEqual(ids, {"not-on-dev", "readme-version-drift", "method-name-unbound",
            "port-always-required", "endpoint-label-ip", "secret-ref-shape",
            "arch-optional", "checklist-generic", "manifest-consistent"})
        for f in self.doc["findings"]:
            self.assertIn(f["severity"], {"info", "low", "medium", "high"})
            self.assertIn(f["status"], {"open", "verified"})
            self.assertTrue(f["evidence"])
    def test_unrun_tests_explicit(self):
        self.assertEqual(len(self.doc["tests_not_run"]), 2)
        for t in self.doc["tests_not_run"]:
            self.assertTrue(t["test"]); self.assertTrue(t["reason"])
    def test_no_embedded_secret_or_ip(self):
        text = json.dumps(self.doc)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))
        self.assertNotIn("secret://", text.replace("the secret:// prefix", ""))

if __name__ == "__main__":
    unittest.main()
