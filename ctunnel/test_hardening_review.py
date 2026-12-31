import json, os, re, unittest

HERE = os.path.dirname(__file__)
REVIEW = os.environ.get("REVIEW", os.path.join(HERE, "hardening-review.v1.json"))
MANIFEST = os.environ.get("MANIFEST", os.path.join(HERE, "MANIFEST.json"))
HARDENING = os.environ.get("HARDENING", os.path.join(HERE, "hardening", "hardening.go"))
README = os.environ.get("README", os.path.join(HERE, "..", "README.md"))

class TestHardeningReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(REVIEW) as f: cls.doc = json.load(f)
        with open(MANIFEST) as f: cls.manifest = json.load(f)
        with open(HARDENING) as f: cls.go = f.read()
    def test_schema_and_gate(self):
        self.assertEqual(self.doc["schema"], "ctunnel-hardening-review.v1")
        self.assertEqual(self.doc["task"], "TW-CORE-10")
        self.assertEqual(self.doc["based_on"], "TW-CORE-08")
        self.assertEqual(self.doc["qa_followup"], "TW-CORE-14")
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
    def test_findings_closed_except_not_on_dev(self):
        by_id = {f["id"]: f for f in self.doc["findings"]}
        self.assertEqual(set(by_id), {"not-on-dev", "readme-version-drift", "method-name-unbound",
            "port-always-required", "endpoint-label-ip", "secret-ref-shape",
            "arch-optional", "checklist-generic", "manifest-consistent",
            "endpoint-label-bypass", "secret-ref-traversal", "checklist-mutable",
            "endpoint-label-numeric", "secret-ref-dot-segments", "go-tests-unrun"})
        for f in self.doc["findings"]:
            self.assertIn(f["severity"], {"info", "low", "medium", "high"})
            self.assertIn(f["status"], {"open", "closed", "verified"})
            self.assertTrue(f["evidence"])
        # Only the merge/QA-owned item stays open; everything fixable on
        # this branch is closed.
        self.assertEqual(by_id["not-on-dev"]["status"], "open")
        self.assertEqual(by_id["manifest-consistent"]["status"], "verified")
        for fid, f in by_id.items():
            if fid not in ("not-on-dev", "manifest-consistent"):
                self.assertEqual(f["status"], "closed", fid)
    def test_go_catalog_matches_manifest(self):
        rows = re.findall(r'(\d+):\s+\{name: "([^"]+)", needsPort: (true|false)\}', self.go)
        self.assertEqual(len(rows), 49)
        catalog = {int(i): (name, port == "true") for i, name, port in rows}
        for m in self.manifest["methods"]:
            self.assertEqual(catalog[m["id"]], (m["name"], m["needs_port"]), m["id"])
    def test_go_hardening_rules_present(self):
        for needle in ("method does not match method_id",
                       "port must be 0 for no-port method",
                       "endpoint_label must be a label, not an IP",
                       "net.ParseIP",
                       "validSecretRef",
                       "validEndpointLabel",
                       "func Checklist() []string"):
            self.assertIn(needle, self.go)
        # Arch is required: no empty-arch exemption remains.
        self.assertNotIn('cfg.Arch != ""', self.go)
    def test_readme_version_matches_manifest(self):
        with open(README) as f: readme = f.read()
        row = re.search(r"\|\s*ctunnel\s*\|\s*([0-9.]+)\s*\|", readme)
        self.assertIsNotNone(row)
        self.assertEqual(row.group(1), self.manifest["latest"])
    def test_unrun_tests_explicit(self):
        self.assertTrue(self.doc["tests_not_run"])
        for t in self.doc["tests_not_run"]:
            self.assertTrue(t["test"]); self.assertTrue(t["reason"])
    def test_no_embedded_secret_or_ip(self):
        text = json.dumps(self.doc)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))

if __name__ == "__main__":
    unittest.main()
