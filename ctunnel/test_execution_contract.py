"""TW-CORE-38 (Core Developer): ctunnel execution-contract coverage.

The contract reconciles the limited-test checklist (quantum-cores PR #70,
not yet on dev), the hardening Config inputs and the Network runbook docs.
These tests lock the gaps TW-CORE-38 closed: explicit inputs, one owner
per step/stop-trigger, log-scrubbing rules and cleanup verification.
No server execution is performed or implied.
"""
import json
import os
import re
import unittest

HERE = os.path.dirname(__file__)
CONTRACT = os.environ.get("CONTRACT",
                          os.path.join(HERE, "execution-contract.v1.json"))
MANIFEST = os.environ.get("MANIFEST", os.path.join(HERE, "MANIFEST.json"))
OWNERS = {"Core Developer", "Network & Lab Engineer", "QA"}


class TestExecutionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(CONTRACT) as f:
            cls.doc = json.load(f)
        with open(MANIFEST) as f:
            cls.manifest = json.load(f)

    def test_schema_gate_and_no_server(self):
        d = self.doc
        self.assertEqual(d["schema"], "ctunnel-execution-contract.v1")
        self.assertEqual(d["task"], "TW-CORE-38")
        self.assertEqual(d["author"], "Core Developer")
        self.assertIs(d["server_test_executed"], False)
        self.assertIn("separate manager order", d["gate"])
        self.assertTrue(d["gaps_closed_here"])

    def test_inputs_complete_and_owned(self):
        names = {i["name"] for i in self.doc["inputs"]}
        self.assertEqual(names, {
            "manager_order", "method_id_and_method", "arch_and_sha256",
            "endpoint_label", "port", "secret_ref", "inner_mtu",
            "baseline_snapshot", "qa_p1_note"})
        for i in self.doc["inputs"]:
            self.assertIn(i["owner"], OWNERS)
            self.assertTrue(i["rule"])
        # Inputs bind to the real manifest, not invented values.
        self.assertEqual(self.manifest["core"], "ctunnel")
        self.assertEqual(len(self.manifest["methods"]), 49)
        assets = self.manifest["versions"][0]["assets"]
        self.assertEqual(set(assets), {"linux-amd64", "linux-arm64"})

    def test_every_step_owned_with_evidence(self):
        ids = [s["id"] for s in self.doc["steps"]]
        self.assertEqual(ids, ["preflight", "baseline", "validate-inputs",
                               "execute-scenarios", "scrub-logs", "cleanup",
                               "verify-clean", "report"])
        for s in self.doc["steps"]:
            self.assertIn(s["owner"], OWNERS)
            self.assertTrue(s["action"])
            self.assertTrue(s["evidence"])
        # All three roles actually own steps; QA owns the final report.
        self.assertEqual({s["owner"] for s in self.doc["steps"]}, OWNERS)
        self.assertEqual(self.doc["steps"][-1]["owner"], "QA")

    def test_stop_triggers_owned(self):
        stops = self.doc["stop_immediately"]
        self.assertGreaterEqual(len(stops), 10)
        joined = " ".join(s["trigger"] for s in stops).lower()
        for needle in ("secret", "production", "three times",
                       "cleanup reserve", "clock"):
            self.assertIn(needle, joined)
        for s in stops:
            self.assertIn(s["owner"], OWNERS)

    def test_log_scrubbing_and_cleanup(self):
        scrub = self.doc["log_scrubbing"]
        self.assertIn(scrub["owner"], OWNERS)
        self.assertIn("endpoint_label", scrub["allowed"])
        self.assertTrue(any("secret" in f for f in scrub["forbidden"]))
        self.assertIn("quarantine", scrub["unscrubbable"])
        cleanup = self.doc["cleanup"]
        self.assertIn(cleanup["owner"], OWNERS)
        self.assertIn(cleanup["verify_owner"], OWNERS)
        self.assertNotEqual(cleanup["owner"], cleanup["verify_owner"])

    def test_reconciliation_references_real_sources(self):
        rec = self.doc["reconciled_against"]
        self.assertIn("PR #70", rec["checklist"])
        self.assertIn("not on dev", rec["checklist"])
        self.assertIn("PR #75", rec["manifest_tests"])
        self.assertIn("#853", rec["network_docs"])

    def test_no_embedded_secret_or_ip(self):
        text = json.dumps(self.doc)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))
        self.assertNotIn("secret://", text.replace("secret_ref", ""))

    def test_unrun_tests_explicit(self):
        self.assertTrue(self.doc["tests_not_run"])
        for t in self.doc["tests_not_run"]:
            self.assertTrue(t["test"])
            self.assertTrue(t["reason"])


if __name__ == "__main__":
    unittest.main()
