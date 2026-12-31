#!/usr/bin/env python3
"""TW-CORE-47: ctunnel error-code contract shape tests. Stdlib only."""
import json, os, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CANONICAL = ["link_down","peer_unreachable","process_died","panel_unreachable",
 "agent_unreachable","auth_failed","config_invalid","method_unsupported",
 "packet_loss_breach","jitter_breach","rtt_breach","resource_exhausted",
 "timeout","unknown"]
OWNERS = {"Core Developer", "Network & Lab Engineer", "QA"}
STATUSES = {"unknown","provisioning","up","degraded","failover","down","recovering","disabled"}

class ErrorCodesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "error-codes.v1.json"), encoding="utf-8") as f:
            cls.doc = json.load(f)
        cls.by_code = {e["code"]: e for e in cls.doc["error_codes"]}

    def test_all_canonical_codes_present_once(self):
        codes = [e["code"] for e in self.doc["error_codes"]]
        for c in CANONICAL:
            self.assertEqual(codes.count(c), 1, c)

    def test_permission_denied_extension_maps_to_canonical(self):
        e = self.by_code["permission_denied"]
        self.assertTrue(e["extension"])
        self.assertIn(e["maps_to_canonical"], CANONICAL)

    def test_every_code_has_meaning_behaviour_evidence_owner(self):
        for e in self.doc["error_codes"]:
            for field in ("meaning", "expected_behaviour", "evidence_required"):
                self.assertTrue(e[field].strip(), (e["code"], field))
            self.assertIn(e["owner"], OWNERS, e["code"])
            self.assertIn(e["tunnel_status"], STATUSES, e["code"])

    def test_no_secret_or_raw_ip_instruction(self):
        text = json.dumps(self.doc).lower()
        self.assertIn("never logged", text)
        self.assertNotIn("password", text)

    def test_76_inconsistencies_explicit(self):
        gaps = self.doc["inconsistencies_with_execution_contract_76"]
        self.assertGreaterEqual(len(gaps), 4)
        for g in gaps:
            self.assertTrue(g["stop_trigger"].strip())
            self.assertTrue(g["gap"].strip())

if __name__ == "__main__":
    unittest.main()
