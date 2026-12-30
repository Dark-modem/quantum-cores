import json, os, unittest

PATH = os.environ.get("CHECKLIST", os.path.join(os.path.dirname(__file__), "limited-test-checklist.v1.json"))

class TestChecklist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(PATH) as f: cls.doc = json.load(f)
    def test_schema_and_gate(self):
        self.assertEqual(self.doc["schema"], "ctunnel-limited-test-checklist.v1")
        self.assertIs(self.doc["server_test_executed"], False)
    def test_required_items(self):
        ids = {i["id"] for i in self.doc["items"]}
        self.assertEqual(ids, {"version","local-tests","script","logs","cleanup","matrix","criteria","caps","rollback"})
    def test_stop_and_pass_criteria(self):
        self.assertIn(self.doc["task"], {"TW-CORE-13","TW-CORE-15"})
        self.assertTrue(self.doc["dev_head"])
        self.assertGreaterEqual(len(self.doc["stop_criteria"]), 4)
        self.assertGreaterEqual(len(self.doc["pass_criteria"]), 3)
        by_id = {i["id"]: i for i in self.doc["items"]}
        # QA verdict and manager caps stay incomplete with owners.
        self.assertEqual(by_id["criteria"]["status"], "incomplete")
        self.assertEqual(by_id["criteria"]["owner"], "QA")
        self.assertEqual(by_id["caps"]["status"], "incomplete")
        self.assertEqual(by_id["script"]["status"], "incomplete")
    def test_every_item_owned_with_evidence(self):
        for i in self.doc["items"]:
            self.assertIn(i["status"], {"complete","incomplete"})
            self.assertTrue(i["owner"]); self.assertTrue(i["evidence"])

if __name__ == "__main__":
    unittest.main()

class TestAlignmentTWCore15(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(PATH) as f: cls.doc = json.load(f)
    def test_task_and_sources(self):
        self.assertEqual(self.doc["task"], "TW-CORE-15")
        self.assertIn("#853", self.doc["alignment"]["network_matrix"])
        self.assertIn("P1", self.doc["alignment"]["qa_iran_test_server"])
    def test_prereqs_p1_p8_incomplete(self):
        self.assertEqual([p["id"] for p in self.doc["prerequisites"]],
                         [f"P{i}" for i in range(1, 9)])
        for p in self.doc["prerequisites"]:
            self.assertEqual(p["status"], "incomplete")
            self.assertTrue(p["evidence_required"]); self.assertTrue(p["owner"])
        self.assertEqual(self.doc["prerequisites"][0]["owner"], "QA")
    def test_scenarios_s1_s11_not_executed(self):
        self.assertEqual([s["id"] for s in self.doc["limited_scenarios"]],
                         [f"S{i}" for i in range(1, 12)])
        for s in self.doc["limited_scenarios"]:
            self.assertEqual(s["status"], "not_executed"); self.assertTrue(s["pass"])
    def test_stop_rollback_evidence(self):
        joined = " ".join(self.doc["stop_criteria"]).lower()
        for needle in ["outside named", "three times", "clock", "cleanup reserve"]:
            self.assertIn(needle, joined)
        self.assertGreaterEqual(len(self.doc["rollback_steps"]), 5)
        self.assertGreaterEqual(len(self.doc["evidence_required"]), 5)
        self.assertIs(self.doc["server_test_executed"], False)
