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
        self.assertEqual(self.doc["task"], "TW-CORE-13")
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
