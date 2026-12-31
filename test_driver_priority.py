import json, os, unittest
HERE = os.path.dirname(__file__)
PATH = os.environ.get("DRIVER_PRIORITY", os.path.join(HERE, "driver-priority.v1.json"))
EXPECTED = {"chisel":1,"wstunnel":2,"hysteria":2,"rathole":6,"backhaul":8,"frp":16,
 "sing-box":16,"xray":17,"waterwall":18,"easytier":1,"udp2raw":4,"naive":1,"gost":37}
class TestDriverPriority(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(PATH) as f: cls.doc = json.load(f)
    def test_schema_and_gate(self):
        self.assertEqual(self.doc["schema"], "core-driver-priority.v1")
        self.assertEqual(self.doc["after_core"], "ctunnel")
        self.assertIs(self.doc["contract"]["server_test_executed"], False)
        self.assertIn("ctunnel is stabilised", self.doc["contract"]["gate"])
    def test_queue_covers_next_cores(self):
        q = self.doc["queue"]
        self.assertEqual([x["rank"] for x in q], list(range(1, 14)))
        self.assertEqual({x["core"]: x["method_count"] for x in q}, EXPECTED)
        self.assertEqual(sum(x["method_count"] for x in q), 129)
        self.assertNotIn("ctunnel", {x["core"] for x in q})
    def test_every_core_has_rationale_and_status(self):
        for x in self.doc["queue"]:
            self.assertTrue(x["rationale"]); self.assertEqual(x["status"], "queued")
    def test_contract_phases_and_invariants(self):
        c = self.doc["contract"]
        self.assertEqual(len(c["phases"]), 6)
        joined = " ".join(c["invariants"])
        for needle in ("fail-closed", "secret://", "labels only", "can_enable false", "only to dev"):
            self.assertIn(needle, joined)
if __name__ == "__main__":
    unittest.main()
