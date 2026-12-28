import copy
import unittest

from validate_benchmark import validate

BASE = {
    "benchmark_status": "completed",
    "observed_at": "2026-12-28T02:00:00Z",
    "source": "benchmark",
    "results": [
        {"core": "ctunnel", "method_id": 1, "method": "6to4",
         "status": "completed", "metrics": {"rtt_ms": {"value": 42}}},
        {"core": "udp2raw", "method_id": 1, "method": "faketcp",
         "status": "not_executed",
         "metrics": {"rtt_ms": {"value": None, "null_reason": "method_unsupported"}}},
    ],
    "recommendation": {"core": "ctunnel", "method_id": 1, "method": "6to4",
                       "reason": "lowest rtt with zero loss"},
}


class ValidateBenchmark(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate(BASE), [])

    def test_auto_apply_forbidden(self):
        bad = copy.deepcopy(BASE)
        bad["auto_apply"] = True
        self.assertTrue(validate(bad))

    def test_recommendation_must_be_completed(self):
        bad = copy.deepcopy(BASE)
        bad["recommendation"] = {"core": "udp2raw", "method_id": 1,
                                 "method": "faketcp", "reason": "x"}
        self.assertTrue(validate(bad))

    def test_not_executed_null_not_zero(self):
        bad = copy.deepcopy(BASE)
        bad["results"][1]["metrics"]["rtt_ms"] = {"value": 0}
        self.assertTrue(validate(bad))

    def test_ip_forbidden(self):
        bad = copy.deepcopy(BASE)
        bad["endpoint_ip"] = "192.0.2.1"
        self.assertTrue(validate(bad))


if __name__ == "__main__":
    unittest.main()
