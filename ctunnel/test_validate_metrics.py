import unittest

from validate_metrics import validate

BASE = {"contract_version": 1, "core": "ctunnel", "tunnel_status": "up",
        "observed_at": "2026-12-28T02:07:00Z", "source": "agent",
        "metrics": {"wire_bytes_rx": 1024, "rtt_ms": 42, "loss_pct": 0.5,
                    "jitter_ms": {"value": None, "null_reason": "not_measured"}}}


class ValidateMetrics(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate(BASE), [])

    def test_bare_null_rejected(self):
        p = {**BASE, "metrics": {"rtt_ms": None}}
        self.assertTrue(validate(p))

    def test_sentinel_rejected(self):
        p = {**BASE, "metrics": {"rtt_ms": -1}}
        self.assertTrue(validate(p))

    def test_unknown_metric_rejected(self):
        p = {**BASE, "metrics": {"cpu_pct": 10}}
        self.assertTrue(validate(p))

    def test_loss_over_100_rejected(self):
        p = {**BASE, "metrics": {"loss_pct": 101}}
        self.assertTrue(validate(p))

    def test_metrics_hidden_when_down(self):
        p = {**BASE, "tunnel_status": "down"}
        self.assertTrue(validate(p))


if __name__ == "__main__":
    unittest.main()
