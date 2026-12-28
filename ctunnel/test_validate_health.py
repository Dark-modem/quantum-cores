import copy
import unittest

from validate_health import validate

END = {"process_alive": True, "interface_up": True, "data_plane_ok": True}
BASE = {"contract_version": 1, "core": "ctunnel", "tunnel_status": "up",
        "ends": {"iran": dict(END), "foreign": dict(END)},
        "observed_at": "2026-12-28T02:05:00Z", "source": "agent",
        "metrics": {"rtt_ms": 42}}


class ValidateHealth(unittest.TestCase):
    def test_valid_up(self):
        self.assertEqual(validate(BASE), [])

    def test_up_without_data_plane_rejected(self):
        p = copy.deepcopy(BASE)
        p["ends"]["foreign"]["data_plane_ok"] = False
        self.assertTrue(validate(p))

    def test_down_requires_cause(self):
        p = {**BASE, "tunnel_status": "down", "metrics": None}
        self.assertTrue(validate(p))

    def test_permission_denied_extension(self):
        p = {**BASE, "tunnel_status": "down", "metrics": None,
             "failure_cause": "permission_denied"}
        self.assertEqual(validate(p), [])

    def test_unknown_status_rejected(self):
        self.assertTrue(validate({**BASE, "tunnel_status": "healthy"}))

    def test_metrics_rejected_when_down(self):
        p = {**BASE, "tunnel_status": "down", "failure_cause": "link_down"}
        self.assertTrue(validate(p))


if __name__ == "__main__":
    unittest.main()
