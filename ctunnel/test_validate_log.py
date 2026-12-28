import unittest

from validate_log import validate_line

BASE = {"ts": "2026-12-28T02:06:00Z", "level": "info", "core": "ctunnel",
        "event": "tunnel.up", "instance_id": "tun-1", "method_id": 9,
        "method": "wireguard", "end": "iran", "tunnel_status": "up"}


class ValidateLog(unittest.TestCase):
    def test_valid_line(self):
        self.assertEqual(validate_line(BASE), [])

    def test_forbidden_secret_field(self):
        self.assertTrue(validate_line({**BASE, "private_key": "x"}))

    def test_raw_ipv4_leak(self):
        self.assertTrue(validate_line({**BASE, "message": "peer 203.0.113.7 down"}))

    def test_raw_ipv6_leak(self):
        self.assertTrue(validate_line({**BASE, "message": "peer 2001:db8::1 down"}))

    def test_secret_assignment_in_message(self):
        self.assertTrue(validate_line({**BASE, "message": "password=hunter2"}))

    def test_down_requires_cause(self):
        line = {**BASE, "level": "error", "event": "tunnel.down",
                "tunnel_status": "down"}
        self.assertTrue(validate_line(line))

    def test_permission_event_mapping(self):
        line = {**BASE, "level": "error", "event": "permission.denied",
                "failure_cause": "permission_denied"}
        self.assertEqual(validate_line(line), [])


if __name__ == "__main__":
    unittest.main()
