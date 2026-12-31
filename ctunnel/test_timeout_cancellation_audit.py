#!/usr/bin/env python3
"""TW-CORE-55 reference model: deadline + cancellation semantics required
of the ctunnel driver contract. Stdlib only, no threading/network."""
import json, os, unittest

HERE = os.path.dirname(os.path.abspath(__file__))

class Deadline:
    def __init__(self, cap_s):
        assert 0 < cap_s <= 3600, "timeout must be positive and capped"
        self.cap_s = cap_s
    def expired(self, elapsed_s):
        return elapsed_s >= self.cap_s

class ReferenceDriver:
    """Required semantics: cancel/timeout during handshake releases every
    partially created resource; reload failure cleans up, never strands."""
    def __init__(self):
        self.resources = set()
        self.state = "installed"
    def start(self, deadline, handshake_elapsed_s, cancel_at_s=None):
        self.resources |= {"process", "interface", "port"}
        limit = deadline.cap_s if cancel_at_s is None else min(deadline.cap_s, cancel_at_s)
        if handshake_elapsed_s >= limit:
            self.cleanup()
            self.state = "error"
            return "timeout" if cancel_at_s is None or deadline.cap_s <= cancel_at_s else "cancelled"
        self.state = "running"
        return "up"
    def cleanup(self):
        self.resources.clear()  # idempotent
    def reload(self, deadline, handshake_elapsed_s):
        assert self.state == "running"
        self.cleanup()
        result = self.start(deadline, handshake_elapsed_s)
        if result != "up":
            assert not self.resources, "reload failure must not strand resources"
        return result

class AuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "timeout-cancellation-audit.v1.json"), encoding="utf-8") as f:
            cls.doc = json.load(f)

    def test_three_gaps_with_owners(self):
        self.assertEqual(len(self.doc["gaps"]), 3)
        for g in self.doc["gaps"]:
            self.assertTrue(g["evidence"].strip() and g["fix"].strip() and g["owner"].strip())

    def test_handshake_within_deadline_comes_up(self):
        d = ReferenceDriver()
        self.assertEqual(d.start(Deadline(30), 5), "up")
        self.assertEqual(d.resources, {"process", "interface", "port"})

    def test_handshake_timeout_releases_resources(self):
        d = ReferenceDriver()
        self.assertEqual(d.start(Deadline(30), 30), "timeout")
        self.assertEqual(d.resources, set())
        self.assertEqual(d.state, "error")

    def test_cancel_before_deadline_releases_resources(self):
        d = ReferenceDriver()
        self.assertEqual(d.start(Deadline(60), 45, cancel_at_s=10), "cancelled")
        self.assertEqual(d.resources, set())

    def test_unbounded_timeout_rejected(self):
        for bad in (0, -1, 3601):
            with self.assertRaises(AssertionError):
                Deadline(bad)

    def test_reload_failure_cleans_up(self):
        d = ReferenceDriver()
        self.assertEqual(d.start(Deadline(30), 1), "up")
        self.assertEqual(d.reload(Deadline(30), 99), "timeout")
        self.assertEqual(d.resources, set())

if __name__ == "__main__":
    unittest.main()
