#!/usr/bin/env python3
"""TW-CORE-96 reference model: keepalive miss counting, hysteresis,
dead-peer close/release. Stdlib only."""
import json, os, unittest
HERE = os.path.dirname(os.path.abspath(__file__))

class PeerMonitor:
    def __init__(self, interval_s, miss_threshold, recover_threshold=2):
        assert 0 < interval_s <= 300 and miss_threshold >= 2
        self.interval_s, self.miss_threshold = interval_s, miss_threshold
        self.recover_threshold = recover_threshold
        self.misses = self.successes = 0
        self.state = "up"
        self.resources = {"process", "interface", "port", "session"}
    @property
    def dead_after_s(self):
        return self.interval_s * self.miss_threshold
    def probe(self, ok):
        if self.state == "down":
            return self.state
        if ok:
            self.successes += 1
            if self.state == "degraded" and self.successes >= self.recover_threshold:
                self.state, self.misses = "up", 0
            return self.state
        self.successes = 0
        self.misses += 1
        if self.misses >= self.miss_threshold:
            self.state = "down"
            self.resources.clear()  # dead peer: close session, release all
        else:
            self.state = "degraded"
        return self.state

class AuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "keepalive-dead-peer-audit.v1.json"), encoding="utf-8") as f:
            cls.doc = json.load(f)
    def test_three_gaps_with_owners(self):
        self.assertEqual(len(self.doc["gaps"]), 3)
        for g in self.doc["gaps"]:
            self.assertTrue(g["evidence"].strip() and g["fix"].strip() and g["owner"].strip())
    def test_dead_after_is_bounded_product(self):
        self.assertEqual(PeerMonitor(10, 3).dead_after_s, 30)
    def test_single_miss_degrades_not_down(self):
        m = PeerMonitor(10, 3)
        self.assertEqual(m.probe(False), "degraded")
        self.assertTrue(m.resources)
    def test_threshold_misses_declare_dead_and_release(self):
        m = PeerMonitor(10, 3)
        for _ in range(3):
            state = m.probe(False)
        self.assertEqual(state, "down")
        self.assertEqual(m.resources, set())
    def test_flap_damping_needs_consecutive_successes(self):
        m = PeerMonitor(10, 3)
        m.probe(False)
        self.assertEqual(m.probe(True), "degraded")   # one success not enough
        self.assertEqual(m.probe(True), "up")
    def test_success_resets_miss_sequence_via_recovery(self):
        m = PeerMonitor(10, 2)
        m.probe(False); m.probe(True); m.probe(True)
        self.assertEqual(m.state, "up")
        self.assertEqual(m.probe(False), "degraded")  # not instantly down

if __name__ == "__main__":
    unittest.main()
