#!/usr/bin/env python3
"""TW-CORE-102 reference model: graceful shutdown drain semantics.
Stdlib only. Models the contract the audit requires, not live ctunnel."""
import json, os, unittest
HERE = os.path.dirname(os.path.abspath(__file__))

class GracefulShutdown:
    def __init__(self, active, drain_timeout_s):
        assert active >= 0 and 0 < drain_timeout_s <= 300
        self.active = set(range(active))
        self.drain_timeout_s = drain_timeout_s
        self.state = "running"          # running -> draining -> installed
        self.refused = self.drained = 0
        self.forced = {}                # conn -> reason
    def accept(self):
        if self.state != "running":
            self.refused += 1
            return False                # refused with cause: draining
        self.active.add(max(self.active, default=-1) + 1)
        return True
    def begin_drain(self):
        if self.state == "running":
            self.state = "draining"     # atomically stops accepting
        return self.state
    def finish(self, conn):
        if conn in self.active:
            self.active.discard(conn); self.drained += 1
        if self.state == "draining" and not self.active:
            self.state = "installed"
    def expire_deadline(self):
        # deadline reached: force-close remainder with a clear reason
        for conn in list(self.active):
            self.forced[conn] = "drain_timeout"
        self.active.clear()
        if self.state == "draining":
            self.state = "installed"
    def stop(self, force=False):
        """First stop drains; second/forced stop escalates exactly once."""
        if self.state == "installed":
            return "noop"               # idempotent after completion
        if self.state == "running" and not force:
            self.begin_drain()
            if not self.active:
                self.state = "installed"
            return "draining"
        for conn in list(self.active):  # forced escalation
            self.forced[conn] = "forced_stop"
        self.active.clear(); self.state = "installed"
        return "forced"
    def report(self):
        return {"state": self.state, "refused": self.refused,
                "drained": self.drained, "forced": len(self.forced),
                "forced_reasons": sorted(set(self.forced.values()))}

class AuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "graceful-shutdown-drain-audit.v1.json"), encoding="utf-8") as f:
            cls.doc = json.load(f)
    def test_three_gaps_with_owners(self):
        self.assertEqual(len(self.doc["gaps"]), 3)
        for g in self.doc["gaps"]:
            self.assertTrue(g["evidence"].strip() and g["fix"].strip() and g["owner"].strip())
    def test_draining_refuses_new_connections(self):
        s = GracefulShutdown(active=2, drain_timeout_s=30)
        self.assertEqual(s.stop(), "draining")
        self.assertFalse(s.accept()); self.assertEqual(s.refused, 1)
    def test_active_drain_within_deadline_is_clean(self):
        s = GracefulShutdown(active=2, drain_timeout_s=30); s.stop()
        s.finish(0); s.finish(1)
        self.assertEqual(s.report(), {"state": "installed", "refused": 0,
                                      "drained": 2, "forced": 0, "forced_reasons": []})
    def test_deadline_force_closes_remainder_with_reason(self):
        s = GracefulShutdown(active=3, drain_timeout_s=10); s.stop(); s.finish(0)
        s.expire_deadline()
        r = s.report()
        self.assertEqual((r["drained"], r["forced"], r["forced_reasons"]),
                         (1, 2, ["drain_timeout"]))
        self.assertEqual(r["state"], "installed")
    def test_second_stop_escalates_to_forced(self):
        s = GracefulShutdown(active=2, drain_timeout_s=30)
        self.assertEqual(s.stop(), "draining")
        self.assertEqual(s.stop(), "forced")
        self.assertEqual(s.report()["forced_reasons"], ["forced_stop"])
    def test_stop_after_installed_is_idempotent_noop(self):
        s = GracefulShutdown(active=0, drain_timeout_s=30)
        s.stop(); self.assertEqual(s.state, "installed")
        self.assertEqual(s.stop(), "noop"); self.assertEqual(s.report()["forced"], 0)
    def test_drain_timeout_must_be_bounded(self):
        with self.assertRaises(AssertionError):
            GracefulShutdown(active=1, drain_timeout_s=0)

if __name__ == "__main__":
    unittest.main()
