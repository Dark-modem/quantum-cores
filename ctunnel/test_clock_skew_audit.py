#!/usr/bin/env python3
"""TW-CORE-151 (Core Developer): ctunnel clock-skew reference semantics.

Audited on fresh dev b438600c: clock/skew/monotonic/timestamp occur zero
times in ctunnel/MANIFEST.json (49 methods) and NOTICE.md, and
clock/skew/monotonic zero times in ctunnel/hardening/hardening.go.
Expiry (#95/#122) and replay (#119) semantics read an unspecified clock.

This file encodes the target semantics for the contract amendment:
  1. bounded skew: new sessions refuse fail-closed beyond a stated
     wall-clock skew bound, with a named cause; local skew never
     extends a credential or replay window;
  2. step immunity: duration deadlines run on monotonic time; a wall
     step revalidates absolute expiries once, terminates sessions the
     step expired, and a backward step never extends any lifetime;
  3. observability: offset, sync state and step count are exposed and
     health degrades when unsynced beyond the bound.
All samples are synthetic.
"""
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_SKEW_S = 120.0
STEP_THRESHOLD_S = 5.0


class Refused(Exception):
    def __init__(self, cause):
        super().__init__(cause)
        self.cause = cause


class ClockGuard:
    """Reference model, not live ctunnel."""

    def __init__(self, wall, monotonic):
        self.wall = wall
        self.monotonic = monotonic
        self.offset = 0.0          # local wall minus peer/server time
        self.step_total = 0
        self.last_cause = None
        self.sessions = {}         # sid -> absolute wall expiry

    def observe_offset(self, offset):
        self.offset = offset

    @property
    def sync_state(self):
        return "synced" if abs(self.offset) <= MAX_SKEW_S else "unsynced"

    def health(self):
        return {
            "status": "up" if self.sync_state == "synced" else "degraded",
            "clock_offset_seconds": self.offset,
            "clock_sync_state": self.sync_state,
            "clock_step_total": self.step_total,
        }

    def open_session(self, sid, ttl_s):
        if abs(self.offset) > MAX_SKEW_S:
            self.last_cause = "clock_skew_excessive"
            raise Refused("clock_skew_excessive")
        # Expiry is absolute wall time; skew never extends it.
        self.sessions[sid] = self.wall + ttl_s
        return sid

    def deadline(self, duration_s):
        """Duration deadlines are monotonic and step-immune."""
        return self.monotonic + duration_s

    def tick(self, wall, monotonic):
        expected_wall = self.wall + (monotonic - self.monotonic)
        step = wall - expected_wall
        self.wall, self.monotonic = wall, monotonic
        if abs(step) <= STEP_THRESHOLD_S:
            return []
        self.step_total += 1
        self.last_cause = "clock_step_detected"
        # Revalidate absolute expiries once. A backward step moves wall
        # earlier, so nothing newly expires and no lifetime is extended
        # beyond its issued expiry: expiry values are never rewritten.
        expired = [sid for sid, exp in self.sessions.items() if wall >= exp]
        for sid in expired:
            del self.sessions[sid]
        return expired


class ClockSkewAuditTest(unittest.TestCase):
    def test_audit_file_shape(self):
        with open(os.path.join(HERE, "clock-skew-audit.v1.json"),
                  encoding="utf-8") as fh:
            audit = json.load(fh)
        self.assertEqual(audit["task"], "TW-CORE-151")
        self.assertEqual(len(audit["gaps"]), 3)
        self.assertEqual(
            [g["severity"] for g in audit["gaps"]],
            ["high", "high", "medium"])
        for gap in audit["gaps"]:
            self.assertTrue(gap["evidence"] and gap["fix"] and gap["owner"])
        self.assertEqual(audit["evidence_counts"]["skew_in_manifest"], 0)

    def test_within_bound_opens(self):
        g = ClockGuard(wall=1000.0, monotonic=50.0)
        g.observe_offset(119.0)
        self.assertEqual(g.open_session("s1", 600), "s1")
        self.assertEqual(g.health()["status"], "up")

    def test_excessive_skew_refuses_fail_closed_both_directions(self):
        for offset in (121.0, -3600.0):
            g = ClockGuard(wall=1000.0, monotonic=50.0)
            g.observe_offset(offset)
            with self.assertRaises(Refused) as ctx:
                g.open_session("s1", 600)
            self.assertEqual(ctx.exception.cause, "clock_skew_excessive")
            self.assertEqual(g.sessions, {})
            self.assertEqual(g.health()["status"], "degraded")
            self.assertEqual(g.health()["clock_sync_state"], "unsynced")

    def test_skew_never_extends_expiry(self):
        g = ClockGuard(wall=1000.0, monotonic=50.0)
        g.observe_offset(100.0)
        g.open_session("s1", 600)
        self.assertEqual(g.sessions["s1"], 1600.0)

    def test_monotonic_deadline_step_immune(self):
        g = ClockGuard(wall=1000.0, monotonic=50.0)
        deadline = g.deadline(30.0)
        g.tick(wall=1000.0 + 3600.0, monotonic=55.0)  # +1h wall step
        self.assertEqual(deadline, 80.0)
        self.assertLess(g.monotonic, deadline)

    def test_forward_step_expires_sessions_once(self):
        g = ClockGuard(wall=1000.0, monotonic=50.0)
        g.open_session("short", 600)
        g.open_session("long", 7200)
        expired = g.tick(wall=1000.0 + 3600.0, monotonic=55.0)
        self.assertEqual(expired, ["short"])
        self.assertIn("long", g.sessions)
        self.assertEqual(g.step_total, 1)
        self.assertEqual(g.last_cause, "clock_step_detected")

    def test_backward_step_never_extends_lifetime(self):
        g = ClockGuard(wall=1000.0, monotonic=50.0)
        g.open_session("s1", 600)
        expired = g.tick(wall=1000.0 - 3600.0, monotonic=55.0)
        self.assertEqual(expired, [])
        # Expiry value unchanged: lifetime ends at issued wall expiry,
        # it is not pushed out by the backward step.
        self.assertEqual(g.sessions["s1"], 1600.0)
        self.assertEqual(g.step_total, 1)

    def test_small_drift_is_not_a_step(self):
        g = ClockGuard(wall=1000.0, monotonic=50.0)
        g.open_session("s1", 600)
        self.assertEqual(g.tick(wall=1012.0, monotonic=60.0), [])
        self.assertEqual(g.step_total, 0)

    def test_health_exposes_offset_and_steps(self):
        g = ClockGuard(wall=1000.0, monotonic=50.0)
        g.observe_offset(-42.0)
        g.tick(wall=4600.0, monotonic=55.0)
        h = g.health()
        self.assertEqual(h["clock_offset_seconds"], -42.0)
        self.assertEqual(h["clock_step_total"], 1)
        self.assertEqual(h["clock_sync_state"], "synced")


if __name__ == "__main__":
    unittest.main()
