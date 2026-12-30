"""TW-CORE-82 reference semantics: ctunnel memory-pressure audit.

Executable reference for the three gaps in memory-pressure-audit.v1.json:
a memory ceiling with an established/control reserve, allocation-failure
disposition (fail new work closed, clean partial construction, bounded
retry), and pressure hysteresis plus OOM-restart backoff/crash-loop cap.
This models the contract a future driver must satisfy; it is not runtime
code and touches no QA-gated head.
"""
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class MemoryBudget:
    """Ceiling + soft/hard thresholds + reserve for established/control."""

    def __init__(self, ceiling, soft, hard, reserve):
        if not (0 < soft < hard <= ceiling):
            raise ValueError("need 0 < soft < hard <= ceiling")
        if not (0 < reserve < ceiling):
            raise ValueError("need 0 < reserve < ceiling")
        if hard + reserve > ceiling and reserve > ceiling - soft:
            raise ValueError("reserve must fit inside the ceiling")
        self.ceiling, self.soft, self.hard, self.reserve = ceiling, soft, hard, reserve
        self.used = 0
        self.refused_new = 0
        self.refused_nonessential = 0

    def state(self):
        if self.used >= self.hard:
            return "critical"
        if self.used >= self.soft:
            return "pressure"
        return "normal"

    def alloc(self, size, kind):
        """kind: 'new' (new session), 'established', 'control', 'nonessential'."""
        if size <= 0:
            raise ValueError("size must be positive")
        st = self.state()
        if kind == "new" and st != "normal":
            self.refused_new += 1
            return False
        if kind == "nonessential" and st == "critical":
            self.refused_nonessential += 1
            return False
        limit = self.ceiling if kind in ("established", "control") else self.hard
        if self.used + size > limit:
            if kind == "new":
                self.refused_new += 1
            return False
        self.used += size
        return True

    def free(self, size):
        self.used = max(0, self.used - size)


class SessionBuilder:
    """Transactional construction: partial allocation is fully released."""

    def __init__(self, budget, fail_at=None):
        self.budget, self.fail_at = budget, fail_at
        self.blocks, self.alloc_failures, self.attempts = [], 0, 0

    def build(self, sizes, max_retries=2):
        for attempt in range(max_retries + 1):
            self.attempts += 1
            ok = True
            for i, size in enumerate(sizes):
                if self.fail_at is not None and i == self.fail_at:
                    ok = False
                    break
                if not self.budget.alloc(size, "new"):
                    ok = False
                    break
                self.blocks.append(size)
            if ok:
                return True
            self.alloc_failures += 1
            self.rollback()  # never leak a partially built session
            if attempt == max_retries:
                return False
        return False

    def rollback(self):
        for size in self.blocks:
            self.budget.free(size)
        self.blocks = []

    @staticmethod
    def backoff(attempt, base=0.1, cap=2.0):
        return min(cap, base * (2 ** attempt))


class PressureMonitor:
    """Hysteresis: enter at high, clear only at/below low."""

    def __init__(self, high, low):
        if not (0 <= low < high):
            raise ValueError("need 0 <= low < high")
        self.high, self.low, self.in_pressure = high, low, False
        self.transitions = 0

    def observe(self, used):
        if not self.in_pressure and used >= self.high:
            self.in_pressure, self.transitions = True, self.transitions + 1
        elif self.in_pressure and used <= self.low:
            self.in_pressure, self.transitions = False, self.transitions + 1
        return self.in_pressure


class OomRestartPolicy:
    """Bounded exponential backoff; crash-loop cap then escalate."""

    def __init__(self, max_restarts=3, base=1.0, cap=30.0):
        self.max_restarts, self.base, self.cap = max_restarts, base, cap
        self.restarts = 0

    def on_oom(self, ceiling_before, ceiling_after):
        if ceiling_after > ceiling_before:
            raise ValueError("ceiling must not silently grow on OOM restart")
        if self.restarts >= self.max_restarts:
            return ("escalate", None)
        delay = min(self.cap, self.base * (2 ** self.restarts))
        self.restarts += 1
        return ("restart", delay)


def budget():
    return MemoryBudget(ceiling=1000, soft=700, hard=900, reserve=100)


class CeilingReserveTests(unittest.TestCase):
    def test_invalid_ordering_rejected(self):
        for args in [(1000, 900, 700, 100), (1000, 700, 1100, 100),
                     (1000, 700, 900, 0), (1000, 0, 900, 100)]:
            with self.assertRaises(ValueError):
                MemoryBudget(*args)

    def test_normal_admits_new(self):
        b = budget()
        self.assertTrue(b.alloc(600, "new"))
        self.assertEqual(b.state(), "normal")

    def test_pressure_refuses_new_but_established_uses_reserve(self):
        b = budget()
        b.alloc(750, "established")
        self.assertEqual(b.state(), "pressure")
        self.assertFalse(b.alloc(10, "new"))
        self.assertEqual(b.refused_new, 1)
        self.assertTrue(b.alloc(200, "established"))  # into reserve, <= ceiling
        self.assertTrue(b.alloc(50, "control"))

    def test_critical_refuses_nonessential(self):
        b = budget()
        b.alloc(920, "established")
        self.assertEqual(b.state(), "critical")
        self.assertFalse(b.alloc(10, "nonessential"))
        self.assertEqual(b.refused_nonessential, 1)

    def test_ceiling_never_exceeded(self):
        b = budget()
        b.alloc(990, "established")
        self.assertFalse(b.alloc(20, "control"))
        self.assertLessEqual(b.used, b.ceiling)

    def test_established_never_evicted_for_new(self):
        b = budget()
        b.alloc(800, "established")
        before = b.used
        self.assertFalse(b.alloc(100, "new"))
        self.assertEqual(b.used, before)  # nothing freed to admit new work

    def test_recovery_after_free(self):
        b = budget()
        b.alloc(800, "established")
        b.free(300)
        self.assertEqual(b.state(), "normal")
        self.assertTrue(b.alloc(100, "new"))


class AllocFailureTests(unittest.TestCase):
    def test_partial_construction_fully_released(self):
        b = budget()
        s = SessionBuilder(b, fail_at=2)
        self.assertFalse(s.build([100, 100, 100], max_retries=0))
        self.assertEqual(b.used, 0)
        self.assertEqual(s.blocks, [])

    def test_failure_preserves_established(self):
        b = budget()
        b.alloc(400, "established")
        s = SessionBuilder(b, fail_at=1)
        self.assertFalse(s.build([100, 100], max_retries=0))
        self.assertEqual(b.used, 400)

    def test_retries_bounded_and_counted(self):
        b = budget()
        s = SessionBuilder(b, fail_at=0)
        self.assertFalse(s.build([100], max_retries=2))
        self.assertEqual(s.attempts, 3)
        self.assertEqual(s.alloc_failures, 3)

    def test_backoff_capped(self):
        self.assertEqual(SessionBuilder.backoff(0), 0.1)
        self.assertEqual(SessionBuilder.backoff(100), 2.0)

    def test_successful_build_keeps_blocks(self):
        b = budget()
        s = SessionBuilder(b)
        self.assertTrue(s.build([100, 200]))
        self.assertEqual(b.used, 300)


class PressureRecoveryTests(unittest.TestCase):
    def test_hysteresis_no_flap(self):
        m = PressureMonitor(high=700, low=500)
        self.assertTrue(m.observe(750))
        self.assertTrue(m.observe(650))   # above low: stays in pressure
        self.assertTrue(m.observe(699))
        self.assertFalse(m.observe(500))  # at low: clears
        self.assertEqual(m.transitions, 2)

    def test_invalid_watermarks_rejected(self):
        with self.assertRaises(ValueError):
            PressureMonitor(high=500, low=500)

    def test_oom_restart_backoff_then_escalate(self):
        p = OomRestartPolicy(max_restarts=3, base=1.0, cap=30.0)
        self.assertEqual(p.on_oom(1000, 1000), ("restart", 1.0))
        self.assertEqual(p.on_oom(1000, 900), ("restart", 2.0))
        self.assertEqual(p.on_oom(1000, 1000), ("restart", 4.0))
        self.assertEqual(p.on_oom(1000, 1000), ("escalate", None))

    def test_ceiling_growth_on_restart_rejected(self):
        p = OomRestartPolicy()
        with self.assertRaises(ValueError):
            p.on_oom(1000, 2000)


class AuditRecordTests(unittest.TestCase):
    def test_record_shape(self):
        with open(os.path.join(HERE, "memory-pressure-audit.v1.json")) as f:
            r = json.load(f)
        self.assertEqual(r["task"], "TW-CORE-82")
        self.assertEqual(r["base"], "dev")
        self.assertIsNone(r["proven_defect_in_quantum_code"])
        self.assertEqual(len(r["gaps"]), 3)
        for g in r["gaps"]:
            self.assertTrue(g["owner"] and g["reference_semantics"])
        self.assertTrue(r["not_executed"])


if __name__ == "__main__":
    unittest.main()
