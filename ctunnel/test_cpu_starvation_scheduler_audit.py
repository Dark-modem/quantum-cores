"""Reference model for the TW-CORE-115 ctunnel CPU-starvation /
scheduler-delay audit.

This does not change the upstream ctunnel binary and invents no runtime
capability. It pins the contract the audit asks the manager/contract
owner to decide: explicit CPU/lag budgets, monotonic absolute deadlines,
missed-tick coalescing, lag-aware dead-peer verdicts, control-first load
shedding, and a restart guard so local starvation is not read as peer
failure.
"""
import json
import os
import unittest

PATH = os.environ.get(
    "AUDIT",
    os.path.join(os.path.dirname(__file__), "cpu-starvation-scheduler-audit.v1.json"),
)


def classify_lag(lag_ms, tolerated_ms, starved_ms):
    """Health class from measured local scheduler lag."""
    if lag_ms < 0 or tolerated_ms <= 0 or starved_ms <= tolerated_ms:
        raise ValueError("lag budgets must be explicit and ordered")
    if lag_ms <= tolerated_ms:
        return "on_time"
    if lag_ms <= starved_ms:
        return "late_tolerated"
    return "starved_degraded"


def next_deadline(start_ms, interval_ms, now_ms):
    """Drift-free absolute schedule: start + n*interval, strictly after now.

    Missed ticks are coalesced: however many intervals were skipped while
    descheduled, the next firing is a single future deadline, never a
    burst of catch-up firings and never sleep(interval) drift.
    """
    if interval_ms <= 0:
        raise ValueError("interval must be explicit and positive")
    if now_ms < start_ms:
        return start_ms
    n = (now_ms - start_ms) // interval_ms + 1
    return start_ms + n * interval_ms


def peer_verdict(peer_silent_ms, dead_after_ms, local_lag_ms, lag_cap_ms):
    """Dead-peer verdict that discounts measured local scheduler lag.

    Local lateness extends the deadline by at most lag_cap_ms; silence
    explained by local starvation is 'local_starved', not 'peer_dead'.
    """
    if dead_after_ms <= 0 or lag_cap_ms < 0 or local_lag_ms < 0:
        raise ValueError("dead-peer and lag-cap budgets must be explicit")
    effective = dead_after_ms + min(local_lag_ms, lag_cap_ms)
    if peer_silent_ms < effective:
        return "alive_or_unproven"
    if local_lag_ms > lag_cap_ms and peer_silent_ms < dead_after_ms + local_lag_ms:
        return "local_starved"
    return "peer_dead"


def admit(queue_depth, queue_cap, kind):
    """Control-first bounded admission under CPU saturation.

    kind is 'control' (keepalive/health/signalling) or 'bulk' (data).
    Bulk is shed first at the cap; control is admitted up to the cap and
    shed only beyond it, so queues stay bounded either way.
    """
    if queue_cap <= 0 or queue_depth < 0:
        raise ValueError("queue cap must be explicit and positive")
    if kind not in ("control", "bulk"):
        raise ValueError("unknown work kind")
    if kind == "bulk":
        return queue_depth < queue_cap // 2
    return queue_depth < queue_cap


def restart_allowed(cause, consecutive_starvation_restarts, max_starvation_restarts):
    """A restart needs failure evidence, not local lag alone, and
    repeated starvation restarts stop instead of storming."""
    if max_starvation_restarts < 0 or consecutive_starvation_restarts < 0:
        raise ValueError("restart budget must be explicit")
    if cause == "local_scheduler_lag":
        return False  # local lag alone is never restart evidence
    if cause in ("process_exit", "peer_dead_confirmed"):
        return True
    raise ValueError("unknown restart cause")


class CpuStarvationSchedulerAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(PATH) as f:
            cls.doc = json.load(f)

    def test_audit_records_no_policy_and_three_gaps(self):
        self.assertEqual(self.doc["task"], "TW-CORE-115")
        self.assertIs(self.doc["cpu_starvation_policy_in_current_scope"], False)
        self.assertEqual([g["id"] for g in self.doc["gaps"]], ["G1", "G2", "G3"])
        self.assertEqual(
            [g["severity"] for g in self.doc["gaps"]], ["high", "high", "medium"]
        )
        for g in self.doc["gaps"]:
            self.assertTrue(g["evidence"])
            self.assertTrue(g["fix"])
        self.assertTrue(self.doc["heads"]["quantum_cores_dev"])
        self.assertGreaterEqual(len(self.doc["not_executed"]), 3)

    def test_lag_classification_requires_explicit_budgets(self):
        self.assertEqual(classify_lag(5, 50, 500), "on_time")
        self.assertEqual(classify_lag(200, 50, 500), "late_tolerated")
        self.assertEqual(classify_lag(5000, 50, 500), "starved_degraded")
        with self.assertRaises(ValueError):
            classify_lag(5, 0, 500)
        with self.assertRaises(ValueError):
            classify_lag(5, 500, 50)

    def test_schedule_is_absolute_and_missed_ticks_coalesce(self):
        # On-time: next tick one interval after start.
        self.assertEqual(next_deadline(0, 1000, 0), 1000)
        # Descheduled for 10.5 intervals: one future deadline, no burst,
        # and no drift (still on the start + n*interval grid).
        nxt = next_deadline(0, 1000, 10500)
        self.assertEqual(nxt, 11000)
        self.assertEqual(nxt % 1000, 0)
        with self.assertRaises(ValueError):
            next_deadline(0, 0, 0)

    def test_local_lag_does_not_convict_a_healthy_peer(self):
        # Silent 6s, dead-after 5s, but we ourselves were 4s late
        # (cap 2s): not proven dead.
        self.assertEqual(peer_verdict(6000, 5000, 4000, 2000), "alive_or_unproven")
        # Past deadline+capped lag, but still inside the full local lag:
        # starvation, not a peer verdict.
        self.assertEqual(peer_verdict(8000, 5000, 4000, 2000), "local_starved")
        # Silence beyond deadline + capped lag with small local lag: dead.
        self.assertEqual(peer_verdict(9000, 5000, 100, 2000), "peer_dead")
        # Within the plain deadline: alive/unproven.
        self.assertEqual(peer_verdict(4000, 5000, 0, 2000), "alive_or_unproven")

    def test_control_admitted_before_bulk_and_queues_bounded(self):
        self.assertTrue(admit(0, 100, "bulk"))
        self.assertFalse(admit(50, 100, "bulk"))  # bulk shed first
        self.assertTrue(admit(50, 100, "control"))
        self.assertTrue(admit(99, 100, "control"))
        self.assertFalse(admit(100, 100, "control"))  # still bounded
        with self.assertRaises(ValueError):
            admit(0, 0, "control")

    def test_restart_requires_evidence_not_local_lag(self):
        self.assertFalse(restart_allowed("local_scheduler_lag", 0, 3))
        self.assertFalse(restart_allowed("local_scheduler_lag", 5, 3))
        self.assertTrue(restart_allowed("process_exit", 0, 3))
        self.assertTrue(restart_allowed("peer_dead_confirmed", 0, 3))
        with self.assertRaises(ValueError):
            restart_allowed("unknown", 0, 3)

    def test_userspace_majority_is_the_cpu_sensitive_surface(self):
        joined = " ".join(
            s["finding"] for s in self.doc["scope_checked"]
        )
        self.assertIn("28 userspace", joined)
        self.assertIn("49 methods", joined)


if __name__ == "__main__":
    unittest.main()
