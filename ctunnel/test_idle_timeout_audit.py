"""TW-CORE-113 reference model: ctunnel idle-timeout audit.

No idle policy exists in current scope; this model locks the semantics a
future policy must have: data activity resets the clock, keepalive does
not, max lifetime caps even active connections, exemptions are explicit,
and every reap carries a reason.
"""
import json
import pathlib
import unittest

AUDIT = pathlib.Path(__file__).with_name("idle-timeout-audit.v1.json")


class Connection:
    def __init__(self, conn_id, created_at, idle_timeout, max_lifetime=None,
                 exempt=False):
        if idle_timeout is None or idle_timeout <= 0:
            raise ValueError("idle_timeout must be explicit and positive")
        self.id = conn_id
        self.created_at = created_at
        self.last_data_at = created_at
        self.idle_timeout = idle_timeout
        self.max_lifetime = max_lifetime
        self.exempt = exempt

    def data_activity(self, now):
        self.last_data_at = max(self.last_data_at, now)

    def control_activity(self, now):
        # Keepalive/control proves liveness (dead-peer), not use: it must
        # not reset the idle clock or idle reaping could never fire.
        pass

    def reap_reason(self, now):
        if self.max_lifetime is not None and now - self.created_at >= self.max_lifetime:
            return "max_lifetime"
        if self.exempt:
            return None
        if now - self.last_data_at >= self.idle_timeout:
            return "idle"
        return None


def reap(connections, now):
    """Return auditable reap decisions, oldest idle first."""
    decisions = []
    for c in connections:
        reason = c.reap_reason(now)
        if reason:
            decisions.append({"id": c.id, "reason": reason,
                              "idle_for": now - c.last_data_at})
    return sorted(decisions, key=lambda d: -d["idle_for"])


class IdleTimeoutAuditTest(unittest.TestCase):
    def test_audit_records_no_idle_policy_and_three_gaps(self):
        audit = json.loads(AUDIT.read_text())
        self.assertFalse(audit["idle_timeout_in_current_scope"])
        self.assertEqual([g["id"] for g in audit["gaps"]], ["G1", "G2", "G3"])
        self.assertTrue(audit["not_executed"])

    def test_idle_timeout_must_be_explicit(self):
        for bad in (None, 0, -5):
            with self.assertRaises(ValueError):
                Connection("a", 0, bad)

    def test_data_activity_resets_idle_clock(self):
        c = Connection("a", 0, idle_timeout=300)
        c.data_activity(250)
        self.assertIsNone(c.reap_reason(549))
        self.assertEqual(c.reap_reason(550), "idle")

    def test_keepalive_does_not_reset_idle_clock(self):
        c = Connection("a", 0, idle_timeout=300)
        for t in range(0, 1000, 30):
            c.control_activity(t)
        self.assertEqual(c.reap_reason(300), "idle")

    def test_max_lifetime_caps_even_active_and_exempt(self):
        c = Connection("a", 0, idle_timeout=300, max_lifetime=3600, exempt=True)
        c.data_activity(3599)
        self.assertIsNone(c.reap_reason(3599))
        self.assertEqual(c.reap_reason(3600), "max_lifetime")

    def test_exempt_connection_is_not_idle_reaped(self):
        c = Connection("a", 0, idle_timeout=300, exempt=True)
        self.assertIsNone(c.reap_reason(10 ** 6))

    def test_reap_decisions_are_auditable_and_ordered(self):
        conns = [Connection("new", 900, 300), Connection("old", 0, 300),
                 Connection("busy", 0, 300)]
        conns[2].data_activity(1199)
        decisions = reap(conns, now=1200)
        self.assertEqual([d["id"] for d in decisions], ["old", "new"])
        self.assertTrue(all(d["reason"] == "idle" for d in decisions))


if __name__ == "__main__":
    unittest.main()
