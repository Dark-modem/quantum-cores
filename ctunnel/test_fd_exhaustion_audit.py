"""Reference model for the TW-CORE-117 ctunnel fd-exhaustion audit.

Pins the contract to decide, without inventing upstream behaviour:
NOFILE sized against connection load with a control reserve, admission
only above the reserve watermark, capped EMFILE backoff (never a busy
loop), graceful accept-and-reject, existing work never shed for new
arrivals, and low-watermark resume hysteresis.
"""
import json
import os
import unittest

PATH = os.environ.get(
    "AUDIT", os.path.join(os.path.dirname(__file__), "fd-exhaustion-audit.v1.json")
)


def required_nofile(max_conn, fds_per_conn, reserve):
    if max_conn <= 0 or fds_per_conn <= 0 or reserve <= 0:
        raise ValueError("fd budget inputs must be explicit and positive")
    return reserve + max_conn * fds_per_conn


def validate_nofile(nofile, max_conn, fds_per_conn, reserve):
    need = required_nofile(max_conn, fds_per_conn, reserve)
    if nofile < need:
        raise ValueError(f"NOFILE {nofile} undersized: need >= {need}")
    return need


def admit_new(free_fds, reserve, fds_per_conn):
    """Admit only if the new connection leaves the reserve intact."""
    if reserve <= 0 or fds_per_conn <= 0 or free_fds < 0:
        raise ValueError("reserve/fds-per-conn must be explicit and positive")
    return free_fds - fds_per_conn >= reserve


def rejection(free_fds, reserve, fds_per_conn, error=None):
    """Controlled rejection record, or None when admitted.

    EMFILE (process limit) and ENFILE (system limit) stay distinct:
    different owners, different remedies.
    """
    if error in ("EMFILE", "ENFILE"):
        return {"action": "accept_and_reject", "reason": error.lower(),
                "retryable": True, "existing_preserved": True}
    if error is not None:
        raise ValueError("unknown accept error")
    if admit_new(free_fds, reserve, fds_per_conn):
        return None
    return {"action": "accept_and_reject", "reason": "fd_reserve_watermark",
            "retryable": True, "existing_preserved": True}


def emfile_backoff_ms(consecutive_emfile, base_ms=50, cap_ms=5000):
    """Capped exponential backoff: never an immediate-retry busy loop."""
    if consecutive_emfile < 0 or base_ms <= 0 or cap_ms < base_ms:
        raise ValueError("backoff inputs must be explicit")
    return min(cap_ms, base_ms * (2 ** consecutive_emfile))


def classify_usage(used, nofile, warn_fraction=0.8):
    if nofile <= 0 or used < 0 or not (0 < warn_fraction < 1):
        raise ValueError("usage inputs must be explicit")
    if used >= nofile:
        return "exhausted"
    if used >= nofile * warn_fraction:
        return "warn"
    return "ok"


def admission_resumes(free_fds, reserve, low_watermark_free):
    """Hysteresis: resume only once free fds clear the low watermark,
    which must sit above the bare reserve so admission does not flap."""
    if low_watermark_free <= reserve:
        raise ValueError("low watermark must exceed reserve")
    return free_fds >= low_watermark_free


class FdExhaustionAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(PATH) as f:
            cls.doc = json.load(f)

    def test_audit_records_no_policy_and_three_gaps(self):
        self.assertEqual(self.doc["task"], "TW-CORE-117")
        self.assertIs(self.doc["fd_exhaustion_policy_in_current_scope"], False)
        self.assertEqual([g["id"] for g in self.doc["gaps"]], ["G1", "G2", "G3"])
        self.assertEqual([g["severity"] for g in self.doc["gaps"]],
                         ["high", "high", "medium"])
        for g in self.doc["gaps"]:
            self.assertTrue(g["evidence"]); self.assertTrue(g["fix"])
        self.assertGreaterEqual(len(self.doc["not_executed"]), 3)

    def test_nofile_sized_against_load_with_reserve(self):
        self.assertEqual(required_nofile(100, 3, 64), 364)
        self.assertEqual(validate_nofile(1024, 100, 3, 64), 364)
        with self.assertRaises(ValueError):
            validate_nofile(256, 100, 3, 64)
        with self.assertRaises(ValueError):
            required_nofile(100, 3, 0)  # reserve is not optional

    def test_admission_preserves_reserve(self):
        self.assertTrue(admit_new(100, 64, 3))
        self.assertTrue(admit_new(67, 64, 3))
        self.assertFalse(admit_new(66, 64, 3))
        self.assertFalse(admit_new(10, 64, 3))

    def test_controlled_rejection_is_auditable_and_preserves_existing(self):
        self.assertIsNone(rejection(100, 64, 3))
        r = rejection(66, 64, 3)
        self.assertEqual(r["action"], "accept_and_reject")
        self.assertEqual(r["reason"], "fd_reserve_watermark")
        self.assertTrue(r["existing_preserved"])
        self.assertEqual(rejection(1000, 64, 3, "EMFILE")["reason"], "emfile")
        self.assertEqual(rejection(1000, 64, 3, "ENFILE")["reason"], "enfile")
        with self.assertRaises(ValueError):
            rejection(1000, 64, 3, "EACCES")

    def test_emfile_backoff_never_busy_loops(self):
        self.assertEqual(emfile_backoff_ms(0), 50)
        self.assertEqual(emfile_backoff_ms(1), 100)
        self.assertGreater(emfile_backoff_ms(3), emfile_backoff_ms(2))
        self.assertEqual(emfile_backoff_ms(30), 5000)  # capped

    def test_usage_classification_and_resume_hysteresis(self):
        self.assertEqual(classify_usage(10, 1024), "ok")
        self.assertEqual(classify_usage(900, 1024), "warn")
        self.assertEqual(classify_usage(1024, 1024), "exhausted")
        self.assertFalse(admission_resumes(70, 64, 128))
        self.assertTrue(admission_resumes(128, 64, 128))
        with self.assertRaises(ValueError):
            admission_resumes(200, 64, 64)  # watermark must exceed reserve


if __name__ == "__main__":
    unittest.main()
