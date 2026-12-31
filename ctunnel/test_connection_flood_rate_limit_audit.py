"""TW-CORE-98 Core Developer: ctunnel connection-flood / rate-limit reference model.

Models the admission contract proposed in
connection-flood-rate-limit-audit.v1.json: global + per-source token
buckets, a separate half-open cap with handshake-deadline reaping,
per-source fairness, and established-session protection under flood.
Stdlib only; run: python3 ctunnel/test_connection_flood_rate_limit_audit.py -v
"""
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class Bucket:
    def __init__(self, rate, burst):
        self.rate, self.burst, self.tokens, self.last = rate, burst, float(burst), 0.0

    def take(self, now):
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True, 0
        return False, int(((1.0 - self.tokens) / self.rate) * 1000) + 1


class Admission:
    def __init__(self, cfg):
        self.cfg = cfg
        self.global_bucket = Bucket(cfg["global_new_per_sec"], cfg["global_burst"])
        self.source_buckets = {}
        self.half_open = {}   # conn_id -> (source, deadline)
        self.established = set()
        self.counters = {"admitted": 0, "rate_limited_global": 0,
                         "rate_limited_source": 0, "half_open_full": 0,
                         "half_open_expired": 0}

    def _reap(self, now):
        stale = [c for c, (_, dl) in self.half_open.items() if now >= dl]
        for c in stale:
            del self.half_open[c]
            self.counters["half_open_expired"] += 1
        return len(stale)

    def attempt(self, conn_id, source, now):
        """Return (admitted, cause, retry_after_ms). Rejection allocates nothing."""
        self._reap(now)
        per_source = sum(1 for s, _ in self.half_open.values() if s == source)
        if len(self.half_open) >= self.cfg["max_half_open"] or \
                per_source >= self.cfg["per_source_max_half_open"]:
            self.counters["half_open_full"] += 1
            return False, "rate_limited", 1000
        bucket = self.source_buckets.setdefault(
            source, Bucket(self.cfg["per_source_new_per_sec"], self.cfg["per_source_burst"]))
        ok, retry = bucket.take(now)
        if not ok:
            self.counters["rate_limited_source"] += 1
            return False, "rate_limited", retry
        ok, retry = self.global_bucket.take(now)
        if not ok:
            self.counters["rate_limited_global"] += 1
            return False, "rate_limited", retry
        self.half_open[conn_id] = (source, now + self.cfg["handshake_deadline_s"])
        self.counters["admitted"] += 1
        return True, None, 0

    def complete_handshake(self, conn_id):
        self.half_open.pop(conn_id, None)
        self.established.add(conn_id)


def load_cfg():
    with open(os.path.join(HERE, "connection-flood-rate-limit-audit.v1.json")) as f:
        return json.load(f)["reference_model"]["defaults_proposed"]


class FloodAuditTest(unittest.TestCase):
    def setUp(self):
        self.cfg = load_cfg()
        self.adm = Admission(self.cfg)

    def test_audit_file_has_three_gaps(self):
        with open(os.path.join(HERE, "connection-flood-rate-limit-audit.v1.json")) as f:
            audit = json.load(f)
        self.assertEqual([g["id"] for g in audit["gaps"]], ["CF-1", "CF-2", "CF-3"])
        self.assertEqual(audit["base"]["branch"], "dev")

    def test_global_rate_limit_bounds_flood(self):
        admitted = sum(self.adm.attempt(f"c{i}", f"s{i}", 0.0)[0] for i in range(500))
        self.assertLessEqual(admitted, self.cfg["global_burst"])
        self.assertGreater(self.adm.counters["rate_limited_global"] +
                           self.adm.counters["rate_limited_source"], 0)

    def test_per_source_fairness_other_source_still_admitted(self):
        for i in range(200):
            self.adm.attempt(f"flood{i}", "attacker", 0.0)
        ok, cause, _ = self.adm.attempt("legit", "legit-peer", 0.0)
        self.assertTrue(ok, cause)

    def test_half_open_cap_separate_and_rejection_allocates_nothing(self):
        cfg = dict(self.cfg, max_half_open=3, per_source_max_half_open=3,
                   global_burst=1000, per_source_burst=1000)
        adm = Admission(cfg)
        for i in range(3):
            self.assertTrue(adm.attempt(f"c{i}", "s", 0.0)[0])
        ok, cause, retry = adm.attempt("c3", "s", 0.0)
        self.assertFalse(ok)
        self.assertEqual(cause, "rate_limited")
        self.assertGreater(retry, 0)
        self.assertNotIn("c3", adm.half_open)

    def test_half_open_deadline_reaps_slow_handshake(self):
        cfg = dict(self.cfg, max_half_open=1, per_source_max_half_open=1)
        adm = Admission(cfg)
        self.assertTrue(adm.attempt("slow", "s", 0.0)[0])
        self.assertFalse(adm.attempt("next", "s", 1.0)[0])
        # after handshake deadline the stale slot is reaped and reused
        self.assertTrue(adm.attempt("next", "s", self.cfg["handshake_deadline_s"] + 1)[0])
        self.assertEqual(adm.counters["half_open_expired"], 1)

    def test_established_sessions_survive_flood(self):
        self.assertTrue(self.adm.attempt("real", "peer", 0.0)[0])
        self.adm.complete_handshake("real")
        for i in range(1000):
            self.adm.attempt(f"f{i}", f"src{i % 7}", 0.0)
        self.assertIn("real", self.adm.established)

    def test_bucket_refills_over_time(self):
        cfg = dict(self.cfg, global_new_per_sec=10, global_burst=1,
                   per_source_new_per_sec=10, per_source_burst=1)
        adm = Admission(cfg)
        self.assertTrue(adm.attempt("a", "s", 0.0)[0])
        adm.complete_handshake("a")
        self.assertFalse(adm.attempt("b", "s", 0.0)[0])
        self.assertTrue(adm.attempt("b", "s", 1.0)[0])


if __name__ == "__main__":
    unittest.main()
