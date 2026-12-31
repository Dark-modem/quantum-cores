"""TW-CORE-143 Core Developer: reference model for ctunnel short-lived
connection churn behaviour. Audit model only; no upstream/binary code.

Semantics pinned by the audit (ctunnel/short-lived-churn-audit.v1.json):
- turnover (setup+teardown) is budgeted separately from concurrency;
- TIME_WAIT sockets are accounted in a bounded pool with expiry;
- sessions carry a generation; fast close-reopen bumps it, a tombstone
  retains the old generation briefly, stale-incarnation traffic is
  rejected instead of attaching to the new session;
- cleanup work sits in a bounded queue with backpressure and
  oldest-first reaping; churn/lifetime/backlog counters are exposed.
"""
import json
import pathlib
import unittest
from collections import deque


class ChurnGate:
    def __init__(self, max_concurrent, turnover_per_sec, time_wait_cap,
                 time_wait_ttl, tombstone_ttl, cleanup_cap):
        self.max_concurrent = max_concurrent
        self.turnover_per_sec = turnover_per_sec
        self.time_wait_cap = time_wait_cap
        self.time_wait_ttl = time_wait_ttl
        self.tombstone_ttl = tombstone_ttl
        self.cleanup_cap = cleanup_cap
        self.active = {}            # session_id -> {generation, opened_at}
        self.generations = {}       # session_id -> last generation issued
        self.tombstones = {}        # session_id -> (generation, expires_at)
        self.time_wait = deque()    # expiry times
        self.cleanup = deque()      # (session_id, generation) oldest first
        self._turnover = deque()    # event times within last second
        self.counters = {"opened": 0, "closed": 0, "rejected_concurrency": 0,
                         "rejected_turnover": 0, "rejected_time_wait": 0,
                         "rejected_cleanup_full": 0, "stale_rejected": 0,
                         "reaped": 0, "lifetime_total": 0.0}

    def _expire(self, now):
        while self.time_wait and self.time_wait[0] <= now:
            self.time_wait.popleft()
        for sid in [s for s, (_, exp) in self.tombstones.items() if exp <= now]:
            del self.tombstones[sid]
        while self._turnover and self._turnover[0] <= now - 1.0:
            self._turnover.popleft()

    def _turnover_ok(self, now):
        return len(self._turnover) < self.turnover_per_sec

    def open(self, session_id, now):
        self._expire(now)
        if session_id in self.active:
            return None  # id collision: never silently reuse a live id
        if len(self.active) >= self.max_concurrent:
            self.counters["rejected_concurrency"] += 1
            return None
        if not self._turnover_ok(now):
            self.counters["rejected_turnover"] += 1
            return None
        if len(self.time_wait) >= self.time_wait_cap:
            self.counters["rejected_time_wait"] += 1
            return None
        gen = self.generations.get(session_id, 0) + 1
        self.generations[session_id] = gen
        self.active[session_id] = {"generation": gen, "opened_at": now}
        self._turnover.append(now)
        self.counters["opened"] += 1
        return gen

    def close(self, session_id, now):
        self._expire(now)
        sess = self.active.get(session_id)
        if sess is None:
            return False
        if len(self.cleanup) >= self.cleanup_cap:
            # Backpressure: refuse to pretend the close completed while
            # teardown cannot be queued; caller retries after reaping.
            self.counters["rejected_cleanup_full"] += 1
            return False
        del self.active[session_id]
        self.counters["closed"] += 1
        self.counters["lifetime_total"] += now - sess["opened_at"]
        self._turnover.append(now)
        self.time_wait.append(now + self.time_wait_ttl)
        self.tombstones[session_id] = (sess["generation"],
                                       now + self.tombstone_ttl)
        self.cleanup.append((session_id, sess["generation"]))
        return True

    def accept_packet(self, session_id, generation, now):
        self._expire(now)
        sess = self.active.get(session_id)
        if sess is None or sess["generation"] != generation:
            self.counters["stale_rejected"] += 1
            return False
        return True

    def reap(self, max_items):
        done = 0
        while self.cleanup and done < max_items:
            self.cleanup.popleft()
            done += 1
        self.counters["reaped"] += done
        return done

    def metrics(self, now):
        self._expire(now)
        closed = self.counters["closed"]
        return {
            "active": len(self.active),
            "time_wait": len(self.time_wait),
            "cleanup_backlog": len(self.cleanup),
            "turnover_last_sec": len(self._turnover),
            "mean_lifetime": (self.counters["lifetime_total"] / closed
                              if closed else 0.0),
        }


def gate(**kw):
    base = dict(max_concurrent=4, turnover_per_sec=6, time_wait_cap=3,
                time_wait_ttl=30.0, tombstone_ttl=10.0, cleanup_cap=2)
    base.update(kw)
    return ChurnGate(**base)


class ChurnAuditTests(unittest.TestCase):
    def test_audit_shape(self):
        p = pathlib.Path(__file__).with_name("short-lived-churn-audit.v1.json")
        d = json.loads(p.read_text())
        self.assertEqual(d["task"], "TW-CORE-143")
        self.assertEqual([g["id"] for g in d["gaps"]],
                         ["CHURN-1", "CHURN-2", "CHURN-3"])
        self.assertEqual(d["evidence"]["methods"], 49)
        self.assertEqual(d["evidence"]["needs_port_true"], 31)

    def test_concurrency_cap_separate_from_turnover(self):
        g = gate()
        for i in range(4):
            self.assertIsNotNone(g.open(f"s{i}", now=0.0))
        self.assertIsNone(g.open("s4", now=0.0))
        self.assertEqual(g.counters["rejected_concurrency"], 1)

    def test_turnover_budget_blocks_rapid_cycling_under_concurrency_cap(self):
        g = gate(max_concurrent=100, turnover_per_sec=4,
                 time_wait_cap=100, cleanup_cap=100)
        # open+close = 2 turnover events each; third cycle exceeds 4/s
        for i in range(2):
            self.assertIsNotNone(g.open(f"s{i}", now=0.0))
            self.assertTrue(g.close(f"s{i}", now=0.0))
        self.assertIsNone(g.open("s2", now=0.0))
        self.assertEqual(g.counters["rejected_turnover"], 1)
        # budget refills after the window
        self.assertIsNotNone(g.open("s2", now=1.1))

    def test_time_wait_pool_bounds_new_setups_and_expires(self):
        g = gate(max_concurrent=100, turnover_per_sec=1000,
                 time_wait_cap=2, cleanup_cap=100)
        for i in range(2):
            g.open(f"s{i}", now=0.0)
            g.close(f"s{i}", now=0.0)
        self.assertIsNone(g.open("s2", now=1.0))
        self.assertEqual(g.counters["rejected_time_wait"], 1)
        self.assertIsNotNone(g.open("s2", now=31.0))  # TIME_WAIT expired

    def test_fast_close_reopen_bumps_generation(self):
        g = gate()
        gen1 = g.open("s", now=0.0)
        g.close("s", now=0.1)
        gen2 = g.open("s", now=0.2)
        self.assertEqual(gen2, gen1 + 1)

    def test_stale_incarnation_packet_rejected(self):
        g = gate()
        gen1 = g.open("s", now=0.0)
        g.close("s", now=0.1)
        gen2 = g.open("s", now=0.2)
        self.assertFalse(g.accept_packet("s", gen1, now=0.3))
        self.assertTrue(g.accept_packet("s", gen2, now=0.3))
        self.assertEqual(g.counters["stale_rejected"], 1)

    def test_packet_for_closed_session_rejected(self):
        g = gate()
        gen = g.open("s", now=0.0)
        g.close("s", now=0.1)
        self.assertFalse(g.accept_packet("s", gen, now=0.2))

    def test_live_id_collision_never_reused(self):
        g = gate()
        self.assertIsNotNone(g.open("s", now=0.0))
        self.assertIsNone(g.open("s", now=0.0))
        self.assertEqual(g.metrics(0.0)["active"], 1)

    def test_cleanup_queue_bounded_with_backpressure(self):
        g = gate(max_concurrent=100, turnover_per_sec=1000,
                 time_wait_cap=100, cleanup_cap=1)
        g.open("a", now=0.0); g.open("b", now=0.0)
        self.assertTrue(g.close("a", now=0.1))
        self.assertFalse(g.close("b", now=0.1))  # backlog full: no fake close
        self.assertEqual(g.counters["rejected_cleanup_full"], 1)
        self.assertEqual(g.reap(1), 1)
        self.assertTrue(g.close("b", now=0.2))

    def test_reap_oldest_first_and_bounded(self):
        g = gate(max_concurrent=100, turnover_per_sec=1000,
                 time_wait_cap=100, cleanup_cap=10)
        for i in range(3):
            g.open(f"s{i}", now=0.0)
            g.close(f"s{i}", now=0.1)
        self.assertEqual(g.reap(2), 2)
        self.assertEqual(g.metrics(0.2)["cleanup_backlog"], 1)
        self.assertEqual(g.counters["reaped"], 2)

    def test_tombstone_expires(self):
        g = gate()
        g.open("s", now=0.0)
        g.close("s", now=0.0)
        self.assertIn("s", g.tombstones)
        g.metrics(now=11.0)
        self.assertNotIn("s", g.tombstones)

    def test_metrics_expose_churn_and_lifetime(self):
        g = gate(max_concurrent=100, turnover_per_sec=1000,
                 time_wait_cap=100, cleanup_cap=100)
        g.open("a", now=0.0)
        g.close("a", now=2.0)
        g.open("b", now=2.0)
        m = g.metrics(now=2.0)
        self.assertEqual(m["active"], 1)
        self.assertEqual(m["time_wait"], 1)
        self.assertEqual(m["cleanup_backlog"], 1)
        self.assertEqual(m["mean_lifetime"], 2.0)

    def test_close_unknown_session_is_noop(self):
        g = gate()
        self.assertFalse(g.close("nope", now=0.0))
        self.assertEqual(g.counters["closed"], 0)


if __name__ == "__main__":
    unittest.main()
