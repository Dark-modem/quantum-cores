"""TW-CORE-127 reference model: ctunnel background-job queue under saturation.

Local audit reference only; no live ctunnel binary is run. The model encodes
the contract missing on dev: a bounded non-blocking queue with reserved
headroom, priority classes with aging, coalescing, deadlines, session
generations, bounded retry with backoff, and saturation metrics.
Run: python3 ctunnel/test_background_queue_priority_audit.py
"""
import json
import pathlib
import unittest

AUDIT = pathlib.Path(__file__).with_name("background-queue-priority-audit.v1.json")
CLASSES = {"low": 0, "normal": 1, "high": 2, "critical": 3}
DEFERRABLE = {"low", "normal"}


class Job:
    _seq = 0

    def __init__(self, name, cls, now, deadline=None, dedup_key=None,
                 generation=0, max_attempts=3):
        Job._seq += 1
        self.seq = Job._seq
        self.name, self.cls, self.enqueued_at = name, cls, now
        self.deadline = deadline
        self.dedup_key = dedup_key
        self.generation = generation
        self.max_attempts = max_attempts
        self.attempts = 0
        self.ready_at = now


class BackgroundQueue:
    def __init__(self, capacity=8, reserved=2, aging_interval=10.0,
                 saturation_ratio=0.75):
        self.capacity, self.reserved = capacity, reserved
        self.aging_interval = aging_interval
        self.saturation_ratio = saturation_ratio
        self.jobs = []
        self.generation = 0
        self.counters = {k: {} for k in
                         ("dropped", "coalesced", "expired", "evicted",
                          "exhausted", "late_critical")}

    def _count(self, kind, cls):
        self.counters[kind][cls] = self.counters[kind].get(cls, 0) + 1

    def enqueue(self, job, now):
        """Never blocks, never exceeds capacity.
        Returns 'accepted' | 'coalesced' | 'dropped' | 'saturated'."""
        if job.dedup_key is not None:
            for old in list(self.jobs):
                if old.dedup_key == job.dedup_key:
                    self.jobs.remove(old)
                    self._count("coalesced", old.cls)
                    self.jobs.append(job)
                    return "coalesced"
        usable = self.capacity if CLASSES[job.cls] >= CLASSES["high"] \
            else self.capacity - self.reserved
        if len(self.jobs) < usable:
            self.jobs.append(job)
            return "accepted"
        if job.cls == "critical":
            deferrable = [j for j in self.jobs if j.cls in DEFERRABLE]
            if deferrable:
                victim = min(deferrable,
                             key=lambda j: (CLASSES[j.cls], -j.seq))
                self.jobs.remove(victim)
                self._count("evicted", victim.cls)
                self.jobs.append(job)
                return "accepted"
            return "saturated"  # explicit signal, never silent drop/block
        self._count("dropped", job.cls)
        return "dropped"

    def _effective(self, job, now):
        base = CLASSES[job.cls]
        if job.cls == "critical":
            return base
        promotions = int(max(0.0, now - job.enqueued_at)
                         // self.aging_interval)
        return min(CLASSES["high"], base + promotions)

    def dequeue(self, now):
        """Next runnable job, or None. Expired deferrable jobs are dropped."""
        while True:
            ready = [j for j in self.jobs if j.ready_at <= now]
            if not ready:
                return None
            job = max(ready, key=lambda j: (self._effective(j, now),
                                            -j.seq))
            self.jobs.remove(job)
            if job.deadline is not None and now > job.deadline:
                if job.cls in DEFERRABLE:
                    self._count("expired", job.cls)
                    continue
                if job.cls == "critical":
                    self._count("late_critical", job.cls)
            return job

    def teardown(self, now):
        """Bump generation, discard stale work, keep/enqueue teardown itself."""
        self.generation += 1
        kept = []
        for job in self.jobs:
            if job.cls == "critical" and job.name == "teardown":
                kept.append(job)
            else:
                self._count("dropped", job.cls)
        self.jobs = kept
        return self.enqueue(Job("teardown", "critical", now,
                                generation=self.generation), now)

    def fail(self, job, now, base_backoff=1.0, cap=30.0):
        """Bounded retry with backoff; returns retry delay or 'exhausted'."""
        job.attempts += 1
        if job.attempts >= job.max_attempts:
            self._count("exhausted", job.cls)
            return "exhausted"
        delay = min(cap, base_backoff * 2 ** (job.attempts - 1))
        job.ready_at = now + delay
        job.enqueued_at = now
        self.jobs.append(job)
        return delay

    def metrics(self, now):
        return {
            "depth": len(self.jobs),
            "capacity": self.capacity,
            "saturated": len(self.jobs) >= self.capacity
            * self.saturation_ratio,
            "oldest_age": max((now - j.enqueued_at for j in self.jobs),
                              default=0.0),
            "counters": {k: dict(v) for k, v in self.counters.items()},
        }


class TestBackgroundQueue(unittest.TestCase):
    def test_audit_shape(self):
        audit = json.loads(AUDIT.read_text())
        self.assertEqual(audit["task"], "TW-CORE-127")
        self.assertEqual([g["id"] for g in audit["gaps"]],
                         ["G1", "G2", "G3"])
        self.assertTrue(audit["tests_not_run"])

    def test_low_saturation_cannot_lock_out_critical_or_high(self):
        q = BackgroundQueue(capacity=4, reserved=2)
        results = [q.enqueue(Job(f"flush{i}", "low", 0), 0)
                   for i in range(4)]
        self.assertEqual(results, ["accepted", "accepted",
                                   "dropped", "dropped"])
        self.assertEqual(q.enqueue(Job("health", "high", 0), 0),
                         "accepted")
        self.assertEqual(q.enqueue(Job("teardown", "critical", 0), 0),
                         "accepted")
        self.assertLessEqual(len(q.jobs), 4)
        self.assertEqual(q.dequeue(0).name, "teardown")

    def test_critical_evicts_deferrable_and_never_silently_drops(self):
        q = BackgroundQueue(capacity=2, reserved=0)
        q.enqueue(Job("metrics", "low", 0), 0)
        q.enqueue(Job("refresh", "normal", 0), 0)
        self.assertEqual(q.enqueue(Job("teardown", "critical", 0), 0),
                         "accepted")
        self.assertEqual(q.counters["evicted"], {"low": 1})
        q2 = BackgroundQueue(capacity=1, reserved=0)
        q2.enqueue(Job("teardown", "critical", 0), 0)
        self.assertEqual(q2.enqueue(Job("cleanup", "critical", 0), 0),
                         "saturated")
        self.assertEqual(len(q2.jobs), 1)

    def test_priority_order_and_aging_prevents_starvation(self):
        q = BackgroundQueue(capacity=8, aging_interval=10.0)
        q.enqueue(Job("log-flush", "low", 0), 0)
        q.enqueue(Job("health", "high", 0), 0)
        self.assertEqual(q.dequeue(0).name, "health")
        # After two aging intervals the low job is promoted to high and
        # beats a fresh normal job, but never a critical one.
        q.enqueue(Job("refresh", "normal", 25), 25)
        q.enqueue(Job("teardown", "critical", 25), 25)
        self.assertEqual(q.dequeue(25).name, "teardown")
        self.assertEqual(q.dequeue(25).name, "log-flush")
        self.assertEqual(q.dequeue(25).name, "refresh")

    def test_coalescing_replaces_without_growing_depth(self):
        q = BackgroundQueue(capacity=4)
        q.enqueue(Job("health-1", "high", 0, dedup_key="health"), 0)
        result = q.enqueue(Job("health-2", "high", 1, dedup_key="health"), 1)
        self.assertEqual(result, "coalesced")
        self.assertEqual(len(q.jobs), 1)
        self.assertEqual(q.dequeue(1).name, "health-2")
        self.assertEqual(q.counters["coalesced"], {"high": 1})

    def test_expired_deferrable_dropped_late_critical_flagged(self):
        q = BackgroundQueue(capacity=4)
        q.enqueue(Job("metrics", "low", 0, deadline=5), 0)
        q.enqueue(Job("teardown", "critical", 0, deadline=5), 0)
        self.assertEqual(q.dequeue(10).name, "teardown")
        self.assertIsNone(q.dequeue(10))
        self.assertEqual(q.counters["expired"], {"low": 1})
        self.assertEqual(q.counters["late_critical"], {"critical": 1})

    def test_teardown_discards_stale_generation_work(self):
        q = BackgroundQueue(capacity=8)
        q.enqueue(Job("restart", "high", 0, generation=0), 0)
        q.enqueue(Job("metrics", "low", 0, generation=0), 0)
        self.assertEqual(q.teardown(1), "accepted")
        self.assertEqual([j.name for j in q.jobs], ["teardown"])
        self.assertEqual(q.dequeue(1).name, "teardown")
        self.assertIsNone(q.dequeue(1))

    def test_retry_backoff_bounded_not_immediate(self):
        q = BackgroundQueue(capacity=4)
        job = Job("refresh", "normal", 0, max_attempts=3)
        self.assertEqual(q.fail(job, 0), 1.0)
        self.assertIsNone(q.dequeue(0))       # not immediately runnable
        self.assertEqual(q.dequeue(1).name, "refresh")
        self.assertEqual(q.fail(job, 1), 2.0)
        self.assertEqual(q.dequeue(3).name, "refresh")
        self.assertEqual(q.fail(job, 3), "exhausted")
        self.assertEqual(q.counters["exhausted"], {"normal": 1})

    def test_metrics_expose_saturation_and_drops(self):
        q = BackgroundQueue(capacity=4, reserved=1)
        for i in range(5):
            q.enqueue(Job(f"flush{i}", "low", 0), 0)
        m = q.metrics(now=7)
        self.assertEqual(m["depth"], 3)
        self.assertTrue(m["saturated"])
        self.assertEqual(m["oldest_age"], 7)
        self.assertEqual(m["counters"]["dropped"], {"low": 2})


if __name__ == "__main__":
    unittest.main()
