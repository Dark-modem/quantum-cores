"""TW-CORE-129 Core Developer: reference model for ctunnel reconnect
backoff / jitter / anti-synchronisation contracts (audit G1-G3).
Executable evidence only; not wired into the ctunnel binary."""
import random
import unittest


class BackoffPolicy:
    """G1+G2: capped exponential schedule, full jitter, stable reset,
    fatal stop, Retry-After floor. RNG injectable for determinism."""

    def __init__(self, initial=1.0, multiplier=2.0, cap=60.0,
                 max_attempts=10, max_elapsed=600.0, stable_period=30.0,
                 fatal_classes=("auth", "config"), rng=None):
        self.initial, self.multiplier, self.cap = initial, multiplier, cap
        self.max_attempts, self.max_elapsed = max_attempts, max_elapsed
        self.stable_period = stable_period
        self.fatal_classes = set(fatal_classes)
        self.rng = rng or random.Random()
        self.attempt = 0
        self.elapsed = 0.0
        self.metrics = {"attempts": 0, "fatal_stops": 0, "jittered": 0}

    def ceiling(self, attempt=None):
        n = self.attempt if attempt is None else attempt
        return min(self.cap, self.initial * self.multiplier ** n)

    def next_delay(self, error_class="transient", retry_after=None):
        """Return seconds to wait before next attempt, or None to stop."""
        if error_class in self.fatal_classes:
            self.metrics["fatal_stops"] += 1
            return None
        if self.attempt >= self.max_attempts or self.elapsed >= self.max_elapsed:
            return None
        delay = self.rng.uniform(0.0, self.ceiling())  # full jitter
        self.metrics["jittered"] += 1
        if retry_after is not None:
            delay = max(delay, retry_after)  # server hint is a floor
        self.attempt += 1
        self.metrics["attempts"] += 1
        self.elapsed += delay
        return delay

    def on_connected(self, stable_for):
        """Reset only after a stable period, not on a flapping connect."""
        if stable_for >= self.stable_period:
            self.attempt = 0
            self.elapsed = 0.0
            return True
        return False


class ReconnectCoordinator:
    """G3: per-endpoint singleflight, global budget, generation cancel."""

    def __init__(self, max_concurrent=3):
        self.max_concurrent = max_concurrent
        self.active = {}          # endpoint -> generation
        self.generation = 0
        self.metrics = {"deferred": 0, "deduped": 0, "cancelled": 0}

    def try_start(self, endpoint):
        if endpoint in self.active:
            self.metrics["deduped"] += 1
            return "deduped"
        if len(self.active) >= self.max_concurrent:
            self.metrics["deferred"] += 1
            return "deferred"     # explicit, never a silent drop
        self.active[endpoint] = self.generation
        return "started"

    def finish(self, endpoint):
        self.active.pop(endpoint, None)

    def bump_generation(self):
        """Teardown/config change: stale pending attempts never fire."""
        self.generation += 1
        stale = [e for e, g in self.active.items() if g != self.generation]
        for e in stale:
            del self.active[e]
            self.metrics["cancelled"] += 1
        return len(stale)


class TestBackoff(unittest.TestCase):
    def test_ceiling_is_capped_exponential(self):
        p = BackoffPolicy(initial=1, multiplier=2, cap=60)
        self.assertEqual([p.ceiling(n) for n in range(5)], [1, 2, 4, 8, 16])
        self.assertEqual(p.ceiling(20), 60)

    def test_full_jitter_within_ceiling_and_decorrelates(self):
        # co-dropped connections must not retry in lockstep
        delays = []
        for seed in range(50):
            p = BackoffPolicy(rng=random.Random(seed))
            p.attempt = 5  # ceiling 32
            d = p.next_delay()
            self.assertTrue(0.0 <= d <= 32.0)
            delays.append(round(d, 6))
        self.assertGreater(len(set(delays)), 45)  # spread, not synchronised

    def test_jitter_is_deterministic_with_injected_rng(self):
        a = BackoffPolicy(rng=random.Random(7)).next_delay()
        b = BackoffPolicy(rng=random.Random(7)).next_delay()
        self.assertEqual(a, b)

    def test_max_attempts_and_elapsed_stop(self):
        p = BackoffPolicy(max_attempts=3, rng=random.Random(1))
        self.assertIsNotNone(p.next_delay())
        self.assertIsNotNone(p.next_delay())
        self.assertIsNotNone(p.next_delay())
        self.assertIsNone(p.next_delay())
        p2 = BackoffPolicy(max_elapsed=0.0, rng=random.Random(1))
        self.assertIsNone(p2.next_delay())

    def test_fatal_class_stops_immediately(self):
        p = BackoffPolicy(rng=random.Random(1))
        self.assertIsNone(p.next_delay(error_class="auth"))
        self.assertEqual(p.metrics["fatal_stops"], 1)
        self.assertIsNotNone(p.next_delay(error_class="transient"))

    def test_retry_after_is_a_floor(self):
        p = BackoffPolicy(rng=random.Random(1))
        self.assertGreaterEqual(p.next_delay(retry_after=45.0), 45.0)

    def test_reset_only_after_stable_period(self):
        p = BackoffPolicy(stable_period=30, rng=random.Random(1))
        p.next_delay(); p.next_delay()
        self.assertFalse(p.on_connected(stable_for=2))   # flapping connect
        self.assertEqual(p.attempt, 2)
        self.assertTrue(p.on_connected(stable_for=31))
        self.assertEqual(p.attempt, 0)


class TestCoordinator(unittest.TestCase):
    def test_singleflight_per_endpoint(self):
        c = ReconnectCoordinator()
        self.assertEqual(c.try_start("ep1"), "started")
        self.assertEqual(c.try_start("ep1"), "deduped")
        c.finish("ep1")
        self.assertEqual(c.try_start("ep1"), "started")

    def test_global_budget_defers_explicitly(self):
        c = ReconnectCoordinator(max_concurrent=2)
        self.assertEqual(c.try_start("a"), "started")
        self.assertEqual(c.try_start("b"), "started")
        self.assertEqual(c.try_start("c"), "deferred")
        self.assertEqual(c.metrics["deferred"], 1)
        c.finish("a")
        self.assertEqual(c.try_start("c"), "started")

    def test_generation_bump_cancels_stale_attempts(self):
        c = ReconnectCoordinator()
        c.try_start("a"); c.try_start("b")
        self.assertEqual(c.bump_generation(), 2)
        self.assertEqual(c.active, {})
        self.assertEqual(c.metrics["cancelled"], 2)
        self.assertEqual(c.try_start("a"), "started")  # new generation ok


if __name__ == "__main__":
    unittest.main()
