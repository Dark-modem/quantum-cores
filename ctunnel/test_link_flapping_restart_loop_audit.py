"""TW-CORE-125 reference model: ctunnel link-flapping / restart-loop guard.

Local audit reference only; no live ctunnel binary is run. The model encodes
the contract missing on dev: exponential backoff with cap+jitter, flap
detection with a circuit breaker, stable-up reset, single-flight restarts,
a restart budget with an explicit gave-up state, and monotonic-clock safety.
Run: python3 ctunnel/test_link_flapping_restart_loop_audit.py
"""
import json
import pathlib
import random
import unittest

AUDIT = pathlib.Path(__file__).with_name("link-flapping-restart-loop-audit.v1.json")


class FlapGuard:
    def __init__(self, base=1.0, cap=60.0, stable_up=120.0, flap_threshold=5,
                 flap_window=120.0, cooldown=300.0, budget=10, budget_window=3600.0,
                 rng=None):
        self.base, self.cap, self.stable_up = base, cap, stable_up
        self.flap_threshold, self.flap_window = flap_threshold, flap_window
        self.cooldown, self.budget, self.budget_window = cooldown, budget, budget_window
        self.rng = rng or random.Random(0)
        self.failures = 0
        self.downs = []          # link-down timestamps inside flap_window
        self.restarts = []       # restart timestamps inside budget_window
        self.restart_in_progress = False
        self.up_since = None
        self.circuit_open_until = None
        self.half_open_trial = False
        self.gave_up = False
        self._last_now = None

    def _now(self, now):
        # A backwards clock step never shortens a delay already in force.
        if self._last_now is not None and now < self._last_now:
            now = self._last_now
        self._last_now = now
        return now

    def backoff(self):
        raw = min(self.cap, self.base * 2 ** max(0, self.failures - 1))
        return raw * (0.5 + self.rng.random() * 0.5)  # jitter in [50%, 100%] of raw

    def link_up(self, now):
        now = self._now(now)
        if self.up_since is None:
            self.up_since = now

    def link_down(self, now):
        """Return ('restart', delay) | ('coalesced',) | ('cooldown', until) | ('gave_up',)."""
        now = self._now(now)
        if self.up_since is not None and now - self.up_since >= self.stable_up:
            self.failures = 0
            self.downs = []
            self.half_open_trial = False
        self.up_since = None
        if self.gave_up:
            return ("gave_up",)
        if self.restart_in_progress:
            return ("coalesced",)
        if self.circuit_open_until is not None and now < self.circuit_open_until:
            return ("cooldown", self.circuit_open_until)
        self.failures += 1
        self.downs = [t for t in self.downs if now - t < self.flap_window] + [now]
        if self.half_open_trial or len(self.downs) >= self.flap_threshold:
            # Failed half-open trial re-opens with a longer cooldown.
            factor = 2 if self.half_open_trial else 1
            self.half_open_trial = True
            self.circuit_open_until = now + self.cooldown * factor
            return ("cooldown", self.circuit_open_until)
        self.restarts = [t for t in self.restarts if now - t < self.budget_window]
        if len(self.restarts) >= self.budget:
            self.gave_up = True
            return ("gave_up",)
        self.restarts.append(now)
        self.restart_in_progress = True
        return ("restart", self.backoff())

    def restart_finished(self):
        self.restart_in_progress = False


class TestFlapGuard(unittest.TestCase):
    def test_audit_shape(self):
        a = json.loads(AUDIT.read_text())
        self.assertEqual(a["task"], "TW-CORE-125")
        self.assertEqual([g["id"] for g in a["gaps"]], ["G1", "G2", "G3"])
        self.assertTrue(all(g["fix"] for g in a["gaps"]))

    def test_backoff_grows_caps_and_never_zero(self):
        g = FlapGuard()
        delays = []
        now = 0.0
        for _ in range(4):
            r = g.link_down(now)
            self.assertEqual(r[0], "restart")
            self.assertGreater(r[1], 0)
            delays.append(r[1])
            g.restart_finished()
            now += 1000.0  # outside flap window, still no stable-up reset
        self.assertLessEqual(max(delays), g.cap)
        g.failures = 30
        self.assertLessEqual(g.backoff(), g.cap)

    def test_brief_up_does_not_reset_failures_stable_up_does(self):
        g = FlapGuard()
        g.link_down(0.0); g.restart_finished()
        g.link_up(10.0)
        g.link_down(12.0)  # 2s up: a flap, not recovery
        self.assertEqual(g.failures, 2)
        g.restart_finished()
        g.link_up(20.0)
        g.link_down(20.0 + g.stable_up)  # continuous stable up resets first
        self.assertEqual(g.failures, 1)

    def test_flap_threshold_opens_circuit_no_restart_in_cooldown(self):
        g = FlapGuard(flap_threshold=3)
        now = 0.0
        for _ in range(2):
            self.assertEqual(g.link_down(now)[0], "restart")
            g.restart_finished(); now += 5.0
        r = g.link_down(now)
        self.assertEqual(r[0], "cooldown")
        g.restart_finished()
        self.assertEqual(g.link_down(now + 10.0)[0], "cooldown")

    def test_half_open_trial_failure_reopens_longer_stable_closes(self):
        g = FlapGuard(flap_threshold=2, cooldown=100.0)
        g.link_down(0.0); g.restart_finished()
        until = g.link_down(5.0)[1]
        self.assertEqual(until, 105.0)
        r = g.link_down(106.0)  # half-open trial fails immediately
        self.assertEqual(r, ("cooldown", 106.0 + 200.0))
        g.link_up(400.0)
        g.link_down(400.0 + g.stable_up)  # stable trial closes the circuit
        self.assertFalse(g.half_open_trial)

    def test_single_flight_coalesces_duplicate_downs(self):
        g = FlapGuard()
        self.assertEqual(g.link_down(0.0)[0], "restart")
        self.assertEqual(g.link_down(1.0), ("coalesced",))
        self.assertEqual(g.failures, 1)
        g.restart_finished()
        self.assertEqual(g.link_down(2.0)[0], "restart")

    def test_restart_budget_exhaustion_gives_up(self):
        g = FlapGuard(budget=2, flap_threshold=99)
        now = 0.0
        for _ in range(2):
            self.assertEqual(g.link_down(now)[0], "restart")
            g.restart_finished(); now += 1000.0
        self.assertEqual(g.link_down(now), ("gave_up",))
        self.assertEqual(g.link_down(now + 1000.0), ("gave_up",))

    def test_backwards_clock_never_shortens_cooldown(self):
        g = FlapGuard(flap_threshold=1, cooldown=100.0)
        until = g.link_down(500.0)[1]
        self.assertEqual(g.link_down(0.0), ("cooldown", until))


if __name__ == "__main__":
    unittest.main(verbosity=2)
