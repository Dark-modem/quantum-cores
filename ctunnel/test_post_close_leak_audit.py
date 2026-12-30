"""TW-CORE-78 reference semantics: post-close goroutine/FD/timer leak audit.

Complement to TW-CORE-48/#77 (static leak detector), TW-CORE-52/#79
(lifecycle double-close idempotency), TW-CORE-68/#84 (peer teardown) and
TW-CORE-70/#85 (process shutdown). This file binds only what those left
unbound: runtime residual accounting against a baseline, per-FD ownership
with fd-number-reuse protection, and per-connection timer
callback-after-close. All samples synthetic; no runtime code is added.
"""
import json
import os
import unittest


class StaleHandleError(Exception):
    code = "stale_handle"


class FdRegistry:
    """OS-like fd numbers: freed numbers are reused, generations differ."""

    def __init__(self):
        self._live = {}  # number -> generation
        self._next_gen = 0

    def open(self):
        number = 3
        while number in self._live:
            number += 1
        self._next_gen += 1
        self._live[number] = self._next_gen
        return OwnedFd(self, number, self._next_gen)

    def close(self, number, generation):
        if self._live.get(number) != generation:
            raise StaleHandleError(number)
        del self._live[number]

    @property
    def open_count(self):
        return len(self._live)


class OwnedFd:
    def __init__(self, registry, number, generation, fail_close=False):
        self._registry, self.number, self.generation = registry, number, generation
        self.fail_close = fail_close
        self.closed = False

    def close(self):
        if self.closed:
            return  # owned handle: repeated close is a no-op, never re-closes
        self.closed = True
        self._registry.close(self.number, self.generation)
        if self.fail_close:
            raise OSError("close_failed")


class Timer:
    def __init__(self, periodic=False):
        self.periodic = periodic
        self.active = True
        self.fired_pending = False
        self.callbacks_run = 0

    def fire(self):
        if self.active:
            self.fired_pending = True

    def run_pending(self):
        if self.fired_pending:
            self.fired_pending = False
            self.callbacks_run += 1
            return True
        return False

    def stop_and_drain(self):
        """Cancel and discard an already-fired callback; returns drained count."""
        self.active = False
        drained = 1 if self.fired_pending else 0
        self.fired_pending = False
        return drained


class Connection:
    def __init__(self, ledger, workers=2, fds=1, timers=1, stuck_worker=False):
        self.ledger = ledger
        self.workers = workers
        self.stuck_worker = stuck_worker
        self.fds = [ledger.fds.open() for _ in range(fds)]
        self.timers = [Timer(periodic=True) for _ in range(timers)]
        self.closed = False
        self.outcome = None
        ledger.goroutines += workers
        ledger.timers.extend(self.timers)

    def close(self, reason="normal", join_bound_ticks=5):
        if self.closed:
            return self.outcome  # idempotent: same outcome, no double release
        self.closed = True
        errors = []
        drained = sum(t.stop_and_drain() for t in self.timers)
        for fd in self.fds:
            try:
                fd.close()
            except OSError as exc:  # surfaced, but release continues
                errors.append(str(exc))
        joined = not self.stuck_worker
        if joined:
            self.ledger.goroutines -= self.workers
        self.ledger.timers = [t for t in self.ledger.timers if t.active]
        self.outcome = {
            "reason": reason,
            "errors": errors,
            "drained_callbacks": drained,
            "join": "joined" if joined else "join_timeout",
            "join_bound_ticks": join_bound_ticks,
        }
        return self.outcome


class Ledger:
    def __init__(self):
        self.fds = FdRegistry()
        self.goroutines = 0
        self.timers = []

    def snapshot(self):
        return {"goroutines": self.goroutines, "fds": self.fds.open_count,
                "timers": sum(1 for t in self.timers if t.active)}

    def residual(self, baseline):
        now = self.snapshot()
        leaked = {k: now[k] - baseline[k] for k in baseline if now[k] > baseline[k]}
        return {"verdict": "leak_detected" if leaked else "clean", "leaked": leaked}


class PostCloseLeakAuditTest(unittest.TestCase):
    def setUp(self):
        self.ledger = Ledger()
        self.baseline = self.ledger.snapshot()

    def test_normal_close_returns_to_baseline(self):
        Connection(self.ledger).close("normal")
        self.assertEqual(self.ledger.residual(self.baseline)["verdict"], "clean")

    def test_error_close_returns_to_baseline(self):
        Connection(self.ledger).close("error")
        self.assertEqual(self.ledger.residual(self.baseline)["verdict"], "clean")

    def test_repeated_cycles_do_not_grow(self):
        for i in range(50):
            Connection(self.ledger).close("normal" if i % 2 else "error")
        self.assertEqual(self.ledger.snapshot(), self.baseline)

    def test_double_close_is_noop_same_outcome(self):
        conn = Connection(self.ledger)
        first = conn.close("normal")
        self.assertIs(conn.close("error"), first)
        self.assertEqual(self.ledger.snapshot(), self.baseline)

    def test_stale_fd_close_never_closes_reused_number(self):
        old = self.ledger.fds.open()
        number = old.number
        old.close()
        new = self.ledger.fds.open()  # OS reuses the number
        self.assertEqual(new.number, number)
        with self.assertRaises(StaleHandleError):
            self.ledger.fds.close(number, old.generation)
        self.assertEqual(self.ledger.fds.open_count, 1)  # new fd untouched
        new.close()

    def test_owned_fd_repeated_close_noop(self):
        fd = self.ledger.fds.open()
        fd.close()
        fd.close()
        self.assertEqual(self.ledger.fds.open_count, 0)

    def test_close_error_surfaced_but_all_released(self):
        conn = Connection(self.ledger, fds=2)
        conn.fds[0].fail_close = True
        outcome = conn.close("error")
        self.assertEqual(outcome["errors"], ["close_failed"])
        self.assertEqual(self.ledger.snapshot(), self.baseline)

    def test_timer_callback_never_runs_after_close(self):
        conn = Connection(self.ledger)
        conn.timers[0].fire()  # already fired, callback pending at close
        outcome = conn.close("normal")
        self.assertEqual(outcome["drained_callbacks"], 1)
        self.assertFalse(conn.timers[0].run_pending())
        self.assertEqual(conn.timers[0].callbacks_run, 0)

    def test_periodic_timer_cancelled_on_error_close(self):
        conn = Connection(self.ledger)
        conn.close("error")
        conn.timers[0].fire()
        self.assertFalse(conn.timers[0].run_pending())
        self.assertEqual(self.ledger.snapshot(), self.baseline)

    def test_stuck_worker_join_timeout_is_explicit_leak(self):
        conn = Connection(self.ledger, stuck_worker=True)
        outcome = conn.close("normal")
        self.assertEqual(outcome["join"], "join_timeout")
        residual = self.ledger.residual(self.baseline)
        self.assertEqual(residual["verdict"], "leak_detected")
        self.assertEqual(residual["leaked"], {"goroutines": 2})

    def test_leaked_fd_detected_by_kind(self):
        conn = Connection(self.ledger)
        conn.fds = []  # simulate a path that forgets the fd
        conn.close("error")
        self.assertEqual(self.ledger.residual(self.baseline)["leaked"], {"fds": 1})

    def test_leaked_timer_detected_by_kind(self):
        conn = Connection(self.ledger)
        orphan = Timer(periodic=True)
        self.ledger.timers.append(orphan)
        conn.close("normal")
        self.assertEqual(self.ledger.residual(self.baseline)["leaked"], {"timers": 1})

    def test_many_connections_all_close_clean(self):
        conns = [Connection(self.ledger) for _ in range(20)]
        for conn in conns:
            conn.close("normal")
        self.assertEqual(self.ledger.snapshot(), self.baseline)

    def test_audit_record_matches_reference(self):
        path = os.path.join(os.path.dirname(__file__), "post-close-leak-audit.v1.json")
        with open(path) as f:
            audit = json.load(f)
        self.assertEqual(audit["audit"], "TW-CORE-78")
        self.assertEqual([g["id"] for g in audit["gaps"]],
                         ["post-close-residual-accounting-missing",
                          "fd-ownership-and-number-reuse-hazard-unbound",
                          "per-connection-timer-callback-after-close-unbound"])
        self.assertTrue(all(g["owner"] for g in audit["gaps"]))


if __name__ == "__main__":
    unittest.main()
