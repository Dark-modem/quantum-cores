"""TW-CORE-135 (Core Developer): ctunnel fd/socket leak reference model.

Models the contract the audit requires: per-cycle fd ledger, close on
every exit path (disconnect, mid-connect error, reconnect), reverse-order
partial-init rollback, baseline return over repeated cycles, and
generation-tagged idempotent teardown (no double-close of a reused fd).
"""
import json
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent


class FdLedger:
    def __init__(self, baseline=3):
        self.baseline = baseline
        self.open_fds = {}          # fd -> (cycle, generation, kind)
        self.next_fd = 100
        self.generation = 0
        self.closed = []            # (fd, generation) in close order
        self.counters = {"disconnect": 0, "connect_error": 0,
                         "reconnect": 0, "close_error": 0, "stale_close": 0}
        self.fail_close = set()

    def open(self, cycle, kind):
        fd = self.next_fd
        self.next_fd += 1
        self.open_fds[fd] = (cycle, self.generation, kind)
        return fd

    def close(self, fd, generation):
        entry = self.open_fds.get(fd)
        if entry is None or entry[1] != generation:
            self.counters["stale_close"] += 1
            return False            # never close a reused / unknown fd
        del self.open_fds[fd]      # released exactly once, even on error
        self.closed.append((fd, generation))
        if fd in self.fail_close:
            self.counters["close_error"] += 1
        return True

    def cycle(self, n, kinds=("udp", "tcp", "file"), fail_at=None,
              exit_cause="disconnect"):
        """One connect -> exit cycle; fail_at = allocation index that errors."""
        self.generation += 1
        gen, opened = self.generation, []
        for i, kind in enumerate(kinds):
            if fail_at is not None and i == fail_at:
                for fd in reversed(opened):      # rollback, reverse order
                    self.close(fd, gen)
                self.counters["connect_error"] += 1
                return opened
            opened.append(self.open(n, kind))
        for fd in reversed(opened):
            self.close(fd, gen)
        self.counters[exit_cause] += 1
        return opened

    def count(self):
        return self.baseline + len(self.open_fds)


class FdSocketLeakAuditTest(unittest.TestCase):
    def test_audit_file_shape(self):
        data = json.loads((HERE / "fd-socket-leak-audit.v1.json").read_text())
        self.assertEqual([g["id"] for g in data["gaps"]], ["FD-1", "FD-2", "FD-3"])
        self.assertEqual(data["evidence"]["manifest_methods"], 49)

    def test_normal_cycles_return_to_baseline(self):
        led = FdLedger()
        for n in range(1000):
            led.cycle(n)
            self.assertEqual(led.count(), led.baseline)
        self.assertEqual(led.counters["disconnect"], 1000)

    def test_mid_connect_error_rolls_back_partial_allocations(self):
        led = FdLedger()
        for fail_at in range(3):
            led.cycle(1, fail_at=fail_at)
            self.assertEqual(led.count(), led.baseline)
        self.assertEqual(led.counters["connect_error"], 3)

    def test_rollback_is_reverse_order(self):
        led = FdLedger()
        opened = led.cycle(1, fail_at=2)
        self.assertEqual([fd for fd, _ in led.closed], list(reversed(opened)))

    def test_reconnect_cycles_return_to_baseline(self):
        led = FdLedger()
        for n in range(500):
            led.cycle(n, exit_cause="reconnect")
        self.assertEqual(led.count(), led.baseline)
        self.assertEqual(led.counters["reconnect"], 500)

    def test_mixed_exit_paths_no_leak_over_10k_cycles(self):
        led = FdLedger()
        for n in range(10000):
            if n % 7 == 0:
                led.cycle(n, fail_at=n % 3)
            elif n % 5 == 0:
                led.cycle(n, exit_cause="reconnect")
            else:
                led.cycle(n)
        self.assertEqual(led.count(), led.baseline)
        self.assertEqual(len(led.open_fds), 0)

    def test_one_fd_leak_per_cycle_is_detected_as_slope(self):
        # A cycle that forgets one fd: count grows linearly, never baseline.
        led = FdLedger()
        counts = []
        for n in range(50):
            led.generation += 1
            gen = led.generation
            fds = [led.open(n, k) for k in ("udp", "tcp")]
            led.close(fds[0], gen)               # second fd forgotten
            counts.append(led.count())
        self.assertTrue(all(b > a for a, b in zip(counts, counts[1:])))
        self.assertEqual(counts[-1], led.baseline + 50)

    def test_double_close_refused(self):
        led = FdLedger()
        led.generation += 1
        fd = led.open(1, "udp")
        self.assertTrue(led.close(fd, led.generation))
        self.assertFalse(led.close(fd, led.generation))
        self.assertEqual(led.counters["stale_close"], 1)
        self.assertEqual(led.count(), led.baseline)

    def test_stale_close_does_not_close_reused_fd(self):
        led = FdLedger()
        led.generation += 1
        old_gen = led.generation
        fd = led.open(1, "udp")
        led.close(fd, old_gen)
        # fd number reused by the next connection (new generation)
        led.generation += 1
        led.open_fds[fd] = (2, led.generation, "udp")
        self.assertFalse(led.close(fd, old_gen))     # stale teardown
        self.assertIn(fd, led.open_fds)              # new conn untouched
        self.assertTrue(led.close(fd, led.generation))

    def test_close_error_releases_exactly_once_and_counts(self):
        led = FdLedger()
        led.generation += 1
        fd = led.open(1, "file")
        led.fail_close.add(fd)
        self.assertTrue(led.close(fd, led.generation))
        self.assertEqual(led.count(), led.baseline)
        self.assertEqual(led.counters["close_error"], 1)
        self.assertFalse(led.close(fd, led.generation))  # no retry double-close

    def test_transient_within_tolerance_is_not_a_leak(self):
        # Baseline check allows a small settle tolerance, but a count that
        # stays above it after cycles end is a leak.
        led = FdLedger()
        for n in range(100):
            led.cycle(n)
        self.assertLessEqual(led.count() - led.baseline, 0)
        led.generation += 1
        led.open(101, "udp")                          # one lingering fd
        self.assertGreater(led.count() - led.baseline, 0)


if __name__ == "__main__":
    unittest.main()
