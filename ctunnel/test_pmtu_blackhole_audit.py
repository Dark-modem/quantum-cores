"""TW-CORE-145 Core Developer: reference model for ctunnel PMTU-blackhole
behaviour. Audit only - models the contract dev does not yet declare:
ack-probed safe-size discovery, size-correlated blackhole detection,
bounded step-down ladder with a floor, no shrink on uniform loss,
learned-size cache with upward re-probe, conservative overhead=0 handling,
TCP MSS clamp, counters. No upstream/binary code is exercised."""
import json
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
AUDIT = json.loads((HERE / "pmtu-blackhole-audit.v1.json").read_text())

LADDER = [1500, 1400, 1280, 1200, 1024, 900, 768, 576]
FLOOR = 576
MAX_ATTEMPTS_PER_SIZE = 3


class PmtuLearner:
    """Per endpoint+method learned safe outer size."""

    def __init__(self, overhead, transport="udp", start=1500, now=0):
        self.overhead = overhead
        self.transport = transport
        # overhead=0 is unknown, not zero: assume a conservative reserve
        self.reserve = 64 if overhead == 0 else overhead
        self.ladder = [s for s in LADDER if s <= start] or [FLOOR]
        self.idx = 0
        self.attempts = 0
        self.learned = None
        self.learned_at = None
        self.now = now
        self.blackhole_suspected = False
        self.counters = {"probes": 0, "step_downs": 0, "uniform_loss": 0,
                         "reprobes_up": 0, "floor_hits": 0}

    @property
    def current(self):
        return self.ladder[self.idx]

    def inner_mtu(self):
        return max(FLOOR - self.reserve, self.current - self.reserve)

    def mss_clamp(self):
        # TCP only: MSS = inner MTU minus IP/TCP headers
        if self.transport != "tcp":
            return None
        return self.inner_mtu() - 40

    def probe_result(self, size, acked, small_acked=True):
        """Record one probe outcome. Returns action taken."""
        self.counters["probes"] += 1
        if acked:
            self.learned = size
            self.learned_at = self.now
            self.attempts = 0
            self.blackhole_suspected = False
            return "learned"
        if not small_acked:
            # uniform loss: congestion/outage, not a size problem
            self.counters["uniform_loss"] += 1
            return "hold"
        # size-correlated loss: large dropped, small passes -> blackhole
        self.blackhole_suspected = True
        self.attempts += 1
        if self.attempts < MAX_ATTEMPTS_PER_SIZE:
            return "retry_same_size"
        self.attempts = 0
        if self.idx >= len(self.ladder) - 1:
            self.counters["floor_hits"] += 1
            return "at_floor_fail"  # bounded: never loop forever
        self.idx += 1
        self.counters["step_downs"] += 1
        return "step_down"

    def discover(self, path_accepts):
        """Walk the ladder until a size is acked or the floor fails.
        path_accepts(size)->bool models a silent-drop path (no ICMP)."""
        actions = []
        while True:
            size = self.current
            for _ in range(MAX_ATTEMPTS_PER_SIZE):
                action = self.probe_result(size, path_accepts(size),
                                            small_acked=True)
                actions.append(action)
                if action in ("learned", "step_down", "at_floor_fail"):
                    break
            if actions[-1] in ("learned", "at_floor_fail"):
                return actions

    def maybe_reprobe_up(self, now, interval=600):
        """After the cache interval, try one size up (route may have healed)."""
        self.now = now
        if self.learned is None or self.idx == 0:
            return None
        if now - (self.learned_at or 0) < interval:
            return None
        self.idx -= 1
        self.counters["reprobes_up"] += 1
        return self.current


class TestAuditShape(unittest.TestCase):
    def test_audit_shape(self):
        self.assertEqual(AUDIT["task"], "TW-CORE-145")
        self.assertEqual(AUDIT["role"], "Core Developer")
        self.assertEqual([g["id"] for g in AUDIT["gaps"]],
                         ["PMTU-1", "PMTU-2", "PMTU-3"])
        self.assertEqual(AUDIT["evidence"]["methods"], 49)
        self.assertEqual(AUDIT["evidence"]["overhead_zero_methods"], 10)
        self.assertEqual(
            AUDIT["evidence"]["term_counts_in_dev_ctunnel_files"]["pmtu"], 0)
        self.assertEqual(
            AUDIT["evidence"]["term_counts_in_dev_ctunnel_files"]["blackhole"], 0)


class TestDiscovery(unittest.TestCase):
    def test_full_size_acked_learns_immediately(self):
        p = PmtuLearner(overhead=60)
        self.assertEqual(p.discover(lambda s: True), ["learned"])
        self.assertEqual(p.learned, 1500)
        self.assertEqual(p.inner_mtu(), 1440)

    def test_blackhole_steps_down_to_safe_size(self):
        # path silently drops >1280, no ICMP: must find 1280 by probing
        p = PmtuLearner(overhead=60)
        actions = p.discover(lambda s: s <= 1280)
        self.assertEqual(p.learned, 1280)
        self.assertEqual(actions.count("step_down"), 2)
        self.assertEqual(p.inner_mtu(), 1220)

    def test_attempts_per_size_are_bounded(self):
        p = PmtuLearner(overhead=60)
        actions = p.discover(lambda s: s <= 1400)
        # exactly MAX_ATTEMPTS at 1500: 2 retries then step down, no loop
        self.assertEqual(actions[:3],
                         ["retry_same_size", "retry_same_size", "step_down"])

    def test_floor_stops_instead_of_infinite_retry(self):
        p = PmtuLearner(overhead=60)
        actions = p.discover(lambda s: False)  # everything large dropped
        self.assertEqual(actions[-1], "at_floor_fail")
        self.assertIsNone(p.learned)
        self.assertEqual(p.current, FLOOR)
        self.assertEqual(p.counters["floor_hits"], 1)
        # total probes bounded by ladder * attempts
        self.assertLessEqual(p.counters["probes"],
                             len(LADDER) * MAX_ATTEMPTS_PER_SIZE)

    def test_uniform_loss_never_shrinks(self):
        p = PmtuLearner(overhead=60)
        for _ in range(10):
            self.assertEqual(
                p.probe_result(1500, acked=False, small_acked=False), "hold")
        self.assertEqual(p.current, 1500)
        self.assertEqual(p.counters["step_downs"], 0)
        self.assertFalse(p.blackhole_suspected)

    def test_size_correlated_loss_flags_blackhole(self):
        p = PmtuLearner(overhead=60)
        p.probe_result(1500, acked=False, small_acked=True)
        self.assertTrue(p.blackhole_suspected)

    def test_overhead_zero_is_conservative_not_free(self):
        unknown = PmtuLearner(overhead=0)
        known = PmtuLearner(overhead=60)
        self.assertLess(unknown.inner_mtu(), known.inner_mtu() + 64)
        self.assertEqual(unknown.inner_mtu(), 1500 - 64)

    def test_tcp_mss_clamp_tracks_learned_size(self):
        p = PmtuLearner(overhead=60, transport="tcp")
        p.discover(lambda s: s <= 1280)
        self.assertEqual(p.mss_clamp(), 1280 - 60 - 40)
        self.assertIsNone(PmtuLearner(overhead=60, transport="udp").mss_clamp())

    def test_reprobe_up_after_interval_only(self):
        p = PmtuLearner(overhead=60, now=0)
        p.discover(lambda s: s <= 1280)
        self.assertIsNone(p.maybe_reprobe_up(now=300))   # too soon
        self.assertEqual(p.maybe_reprobe_up(now=601), 1400)
        self.assertEqual(p.counters["reprobes_up"], 1)

    def test_per_endpoint_isolation(self):
        a = PmtuLearner(overhead=60)
        b = PmtuLearner(overhead=60)
        a.discover(lambda s: s <= 900)
        self.assertEqual(a.learned, 900)
        self.assertEqual(b.current, 1500)  # other endpoint unaffected

    def test_counters_record_step_downs_and_probes(self):
        p = PmtuLearner(overhead=60)
        p.discover(lambda s: s <= 1024)
        self.assertEqual(p.counters["step_downs"], 4)
        self.assertGreater(p.counters["probes"], 4)


if __name__ == "__main__":
    unittest.main()
