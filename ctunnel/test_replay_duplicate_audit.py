"""TW-CORE-133 Core Developer: ctunnel replay/duplicate reference model.

Models the contract required by replay-duplicate-audit.v1.json: bounded
sliding window, exactly-once delivery, epoch binding, no state mutation
before authentication, uniform external drop with internal counters.
Stdlib only; run: python3 ctunnel/test_replay_duplicate_audit.py -v
"""
import json
import pathlib
import unittest

WINDOW = 64
DROP = "drop"  # the only externally visible rejection


class ReplayWindow:
    def __init__(self, epoch):
        self.epoch = epoch
        self.highest = None
        self.seen = set()
        self.counters = {"duplicate": 0, "too_old": 0,
                         "wrong_epoch": 0, "unauthenticated": 0}

    def receive(self, epoch, seq, authenticated=True):
        if not authenticated:
            self.counters["unauthenticated"] += 1
            return DROP
        if epoch != self.epoch:
            self.counters["wrong_epoch"] += 1
            return DROP
        if self.highest is not None and seq <= self.highest - WINDOW:
            self.counters["too_old"] += 1
            return DROP
        if seq in self.seen:
            self.counters["duplicate"] += 1
            return DROP
        self.seen.add(seq)
        if self.highest is None or seq > self.highest:
            self.highest = seq
            floor = self.highest - WINDOW
            self.seen = {s for s in self.seen if s > floor}
        return "accept"


class ReplayDuplicateAuditTest(unittest.TestCase):
    def setUp(self):
        self.w = ReplayWindow(epoch=1)

    def test_first_packet_accepted_duplicate_dropped(self):
        self.assertEqual(self.w.receive(1, 100), "accept")
        self.assertEqual(self.w.receive(1, 100), DROP)
        self.assertEqual(self.w.counters["duplicate"], 1)

    def test_out_of_order_inside_window_accepted_once(self):
        self.w.receive(1, 100)
        self.assertEqual(self.w.receive(1, 98), "accept")
        self.assertEqual(self.w.receive(1, 98), DROP)
        self.assertEqual(self.w.receive(1, 99), "accept")

    def test_too_old_sequence_dropped(self):
        self.w.receive(1, 1000)
        self.assertEqual(self.w.receive(1, 1000 - WINDOW), DROP)
        self.assertEqual(self.w.counters["too_old"], 1)
        self.assertEqual(self.w.receive(1, 1000 - WINDOW + 1), "accept")

    def test_window_state_bounded_by_window_size(self):
        for seq in range(10000):
            self.assertEqual(self.w.receive(1, seq), "accept")
        self.assertLessEqual(len(self.w.seen), WINDOW)

    def test_pre_restart_epoch_rejected_after_rekey(self):
        self.w.receive(1, 50)
        self.w = ReplayWindow(epoch=2)
        self.assertEqual(self.w.receive(1, 50), DROP)
        self.assertEqual(self.w.counters["wrong_epoch"], 1)
        self.assertEqual(self.w.receive(2, 50), "accept")

    def test_unauthenticated_packet_does_not_poison_window(self):
        self.assertEqual(self.w.receive(1, 10**9, authenticated=False), DROP)
        self.assertIsNone(self.w.highest)
        self.assertEqual(self.w.receive(1, 5), "accept")
        self.assertEqual(self.w.counters["unauthenticated"], 1)

    def test_unauthenticated_duplicate_does_not_mark_seen(self):
        self.assertEqual(self.w.receive(1, 7, authenticated=False), DROP)
        self.assertEqual(self.w.receive(1, 7), "accept")

    def test_all_drops_look_identical_externally(self):
        self.w.receive(1, 100)
        drops = {self.w.receive(1, 100),               # duplicate
                 self.w.receive(1, 0),                 # too old
                 self.w.receive(9, 101),               # wrong epoch
                 self.w.receive(1, 101, authenticated=False)}
        self.assertEqual(drops, {DROP})

    def test_replay_flood_delivers_payload_once_and_counts(self):
        results = [self.w.receive(1, 42) for _ in range(1000)]
        self.assertEqual(results.count("accept"), 1)
        self.assertEqual(self.w.counters["duplicate"], 999)

    def test_audit_file_shape(self):
        p = pathlib.Path(__file__).with_name("replay-duplicate-audit.v1.json")
        audit = json.loads(p.read_text())
        self.assertEqual(audit["task"], "TW-CORE-133")
        self.assertEqual(len(audit["gaps"]), 3)
        self.assertEqual({g["severity"] for g in audit["gaps"]},
                         {"high", "medium"})
        self.assertTrue(audit["tests_not_run"])


if __name__ == "__main__":
    unittest.main()
