"""TW-CORE-141 Core Developer: reference model for ctunnel out-of-order /
lost / duplicate packet behaviour on the data path.

Audit companion to out-of-order-loss-audit.v1.json. This is a reference
model of the contract the audit found missing on dev, not upstream code:
bounded reorder buffer, in-order delivery, gap detection with a bounded
retransmit request and then a safe skip, duplicate suppression, resource
caps, epoch-change discard and close cleanup.
"""
import json
import pathlib
import unittest

MAX_BUFFER_PACKETS = 8
MAX_BUFFER_BYTES = 4096
GAP_TIMEOUT_TICKS = 3
MAX_RETRANSMIT_REQUESTS = 2


class ReorderReceiver:
    def __init__(self, epoch=1):
        self.epoch = epoch
        self.next_expected = 0
        self.buffer = {}  # seq -> payload bytes
        self.buffered_bytes = 0
        self.gap_age = 0
        self.retransmit_requests = 0
        self.closed = False
        self.counters = {
            "delivered": 0, "duplicate_dropped": 0, "buffered": 0,
            "gap_detected": 0, "retransmit_requested": 0,
            "gap_skipped": 0, "overflow_dropped": 0,
            "stale_epoch_dropped": 0, "late_dropped": 0,
        }

    def _deliver_ready(self, out):
        while self.next_expected in self.buffer:
            payload = self.buffer.pop(self.next_expected)
            self.buffered_bytes -= len(payload)
            out.append((self.next_expected, payload))
            self.counters["delivered"] += 1
            self.next_expected += 1
        if not self.buffer:
            self.gap_age = 0
            self.retransmit_requests = 0

    def receive(self, seq, payload, epoch=None):
        """Return list of (seq, payload) delivered in order by this call."""
        if self.closed:
            raise ValueError("receiver closed")
        if epoch is not None and epoch != self.epoch:
            self.counters["stale_epoch_dropped"] += 1
            return []
        if seq < self.next_expected:
            self.counters["late_dropped"] += 1
            return []
        if seq in self.buffer:
            self.counters["duplicate_dropped"] += 1
            return []
        if seq == self.next_expected:
            self.buffer[seq] = payload
            self.buffered_bytes += len(payload)
            out = []
            self._deliver_ready(out)
            return out
        # Future packet: a gap exists at next_expected.
        if len(self.buffer) >= MAX_BUFFER_PACKETS or \
                self.buffered_bytes + len(payload) > MAX_BUFFER_BYTES:
            self.counters["overflow_dropped"] += 1
            return []
        if not self.buffer:
            self.counters["gap_detected"] += 1
        self.buffer[seq] = payload
        self.buffered_bytes += len(payload)
        self.counters["buffered"] += 1
        return []

    def tick(self):
        """Advance time one tick; returns (delivered, retransmit_seq|None)."""
        if self.closed or not self.buffer:
            return [], None
        self.gap_age += 1
        if self.gap_age < GAP_TIMEOUT_TICKS:
            return [], None
        self.gap_age = 0
        if self.retransmit_requests < MAX_RETRANSMIT_REQUESTS:
            self.retransmit_requests += 1
            self.counters["retransmit_requested"] += 1
            return [], self.next_expected
        # Bounded recovery exhausted: safely skip the lost sequence(s)
        # up to the oldest buffered packet and resume in-order delivery.
        oldest = min(self.buffer)
        self.counters["gap_skipped"] += oldest - self.next_expected
        self.next_expected = oldest
        self.retransmit_requests = 0
        out = []
        self._deliver_ready(out)
        return out, None

    def new_epoch(self, epoch):
        """Session/epoch change discards every stale buffered packet."""
        dropped = len(self.buffer)
        self.counters["stale_epoch_dropped"] += dropped
        self.buffer.clear()
        self.buffered_bytes = 0
        self.epoch = epoch
        self.next_expected = 0
        self.gap_age = 0
        self.retransmit_requests = 0
        return dropped

    def close(self):
        freed = len(self.buffer)
        self.buffer.clear()
        self.buffered_bytes = 0
        self.closed = True
        return freed


class TestOutOfOrderLoss(unittest.TestCase):
    def test_in_order_delivery(self):
        r = ReorderReceiver()
        self.assertEqual([s for s, _ in r.receive(0, b"a")], [0])
        self.assertEqual([s for s, _ in r.receive(1, b"b")], [1])

    def test_out_of_order_buffered_then_delivered_in_order(self):
        r = ReorderReceiver()
        self.assertEqual(r.receive(2, b"c"), [])
        self.assertEqual(r.receive(1, b"b"), [])
        self.assertEqual([s for s, _ in r.receive(0, b"a")], [0, 1, 2])
        self.assertEqual(r.buffered_bytes, 0)

    def test_duplicate_buffered_dropped(self):
        r = ReorderReceiver()
        r.receive(1, b"b")
        self.assertEqual(r.receive(1, b"b"), [])
        self.assertEqual(r.counters["duplicate_dropped"], 1)
        self.assertEqual([s for s, _ in r.receive(0, b"a")], [0, 1])

    def test_late_packet_after_delivery_dropped(self):
        r = ReorderReceiver()
        r.receive(0, b"a")
        self.assertEqual(r.receive(0, b"a"), [])
        self.assertEqual(r.counters["late_dropped"], 1)

    def test_gap_detected_and_retransmit_requested_bounded(self):
        r = ReorderReceiver()
        r.receive(1, b"b")
        self.assertEqual(r.counters["gap_detected"], 1)
        requests = []
        for _ in range(GAP_TIMEOUT_TICKS * MAX_RETRANSMIT_REQUESTS):
            _, req = r.tick()
            if req is not None:
                requests.append(req)
        self.assertEqual(requests, [0, 0])

    def test_recovery_via_retransmitted_packet(self):
        r = ReorderReceiver()
        r.receive(1, b"b")
        for _ in range(GAP_TIMEOUT_TICKS):
            _, req = r.tick()
        self.assertEqual(req, 0)
        self.assertEqual([s for s, _ in r.receive(0, b"a")], [0, 1])
        self.assertEqual(r.counters["gap_skipped"], 0)

    def test_safe_skip_after_bounded_recovery_exhausted(self):
        r = ReorderReceiver()
        r.receive(2, b"c")
        r.receive(3, b"d")
        delivered = []
        for _ in range(GAP_TIMEOUT_TICKS * (MAX_RETRANSMIT_REQUESTS + 1)):
            out, _ = r.tick()
            delivered += [s for s, _ in out]
        self.assertEqual(delivered, [2, 3])
        self.assertEqual(r.counters["gap_skipped"], 2)

    def test_no_unbounded_stall_behind_permanent_gap(self):
        r = ReorderReceiver()
        r.receive(5, b"f")
        ticks = 0
        delivered = []
        while not delivered and ticks < 100:
            out, _ = r.tick()
            delivered = [s for s, _ in out]
            ticks += 1
        self.assertEqual(delivered, [5])
        self.assertLessEqual(
            ticks, GAP_TIMEOUT_TICKS * (MAX_RETRANSMIT_REQUESTS + 1))

    def test_buffer_packet_cap(self):
        r = ReorderReceiver()
        for seq in range(1, 1 + MAX_BUFFER_PACKETS):
            r.receive(seq, b"x")
        self.assertEqual(r.receive(99, b"x"), [])
        self.assertEqual(r.counters["overflow_dropped"], 1)
        self.assertLessEqual(len(r.buffer), MAX_BUFFER_PACKETS)

    def test_buffer_byte_cap(self):
        r = ReorderReceiver()
        r.receive(1, b"x" * MAX_BUFFER_BYTES)
        self.assertEqual(r.receive(2, b"y"), [])
        self.assertEqual(r.counters["overflow_dropped"], 1)
        self.assertLessEqual(r.buffered_bytes, MAX_BUFFER_BYTES)

    def test_epoch_change_discards_stale_buffer(self):
        r = ReorderReceiver(epoch=1)
        r.receive(1, b"b")
        r.receive(2, b"c")
        self.assertEqual(r.new_epoch(2), 2)
        self.assertEqual(r.buffer, {})
        self.assertEqual(r.receive(0, b"old", epoch=1), [])
        self.assertEqual([s for s, _ in r.receive(0, b"a", epoch=2)], [0])

    def test_close_frees_buffer_and_rejects_further(self):
        r = ReorderReceiver()
        r.receive(1, b"b")
        self.assertEqual(r.close(), 1)
        self.assertEqual(r.buffered_bytes, 0)
        with self.assertRaises(ValueError):
            r.receive(0, b"a")

    def test_audit_shape(self):
        p = pathlib.Path(__file__).with_name("out-of-order-loss-audit.v1.json")
        data = json.loads(p.read_text())
        self.assertEqual(data["task"], "TW-CORE-141")
        self.assertEqual(len(data["gaps"]), 3)
        self.assertEqual(
            data["evidence"]["unordered_or_lossy_transport_methods"], 41)


if __name__ == "__main__":
    unittest.main()
