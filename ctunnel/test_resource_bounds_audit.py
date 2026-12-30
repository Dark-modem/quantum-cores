"""TW-CORE-64 (Core Developer): ctunnel resource-bounds audit reference.

Executable reference semantics for the three gaps in
resource-bounds-audit.v1.json: a global + per-peer concurrent-connection
cap (reject new at saturation, never evict established), per-connection
and aggregate byte-bounded buffers with explicit would-block for streams
and counted drop-whole for datagrams (slow consumer isolated from healthy
connections), and a validated aggregate budget
(max_connections x per-connection buffer <= total) with high/low
watermark load shedding and recovery hysteresis.

No runtime code exists on dev to patch and PR #70/#76 are QA-gated, so
this reference is the exact target for the contract amendment and any
future driver. All samples are synthetic; no network, no server.
"""

import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class Saturated(Exception):
    """Admission/buffer bound reached; caller must back off, not queue."""


class AdmissionController:
    """Global + per-peer connection cap: reject new, never evict."""

    def __init__(self, max_connections, max_per_peer):
        if max_connections <= 0 or max_per_peer <= 0:
            raise ValueError("connection caps must be positive")
        if max_per_peer > max_connections:
            raise ValueError("per-peer cap cannot exceed global cap")
        self.max_connections = max_connections
        self.max_per_peer = max_per_peer
        self._active = {}  # conn_id -> peer label
        self.rejected_saturated = 0
        self.rejected_per_peer = 0

    def admit(self, conn_id, peer):
        if conn_id in self._active:
            raise ValueError("duplicate connection id")
        if len(self._active) >= self.max_connections:
            self.rejected_saturated += 1
            raise Saturated("global connection cap reached")
        if sum(1 for p in self._active.values() if p == peer) >= self.max_per_peer:
            self.rejected_per_peer += 1
            raise Saturated("per-peer connection cap reached")
        self._active[conn_id] = peer

    def release(self, conn_id):
        self._active.pop(conn_id, None)

    @property
    def active(self):
        return len(self._active)


class BoundedBuffer:
    """One connection's byte-bounded FIFO buffer."""

    def __init__(self, capacity_bytes):
        if capacity_bytes <= 0:
            raise ValueError("buffer capacity must be positive")
        self.capacity = capacity_bytes
        self._chunks = []
        self.used = 0
        self.dropped_datagrams = 0

    def offer_stream(self, data):
        """Stream: explicit would-block; accepted data never lost/reordered."""
        if self.used + len(data) > self.capacity:
            raise Saturated("buffer full: would-block")
        self._chunks.append(bytes(data))
        self.used += len(data)

    def offer_datagram(self, data):
        """Datagram: dropped whole and counted above the bound."""
        if self.used + len(data) > self.capacity:
            self.dropped_datagrams += 1
            return False
        self._chunks.append(bytes(data))
        self.used += len(data)
        return True

    def drain(self, max_bytes):
        out = bytearray()
        while self._chunks and len(out) < max_bytes:
            chunk = self._chunks[0]
            take = min(len(chunk), max_bytes - len(out))
            out += chunk[:take]
            if take == len(chunk):
                self._chunks.pop(0)
            else:
                self._chunks[0] = chunk[take:]
            self.used -= take
        return bytes(out)


class BufferPool:
    """Per-connection buffers under one aggregate byte budget."""

    def __init__(self, per_connection_bytes, total_bytes):
        if per_connection_bytes <= 0 or total_bytes < per_connection_bytes:
            raise ValueError("invalid buffer bounds")
        self.per_connection = per_connection_bytes
        self.total = total_bytes
        self._buffers = {}

    def buffer_for(self, conn_id):
        if conn_id not in self._buffers:
            self._buffers[conn_id] = BoundedBuffer(self.per_connection)
        return self._buffers[conn_id]

    @property
    def total_used(self):
        return sum(b.used for b in self._buffers.values())

    def offer_stream(self, conn_id, data):
        buf = self.buffer_for(conn_id)
        if self.total_used + len(data) > self.total:
            raise Saturated("aggregate buffer budget reached: would-block")
        buf.offer_stream(data)  # per-connection bound still applies


class Shedder:
    """High/low watermark load shedding with recovery hysteresis."""

    def __init__(self, high, low):
        if not 0 <= low < high:
            raise ValueError("need 0 <= low < high watermark")
        self.high = high
        self.low = low
        self.shedding = False
        self.shed_new = 0

    def observe(self, load):
        if load >= self.high:
            self.shedding = True
        elif load <= self.low:
            self.shedding = False
        # Between watermarks the previous state holds: no flapping.
        return self.shedding

    def admit_new(self, load):
        """Established flows are never shed; only new admissions are."""
        if self.observe(load):
            self.shed_new += 1
            raise Saturated("shedding new admissions at high watermark")


def validate_resource_bounds(max_connections, per_connection_buffer,
                             total_budget, inner_mtu, overhead):
    """Aggregate product bound + a full frame must always fit."""
    if max_connections <= 0 or per_connection_buffer <= 0 or total_budget <= 0:
        raise ValueError("bounds must be positive")
    if per_connection_buffer < inner_mtu + overhead:
        raise ValueError("buffer smaller than one full inner_mtu frame")
    if max_connections * per_connection_buffer > total_budget:
        raise ValueError("max_connections x buffer exceeds total budget")
    return True


def load_manifest():
    with open(os.path.join(HERE, "MANIFEST.json")) as f:
        return json.load(f)


def load_audit():
    with open(os.path.join(HERE, "resource-bounds-audit.v1.json")) as f:
        return json.load(f)


class TestAdmissionCap(unittest.TestCase):
    def test_global_cap_rejects_new_never_evicts_established(self):
        c = AdmissionController(2, 2)
        c.admit("a", "peer-1")
        c.admit("b", "peer-2")
        with self.assertRaises(Saturated):
            c.admit("c", "peer-3")
        self.assertEqual(c.active, 2)  # a and b untouched
        self.assertEqual(c.rejected_saturated, 1)

    def test_per_peer_cap_stops_one_peer_monopolising(self):
        c = AdmissionController(10, 2)
        c.admit("a", "peer-1")
        c.admit("b", "peer-1")
        with self.assertRaises(Saturated):
            c.admit("c", "peer-1")
        c.admit("d", "peer-2")  # other peers still admitted
        self.assertEqual(c.rejected_per_peer, 1)

    def test_freed_slot_admits_exactly_one(self):
        c = AdmissionController(1, 1)
        c.admit("a", "peer-1")
        c.release("a")
        c.admit("b", "peer-2")
        with self.assertRaises(Saturated):
            c.admit("c", "peer-3")

    def test_invalid_caps_rejected(self):
        for args in [(0, 1), (1, 0), (-1, 1), (2, 3)]:
            with self.assertRaises(ValueError):
                AdmissionController(*args)


class TestBoundedBuffer(unittest.TestCase):
    def test_stream_would_block_at_bound_and_retry_after_drain(self):
        b = BoundedBuffer(10)
        b.offer_stream(b"123456")
        with self.assertRaises(Saturated):
            b.offer_stream(b"12345")  # 6+5 > 10: nothing queued silently
        self.assertEqual(b.used, 6)
        self.assertEqual(b.drain(6), b"123456")
        b.offer_stream(b"12345")  # retry after drain succeeds
        self.assertEqual(b.drain(10), b"12345")

    def test_exact_capacity_admitted_one_byte_over_rejected(self):
        b = BoundedBuffer(4)
        b.offer_stream(b"abcd")
        with self.assertRaises(Saturated):
            b.offer_stream(b"e")

    def test_accepted_stream_data_fifo_never_lost_or_reordered(self):
        b = BoundedBuffer(100)
        for chunk in (b"aa", b"bb", b"cc"):
            b.offer_stream(chunk)
        self.assertEqual(b.drain(3), b"aab")
        self.assertEqual(b.drain(100), b"b cc".replace(b" ", b""))

    def test_datagram_dropped_whole_and_counted_never_truncated(self):
        b = BoundedBuffer(5)
        self.assertTrue(b.offer_datagram(b"12345"))
        self.assertFalse(b.offer_datagram(b"xyz"))
        self.assertEqual(b.dropped_datagrams, 1)
        self.assertEqual(b.drain(5), b"12345")  # no truncated remainder

    def test_slow_consumer_isolated_from_healthy_connection(self):
        pool = BufferPool(per_connection_bytes=10, total_bytes=100)
        pool.offer_stream("stalled", b"x" * 10)
        with self.assertRaises(Saturated):
            pool.offer_stream("stalled", b"y")
        pool.offer_stream("healthy", b"z" * 10)  # unaffected

    def test_aggregate_budget_bounds_sum_across_connections(self):
        pool = BufferPool(per_connection_bytes=10, total_bytes=15)
        pool.offer_stream("a", b"x" * 10)
        with self.assertRaises(Saturated):
            pool.offer_stream("b", b"y" * 10)  # per-conn ok, aggregate not
        pool.offer_stream("b", b"y" * 5)
        self.assertEqual(pool.total_used, 15)


class TestAggregateBudgetAndShedding(unittest.TestCase):
    def test_product_bound_validated_for_all_manifest_methods(self):
        methods = load_manifest()["methods"]
        self.assertEqual(len(methods), 49)
        for m in methods:
            inner_mtu = 1400 - m["overhead"]
            # Buffer holding 8 full frames, 16 connections, exact budget.
            buf = 8 * (inner_mtu + m["overhead"])
            self.assertTrue(validate_resource_bounds(
                16, buf, 16 * buf, inner_mtu, m["overhead"]))
            with self.assertRaises(ValueError):
                validate_resource_bounds(
                    17, buf, 16 * buf, inner_mtu, m["overhead"])

    def test_buffer_smaller_than_one_full_frame_rejected(self):
        with self.assertRaises(ValueError):
            validate_resource_bounds(1, 100, 10 ** 6, 1400, 60)

    def test_shedding_hysteresis_no_flapping_between_watermarks(self):
        s = Shedder(high=90, low=50)
        self.assertFalse(s.observe(80))
        self.assertTrue(s.observe(90))
        self.assertTrue(s.observe(80))   # still shedding: no flap
        self.assertTrue(s.observe(51))
        self.assertFalse(s.observe(50))  # recovered only at low watermark
        self.assertFalse(s.observe(80))

    def test_shedding_rejects_new_only_and_counts(self):
        s = Shedder(high=10, low=5)
        s.admit_new(3)
        with self.assertRaises(Saturated):
            s.admit_new(10)
        self.assertEqual(s.shed_new, 1)
        s.admit_new(5)

    def test_invalid_watermarks_rejected(self):
        for args in [(50, 50), (50, 60), (10, -1)]:
            with self.assertRaises(ValueError):
                Shedder(*args)


class TestAuditRecord(unittest.TestCase):
    def test_audit_gaps_owners_and_scope(self):
        a = load_audit()
        self.assertEqual(a["task"], "TW-CORE-64")
        self.assertEqual(a["author"], "Core Developer")
        self.assertEqual(a["methods_total"], 49)
        self.assertFalse(a["server_test_executed"])
        self.assertEqual(
            [g["id"] for g in a["gaps"]],
            ["concurrent-connection-cap-missing",
             "buffer-bound-and-backpressure-missing",
             "aggregate-budget-and-shedding-hysteresis-missing"])
        for g in a["gaps"]:
            self.assertTrue(g["evidence"] and g["fix"] and g["owner"])
        self.assertTrue(any(s["gap"] for s in a["scope_checked"]))
        self.assertTrue(a["not_executed"])

    def test_manifest_transport_mix_matches_audit(self):
        methods = load_manifest()["methods"]
        from collections import Counter
        self.assertEqual(Counter(m["transport"] for m in methods),
                         {"udp": 23, "raw-ip": 17, "tcp": 8, "icmp": 1})
        self.assertEqual(sum(1 for m in methods if m["userspace"]), 28)
        self.assertEqual(sum(1 for m in methods if m["layer"] == "L2"), 7)

    def test_no_ip_literals_in_audit(self):
        text = json.dumps(load_audit())
        self.assertIsNone(re.search(
            r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))


if __name__ == "__main__":
    unittest.main()
