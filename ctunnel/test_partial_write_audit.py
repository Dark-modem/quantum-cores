"""TW-CORE-74 (Core Developer): ctunnel partial-write / large-payload audit.

Reference semantics for the three gaps flagged in partial-write-audit.v1.json.
dev ctunnel/ holds only MANIFEST.json + NOTICE.md (no Quantum-side write
code), so this pins the contract the driver/engine must satisfy, as the
amendment target after the separate QA ruling. All payloads synthetic.
"""
import hashlib
import json
import os
import random
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# --- reference semantics -------------------------------------------------
MAX_CHUNK = 65536            # largest single sink write / frame
MAX_PAYLOAD = 16 * 1024 * 1024
MAX_INFLIGHT_CHUNKS = 4      # backpressure bound for a slow peer
WRITE_DEADLINE_S = 30.0      # total budget for one payload
MAX_STALLS = 100             # zero-progress / would-block stalls before error


class WriteError(Exception):
    def __init__(self, code, bytes_written=0):
        super().__init__(code)
        self.code = code
        self.bytes_written = bytes_written


class WouldBlock(Exception):
    pass


class Interrupted(Exception):
    pass


class SinkError(Exception):
    pass


class Writer:
    """One stream. write_all either lands every byte exactly once in
    order, or raises WriteError saying exactly how many bytes landed."""

    def __init__(self, sink):
        self.sink = sink          # sink.write(bytes) -> int accepted
        self.poisoned = False
        self.inflight = 0
        self.max_inflight_seen = 0

    def write_all(self, payload):
        if self.poisoned:
            raise WriteError("stream_poisoned", 0)
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise WriteError("invalid_payload", 0)
        payload = bytes(payload)
        if len(payload) > MAX_PAYLOAD:
            raise WriteError("payload_too_large", 0)  # before any byte
        written = 0
        stalls = 0
        while written < len(payload):
            chunk = payload[written:written + MAX_CHUNK]
            try:
                n = self.sink.write(chunk)
            except (WouldBlock, Interrupted):
                stalls += 1
                if stalls > MAX_STALLS:
                    return self._fail(written, stall=True)
                continue
            except SinkError:
                return self._fail(written)
            if n is None or n < 0 or n > len(chunk):
                return self._fail(written)  # lying sink: never trust it
            if n == 0:
                stalls += 1
                if stalls > MAX_STALLS:
                    return self._fail(written, stall=True)
                continue
            stalls = 0
            written += n  # short write: loop on the remainder, never resend
        return written

    def _fail(self, written, stall=False):
        if written == 0 and not stall:
            raise WriteError("write_failed_before_payload", 0)  # retryable
        # Bytes already accepted must never be duplicated by a whole-payload
        # retry, and the true offset is unknowable to the caller: poison.
        self.poisoned = True
        code = "write_no_progress" if stall else "write_failed_mid_payload"
        raise WriteError(code, written)

    def write_chunked(self, payload, ack):
        """Send in MAX_CHUNK frames, at most MAX_INFLIGHT_CHUNKS unacked.
        ack() is called by the peer to release one in-flight slot."""
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise WriteError("invalid_payload", 0)
        payload = bytes(payload)
        if len(payload) > MAX_PAYLOAD:
            raise WriteError("payload_too_large", 0)
        sent = 0
        for off in range(0, len(payload), MAX_CHUNK):
            while self.inflight >= MAX_INFLIGHT_CHUNKS:
                ack(self)  # backpressure: wait for the peer, do not buffer on
            frame = payload[off:off + MAX_CHUNK]
            self.inflight += 1
            self.max_inflight_seen = max(self.max_inflight_seen, self.inflight)
            sent += self.write_all(frame)
        return sent


# --- fake sinks ------------------------------------------------------------
class CollectingSink:
    def __init__(self, cap=None):
        self.data = bytearray()
        self.cap = cap  # max bytes accepted per write (short writes)
        self.writes = 0

    def write(self, chunk):
        self.writes += 1
        n = len(chunk) if self.cap is None else min(self.cap, len(chunk))
        self.data += chunk[:n]
        return n


class FlakySink(CollectingSink):
    """Raises the given exceptions on the first `times` writes."""

    def __init__(self, exc, times, cap=None):
        super().__init__(cap)
        self.exc, self.times = exc, times

    def write(self, chunk):
        if self.times > 0:
            self.times -= 1
            raise self.exc
        return super().write(chunk)


class FailAfterSink(CollectingSink):
    """Accepts `budget` bytes in total, then errors mid-payload."""

    def __init__(self, budget):
        super().__init__()
        self.budget = budget

    def write(self, chunk):
        if self.budget <= 0:
            raise SinkError("boom")
        n = min(self.budget, len(chunk))
        self.budget -= n
        self.data += chunk[:n]
        return n


def pattern(n, seed=74):
    rnd = random.Random(seed)
    return bytes(rnd.randrange(256) for _ in range(n))


class PartialWriteTests(unittest.TestCase):
    def test_short_writes_loop_until_complete_in_order(self):
        payload = pattern(100_000)
        sink = CollectingSink(cap=999)
        self.assertEqual(Writer(sink).write_all(payload), len(payload))
        self.assertEqual(bytes(sink.data), payload)  # no loss/dup/reorder

    def test_one_byte_writes_large_payload_byte_exact(self):
        payload = pattern(50_000)
        sink = CollectingSink(cap=1)
        Writer(sink).write_all(payload)
        self.assertEqual(hashlib.sha256(bytes(sink.data)).hexdigest(),
                         hashlib.sha256(payload).hexdigest())

    def test_empty_payload_is_noop_success(self):
        sink = CollectingSink()
        self.assertEqual(Writer(sink).write_all(b""), 0)
        self.assertEqual(sink.writes, 0)

    def test_would_block_and_eintr_retried_then_succeed(self):
        for exc in (WouldBlock(), Interrupted()):
            sink = FlakySink(exc, times=5, cap=10)
            payload = pattern(1_000)
            self.assertEqual(Writer(sink).write_all(payload), len(payload))
            self.assertEqual(bytes(sink.data), payload)

    def test_zero_progress_is_explicit_error_not_spin(self):
        sink = CollectingSink(cap=0)
        with self.assertRaises(WriteError) as cm:
            Writer(sink).write_all(b"x" * 10)
        self.assertEqual(cm.exception.code, "write_no_progress")
        self.assertEqual(cm.exception.bytes_written, 0)
        self.assertLessEqual(sink.writes, MAX_STALLS + 1)  # bounded

    def test_persistent_would_block_errors_explicitly(self):
        sink = FlakySink(WouldBlock(), times=10_000)
        with self.assertRaises(WriteError) as cm:
            Writer(sink).write_all(b"x" * 10)
        self.assertEqual(cm.exception.code, "write_no_progress")

    def test_mid_write_error_reports_bytes_and_poisons(self):
        payload = pattern(10_000)
        sink = FailAfterSink(budget=4_321)
        writer = Writer(sink)
        with self.assertRaises(WriteError) as cm:
            writer.write_all(payload)
        self.assertEqual(cm.exception.code, "write_failed_mid_payload")
        self.assertEqual(cm.exception.bytes_written, 4_321)
        # accepted prefix present exactly once: no whole-payload retry dup
        self.assertEqual(bytes(sink.data), payload[:4_321])
        with self.assertRaises(WriteError) as cm2:
            writer.write_all(payload)  # resume/retry on same stream refused
        self.assertEqual(cm2.exception.code, "stream_poisoned")
        self.assertEqual(bytes(sink.data), payload[:4_321])

    def test_error_before_first_byte_is_retryable(self):
        sink = FlakySink(SinkError("down"), times=1)
        writer = Writer(sink)
        with self.assertRaises(WriteError) as cm:
            writer.write_all(b"hello")
        self.assertEqual(cm.exception.code, "write_failed_before_payload")
        self.assertEqual(cm.exception.bytes_written, 0)
        self.assertFalse(writer.poisoned)
        self.assertEqual(writer.write_all(b"hello"), 5)  # safe retry
        self.assertEqual(bytes(sink.data), b"hello")     # exactly once

    def test_oversize_rejected_before_any_byte(self):
        sink = CollectingSink()
        with self.assertRaises(WriteError) as cm:
            Writer(sink).write_all(b"x" * (MAX_PAYLOAD + 1))
        self.assertEqual(cm.exception.code, "payload_too_large")
        self.assertEqual(sink.writes, 0)
        self.assertEqual(len(sink.data), 0)

    def test_invalid_payload_rejected_before_any_byte(self):
        sink = CollectingSink()
        for bad in ("text", 123, None, ["x"]):
            with self.assertRaises(WriteError) as cm:
                Writer(sink).write_all(bad)
            self.assertEqual(cm.exception.code, "invalid_payload")
        self.assertEqual(sink.writes, 0)

    def test_lying_sink_never_trusted(self):
        class LyingSink:
            def write(self, chunk):
                return len(chunk) + 1  # claims more than offered
        with self.assertRaises(WriteError):
            Writer(LyingSink()).write_all(b"abc")


class LargePayloadTests(unittest.TestCase):
    def test_chunking_preserves_order_exactly_once(self):
        payload = pattern(MAX_CHUNK * 3 + 123)  # partial final chunk
        sink = CollectingSink(cap=7_777)        # sink fragments further
        writer = Writer(sink)
        sent = writer.write_chunked(payload, ack=lambda w: setattr(
            w, "inflight", max(0, w.inflight - 1)))
        self.assertEqual(sent, len(payload))
        self.assertEqual(bytes(sink.data), payload)

    def test_reassembly_independent_of_chunk_boundaries(self):
        payload = pattern(200_000)
        for cap in (1, 13, 4096, MAX_CHUNK, None):
            sink = CollectingSink(cap=cap)
            Writer(sink).write_all(payload)
            self.assertEqual(bytes(sink.data), payload, f"cap={cap}")

    def test_backpressure_bounds_inflight_chunks(self):
        payload = pattern(MAX_CHUNK * 10)
        sink = CollectingSink()
        writer = Writer(sink)
        acks = []

        def ack(w):
            acks.append(w.inflight)
            w.inflight -= 1

        writer.write_chunked(payload, ack=ack)
        self.assertLessEqual(writer.max_inflight_seen, MAX_INFLIGHT_CHUNKS)
        self.assertEqual(bytes(sink.data), payload)

    def test_max_payload_boundary_accepted(self):
        sink = CollectingSink()
        payload = b"\xab" * MAX_PAYLOAD
        self.assertEqual(Writer(sink).write_all(payload), MAX_PAYLOAD)
        self.assertEqual(bytes(sink.data), payload)


class AuditRecordTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "partial-write-audit.v1.json")) as f:
            self.audit = json.load(f)

    def test_audit_identity_and_dev_head(self):
        self.assertEqual(self.audit["task"], "TW-CORE-74")
        self.assertEqual(self.audit["role"], "Core Developer")
        self.assertEqual(self.audit["dev_head"],
                         "13ee2c3863f680bd1150a7368c81b4d656f1b1ff")
        self.assertEqual(self.audit["evidence"]["dev_ctunnel_files"],
                         ["ctunnel/MANIFEST.json", "ctunnel/NOTICE.md"])
        self.assertEqual(self.audit["evidence"]["dev_go_files"], 0)

    def test_three_gaps_with_owners(self):
        gaps = self.audit["gaps"]
        self.assertEqual(len(gaps), 3)
        for gap in gaps:
            self.assertTrue(gap["id"] and gap["detail"] and gap["fix"])
            self.assertIn("Core Developer", gap["owner"])

    def test_contract_values_match_reference(self):
        c = self.audit["contract"]
        self.assertEqual(c["max_chunk_bytes"], MAX_CHUNK)
        self.assertEqual(c["max_payload_bytes"], MAX_PAYLOAD)
        self.assertEqual(c["max_inflight_chunks"], MAX_INFLIGHT_CHUNKS)
        codes = {e["code"] for e in self.audit["error_codes"]}
        self.assertEqual(codes, {"payload_too_large", "invalid_payload",
                                 "write_no_progress",
                                 "write_failed_mid_payload",
                                 "write_failed_before_payload",
                                 "stream_poisoned"})

    def test_not_executed_explicit(self):
        items = self.audit["not_executed"]
        self.assertEqual(len(items), 3)
        for item in items:
            self.assertTrue(item["item"] and item["reason"] and item["owner"])


if __name__ == "__main__":
    unittest.main()
