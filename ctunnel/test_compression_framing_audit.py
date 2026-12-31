"""TW-CORE-111 reference model: ctunnel compression / framing-overhead audit.

Compression is out of current scope; this model locks the safe rules so a
future implementation cannot silently compress ciphertext, expand
incompressible data, trust overhead=0, or emit unbounded frames.
"""
import json
import pathlib
import unittest

AUDIT = pathlib.Path(__file__).with_name("compression-framing-audit.v1.json")

MAX_DECOMPRESSED = 1 << 20          # decompression-bomb cap (bytes)
MIN_COMPRESS_BYTES = 256            # below this, framing eats any gain
MIN_GAIN_RATIO = 0.05               # must shrink by at least 5%


def decide_compression(payload_len, compressed_len, *, enabled=False,
                       already_encrypted=False):
    """Return True only for an explicitly enabled, worthwhile compression."""
    if not enabled:
        return False                # current scope: compression is off
    if already_encrypted:
        return False                # AEAD ciphertext does not shrink
    if payload_len < MIN_COMPRESS_BYTES:
        return False
    if compressed_len >= payload_len:
        return False                # incompressible: store raw, never expand
    return (payload_len - compressed_len) / payload_len >= MIN_GAIN_RATIO


def check_decompressed(size):
    if size > MAX_DECOMPRESSED:
        raise ValueError("decompressed size exceeds cap")
    return size


def effective_payload(mtu, overhead):
    """Payload budget for one frame; overhead=0/None means unknown."""
    if overhead is None or overhead == 0:
        raise ValueError("overhead unknown (0 is not a measurement)")
    if overhead >= mtu:
        raise ValueError("overhead leaves no payload")
    return mtu - overhead


def overhead_ratio(payload_len, overhead):
    if payload_len <= 0:
        raise ValueError("payload must be positive")
    return overhead / (payload_len + overhead)


def frame_plan(write_len, max_frame_payload):
    """Split one write into bounded frames; never one unbounded frame."""
    if max_frame_payload <= 0:
        raise ValueError("max frame payload must be positive")
    frames, left = [], write_len
    while left > 0:
        take = min(left, max_frame_payload)
        frames.append(take)
        left -= take
    return frames


def coalesce(sizes, max_count, max_bytes):
    """Bound batching by both packet count and total bytes."""
    batches, cur, cur_bytes = [], [], 0
    for s in sizes:
        if cur and (len(cur) >= max_count or cur_bytes + s > max_bytes):
            batches.append(cur)
            cur, cur_bytes = [], 0
        cur.append(s)
        cur_bytes += s
    if cur:
        batches.append(cur)
    return batches


class CompressionFramingAuditTest(unittest.TestCase):
    def test_audit_records_compression_out_of_scope_and_three_gaps(self):
        audit = json.loads(AUDIT.read_text())
        self.assertFalse(audit["compression_in_current_scope"])
        self.assertEqual([g["id"] for g in audit["gaps"]], ["G1", "G2", "G3"])
        self.assertTrue(audit["not_executed"])

    def test_compression_off_by_default_and_never_on_ciphertext(self):
        self.assertFalse(decide_compression(10000, 100))
        self.assertFalse(decide_compression(10000, 100, enabled=True,
                                            already_encrypted=True))

    def test_incompressible_or_marginal_data_stored_raw(self):
        self.assertFalse(decide_compression(10000, 10050, enabled=True))
        self.assertFalse(decide_compression(10000, 9900, enabled=True))
        self.assertFalse(decide_compression(100, 10, enabled=True))
        self.assertTrue(decide_compression(10000, 4000, enabled=True))

    def test_decompression_bomb_capped(self):
        self.assertEqual(check_decompressed(MAX_DECOMPRESSED), MAX_DECOMPRESSED)
        with self.assertRaises(ValueError):
            check_decompressed(MAX_DECOMPRESSED + 1)

    def test_zero_overhead_is_unknown_not_a_budget(self):
        for bad in (0, None):
            with self.assertRaises(ValueError):
                effective_payload(1500, bad)
        self.assertEqual(effective_payload(1500, 82), 1418)   # faketcp
        with self.assertRaises(ValueError):
            effective_payload(100, 100)

    def test_small_packet_overhead_is_surfaced(self):
        # 64-byte payload on faketcp (overhead 82): most of the wire is framing.
        self.assertGreater(overhead_ratio(64, 82), 0.56)
        self.assertLess(overhead_ratio(1400, 82), 0.06)

    def test_frames_are_bounded_and_coalescing_is_capped(self):
        self.assertEqual(frame_plan(3000, 1418), [1418, 1418, 164])
        self.assertEqual(frame_plan(0, 1418), [])
        batches = coalesce([100] * 10, max_count=4, max_bytes=10000)
        self.assertEqual([len(b) for b in batches], [4, 4, 2])
        batches = coalesce([600, 600, 600], max_count=10, max_bytes=1000)
        self.assertEqual(batches, [[600], [600], [600]])


if __name__ == "__main__":
    unittest.main()
