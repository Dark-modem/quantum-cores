"""TW-CORE-105 reference model: ctunnel MTU / fragmentation semantics.

Executable target for the audit in mtu-fragmentation-audit.v1.json.
Not runtime code: dev ctunnel has no packet path yet.
"""
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
IPV4_MIN, IPV6_MIN = 576, 1280


def resolve_inner_mtu(path_mtu, overhead, configured=0, inner_ipver="v4"):
    bound = path_mtu - overhead
    floor = IPV6_MIN if inner_ipver == "v6" else IPV4_MIN
    inner = configured or bound
    if inner > bound:
        raise ValueError(f"config_invalid: inner_mtu {inner} > path_mtu {path_mtu} - overhead {overhead}")
    if inner < floor:
        raise ValueError(f"config_invalid: inner_mtu {inner} < {inner_ipver} minimum {floor}")
    return inner


def oversize_disposition(size, inner_mtu, df):
    if size <= inner_mtu:
        return ("forward", None)
    if df:
        return ("drop", {"cause": "mtu_exceeded", "ptb_mtu": inner_mtu})
    return ("fragment_inner", {"fragment_mtu": inner_mtu})


class Reassembly:
    def __init__(self, max_bytes=65535, max_fragments=64, timeout=30):
        self.max_bytes, self.max_fragments, self.timeout = max_bytes, max_fragments, timeout
        self.parts, self.total, self.started = {}, 0, None

    def add(self, offset, data, now):
        if self.started is None:
            self.started = now
        if now - self.started > self.timeout:
            return "drop_timeout"
        if any(offset < o + len(d) and o < offset + len(data) for o, d in self.parts.items()):
            return "drop_overlap"
        if len(self.parts) >= self.max_fragments or self.total + len(data) > self.max_bytes:
            return "drop_cap"
        self.parts[offset] = data
        self.total += len(data)
        return "accepted"


class Pmtu:
    def __init__(self, inner_mtu, floor=IPV4_MIN):
        self.inner_mtu, self.floor = inner_mtu, floor

    def on_blackhole(self, probed_ok_mtu):
        self.inner_mtu = max(self.floor, min(self.inner_mtu, probed_ok_mtu))
        return self.inner_mtu


class MtuAuditTest(unittest.TestCase):
    def test_audit_file_has_three_gaps(self):
        with open(os.path.join(HERE, "mtu-fragmentation-audit.v1.json")) as f:
            audit = json.load(f)
        self.assertEqual(audit["task"], "TW-CORE-105")
        self.assertEqual(len(audit["gaps"]), 3)
        for gap in audit["gaps"]:
            self.assertTrue(gap["evidence"] and gap["fix"] and gap["owner"])

    def test_default_inner_mtu_is_path_minus_overhead(self):
        self.assertEqual(resolve_inner_mtu(1500, 82), 1418)   # faketcp overhead
        self.assertEqual(resolve_inner_mtu(1500, 60), 1440)   # wireguard overhead
        self.assertEqual(resolve_inner_mtu(1492, 24), 1468)   # PPPoE path, gre

    def test_oversized_configured_inner_mtu_rejected(self):
        with self.assertRaises(ValueError):
            resolve_inner_mtu(1500, 82, configured=1500)
        with self.assertRaises(ValueError):
            resolve_inner_mtu(1500, 20, configured=9000)

    def test_ipv6_minimum_enforced(self):
        with self.assertRaises(ValueError):
            resolve_inner_mtu(1500, 40, configured=576, inner_ipver="v6")
        self.assertEqual(resolve_inner_mtu(1500, 40, inner_ipver="v6"), 1460)

    def test_oversize_df_drops_with_ptb_not_silent_fragment(self):
        action, detail = oversize_disposition(1500, 1418, df=True)
        self.assertEqual(action, "drop")
        self.assertEqual(detail, {"cause": "mtu_exceeded", "ptb_mtu": 1418})
        self.assertEqual(oversize_disposition(1418, 1418, df=True), ("forward", None))

    def test_oversize_without_df_fragments_inner_only(self):
        action, detail = oversize_disposition(1500, 1418, df=False)
        self.assertEqual((action, detail["fragment_mtu"]), ("fragment_inner", 1418))

    def test_reassembly_bounded_overlap_and_timeout(self):
        r = Reassembly(max_bytes=100, max_fragments=2, timeout=30)
        self.assertEqual(r.add(0, b"x" * 60, now=0), "accepted")
        self.assertEqual(r.add(30, b"y" * 10, now=1), "drop_overlap")
        self.assertEqual(r.add(60, b"y" * 60, now=1), "drop_cap")
        self.assertEqual(r.add(60, b"y" * 40, now=31), "drop_timeout")

    def test_blackhole_lowers_inner_mtu_to_floor(self):
        p = Pmtu(1440)
        self.assertEqual(p.on_blackhole(1280), 1280)
        self.assertEqual(p.on_blackhole(400), IPV4_MIN)


if __name__ == "__main__":
    unittest.main()
