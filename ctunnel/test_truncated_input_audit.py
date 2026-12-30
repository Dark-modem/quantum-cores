"""TW-CORE-62 (Core Developer): ctunnel truncated-input audit reference.

Executable reference semantics for the three gaps in
truncated-input-audit.v1.json: a partial frame/message at disconnect is
discarded whole and never delivered, an abrupt disconnect mid-handshake
aborts and wipes partial state (fresh restart only, never resume), and
oversized data is rejected on its declared length before buffering or
dropped whole above inner_mtu, never truncated-and-forwarded.

No runtime code exists on dev to patch and PR #70/#76 are QA-gated, so
this reference is the exact target for the contract amendment and any
future driver. All samples are synthetic; no network, no server.
"""

import json
import os
import struct
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HEADER = struct.Struct(">I")  # 4-byte big-endian length prefix
MAX_FRAME_BYTES = 65535  # cap: nothing legitimate exceeds a max inner payload


class TruncatedFrame(Exception):
    """EOF/disconnect arrived with a partial header or payload buffered."""


class OversizedFrame(Exception):
    """Declared length exceeds the cap; rejected on the header alone."""


class StreamPoisoned(Exception):
    """Input after a truncation/oversize error: no resync guessing."""


class FrameDecoder:
    """Length-prefixed reference decoder: complete frames only."""

    def __init__(self, max_frame_bytes=MAX_FRAME_BYTES):
        self.max_frame_bytes = max_frame_bytes
        self._buffer = bytearray()
        self._poisoned = False
        self.delivered = []

    def feed(self, chunk):
        if self._poisoned:
            raise StreamPoisoned("stream poisoned by earlier truncation/oversize")
        self._buffer += chunk
        frames = []
        while True:
            if len(self._buffer) < HEADER.size:
                break
            (declared,) = HEADER.unpack(bytes(self._buffer[: HEADER.size]))
            if declared > self.max_frame_bytes:
                # Rejected on the header, before any payload is buffered.
                self._poisoned = True
                self._buffer.clear()
                raise OversizedFrame(
                    "declared length %d exceeds cap %d" % (declared, self.max_frame_bytes)
                )
            if len(self._buffer) < HEADER.size + declared:
                break  # partial payload: deliver nothing yet
            start = HEADER.size
            frame = bytes(self._buffer[start : start + declared])
            del self._buffer[: start + declared]
            frames.append(frame)
            self.delivered.append(frame)
        return frames

    def eof(self):
        """Clean EOF only at a frame boundary; a partial is discarded."""
        if self._buffer:
            partial = len(self._buffer)
            self._buffer.clear()
            self._poisoned = True
            raise TruncatedFrame("disconnect with %d partial bytes buffered" % partial)
        return None


def encode(payload):
    return HEADER.pack(len(payload)) + payload


class HandshakeAborted(Exception):
    """Use of a session aborted by a mid-handshake disconnect."""


class HandshakeSession:
    """Reference handshake: established only after completion + both-ends
    data-plane observation; disconnect before that aborts and wipes."""

    STATES = ("init", "hello_sent", "auth_sent", "established", "aborted", "closed")

    def __init__(self):
        self.state = "init"
        self.session_material = None  # synthetic placeholder, never a secret
        self.data_plane_both_ends = False

    @property
    def is_up(self):
        return self.state == "established" and self.data_plane_both_ends

    def _require(self, *states):
        if self.state == "aborted":
            raise HandshakeAborted("aborted handshake cannot resume; start fresh")
        if self.state not in states:
            raise HandshakeAborted("invalid transition from %s" % self.state)

    def send_hello(self):
        self._require("init")
        self.state = "hello_sent"
        self.session_material = "partial-hello-material"

    def send_auth(self):
        self._require("hello_sent")
        self.state = "auth_sent"
        self.session_material = "partial-auth-material"

    def complete(self, data_plane_both_ends):
        self._require("auth_sent")
        self.state = "established"
        self.data_plane_both_ends = bool(data_plane_both_ends)
        self.session_material = "established-material"

    def disconnect(self):
        if self.state == "established":
            self.state = "closed"
        elif self.state != "closed":
            # Mid-handshake disconnect: abort, wipe partial material,
            # never up, never resumable.
            self.state = "aborted"
            self.session_material = None
            self.data_plane_both_ends = False
        return self.state


def admit_payload(payload, path_mtu, overhead):
    """Oversized payload is dropped whole, never truncated-and-forwarded."""
    inner_mtu = path_mtu - overhead
    if len(payload) > inner_mtu:
        return ("drop_whole", None)
    return ("admit", payload)


def load_json(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return json.load(fh)


class TestPartialFrame(unittest.TestCase):
    def test_complete_frame_delivered(self):
        dec = FrameDecoder()
        self.assertEqual(dec.feed(encode(b"hello")), [b"hello"])
        self.assertIsNone(dec.eof())

    def test_frame_split_across_chunks_delivered_once_complete(self):
        dec = FrameDecoder()
        wire = encode(b"split-me")
        self.assertEqual(dec.feed(wire[:3]), [])  # partial header
        self.assertEqual(dec.feed(wire[3:6]), [])  # partial payload
        self.assertEqual(dec.feed(wire[6:]), [b"split-me"])
        self.assertIsNone(dec.eof())

    def test_partial_payload_at_eof_discarded_never_delivered(self):
        dec = FrameDecoder()
        dec.feed(encode(b"complete") + encode(b"truncated-payload")[:8])
        with self.assertRaises(TruncatedFrame):
            dec.eof()
        self.assertEqual(dec.delivered, [b"complete"])  # partial never delivered

    def test_partial_header_at_eof_discarded(self):
        dec = FrameDecoder()
        dec.feed(b"\x00\x00")
        with self.assertRaises(TruncatedFrame):
            dec.eof()
        self.assertEqual(dec.delivered, [])

    def test_no_resync_guess_after_truncation(self):
        dec = FrameDecoder()
        dec.feed(encode(b"partial")[:6])
        with self.assertRaises(TruncatedFrame):
            dec.eof()
        with self.assertRaises(StreamPoisoned):
            dec.feed(encode(b"later"))


class TestOversizedData(unittest.TestCase):
    def test_oversized_declared_length_rejected_on_header_alone(self):
        dec = FrameDecoder(max_frame_bytes=1024)
        with self.assertRaises(OversizedFrame):
            dec.feed(HEADER.pack(1025))  # no payload sent at all
        self.assertEqual(dec.delivered, [])

    def test_huge_declared_length_rejected_without_buffering_payload(self):
        dec = FrameDecoder()
        with self.assertRaises(OversizedFrame):
            dec.feed(HEADER.pack(2**32 - 1))
        with self.assertRaises(StreamPoisoned):
            dec.feed(encode(b"x"))

    def test_frame_at_exact_cap_admitted(self):
        dec = FrameDecoder(max_frame_bytes=8)
        self.assertEqual(dec.feed(encode(b"12345678")), [b"12345678"])
        self.assertIsNone(dec.eof())

    def test_oversized_payload_dropped_whole_for_every_manifest_method(self):
        manifest = load_json("MANIFEST.json")
        methods = manifest["methods"]
        self.assertEqual(len(methods), 49)
        for method in methods:
            inner = 1500 - method["overhead"]
            action, out = admit_payload(b"x" * inner, 1500, method["overhead"])
            self.assertEqual((action, len(out)), ("admit", inner), method["name"])
            action, out = admit_payload(b"x" * (inner + 1), 1500, method["overhead"])
            self.assertEqual((action, out), ("drop_whole", None), method["name"])


class TestMidHandshakeDisconnect(unittest.TestCase):
    def test_disconnect_at_each_pre_established_state_aborts_and_wipes(self):
        for steps in ([], ["send_hello"], ["send_hello", "send_auth"]):
            session = HandshakeSession()
            for step in steps:
                getattr(session, step)()
            self.assertEqual(session.disconnect(), "aborted")
            self.assertIsNone(session.session_material)
            self.assertFalse(session.is_up)

    def test_aborted_handshake_cannot_resume(self):
        session = HandshakeSession()
        session.send_hello()
        session.disconnect()
        with self.assertRaises(HandshakeAborted):
            session.send_auth()
        with self.assertRaises(HandshakeAborted):
            session.complete(data_plane_both_ends=True)
        self.assertFalse(session.is_up)

    def test_established_requires_both_ends_data_plane(self):
        session = HandshakeSession()
        session.send_hello()
        session.send_auth()
        session.complete(data_plane_both_ends=False)
        self.assertFalse(session.is_up)  # local completion alone is not health
        session.data_plane_both_ends = True
        self.assertTrue(session.is_up)

    def test_disconnect_after_established_closes_not_aborts(self):
        session = HandshakeSession()
        session.send_hello()
        session.send_auth()
        session.complete(data_plane_both_ends=True)
        self.assertEqual(session.disconnect(), "closed")
        self.assertFalse(session.is_up)

    def test_fresh_session_after_abort_can_establish(self):
        first = HandshakeSession()
        first.send_hello()
        first.disconnect()
        retry = HandshakeSession()  # fresh handshake, not a resume
        retry.send_hello()
        retry.send_auth()
        retry.complete(data_plane_both_ends=True)
        self.assertTrue(retry.is_up)


class TestAuditRecord(unittest.TestCase):
    def test_audit_record_consistency(self):
        audit = load_json("truncated-input-audit.v1.json")
        self.assertEqual(audit["task"], "TW-CORE-62")
        self.assertEqual(audit["author"], "Core Developer")
        self.assertEqual(audit["dev_head"], "13ee2c3863f680bd1150a7368c81b4d656f1b1ff")
        self.assertEqual(audit["methods_total"], 49)
        self.assertFalse(audit["server_test_executed"])
        gap_ids = [gap["id"] for gap in audit["gaps"]]
        self.assertEqual(
            gap_ids,
            [
                "partial-frame-delivery-undefined",
                "mid-handshake-disconnect-undefined",
                "oversized-data-bound-missing",
            ],
        )
        for gap in audit["gaps"]:
            self.assertTrue(gap["evidence"] and gap["fix"] and gap["owner"])
        self.assertGreaterEqual(len(audit["not_executed"]), 4)
        for item in audit["not_executed"]:
            self.assertTrue(item["what"] and item["why"] and item["owner"])

    def test_no_ip_literals_in_audit_record(self):
        import re

        text = json.dumps(load_json("truncated-input-audit.v1.json"))
        self.assertIsNone(re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))


if __name__ == "__main__":
    unittest.main()
