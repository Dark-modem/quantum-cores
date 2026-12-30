"""TW-CORE-68 (Core Developer): ctunnel abrupt peer disconnect (RST) and
half-closed connection audit -- executable reference semantics.

Audited on fresh dev 13ee2c3863f6: ctunnel/ holds only MANIFEST.json +
NOTICE.md (zero .go in the 34-blob dev tree, no connection code).
half-close, RST, keepalive, dead-peer, teardown, drain and linger occur
zero times across dev, hardening/checklist (#70), execution contract (#76)
and audits #77-#83. Earlier audits do not cover this: #77 resource leak on
local error paths, #79 concurrency (double-close/use-after-close races),
#81 truncated input / mid-handshake disconnect (partial frames, aborted
handshake cannot resume), #82 resource bounds, #83 auth rejection. None
defines what an *established* connection does when the peer half-closes
(FIN one direction), resets abruptly (RST), or silently vanishes
(half-open: power loss / NAT expiry, no FIN/RST ever arrives).

This file encodes the target semantics for the contract amendment:
  1. half-close: peer EOF stops reads, in-flight outbound data drains,
     then our write side closes; a drain deadline force-closes a peer
     that never completes the close;
  2. abrupt reset / dead peer: RST closes immediately with a distinct
     internal error code, buffered data is discarded and counted, and a
     keepalive/idle bound reaps half-open connections within a deadline;
  3. teardown guarantee: cleanup runs exactly once on every path,
     resources (connection, goroutine-equivalent workers, session
     material) are released/wiped, error codes distinguish clean EOF /
     peer reset / peer timeout / local close internally, and reconnect
     always requires fresh authentication (no resume of old material).
All samples are synthetic.
"""

import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class ConnectionClosed(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Connection:
    """Reference established-connection teardown semantics."""

    def __init__(self, drain_deadline=30, keepalive_interval=15, max_missed_probes=3):
        self.state = "open"  # open | peer_half_closed | closed
        self.drain_deadline = drain_deadline
        self.keepalive_interval = keepalive_interval
        self.max_missed_probes = max_missed_probes
        self.outbound = []            # queued frames not yet sent
        self.sent = []
        self.discarded = 0            # frames discarded on abrupt teardown
        self.session_material = "synthetic-established-material"
        self.workers_alive = 2        # read+write goroutine equivalents
        self.cleanup_runs = 0
        self.close_code = None
        self._half_closed_at = None
        self._last_peer_activity = 0
        self._missed_probes = 0

    # -- data path ------------------------------------------------------
    def queue(self, frame):
        if self.state == "closed":
            raise ConnectionClosed(self.close_code)
        self.outbound.append(frame)

    def flush(self):
        self.sent.extend(self.outbound)
        self.outbound = []
        if self.state == "peer_half_closed":
            self._close("clean_eof")

    def peer_activity(self, now):
        self._last_peer_activity = now
        self._missed_probes = 0

    # -- peer events ----------------------------------------------------
    def peer_fin(self, now):
        """Half-close: peer will send no more; we may still drain."""
        if self.state != "open":
            return
        self.state = "peer_half_closed"
        self._half_closed_at = now
        if not self.outbound:
            self._close("clean_eof")

    def peer_rst(self, now):
        """Abrupt reset: immediate teardown, buffered data discarded."""
        if self.state == "closed":
            return
        self.discarded += len(self.outbound)
        self.outbound = []
        self._close("peer_reset")

    def local_close(self, now):
        if self.state == "closed":
            return
        self.discarded += len(self.outbound)
        self.outbound = []
        self._close("local_close")

    # -- timers ---------------------------------------------------------
    def tick(self, now):
        if self.state == "closed":
            return
        if self.state == "peer_half_closed" and now - self._half_closed_at >= self.drain_deadline:
            self.discarded += len(self.outbound)
            self.outbound = []
            self._close("drain_timeout")
            return
        if self.state == "open" and now - self._last_peer_activity >= self.keepalive_interval:
            self._missed_probes += 1
            self._last_peer_activity = now  # next probe one interval later
            if self._missed_probes >= self.max_missed_probes:
                self.discarded += len(self.outbound)
                self.outbound = []
                self._close("peer_timeout")

    # -- teardown -------------------------------------------------------
    def _close(self, code):
        if self.state == "closed":
            return
        self.state = "closed"
        self.close_code = code
        self.cleanup_runs += 1
        self.workers_alive = 0
        self.session_material = None

    def reconnect(self):
        """Old material never resumes; fresh auth is always required."""
        raise ConnectionClosed("fresh_auth_required")


def load_methods():
    with open(os.path.join(HERE, "MANIFEST.json")) as fh:
        return json.load(fh)["methods"]


class ManifestSurfaceTests(unittest.TestCase):
    def test_manifest_has_no_disconnect_fields_today(self):
        methods = load_methods()
        self.assertEqual(len(methods), 49)
        for m in methods:
            for field in ("keepalive", "idle_timeout", "half_close", "teardown"):
                self.assertNotIn(field, m)


class HalfCloseTests(unittest.TestCase):
    def test_fin_with_empty_queue_closes_clean(self):
        c = Connection()
        c.peer_fin(now=0)
        self.assertEqual((c.state, c.close_code), ("closed", "clean_eof"))

    def test_fin_drains_inflight_then_closes_clean(self):
        c = Connection()
        c.queue("f1"); c.queue("f2")
        c.peer_fin(now=0)
        self.assertEqual(c.state, "peer_half_closed")
        c.flush()
        self.assertEqual(c.sent, ["f1", "f2"])
        self.assertEqual((c.state, c.close_code), ("closed", "clean_eof"))
        self.assertEqual(c.discarded, 0)

    def test_drain_deadline_force_closes_stuck_half_close(self):
        c = Connection(drain_deadline=30)
        c.queue("stuck")
        c.peer_fin(now=0)
        c.tick(now=29)
        self.assertEqual(c.state, "peer_half_closed")
        c.tick(now=30)
        self.assertEqual((c.state, c.close_code), ("closed", "drain_timeout"))
        self.assertEqual(c.discarded, 1)

    def test_rst_during_half_close_wins_immediately(self):
        c = Connection()
        c.queue("f1")
        c.peer_fin(now=0)
        c.peer_rst(now=1)
        self.assertEqual((c.state, c.close_code), ("closed", "peer_reset"))
        self.assertEqual(c.discarded, 1)
        self.assertEqual(c.sent, [])


class AbruptDisconnectTests(unittest.TestCase):
    def test_rst_discards_buffered_and_reports_peer_reset(self):
        c = Connection()
        c.queue("f1"); c.queue("f2"); c.queue("f3")
        c.peer_rst(now=0)
        self.assertEqual(c.close_code, "peer_reset")
        self.assertEqual(c.discarded, 3)
        self.assertEqual(c.sent, [])

    def test_dead_peer_reaped_by_keepalive_bound(self):
        c = Connection(keepalive_interval=15, max_missed_probes=3)
        c.peer_activity(now=0)
        for t in (15, 30):
            c.tick(now=t)
            self.assertEqual(c.state, "open")
        c.tick(now=45)
        self.assertEqual((c.state, c.close_code), ("closed", "peer_timeout"))

    def test_peer_activity_resets_missed_probes(self):
        c = Connection(keepalive_interval=15, max_missed_probes=3)
        c.tick(now=15); c.tick(now=30)
        c.peer_activity(now=31)
        c.tick(now=46); c.tick(now=61)
        self.assertEqual(c.state, "open")

    def test_error_codes_distinguish_teardown_causes(self):
        codes = set()
        for make in (
            lambda c: c.peer_fin(now=0),
            lambda c: c.peer_rst(now=0),
            lambda c: c.local_close(now=0),
        ):
            c = Connection(); make(c); codes.add(c.close_code)
        c = Connection(keepalive_interval=1, max_missed_probes=1)
        c.tick(now=1); codes.add(c.close_code)
        self.assertEqual(codes, {"clean_eof", "peer_reset", "local_close", "peer_timeout"})


class TeardownGuaranteeTests(unittest.TestCase):
    def test_cleanup_exactly_once_on_every_path(self):
        for events in (
            [lambda c: c.peer_fin(0), lambda c: c.peer_rst(1), lambda c: c.local_close(2)],
            [lambda c: c.peer_rst(0), lambda c: c.peer_fin(1), lambda c: c.tick(999)],
            [lambda c: c.local_close(0), lambda c: c.peer_rst(1)],
        ):
            c = Connection()
            for ev in events:
                ev(c)
            self.assertEqual(c.cleanup_runs, 1)
            self.assertEqual(c.workers_alive, 0)
            self.assertIsNone(c.session_material)

    def test_no_worker_or_material_leak_after_rst(self):
        c = Connection()
        c.queue("f1")
        c.peer_rst(now=0)
        self.assertEqual(c.workers_alive, 0)
        self.assertIsNone(c.session_material)

    def test_write_after_close_raises_with_close_code(self):
        c = Connection()
        c.peer_rst(now=0)
        with self.assertRaises(ConnectionClosed) as ctx:
            c.queue("late")
        self.assertEqual(ctx.exception.code, "peer_reset")

    def test_reconnect_requires_fresh_auth_never_resume(self):
        c = Connection()
        c.peer_rst(now=0)
        with self.assertRaises(ConnectionClosed) as ctx:
            c.reconnect()
        self.assertEqual(ctx.exception.code, "fresh_auth_required")
        self.assertIsNone(c.session_material)

    def test_tick_after_close_is_noop(self):
        c = Connection()
        c.peer_fin(now=0)
        c.tick(now=10_000)
        self.assertEqual(c.cleanup_runs, 1)
        self.assertEqual(c.close_code, "clean_eof")


if __name__ == "__main__":
    unittest.main()
