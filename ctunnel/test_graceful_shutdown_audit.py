"""TW-CORE-70 (Core Developer): ctunnel graceful shutdown and draining of
active connections -- executable reference semantics.

Audited on fresh dev 13ee2c3863f6: ctunnel/ holds only MANIFEST.json +
NOTICE.md (zero .go in the 34-blob dev tree, no listener/connection code).
graceful, shutdown, SIGTERM, SIGINT, signal, drain, listener, force_close
and deadline occur zero times in ctunnel/MANIFEST.json (49 methods) and
ctunnel/NOTICE.md. Earlier audits do not cover process-level shutdown:
#77 resource leak on local error paths, #79 concurrency close races,
#81 truncated input, #82 resource bounds, #83 auth, #84/TW-CORE-68 peer
FIN/RST/half-open teardown of one established connection (its drain is
per-connection half-close, not stopping the process). None defines what
happens when the operator stops ctunnel with connections active.

This file encodes the target semantics for the contract amendment:
  1. initiation: shutdown stops accepting immediately, flips readiness
     off, closes the listener, rejects new connections with a distinct
     internal code, and aborts incomplete handshakes (no established
     data to drain) while established connections keep draining;
  2. drain deadline and escalation: established connections may finish
     in-flight data until a stated deadline, then are force-closed with
     buffered data discarded and counted; a second shutdown signal
     force-closes immediately; clean vs forced outcome is distinct;
  3. resource release: cleanup runs exactly once per connection and for
     the process, workers/timers/session material are released or wiped,
     total shutdown time is bounded, and a restart carries no session
     material over (fresh authentication, as in TW-CORE-68).
All samples are synthetic.
"""

import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class Rejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Connection:
    _seq = 0

    def __init__(self, cid, established=True):
        Connection._seq += 1
        self.cid = cid
        self.established = established
        self.outbound = []
        self.sent = []
        self.discarded = 0
        self.workers_alive = 2
        self.session_material = "synthetic-material-%s-%d" % (cid, Connection._seq)
        self.cleanup_runs = 0
        self.close_code = None

    def cleanup(self, code):
        if self.cleanup_runs:
            return
        self.cleanup_runs = 1
        self.close_code = code
        self.discarded += len(self.outbound)
        self.outbound = []
        self.workers_alive = 0
        self.session_material = None


class Server:
    """Reference process-level graceful-shutdown semantics."""

    def __init__(self, drain_deadline=30):
        self.state = "running"  # running | draining | stopped
        self.accepting = True
        self.ready = True
        self.listener_open = True
        self.drain_deadline = drain_deadline
        self.connections = {}
        self.closed = {}
        self.timers_alive = 1
        self.cleanup_runs = 0
        self.outcome = None  # clean | forced_drain_timeout | forced_second_signal
        self._shutdown_started_at = None

    # -- normal operation ----------------------------------------------
    def accept(self, cid, established=True):
        if not self.accepting:
            raise Rejected("shutting_down")
        conn = Connection(cid, established)
        self.connections[cid] = conn
        return conn

    def queue(self, cid, frame):
        conn = self.connections.get(cid)
        if conn is None:
            raise Rejected(self.closed[cid].close_code)
        conn.outbound.append(frame)

    def flush(self, cid):
        conn = self.connections[cid]
        conn.sent.extend(conn.outbound)
        conn.outbound = []
        if self.state == "draining":
            self._finish(cid, "clean_drain")

    def complete(self, cid):
        """Peer finished normally during drain."""
        self._finish(cid, "clean_drain")

    # -- shutdown --------------------------------------------------------
    def begin_shutdown(self, now):
        if self.state == "stopped":
            return
        if self.state == "draining":
            self._force("forced_second_signal")
            return
        self.state = "draining"
        self.accepting = False
        self.ready = False
        self.listener_open = False
        self._shutdown_started_at = now
        for cid in [c for c, v in self.connections.items() if not v.established]:
            self._finish(cid, "handshake_aborted_shutdown")
        self._maybe_stop(now)

    def tick(self, now):
        if self.state != "draining":
            return
        if now - self._shutdown_started_at >= self.drain_deadline:
            self._force("forced_drain_timeout")
        else:
            self._maybe_stop(now)

    # -- internals -------------------------------------------------------
    def _finish(self, cid, code):
        conn = self.connections.pop(cid)
        conn.cleanup(code)
        self.closed[cid] = conn
        if self.state == "draining":
            self._maybe_stop(self._shutdown_started_at)

    def _force(self, outcome):
        for cid in list(self.connections):
            conn = self.connections.pop(cid)
            conn.cleanup(outcome)
            self.closed[cid] = conn
        self.outcome = outcome
        self._stop()

    def _maybe_stop(self, now):
        if self.state == "draining" and not self.connections:
            self.outcome = "clean"
            self._stop()

    def _stop(self):
        if self.cleanup_runs:
            return
        self.cleanup_runs = 1
        self.state = "stopped"
        self.accepting = False
        self.ready = False
        self.listener_open = False
        self.timers_alive = 0

    @property
    def workers_alive(self):
        return sum(c.workers_alive for c in self.connections.values())

    @property
    def exit_code(self):
        return 0 if self.outcome == "clean" else 1


class GracefulShutdownAuditTest(unittest.TestCase):
    def test_shutdown_stops_accepting_and_flips_readiness(self):
        s = Server(); s.accept("a"); s.begin_shutdown(now=0)
        self.assertFalse(s.accepting); self.assertFalse(s.ready)
        self.assertFalse(s.listener_open); self.assertEqual(s.state, "draining")

    def test_new_connection_during_drain_rejected_with_code(self):
        s = Server(); s.accept("a"); s.begin_shutdown(now=0)
        with self.assertRaises(Rejected) as cm:
            s.accept("b")
        self.assertEqual(cm.exception.code, "shutting_down")
        self.assertNotIn("b", s.connections)

    def test_incomplete_handshake_aborted_established_kept(self):
        s = Server(); s.accept("a"); s.accept("h", established=False)
        s.begin_shutdown(now=0)
        self.assertEqual(s.closed["h"].close_code, "handshake_aborted_shutdown")
        self.assertIn("a", s.connections)

    def test_no_connections_stops_clean_immediately(self):
        s = Server(); s.begin_shutdown(now=0)
        self.assertEqual((s.state, s.outcome, s.exit_code), ("stopped", "clean", 0))

    def test_inflight_data_drains_then_clean_stop(self):
        s = Server(); s.accept("a"); s.queue("a", "f1"); s.begin_shutdown(now=0)
        s.flush("a")
        self.assertEqual(s.closed["a"].sent, ["f1"])
        self.assertEqual(s.closed["a"].discarded, 0)
        self.assertEqual((s.state, s.outcome), ("stopped", "clean"))

    def test_connection_completing_during_drain_allows_clean_stop(self):
        s = Server(); s.accept("a"); s.accept("b"); s.begin_shutdown(now=0)
        s.complete("a"); self.assertEqual(s.state, "draining")
        s.complete("b"); self.assertEqual((s.state, s.outcome), ("stopped", "clean"))

    def test_drain_deadline_force_closes_and_counts_discarded(self):
        s = Server(drain_deadline=30); s.accept("a"); s.queue("a", "f1"); s.queue("a", "f2")
        s.begin_shutdown(now=0); s.tick(now=29)
        self.assertEqual(s.state, "draining")
        s.tick(now=30)
        self.assertEqual((s.state, s.outcome, s.exit_code),
                         ("stopped", "forced_drain_timeout", 1))
        self.assertEqual(s.closed["a"].discarded, 2)
        self.assertEqual(s.closed["a"].close_code, "forced_drain_timeout")

    def test_second_signal_force_closes_immediately(self):
        s = Server(); s.accept("a"); s.queue("a", "f1")
        s.begin_shutdown(now=0); s.begin_shutdown(now=1)
        self.assertEqual((s.state, s.outcome), ("stopped", "forced_second_signal"))
        self.assertEqual(s.closed["a"].discarded, 1)

    def test_shutdown_after_stop_is_noop(self):
        s = Server(); s.begin_shutdown(now=0); s.begin_shutdown(now=1)
        self.assertEqual((s.outcome, s.cleanup_runs), ("clean", 1))

    def test_cleanup_exactly_once_and_material_wiped(self):
        s = Server(drain_deadline=5); s.accept("a"); s.begin_shutdown(now=0); s.tick(now=5)
        conn = s.closed["a"]
        conn.cleanup("again")
        self.assertEqual(conn.cleanup_runs, 1)
        self.assertIsNone(conn.session_material)
        self.assertEqual(conn.workers_alive, 0)

    def test_all_resources_released_at_stop(self):
        s = Server(); s.accept("a"); s.accept("b"); s.begin_shutdown(now=0)
        s.complete("a"); s.complete("b")
        self.assertEqual(s.workers_alive, 0)
        self.assertEqual(s.timers_alive, 0)
        self.assertFalse(s.listener_open)
        self.assertEqual(s.cleanup_runs, 1)

    def test_write_after_force_close_fails_with_close_code(self):
        s = Server(drain_deadline=5); s.accept("a"); s.begin_shutdown(now=0); s.tick(now=5)
        with self.assertRaises(Rejected) as cm:
            s.queue("a", "late")
        self.assertEqual(cm.exception.code, "forced_drain_timeout")

    def test_total_shutdown_time_bounded_by_deadline(self):
        s = Server(drain_deadline=10); s.accept("a"); s.begin_shutdown(now=100)
        s.tick(now=109); self.assertEqual(s.state, "draining")
        s.tick(now=110); self.assertEqual(s.state, "stopped")

    def test_restart_carries_no_session_material(self):
        s = Server(); old = s.accept("a"); material = old.session_material
        s.begin_shutdown(now=0); s.complete("a")
        fresh = Server(); new = fresh.accept("a")
        self.assertNotEqual(new.session_material, material)
        self.assertIsNone(s.closed["a"].session_material)

    def test_audit_record_matches_reference(self):
        with open(os.path.join(HERE, "graceful-shutdown-audit.v1.json")) as fh:
            audit = json.load(fh)
        self.assertEqual(audit["task"], "TW-CORE-70")
        self.assertEqual(audit["dev_head"],
                         "13ee2c3863f680bd1150a7368c81b4d656f1b1ff")
        self.assertEqual([g["id"] for g in audit["gaps"]], [
            "shutdown-initiation-and-admission-missing",
            "drain-deadline-and-escalation-missing",
            "shutdown-resource-release-guarantee-missing",
        ])
        self.assertFalse(audit["server_test_executed"])
        self.assertTrue(all(g["owner"] for g in audit["gaps"]))


if __name__ == "__main__":
    unittest.main()
