"""TW-CORE-137 (Core Developer): ctunnel NAT mapping reference model.

Models the contract the audit requires, distinct from keepalive/dead-peer
(#101) and roaming/backoff (#107): mapping refresh before expiry, safe
rebind on observed public IP/port change only with session-bound proof,
wrong-peer (recycled CGNAT port) rejection, and silent-expiry recovery.
"""
import json
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent


class NatSession:
    """One session as seen by the server through a NAT mapping."""

    def __init__(self, session_id, endpoint, mapping_lifetime=120,
                 safety_margin=30, grace=10, resume_window=300):
        self.session_id = session_id
        self.endpoint = endpoint            # trusted (ip, port)
        self.old_endpoint = None
        self.old_until = None
        self.mapping_lifetime = mapping_lifetime
        self.safety_margin = safety_margin
        self.grace = grace
        self.resume_window = resume_window
        self.last_outbound = 0
        self.last_inbound = 0
        self.counters = {"mapping_expired": 0, "endpoint_changed": 0,
                         "rebind_accepted": 0,
                         "rebind_rejected_wrong_peer": 0,
                         "mapping_suspect": 0, "full_rehandshake": 0}

    # NAT-1: refresh must beat expiry, measured from last outbound traffic.
    def refresh_deadline(self):
        return self.last_outbound + self.mapping_lifetime - self.safety_margin

    def refresh_interval_ok(self, interval):
        return interval < self.mapping_lifetime - self.safety_margin

    def mapping_alive(self, now):
        return now - self.last_outbound < self.mapping_lifetime

    def outbound(self, now):
        self.last_outbound = now

    # NAT-2: observed endpoint change; address alone is never identity.
    def observe_packet(self, now, endpoint, proof_session_id):
        if endpoint == self.endpoint:
            if proof_session_id != self.session_id:
                self.counters["rebind_rejected_wrong_peer"] += 1
                return "rejected_wrong_peer"
            self.last_inbound = now
            return "accepted"
        if (endpoint == self.old_endpoint and self.old_until is not None
                and now <= self.old_until
                and proof_session_id == self.session_id):
            return "accepted_old_grace"     # delayed packet, no switch back
        self.counters["endpoint_changed"] += 1
        if proof_session_id != self.session_id:
            # Unauthenticated update / recycled port of another subscriber.
            self.counters["rebind_rejected_wrong_peer"] += 1
            return "rejected_wrong_peer"
        # Authenticated proof bound to this session: atomic switch + grace.
        self.old_endpoint, self.old_until = self.endpoint, now + self.grace
        self.endpoint = endpoint
        self.last_inbound = now
        self.counters["rebind_accepted"] += 1
        return "rebound"

    # NAT-3: silent expiry -- outbound ok, inbound blackholed.
    def health(self, now, inbound_silence_limit=90):
        if not self.mapping_alive(now):
            self.counters["mapping_expired"] += 1
            return "mapping_expired"
        if now - self.last_inbound >= inbound_silence_limit:
            self.counters["mapping_suspect"] += 1
            return "mapping_suspect"        # probe/re-register, not dead peer
        return "healthy"

    def recover(self, now, proof_session_id):
        if proof_session_id != self.session_id:
            self.counters["rebind_rejected_wrong_peer"] += 1
            return "rejected_wrong_peer"
        if now - self.last_inbound <= self.resume_window:
            self.last_outbound = now        # recreate mapping, keep session
            return "session_preserved"
        self.counters["full_rehandshake"] += 1
        return "full_rehandshake"


class NatMappingAuditTest(unittest.TestCase):
    def setUp(self):
        self.s = NatSession("sess-1", ("203.0.113.7", 40000))

    def test_audit_file_shape(self):
        data = json.loads((HERE / "nat-mapping-audit.v1.json").read_text())
        self.assertEqual([g["id"] for g in data["gaps"]],
                         ["NAT-1", "NAT-2", "NAT-3"])
        self.assertEqual(data["evidence"]["manifest_methods"], 49)
        self.assertEqual(data["evidence"]["transport_counts"]["udp"], 23)

    def test_refresh_interval_must_beat_mapping_lifetime(self):
        self.assertTrue(self.s.refresh_interval_ok(60))
        self.assertFalse(self.s.refresh_interval_ok(90))   # = lifetime-margin
        self.assertFalse(self.s.refresh_interval_ok(150))

    def test_mapping_expires_from_last_outbound_not_session_start(self):
        self.s.outbound(100)
        self.assertTrue(self.s.mapping_alive(219))
        self.assertFalse(self.s.mapping_alive(220))
        self.assertEqual(self.s.refresh_deadline(), 190)

    def test_outbound_traffic_extends_mapping(self):
        for t in range(0, 1000, 60):
            self.s.outbound(t)
            self.assertTrue(self.s.mapping_alive(t + 59))

    def test_port_only_change_with_proof_rebinds(self):
        r = self.s.observe_packet(10, ("203.0.113.7", 51234), "sess-1")
        self.assertEqual(r, "rebound")
        self.assertEqual(self.s.endpoint, ("203.0.113.7", 51234))
        self.assertEqual(self.s.counters["rebind_accepted"], 1)

    def test_ip_and_port_change_with_proof_rebinds(self):
        r = self.s.observe_packet(10, ("198.51.100.9", 40000), "sess-1")
        self.assertEqual(r, "rebound")

    def test_unauthenticated_endpoint_update_cannot_hijack(self):
        r = self.s.observe_packet(10, ("198.51.100.9", 40000), None)
        self.assertEqual(r, "rejected_wrong_peer")
        self.assertEqual(self.s.endpoint, ("203.0.113.7", 40000))

    def test_recycled_cgnat_port_wrong_peer_rejected(self):
        # Same public address/port, different subscriber/session proof.
        r = self.s.observe_packet(10, ("203.0.113.7", 40000), "sess-other")
        self.assertEqual(r, "rejected_wrong_peer")
        # And from a new endpoint with someone else's proof.
        r = self.s.observe_packet(11, ("203.0.113.7", 40001), "sess-other")
        self.assertEqual(r, "rejected_wrong_peer")
        self.assertEqual(self.s.counters["rebind_rejected_wrong_peer"], 2)

    def test_old_endpoint_grace_then_retired(self):
        self.s.observe_packet(10, ("203.0.113.7", 51234), "sess-1")
        self.assertEqual(
            self.s.observe_packet(15, ("203.0.113.7", 40000), "sess-1"),
            "accepted_old_grace")
        self.assertEqual(self.s.endpoint, ("203.0.113.7", 51234))  # no flip
        # After grace the old endpoint is just another untrusted change,
        # but with valid proof it is a fresh rebind, never silent accept.
        self.assertEqual(
            self.s.observe_packet(25, ("203.0.113.7", 40000), "sess-1"),
            "rebound")

    def test_silent_expiry_is_suspect_not_dead_peer(self):
        self.s.outbound(100)
        self.s.last_inbound = 0
        self.assertEqual(self.s.health(100), "mapping_suspect")
        self.assertEqual(self.s.counters["mapping_suspect"], 1)

    def test_expired_mapping_reported_and_counted(self):
        self.s.outbound(0)
        self.assertEqual(self.s.health(500), "mapping_expired")
        self.assertEqual(self.s.counters["mapping_expired"], 1)

    def test_recovery_preserves_session_inside_window_only(self):
        self.s.last_inbound = 0
        self.assertEqual(self.s.recover(200, "sess-1"), "session_preserved")
        self.assertEqual(self.s.recover(400, "sess-1"), "full_rehandshake")
        self.assertEqual(self.s.recover(200, "sess-other"),
                         "rejected_wrong_peer")


if __name__ == "__main__":
    unittest.main()
