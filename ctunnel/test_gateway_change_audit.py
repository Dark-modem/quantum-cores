"""TW-CORE-147 Core Developer: reference model for ctunnel behaviour when
the local gateway/default route changes mid-session. Audit only - models
the contract dev does not yet declare: route-change detection, fail-closed
transition without leak or route loop, stale-session retirement and flap
damping. No upstream/binary code is exercised."""
import json
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
AUDIT = json.loads((HERE / "gateway-change-audit.v1.json").read_text())

DEBOUNCE_S = 5
MAX_REBINDS_PER_MIN = 6


class GatewaySession:
    def __init__(self, gateway, interface, source):
        self.route = (gateway, interface, source)
        self.generation = 1
        self.state = "up"           # up | transitioning | down
        self.inner_blocked = False
        self.endpoint_pinned_outside = True
        self.last_change_at = None
        self.rebind_times = []
        self.counters = {"route_changes": 0, "rebinds": 0,
                         "leak_blocked": 0, "stale_retired": 0,
                         "flaps_damped": 0}

    def send_inner(self):
        """Inner packet: must never leave outside the tunnel."""
        if self.state != "up" or self.inner_blocked:
            self.counters["leak_blocked"] += 1
            return "blocked_fail_closed"
        return "via_tunnel"

    def on_route_event(self, gateway, interface, source, now):
        new = (gateway, interface, source)
        if new == self.route and self.state != "transitioning":
            return "no_change"
        self.counters["route_changes"] += 1
        # flap damping: rapid A-B-A within debounce does not rebind again
        if (self.last_change_at is not None
                and now - self.last_change_at < DEBOUNCE_S
                and self.state == "transitioning"):
            self.counters["flaps_damped"] += 1
            self.pending_route = new
            return "damped"
        recent = [t for t in self.rebind_times if now - t < 60]
        if len(recent) >= MAX_REBINDS_PER_MIN:
            self.state = "down"
            self.inner_blocked = True
            return "rebind_cap_down_fail_closed"
        self.last_change_at = now
        self.pending_route = new
        # fail closed first, pin endpoint outside tunnel, then rebind
        self.state = "transitioning"
        self.inner_blocked = True
        self.endpoint_pinned_outside = True
        return "transition_started"

    def complete_rebind(self, now, reauthenticated=True):
        if self.state != "transitioning":
            return "not_transitioning"
        if not reauthenticated:
            return "still_blocked"   # never unblock before re-auth
        old_generation = self.generation
        self.route = self.pending_route
        self.generation += 1
        self.counters["stale_retired"] += 1
        self.counters["rebinds"] += 1
        self.rebind_times.append(now)
        self.state = "up"
        self.inner_blocked = False
        assert self.generation == old_generation + 1
        return "up_new_generation"

    def accept_packet(self, generation):
        if generation != self.generation:
            return "stale_generation_rejected"
        return "accepted"


class TestAuditShape(unittest.TestCase):
    def test_audit_shape(self):
        self.assertEqual(AUDIT["task"], "TW-CORE-147")
        self.assertEqual(AUDIT["role"], "Core Developer")
        self.assertEqual([g["id"] for g in AUDIT["gaps"]],
                         ["GW-1", "GW-2", "GW-3"])
        counts = AUDIT["evidence"]["term_counts_in_dev_ctunnel_files"]
        self.assertEqual(counts["gateway"], 0)
        self.assertEqual(counts["default route"], 0)
        self.assertEqual(counts["netlink"], 0)


class TestGatewayChange(unittest.TestCase):
    def setUp(self):
        self.s = GatewaySession("192.168.1.1", "eth0", "192.168.1.10")

    def test_same_route_is_no_change(self):
        self.assertEqual(
            self.s.on_route_event("192.168.1.1", "eth0", "192.168.1.10", 0),
            "no_change")
        self.assertEqual(self.s.send_inner(), "via_tunnel")

    def test_gateway_change_starts_fail_closed_transition(self):
        self.assertEqual(
            self.s.on_route_event("10.0.0.1", "wlan0", "10.0.0.5", 100),
            "transition_started")
        self.assertEqual(self.s.send_inner(), "blocked_fail_closed")
        self.assertTrue(self.s.endpoint_pinned_outside)
        self.assertEqual(self.s.counters["leak_blocked"], 1)

    def test_no_unblock_before_reauthentication(self):
        self.s.on_route_event("10.0.0.1", "wlan0", "10.0.0.5", 100)
        self.assertEqual(self.s.complete_rebind(101, reauthenticated=False),
                         "still_blocked")
        self.assertEqual(self.s.send_inner(), "blocked_fail_closed")

    def test_rebind_bumps_generation_and_retires_stale(self):
        self.s.on_route_event("10.0.0.1", "wlan0", "10.0.0.5", 100)
        self.assertEqual(self.s.complete_rebind(102), "up_new_generation")
        self.assertEqual(self.s.generation, 2)
        self.assertEqual(self.s.accept_packet(1), "stale_generation_rejected")
        self.assertEqual(self.s.accept_packet(2), "accepted")
        self.assertEqual(self.s.send_inner(), "via_tunnel")
        self.assertEqual(self.s.counters["stale_retired"], 1)

    def test_interface_only_change_also_detected(self):
        self.assertEqual(
            self.s.on_route_event("192.168.1.1", "eth1", "192.168.1.10", 50),
            "transition_started")

    def test_flap_within_debounce_is_damped(self):
        self.s.on_route_event("10.0.0.1", "wlan0", "10.0.0.5", 100)
        self.assertEqual(
            self.s.on_route_event("192.168.1.1", "eth0", "192.168.1.10", 102),
            "damped")
        self.assertEqual(self.s.counters["flaps_damped"], 1)
        self.assertEqual(self.s.send_inner(), "blocked_fail_closed")

    def test_rebind_cap_fails_closed_not_leaky(self):
        now = 0
        for i in range(MAX_REBINDS_PER_MIN):
            self.s.on_route_event(f"10.0.{i}.1", "wlan0", f"10.0.{i}.5", now)
            self.s.complete_rebind(now + 1)
            now += 10
        result = self.s.on_route_event("172.16.0.1", "eth0", "172.16.0.5", now)
        self.assertEqual(result, "rebind_cap_down_fail_closed")
        self.assertEqual(self.s.send_inner(), "blocked_fail_closed")

    def test_counters_track_changes_and_rebinds(self):
        self.s.on_route_event("10.0.0.1", "wlan0", "10.0.0.5", 100)
        self.s.complete_rebind(103)
        self.assertEqual(self.s.counters["route_changes"], 1)
        self.assertEqual(self.s.counters["rebinds"], 1)


if __name__ == "__main__":
    unittest.main()
