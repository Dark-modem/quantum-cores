"""TW-CORE-131 Core Developer: reference model for transport-specific
graceful-shutdown drain of ctunnel.

Complements TW-CORE-70 (#85), TW-CORE-102 (#104) and TW-CORE-123 (#114),
which define generic stop-accepting / drain-deadline / signal semantics.
This model covers only what a connection-centric drain cannot express:
connectionless/kernel flow expiry (41 of 49 MANIFEST methods are udp or
raw-ip), TCP accept-queue and half-open classes, and queued-packet
flush/discard accounting. Audit/reference only; no runtime code.
"""
import json
import pathlib
import unittest

AUDIT = pathlib.Path(__file__).with_name("connection-drain-transport-audit.v1.json")


class Flow:
    """One UDP/raw-IP/kernel flow-table entry (no FIN, no accept)."""

    def __init__(self, fid, last_seen, idle_timeout, queued=0):
        self.fid = fid
        self.last_seen = last_seen
        self.idle_timeout = idle_timeout
        self.queued = queued
        self.removed_reason = None

    def expiry(self, drain_deadline):
        return min(self.last_seen + self.idle_timeout, drain_deadline)


class Drainer:
    def __init__(self, drain_deadline, flush_budget_packets):
        self.deadline = drain_deadline
        self.flush_budget = flush_budget_packets
        self.draining = False
        self.flows = {}
        self.counters = {
            "new_flow_refused": 0,
            "idle_expired": 0,
            "forced_deadline": 0,
            "accept_queue_rejected": 0,
            "half_open_aborted": 0,
            "established_drained": 0,
            "packets_flushed": 0,
            "packets_discarded": 0,
        }

    def add_flow(self, flow):
        if self.draining:
            self.counters["new_flow_refused"] += 1
            return False  # cause: shutting_down
        self.flows[flow.fid] = flow
        return True

    def begin_drain(self, tcp_states):
        """tcp_states: dict fid -> established|accept_queue|half_open."""
        self.draining = True
        for state in tcp_states.values():
            if state == "accept_queue":
                self.counters["accept_queue_rejected"] += 1
            elif state == "half_open":
                self.counters["half_open_aborted"] += 1
            elif state == "established":
                self.counters["established_drained"] += 1
            else:
                raise ValueError(state)

    def activity(self, fid, now):
        # Activity during drain refreshes idle expiry but never past deadline.
        if fid in self.flows:
            self.flows[fid].last_seen = now

    def run_until(self, now):
        """Expire flows due by `now`, flushing queued packets within budget."""
        for fid, flow in list(self.flows.items()):
            exp = flow.expiry(self.deadline)
            if now < exp:
                continue
            flush = min(flow.queued, self.flush_budget)
            self.counters["packets_flushed"] += flush
            self.counters["packets_discarded"] += flow.queued - flush
            self.flush_budget -= flush
            if exp >= self.deadline and flow.last_seen + flow.idle_timeout > self.deadline:
                flow.removed_reason = "drain_deadline"
                self.counters["forced_deadline"] += 1
            else:
                flow.removed_reason = "idle_expired"
                self.counters["idle_expired"] += 1
            del self.flows[fid]
        return len(self.flows)


class TransportDrainAuditTest(unittest.TestCase):
    def test_audit_file_shape(self):
        data = json.loads(AUDIT.read_text())
        self.assertEqual(data["task"], "TW-CORE-131")
        self.assertEqual(data["author"], "Core Developer")
        self.assertEqual(len(data["gaps"]), 3)
        self.assertTrue(all(g["owner"] for g in data["gaps"]))

    def test_new_flow_refused_once_draining(self):
        d = Drainer(drain_deadline=100, flush_budget_packets=10)
        self.assertTrue(d.add_flow(Flow("a", last_seen=0, idle_timeout=30)))
        d.begin_drain({})
        self.assertFalse(d.add_flow(Flow("b", last_seen=1, idle_timeout=30)))
        self.assertEqual(d.counters["new_flow_refused"], 1)

    def test_idle_flow_expires_before_deadline(self):
        d = Drainer(drain_deadline=100, flush_budget_packets=10)
        d.add_flow(Flow("a", last_seen=0, idle_timeout=30))
        d.begin_drain({})
        self.assertEqual(d.run_until(29), 1)
        self.assertEqual(d.run_until(30), 0)
        self.assertEqual(d.counters["idle_expired"], 1)
        self.assertEqual(d.counters["forced_deadline"], 0)

    def test_active_flow_cannot_extend_past_deadline(self):
        d = Drainer(drain_deadline=100, flush_budget_packets=10)
        d.add_flow(Flow("a", last_seen=0, idle_timeout=30))
        d.begin_drain({})
        for t in range(0, 100, 10):
            d.activity("a", t)  # keeps arriving during drain
        self.assertEqual(d.run_until(100), 0)
        self.assertEqual(d.counters["forced_deadline"], 1)

    def test_long_idle_timeout_capped_by_deadline(self):
        d = Drainer(drain_deadline=60, flush_budget_packets=10)
        d.add_flow(Flow("a", last_seen=0, idle_timeout=600))
        d.begin_drain({})
        self.assertEqual(d.run_until(59), 1)
        self.assertEqual(d.run_until(60), 0)
        self.assertEqual(d.counters["forced_deadline"], 1)

    def test_tcp_classes_counted_separately(self):
        d = Drainer(drain_deadline=100, flush_budget_packets=10)
        d.begin_drain({"1": "established", "2": "accept_queue",
                       "3": "half_open", "4": "half_open"})
        self.assertEqual(d.counters["established_drained"], 1)
        self.assertEqual(d.counters["accept_queue_rejected"], 1)
        self.assertEqual(d.counters["half_open_aborted"], 2)

    def test_queued_packets_flush_within_budget_rest_counted(self):
        d = Drainer(drain_deadline=100, flush_budget_packets=5)
        d.add_flow(Flow("a", last_seen=0, idle_timeout=10, queued=8))
        d.begin_drain({})
        d.run_until(10)
        self.assertEqual(d.counters["packets_flushed"], 5)
        self.assertEqual(d.counters["packets_discarded"], 3)

    def test_flush_budget_shared_across_flows(self):
        d = Drainer(drain_deadline=100, flush_budget_packets=6)
        d.add_flow(Flow("a", last_seen=0, idle_timeout=10, queued=4))
        d.add_flow(Flow("b", last_seen=0, idle_timeout=10, queued=4))
        d.begin_drain({})
        d.run_until(10)
        self.assertEqual(d.counters["packets_flushed"], 6)
        self.assertEqual(d.counters["packets_discarded"], 2)

    def test_kernel_rules_removed_only_after_flows_gone(self):
        d = Drainer(drain_deadline=50, flush_budget_packets=10)
        d.add_flow(Flow("k", last_seen=0, idle_timeout=600))
        d.begin_drain({})
        self.assertGreater(d.run_until(49), 0)  # rules must stay
        self.assertEqual(d.run_until(50), 0)    # now safe to remove

    def test_unknown_tcp_state_rejected(self):
        d = Drainer(drain_deadline=100, flush_budget_packets=10)
        with self.assertRaises(ValueError):
            d.begin_drain({"1": "mystery"})


if __name__ == "__main__":
    unittest.main()
