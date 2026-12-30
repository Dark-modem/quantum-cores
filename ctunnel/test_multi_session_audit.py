"""Reference semantics for ctunnel multi-connection session isolation (TW-CORE-76).

Executable contract target, not runtime code: data is delivered only to the
addressed session, one session's error/close never touches the others or the
listener, session ids are generation-tagged so a reused id cannot receive a
previous incarnation's frames, shared config is immutable per session, and
scheduling is fair so a flooding session cannot starve the rest.
All samples synthetic.
"""
import copy
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class SessionError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Session:
    def __init__(self, sid, generation, config):
        self.sid = sid
        self.generation = generation
        self.config = copy.deepcopy(config)  # never share mutable config
        self.inbox = []
        self.counters = {"bytes_in": 0, "frames_in": 0, "errors": 0}
        self.secret = bytearray(b"synthetic-session-material")
        self.closed = False
        self.error_code = None

    def wipe(self):
        for i in range(len(self.secret)):
            self.secret[i] = 0


class Registry:
    """Listener + sessions. Closing/failing one session is contained."""

    def __init__(self, config=None, quantum=2):
        self.config = config or {"mtu": 1400, "tags": []}
        self.quantum = quantum
        self.sessions = {}
        self.generations = {}
        self.listener_open = True
        self.dropped_unknown = 0
        self.dropped_stale = 0

    def open_session(self, sid):
        if sid in self.sessions and not self.sessions[sid].closed:
            raise SessionError("session_already_open")
        gen = self.generations.get(sid, 0) + 1
        self.generations[sid] = gen
        s = Session(sid, gen, self.config)
        self.sessions[sid] = s
        return s

    def deliver(self, sid, generation, frame):
        s = self.sessions.get(sid)
        if s is None or s.closed:
            self.dropped_unknown += 1
            raise SessionError("unknown_session")
        if generation != s.generation:
            self.dropped_stale += 1
            raise SessionError("stale_generation")
        s.inbox.append(frame)
        s.counters["frames_in"] += 1
        s.counters["bytes_in"] += len(frame)
        return s

    def fail_session(self, sid, code):
        s = self.sessions[sid]
        s.error_code = code
        s.counters["errors"] += 1
        s.closed = True
        s.wipe()
        # Listener and every other session are untouched by construction.
        return s

    def close_session(self, sid):
        s = self.sessions[sid]
        if not s.closed:
            s.closed = True
            s.wipe()
        return s

    def drain_fair(self, queues):
        """Round-robin with a per-session quantum; returns delivery order.

        queues: {sid: [frames]}. A flooding session yields after `quantum`
        frames so every other backlogged session progresses each round.
        """
        order = []
        pending = {k: list(v) for k, v in queues.items()}
        while any(pending.values()):
            for sid in sorted(pending):
                for _ in range(self.quantum):
                    if pending[sid]:
                        order.append((sid, pending[sid].pop(0)))
        return order


class TestMultiSessionAudit(unittest.TestCase):
    def setUp(self):
        self.r = Registry()
        self.a = self.r.open_session("a")
        self.b = self.r.open_session("b")
        self.c = self.r.open_session("c")

    def test_data_goes_only_to_addressed_session(self):
        self.r.deliver("a", 1, b"for-a")
        self.assertEqual(self.a.inbox, [b"for-a"])
        self.assertEqual(self.b.inbox, [])
        self.assertEqual(self.c.inbox, [])

    def test_interleaved_frames_keep_per_session_order(self):
        for i in range(5):
            self.r.deliver("a", 1, f"a{i}".encode())
            self.r.deliver("b", 1, f"b{i}".encode())
        self.assertEqual(self.a.inbox, [f"a{i}".encode() for i in range(5)])
        self.assertEqual(self.b.inbox, [f"b{i}".encode() for i in range(5)])

    def test_unknown_session_frame_dropped_not_misdelivered(self):
        with self.assertRaises(SessionError) as ctx:
            self.r.deliver("ghost", 1, b"x")
        self.assertEqual(ctx.exception.code, "unknown_session")
        self.assertEqual(self.r.dropped_unknown, 1)
        self.assertTrue(all(not s.inbox for s in (self.a, self.b, self.c)))

    def test_reused_id_gets_new_generation_and_stale_frames_rejected(self):
        self.r.close_session("a")
        a2 = self.r.open_session("a")
        self.assertEqual(a2.generation, 2)
        with self.assertRaises(SessionError) as ctx:
            self.r.deliver("a", 1, b"stale-frame-from-previous-incarnation")
        self.assertEqual(ctx.exception.code, "stale_generation")
        self.assertEqual(a2.inbox, [])
        self.r.deliver("a", 2, b"fresh")
        self.assertEqual(a2.inbox, [b"fresh"])

    def test_duplicate_open_rejected(self):
        with self.assertRaises(SessionError) as ctx:
            self.r.open_session("a")
        self.assertEqual(ctx.exception.code, "session_already_open")

    def test_one_session_error_leaves_others_and_listener(self):
        self.r.deliver("b", 1, b"keep")
        self.r.fail_session("a", "peer_reset")
        self.assertTrue(self.r.listener_open)
        self.assertFalse(self.b.closed)
        self.assertFalse(self.c.closed)
        self.assertEqual(self.b.inbox, [b"keep"])
        self.r.deliver("b", 1, b"still-works")
        self.assertEqual(self.b.inbox, [b"keep", b"still-works"])

    def test_failed_session_secret_wiped_others_untouched(self):
        self.r.fail_session("a", "auth_failed")
        self.assertTrue(all(x == 0 for x in self.a.secret))
        self.assertTrue(any(x != 0 for x in self.b.secret))

    def test_close_one_session_does_not_close_others(self):
        self.r.close_session("b")
        self.assertTrue(self.b.closed)
        self.assertFalse(self.a.closed)
        self.assertFalse(self.c.closed)

    def test_deliver_to_closed_session_rejected(self):
        self.r.close_session("a")
        with self.assertRaises(SessionError):
            self.r.deliver("a", 1, b"late")
        self.assertEqual(self.a.inbox, [])

    def test_counters_are_per_session(self):
        self.r.deliver("a", 1, b"12345")
        self.r.deliver("a", 1, b"12")
        self.assertEqual(self.a.counters["bytes_in"], 7)
        self.assertEqual(self.b.counters["bytes_in"], 0)
        self.assertEqual(self.b.counters["frames_in"], 0)

    def test_session_config_mutation_does_not_leak(self):
        self.a.config["mtu"] = 576
        self.a.config["tags"].append("mutated")
        self.assertEqual(self.b.config["mtu"], 1400)
        self.assertEqual(self.b.config["tags"], [])
        self.assertEqual(self.r.config["tags"], [])

    def test_error_counter_only_on_failed_session(self):
        self.r.fail_session("c", "peer_timeout")
        self.assertEqual(self.c.counters["errors"], 1)
        self.assertEqual(self.a.counters["errors"], 0)
        self.assertEqual(self.b.counters["errors"], 0)

    def test_flooding_session_cannot_starve_others(self):
        queues = {"a": [f"a{i}" for i in range(20)], "b": ["b0"], "c": ["c0"]}
        order = self.r.drain_fair(queues)
        first_round_sids = [sid for sid, _ in order[:6]]
        self.assertIn("b", first_round_sids)
        self.assertIn("c", first_round_sids)
        self.assertEqual(len(order), 22)

    def test_fair_drain_preserves_per_session_order(self):
        queues = {"a": [f"a{i}" for i in range(7)], "b": [f"b{i}" for i in range(3)]}
        order = self.r.drain_fair(queues)
        self.assertEqual([f for s, f in order if s == "a"], queues["a"])
        self.assertEqual([f for s, f in order if s == "b"], queues["b"])

    def test_many_sessions_isolated(self):
        r = Registry()
        sessions = {f"s{i}": r.open_session(f"s{i}") for i in range(50)}
        for i in range(50):
            r.deliver(f"s{i}", 1, f"payload-{i}".encode())
        for i in range(50):
            self.assertEqual(sessions[f"s{i}"].inbox, [f"payload-{i}".encode()])

    def test_audit_record_shape(self):
        with open(os.path.join(HERE, "multi-session-audit.v1.json")) as fh:
            audit = json.load(fh)
        self.assertEqual(audit["task"], "TW-CORE-76")
        self.assertEqual(audit["core"], "ctunnel")
        self.assertEqual(len(audit["gaps"]), 3)
        for gap in audit["gaps"]:
            self.assertTrue(gap["owner"])
            self.assertTrue(gap["fix"])
        codes = {e["code"] for e in audit["error_codes"]}
        self.assertTrue({"unknown_session", "stale_generation",
                         "session_already_open"} <= codes)


if __name__ == "__main__":
    unittest.main()
