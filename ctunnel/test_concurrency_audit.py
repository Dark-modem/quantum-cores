"""TW-CORE-52 (Core Developer): ctunnel concurrency audit.

Audited on fresh dev: double/concurrent close, use after close, and
cancel racing read/write. There is no ctunnel runtime code in this repo
(dev ctunnel/ is MANIFEST.json + NOTICE.md, zero .go files; the binary
is upstream), and hardening.Validate on open PR #70 is pure with
read-only package state, so no proven race exists in Quantum-side code.

The real gaps are in the lifecycle contract where the runtime is
operated (execution contract on open PR #76, checklist on open PR #70):
  G1 stop/cleanup is not stated idempotent or single-winner, although
     stop triggers belong to three different owners and can coincide.
  G2 nothing forbids new work/restart after stop has begun
     (operational use-after-close) before verify-clean passes.
  G3 a stop trigger racing a measurement leaves the partial record
     undefined; it can look like a completed repetition.

ConnectionLifecycle below is the executable reference for the missing
semantics, exercised over exhaustive small interleavings of the
concurrent calls (ctunnel/ Python must not import threading, per the
TW-CORE-48 leak detector on PR #77, so interleavings are enumerated
deterministically instead): close is idempotent and
single-winner, read/write after closing begins is rejected, and cancel
wins over an in-flight write, flagging it partial so no write lands
after close. Amending PR #76 wording after its QA ruling and any
future driver must match this behaviour.
"""
import json
import os
import re
import itertools
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return json.load(f)


class ClosedError(RuntimeError):
    pass


class ConnectionLifecycle:
    """Reference lifecycle: open -> closing -> closed.

    close() is idempotent and single-winner: exactly one caller performs
    the transition, concurrent and later callers join it and succeed.
    read()/write() are rejected once closing begins (use-after-close).
    A write that began before close but lands after it (cancel racing
    the write) is partial, never complete, and no write is recorded
    complete after the instance is closed. begin_write()/land_write()
    split a write so tests can enumerate every interleaving with
    close()/cancel() deterministically.
    """

    def __init__(self):
        self._state = "open"
        self._cancelled = False
        self.transitions = 0
        self.records = []

    @property
    def state(self):
        return self._state

    def close(self):
        if self._state != "open":
            return False  # already closing/closed: verified no-op
        self._state = "closing"
        self.transitions += 1
        self._state = "closed"
        return True

    def cancel(self):
        self._cancelled = True
        return self.close()

    def _require_open(self):
        if self._state != "open":
            raise ClosedError("use after close: state=%s" % self._state)

    def read(self):
        self._require_open()
        return "data"

    def begin_write(self, payload):
        self._require_open()
        return payload

    def land_write(self, payload):
        if self._state != "open" or self._cancelled:
            self.records.append((payload, "partial"))
            return "partial"
        self.records.append((payload, "complete"))
        return "complete"

    def write(self, payload):
        return self.land_write(self.begin_write(payload))


class ConcurrencyAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = _load("MANIFEST.json")
        cls.audit = _load("concurrency-audit.v1.json")

    def test_manifest_concurrency_matrix_is_consistent(self):
        ms = self.manifest["methods"]
        self.assertEqual(len(ms), 49)
        self.assertEqual(sorted(m["id"] for m in ms), list(range(1, 50)))
        self.assertEqual(sum(m["userspace"] for m in ms), 28)
        self.assertEqual(sum(not m["userspace"] for m in ms), 21)

    def test_g1_concurrent_double_close_is_single_winner(self):
        # Every interleaving of two closes and a cancel: exactly one
        # transition, exactly one winner, repeat close still succeeds.
        for order in set(itertools.permutations(
                ["close", "close", "cancel"])):
            lc = ConnectionLifecycle()
            results = [getattr(lc, op)() for op in order]
            self.assertEqual(lc.transitions, 1, order)
            self.assertEqual(sum(results), 1, order)
            self.assertEqual(lc.state, "closed", order)
            self.assertFalse(lc.close(), order)

    def test_g2_use_after_close_is_rejected(self):
        lc = ConnectionLifecycle()
        self.assertEqual(lc.read(), "data")
        self.assertEqual(lc.write("m1"), "complete")
        lc.close()
        with self.assertRaises(ClosedError):
            lc.read()
        with self.assertRaises(ClosedError):
            lc.write("m2")
        self.assertEqual(lc.records, [("m1", "complete")])

    def test_g3_cancel_racing_write_flags_partial(self):
        # Write begins, then cancel/close lands before the write does:
        # the record is partial, never a completed repetition.
        for stop in ("cancel", "close"):
            lc = ConnectionLifecycle()
            payload = lc.begin_write("m1")
            getattr(lc, stop)()
            self.assertEqual(lc.land_write(payload), "partial", stop)
            self.assertEqual(lc.records, [("m1", "partial")], stop)
            self.assertEqual(lc.state, "closed", stop)

    def test_every_interleaving_keeps_lifecycle_invariants(self):
        # Exhaustive interleavings of begin/land write, close, cancel
        # and a second close. Invariants: at most one transition; a
        # record is complete only if it landed while open and not
        # cancelled; nothing complete is recorded after close.
        ops = ["begin", "land", "close", "cancel", "close2"]
        for order in itertools.permutations(ops):
            if order.index("land") < order.index("begin"):
                continue
            lc = ConnectionLifecycle()
            payload = None
            closed_at = None
            for i, op in enumerate(order):
                if op == "begin":
                    try:
                        payload = lc.begin_write("m1")
                    except ClosedError:
                        payload = None
                elif op == "land":
                    if payload is not None:
                        lc.land_write(payload)
                        payload = None
                elif op in ("close", "close2"):
                    if lc.close() and closed_at is None:
                        closed_at = i
                elif op == "cancel":
                    if lc.cancel() and closed_at is None:
                        closed_at = i
            self.assertLessEqual(lc.transitions, 1, order)
            for _, status in lc.records:
                self.assertIn(status, ("complete", "partial"), order)
            if closed_at is not None:
                land_i = order.index("land")
                if land_i > closed_at:
                    self.assertTrue(
                        all(s == "partial" for _, s in lc.records), order)

    def test_audit_record_matches_manifest(self):
        a = self.audit
        self.assertEqual(a["task"], "TW-CORE-52")
        self.assertEqual(a["methods_total"], 49)
        self.assertEqual(a["userspace_true"], 28)
        self.assertEqual(a["userspace_false"], 21)
        self.assertEqual({g["id"] for g in a["gaps"]},
                         {"double-close-not-idempotent",
                          "use-after-close-not-forbidden",
                          "cancel-race-partial-record-undefined"})
        for g in a["gaps"]:
            self.assertTrue(g["owner"], g["id"])
            self.assertTrue(g["evidence"], g["id"])
            self.assertTrue(g["fix"], g["id"])
        self.assertFalse(a["server_test_executed"])
        text = json.dumps(a)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))


if __name__ == "__main__":
    unittest.main()
