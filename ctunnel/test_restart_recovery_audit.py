"""TW-CORE-80 reference semantics: ctunnel restart recovery audit.

Complement to TW-CORE-60..79 (#80-#89); #85 graceful shutdown binds
in-memory restart freshness only. This file binds only what those left
unbound: what may be persisted across a process restart, how a corrupt
or partially written state file is disposed of, and how stale state is
kept from building a wrong connection. All samples synthetic; no
runtime code is added. The state store below uses a real temporary
directory so atomic-replace and quarantine behaviour are exercised on
a real filesystem, not merely modelled.
"""
import hashlib
import json
import os
import stat
import tempfile
import unittest

SCHEMA_VERSION = 1
TTL_SECONDS = 3600
ALLOWED_FIELDS = {"schema_version", "epoch", "counter_next", "config_hash",
                  "method_id", "peer_id", "saved_at"}
FORBIDDEN_FIELDS = {"session_key", "password", "credential", "token",
                    "nonce", "ephemeral_port", "resolved_endpoint"}


class StateRejected(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _checksum(payload):
    canonical = json.dumps(payload, sort_keys=True).encode()
    return hashlib.sha256(canonical).hexdigest()


class StateStore:
    """One state file plus one backup, written atomically, read fail-closed."""

    def __init__(self, directory):
        self.dir = directory
        self.path = os.path.join(directory, "ctunnel-state.json")
        self.backup = self.path + ".bak"
        self.tmp = self.path + ".tmp"

    def save(self, state):
        bad = FORBIDDEN_FIELDS & set(state)
        if bad:
            raise StateRejected("forbidden_field:" + sorted(bad)[0])
        extra = set(state) - ALLOWED_FIELDS
        if extra:
            raise StateRejected("unknown_field:" + sorted(extra)[0])
        if state.get("schema_version") != SCHEMA_VERSION:
            raise StateRejected("unknown_schema")
        record = {"payload": state, "sha256": _checksum(state)}
        if os.path.exists(self.path):
            os.replace(self.path, self.backup)
        fd = os.open(self.tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(record, sort_keys=True).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(self.tmp, self.path)  # atomic: old or new, never torn
        dir_fd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _read_one(self, path, now, config_hash, method_id, peer_id):
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            record = json.loads(raw.decode())
            payload = record["payload"]
        except Exception:
            raise StateRejected("corrupt_or_truncated")
        if record.get("sha256") != _checksum(payload):
            raise StateRejected("checksum_mismatch")
        if payload.get("schema_version") != SCHEMA_VERSION:
            raise StateRejected("unknown_schema")
        if set(payload) - ALLOWED_FIELDS or FORBIDDEN_FIELDS & set(payload):
            raise StateRejected("forbidden_or_unknown_field")
        if now - payload["saved_at"] > TTL_SECONDS:
            raise StateRejected("stale_expired")
        if payload["saved_at"] - now > 300:  # clock moved backwards
            raise StateRejected("stale_future_timestamp")
        if payload["config_hash"] != config_hash:
            raise StateRejected("config_mismatch")
        if payload["method_id"] != method_id:
            raise StateRejected("method_mismatch")
        if payload["peer_id"] != peer_id:
            raise StateRejected("peer_mismatch")
        return payload

    def load(self, now, config_hash, method_id, peer_id):
        """Return (state_or_None, reason). Never partially applies state."""
        # A leftover temp file is a crashed write: ignore, never load it.
        if os.path.exists(self.tmp):
            os.unlink(self.tmp)
        if not os.path.exists(self.path):
            return None, "no_state_fresh_start"
        try:
            return self._read_one(self.path, now, config_hash,
                                  method_id, peer_id), "restored"
        except StateRejected as primary:
            self._quarantine(self.path)
            if os.path.exists(self.backup):
                try:
                    state = self._read_one(self.backup, now, config_hash,
                                           method_id, peer_id)
                    return state, "restored_from_backup_after_" + primary.reason
                except StateRejected:
                    self._quarantine(self.backup)
            return None, "fresh_start_after_" + primary.reason

    @staticmethod
    def _quarantine(path):
        os.replace(path, path + ".quarantine")


def make_state(now=1_000_000, epoch=1, counter_next=10,
               config_hash="cfg-a", method_id="m1", peer_id="peer-a"):
    return {"schema_version": SCHEMA_VERSION, "epoch": epoch,
            "counter_next": counter_next, "config_hash": config_hash,
            "method_id": method_id, "peer_id": peer_id, "saved_at": now}


class RestartRecoveryAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = StateStore(self.tmp.name)
        self.now = 1_000_000

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, **kw):
        args = dict(now=self.now, config_hash="cfg-a",
                    method_id="m1", peer_id="peer-a")
        args.update(kw)
        return self.store.load(**args)

    def test_valid_state_restored_after_restart(self):
        self.store.save(make_state())
        state, reason = self.load()
        self.assertEqual(reason, "restored")
        self.assertEqual(state["epoch"], 1)

    def test_no_state_is_fresh_start_not_error(self):
        state, reason = self.load()
        self.assertIsNone(state)
        self.assertEqual(reason, "no_state_fresh_start")

    def test_state_file_mode_0600(self):
        self.store.save(make_state())
        mode = stat.S_IMODE(os.stat(self.store.path).st_mode)
        self.assertEqual(mode, 0o600)

    def test_secret_and_session_fields_never_persisted(self):
        for field in sorted(FORBIDDEN_FIELDS):
            state = make_state()
            state[field] = "synthetic"
            with self.assertRaises(StateRejected) as ctx:
                self.store.save(state)
            self.assertTrue(ctx.exception.reason.startswith("forbidden_field"))

    def test_unknown_field_rejected_at_write(self):
        state = make_state()
        state["surprise"] = 1
        with self.assertRaises(StateRejected):
            self.store.save(state)

    def test_truncated_state_quarantined_and_fresh(self):
        self.store.save(make_state())
        with open(self.store.path, "r+b") as fh:
            fh.truncate(20)  # crash mid-write / torn file
        state, reason = self.load()
        self.assertIsNone(state)
        self.assertEqual(reason, "fresh_start_after_corrupt_or_truncated")
        self.assertTrue(os.path.exists(self.store.path + ".quarantine"))
        self.assertFalse(os.path.exists(self.store.path))

    def test_checksum_mismatch_quarantined_and_fresh(self):
        self.store.save(make_state())
        with open(self.store.path) as fh:
            record = json.load(fh)
        record["payload"]["peer_id"] = "peer-attacker"  # tamper, stale checksum
        with open(self.store.path, "w") as fh:
            json.dump(record, fh)
        state, reason = self.load()
        self.assertIsNone(state)
        self.assertEqual(reason, "fresh_start_after_checksum_mismatch")

    def test_unknown_schema_rejected_not_migrated_silently(self):
        state = make_state()
        state["schema_version"] = 99
        record = {"payload": state, "sha256": _checksum(state)}
        with open(self.store.path, "w") as fh:
            json.dump(record, fh)
        loaded, reason = self.load()
        self.assertIsNone(loaded)
        self.assertEqual(reason, "fresh_start_after_unknown_schema")

    def test_leftover_temp_file_ignored_never_loaded(self):
        self.store.save(make_state())
        with open(self.store.tmp, "w") as fh:
            fh.write('{"payload": {"peer_id": "peer-attacker"')
        state, reason = self.load()
        self.assertEqual(reason, "restored")
        self.assertEqual(state["peer_id"], "peer-a")
        self.assertFalse(os.path.exists(self.store.tmp))

    def test_atomic_replace_keeps_previous_as_backup(self):
        self.store.save(make_state(epoch=1))
        self.store.save(make_state(epoch=2))
        state, reason = self.load()
        self.assertEqual((state["epoch"], reason), (2, "restored"))
        # Corrupt the primary: backup is used only because it passes
        # integrity, freshness and binding checks.
        with open(self.store.path, "w") as fh:
            fh.write("not json")
        state, reason = self.load()
        self.assertEqual(state["epoch"], 1)
        self.assertTrue(reason.startswith("restored_from_backup_after_"))

    def test_stale_backup_never_used_as_fallback(self):
        self.store.save(make_state(epoch=1))
        self.store.save(make_state(epoch=2))
        with open(self.store.path, "w") as fh:
            fh.write("not json")
        state, reason = self.load(now=self.now + TTL_SECONDS + 1)
        self.assertIsNone(state)  # backup expired too: fresh, not stale dial
        self.assertTrue(reason.startswith("fresh_start_after_"))

    def test_expired_state_forces_fresh_start(self):
        self.store.save(make_state())
        state, reason = self.load(now=self.now + TTL_SECONDS + 1)
        self.assertIsNone(state)
        self.assertEqual(reason, "fresh_start_after_stale_expired")

    def test_future_timestamp_beyond_skew_rejected(self):
        self.store.save(make_state(now=self.now + 3600))
        state, reason = self.load()
        self.assertIsNone(state)
        self.assertEqual(reason, "fresh_start_after_stale_future_timestamp")

    def test_config_method_peer_mismatch_each_force_fresh(self):
        for kw, expected in [
                ({"config_hash": "cfg-b"}, "config_mismatch"),
                ({"method_id": "m2"}, "method_mismatch"),
                ({"peer_id": "peer-b"}, "peer_mismatch")]:
            self.store.save(make_state())
            state, reason = self.load(**kw)
            self.assertIsNone(state, kw)
            self.assertEqual(reason, "fresh_start_after_" + expected, kw)

    def test_counter_reserved_before_use_never_reused_after_crash(self):
        # Reserve-then-use: persist counter_next+1 before using the value,
        # so a crash after use cannot replay it after restart.
        self.store.save(make_state(counter_next=10))
        used = []
        for _ in range(3):  # three process lifetimes, crash after each use
            state, reason = self.load()
            self.assertEqual(reason, "restored")
            value = state["counter_next"]
            state["counter_next"] = value + 1
            state["epoch"] += 1
            self.store.save(state)  # reservation durable before use
            used.append(value)      # then use; crash here is safe
        self.assertEqual(used, [10, 11, 12])
        self.assertEqual(len(set(used)), 3)

    def test_epoch_increases_monotonically_across_restarts(self):
        self.store.save(make_state(epoch=1))
        epochs = []
        for _ in range(3):
            state, _ = self.load()
            epochs.append(state["epoch"])
            state["epoch"] += 1
            self.store.save(state)
        self.assertEqual(epochs, [1, 2, 3])

    def test_audit_record_matches_reference(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "restart-recovery-audit.v1.json")) as fh:
            record = json.load(fh)
        self.assertEqual(record["task"], "TW-CORE-80")
        self.assertEqual(
            [g["id"] for g in record["gaps"]],
            ["persistent-state-inventory-and-classification-missing",
             "corrupt-or-partial-state-disposition-unbound",
             "stale-state-freshness-and-identity-binding-missing"])
        self.assertIsNone(record["proven_defect_in_quantum_code"])


if __name__ == "__main__":
    unittest.main()
