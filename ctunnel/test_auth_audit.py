"""TW-CORE-66 (Core Developer): ctunnel authentication / invalid-connection
rejection audit -- executable reference semantics.

Audited on fresh dev 13ee2c3863f6: ctunnel/ holds only MANIFEST.json +
NOTICE.md (zero .go in the 34-blob dev tree, no listener/auth code).
hardening.go on open PR #70 validates a secret *reference* shape only and
allows SecretRef == "" for every one of the 49 methods; the manifest has
no per-method auth field; the execution contract (#76) and checklist (#70)
say nothing about rejecting a client with no/invalid credential, about what
an auth failure may reveal, or about repeated failed attempts. Audits
#77-#82 (resource leak, config validation, concurrency, log/metric scrubbing,
truncated input, resource bounds) do not cover this: #80 scrubs logs, not
the wire response; #82 caps connections, not failed-auth attempts.

This file encodes the target semantics for the contract amendment:
  1. every manifest method is explicitly classified auth-required or
     explicitly unauthenticated-by-design (with compensating control);
     a required method with no credential is rejected before any session;
  2. missing credential, invalid credential, unknown peer and lockout all
     produce one identical generic failure (no oracle distinguishing them,
     no sensitive reason on the wire; the distinct reason is internal only);
     credential comparison is constant-time;
  3. repeated failures are throttled per peer and globally with backoff /
     lockout, a success resets the peer counter, and lockout never changes
     the generic failure shape.
All samples are synthetic; no real credential appears anywhere.
"""

import hashlib
import hmac
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

GENERIC_FAILURE = {"ok": False, "error": "authentication_failed"}


def load_manifest_methods():
    with open(os.path.join(HERE, "MANIFEST.json")) as fh:
        return json.load(fh)["methods"]


def validate_classification(methods, classification):
    """Every method must be classified; unclassified is a config error."""
    errors = []
    names = {m["name"] for m in methods}
    for name in sorted(names - set(classification)):
        errors.append("method not classified for auth: %s" % name)
    for name in sorted(set(classification) - names):
        errors.append("classified method not in manifest: %s" % name)
    for name, entry in classification.items():
        if entry.get("auth") not in ("required", "none_by_design"):
            errors.append("bad auth class for %s" % name)
        if entry.get("auth") == "none_by_design" and not entry.get("compensating_control"):
            errors.append("unauthenticated-by-design needs a compensating control: %s" % name)
    return errors


class AuthGate:
    """Reference auth gate: generic failure, constant-time compare, throttle."""

    def __init__(self, classification, max_failures=5, lockout_seconds=300,
                 global_max_failures=50):
        self.classification = classification
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self.global_max_failures = global_max_failures
        self._peers = {}          # peer_id -> sha256 hex of expected credential
        self._failures = {}       # peer_id -> consecutive failure count
        self._locked_until = {}   # peer_id -> unlock time
        self._global_failures = 0
        self.internal_log = []    # (peer_id, internal_reason) -- never on wire

    def register_peer(self, peer_id, credential):
        self._peers[peer_id] = hashlib.sha256(credential.encode()).hexdigest()

    def _fail(self, peer_id, reason, now):
        self.internal_log.append((peer_id, reason))
        self._failures[peer_id] = self._failures.get(peer_id, 0) + 1
        self._global_failures += 1
        if self._failures[peer_id] >= self.max_failures:
            # Exponential backoff per lockout round, capped at 8x base.
            rounds = self._failures[peer_id] // self.max_failures
            self._locked_until[peer_id] = now + self.lockout_seconds * min(2 ** (rounds - 1), 8)
        return dict(GENERIC_FAILURE)

    def authenticate(self, method, peer_id, credential, now):
        entry = self.classification.get(method)
        if entry is None:
            return self._fail(peer_id, "unclassified_method", now)
        if entry["auth"] == "none_by_design":
            return {"ok": True, "auth": "none_by_design"}
        if now < self._locked_until.get(peer_id, 0):
            # Attempts during lockout do not extend it (no self-DoS lever).
            self.internal_log.append((peer_id, "locked_out"))
            return dict(GENERIC_FAILURE)
        if self._global_failures >= self.global_max_failures:
            return self._fail(peer_id, "global_throttle", now)
        if not credential:
            return self._fail(peer_id, "missing_credential", now)
        expected = self._peers.get(peer_id)
        presented = hashlib.sha256(credential.encode()).hexdigest()
        # Constant-time compare; unknown peer compares against a dummy so
        # the path length does not distinguish unknown from invalid.
        if not hmac.compare_digest(presented, expected or ("0" * 64)):
            return self._fail(peer_id, "invalid_credential" if expected else "unknown_peer", now)
        self._failures.pop(peer_id, None)
        self._locked_until.pop(peer_id, None)
        return {"ok": True, "auth": "required"}


# Synthetic classification used only to exercise the semantics; the real
# per-method table is the contract amendment's job (owner: Core Developer
# with Network & Lab Engineer confirming upstream behaviour per method).
def synthetic_classification(methods):
    required = {"wireguard", "xfrm-ipsec", "dtls-1.3", "quic-v1", "wg-stealth",
                "openvpn-dco", "esp-udp", "wss", "wssmux"}
    out = {}
    for m in methods:
        if m["name"] in required:
            out[m["name"]] = {"auth": "required"}
        else:
            out[m["name"]] = {"auth": "none_by_design",
                              "compensating_control": "endpoint allowlist + network isolation"}
    return out


class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.methods = load_manifest_methods()

    def test_manifest_has_49_methods_and_no_auth_field_today(self):
        self.assertEqual(len(self.methods), 49)
        for m in self.methods:
            self.assertNotIn("auth", m)
            self.assertNotIn("credential", m)

    def test_full_classification_validates(self):
        self.assertEqual(validate_classification(self.methods, synthetic_classification(self.methods)), [])

    def test_unclassified_method_is_config_error(self):
        cls = synthetic_classification(self.methods)
        del cls["gre"]
        self.assertTrue(any("gre" in e for e in validate_classification(self.methods, cls)))

    def test_none_by_design_needs_compensating_control(self):
        cls = synthetic_classification(self.methods)
        cls["gre"] = {"auth": "none_by_design"}
        self.assertTrue(any("gre" in e for e in validate_classification(self.methods, cls)))

    def test_unknown_method_in_classification_rejected(self):
        cls = synthetic_classification(self.methods)
        cls["no-such-method"] = {"auth": "required"}
        self.assertTrue(validate_classification(self.methods, cls))


class RejectionTests(unittest.TestCase):
    def setUp(self):
        self.methods = load_manifest_methods()
        self.gate = AuthGate(synthetic_classification(self.methods))
        self.gate.register_peer("peer-a", "synthetic-credential-a")

    def test_valid_credential_accepted(self):
        self.assertTrue(self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=0)["ok"])

    def test_missing_credential_rejected_generically(self):
        for missing in (None, ""):
            self.assertEqual(self.gate.authenticate("wireguard", "peer-a", missing, now=0), GENERIC_FAILURE)

    def test_invalid_credential_rejected_generically(self):
        self.assertEqual(self.gate.authenticate("wireguard", "peer-a", "wrong", now=0), GENERIC_FAILURE)

    def test_unknown_peer_indistinguishable_from_invalid(self):
        unknown = self.gate.authenticate("wireguard", "peer-unknown", "whatever", now=0)
        invalid = self.gate.authenticate("wireguard", "peer-a", "wrong", now=0)
        missing = self.gate.authenticate("wireguard", "peer-a", None, now=0)
        self.assertEqual(unknown, invalid)
        self.assertEqual(invalid, missing)

    def test_failure_never_leaks_reason_or_credential(self):
        result = self.gate.authenticate("wireguard", "peer-a", "wrong-secret-value", now=0)
        blob = json.dumps(result)
        self.assertNotIn("wrong-secret-value", blob)
        for reason in ("invalid", "unknown", "missing", "locked", "peer-a"):
            self.assertNotIn(reason, blob)

    def test_internal_reason_recorded_separately(self):
        self.gate.authenticate("wireguard", "peer-a", None, now=0)
        self.gate.authenticate("wireguard", "peer-x", "y", now=0)
        reasons = [r for _, r in self.gate.internal_log]
        self.assertEqual(reasons, ["missing_credential", "unknown_peer"])

    def test_unclassified_method_rejected(self):
        self.assertEqual(self.gate.authenticate("nope", "peer-a", "synthetic-credential-a", now=0), GENERIC_FAILURE)

    def test_none_by_design_method_admitted_without_credential(self):
        self.assertTrue(self.gate.authenticate("gre", "peer-a", None, now=0)["ok"])


class ThrottleTests(unittest.TestCase):
    def setUp(self):
        self.methods = load_manifest_methods()
        self.gate = AuthGate(synthetic_classification(self.methods), max_failures=3, lockout_seconds=100)
        self.gate.register_peer("peer-a", "synthetic-credential-a")
        self.gate.register_peer("peer-b", "synthetic-credential-b")

    def fail(self, peer="peer-a", now=0, n=1):
        for _ in range(n):
            self.gate.authenticate("wireguard", peer, "wrong", now=now)

    def test_lockout_after_max_failures_even_with_valid_credential(self):
        self.fail(n=3, now=0)
        self.assertEqual(
            self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=50),
            GENERIC_FAILURE)

    def test_lockout_expires_and_valid_credential_accepted(self):
        self.fail(n=3, now=0)
        self.assertTrue(self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=101)["ok"])

    def test_success_resets_failure_counter(self):
        self.fail(n=2, now=0)
        self.assertTrue(self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=1)["ok"])
        self.fail(n=2, now=2)
        self.assertTrue(self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=3)["ok"])

    def test_lockout_is_per_peer_not_global(self):
        self.fail(peer="peer-a", n=3, now=0)
        self.assertTrue(self.gate.authenticate("wireguard", "peer-b", "synthetic-credential-b", now=50)["ok"])

    def test_lockout_response_same_generic_shape(self):
        self.fail(n=3, now=0)
        locked = self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=10)
        self.assertEqual(locked, GENERIC_FAILURE)

    def test_backoff_grows_on_repeated_lockout(self):
        self.fail(n=3, now=0)          # locked until 100
        self.fail(n=3, now=101)        # second round: locked until 101+200
        self.assertEqual(
            self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=250),
            GENERIC_FAILURE)
        self.assertTrue(self.gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=302)["ok"])

    def test_global_throttle_caps_distributed_guessing(self):
        gate = AuthGate(synthetic_classification(self.methods), max_failures=100,
                        global_max_failures=5)
        gate.register_peer("peer-a", "synthetic-credential-a")
        for i in range(5):
            gate.authenticate("wireguard", "attacker-%d" % i, "guess", now=0)
        self.assertEqual(gate.authenticate("wireguard", "peer-a", "synthetic-credential-a", now=1),
                         GENERIC_FAILURE)


if __name__ == "__main__":
    unittest.main()
