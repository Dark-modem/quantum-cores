"""TW-CORE-139 (Core Developer): ctunnel credential-expiry reference model.

Contract required by the audit: validity-window enforcement (incl.
mid-session expiry), fail-closed rejection with no insecure fallback and
a generic external error, and trust-anchor + peer-identity binding.
"""
import json
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
GENERIC_ERROR = "credential_rejected"


class CredentialGate:
    def __init__(self, expected_identity, trust_anchors, skew=60,
                 grace=300, rotation_overlap=None):
        self.expected_identity = expected_identity
        self.trust_anchors = set(trust_anchors)
        self.skew = skew
        self.grace = grace
        self.rotation_overlap = rotation_overlap  # (start, end) or None
        self.counters = {"expired": 0, "not_yet_valid": 0, "revoked": 0,
                         "wrong_identity": 0, "untrusted_chain": 0,
                         "fallback_refused": 0, "accepted": 0}

    def check(self, now, cred):
        """cred: dict(not_before, not_after, identity, chain_anchor,
        revoked=False, generation='current'). Returns (ok, external)."""
        cause = None
        if cred.get("revoked"):
            cause = "revoked"
        elif now < cred["not_before"] - self.skew:
            cause = "not_yet_valid"
        elif now > cred["not_after"] + self.skew:
            cause = "expired"
        elif cred["chain_anchor"] not in self.trust_anchors:
            cause = "untrusted_chain"
        elif cred["identity"] != self.expected_identity:
            cause = "wrong_identity"
        elif cred.get("generation") == "previous":
            ov = self.rotation_overlap
            if not ov or not (ov[0] <= now <= ov[1]):
                cause = "wrong_identity"   # rotated out, no overlap
        if cause:
            self.counters[cause] += 1
            return False, GENERIC_ERROR     # never leak which check failed
        self.counters["accepted"] += 1
        return True, None

    def connect(self, now, cred, allow_insecure_fallback=False):
        ok, err = self.check(now, cred)
        if ok:
            return "connected"
        if allow_insecure_fallback:
            # Even if a caller asks, fallback is refused by contract.
            self.counters["fallback_refused"] += 1
        return err                          # fail closed, no downgrade

    def session_crossing_expiry(self, now, cred, revalidated=False):
        if now <= cred["not_after"] + self.skew:
            return "continue"
        if revalidated:
            return "continue_revalidated"
        if now <= cred["not_after"] + self.skew + self.grace:
            return "revalidate_now"
        return "terminate"

    def renewal_warning(self, now, cred, warn_before=7 * 86400):
        return cred["not_after"] - now <= warn_before


def cred(**kw):
    base = {"not_before": 1000, "not_after": 2000,
            "identity": "peer.example", "chain_anchor": "ca-1"}
    base.update(kw)
    return base


class CredentialExpiryAuditTest(unittest.TestCase):
    def setUp(self):
        self.g = CredentialGate("peer.example", ["ca-1"])

    def test_audit_file_shape(self):
        data = json.loads((HERE / "credential-expiry-audit.v1.json").read_text())
        self.assertEqual([g["id"] for g in data["gaps"]],
                         ["CERT-1", "CERT-2", "CERT-3"])
        self.assertEqual(data["evidence"]["manifest_methods"], 49)

    def test_valid_credential_accepted(self):
        self.assertEqual(self.g.connect(1500, cred()), "connected")

    def test_expired_rejected_generic(self):
        ok, err = self.g.check(3000, cred())
        self.assertFalse(ok)
        self.assertEqual(err, GENERIC_ERROR)
        self.assertEqual(self.g.counters["expired"], 1)

    def test_not_yet_valid_rejected(self):
        self.assertFalse(self.g.check(500, cred())[0])
        self.assertEqual(self.g.counters["not_yet_valid"], 1)

    def test_clock_skew_margin_bounded(self):
        self.assertTrue(self.g.check(2060, cred())[0])    # within skew
        self.assertFalse(self.g.check(2061, cred())[0])   # beyond skew
        self.assertTrue(self.g.check(940, cred())[0])
        self.assertFalse(self.g.check(939, cred())[0])

    def test_revoked_rejected_even_inside_validity(self):
        self.assertFalse(self.g.check(1500, cred(revoked=True))[0])
        self.assertEqual(self.g.counters["revoked"], 1)

    def test_wrong_identity_valid_credential_rejected(self):
        self.assertFalse(
            self.g.check(1500, cred(identity="other.example"))[0])
        self.assertEqual(self.g.counters["wrong_identity"], 1)

    def test_untrusted_chain_and_self_signed_rejected(self):
        self.assertFalse(
            self.g.check(1500, cred(chain_anchor="self-signed"))[0])
        self.assertEqual(self.g.counters["untrusted_chain"], 1)

    def test_no_insecure_fallback_on_invalid_credential(self):
        r = self.g.connect(3000, cred(), allow_insecure_fallback=True)
        self.assertEqual(r, GENERIC_ERROR)   # never "connected_insecure"
        self.assertEqual(self.g.counters["fallback_refused"], 1)

    def test_external_error_never_leaks_cause(self):
        errors = {self.g.check(3000, cred())[1],
                  self.g.check(500, cred())[1],
                  self.g.check(1500, cred(revoked=True))[1],
                  self.g.check(1500, cred(identity="x"))[1]}
        self.assertEqual(errors, {GENERIC_ERROR})

    def test_mid_session_expiry_grace_then_terminate(self):
        c = cred()
        self.assertEqual(self.g.session_crossing_expiry(2000, c), "continue")
        self.assertEqual(
            self.g.session_crossing_expiry(2200, c), "revalidate_now")
        self.assertEqual(
            self.g.session_crossing_expiry(2200, c, revalidated=True),
            "continue_revalidated")
        self.assertEqual(
            self.g.session_crossing_expiry(3000, c), "terminate")

    def test_rotation_overlap_window(self):
        g = CredentialGate("peer.example", ["ca-1"],
                           rotation_overlap=(1400, 1600))
        old = cred(generation="previous")
        self.assertTrue(g.check(1500, old)[0])     # inside overlap
        self.assertFalse(g.check(1700, old)[0])    # rotated out

    def test_renewal_warning_before_expiry(self):
        c = cred(not_after=1000 + 30 * 86400)
        self.assertFalse(self.g.renewal_warning(1000, c))
        self.assertTrue(self.g.renewal_warning(1000 + 24 * 86400, c))


if __name__ == "__main__":
    unittest.main()
