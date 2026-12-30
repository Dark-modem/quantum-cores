"""TW-CORE-88 reference semantics: ctunnel version negotiation.

Executable reference for the three gaps in
version-negotiation-audit.v1.json: explicit rejection of an
incompatible/unknown protocol version with no silent downgrade to an
insecure mode, documented older/newer-peer behaviour (highest common
version at or above a security floor, required unknown capabilities
rejected), and clear secret-free errors with bounded negotiation
attempts. Models the contract a future driver must satisfy; not
runtime code.
"""
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_COMPONENT = 9999
_VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$")


class NegotiationError(Exception):
    """Named, secret-free negotiation failure (code + safe detail)."""

    def __init__(self, code, detail=""):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail


def parse_version(text):
    """Strict 'major.minor'; anything else is unknown, never guessed."""
    if not isinstance(text, str):
        raise NegotiationError("unknown_version", "not a version string")
    m = _VERSION_RE.match(text.strip())
    if not m:
        raise NegotiationError("unknown_version", "unrecognised version format")
    major, minor = int(m.group(1)), int(m.group(2))
    if major > MAX_COMPONENT or minor > MAX_COMPONENT:
        raise NegotiationError("unknown_version", "version component too large")
    return (major, minor)


def fmt(version):
    return "%d.%d" % version


def sanitise_peer_text(text, secrets=(), limit=64):
    """Peer-supplied text for an error/log: bounded, control-free, scrubbed."""
    out = "".join(ch for ch in str(text) if ch.isprintable())
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), "[redacted]")
    return out[:limit]


class Negotiator:
    """One peer negotiation: floor, no insecure fallback, bounded tries."""

    def __init__(self, supported, min_version, secure_from,
                 max_attempts=3, secrets=()):
        self.supported = sorted({parse_version(v) for v in supported})
        if not self.supported:
            raise ValueError("no supported versions")
        self.min_version = parse_version(min_version)
        self.secure_from = parse_version(secure_from)
        if self.min_version < self.secure_from:
            # A floor below the first secure version would re-open the
            # silent-downgrade hole; refuse to construct such a policy.
            raise ValueError("min_version below secure_from")
        self.max_attempts = max_attempts
        self.secrets = tuple(secrets)
        self.attempts = 0
        self.rejections = 0

    def _supported_range(self):
        return "%s-%s" % (fmt(self.supported[0]), fmt(self.supported[-1]))

    def negotiate(self, peer_offer, peer_capabilities=(),
                  required_capabilities=(), allow_legacy=False):
        """Return dict(selected, legacy_mode, capabilities) or raise.

        peer_offer: iterable of version strings the peer claims.
        Unknown/incompatible versions are rejected explicitly; the
        selected version is the highest common version at or above
        the floor. There is no fallback below the floor and no
        insecure mode unless allow_legacy is explicitly True, in
        which case legacy_mode is reported, never silent.
        """
        self.attempts += 1
        if self.attempts > self.max_attempts:
            self.rejections += 1
            raise NegotiationError(
                "negotiation_attempts_exceeded",
                "too many negotiation attempts; supported " +
                self._supported_range())
        try:
            offered = [parse_version(v) for v in peer_offer]
        except NegotiationError:
            self.rejections += 1
            raise
        if not offered:
            self.rejections += 1
            raise NegotiationError(
                "incompatible_version",
                "peer offered no version; supported " +
                self._supported_range())
        common = [v for v in offered if v in self.supported]
        acceptable = [v for v in common if v >= self.min_version]
        legacy = False
        if not acceptable:
            below_floor = [v for v in common if v < self.min_version]
            if below_floor and allow_legacy:
                acceptable = below_floor
                legacy = True
            else:
                self.rejections += 1
                raise NegotiationError(
                    "incompatible_version",
                    "no common version at or above %s; supported %s" %
                    (fmt(self.min_version), self._supported_range()))
        selected = max(acceptable)
        if selected < self.secure_from and not legacy:
            self.rejections += 1
            raise NegotiationError(
                "incompatible_version",
                "selected version below secure floor; supported " +
                self._supported_range())
        peer_caps = set(peer_capabilities)
        unknown_required = [c for c in required_capabilities
                            if c not in peer_caps]
        if unknown_required:
            self.rejections += 1
            raise NegotiationError(
                "missing_required_capability",
                "peer lacks required capability: " +
                sanitise_peer_text(",".join(sorted(unknown_required)),
                                   self.secrets))
        return {"selected": fmt(selected), "legacy_mode": legacy,
                "capabilities": sorted(peer_caps &
                                       set(required_capabilities))}


def make(**kw):
    args = dict(supported=["1.5", "2.0", "2.1"], min_version="2.0",
                secure_from="2.0")
    args.update(kw)
    return Negotiator(**args)


class VersionNegotiationTests(unittest.TestCase):
    def test_exact_match_selects_it(self):
        self.assertEqual(make().negotiate(["2.0"])["selected"], "2.0")

    def test_highest_common_selected(self):
        self.assertEqual(make().negotiate(["2.0", "2.1"])["selected"], "2.1")

    def test_older_peer_above_floor_accepted(self):
        n = make(min_version="1.5", secure_from="1.5")
        self.assertEqual(n.negotiate(["1.5"])["selected"], "1.5")

    def test_older_peer_below_floor_rejected_not_downgraded(self):
        with self.assertRaises(NegotiationError) as ctx:
            make().negotiate(["1.5"])
        self.assertEqual(ctx.exception.code, "incompatible_version")

    def test_newer_peer_only_rejected_with_supported_range(self):
        with self.assertRaises(NegotiationError) as ctx:
            make().negotiate(["3.0"])
        self.assertIn("1.5-2.1", str(ctx.exception))

    def test_newer_minor_peer_falls_to_highest_common(self):
        # Peer newer than us but also offering a common version:
        # documented behaviour is the highest common, not a guess.
        self.assertEqual(make().negotiate(["2.9", "2.1"])["selected"], "2.1")

    def test_unknown_version_format_rejected(self):
        for bad in ["v2", "2", "2.0.0", "latest", "", "2.x", "-1.0",
                    "02.0", "2.0;drop", None, 2.0]:
            with self.assertRaises(NegotiationError, msg=repr(bad)):
                make().negotiate([bad])

    def test_huge_version_component_rejected(self):
        with self.assertRaises(NegotiationError):
            parse_version("99999.0")

    def test_empty_offer_rejected(self):
        with self.assertRaises(NegotiationError):
            make().negotiate([])

    def test_no_silent_legacy_mode_by_default(self):
        with self.assertRaises(NegotiationError):
            make().negotiate(["1.5"], allow_legacy=False)

    def test_explicit_legacy_is_reported_never_silent(self):
        result = make().negotiate(["1.5"], allow_legacy=True)
        self.assertEqual(result["selected"], "1.5")
        self.assertTrue(result["legacy_mode"])

    def test_floor_below_secure_version_refused_at_construction(self):
        with self.assertRaises(ValueError):
            Negotiator(["1.5", "2.0"], min_version="1.5",
                       secure_from="2.0")

    def test_downgrade_offer_mixed_with_common_picks_common(self):
        # Attacker/peer also offering an old version must not pull
        # selection below the floor when a common secure one exists.
        result = make().negotiate(["1.5", "2.0"])
        self.assertEqual(result["selected"], "2.0")
        self.assertFalse(result["legacy_mode"])

    def test_required_capability_missing_rejected(self):
        with self.assertRaises(NegotiationError) as ctx:
            make().negotiate(["2.0"], peer_capabilities=["udp"],
                             required_capabilities=["auth-v2"])
        self.assertEqual(ctx.exception.code, "missing_required_capability")

    def test_optional_unknown_capability_ignored_not_enabled(self):
        result = make().negotiate(
            ["2.0"], peer_capabilities=["auth-v2", "experimental-x"],
            required_capabilities=["auth-v2"])
        self.assertEqual(result["capabilities"], ["auth-v2"])

    def test_error_is_secret_free(self):
        n = make(secrets=["s3cr3t-token"])
        with self.assertRaises(NegotiationError) as ctx:
            n.negotiate(["2.0"], peer_capabilities=[],
                        required_capabilities=["s3cr3t-token"])
        self.assertNotIn("s3cr3t-token", str(ctx.exception))
        self.assertIn("[redacted]", str(ctx.exception))

    def test_peer_text_sanitised_and_bounded(self):
        out = sanitise_peer_text("a\x00b\x1b[31m" + "x" * 200,
                                 secrets=())
        self.assertNotIn("\x00", out)
        self.assertLessEqual(len(out), 64)

    def test_attempts_bounded(self):
        n = make(max_attempts=2)
        for _ in range(2):
            with self.assertRaises(NegotiationError):
                n.negotiate(["3.0"])
        with self.assertRaises(NegotiationError) as ctx:
            n.negotiate(["2.0"])
        self.assertEqual(ctx.exception.code,
                         "negotiation_attempts_exceeded")

    def test_rejections_counted(self):
        n = make()
        with self.assertRaises(NegotiationError):
            n.negotiate(["9.9"])
        self.assertEqual(n.rejections, 1)

    def test_audit_record_shape(self):
        with open(os.path.join(HERE, "version-negotiation-audit.v1.json"),
                  encoding="utf-8") as fh:
            record = json.load(fh)
        self.assertEqual(record["task"], "TW-CORE-88")
        self.assertEqual(record["base"], "dev")
        self.assertEqual(len(record["gaps"]), 3)
        for gap in record["gaps"]:
            self.assertTrue(gap["id"])
            self.assertTrue(gap["owner"])
            self.assertTrue(gap["reference_semantics"])


if __name__ == "__main__":
    unittest.main()
