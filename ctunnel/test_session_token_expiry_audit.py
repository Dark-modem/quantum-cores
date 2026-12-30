"""TW-CORE-90 reference semantics: ctunnel session/token expiry.

Executable reference for the three gaps in
session-token-expiry-audit.v1.json: bounded absolute + idle session
lifetime with expired credentials rejected and refresh only by
rotation inside a window, wall-clock jumps forward/backward that can
neither resurrect nor extend a session (a monotonic deadline anchors
expiry and a large wall/monotonic drift forces re-authentication),
and strict boundary/malformed-timestamp handling with secret-free
errors. Models the contract a future driver must satisfy; not
runtime code. All samples synthetic.
"""
import json
import math
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class ExpiryError(Exception):
    """Named, secret-free expiry failure (code only, no token echo)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _is_time(value):
    return (isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value) and value >= 0)


class ExpiryPolicy:
    """Session/token lifetime policy with hard caps on every knob."""

    def __init__(self, max_ttl=3600, max_idle=900, leeway=60,
                 max_leeway=300, refresh_window=300,
                 jump_threshold=300):
        if not _is_time(max_ttl) or max_ttl == 0:
            raise ValueError("max_ttl must be positive")
        if not _is_time(max_idle) or max_idle == 0:
            raise ValueError("max_idle must be positive")
        if not _is_time(leeway) or not _is_time(max_leeway):
            raise ValueError("leeway must be a finite non-negative number")
        if leeway > max_leeway:
            # Unbounded leeway is unbounded expiry extension; refuse it
            # at construction instead of trusting every call site.
            raise ValueError("leeway above max_leeway")
        if not _is_time(refresh_window) or refresh_window == 0:
            raise ValueError("refresh_window must be positive")
        if not _is_time(jump_threshold) or jump_threshold == 0:
            raise ValueError("jump_threshold must be positive")
        self.max_ttl = max_ttl
        self.max_idle = max_idle
        self.leeway = leeway
        self.refresh_window = refresh_window
        self.jump_threshold = jump_threshold
        self.revoked = set()
        self._next_id = 0

    def issue(self, wall, mono, ttl=600, idle_ttl=300, not_before=None):
        """Issue a token anchored to both wall and monotonic clocks."""
        if not _is_time(wall) or not _is_time(mono):
            raise ExpiryError("malformed_credential")
        if not _is_time(ttl) or ttl == 0 or ttl > self.max_ttl:
            # No indefinite session: zero/None/over-cap TTL is refused,
            # never silently clamped to a longer life.
            raise ValueError("ttl outside (0, max_ttl]")
        if not _is_time(idle_ttl) or idle_ttl == 0 \
                or idle_ttl > self.max_idle or idle_ttl > ttl:
            raise ValueError("idle_ttl outside (0, min(max_idle, ttl)]")
        nbf = wall if not_before is None else not_before
        if not _is_time(nbf) or nbf >= wall + ttl:
            raise ValueError("not_before outside the token lifetime")
        self._next_id += 1
        return {
            "id": "synthetic-%d" % self._next_id,
            "issued_wall": wall,
            "not_before_wall": nbf,
            "expires_wall": wall + ttl,
            "issued_mono": mono,
            "ttl": ttl,
            "idle_ttl": idle_ttl,
            "last_activity_mono": mono,
        }

    def _check_shape(self, token):
        fields = ("issued_wall", "not_before_wall", "expires_wall",
                  "issued_mono", "ttl", "idle_ttl",
                  "last_activity_mono")
        if not isinstance(token, dict) or not token.get("id"):
            raise ExpiryError("malformed_credential")
        for field in fields:
            if not _is_time(token.get(field)):
                raise ExpiryError("malformed_credential")
        if token["expires_wall"] <= token["issued_wall"] \
                or token["ttl"] == 0 or token["ttl"] > self.max_ttl \
                or token["expires_wall"] - token["issued_wall"] \
                != token["ttl"]:
            raise ExpiryError("malformed_credential")

    def validate(self, token, wall, mono):
        """Return True for a live token; raise ExpiryError otherwise.

        ``exp`` is exclusive and ``nbf`` inclusive, each widened only
        by the capped leeway. Expiry is whichever clock reaches it
        first: a forward wall jump expires by wall time, a backward
        wall jump cannot extend past the monotonic deadline.
        """
        if not _is_time(wall) or not _is_time(mono):
            raise ExpiryError("malformed_credential")
        self._check_shape(token)
        if token["id"] in self.revoked:
            raise ExpiryError("credential_revoked")
        if mono < token["issued_mono"] \
                or token["last_activity_mono"] < token["issued_mono"] \
                or token["last_activity_mono"] > mono:
            # Monotonic time must not run backwards; an inconsistent
            # sample is a clock anomaly, so fail closed.
            raise ExpiryError("clock_jump_detected")
        if wall >= token["expires_wall"] + self.leeway \
                or mono >= token["issued_mono"] + token["ttl"] \
                + self.leeway:
            raise ExpiryError("credential_expired")
        if wall < token["not_before_wall"] - self.leeway \
                or token["issued_wall"] > wall + self.leeway:
            raise ExpiryError("credential_not_yet_valid")
        if mono - token["last_activity_mono"] >= token["idle_ttl"]:
            raise ExpiryError("session_idle_expired")
        expected_wall = token["issued_wall"] \
            + (mono - token["issued_mono"])
        if abs(wall - expected_wall) > self.jump_threshold:
            # Still nominally live, but wall and monotonic time have
            # diverged too far to trust either expiry reading (NTP
            # step, manual change, VM resume): require re-auth
            # instead of silently keeping or extending the session.
            raise ExpiryError("clock_jump_detected")
        return True

    def touch(self, token, wall, mono):
        """Record activity; never extends the absolute expiry."""
        self.validate(token, wall, mono)
        token["last_activity_mono"] = mono
        return token

    def refresh(self, token, wall, mono, ttl=600, idle_ttl=300):
        """Rotate inside the refresh window; the old token dies.

        An expired, idle-expired, revoked or clock-jumped token
        cannot be refreshed back to life, and an early refresh is
        refused so rotation cannot be used to keep resetting the
        absolute deadline unnoticed.
        """
        self.validate(token, wall, mono)
        if token["expires_wall"] - wall > self.refresh_window:
            raise ExpiryError("refresh_too_early")
        new_token = self.issue(wall, mono, ttl=ttl, idle_ttl=idle_ttl)
        self.revoked.add(token["id"])
        return new_token

    def revoke(self, token):
        if isinstance(token, dict) and token.get("id"):
            self.revoked.add(token["id"])


def make(**kw):
    return ExpiryPolicy(**kw)


class SessionTokenExpiryTests(unittest.TestCase):
    def test_live_token_validates(self):
        p = make()
        t = p.issue(wall=1000, mono=500)
        self.assertTrue(p.validate(t, wall=1100, mono=600))

    def test_expired_by_wall_rejected(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, ttl=600)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1601, mono=1101)
        self.assertEqual(ctx.exception.code, "credential_expired")

    def test_expiry_boundary_is_exclusive(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, ttl=600, idle_ttl=600)
        p.touch(t, wall=1300, mono=800)
        self.assertTrue(p.validate(t, wall=1599, mono=1099))
        with self.assertRaises(ExpiryError):
            p.validate(t, wall=1600, mono=1100)

    def test_not_before_boundary_is_inclusive(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, not_before=1200)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1199, mono=699)
        self.assertEqual(ctx.exception.code,
                         "credential_not_yet_valid")
        self.assertTrue(p.validate(t, wall=1200, mono=700))

    def test_future_issued_token_rejected_beyond_leeway(self):
        p = make(leeway=60)
        t = p.issue(wall=2000, mono=500)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1000, mono=500)
        self.assertEqual(ctx.exception.code,
                         "credential_not_yet_valid")

    def test_small_skew_within_leeway_tolerated(self):
        p = make(leeway=60)
        t = p.issue(wall=1000, mono=500, ttl=600, idle_ttl=600)
        p.touch(t, wall=1300, mono=800)
        # Peer/local clocks disagree by 30s past nominal expiry.
        self.assertTrue(p.validate(t, wall=1630, mono=1100))

    def test_leeway_above_cap_refused_at_construction(self):
        with self.assertRaises(ValueError):
            make(leeway=301, max_leeway=300)

    def test_indefinite_or_over_cap_ttl_refused(self):
        p = make()
        for bad_ttl in (0, -1, None, float("inf"), 3601):
            with self.assertRaises((ValueError, ExpiryError),
                                   msg=repr(bad_ttl)):
                p.issue(wall=1000, mono=500, ttl=bad_ttl)

    def test_idle_expiry_rejected(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, ttl=600, idle_ttl=120)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1120, mono=620)
        self.assertEqual(ctx.exception.code, "session_idle_expired")

    def test_activity_does_not_extend_absolute_expiry(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, ttl=600, idle_ttl=300)
        p.touch(t, wall=1250, mono=750)
        p.touch(t, wall=1500, mono=1000)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1600, mono=1100)
        self.assertEqual(ctx.exception.code, "credential_expired")

    def test_forward_clock_jump_expires_session(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, ttl=600)
        # Wall leaps an hour; only 60 monotonic seconds elapsed.
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1000 + 3600, mono=560)
        self.assertEqual(ctx.exception.code, "credential_expired")

    def test_backward_clock_jump_cannot_extend_session(self):
        p = make(leeway=0)
        t = p.issue(wall=10000, mono=500, ttl=600)
        # Wall set back an hour, but the monotonic deadline passed.
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=10000 - 3600 + 700, mono=1200)
        self.assertEqual(ctx.exception.code, "credential_expired")

    def test_large_jump_inside_lifetime_forces_reauth(self):
        p = make(leeway=0, jump_threshold=300)
        t = p.issue(wall=10000, mono=500, ttl=3600, idle_ttl=900)
        p.touch(t, wall=10800, mono=1300)
        # Backward step of 1000s while nominally still live: do not
        # silently keep a session whose expiry reading is untrusted.
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=10500, mono=2000)
        self.assertEqual(ctx.exception.code, "clock_jump_detected")

    def test_small_clock_slew_tolerated(self):
        p = make(leeway=0, jump_threshold=300)
        t = p.issue(wall=1000, mono=500, ttl=600)
        self.assertTrue(p.validate(t, wall=1150, mono=600))

    def test_monotonic_regression_fails_closed(self):
        p = make()
        t = p.issue(wall=1000, mono=500)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1010, mono=499)
        self.assertEqual(ctx.exception.code, "clock_jump_detected")

    def test_refresh_inside_window_rotates_and_revokes_old(self):
        p = make(leeway=0, refresh_window=300)
        t = p.issue(wall=1000, mono=500, ttl=600, idle_ttl=300)
        p.touch(t, wall=1250, mono=750)
        new = p.refresh(t, wall=1400, mono=900)
        self.assertNotEqual(new["id"], t["id"])
        self.assertEqual(new["expires_wall"], 2000)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1401, mono=901)
        self.assertEqual(ctx.exception.code, "credential_revoked")

    def test_refresh_too_early_refused(self):
        p = make(leeway=0, refresh_window=300)
        t = p.issue(wall=1000, mono=500, ttl=600)
        with self.assertRaises(ExpiryError) as ctx:
            p.refresh(t, wall=1100, mono=600)
        self.assertEqual(ctx.exception.code, "refresh_too_early")

    def test_expired_token_cannot_be_refreshed(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, ttl=600)
        with self.assertRaises(ExpiryError) as ctx:
            p.refresh(t, wall=2000, mono=1500)
        self.assertEqual(ctx.exception.code, "credential_expired")

    def test_clock_jump_cannot_be_refreshed(self):
        p = make(leeway=0, jump_threshold=300)
        t = p.issue(wall=10000, mono=500, ttl=3600, idle_ttl=900)
        p.touch(t, wall=10800, mono=1300)
        with self.assertRaises(ExpiryError) as ctx:
            p.refresh(t, wall=10500, mono=2000)
        self.assertEqual(ctx.exception.code, "clock_jump_detected")

    def test_revoked_token_rejected_while_unexpired(self):
        p = make()
        t = p.issue(wall=1000, mono=500)
        p.revoke(t)
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=1100, mono=600)
        self.assertEqual(ctx.exception.code, "credential_revoked")

    def test_malformed_timestamps_rejected_not_guessed(self):
        p = make()
        t = p.issue(wall=1000, mono=500)
        for bad in (None, "1600", float("nan"), float("inf"), -1,
                    True):
            broken = dict(t, expires_wall=bad)
            with self.assertRaises(ExpiryError, msg=repr(bad)) as ctx:
                p.validate(broken, wall=1100, mono=600)
            self.assertEqual(ctx.exception.code,
                             "malformed_credential")

    def test_tampered_lifetime_rejected(self):
        p = make()
        t = p.issue(wall=1000, mono=500, ttl=600)
        # Stretching expires_wall without changing ttl is malformed.
        stretched = dict(t, expires_wall=999999)
        with self.assertRaises(ExpiryError):
            p.validate(stretched, wall=1100, mono=600)

    def test_error_never_echoes_token_material(self):
        p = make(leeway=0)
        t = p.issue(wall=1000, mono=500, ttl=600)
        t["id"] = "synthetic-secret-value"
        with self.assertRaises(ExpiryError) as ctx:
            p.validate(t, wall=2000, mono=1500)
        self.assertNotIn("synthetic-secret-value", str(ctx.exception))

    def test_audit_record_shape(self):
        with open(os.path.join(
                HERE, "session-token-expiry-audit.v1.json"),
                encoding="utf-8") as fh:
            record = json.load(fh)
        self.assertEqual(record["task"], "TW-CORE-90")
        self.assertEqual(record["base"], "dev")
        self.assertEqual(len(record["gaps"]), 3)
        for gap in record["gaps"]:
            self.assertTrue(gap["id"])
            self.assertTrue(gap["owner"])
            self.assertTrue(gap["reference_semantics"])


if __name__ == "__main__":
    unittest.main()
