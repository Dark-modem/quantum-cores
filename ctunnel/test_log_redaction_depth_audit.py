"""TW-CORE-92 reference semantics: depth of ctunnel log/error redaction.

Complement to TW-CORE-60 (flat log line scrubber, metric labels, config
rendering). This file binds what that audit did not: encoded/transformed or
split secret forms, nested structured context and error cause chains
(including argv/env/header/query surfaces), and log injection plus
sensitive-metadata / partial-reveal leaks. All samples are synthetic.
"""
import base64
import hashlib
import hmac
import json
import re
import unicodedata
import unittest
import urllib.parse

PLACEHOLDER = "[redacted]"
MAX_DECODE_LAYERS = 3
SENSITIVE_KEY = re.compile(
    r"(secret|token|pass(word|wd)?|credential|api[_-]?key|private[_-]?key|"
    r"authorization|cookie|session[_-]?key|psk|seed)", re.I)
# small confusable fold so look-alike key names cannot dodge the key check
CONFUSABLES = {"\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
               "\u0441": "c", "\u0442": "t", "\u0445": "x", "\u0456": "i",
               "\u200b": "", "\u200c": "", "\u200d": "", "\ufeff": ""}
ALLOWED_FIELDS = {"method_id", "stage", "error_code", "duration_bucket",
                  "session_pseudonym", "count", "result"}
DROPPED_FIELDS = {"sni", "hostname", "peer_ip", "peer", "username", "user",
                  "dns_query", "target_host", "remote_addr"}


class Quarantine(Exception):
    """Log record must not be shared at all (fail closed)."""


def _fold(text):
    text = unicodedata.normalize("NFKC", text)
    return "".join(CONFUSABLES.get(ch, ch) for ch in text)


def _transforms(secret):
    raw = secret.encode()
    forms = {
        secret,
        base64.b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode(),
        base64.b64encode(raw).decode().rstrip("="),
        raw.hex(), raw.hex().upper(),
        urllib.parse.quote(secret, safe=""),
        secret[::-1],
        "".join("\\u%04x" % ord(c) for c in secret),
    }
    # base64 of the secret embedded at a 1- or 2-byte offset (prefix junk)
    for pad in (b"x", b"xx"):
        forms.add(base64.b64encode(pad + raw).decode()[4:])
    return {f for f in forms if len(f) >= 8}


class Redactor:
    def __init__(self, secrets, salt=b"synthetic-per-process-salt"):
        self.secrets = [s for s in secrets if len(s) >= 8]
        self.forms = sorted({f for s in self.secrets for f in _transforms(s)},
                            key=len, reverse=True)
        self.salt = salt

    # -- flat text ------------------------------------------------------
    def scrub_text(self, text):
        if not isinstance(text, str):
            raise Quarantine("non_text_log_field")
        if "PRIVATE KEY-----" in text or "BEGIN OPENSSH" in text:
            raise Quarantine("private_key_material")
        out = _fold(text)
        # chunked forms: secret/encoded split by whitespace or dashes
        compact = re.sub(r"[\s\-_]+", "", out)
        for form in self.forms:
            if form in out:
                out = out.replace(form, PLACEHOLDER)
            cform = re.sub(r"[\s\-_]+", "", form)
            if len(cform) >= 12 and cform in compact and PLACEHOLDER not in out:
                # a split form is present but not contiguous: quarantine,
                # never guess where the pieces start/end
                raise Quarantine("split_secret_form")
        out = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}",
                     r"\1 " + PLACEHOLDER, out)
        out = re.sub(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\."
                     r"[A-Za-z0-9_\-]{4,}\b", PLACEHOLDER, out)  # JWT shape
        out = re.sub(r"(?i)\b(authorization|cookie|set-cookie)\s*[:=]\s*[^;\s]+",
                     r"\1: " + PLACEHOLDER, out)
        out = re.sub(r"(?i)([?&](?:token|key|password|secret|sig)=)[^&\s]+",
                     r"\1" + PLACEHOLDER, out)
        out = re.sub(r"://[^/@\s:]+:[^/@\s]+@", "://" + PLACEHOLDER + "@", out)
        out = re.sub(r"(?i)\b(token|password|secret|api[_-]?key)\s*=\s*(?!\[redacted\])[^\s,;&]+",
                     r"\1=" + PLACEHOLDER, out)
        # decode-and-rescan: an encoded blob that decodes to a secret is
        # quarantined even if its exact encoding was not precomputed
        for blob in re.findall(r"[A-Za-z0-9+/=]{16,}", out):
            self._rescan_decoded(blob, 0)
        if any(f in out for f in self.forms):
            raise Quarantine("secret_survived_scrub")
        return self._escape_controls(out)

    def _rescan_decoded(self, blob, depth):
        if depth > MAX_DECODE_LAYERS:
            raise Quarantine("decode_depth_exceeded")
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4),
                                       validate=False)
        except Exception:
            return
        try:
            text = decoded.decode()
        except Exception:
            return
        if any(s in text for s in self.secrets):
            raise Quarantine("encoded_secret_blob")
        for inner in re.findall(r"[A-Za-z0-9+/=]{16,}", text):
            if inner != blob:
                self._rescan_decoded(inner, depth + 1)

    @staticmethod
    def _escape_controls(text):
        out = []
        for ch in text:
            o = ord(ch)
            if ch in "\r\n":
                out.append("\\n")
            elif o < 0x20 or o == 0x7f or 0x80 <= o <= 0x9f:
                out.append("\\x%02x" % o)
            else:
                out.append(ch)
        return "".join(out)

    # -- structured records ---------------------------------------------
    def scrub_record(self, record):
        if not isinstance(record, dict):
            raise Quarantine("non_object_log_record")
        joined = []
        out = {}
        for key, value in record.items():
            k = _fold(str(key)).lower()
            if k in DROPPED_FIELDS:
                continue
            if SENSITIVE_KEY.search(k):
                out[key] = PLACEHOLDER
                continue
            if k not in ALLOWED_FIELDS and not isinstance(value, (dict, list)):
                # unknown scalar field: drop rather than share unreviewed data
                if isinstance(value, str):
                    joined.append(value)
                continue
            out[key] = self._scrub_value(value, joined)
        # secret split across fields is still a leak
        blob = "".join(joined)
        if blob and any(s in blob or f in blob
                        for s in self.secrets for f in _transforms(s)):
            raise Quarantine("secret_split_across_fields")
        return out

    def _scrub_value(self, value, joined):
        if isinstance(value, dict):
            return self.scrub_record(value)
        if isinstance(value, list):
            return [self._scrub_value(v, joined) for v in value]
        if isinstance(value, str):
            joined.append(value)
            return self.scrub_text(value)
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        raise Quarantine("unsupported_log_value_type")

    # -- argv / env -------------------------------------------------------
    def scrub_argv(self, argv):
        out, skip = [], False
        for arg in argv:
            if skip:
                out.append(PLACEHOLDER); skip = False; continue
            m = re.match(r"(?i)^--?(token|password|secret|api[_-]?key)(=(.*))?$", arg)
            if m:
                out.append(arg.split("=")[0] + "=" + PLACEHOLDER)
                skip = m.group(3) is None
            else:
                out.append(self.scrub_text(arg))
        return out

    def scrub_env(self, env):
        return {k: (PLACEHOLDER if SENSITIVE_KEY.search(_fold(k))
                    else self.scrub_text(str(v))) for k, v in env.items()}

    # -- errors / metadata ------------------------------------------------
    def render_error(self, code, stage, cause_text="", max_len=200):
        if not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", code):
            raise Quarantine("unnamed_error_code")
        cause = self.scrub_text(cause_text)[:max_len] if cause_text else ""
        return {"error_code": code, "stage": self.scrub_text(stage),
                "cause": cause}

    def session_pseudonym(self, session_id):
        # keyed, per-process salt: correlation inside one run only, and not
        # an unsalted hash an attacker can dictionary-attack offline
        return hmac.new(self.salt, session_id.encode(),
                        hashlib.sha256).hexdigest()[:12]


SECRET = "synthetic-secret-value-0123456789"
R = Redactor([SECRET])


class EncodedFormTests(unittest.TestCase):
    def test_plain_and_bearer(self):
        self.assertNotIn(SECRET, R.scrub_text("auth failed " + SECRET))
        self.assertNotIn("abc123", R.scrub_text("Authorization: Bearer abc123xyz"))

    def test_base64_hex_urlencoded_reversed_unicode_escape(self):
        forms = [base64.b64encode(SECRET.encode()).decode(),
                 base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("="),
                 SECRET.encode().hex(), SECRET.encode().hex().upper(),
                 urllib.parse.quote(SECRET, safe=""), SECRET[::-1],
                 "".join("\\u%04x" % ord(c) for c in SECRET)]
        for f in forms:
            self.assertNotIn(f, R.scrub_text("upstream said " + f), f[:20])

    def test_double_encoded_blob_quarantined(self):
        inner = base64.b64encode(SECRET.encode()).decode()
        outer = base64.b64encode(("prefix " + inner).encode()).decode()
        with self.assertRaises(Quarantine):
            R.scrub_text("blob " + outer)

    def test_split_secret_quarantined(self):
        split = SECRET[:10] + " " + SECRET[10:]
        with self.assertRaises(Quarantine):
            R.scrub_text("part " + split)

    def test_zero_width_and_fullwidth_key(self):
        rec = R.scrub_record({"t\u200boken": "x", "method_id": "m1"})
        self.assertEqual(rec["t\u200boken"], PLACEHOLDER)
        rec = R.scrub_record({"\uff54oken": "x"})
        self.assertEqual(list(rec.values()), [PLACEHOLDER])

    def test_homoglyph_key(self):
        rec = R.scrub_record({"t\u043eken": "x"})  # cyrillic o
        self.assertEqual(list(rec.values()), [PLACEHOLDER])

    def test_jwt_shape_and_query_and_userinfo(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
        self.assertNotIn(jwt, R.scrub_text("got " + jwt))
        out = R.scrub_text("GET https://u:p@peer.example.invalid/x?token=abc123&ok=1")
        self.assertNotIn("abc123", out); self.assertNotIn("u:p@", out)
        self.assertIn("ok=1", out)

    def test_private_key_quarantined(self):
        with self.assertRaises(Quarantine):
            R.scrub_text("-----BEGIN PRIVATE KEY----- synthetic")


class StructuredTests(unittest.TestCase):
    def test_nested_and_list_redaction(self):
        rec = R.scrub_record({"stage": "dial", "ctx": {
            "password": "hunter2synthetic", "items": [{"api_key": "k"}]}})
        self.assertEqual(rec["ctx"]["password"], PLACEHOLDER)
        self.assertEqual(rec["ctx"]["items"][0]["api_key"], PLACEHOLDER)

    def test_unknown_and_metadata_fields_dropped(self):
        rec = R.scrub_record({"method_id": "m1", "sni": "host.example.invalid",
                              "peer_ip": "peer.example.invalid",
                              "username": "someone", "free_note": "hello"})
        self.assertEqual(rec, {"method_id": "m1"})

    def test_secret_split_across_fields_quarantined(self):
        with self.assertRaises(Quarantine):
            R.scrub_record({"stage": SECRET[:12], "result": SECRET[12:]})

    def test_argv_and_env(self):
        argv = R.scrub_argv(["ctunnel", "--token", SECRET, "--mode", "x",
                             "--password=hunter2synthetic"])
        self.assertNotIn(SECRET, " ".join(argv))
        self.assertNotIn("hunter2synthetic", " ".join(argv))
        env = R.scrub_env({"CTUNNEL_TOKEN": SECRET, "PATH": "/usr/bin"})
        self.assertEqual(env["CTUNNEL_TOKEN"], PLACEHOLDER)
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_error_chain_named_and_scrubbed(self):
        err = R.render_error("dial_failed", "connect",
                             "upstream rejected " + SECRET)
        self.assertEqual(err["error_code"], "dial_failed")
        self.assertNotIn(SECRET, err["cause"])
        with self.assertRaises(Quarantine):
            R.render_error("Dial Failed!!", "connect")


class InjectionAndRevealTests(unittest.TestCase):
    def test_crlf_and_ansi_cannot_forge_entry(self):
        out = R.scrub_text("ok\r\n2026-01-01 INFO forged \x1b[31mred\x07")
        self.assertNotIn("\r", out); self.assertNotIn("\n", out)
        self.assertNotIn("\x1b", out); self.assertIn("\\n", out)

    def test_no_partial_reveal_length_or_unsalted_hash(self):
        short, long_ = "synthetic-a1", SECRET + "-much-longer-tail"
        r = Redactor([short, long_])
        a = r.scrub_text("x " + short)
        b = r.scrub_text("x " + long_)
        self.assertEqual(a, b)  # same placeholder, no length leak
        self.assertNotIn(hashlib.sha256(SECRET.encode()).hexdigest(),
                         R.scrub_text("x " + SECRET))
        self.assertNotIn(SECRET[:4], R.scrub_text("x " + SECRET))

    def test_session_pseudonym_keyed_and_stable_in_process(self):
        p1, p2 = R.session_pseudonym("sess-1"), R.session_pseudonym("sess-1")
        other = Redactor([SECRET], salt=b"different-salt").session_pseudonym("sess-1")
        self.assertEqual(p1, p2); self.assertNotEqual(p1, other)
        self.assertNotEqual(p1, hashlib.sha256(b"sess-1").hexdigest()[:12])

    def test_clean_line_unchanged_and_idempotent(self):
        line = "method m1 stage dial result ok count 3"
        self.assertEqual(R.scrub_text(line), line)
        once = R.scrub_text("token=" + SECRET)
        self.assertEqual(R.scrub_text(once), once)

    def test_audit_record_shape(self):
        import os
        path = os.path.join(os.path.dirname(__file__),
                            "log-redaction-depth-audit.v1.json")
        if not os.path.exists(path):
            self.skipTest("audit record not beside test in this checkout")
        with open(path) as fh:
            rec = json.load(fh)
        self.assertEqual(rec["task"], "TW-CORE-92")
        self.assertEqual(len(rec["gaps"]), 3)
        for gap in rec["gaps"]:
            self.assertTrue(gap["owner"] and gap["reference_semantics"])
        blob = json.dumps(rec)
        self.assertNotIn(SECRET, blob)


if __name__ == "__main__":
    unittest.main()
