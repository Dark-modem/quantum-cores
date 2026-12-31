"""TW-CORE-60 (Core Developer): ctunnel log/metric secret-leak audit tests.

Audit result (log-metric-audit.v1.json): on fresh dev, ctunnel/ ships
only MANIFEST.json + NOTICE.md and the whole dev tree has zero .go
files, so no Quantum-side code emits ctunnel logs or metrics yet. The
log/metric rules exist only as prose: execution-contract.v1.json on
PR #76 (log_scrubbing allowed/forbidden + quarantine) and the
limited-test checklist on PR #70 (scrubbed logs, stop immediately if a
secret appears in logs or metrics). Nothing executable enforces them,
the hardening Config on PR #70 has no redacted String/Marshal form,
and no metric label policy exists at all.

This file lands the missing semantics as an executable reference:
a fail-closed log scrubber (redact known shapes, quarantine the rest),
a metric label allowlist with a bounded cardinality, and a redacted
config rendering. The contract amendment on PR #76, the Config fix on
PR #70 after its QA ruling, and any future driver must match this
behaviour. All samples below are synthetic placeholders, never real
secrets, tokens or endpoint addresses.
"""
import ipaddress
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(HERE, "log-metric-audit.v1.json")
MANIFEST = os.path.join(HERE, "MANIFEST.json")

# --- reference log scrubber (gap G1) -------------------------------------
# Forbidden in shared logs per execution-contract.v1.json log_scrubbing:
# secret values, credentials/keys, raw endpoint IPs, secret_ref bodies
# beyond the reference name. Known shapes are redacted and the result
# is re-scanned; anything still matching, or a shape that cannot be
# safely redacted (private-key material), is quarantined: the caller
# gets None and must never share the line.
_SECRET_REF_RE = re.compile(r"secret://(?!<redacted>)[^\s\"',;)\]]+")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+(?!<redacted>)[^\s\"',;)\]]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(secret|token|password|passwd|api[_-]?key|credential|"
    r"private[_-]?key)\s*[:=]\s*(?!<redacted>)(?!/)[^\s\"',;)\]]+")
_URL_USERINFO_RE = re.compile(r"://[^\s/@\"']+:[^\s/@\"']+@")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_CANDIDATE_RE = re.compile(r"\b[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}\b")
_UNSCRUBBABLE = ("-----BEGIN", "PRIVATE KEY-----")


def _contains_ip(text):
    for match in _IPV4_RE.findall(text):
        try:
            ipaddress.ip_address(match)
            return True
        except ValueError:
            continue
    for match in _IPV6_CANDIDATE_RE.findall(text):
        try:
            ipaddress.ip_address(match)
            return True
        except ValueError:
            continue
    return False


def find_leaks(text):
    """Return leak kinds present in a log/metric text fragment."""
    leaks = []
    if _SECRET_REF_RE.search(text):
        leaks.append("secret_ref_body")
    if _BEARER_RE.search(text):
        leaks.append("bearer_credential")
    if _KV_SECRET_RE.search(text):
        leaks.append("key_value_secret")
    if _URL_USERINFO_RE.search(text):
        leaks.append("url_userinfo")
    if _contains_ip(text):
        leaks.append("raw_ip")
    if any(marker in text for marker in _UNSCRUBBABLE):
        leaks.append("private_key_material")
    return leaks


def scrub_log_line(line):
    """Redact known leak shapes; quarantine (None) what stays dirty."""
    if any(marker in line for marker in _UNSCRUBBABLE):
        return None
    out = _SECRET_REF_RE.sub("secret://<redacted>", line)
    out = _BEARER_RE.sub("Bearer <redacted>", out)
    out = _KV_SECRET_RE.sub(lambda m: m.group(1) + "=<redacted>", out)
    out = _URL_USERINFO_RE.sub("://<redacted>@", out)
    out = _IPV4_RE.sub(
        lambda m: "<ip-redacted>" if _contains_ip(m.group(0)) else m.group(0),
        out)
    out = _IPV6_CANDIDATE_RE.sub(
        lambda m: "<ip-redacted>" if _contains_ip(m.group(0)) else m.group(0),
        out)
    if find_leaks(out):
        return None
    return out


# --- reference metric label policy (gap G3) -------------------------------
# Only bounded, non-sensitive dimensions may label a metric. The
# endpoint_label (free label, max 128 chars in hardening.Validate) and
# any secret reference are log-only at most, never metric labels:
# unbounded cardinality and topology encoding. method is bounded by
# the 49-row manifest catalog, arch by the two published assets.
ALLOWED_METRIC_LABELS = {"method_id", "method", "arch", "failure_cause"}
FORBIDDEN_METRIC_LABELS = {"endpoint_label", "endpoint", "secret_ref",
                           "secret", "token", "password", "ip", "host"}
ALLOWED_ARCH = {"linux-amd64", "linux-arm64"}
_FAILURE_CAUSE_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


def validate_metric_labels(labels, method_names):
    """Return policy violations for a metric label set (empty = ok)."""
    violations = []
    for key, value in labels.items():
        if key in FORBIDDEN_METRIC_LABELS:
            violations.append("forbidden label: " + key)
            continue
        if key not in ALLOWED_METRIC_LABELS:
            violations.append("label not allowlisted: " + key)
            continue
        if find_leaks(str(value)):
            violations.append("leak in label value: " + key)
        if key == "method" and value not in method_names:
            violations.append("method not in manifest catalog")
        if key == "method_id" and not (
                isinstance(value, int) and 1 <= value <= len(method_names)):
            violations.append("method_id out of catalog range")
        if key == "arch" and value not in ALLOWED_ARCH:
            violations.append("arch not allowlisted")
        if key == "failure_cause" and not _FAILURE_CAUSE_RE.match(str(value)):
            violations.append("failure_cause not a bounded vocabulary token")
    return violations


def metric_cardinality_bound(method_count):
    """Series bound before failure_cause: methods x published archs."""
    return method_count * len(ALLOWED_ARCH)


# --- reference redacted config rendering (gap G2) -------------------------
# hardening.Config (PR #70) has exported fields and no String/Format/
# MarshalJSON, so default %v/%+v/JSON formatting by a caller prints
# the full secret_ref body. The contract forbids secret_ref bodies
# beyond the reference name in logs, so rendering must redact it and
# fail closed on unknown fields.
CONFIG_FIELDS = {"method_id", "method", "endpoint_label", "port",
                 "secret_ref", "arch"}


def render_config_redacted(config):
    unknown = set(config) - CONFIG_FIELDS
    if unknown:
        raise ValueError("unknown config fields: " + ",".join(sorted(unknown)))
    rendered = dict(config)
    if rendered.get("secret_ref"):
        rendered["secret_ref"] = "secret://<redacted>"
    text = json.dumps(rendered, sort_keys=True)
    if find_leaks(text):
        raise ValueError("redacted rendering still leaks")
    return text


class LogScrubberTest(unittest.TestCase):
    def test_clean_line_passes_unchanged(self):
        line = ("2026-12-30T22:00:00+03:30 method_id=9 method=wireguard "
                "endpoint_label=peer-a rtt_ms=42 failure_cause=none")
        self.assertEqual(scrub_log_line(line), line)
        self.assertEqual(find_leaks(line), [])

    def test_secret_ref_body_redacted(self):
        sample = "secret" + "://" + "ctunnel/example-key"
        out = scrub_log_line("starting with " + sample + " now")
        self.assertEqual(out, "starting with secret://<redacted> now")

    def test_bearer_and_key_value_secrets_redacted(self):
        out = scrub_log_line("auth Bearer EXAMPLETOKEN token=EXAMPLEVALUE")
        self.assertNotIn("EXAMPLETOKEN", out)
        self.assertNotIn("EXAMPLEVALUE", out)
        self.assertEqual(find_leaks(out), [])

    def test_raw_ips_redacted(self):
        v4 = ".".join(["203", "0", "113", "7"])  # documentation range
        out = scrub_log_line("peer " + v4 + " up")
        self.assertEqual(out, "peer <ip-redacted> up")
        v6 = ":".join(["2001", "db8", "", "1"])  # documentation range
        out6 = scrub_log_line("peer " + v6 + " up")
        self.assertNotIn(v6, out6)
        self.assertEqual(find_leaks(out6), [])

    def test_url_userinfo_redacted(self):
        out = scrub_log_line("dial https://user:EXAMPLEPASS@example.invalid/x")
        self.assertNotIn("EXAMPLEPASS", out)
        self.assertEqual(find_leaks(out), [])

    def test_private_key_material_quarantined(self):
        line = "-----BEGIN " + "EXAMPLE PRIVATE KEY-----"
        self.assertIsNone(scrub_log_line(line))

    def test_detector_is_not_vacuous(self):
        dirty = "token=EXAMPLEVALUE peer " + ".".join(["198", "51", "100", "9"])
        self.assertIn("key_value_secret", find_leaks(dirty))
        self.assertIn("raw_ip", find_leaks(dirty))


class MetricLabelPolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(MANIFEST, encoding="utf-8") as f:
            cls.manifest = json.load(f)
        cls.method_names = {m["name"] for m in cls.manifest["methods"]}

    def test_bounded_labels_accepted(self):
        labels = {"method_id": 9, "method": "wireguard",
                  "arch": "linux-amd64", "failure_cause": "timeout"}
        self.assertEqual(
            validate_metric_labels(labels, self.method_names), [])

    def test_endpoint_label_and_secret_ref_forbidden_as_labels(self):
        for key in ("endpoint_label", "secret_ref", "token", "ip"):
            violations = validate_metric_labels(
                {key: "peer-a"}, self.method_names)
            self.assertTrue(violations, key)

    def test_unknown_label_and_unbounded_values_rejected(self):
        self.assertTrue(validate_metric_labels(
            {"peer_name": "x"}, self.method_names))
        self.assertTrue(validate_metric_labels(
            {"method": "not-a-method"}, self.method_names))
        self.assertTrue(validate_metric_labels(
            {"method_id": 9999}, self.method_names))
        self.assertTrue(validate_metric_labels(
            {"failure_cause": "Free Text With Spaces"}, self.method_names))

    def test_cardinality_bound_matches_manifest(self):
        methods = self.manifest["methods"]
        self.assertEqual(len(methods), 49)
        self.assertEqual(metric_cardinality_bound(len(methods)), 98)


class RedactedConfigTest(unittest.TestCase):
    def test_secret_ref_body_never_rendered(self):
        config = {"method_id": 9, "method": "wireguard",
                  "endpoint_label": "peer-a", "port": 51820,
                  "secret_ref": "secret" + "://" + "ctunnel/example-key",
                  "arch": "linux-amd64"}
        text = render_config_redacted(config)
        self.assertNotIn("example-key", text)
        self.assertIn("secret://<redacted>", text)
        self.assertIn("peer-a", text)  # endpoint_label is log-allowed

    def test_unknown_field_fails_closed(self):
        with self.assertRaises(ValueError):
            render_config_redacted({"method": "wireguard",
                                    "embedded_secret": "EXAMPLE"})


class AuditDocumentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(AUDIT, encoding="utf-8") as f:
            cls.audit = json.load(f)
        with open(MANIFEST, encoding="utf-8") as f:
            cls.manifest = json.load(f)

    def test_three_gaps_with_owners(self):
        self.assertEqual(self.audit["author"], "Core Developer")
        self.assertEqual(self.audit["core"], "ctunnel")
        self.assertEqual(self.audit["task"], "TW-CORE-60")
        ids = {g["id"] for g in self.audit["gaps"]}
        self.assertEqual(ids, {"no-executable-log-scrubber",
                               "config-default-formatting-leaks-secret-ref",
                               "metric-label-policy-missing"})
        for gap in self.audit["gaps"]:
            self.assertTrue(gap["owner"].strip(), gap["id"])
            self.assertTrue(gap["evidence"].strip(), gap["id"])
            self.assertTrue(gap["fix"].strip(), gap["id"])

    def test_counts_match_manifest_and_no_ip_literals(self):
        methods = self.manifest["methods"]
        self.assertEqual(self.audit["methods_total"], len(methods))
        self.assertEqual(self.audit["userspace_true"],
                         sum(1 for m in methods if m["userspace"] is True))
        self.assertEqual(self.audit["userspace_false"],
                         sum(1 for m in methods if m["userspace"] is False))
        with open(AUDIT, encoding="utf-8") as f:
            self.assertFalse(_contains_ip(f.read()))
        self.assertIs(self.audit["server_test_executed"], False)


if __name__ == "__main__":
    unittest.main()
