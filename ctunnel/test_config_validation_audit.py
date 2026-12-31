"""TW-CORE-50 (Core Developer): ctunnel config/input validation audit.

Executable boundary specification for the ctunnel config contract on dev
(ctunnel/MANIFEST.json + ctunnel/config-validation-audit.v1.json), checked
against the validation path that exists today: hardening.Validate on open
PR #70 (not on dev) and the execution contract on open PR #76.

The reference validator below encodes the contract rules, including the
three real gaps this audit found in PR #70 Validate:
  G1 empty secret_ref is accepted for every method, although the
     execution contract lists secret_ref as a required run input and the
     manifest has needs_port but no needs_secret dimension to exempt any
     method explicitly (16 of 49 methods are AES/ChaCha-titled).
  G2 secret_ref length is unbounded, while endpoint_label is capped at
     128; the reference cap here is 256 (proposed, owner to confirm).
  G3 inner_mtu/path_mtu are absent from Config, so the contract rule
     inner_mtu = path_mtu - overhead cannot be validated at all; a
     path_mtu at or below the method overhead yields a non-positive
     inner MTU and passes silently.
Fixing G1-G3 in Go belongs on PR #70 after its QA ruling; this file locks
the boundary behaviour on dev so the fix has an executable target and
manifest drift fails a test instead of landing silently.
"""
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET_REF_MAX = 256
ENDPOINT_LABEL_MAX = 128
ARCHES = ("linux-amd64", "linux-arm64")


def _load(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return json.load(f)


def _plain_segment(seg, allow_dot=False):
    if not seg or ".." in seg:
        return False
    for i, c in enumerate(seg):
        alnum = c.isascii() and c.isalnum()
        if not alnum and c not in "_-" and not (allow_dot and c == "."):
            return False
        if i in (0, len(seg) - 1) and not alnum:
            return False
    return True


def _valid_endpoint_label(label):
    if not label or len(label) > ENDPOINT_LABEL_MAX:
        return False
    segments = label.split(".")
    if not all(_plain_segment(s) for s in segments):
        return False
    return any(c.isascii() and c.isalpha() for c in label)


def _valid_secret_ref(ref):
    if not ref or len(ref) > SECRET_REF_MAX:
        return False
    if not ref.startswith("secret://"):
        return False
    body = ref[len("secret://"):]
    if not body:
        return False
    return all(_plain_segment(s, allow_dot=True) for s in body.split("/"))


def validate_config(cfg, methods):
    """Reference contract validator. Returns a list of error strings."""
    errors = []
    row = methods.get(cfg.get("method_id"))
    if row is None:
        errors.append("method_id out of range")
    elif cfg.get("method") != row["name"]:
        errors.append("method does not match method_id")
    if not _valid_endpoint_label(cfg.get("endpoint_label") or ""):
        errors.append("endpoint_label must be a plain label, not an IP")
    if row is not None:
        port = cfg.get("port")
        if row["needs_port"]:
            if not isinstance(port, int) or not 1024 <= port <= 65535:
                errors.append("port required 1024-65535")
        elif port != 0:
            errors.append("port must be 0 for no-port method")
    # G1: secret_ref is a required input; empty is not a valid reference.
    if not _valid_secret_ref(cfg.get("secret_ref") or ""):
        errors.append("secret_ref required as secret://<name>")
    if cfg.get("arch") not in ARCHES:
        errors.append("arch_unsupported")
    # G3: inner_mtu = path_mtu - overhead must stay positive.
    if row is not None:
        path_mtu = cfg.get("path_mtu")
        if not isinstance(path_mtu, int) or path_mtu <= row["overhead"]:
            errors.append("path_mtu must exceed method overhead (inner_mtu > 0)")
    return errors


class ConfigValidationAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = _load("MANIFEST.json")
        cls.audit = _load("config-validation-audit.v1.json")
        cls.methods = {m["id"]: m for m in cls.manifest["methods"]}

    def valid_cfg(self, row):
        return {
            "method_id": row["id"],
            "method": row["name"],
            "endpoint_label": "peer-a.example",
            "port": 51820 if row["needs_port"] else 0,
            "secret_ref": "secret://ctunnel/key",
            "arch": "linux-amd64",
            "path_mtu": 1500,
        }

    def test_manifest_config_matrix_is_consistent(self):
        ms = self.manifest["methods"]
        self.assertEqual(len(ms), 49)
        self.assertEqual(sorted(m["id"] for m in ms), list(range(1, 50)))
        self.assertEqual(len({m["name"] for m in ms}), 49)
        self.assertEqual(sum(m["needs_port"] for m in ms), 31)
        for m in ms:
            # transport and needs_port never contradict each other
            self.assertEqual(m["needs_port"], m["transport"] in ("udp", "tcp"), m)
            self.assertGreaterEqual(m["overhead"], 0, m)
            # zero overhead is exactly the L4 rows (execution contract)
            self.assertEqual(m["overhead"] == 0, m["layer"] == "L4", m)
            self.assertNotIn("needs_secret", m)  # G1: dimension missing

    def test_every_method_accepts_its_valid_config(self):
        for row in self.manifest["methods"]:
            self.assertEqual(validate_config(self.valid_cfg(row), self.methods), [], row)

    def test_empty_and_boundary_values_rejected(self):
        row = self.methods[9]  # wireguard, needs_port
        base = self.valid_cfg(row)
        cases = [
            ("method_id", 0), ("method_id", 50), ("method_id", -1),
            ("method_id", None), ("method", ""), ("method", "WireGuard"),
            ("method", "gre"),  # name of a different method_id
            ("endpoint_label", ""), ("endpoint_label", None),
            ("endpoint_label", "192.0.2.1"), ("endpoint_label", "192.0.2.1:443"),
            ("endpoint_label", "192.0.2.1/32"), ("endpoint_label", "2130706433"),
            ("endpoint_label", "999.999.999.999"), ("endpoint_label", "a" * 129),
            ("endpoint_label", "peer a"), ("endpoint_label", "-peer"),
            ("endpoint_label", "peer-"), ("endpoint_label", "peer..a"),
            ("port", 0), ("port", 1023), ("port", 65536), ("port", -1),
            ("port", None), ("port", "51820"),
            ("arch", ""), ("arch", "Linux-AMD64"), ("arch", "linux-amd64 "),
            ("arch", "windows-amd64"), ("path_mtu", 0), ("path_mtu", -1500),
            ("path_mtu", None), ("path_mtu", "1500"),
        ]
        for field, value in cases:
            cfg = dict(base, **{field: value})
            self.assertTrue(validate_config(cfg, self.methods), (field, value))

    def test_port_boundaries_accepted(self):
        row = self.methods[9]
        for port in (1024, 65535):
            cfg = dict(self.valid_cfg(row), port=port)
            self.assertEqual(validate_config(cfg, self.methods), [], port)
        no_port = self.methods[5]  # gre, needs_port=false
        for port in (1, 51820, -1):
            cfg = dict(self.valid_cfg(no_port), port=port)
            self.assertTrue(validate_config(cfg, self.methods), port)

    def test_g1_empty_secret_ref_rejected_for_every_method(self):
        for row in self.manifest["methods"]:
            cfg = dict(self.valid_cfg(row), secret_ref="")
            self.assertTrue(validate_config(cfg, self.methods), row["name"])

    def test_secret_ref_shape_and_g2_length_cap(self):
        row = self.methods[9]
        base = self.valid_cfg(row)
        for ref in ("plaintext", "secret://", "secret://a b", "secret://../x",
                    "secret:///x", "secret://a//b", "secret://.hidden",
                    "secret://" + "a" * (SECRET_REF_MAX + 1)):
            cfg = dict(base, secret_ref=ref)
            self.assertTrue(validate_config(cfg, self.methods), ref[:40])
        ok = "secret://" + "a" * (SECRET_REF_MAX - len("secret://"))
        self.assertEqual(validate_config(dict(base, secret_ref=ok), self.methods), [])

    def test_g3_inner_mtu_must_stay_positive(self):
        row = max(self.manifest["methods"], key=lambda m: m["overhead"])
        self.assertEqual(row["overhead"], 82)  # faketcp, widest overhead
        for path_mtu in (row["overhead"], row["overhead"] - 1, 1):
            cfg = dict(self.valid_cfg(row), path_mtu=path_mtu)
            self.assertTrue(validate_config(cfg, self.methods), path_mtu)
        cfg = dict(self.valid_cfg(row), path_mtu=row["overhead"] + 1)
        self.assertEqual(validate_config(cfg, self.methods), [])

    def test_audit_record_matches_manifest(self):
        a = self.audit
        self.assertEqual(a["task"], "TW-CORE-50")
        self.assertEqual(a["methods_total"], 49)
        self.assertEqual(a["needs_port_true"], 31)
        self.assertEqual(a["needs_port_false"], 18)
        self.assertEqual({g["id"] for g in a["gaps"]},
                         {"empty-secret-ref-accepted",
                          "secret-ref-length-unbounded",
                          "inner-mtu-not-validated"})
        for g in a["gaps"]:
            self.assertTrue(g["owner"], g["id"])
            self.assertTrue(g["evidence"], g["id"])
        self.assertFalse(a["server_test_executed"])
        text = json.dumps(a)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))


if __name__ == "__main__":
    unittest.main()
