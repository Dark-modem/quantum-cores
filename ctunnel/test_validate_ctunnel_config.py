import json
import unittest
from pathlib import Path

from validate_ctunnel_config import validate

MANIFEST = json.loads((Path(__file__).parent / "MANIFEST.json").read_text())
BASE = {"schema_version": 1, "core": "ctunnel", "method_id": 9,
        "method": "wireguard", "endpoint_label": "tehran-1", "port": 51820,
        "secret_ref": "secret://ctunnel/wg-1", "enabled": True}


class ValidateCtunnelConfig(unittest.TestCase):
    def test_valid_config(self):
        self.assertEqual(validate(BASE, MANIFEST), [])

    def test_wrong_schema_version(self):
        self.assertTrue(validate({**BASE, "schema_version": 2}, MANIFEST))

    def test_method_id_name_mismatch(self):
        self.assertTrue(validate({**BASE, "method": "gre"}, MANIFEST))

    def test_missing_required_port(self):
        cfg = {k: v for k, v in BASE.items() if k != "port"}
        self.assertTrue(validate(cfg, MANIFEST))

    def test_embedded_secret_rejected(self):
        self.assertTrue(validate({**BASE, "private_key": "x"}, MANIFEST))

    def test_unknown_field_rejected(self):
        self.assertTrue(validate({**BASE, "surprise": 1}, MANIFEST))


if __name__ == "__main__":
    unittest.main()
