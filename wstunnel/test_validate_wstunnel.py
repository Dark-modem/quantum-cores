import json
import unittest
from pathlib import Path

from validate_wstunnel import validate_catalog, validate_config

HERE = Path(__file__).parent
MANIFEST = json.loads((HERE / "MANIFEST.json").read_text())
CATALOG = json.loads((HERE / "methods.json").read_text())
BASE = {"schema_version": 1, "core": "wstunnel", "method_id": 1,
        "method": "reverse-tcp", "endpoint_label": "tehran-1", "port": 7000,
        "secret_ref": "secret://wstunnel/token-1", "enabled": True}


class ValidateWstunnel(unittest.TestCase):
    def test_valid_config(self):
        self.assertEqual(validate_config(BASE, MANIFEST), [])

    def test_method_mismatch(self):
        self.assertTrue(validate_config({**BASE, "method": "nope"}, MANIFEST))

    def test_embedded_secret_rejected(self):
        self.assertTrue(validate_config({**BASE, "token": "x"}, MANIFEST))

    def test_catalog_valid(self):
        self.assertEqual(validate_catalog(CATALOG, MANIFEST), [])

    def test_catalog_count(self):
        self.assertEqual(CATALOG["method_count"], 2)


if __name__ == "__main__":
    unittest.main()
