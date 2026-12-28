import json
import unittest
from pathlib import Path

from generate_methods_catalog import build_catalog

HERE = Path(__file__).parent
MANIFEST = json.loads((HERE / "MANIFEST.json").read_text())
CATALOG = json.loads((HERE / "methods.json").read_text())
SCHEMA = json.loads((HERE / "config-schema.v1.json").read_text())


class MethodsCatalog(unittest.TestCase):
    def test_count_49(self):
        self.assertEqual(CATALOG["method_count"], 49)
        self.assertEqual(len(CATALOG["methods"]), 49)

    def test_unique_ids_and_names(self):
        ids = [m["id"] for m in CATALOG["methods"]]
        names = [m["name"] for m in CATALOG["methods"]]
        self.assertEqual(len(set(ids)), 49)
        self.assertEqual(len(set(names)), 49)
        self.assertEqual(ids, list(range(1, 50)))

    def test_matches_manifest(self):
        self.assertEqual(CATALOG, build_catalog(MANIFEST))

    def test_matches_config_schema(self):
        schema_names = SCHEMA["properties"]["method"]["enum"]
        self.assertEqual({m["name"] for m in CATALOG["methods"]}, set(schema_names))
        self.assertEqual(SCHEMA["properties"]["method_id"]["maximum"], 49)


if __name__ == "__main__":
    unittest.main()
