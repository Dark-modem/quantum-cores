import copy
import json
import unittest
from pathlib import Path

from validate_shared_contract import CORES, validate

ROOT = Path(__file__).parent
# Local tree mirrors repo layout; in repo, manifests sit beside this file's root.
BASE = ROOT / "tree" if (ROOT / "tree").exists() else ROOT
CONTRACT = json.loads((ROOT / "shared-core-contract.v1.json").read_text())
MANIFESTS = {core: json.loads((BASE / core / "MANIFEST.json").read_text())
             for core in CORES}


class ValidateSharedContract(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate(CONTRACT, MANIFESTS), [])

    def test_covers_14_cores(self):
        self.assertEqual(len(CONTRACT["cores"]), 14)

    def test_missing_core_rejected(self):
        bad = copy.deepcopy(CONTRACT)
        bad["cores"] = bad["cores"][:-1]
        self.assertTrue(validate(bad, MANIFESTS))

    def test_wrong_flag_rejected(self):
        bad = copy.deepcopy(CONTRACT)
        bad["capability_flags"]["udp2raw"]["arch"] = ["linux-amd64", "linux-arm64"]
        self.assertTrue(validate(bad, MANIFESTS))

    def test_total_methods(self):
        self.assertEqual(
            sum(f["method_count"] for f in CONTRACT["capability_flags"].values()), 178)


if __name__ == "__main__":
    unittest.main()
