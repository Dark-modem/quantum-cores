import unittest
from pathlib import Path

from conformance_all import check


class ConformanceAll(unittest.TestCase):
    def test_all_cores_conform(self):
        # Local tree mirrors the repo layout after PRs #2-#17 merge.
        root = Path(__file__).parent
        target = root / "tree" if (root / "tree").exists() else root
        self.assertEqual(check(target), [])


if __name__ == "__main__":
    unittest.main()
