import unittest

from conformance import run_checks


class Conformance(unittest.TestCase):
    def test_all_contracts_conform(self):
        self.assertEqual(run_checks(), [])


if __name__ == "__main__":
    unittest.main()
