import unittest

from validate_lifecycle import validate

HAPPY = {"transitions": [
    {"op": "Validate", "from": "available", "to": "available"},
    {"op": "EnsureBinary", "from": "available", "to": "installed"},
    {"op": "Start", "from": "installed", "to": "running"},
    {"op": "Reload", "from": "running", "to": "running"},
    {"op": "Stop", "from": "running", "to": "installed"},
    {"op": "Uninstall", "from": "installed", "to": "uninstalled"}]}


class ValidateLifecycle(unittest.TestCase):
    def test_happy_path(self):
        self.assertEqual(validate(HAPPY), [])

    def test_start_before_install_forbidden(self):
        seq = {"transitions": [{"op": "Start", "from": "available", "to": "running"}]}
        self.assertTrue(validate(seq))

    def test_uninstall_while_running_forbidden(self):
        seq = {"transitions": [
            {"op": "EnsureBinary", "from": "available", "to": "installed"},
            {"op": "Start", "from": "installed", "to": "running"},
            {"op": "Uninstall", "from": "running", "to": "uninstalled"}]}
        self.assertTrue(validate(seq))

    def test_error_recovery(self):
        seq = {"transitions": [
            {"op": "EnsureBinary", "from": "available", "to": "error"},
            {"op": "EnsureBinary", "from": "error", "to": "installed"}]}
        self.assertEqual(validate(seq), [])

    def test_discontinuous_sequence_rejected(self):
        seq = {"transitions": [
            {"op": "EnsureBinary", "from": "available", "to": "installed"},
            {"op": "Stop", "from": "running", "to": "installed"}]}
        self.assertTrue(validate(seq))

    def test_unknown_operation_rejected(self):
        seq = {"transitions": [{"op": "Explode", "from": "installed", "to": "error"}]}
        self.assertTrue(validate(seq))


if __name__ == "__main__":
    unittest.main()
