#!/usr/bin/env python3
"""Tests for protocol_compat.py (TW-CORE-45, Core Developer)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import protocol_compat as pc


def manifest(core, latest, versions):
    return {
        "core": core,
        "latest": latest,
        "versions": [
            {"tag": "%s-v%s" % (core, v),
             "assets": {"linux-amd64": {"name": "%s-linux-amd64.tar.gz" % core},
                        "linux-arm64": {"name": "%s-linux-arm64.tar.gz" % core}}}
            for v in versions
        ],
    }


class ProtocolCompatTest(unittest.TestCase):
    def test_ctunnel_single_version_picks_latest(self):
        errors, warnings = pc.check_manifest(
            "ctunnel", manifest("ctunnel", "2.0.0", ["2.0.0"]))
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])

    def test_pick_is_lexicographic_not_semver(self):
        rows = [("xray", "amd64", "26.11.9"), ("xray", "amd64", "26.3.27")]
        self.assertEqual(pc.pick_artifact_version(rows, "xray", "amd64"), "26.3.27")

    def test_xray_known_divergence_warns_not_fails(self):
        errors, warnings = pc.check_manifest(
            "xray", manifest("xray", "26.11.9", ["26.11.9", "26.3.27", "24.12.31"]))
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 2)  # amd64 + arm64

    def test_new_divergence_fails(self):
        errors, _ = pc.check_manifest(
            "frp", manifest("frp", "0.61.10", ["0.61.10", "0.61.2"]))
        self.assertTrue(any("PickArtifactVersion" in e for e in errors))

    def test_latest_without_row_fails(self):
        errors, _ = pc.check_manifest(
            "ctunnel", manifest("ctunnel", "2.0.1", ["2.0.0"]))
        self.assertTrue(any("no versions row" in e for e in errors))

    def test_bad_asset_name_fails(self):
        mf = manifest("ctunnel", "2.0.0", ["2.0.0"])
        mf["versions"][0]["assets"]["linux-amd64"]["name"] = "ctunnel-amd64.tgz"
        errors, _ = pc.check_manifest("ctunnel", mf)
        self.assertTrue(any("asset name" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
