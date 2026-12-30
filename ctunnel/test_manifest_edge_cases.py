"""TW-CORE-37 (Core Developer): error/edge-path coverage for ctunnel MANIFEST.

On fresh dev ctunnel/ shipped only MANIFEST.json + NOTICE.md and no test
suite at all (unittest discover: 0 tests). The manifest is the contract the
panel/driver consumes to look a method up by id/name, decide whether to
allocate a port, compute MTU overhead and pick an arch asset, so a silent
inconsistency there breaks selection instead of failing loudly. These tests
lock the invariants NOTICE.md states (49 methods, family counts, IPv6 only
for the four kernel underlay methods) plus the lookup/port/overhead rules
the rows themselves follow, and prove the validator rejects mutated copies
for each error path instead of accepting them.
"""
import copy
import json
import os
import re
import unittest

HERE = os.path.dirname(__file__)
MANIFEST = os.environ.get("MANIFEST", os.path.join(HERE, "MANIFEST.json"))
NOTICE = os.environ.get("NOTICE", os.path.join(HERE, "NOTICE.md"))

FAMILY_COUNTS = {"kernel-l3": 16, "kernel-l2": 7, "udp-crypt": 11,
                 "stealth": 2, "reverse-l4": 9, "gaming": 4}
# NOTICE.md: v6 only for the four IPv6Underlay kernel methods.
V6_METHODS = {"ip6gre", "ipip6", "ip6ip6", "ip6gretap"}
PORT_TRANSPORTS = {"udp", "tcp"}
NO_PORT_TRANSPORTS = {"raw-ip", "icmp"}
ROW_KEYS = {"id", "name", "title", "layer", "transport", "ipver",
            "overhead", "needs_port", "userspace", "mikrotik", "family"}


def validate(m):
    """Raise ValueError on the first manifest inconsistency."""
    if m.get("core") != "ctunnel":
        raise ValueError("core must be ctunnel")
    if m.get("license") != "AGPL-3.0":
        raise ValueError("license must stay AGPL-3.0 (NOTICE.md)")
    methods = m.get("methods")
    if not isinstance(methods, list) or not methods:
        raise ValueError("methods must be a non-empty list")
    ids, names = set(), set()
    for row in methods:
        if set(row) != ROW_KEYS:
            raise ValueError(f"row keys drifted: {sorted(row)}")
        # bool is a subclass of int: a JSON true must not pass as an id.
        if type(row["id"]) is not int or row["id"] <= 0:
            raise ValueError(f"bad method id: {row['id']!r}")
        if row["id"] in ids:
            raise ValueError(f"duplicate method id {row['id']}")
        ids.add(row["id"])
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", row["name"] or ""):
            raise ValueError(f"bad method name: {row['name']!r}")
        if row["name"] in names:
            raise ValueError(f"duplicate method name {row['name']}")
        names.add(row["name"])
        if not row["title"].strip():
            raise ValueError(f"empty title for {row['name']}")
        for flag in ("needs_port", "userspace", "mikrotik"):
            if type(row[flag]) is not bool:
                raise ValueError(f"{row['name']}.{flag} must be bool")
        if row["transport"] in PORT_TRANSPORTS and not row["needs_port"]:
            raise ValueError(f"{row['name']}: {row['transport']} needs a port")
        if row["transport"] in NO_PORT_TRANSPORTS and row["needs_port"]:
            raise ValueError(f"{row['name']}: {row['transport']} takes no port")
        if row["transport"] not in PORT_TRANSPORTS | NO_PORT_TRANSPORTS:
            raise ValueError(f"{row['name']}: unknown transport")
        if type(row["overhead"]) is not int or row["overhead"] < 0:
            raise ValueError(f"{row['name']}: bad overhead")
        # L2/L3 rows feed MTU maths and must carry a real overhead; the
        # L4 port-forward rows are the only zero-overhead edge case.
        if row["layer"] in ("L2", "L3") and row["overhead"] == 0:
            raise ValueError(f"{row['name']}: {row['layer']} overhead is 0")
        if row["layer"] == "L4" and row["overhead"] != 0:
            raise ValueError(f"{row['name']}: L4 overhead must be 0")
        if row["layer"] not in ("L2", "L3", "L4"):
            raise ValueError(f"{row['name']}: unknown layer")
        if row["ipver"] not in ("v4", "v6"):
            raise ValueError(f"{row['name']}: unknown ipver")
        if row["ipver"] == "v6" and (row["name"] not in V6_METHODS
                                     or row["userspace"]):
            raise ValueError(f"{row['name']}: v6 outside kernel underlay set")
    if ids != set(range(1, len(methods) + 1)):
        raise ValueError("method ids must be contiguous from 1")
    counts = {}
    for row in methods:
        counts[row["family"]] = counts.get(row["family"], 0) + 1
    if counts != FAMILY_COUNTS:
        raise ValueError(f"family counts drifted from NOTICE.md: {counts}")
    # latest must resolve to exactly one version row with both arch assets.
    rows = [v for v in m.get("versions", [])
            if v.get("tag") == "ctunnel-v" + str(m.get("latest"))]
    if len(rows) != 1:
        raise ValueError("latest does not match exactly one version tag")
    assets = rows[0].get("assets", {})
    if set(assets) != {"linux-amd64", "linux-arm64"}:
        raise ValueError(f"arch assets drifted: {sorted(assets)}")
    for arch, asset in assets.items():
        if asset.get("name") != f"ctunnel-{arch}.tar.gz":
            raise ValueError(f"{arch}: unexpected asset name")
        if not re.fullmatch(r"[0-9a-f]{64}", asset.get("sha256", "")):
            raise ValueError(f"{arch}: sha256 must be 64 lowercase hex")
    if len({a["sha256"] for a in assets.values()}) != len(assets):
        raise ValueError("arch assets share a sha256 (wrong-arch download)")
    return True


class TestManifestEdgeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(MANIFEST) as f:
            cls.manifest = json.load(f)

    def mutated(self, fn):
        m = copy.deepcopy(self.manifest)
        fn(m)
        return m

    def test_real_manifest_is_valid(self):
        self.assertTrue(validate(self.manifest))
        self.assertEqual(len(self.manifest["methods"]), 49)
        # The one dotted name is a lookup edge case, not a typo.
        self.assertIn("dtls-1.3",
                      {r["name"] for r in self.manifest["methods"]})

    def test_notice_agrees_with_manifest(self):
        with open(NOTICE) as f:
            notice = f.read()
        self.assertIn("49 methods", notice)
        self.assertIn(self.manifest["latest"], notice)
        self.assertIn("AGPL-3.0", notice)

    def test_duplicate_id_or_name_rejected(self):
        with self.assertRaises(ValueError):
            validate(self.mutated(
                lambda m: m["methods"][1].update(id=m["methods"][0]["id"])))
        with self.assertRaises(ValueError):
            validate(self.mutated(
                lambda m: m["methods"][1].update(name=m["methods"][0]["name"])))

    def test_bool_id_and_flag_rejected(self):
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: m["methods"][0].update(id=True)))
        with self.assertRaises(ValueError):
            validate(self.mutated(
                lambda m: m["methods"][0].update(needs_port=1)))

    def test_port_transport_mismatch_rejected(self):
        udp = next(r for r in self.manifest["methods"]
                   if r["transport"] == "udp")
        raw = next(r for r in self.manifest["methods"]
                   if r["transport"] == "raw-ip")
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: next(
                r for r in m["methods"] if r["id"] == udp["id"]
            ).update(needs_port=False)))
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: next(
                r for r in m["methods"] if r["id"] == raw["id"]
            ).update(needs_port=True)))

    def test_overhead_edge_cases_rejected(self):
        l3 = next(r for r in self.manifest["methods"] if r["layer"] == "L3")
        l4 = next(r for r in self.manifest["methods"] if r["layer"] == "L4")
        for row, bad in ((l3, 0), (l3, -1), (l4, 20)):
            with self.assertRaises(ValueError):
                validate(self.mutated(lambda m, i=row["id"], b=bad: next(
                    r for r in m["methods"] if r["id"] == i
                ).update(overhead=b)))

    def test_v6_outside_kernel_set_rejected(self):
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: next(
                r for r in m["methods"] if r["name"] == "wireguard"
            ).update(ipver="v6")))

    def test_latest_and_asset_errors_rejected(self):
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: m.update(latest="9.9.9")))
        with self.assertRaises(ValueError):
            validate(self.mutated(
                lambda m: m["versions"][0]["assets"].pop("linux-arm64")))
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: m["versions"][0]["assets"]
                                  ["linux-amd64"].update(sha256="XYZ")))
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: m["versions"][0]["assets"]
                                  ["linux-arm64"].update(
                                      sha256=m["versions"][0]["assets"]
                                      ["linux-amd64"]["sha256"])))

    def test_missing_method_breaks_contiguity(self):
        with self.assertRaises(ValueError):
            validate(self.mutated(lambda m: m["methods"].pop()))


if __name__ == "__main__":
    unittest.main()
