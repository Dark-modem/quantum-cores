#!/usr/bin/env python3
"""Global conformance for all 14 cores (stdlib only).

One command from the quantum-cores repo root:
    python3 conformance_all.py
For every core in cores-index.v1.json it checks:
  - catalog method count matches MANIFEST and the index total
  - catalog id/name pairs match MANIFEST exactly
  - schema method enum matches MANIFEST names
  - the core validator accepts its own catalog (--catalog),
    except ctunnel whose config validator has no catalog mode;
    ctunnel catalog is checked here directly.
Exit 0 = all pass, 1 = failure (one FAIL line per violation).
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def check(root=ROOT):
    errors = []
    index = json.loads((root / "cores-index.v1.json").read_text())
    total = 0
    for entry in index["cores"]:
        core = entry["core"]
        manifest = json.loads((root / core / "MANIFEST.json").read_text())
        catalog = json.loads((root / entry["catalog"]).read_text())
        schema = json.loads((root / entry["schema"]).read_text())
        total += catalog["method_count"]
        if catalog["method_count"] != entry["method_count"]:
            errors.append(f"{core}: index count != catalog count")
        if catalog["method_count"] != len(manifest["methods"]):
            errors.append(f"{core}: catalog count != MANIFEST count")
        expected = {m["id"]: m["name"] for m in manifest["methods"]}
        if {m["id"]: m["name"] for m in catalog["methods"]} != expected:
            errors.append(f"{core}: catalog id/name pairs != MANIFEST")
        if set(schema["properties"]["method"]["enum"]) != set(expected.values()):
            errors.append(f"{core}: schema method enum != MANIFEST names")
        if core != "ctunnel":
            result = subprocess.run(
                [sys.executable, str(root / entry["validator"]), "--catalog"],
                capture_output=True, text=True)
            if result.returncode != 0:
                errors.append(f"{core}: validator --catalog failed: {result.stdout.strip()}")
    if total != index["total_methods"]:
        errors.append(f"total methods {total} != index {index['total_methods']}")
    if len(index["cores"]) != index["core_count"]:
        errors.append("core_count mismatch")
    return errors


def main():
    errors = check()
    for error in errors:
        print(f"FAIL: {error}")
    if not errors:
        index = json.loads((ROOT / "cores-index.v1.json").read_text())
        print(f"cores conformance: {index['core_count']} cores, "
              f"{index['total_methods']} methods, all checks pass")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
