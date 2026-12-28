#!/usr/bin/env python3
"""Generate ctunnel/methods.json, the single machine-readable catalog
of ctunnel methods, from ctunnel/MANIFEST.json.

MANIFEST.json stays the curated source; methods.json is generated and
must never be edited by hand. Run with --check to verify the committed
catalog matches the manifest (exit 1 on drift).
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIELDS = ("id", "name", "family", "layer", "transport", "ipver",
          "needs_port", "userspace", "overhead")


def build_catalog(manifest):
    methods = [{k: m.get(k) for k in FIELDS} for m in manifest["methods"]]
    methods.sort(key=lambda m: m["id"])
    return {"core": "ctunnel", "catalog_version": 1,
            "source": "ctunnel/MANIFEST.json",
            "method_count": len(methods), "methods": methods}


def main(argv):
    manifest = json.loads((HERE / "MANIFEST.json").read_text())
    catalog = build_catalog(manifest)
    text = json.dumps(catalog, indent=2) + "\n"
    target = HERE / "methods.json"
    if "--check" in argv:
        if target.read_text() != text:
            print("FAIL: methods.json drifted from MANIFEST.json")
            return 1
        print("methods.json matches MANIFEST.json")
        return 0
    target.write_text(text)
    print(f"wrote {target} ({catalog['method_count']} methods)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
