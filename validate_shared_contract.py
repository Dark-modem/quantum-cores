#!/usr/bin/env python3
"""Validate shared-core-contract.v1.json against all 14 MANIFESTs (stdlib only).

Usage from repo root: python3 validate_shared_contract.py
Exit 0 = valid, 1 = invalid (one FAIL line per violation).
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CORES = ["ctunnel", "frp", "backhaul", "rathole", "chisel", "wstunnel",
         "gost", "xray", "sing-box", "hysteria", "naive", "waterwall",
         "easytier", "udp2raw"]


def validate(contract, manifests):
    errors = []
    if contract.get("contract_version") != 1:
        errors.append("contract_version must be 1")
    if contract.get("cores") != CORES:
        errors.append("cores must list all 14 roadmap cores in order")
    for section in ("health_error", "structured_log", "metrics", "lifecycle"):
        if section not in contract:
            errors.append(f"missing section: {section}")
    flags = contract.get("capability_flags", {})
    for core in CORES:
        manifest = manifests[core]
        flag = flags.get(core)
        if flag is None:
            errors.append(f"{core}: missing capability flags")
            continue
        if flag["method_count"] != len(manifest["methods"]):
            errors.append(f"{core}: method_count != MANIFEST")
        if flag["layers"] != sorted({m["layer"] for m in manifest["methods"]}):
            errors.append(f"{core}: layers != MANIFEST")
        if flag["needs_privilege"] != any(not m["userspace"] for m in manifest["methods"]):
            errors.append(f"{core}: needs_privilege != MANIFEST")
        if flag["needs_port"] != any(m["needs_port"] for m in manifest["methods"]):
            errors.append(f"{core}: needs_port != MANIFEST")
        arch = sorted({a for v in manifest["versions"] for a in v["assets"]})
        if flag["arch"] != arch:
            errors.append(f"{core}: arch != MANIFEST")
    return errors


def main():
    contract = json.loads((ROOT / "shared-core-contract.v1.json").read_text())
    manifests = {core: json.loads((ROOT / core / "MANIFEST.json").read_text())
                 for core in CORES}
    errors = validate(contract, manifests)
    for error in errors:
        print(f"FAIL: {error}")
    if not errors:
        print("shared core contract: 14 cores covered, all checks pass")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
