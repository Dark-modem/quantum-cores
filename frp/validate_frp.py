#!/usr/bin/env python3
"""Validate frp config + catalog against MANIFEST.json (stdlib only).

Usage: validate_frp.py <config.json>  |  validate_frp.py --catalog
Exit 0 = valid, 1 = invalid (one FAIL line per violation).
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SECRET_REF = re.compile(r"^secret://[A-Za-z0-9._/-]+$")
ALLOWED = {"schema_version", "core", "method_id", "method",
           "endpoint_label", "port", "secret_ref", "enabled"}
FORBIDDEN = {"secret", "password", "private_key", "token", "secret_key"}


def validate_config(config, manifest):
    errors = []
    if not isinstance(config, dict):
        return ["config must be a JSON object"]
    for key in sorted(set(config) & FORBIDDEN):
        errors.append(f"embedded secret field not allowed: {key}")
    for key in sorted(set(config) - ALLOWED):
        errors.append(f"unknown field: {key}")
    if config.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if config.get("core") != "frp":
        errors.append("core must be 'frp'")
    methods = {m["id"]: m for m in manifest["methods"]}
    method = methods.get(config.get("method_id"))
    if method is None:
        errors.append("method_id must be an integer in 1..16")
    elif config.get("method") != method["name"]:
        errors.append(f"method must be '{method['name']}' for method_id {method['id']}")
    label = config.get("endpoint_label")
    if not isinstance(label, str) or not 1 <= len(label) <= 128:
        errors.append("endpoint_label must be a string of 1..128 chars")
    port = config.get("port")
    if not (isinstance(port, int) and 1024 <= port <= 65535):
        errors.append("port required, integer in 1024..65535")
    ref = config.get("secret_ref")
    if ref is not None and not (isinstance(ref, str) and SECRET_REF.match(ref)):
        errors.append("secret_ref must match secret://<name>")
    if "enabled" in config and not isinstance(config["enabled"], bool):
        errors.append("enabled must be a boolean")
    return errors


def validate_catalog(catalog, manifest):
    errors = []
    methods = catalog.get("methods", [])
    if catalog.get("method_count") != 16 or len(methods) != 16:
        errors.append("catalog must contain exactly 16 methods")
    ids = [m.get("id") for m in methods]
    names = [m.get("name") for m in methods]
    if len(set(ids)) != len(ids) or len(set(names)) != len(names):
        errors.append("method ids and names must be unique")
    expected = {m["id"]: m["name"] for m in manifest["methods"]}
    if {m.get("id"): m.get("name") for m in methods} != expected:
        errors.append("catalog id/name pairs must match MANIFEST.json")
    return errors


def main(argv):
    manifest = json.loads((HERE / "MANIFEST.json").read_text())
    if "--catalog" in argv:
        catalog = json.loads((HERE / "methods.json").read_text())
        errors = validate_catalog(catalog, manifest)
    else:
        errors = validate_config(json.loads(Path(argv[1]).read_text()), manifest)
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
