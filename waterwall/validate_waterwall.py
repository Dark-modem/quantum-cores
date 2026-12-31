#!/usr/bin/env python3
"""Validate waterwall config + catalog against MANIFEST.json (stdlib only).

Usage: validate_waterwall.py <config.json>  |  validate_waterwall.py --catalog
Exit 0 = valid, 1 = invalid (one FAIL line per violation).
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
waterwall = "waterwall"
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
    if config.get("core") != waterwall:
        errors.append(f"core must be '{waterwall}'")
    methods = {m["id"]: m for m in manifest["methods"]}
    method = methods.get(config.get("method_id"))
    if method is None:
        errors.append(f"method_id must be an integer in 1..{len(methods)}")
    else:
        if config.get("method") != method["name"]:
            errors.append(f"method must be '{method['name']}' for method_id {method['id']}")
        if method["needs_port"] and "port" not in config:
            errors.append(f"method {method['name']} requires port")
        if not method["needs_port"] and "port" in config:
            errors.append(f"method {method['name']} must not set port")
    label = config.get("endpoint_label")
    if not isinstance(label, str) or not 1 <= len(label) <= 128:
        errors.append("endpoint_label must be a string of 1..128 chars")
    port = config.get("port")
    if port is not None and not (isinstance(port, int) and 1024 <= port <= 65535):
        errors.append("port must be an integer in 1024..65535")
    ref = config.get("secret_ref")
    if ref is not None and not (isinstance(ref, str) and SECRET_REF.match(ref)):
        errors.append("secret_ref must match secret://<name>")
    if "enabled" in config and not isinstance(config["enabled"], bool):
        errors.append("enabled must be a boolean")
    return errors


def validate_catalog(catalog, manifest):
    errors = []
    methods = catalog.get("methods", [])
    if catalog.get("method_count") != len(manifest["methods"]) or len(methods) != len(manifest["methods"]):
        errors.append("catalog method count must match MANIFEST.json")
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
        errors = validate_catalog(json.loads((HERE / "methods.json").read_text()), manifest)
    else:
        errors = validate_config(json.loads(Path(argv[1]).read_text()), manifest)
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
