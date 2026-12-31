#!/usr/bin/env python3
"""Validate a ctunnel health payload against health-contract.v1.json.

Stdlib only. Exit 0 = valid, 1 = invalid (one FAIL line per violation).
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTRACT = json.loads((HERE / "health-contract.v1.json").read_text())
ALLOWED = {"contract_version", "core", "tunnel_status", "failure_cause",
           "failure_detail", "ends", "observed_at", "source", "metrics"}


def validate(payload):
    errors = []
    if not isinstance(payload, dict):
        return ["payload must be a JSON object"]
    for key in sorted(set(payload) - ALLOWED):
        errors.append(f"unknown field: {key}")
    if payload.get("contract_version") != 1:
        errors.append("contract_version must be 1")
    if payload.get("core") != "ctunnel":
        errors.append("core must be 'ctunnel'")
    status = payload.get("tunnel_status")
    if status not in CONTRACT["tunnel_statuses"]:
        errors.append("tunnel_status must be a canonical PR #40 value")
    cause = payload.get("failure_cause")
    known = CONTRACT["failure_causes"] + list(CONTRACT["extension_failure_causes"])
    if cause is not None and cause not in known:
        errors.append("failure_cause must be canonical or a declared extension")
    if status in ("down", "degraded", "failover") and cause is None:
        errors.append(f"failure_cause required when tunnel_status is {status}")
    ends = payload.get("ends")
    if not isinstance(ends, dict) or set(ends) != {"iran", "foreign"}:
        errors.append("ends must contain exactly iran and foreign")
    else:
        for name, end in ends.items():
            if not isinstance(end, dict):
                errors.append(f"ends.{name} must be an object")
                continue
            for field in ("process_alive", "interface_up", "data_plane_ok"):
                if not isinstance(end.get(field), bool):
                    errors.append(f"ends.{name}.{field} must be a boolean")
    if status == "up":
        ok = isinstance(ends, dict) and all(
            isinstance(e, dict) and e.get("data_plane_ok") for e in ends.values())
        if not ok:
            errors.append("up requires data_plane_ok on both ends")
    if payload.get("source") not in CONTRACT["end_health"]["sources"]:
        errors.append("source must be agent/panel_probe/benchmark/lab")
    if not isinstance(payload.get("observed_at"), str) or not payload["observed_at"]:
        errors.append("observed_at (RFC 3339 UTC) required")
    metrics = payload.get("metrics")
    if metrics is not None and status not in CONTRACT["derivation"]["metrics_only_in"]:
        errors.append("metrics only allowed in up/degraded/failover")
    return errors


def main(argv):
    payload = json.loads(Path(argv[1]).read_text())
    errors = validate(payload)
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
