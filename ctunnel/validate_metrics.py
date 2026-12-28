#!/usr/bin/env python3
"""Validate a ctunnel metrics payload against metrics-contract.v1.json.

Stdlib only. Exit 0 = valid, 1 = invalid (one FAIL line per violation).
Null-not-zero: a metric is either a number in range or
{"value": null, "null_reason": <declared reason>}.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTRACT = json.loads((HERE / "metrics-contract.v1.json").read_text())
STATUSES = ["unknown", "provisioning", "up", "degraded", "failover",
            "down", "recovering", "disabled"]


def validate(payload):
    errors = []
    if not isinstance(payload, dict):
        return ["payload must be a JSON object"]
    if payload.get("contract_version") != 1:
        errors.append("contract_version must be 1")
    if payload.get("core") != "ctunnel":
        errors.append("core must be 'ctunnel'")
    status = payload.get("tunnel_status")
    if status not in STATUSES:
        errors.append("tunnel_status must be a canonical PR #40 value")
    if not isinstance(payload.get("observed_at"), str) or not payload["observed_at"]:
        errors.append("observed_at (RFC 3339 UTC) required")
    if payload.get("source") not in ("agent", "panel_probe", "benchmark", "lab"):
        errors.append("source must be agent/panel_probe/benchmark/lab")
    metrics = payload.get("metrics")
    if not isinstance(metrics, dict):
        return errors + ["metrics must be an object"]
    if metrics and status not in CONTRACT["display_only_in"]:
        errors.append("metrics display only in up/degraded/failover")
    for name, value in metrics.items():
        spec = CONTRACT["counters"].get(name)
        if spec is None:
            errors.append(f"unknown metric: {name}")
            continue
        if isinstance(value, dict):
            if value.get("value") is not None:
                errors.append(f"{name}: object form must carry value null")
            if value.get("null_reason") not in CONTRACT["null_reasons"]:
                errors.append(f"{name}: null_reason must be a declared reason")
            continue
        if value is None:
            errors.append(f"{name}: bare null not allowed, use null_reason form")
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{name}: must be a number")
            continue
        if value < spec["min"]:
            errors.append(f"{name}: below min {spec['min']} {spec['unit']}")
        if "max" in spec and value > spec["max"]:
            errors.append(f"{name}: above max {spec['max']} {spec['unit']}")
        if value == -1:
            errors.append(f"{name}: sentinel -1 forbidden, use null form")
    return errors


def main(argv):
    payload = json.loads(Path(argv[1]).read_text())
    errors = validate(payload)
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
