#!/usr/bin/env python3
"""Validate a benchmark recommendation payload (stdlib only).

Usage: validate_benchmark.py <payload.json>
Exit 0 = valid, 1 = invalid (one FAIL line per violation).
"""
import json
import sys
from pathlib import Path

FORBIDDEN = {"apply", "applied", "auto_apply", "endpoint_ip",
             "secret", "token", "password", "private_key"}
STATUSES = {"queued", "running", "completed", "partial", "failed", "not_executed"}
RESULT_STATUSES = {"completed", "partial", "failed", "not_executed"}


def _scan_forbidden(obj, errors, path=""):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in FORBIDDEN:
                errors.append(f"forbidden field: {path}{key}")
            _scan_forbidden(value, errors, path + key + ".")
    elif isinstance(obj, list):
        for item in obj:
            _scan_forbidden(item, errors, path)


def validate(payload):
    errors = []
    if not isinstance(payload, dict):
        return ["payload must be a JSON object"]
    _scan_forbidden(payload, errors)
    if payload.get("benchmark_status") not in STATUSES:
        errors.append("benchmark_status must be a canonical benchmark status")
    for field in ("observed_at", "source", "results", "recommendation"):
        if field not in payload:
            errors.append(f"missing field: {field}")
    if payload.get("source") not in ("benchmark", "lab", "agent", "panel_probe"):
        errors.append("source must be benchmark/lab/agent/panel_probe")
    completed = []
    for result in payload.get("results", []):
        if result.get("status") not in RESULT_STATUSES:
            errors.append(f"bad result status: {result.get('status')}")
        if result.get("status") == "completed":
            completed.append(result)
        if result.get("status") == "not_executed":
            for name, metric in result.get("metrics", {}).items():
                if not (isinstance(metric, dict) and metric.get("value") is None):
                    errors.append(f"not_executed metric {name} must be null-valued")
    recommendation = payload.get("recommendation")
    if recommendation is not None:
        match = [r for r in completed
                 if r.get("core") == recommendation.get("core")
                 and r.get("method_id") == recommendation.get("method_id")]
        if not match:
            errors.append("recommendation must name a completed candidate")
        if not recommendation.get("reason"):
            errors.append("recommendation requires a reason")
    elif completed:
        errors.append("recommendation may be null only when nothing completed")
    return errors


def main(argv):
    errors = validate(json.loads(Path(argv[1]).read_text()))
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
