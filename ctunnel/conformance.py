#!/usr/bin/env python3
"""One-command ctunnel contract conformance runner.

Runs every ctunnel validator against a known-good fixture and checks
cross-contract consistency (catalog vs schema names, taxonomy shared
by health/log, lifecycle states vs health core statuses).
Exit 0 = all pass, 1 = any failure (one FAIL line each).
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from validate_ctunnel_config import validate as validate_config
from validate_health import validate as validate_health
from validate_log import validate_line
from validate_metrics import validate as validate_metrics
from validate_lifecycle import validate as validate_lifecycle
from generate_methods_catalog import build_catalog

END = {"process_alive": True, "interface_up": True, "data_plane_ok": True}


def run_checks():
    failures = []
    manifest = json.loads((HERE / "MANIFEST.json").read_text())
    catalog = json.loads((HERE / "methods.json").read_text())
    schema = json.loads((HERE / "config-schema.v1.json").read_text())
    health = json.loads((HERE / "health-contract.v1.json").read_text())
    log = json.loads((HERE / "log-contract.v1.json").read_text())
    lifecycle = json.loads((HERE / "lifecycle-contract.v1.json").read_text())

    config = {"schema_version": 1, "core": "ctunnel", "method_id": 9,
              "method": "wireguard", "endpoint_label": "tehran-1",
              "port": 51820, "secret_ref": "secret://ctunnel/wg-1"}
    failures += [f"config: {e}" for e in validate_config(config, manifest)]
    if catalog != build_catalog(manifest):
        failures.append("catalog: methods.json drifted from MANIFEST.json")
    if {m["name"] for m in catalog["methods"]} != set(schema["properties"]["method"]["enum"]):
        failures.append("catalog/schema: method name sets differ")
    payload = {"contract_version": 1, "core": "ctunnel", "tunnel_status": "up",
               "ends": {"iran": dict(END), "foreign": dict(END)},
               "observed_at": "2026-12-28T02:10:00Z", "source": "agent"}
    failures += [f"health: {e}" for e in validate_health(payload)]
    line = {"ts": "2026-12-28T02:10:00Z", "level": "info", "core": "ctunnel",
            "event": "tunnel.up", "instance_id": "tun-1", "method_id": 9,
            "method": "wireguard", "tunnel_status": "up"}
    failures += [f"log: {e}" for e in validate_line(line)]
    if set(log["failure_causes"]) != set(health["failure_causes"]) | {"permission_denied"}:
        failures.append("log/health: failure taxonomy differs")
    metrics = {"contract_version": 1, "core": "ctunnel", "tunnel_status": "up",
               "observed_at": "2026-12-28T02:10:00Z", "source": "agent",
               "metrics": {"rtt_ms": 42}}
    failures += [f"metrics: {e}" for e in validate_metrics(metrics)]
    sequence = {"transitions": [
        {"op": "EnsureBinary", "from": "available", "to": "installed"},
        {"op": "Start", "from": "installed", "to": "running"},
        {"op": "Stop", "from": "running", "to": "installed"}]}
    failures += [f"lifecycle: {e}" for e in validate_lifecycle(sequence)]
    if not set(health["core_statuses"]) <= set(lifecycle["states"]):
        failures.append("lifecycle/health: core statuses not covered")
    return failures


def main():
    failures = run_checks()
    for failure in failures:
        print(f"FAIL: {failure}")
    if not failures:
        print("ctunnel contract conformance: all checks pass")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
