#!/usr/bin/env python3
"""Validate ctunnel lifecycle transitions against lifecycle-contract.v1.json.

Stdlib only. Input JSON: {"transitions": [{"op": "Start",
"from": "installed", "to": "running"}, ...]}. Exit 0 = valid, 1 = invalid.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTRACT = json.loads((HERE / "lifecycle-contract.v1.json").read_text())


def validate(sequence):
    errors = []
    if not isinstance(sequence, dict) or not isinstance(sequence.get("transitions"), list):
        return ["input must be an object with a transitions list"]
    forbidden = {tuple(pair) for pair in CONTRACT["forbidden_transitions"]}
    previous_to = None
    for index, step in enumerate(sequence["transitions"]):
        where = f"transition {index}"
        if not isinstance(step, dict):
            errors.append(f"{where}: must be an object")
            continue
        op = CONTRACT["operations"].get(step.get("op"))
        if op is None:
            errors.append(f"{where}: unknown operation {step.get('op')!r}")
            continue
        frm, to = step.get("from"), step.get("to")
        if frm not in CONTRACT["states"] or to not in CONTRACT["states"]:
            errors.append(f"{where}: from/to must be contract states")
            continue
        if previous_to is not None and frm != previous_to:
            errors.append(f"{where}: from {frm} does not continue {previous_to}")
        if (frm, to) in forbidden:
            errors.append(f"{where}: forbidden transition {frm} -> {to}")
        if frm not in op["from"]:
            errors.append(f"{where}: {step['op']} not allowed from {frm}")
        expected = frm if op["to"] == "unchanged" else op["to"]
        if to != expected and to != "error":
            errors.append(f"{where}: {step['op']} must land in {expected} or error")
        previous_to = to
    return errors


def main(argv):
    sequence = json.loads(Path(argv[1]).read_text())
    errors = validate(sequence)
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
