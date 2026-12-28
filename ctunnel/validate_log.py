#!/usr/bin/env python3
"""Validate ctunnel structured log lines against log-contract.v1.json.

Stdlib only. Input: JSONL file. Exit 0 = valid, 1 = invalid.
Leak checks: forbidden fields, raw IPv4/IPv6 in any string value,
secret-looking assignments in message text.
"""
import ipaddress
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTRACT = json.loads((HERE / "log-contract.v1.json").read_text())
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SECRET_ASSIGN = re.compile(r"(?i)\b(password|secret|token|private_key|psk)\s*[:=]")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _has_ip(text):
    for match in IPV4.findall(text):
        try:
            ipaddress.IPv4Address(match)
            return True
        except ValueError:
            continue
    for token in re.split(r"[\s\"']+", text):
        try:
            if isinstance(ipaddress.ip_address(token), ipaddress.IPv6Address):
                return True
        except ValueError:
            continue
    return False


def validate_line(record):
    errors = []
    if not isinstance(record, dict):
        return ["log line must be a JSON object"]
    for field in CONTRACT["required_fields"]:
        if field not in record:
            errors.append(f"missing required field: {field}")
    for key in sorted(set(record) & set(CONTRACT["forbidden_fields"])):
        errors.append(f"forbidden field: {key}")
    for key in sorted(set(record) - set(CONTRACT["allowed_fields"])):
        errors.append(f"field not allowed: {key}")
    if record.get("level") not in CONTRACT["levels"]:
        errors.append("level must be debug/info/warn/error")
    if record.get("core") != "ctunnel":
        errors.append("core must be 'ctunnel'")
    event = CONTRACT["events"].get(record.get("event"))
    if event is None:
        errors.append("event must be a declared contract event")
    else:
        if event.get("failure_cause_required") and not record.get("failure_cause"):
            errors.append(f"failure_cause required for {record.get('event')}")
        fixed = event.get("failure_cause")
        if fixed and record.get("failure_cause") not in (None, fixed):
            errors.append(f"failure_cause must be {fixed} for {record.get('event')}")
    cause = record.get("failure_cause")
    if cause is not None and cause not in CONTRACT["failure_causes"]:
        errors.append("failure_cause must be in the taxonomy")
    for text in _strings(record):
        if _has_ip(text):
            errors.append("raw IP address in log line")
            break
    message = record.get("message", "")
    if isinstance(message, str) and SECRET_ASSIGN.search(message):
        errors.append("secret-looking assignment in message")
    return errors


def main(argv):
    errors = []
    for number, line in enumerate(Path(argv[1]).read_text().splitlines(), 1):
        if not line.strip():
            continue
        for error in validate_line(json.loads(line)):
            errors.append(f"line {number}: {error}")
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
