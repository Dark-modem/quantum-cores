"""Reference model for TW-CORE-121: ctunnel port/address-in-use at startup.

Local audit model only; no upstream/binary code.
"""
import json, pathlib

AUDIT = json.loads((pathlib.Path(__file__).with_name(
    "port-conflict-startup-audit.v1.json")).read_text())

WILDCARDS = {"0.0.0.0", "::", "*"}
ERRNO_CLASS = {98: "EADDRINUSE", 99: "EADDRNOTAVAIL", 13: "EACCES"}


def overlaps(a, b):
    return a == b or a in WILDCARDS or b in WILDCARDS


class PortRegistry:
    """G1: preflight reservation keyed by (proto, addr, port)."""
    def __init__(self):
        self.held = []  # dicts: proto, addr, port, owner

    def reserve(self, proto, addr, port, owner):
        for h in self.held:
            if h["proto"] == proto and h["port"] == port and overlaps(h["addr"], addr):
                return {"ok": False, "conflict_owner": h["owner"],
                        "error": "EADDRINUSE", "proto": proto,
                        "addr": addr, "port": port}
        self.held.append({"proto": proto, "addr": addr, "port": port, "owner": owner})
        return {"ok": True}

    def release_owner(self, owner):
        self.held = [h for h in self.held if h["owner"] != owner]


def start_tunnel(registry, needs, owner, bind_errno=None):
    """G1+G2: all-or-nothing start; bind failure rolls back, never falls back
    to a different port."""
    created = []
    for proto, addr, port in needs:
        r = registry.reserve(proto, addr, port, owner)
        if not r["ok"]:
            registry.release_owner(owner)
            return {"ok": False, "rolled_back": created, **r}
        created.append((proto, addr, port))
    if bind_errno is not None:
        registry.release_owner(owner)
        return {"ok": False, "rolled_back": created,
                "error": ERRNO_CLASS.get(bind_errno, "EUNKNOWN"),
                "fallback_port": None}   # configured port is pinned
    return {"ok": True, "bound": created}


def classify_conflict(owner, self_owner, state=None):
    """G3: only transient classes are retryable, bounded."""
    if state == "time_wait":
        return {"class": "time-wait", "retryable": True, "max_retries": 3}
    if state == "addr_not_available":
        return {"class": "address-not-available", "retryable": True, "max_retries": 3}
    if owner == self_owner:
        return {"class": "own-stale", "retryable": True, "max_retries": 1}
    return {"class": "foreign", "retryable": False, "max_retries": 0,
            "conflict_owner": owner}


def test_audit_shape():
    assert AUDIT["port_conflict_policy_in_current_scope"] is False
    assert [g["id"] for g in AUDIT["gaps"]] == ["G1", "G2", "G3"]
    assert AUDIT["not_run"]


def test_reservation_and_wildcard_overlap():
    reg = PortRegistry()
    assert reg.reserve("udp", "0.0.0.0", 51820, "tunnel-a")["ok"]
    r = reg.reserve("udp", "192.0.2.10", 51820, "tunnel-b")
    assert not r["ok"] and r["conflict_owner"] == "tunnel-a"
    assert reg.reserve("tcp", "192.0.2.10", 51820, "tunnel-b")["ok"]  # proto differs


def test_start_all_or_nothing_rollback():
    reg = PortRegistry()
    reg.reserve("udp", "0.0.0.0", 9000, "foreign")
    r = start_tunnel(reg, [("udp", "0.0.0.0", 8000), ("udp", "0.0.0.0", 9000)], "t1")
    assert not r["ok"] and r["rolled_back"] == [("udp", "0.0.0.0", 8000)]
    assert all(h["owner"] != "t1" for h in reg.held)  # nothing leaked


def test_bind_failure_named_no_fallback():
    reg = PortRegistry()
    r = start_tunnel(reg, [("udp", "0.0.0.0", 51820)], "t1", bind_errno=98)
    assert not r["ok"] and r["error"] == "EADDRINUSE" and r["fallback_port"] is None
    r = start_tunnel(reg, [("udp", "192.0.2.99", 51820)], "t1", bind_errno=99)
    assert r["error"] == "EADDRNOTAVAIL"


def test_conflict_classification():
    assert classify_conflict("other", "me")["class"] == "foreign"
    assert not classify_conflict("other", "me")["retryable"]
    assert classify_conflict("me", "me")["class"] == "own-stale"
    assert classify_conflict(None, "me", "time_wait")["max_retries"] == 3


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("all reference-model tests passed")
