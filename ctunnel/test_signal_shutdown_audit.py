"""Reference model for TW-CORE-123: ctunnel controlled shutdown on stop
signal and resource release. Local audit model only; no upstream code."""
import json, pathlib

AUDIT = json.loads((pathlib.Path(__file__).with_name(
    "signal-shutdown-audit.v1.json")).read_text())

STOP_SIGNALS = {"SIGTERM", "SIGINT"}


class ShutdownCoordinator:
    """G1+G2+G3: idempotent signal shutdown, reverse-order owned release,
    bounded drain with forced escalation, restart-race guard."""

    def __init__(self, owner, grace_seconds=10):
        self.owner = owner
        self.grace = grace_seconds
        self.status = "running"          # running|stopping|stopped|failed
        self.accepting = True
        self.resources = []              # (kind, name, owner, release_fn)
        self.signal = None
        self.forced = False
        self.errors = []
        self.transitions = ["running"]

    def register(self, kind, name, owner=None, release=None, fail=False):
        def _release(fail=fail, name=name):
            if fail:
                raise RuntimeError(f"release failed: {name}")
            return name
        self.resources.append((kind, name, owner or self.owner,
                               release or _release))

    def _set(self, status):
        self.status = status
        self.transitions.append(status)

    def handle_signal(self, sig, drain_seconds=0):
        if sig == "SIGHUP":              # G1: not a stop; reload unsupported
            return {"ok": True, "action": "reload-unsupported",
                    "status": self.status}
        if sig not in STOP_SIGNALS:
            return {"ok": False, "action": "ignored", "signal": sig}
        if self.status == "stopped":     # idempotent
            return {"ok": True, "action": "already-stopped", "exit": 0}
        if self.status == "stopping":    # second stop signal forces
            self.forced = True
            return self._release_all()
        self.signal = sig
        self.accepting = False           # stop new work first
        self._set("stopping")
        if drain_seconds > self.grace:   # G3: bounded drain, then force
            self.forced = True
        return self._release_all()

    def _release_all(self):
        released = []
        for kind, name, owner, release in reversed(self.resources):
            if owner != self.owner:      # G2: only own resources
                continue
            try:
                released.append(release())
            except Exception as e:       # collect, never stop at first
                self.errors.append(str(e))
        self.resources = [r for r in self.resources if r[2] != self.owner]
        if self.errors:
            self._set("failed")
            return {"ok": False, "action": "cleanup-failed", "exit": 2,
                    "released": released, "errors": self.errors}
        self._set("stopped")
        return {"ok": True,
                "action": "forced-stop" if self.forced else "clean-stop",
                "exit": 1 if self.forced else 0, "released": released,
                "signal": self.signal}

    def can_start_new_instance(self):
        """G3: restart must not race a still-stopping previous instance."""
        return self.status in ("stopped", "failed")


def test_audit_shape():
    assert AUDIT["signal_shutdown_policy_in_current_scope"] is False
    assert [g["id"] for g in AUDIT["gaps"]] == ["G1", "G2", "G3"]
    assert AUDIT["not_run"]


def test_clean_stop_reverse_order_own_only():
    c = ShutdownCoordinator("t1")
    for kind, name in [("interface", "tun0"), ("route", "10.0.0.0/24"),
                       ("firewall", "fw1"), ("port", "udp/51820"),
                       ("lock", "t1.lock")]:
        c.register(kind, name)
    c.register("interface", "tun-other", owner="t2")
    r = c.handle_signal("SIGTERM", drain_seconds=2)
    assert r["ok"] and r["action"] == "clean-stop" and r["exit"] == 0
    assert r["released"] == ["t1.lock", "udp/51820", "fw1",
                             "10.0.0.0/24", "tun0"]  # reverse creation
    assert not c.accepting and c.status == "stopped"
    assert [x[1] for x in c.resources] == ["tun-other"]  # foreign kept
    assert c.transitions == ["running", "stopping", "stopped"]


def test_sighup_is_not_a_stop_and_idempotent():
    c = ShutdownCoordinator("t1"); c.register("port", "udp/9000")
    r = c.handle_signal("SIGHUP")
    assert r["action"] == "reload-unsupported" and c.status == "running"
    assert c.handle_signal("SIGINT")["action"] == "clean-stop"
    assert c.handle_signal("SIGTERM")["action"] == "already-stopped"


def test_drain_deadline_forces_and_reports_forced():
    c = ShutdownCoordinator("t1", grace_seconds=5)
    c.register("connection", "conn1")
    r = c.handle_signal("SIGTERM", drain_seconds=30)
    assert r["action"] == "forced-stop" and r["exit"] == 1


def test_release_errors_collected_not_masked():
    c = ShutdownCoordinator("t1")
    c.register("interface", "tun0")
    c.register("route", "r1", fail=True)
    c.register("firewall", "fw1")
    r = c.handle_signal("SIGTERM")
    assert not r["ok"] and r["action"] == "cleanup-failed" and r["exit"] == 2
    assert r["released"] == ["fw1", "tun0"]  # continued past the failure
    assert len(r["errors"]) == 1 and c.status == "failed"


def test_restart_race_guard():
    c = ShutdownCoordinator("t1"); c.register("lock", "t1.lock")
    assert not c.can_start_new_instance()       # still running/holding
    c.handle_signal("SIGTERM")
    assert c.can_start_new_instance()           # verified release first


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("all reference-model tests passed")
