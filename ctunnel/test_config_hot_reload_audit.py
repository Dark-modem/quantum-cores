"""TW-CORE-100 Core Developer: ctunnel config hot-reload reference model.

Models the contract in config-hot-reload-audit.v1.json: validate +
preflight before an atomic generation swap, established sessions pinned
to their generation, failed reload leaves the old generation untouched,
restart-required changes rejected without dropping sessions.
Stdlib only; run: python3 ctunnel/test_config_hot_reload_audit.py -v
"""
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HOT_FIELDS = {"endpoint_label", "secret_ref"}
RESTART_FIELDS = {"method_id", "method", "port", "inner_mtu"}


def validate(cfg):
    if not (1 <= cfg.get("method_id", 0) <= 49):
        return "method_id out of range"
    if not cfg.get("method") or not cfg.get("endpoint_label"):
        return "method/endpoint_label required"
    if cfg.get("port", 0) and not (1024 <= cfg["port"] <= 65535):
        return "port out of range"
    return None


class HotReloader:
    def __init__(self, cfg, preflight=lambda c: None):
        self.cfg, self.generation, self.preflight = dict(cfg), 1, preflight
        self.sessions = {}  # session_id -> generation it was established under
        self._reloading = False

    def open_session(self, sid):
        self.sessions[sid] = self.generation
        return self.generation

    def reload(self, new_cfg):
        """Return (ok, cause). On any failure the old generation is untouched."""
        if self._reloading:
            return False, "reload_in_progress"
        err = validate(new_cfg)
        if err:
            return False, "config_invalid"
        changed = {k for k in set(new_cfg) | set(self.cfg)
                   if new_cfg.get(k) != self.cfg.get(k)}
        if changed & RESTART_FIELDS:
            return False, "restart_required"
        self._reloading = True
        try:
            err = self.preflight(new_cfg)  # shadow apply/bind check, before publish
            if err:
                return False, "config_invalid"
            self.cfg, self.generation = dict(new_cfg), self.generation + 1
            return True, None
        finally:
            self._reloading = False


BASE = {"method_id": 40, "method": "tcp", "endpoint_label": "a",
        "port": 8443, "inner_mtu": 1400, "secret_ref": "secret://x/1"}


class HotReloadAuditTest(unittest.TestCase):
    def test_audit_file_has_three_gaps(self):
        with open(os.path.join(HERE, "config-hot-reload-audit.v1.json")) as f:
            audit = json.load(f)
        self.assertEqual([g["id"] for g in audit["gaps"]], ["HR-1", "HR-2", "HR-3"])
        self.assertEqual(audit["base"]["branch"], "dev")

    def test_valid_reload_keeps_active_sessions(self):
        r = HotReloader(BASE)
        r.open_session("s1")
        ok, cause = r.reload(dict(BASE, endpoint_label="b"))
        self.assertTrue(ok, cause)
        self.assertEqual(r.sessions["s1"], 1)          # pinned, not dropped
        self.assertEqual(r.open_session("s2"), 2)      # new sessions: new generation

    def test_invalid_config_leaves_running_untouched(self):
        r = HotReloader(BASE)
        r.open_session("s1")
        ok, cause = r.reload(dict(BASE, method_id=999))
        self.assertFalse(ok)
        self.assertEqual(cause, "config_invalid")
        self.assertEqual((r.generation, r.cfg["endpoint_label"]), (1, "a"))
        self.assertEqual(r.sessions, {"s1": 1})

    def test_preflight_failure_rolls_back_without_stopping(self):
        # syntactically valid but fails shadow apply (e.g. bind/secret fetch)
        r = HotReloader(BASE, preflight=lambda c: "bind failed")
        r.open_session("s1")
        ok, cause = r.reload(dict(BASE, secret_ref="secret://x/2"))
        self.assertFalse(ok)
        self.assertEqual(cause, "config_invalid")
        self.assertEqual(r.generation, 1)
        self.assertEqual(r.sessions, {"s1": 1})

    def test_restart_required_change_rejected_sessions_intact(self):
        r = HotReloader(BASE)
        r.open_session("s1")
        for change in ({"port": 9443}, {"method": "ws", "method_id": 43}, {"inner_mtu": 1280}):
            ok, cause = r.reload(dict(BASE, **change))
            self.assertFalse(ok, change)
            self.assertEqual(cause, "restart_required")
        self.assertEqual(r.sessions, {"s1": 1})
        self.assertEqual(r.generation, 1)

    def test_secret_rotation_is_hot_and_generation_monotonic(self):
        r = HotReloader(BASE)
        gens = []
        for i in (2, 3, 4):
            ok, _ = r.reload(dict(BASE, secret_ref=f"secret://x/{i}"))
            self.assertTrue(ok)
            gens.append(r.generation)
        self.assertEqual(gens, [2, 3, 4])

    def test_concurrent_reload_rejected(self):
        holder = {}
        def reentrant_preflight(cfg):
            holder["inner"] = holder["r"].reload(dict(BASE, endpoint_label="inner"))
            return None
        r = HotReloader(BASE, preflight=reentrant_preflight)
        holder["r"] = r
        ok, _ = r.reload(dict(BASE, endpoint_label="outer"))
        self.assertTrue(ok)
        self.assertEqual(holder["inner"], (False, "reload_in_progress"))
        self.assertEqual(r.cfg["endpoint_label"], "outer")


if __name__ == "__main__":
    unittest.main()
