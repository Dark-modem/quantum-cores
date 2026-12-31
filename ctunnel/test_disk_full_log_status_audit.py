"""Reference model for TW-CORE-119: ctunnel disk-full / log+status write errors.

Local audit model only; no upstream/binary code. Run: python3 -m pytest this file
or plain python3 (asserts in __main__).
"""
import json, pathlib

AUDIT = json.loads((pathlib.Path(__file__).with_name(
    "disk-full-log-status-audit.v1.json")).read_text())

SEVERITY = {"debug": 0, "info": 1, "warn": 2, "error": 3}
ERRNO_CLASS = {28: "ENOSPC", 5: "EIO", 30: "EROFS", 122: "EDQUOT"}


class BoundedLogSink:
    """G1: bounded sink; write errors shed, never block/crash the data plane."""
    def __init__(self, cap_bytes):
        self.cap = cap_bytes
        self.records = []          # (severity, size)
        self.used = 0
        self.dropped = 0
        self.degraded = False

    def write(self, severity, size, errno=None):
        if errno is not None:      # ENOSPC/EIO/EROFS: shed, count, degrade
            self.dropped += 1
            self.degraded = True
            return "shed:" + ERRNO_CLASS.get(errno, "EUNKNOWN")
        while self.used + size > self.cap and self.records:
            # evict lowest severity first, oldest among equals
            idx = min(range(len(self.records)),
                      key=lambda i: (SEVERITY[self.records[i][0]], i))
            if SEVERITY[self.records[idx][0]] > SEVERITY[severity]:
                self.dropped += 1
                return "shed:lower-severity-kept"
            self.used -= self.records.pop(idx)[1]
            self.dropped += 1
        if size > self.cap:
            self.dropped += 1
            return "shed:oversize"
        self.records.append((severity, size))
        self.used += size
        return "written"


def atomic_status_write(seq, ts, state, fail_errno=None):
    """G2: tmp+rename semantics; failure is a named degraded state."""
    if fail_errno is not None:
        return {"ok": False, "degraded": ERRNO_CLASS.get(fail_errno, "EUNKNOWN"),
                "visible": None}   # previous complete file stays visible
    return {"ok": True, "visible": {"seq": seq, "ts": ts, "state": state}}


def read_status(status, now, freshness_bound):
    """G2: stale status is unknown, never up."""
    if not status or now - status["ts"] > freshness_bound:
        return "unknown-stale"
    return status["state"]


class DiskPressure:
    """G3: watermarks + hysteresis; error-storm rate limit."""
    def __init__(self, warn_free, full_free, resume_free):
        self.warn, self.full, self.resume = warn_free, full_free, resume_free
        self.state = "ok"
        self._seen = {}
        self.suppressed = 0

    def observe(self, free_bytes):
        if free_bytes <= self.full:
            self.state = "full"
        elif self.state == "full" and free_bytes < self.resume:
            pass                   # hysteresis: stay full until resume mark
        elif free_bytes <= self.warn:
            self.state = "warn"
        else:
            self.state = "ok"
        return self.state

    def log_error(self, key, limit=3):
        self._seen[key] = self._seen.get(key, 0) + 1
        if self._seen[key] > limit:
            self.suppressed += 1
            return "suppressed"
        return "logged"


def test_audit_shape():
    assert AUDIT["disk_full_policy_in_current_scope"] is False
    assert [g["id"] for g in AUDIT["gaps"]] == ["G1", "G2", "G3"]
    assert AUDIT["not_run"]


def test_bounded_sink_sheds_lowest_first():
    s = BoundedLogSink(cap_bytes=100)
    assert s.write("debug", 60) == "written"
    assert s.write("error", 60) == "written"   # debug evicted
    assert [r[0] for r in s.records] == ["error"] and s.dropped == 1
    assert s.write("debug", 60).startswith("shed")  # error kept over debug


def test_write_error_never_blocks_and_names_errno():
    s = BoundedLogSink(cap_bytes=100)
    assert s.write("error", 10, errno=28) == "shed:ENOSPC"
    assert s.write("error", 10, errno=30) == "shed:EROFS"
    assert s.degraded and s.dropped == 2 and not s.records


def test_atomic_status_and_staleness():
    ok = atomic_status_write(7, 1000, "up")
    assert ok["ok"] and read_status(ok["visible"], 1010, 30) == "up"
    assert read_status(ok["visible"], 2000, 30) == "unknown-stale"
    bad = atomic_status_write(8, 1005, "up", fail_errno=28)
    assert not bad["ok"] and bad["degraded"] == "ENOSPC" and bad["visible"] is None


def test_disk_pressure_hysteresis_and_rate_limit():
    d = DiskPressure(warn_free=500, full_free=100, resume_free=400)
    assert d.observe(1000) == "ok"
    assert d.observe(300) == "warn"
    assert d.observe(50) == "full"
    assert d.observe(200) == "full"      # below resume mark: no flap
    assert d.observe(450) == "warn"
    assert [d.log_error("enospc") for _ in range(5)] == \
        ["logged"] * 3 + ["suppressed"] * 2
    assert d.suppressed == 2


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("all reference-model tests passed")
