"""TW-CORE-109 reference model: ctunnel roaming / reconnect semantics."""
import json, os, unittest
HERE = os.path.dirname(os.path.abspath(__file__))

class Endpoint:
    """Server-side peer endpoint: moves only after authenticated validation."""
    def __init__(self, addr): self.addr, self.pending, self.changes = addr, None, 0
    def packet_from(self, addr, authenticated, challenge_ok=False):
        if addr == self.addr:
            return "forward" if authenticated else "drop_unauthenticated"
        if not authenticated:
            return "drop_unauthenticated"          # hijack attempt: endpoint unchanged
        if not challenge_ok:
            self.pending = addr; return "challenge_sent"  # keep old endpoint meanwhile
        self.addr, self.pending, self.changes = addr, None, self.changes + 1
        return "roamed"

def backoff(attempt, base=1.0, cap=60.0, jitter=0.0):
    return min(cap, base * (2 ** attempt)) * (1 + jitter)

class Resume:
    def __init__(self, window=120): self.window, self.seen = window, set()
    def resume(self, disconnected_at, now, seq):
        if now - disconnected_at > self.window: return "restart_required"
        if seq in self.seen: return "duplicate_suppressed"
        self.seen.add(seq); return "resumed"

class RoamingAuditTest(unittest.TestCase):
    def test_audit_file_has_three_gaps(self):
        with open(os.path.join(HERE, "roaming-reconnect-audit.v1.json")) as f: audit = json.load(f)
        self.assertEqual(audit["task"], "TW-CORE-109"); self.assertEqual(len(audit["gaps"]), 3)
        for g in audit["gaps"]: self.assertTrue(g["evidence"] and g["fix"] and g["owner"])
    def test_unauthenticated_new_address_cannot_hijack(self):
        e = Endpoint("203.0.113.1")
        self.assertEqual(e.packet_from("198.51.100.9", authenticated=False), "drop_unauthenticated")
        self.assertEqual(e.addr, "203.0.113.1")
    def test_authenticated_roam_waits_for_validation(self):
        e = Endpoint("203.0.113.1")
        self.assertEqual(e.packet_from("198.51.100.9", authenticated=True), "challenge_sent")
        self.assertEqual(e.addr, "203.0.113.1")  # old endpoint kept until validation
        self.assertEqual(e.packet_from("198.51.100.9", authenticated=True, challenge_ok=True), "roamed")
        self.assertEqual((e.addr, e.changes), ("198.51.100.9", 1))
    def test_backoff_bounded_and_growing(self):
        delays = [backoff(i) for i in range(8)]
        self.assertEqual(delays[:4], [1, 2, 4, 8]); self.assertEqual(max(delays), 60)
        self.assertTrue(all(b >= a for a, b in zip(delays, delays[1:])))
    def test_resume_window_and_duplicate_suppression(self):
        r = Resume(window=120)
        self.assertEqual(r.resume(0, 60, seq=7), "resumed")
        self.assertEqual(r.resume(0, 61, seq=7), "duplicate_suppressed")
        self.assertEqual(r.resume(0, 121, seq=8), "restart_required")

if __name__ == "__main__":
    unittest.main()
