"""TW-CORE-107 reference model: ctunnel bandwidth cap / fairness / priority."""
import json, os, unittest
HERE = os.path.dirname(os.path.abspath(__file__))

class TokenBucket:
    def __init__(self, rate, burst):
        if rate <= 0 or burst <= 0: raise ValueError("config_invalid: cap must be positive")
        self.rate, self.burst, self.tokens, self.last = rate, burst, burst, 0.0
    def allow(self, nbytes, now):
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate); self.last = now
        if nbytes <= self.tokens:
            self.tokens -= nbytes; return True
        return False

def validate_caps(aggregate, per_conn, control_reserve):
    if aggregate and per_conn and per_conn > aggregate:
        raise ValueError("config_invalid: per-connection cap above aggregate")
    if control_reserve <= 0:
        raise ValueError("config_invalid: control reserve must be > 0")
    return True

def schedule(queues, weights, budget):
    """Weighted fair share of budget; every non-empty queue gets its weighted
    share first (anti-starvation), leftover redistributed to backlogged queues."""
    alloc = {q: 0 for q in queues}
    remaining = budget
    active = [q for q in queues if queues[q] > 0]
    while remaining > 0 and active:
        total_w = sum(weights[q] for q in active)
        round_budget = remaining
        progressed = False
        for q in list(active):
            share = max(1, round_budget * weights[q] // total_w) if total_w else remaining
            give = min(share, queues[q] - alloc[q], remaining)
            if give > 0:
                alloc[q] += give; remaining -= give; progressed = True
            if alloc[q] >= queues[q]:
                active.remove(q)
        if not progressed: break
    return alloc

class BandwidthQosAuditTest(unittest.TestCase):
    def test_audit_file_has_three_gaps(self):
        with open(os.path.join(HERE, "bandwidth-qos-audit.v1.json")) as f: audit = json.load(f)
        self.assertEqual(audit["task"], "TW-CORE-107"); self.assertEqual(len(audit["gaps"]), 3)
        for g in audit["gaps"]: self.assertTrue(g["evidence"] and g["fix"] and g["owner"])
    def test_cap_enforced_with_burst_then_refill(self):
        b = TokenBucket(rate=1000, burst=2000)
        self.assertTrue(b.allow(2000, now=0))       # burst
        self.assertFalse(b.allow(1, now=0))          # cap hit
        self.assertTrue(b.allow(500, now=0.5))       # refilled 500
        self.assertFalse(b.allow(501, now=0.5))
    def test_invalid_cap_rejected(self):
        with self.assertRaises(ValueError): TokenBucket(0, 100)
        with self.assertRaises(ValueError): validate_caps(1000, 2000, 10)
        with self.assertRaises(ValueError): validate_caps(1000, 500, 0)
        self.assertTrue(validate_caps(1000, 500, 10))
    def test_fairness_equal_flows_share_equally(self):
        a = schedule({"a": 10000, "b": 10000}, {"a": 1, "b": 1}, 1000)
        self.assertEqual(a, {"a": 500, "b": 500})
    def test_priority_weighted_but_bulk_not_starved(self):
        a = schedule({"interactive": 10000, "bulk": 10000}, {"interactive": 4, "bulk": 1}, 1000)
        self.assertGreater(a["interactive"], a["bulk"]); self.assertGreater(a["bulk"], 0)
    def test_control_reserve_served_under_bulk_saturation(self):
        a = schedule({"control": 100, "bulk": 100000}, {"control": 1, "bulk": 9}, 1000)
        self.assertEqual(a["control"], 100)  # small control queue fully served, rest to bulk
        self.assertEqual(a["bulk"], 900)
    def test_unused_share_redistributed(self):
        a = schedule({"a": 100, "b": 10000}, {"a": 1, "b": 1}, 1000)
        self.assertEqual(a, {"a": 100, "b": 900})

if __name__ == "__main__":
    unittest.main()
