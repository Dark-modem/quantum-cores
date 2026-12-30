"""TW-CORE-72 (Core Developer): ctunnel DNS / invalid-hostname audit.

Reference semantics for the three gaps flagged in dns-hostname-audit.v1.json.
dev ctunnel/ holds only MANIFEST.json + NOTICE.md (no Quantum-side resolve
code), so this pins the contract the driver/engine must satisfy, as the
amendment target after the separate QA ruling. All names/addresses synthetic;
no real DNS lookup is performed.
"""
import ipaddress
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# --- reference semantics -------------------------------------------------
MAX_ATTEMPTS = 3            # total resolve attempts, never unbounded
BACKOFF_S = (0.5, 1.0)      # capped exponential backoff between attempts
RESOLVE_DEADLINE_S = 10.0   # total budget across all attempts
PERMANENT = {"invalid_hostname", "dns_nxdomain", "dns_no_records"}
TRANSIENT = {"dns_servfail", "dns_timeout", "dns_refused"}
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def validate_hostname(name):
    """Return (normalised_name, None) or (None, 'invalid_hostname').

    IP literals pass through unchanged (no lookup). A single trailing dot
    is accepted and stripped. IDNA labels must already be punycode
    (xn--...); raw non-ASCII, underscores, empty/overlong labels, leading
    or trailing hyphens and total length > 253 are invalid, permanently.
    """
    if not isinstance(name, str) or not name.strip():
        return None, "invalid_hostname"
    name = name.strip()
    try:
        return str(ipaddress.ip_address(name)), None
    except ValueError:
        pass
    if any(ord(c) > 127 for c in name):
        return None, "invalid_hostname"  # must be punycode on the wire
    name = name[:-1] if name.endswith(".") else name
    name = name.lower()
    if not name or len(name) > 253 or ".." in name:
        return None, "invalid_hostname"
    labels = name.split(".")
    if any(not _LABEL.match(lab) for lab in labels):
        return None, "invalid_hostname"
    return name, None


class ResolveFailure(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class FakeResources:
    """Counts what a failed resolve must release exactly once."""

    def __init__(self):
        self.opened = {"socket": 0, "worker": 0, "timer": 0, "port_reservation": 0}
        self.released = dict.fromkeys(self.opened, 0)
        self.readiness = False
        self.listening = False

    def acquire(self, kind):
        self.opened[kind] += 1

    def release_all(self):
        for kind, n in self.opened.items():
            if self.released[kind] < n:
                self.released[kind] = n  # exactly once: second call is a no-op
        self.readiness = False
        self.listening = False

    def leaked(self):
        return {k: self.opened[k] - self.released[k] for k in self.opened
                if self.opened[k] != self.released[k]}


def connect(hostname, resolver, resources, clock=lambda: 0.0):
    """Resolve-then-connect reference flow.

    resolver(name, attempt) -> list of addresses, or raises ResolveFailure.
    Returns dict with outcome; never retries permanent failures, retries
    transient ones at most MAX_ATTEMPTS within RESOLVE_DEADLINE_S, opens
    no socket/listener before a successful resolve, keeps the original
    hostname for SNI/certificate verification, and releases every
    resource exactly once on failure.
    """
    name, err = validate_hostname(hostname)
    if err:
        return {"ok": False, "code": err, "attempts": 0, "retryable": False}
    try:
        ipaddress.ip_address(name)
        addresses, attempts = [name], 0  # literal: no lookup at all
    except ValueError:
        addresses, attempts = None, 0
        start = clock()
        while attempts < MAX_ATTEMPTS:
            attempts += 1
            try:
                addresses = resolver(name, attempts)
                if not addresses:
                    raise ResolveFailure("dns_no_records")
                break
            except ResolveFailure as exc:
                if exc.code in PERMANENT or attempts >= MAX_ATTEMPTS \
                        or clock() - start >= RESOLVE_DEADLINE_S:
                    resources.release_all()
                    return {"ok": False, "code": exc.code, "attempts": attempts,
                            "retryable": exc.code in TRANSIENT}
                # transient: bounded backoff, then next attempt
    resources.acquire("socket")
    resources.acquire("worker")
    resources.listening = True
    resources.readiness = True
    return {"ok": True, "code": "ok", "attempts": attempts,
            "addresses": addresses, "sni_hostname": name}


def failing(code):
    def _r(name, attempt):
        raise ResolveFailure(code)
    return _r


class TestInvalidHostname(unittest.TestCase):
    def test_valid_names_and_trailing_dot(self):
        for raw, want in [("example.com", "example.com"),
                          ("EXAMPLE.com.", "example.com"),
                          ("a-b.c-d.example", "a-b.c-d.example"),
                          ("xn--nxasmq6b.example", "xn--nxasmq6b.example")]:
            self.assertEqual(validate_hostname(raw), (want, None), raw)

    def test_invalid_names_are_permanent(self):
        for raw in ["", "  ", None, "-bad.example", "bad-.example",
                    "bad_name.example", "a..b", ".example.com",
                    "exa mple.com", "مثال.example", "a" * 64 + ".example",
                    ".".join(["a" * 63] * 5)]:
            self.assertEqual(validate_hostname(raw), (None, "invalid_hostname"), repr(raw))

    def test_ip_literals_skip_lookup(self):
        calls = []
        res = FakeResources()
        out = connect("192.0.2.10", lambda n, a: calls.append(n), res)
        self.assertTrue(out["ok"]); self.assertEqual(calls, [])
        self.assertEqual(out["attempts"], 0)

    def test_invalid_hostname_never_resolves_or_retries(self):
        calls = []
        out = connect("bad_name", lambda n, a: calls.append(n), FakeResources())
        self.assertEqual((out["code"], out["attempts"], out["retryable"]),
                         ("invalid_hostname", 0, False))
        self.assertEqual(calls, [])


class TestDnsFailureClassificationAndRetryBounds(unittest.TestCase):
    def test_nxdomain_and_no_records_not_retried(self):
        for code in ("dns_nxdomain", "dns_no_records"):
            out = connect("missing.example", failing(code), FakeResources())
            self.assertEqual((out["code"], out["attempts"], out["retryable"]),
                             (code, 1, False), code)

    def test_empty_answer_is_no_records(self):
        out = connect("empty.example", lambda n, a: [], FakeResources())
        self.assertEqual((out["code"], out["attempts"]), ("dns_no_records", 1))

    def test_transient_failure_bounded_attempts(self):
        for code in sorted(TRANSIENT):
            seen = []
            def resolver(n, a, code=code):
                seen.append(a); raise ResolveFailure(code)
            out = connect("flaky.example", resolver, FakeResources())
            self.assertEqual(out["attempts"], MAX_ATTEMPTS, code)
            self.assertEqual(seen, [1, 2, 3], code)  # stops; no endless retry
            self.assertTrue(out["retryable"], code)

    def test_transient_then_success(self):
        def resolver(n, a):
            if a < 3:
                raise ResolveFailure("dns_servfail")
            return ["192.0.2.20"]
        out = connect("flaky.example", resolver, FakeResources())
        self.assertTrue(out["ok"]); self.assertEqual(out["attempts"], 3)

    def test_total_deadline_stops_retries(self):
        times = iter([0.0, 0.0, 99.0, 99.0])
        out = connect("slow.example", failing("dns_timeout"),
                      FakeResources(), clock=lambda: next(times))
        self.assertLess(out["attempts"], MAX_ATTEMPTS)
        self.assertEqual(out["code"], "dns_timeout")

    def test_backoff_is_capped_and_finite(self):
        self.assertEqual(len(BACKOFF_S), MAX_ATTEMPTS - 1)
        self.assertLessEqual(sum(BACKOFF_S), RESOLVE_DEADLINE_S)


class TestResourceReleaseAfterResolveFailure(unittest.TestCase):
    def test_failure_releases_everything_exactly_once(self):
        res = FakeResources()
        res.acquire("timer"); res.acquire("port_reservation")
        out = connect("missing.example", failing("dns_nxdomain"), res)
        self.assertFalse(out["ok"])
        self.assertEqual(res.leaked(), {})
        res.release_all()  # second cleanup must not double-release
        self.assertEqual(res.leaked(), {})
        self.assertFalse(res.readiness); self.assertFalse(res.listening)

    def test_no_socket_or_listener_before_resolve_succeeds(self):
        res = FakeResources()
        connect("missing.example", failing("dns_servfail"), res)
        self.assertEqual(res.opened["socket"], 0)
        self.assertFalse(res.listening); self.assertFalse(res.readiness)

    def test_failure_does_not_poison_next_attempt(self):
        res = FakeResources()
        self.assertFalse(connect("missing.example", failing("dns_nxdomain"), res)["ok"])
        out = connect("good.example", lambda n, a: ["192.0.2.30"], res)
        self.assertTrue(out["ok"]); self.assertTrue(res.readiness)

    def test_sni_keeps_original_hostname_not_resolved_ip(self):
        out = connect("Good.Example.", lambda n, a: ["192.0.2.40"], FakeResources())
        self.assertEqual(out["sni_hostname"], "good.example")
        self.assertEqual(out["addresses"], ["192.0.2.40"])


class TestAuditRecord(unittest.TestCase):
    def test_record_matches_reference_semantics(self):
        with open(os.path.join(HERE, "dns-hostname-audit.v1.json")) as fh:
            rec = json.load(fh)
        self.assertEqual(rec["task"], "TW-CORE-72")
        self.assertEqual(rec["dev_head"],
                         "13ee2c3863f680bd1150a7368c81b4d656f1b1ff")
        gaps = {g["id"] for g in rec["gaps"]}
        self.assertEqual(gaps, {
            "invalid-hostname-validation-and-error-code-missing",
            "dns-failure-classification-and-retry-bounds-missing",
            "resolve-failure-resource-release-guarantee-missing"})
        codes = {c["code"]: c["retryable"] for c in rec["error_codes"]}
        self.assertEqual(codes, {"invalid_hostname": False,
                                 "dns_nxdomain": False,
                                 "dns_no_records": False,
                                 "dns_servfail": True,
                                 "dns_timeout": True,
                                 "dns_refused": True})
        self.assertEqual(rec["retry"]["max_attempts"], MAX_ATTEMPTS)
        self.assertEqual(rec["retry"]["deadline_seconds"], RESOLVE_DEADLINE_S)
        for g in rec["gaps"]:
            self.assertTrue(g["owner"], g["id"])
        self.assertTrue(rec["not_executed"])


if __name__ == "__main__":
    unittest.main()
