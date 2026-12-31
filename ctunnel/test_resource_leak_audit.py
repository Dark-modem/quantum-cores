"""TW-CORE-48 (Core Developer): ctunnel resource-leak audit tests.

Audit result (resource-leak-audit.v1.json): on fresh dev, ctunnel/ ships
only MANIFEST.json + NOTICE.md and the whole dev tree has zero .go files,
so there is no Quantum-side connection/goroutine/timer/channel/file code
to leak on an error path. The only executable code on dev that reads the
ctunnel manifest, scripts/conformance.py, opens every file with a context
manager. The pending ctunnel Go code on PR #70 (hardening package) is
pure validation: no goroutine launch, dial/listen/accept, file open,
timer or channel.

These tests lock that state instead of trusting it: they scan whatever
.py/.go files exist under ctunnel/ (so they keep passing when PR #70
lands, and fail if a leak pattern is introduced), and they prove the
detectors themselves are not vacuous by feeding them synthetic leaking
and clean samples. The upstream binary's runtime behaviour is explicitly
not covered here: it is not in this repo and executing it needs a
separate manager order (see the audit JSON, not_executed).
"""
import ast
import json
import os
import re
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(HERE, "resource-leak-audit.v1.json")
MANIFEST = os.path.join(HERE, "MANIFEST.json")

# ctunnel/ Python is test/contract code only; it must never own a socket,
# thread, subprocess or event loop. Adding one means updating the audit.
FORBIDDEN_PY_IMPORTS = {"socket", "threading", "subprocess", "asyncio",
                        "multiprocessing"}

GO_LEAK_PATTERNS = [
    (r"(?m)(?:^|[{\s;])go\s+(?:func\s*\(|\w+\s*\()", "goroutine launch"),
    (r"\bnet\.Dial", "net.Dial without an owner that closes it"),
    (r"\bnet\.Listen", "net.Listen without an owner that closes it"),
    (r"\.Accept\s*\(", "Accept loop"),
    (r"\bmake\s*\(\s*chan\b", "channel creation"),
    (r"\btime\.NewTicker\b", "ticker (needs Stop on every path)"),
    (r"\btime\.NewTimer\b", "timer (needs Stop on every path)"),
    (r"\bos\.Open\b", "os.Open (needs defer Close on every path)"),
    (r"\bos\.Create\b", "os.Create (needs defer Close on every path)"),
]


def py_leaks(source):
    """Return leak descriptions for Python source.

    A leak is an open() that is not a context manager (the handle then
    survives the error path) or a forbidden resource-owning import.
    """
    leaks = []
    tree = ast.parse(source)
    with_open_ids = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            for item in node.items:
                for sub in ast.walk(item.context_expr):
                    if isinstance(sub, ast.Call):
                        with_open_ids.add(id(sub))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "open":
            if id(node) not in with_open_ids:
                leaks.append(f"open() without context manager at line {node.lineno}")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in FORBIDDEN_PY_IMPORTS:
                    leaks.append(f"forbidden import {alias.name} at line {node.lineno}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in FORBIDDEN_PY_IMPORTS:
                leaks.append(f"forbidden import {node.module} at line {node.lineno}")
    return leaks


def go_leaks(source):
    """Return leak descriptions for Go source (patterns above)."""
    return [label for pattern, label in GO_LEAK_PATTERNS
            if re.search(pattern, source)]


def ctunnel_files(suffix):
    found = []
    for root, _dirs, files in os.walk(HERE):
        if "__pycache__" in root:
            continue
        for name in files:
            if name.endswith(suffix):
                found.append(os.path.join(root, name))
    return sorted(found)


class AuditDocumentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(AUDIT, encoding="utf-8") as f:
            cls.audit = json.load(f)
        with open(MANIFEST, encoding="utf-8") as f:
            cls.manifest = json.load(f)

    def test_verdict_is_no_proven_leak_with_named_scope(self):
        self.assertEqual(self.audit["author"], "Core Developer")
        self.assertEqual(self.audit["core"], "ctunnel")
        self.assertEqual(self.audit["verdict"],
                         "no_proven_leak_in_quantum_side_code_on_dev")
        self.assertGreaterEqual(len(self.audit["scope_checked"]), 3)
        for entry in self.audit["scope_checked"]:
            self.assertIs(entry["leak"], False, entry["surface"])
            self.assertTrue(entry["finding"].strip(), entry["surface"])

    def test_runtime_owner_counts_match_manifest(self):
        owners = self.audit["runtime_owners_not_in_this_repo"]
        methods = self.manifest["methods"]
        self.assertEqual(owners["methods_total"], len(methods))
        self.assertEqual(owners["userspace_true"],
                         sum(1 for m in methods if m["userspace"] is True))
        self.assertEqual(owners["userspace_false"],
                         sum(1 for m in methods if m["userspace"] is False))

    def test_not_executed_items_have_reason_and_owner(self):
        self.assertTrue(self.audit["not_executed"])
        for item in self.audit["not_executed"]:
            self.assertTrue(item["what"].strip())
            self.assertTrue(item["why"].strip(), item["what"])
            self.assertTrue(item["owner"].strip(), item["what"])


class DetectorIsNotVacuousTest(unittest.TestCase):
    def test_python_detector_flags_bare_open_and_forbidden_import(self):
        self.assertTrue(py_leaks("f = open('x')\nprint(f.read())\n"))
        self.assertTrue(py_leaks("import socket\n"))
        self.assertTrue(py_leaks("from threading import Thread\n"))

    def test_python_detector_accepts_context_manager_open(self):
        self.assertEqual(py_leaks("with open('x') as f:\n    f.read()\n"), [])
        self.assertEqual(py_leaks("import json\n"), [])

    def test_go_detector_flags_each_leak_pattern(self):
        samples = [
            "func f() { go worker() }",
            "func f() { go func() { }() }",
            "c, _ := net.Dial(\"tcp\", addr)",
            "l, _ := net.Listen(\"tcp\", addr)",
            "c, _ := l.Accept()",
            "ch := make(chan int)",
            "t := time.NewTicker(time.Second)",
            "t := time.NewTimer(time.Second)",
            "f, _ := os.Open(path)",
            "f, _ := os.Create(path)",
        ]
        for sample in samples:
            self.assertTrue(go_leaks(sample), sample)

    def test_go_detector_accepts_pure_validation_code(self):
        clean = ("package hardening\n"
                 "func Validate(n int) bool { return n > 0 }\n")
        self.assertEqual(go_leaks(clean), [])

    def test_context_manager_closes_on_exception_path(self):
        # The pattern scripts/conformance.py and the ctunnel tests use:
        # the handle must be closed even when the body raises.
        fd, path = tempfile.mkstemp()
        os.close(fd)
        handle = None
        try:
            with open(path, encoding="utf-8") as f:
                handle = f
                raise RuntimeError("induced error")
        except RuntimeError:
            pass
        finally:
            os.unlink(path)
        self.assertIsNotNone(handle)
        self.assertTrue(handle.closed)


class CtunnelTreeTest(unittest.TestCase):
    def test_no_python_leak_patterns_under_ctunnel(self):
        files = ctunnel_files(".py")
        self.assertTrue(files, "expected at least this test file")
        for path in files:
            with open(path, encoding="utf-8") as f:
                self.assertEqual(py_leaks(f.read()), [], path)

    def test_no_go_leak_patterns_under_ctunnel(self):
        # Zero .go files on dev today; when PR #70's hardening package
        # lands this scans it too and must still find no leak pattern.
        for path in ctunnel_files(".go"):
            if path.endswith("_test.go"):
                continue
            with open(path, encoding="utf-8") as f:
                self.assertEqual(go_leaks(f.read()), [], path)


if __name__ == "__main__":
    unittest.main()
