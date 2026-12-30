"""TW-CORE-86 reference semantics: ctunnel panic/recover cleanup.

Executable reference for the three gaps in
panic-recover-cleanup-audit.v1.json: scoped LIFO cleanup on panic or
abnormal exit (exactly-once, never masking the original failure),
transactional rollback of a partial startup/connect so an immediate
retry cannot collide with half-open residue, and once-guarded close,
owner-token lock release and secret-free panic errors.
Models the contract a future driver must satisfy; not runtime code.
"""
import json
import os
import socket
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class CleanupError(Exception):
    """Cleanup failed with no original error to preserve. Names only."""

    def __init__(self, names):
        super().__init__("cleanup failed: " + ",".join(names))
        self.names = list(names)


class OnceClose:
    """Thread-safe once-guarded close: underlying close runs once."""

    def __init__(self, close_fn):
        self._close_fn = close_fn
        self._lock = threading.Lock()
        self.closed = False
        self.close_calls = 0

    def close(self):
        with self._lock:
            if self.closed:
                return False
            self.closed = True
            self.close_calls += 1
        self._close_fn()
        return True


class ResourceStack:
    """Scoped cleanup stack: LIFO, exactly once, errors never mask."""

    def __init__(self):
        self._items = []  # (name, OnceClose)
        self.cleanup_errors = []  # names only, never values

    def push(self, name, close_fn):
        guard = OnceClose(close_fn)
        self._items.append((name, guard))
        return guard

    def close_all(self):
        while self._items:
            name, guard = self._items.pop()
            try:
                guard.close()
            except Exception:
                self.cleanup_errors.append(name)
        return list(self.cleanup_errors)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        errors = self.close_all()
        if exc is not None:
            exc.cleanup_errors = errors  # counted, original propagates
            return False
        if errors:
            raise CleanupError(errors)
        return False


class GuardedLock:
    """Lock released only by its owner token; double release is a no-op."""

    def __init__(self):
        self._lock = threading.Lock()
        self._owner = None
        self.double_releases = 0

    def acquire(self):
        self._lock.acquire()
        self._owner = object()
        return self._owner

    def release(self, token):
        if token is not self._owner:
            if self._owner is None:
                self.double_releases += 1
                return False
            raise RuntimeError("foreign lock release refused")
        self._owner = None
        self._lock.release()
        return True


def redact(text, secrets):
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), "[redacted]")
    return out


def panic_error(stage, exc, secrets=()):
    """Secret-free abnormal-exit error: stage and type, no values."""
    return "panic at stage %s: %s" % (stage, type(exc).__name__)


class StartupError(Exception):
    def __init__(self, stage, cause, secrets=()):
        super().__init__(panic_error(stage, cause, secrets))
        self.stage = stage
        self.cleanup_errors = []


def run_startup(steps, secrets=()):
    """Transactional startup: steps are (name, acquire, close).

    Failure at step k rolls back exactly the acquired steps in reverse
    order and publishes no state; success returns {name: resource}.
    """
    stack = ResourceStack()
    acquired = {}
    for name, acquire, close in steps:
        try:
            resource = acquire()
        except Exception as exc:
            err = StartupError(name, exc, secrets)
            err.cleanup_errors = stack.close_all()
            raise err from None
        acquired[name] = resource
        stack.push(name, lambda c=close, r=resource: c(r))
    return acquired, stack


class PanicCleanupTests(unittest.TestCase):
    def test_panic_closes_all_lifo_and_propagates(self):
        order = []
        with self.assertRaises(RuntimeError):
            with ResourceStack() as stack:
                stack.push("listener", lambda: order.append("listener"))
                stack.push("conn", lambda: order.append("conn"))
                stack.push("file", lambda: order.append("file"))
                raise RuntimeError("boom")
        self.assertEqual(order, ["file", "conn", "listener"])

    def test_cleanup_error_never_masks_panic(self):
        closed = []

        def bad():
            raise OSError("close failed")

        try:
            with ResourceStack() as stack:
                stack.push("good", lambda: closed.append("good"))
                stack.push("bad", bad)
                raise ValueError("original")
        except ValueError as exc:
            self.assertEqual(exc.cleanup_errors, ["bad"])
        else:
            self.fail("original panic was masked")
        self.assertEqual(closed, ["good"])  # cleanup continued past bad

    def test_cleanup_error_without_panic_raises_named(self):
        def bad():
            raise OSError("nope")

        with self.assertRaises(CleanupError) as ctx:
            with ResourceStack() as stack:
                stack.push("sock", bad)
        self.assertEqual(ctx.exception.names, ["sock"])

    def test_real_socket_closed_on_panic(self):
        a, b = socket.socketpair()
        try:
            with self.assertRaises(RuntimeError):
                with ResourceStack() as stack:
                    stack.push("conn", a.close)
                    raise RuntimeError("handler panic")
            self.assertEqual(a.fileno(), -1)
            b.settimeout(2)
            self.assertEqual(b.recv(1), b"")  # peer sees EOF, no leak
        finally:
            b.close()

    def test_real_file_closed_on_panic(self):
        fd, path = tempfile.mkstemp()
        fh = os.fdopen(fd, "w")
        try:
            with self.assertRaises(RuntimeError):
                with ResourceStack() as stack:
                    stack.push("state", fh.close)
                    raise RuntimeError("panic")
            self.assertTrue(fh.closed)
        finally:
            os.unlink(path)

    def test_double_close_runs_underlying_once(self):
        calls = []
        guard = OnceClose(lambda: calls.append(1))
        self.assertTrue(guard.close())
        self.assertFalse(guard.close())
        self.assertFalse(guard.close())
        self.assertEqual(calls, [1])
        self.assertEqual(guard.close_calls, 1)

    def test_concurrent_close_runs_once(self):
        calls = []
        guard = OnceClose(lambda: calls.append(1))
        threads = [threading.Thread(target=guard.close) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(calls, [1])

    def test_explicit_close_then_stack_close_is_noop(self):
        calls = []
        with ResourceStack() as stack:
            guard = stack.push("conn", lambda: calls.append(1))
            guard.close()  # explicit path
        self.assertEqual(calls, [1])  # defer path did not re-close


class PartialStartupTests(unittest.TestCase):
    def _steps(self, fail_at=None, log=None):
        log = [] if log is None else log

        def make(name):
            def acquire():
                if name == fail_at:
                    raise ConnectionError("dial failed with token=sekrit")
                log.append("acquire:" + name)
                return name.upper()
            return acquire

        names = ["listener", "state-file", "upstream", "auth"]
        return [(n, make(n), lambda r, n=n: log.append("close:" + n))
                for n in names], log

    def test_mid_startup_failure_rolls_back_reverse(self):
        steps, log = self._steps(fail_at="upstream")
        with self.assertRaises(StartupError) as ctx:
            run_startup(steps, secrets=["sekrit"])
        self.assertEqual(ctx.exception.stage, "upstream")
        self.assertEqual(log, ["acquire:listener", "acquire:state-file",
                               "close:state-file", "close:listener"])

    def test_first_step_failure_rolls_back_nothing(self):
        steps, log = self._steps(fail_at="listener")
        with self.assertRaises(StartupError):
            run_startup(steps)
        self.assertEqual(log, [])

    def test_retry_after_rollback_succeeds(self):
        steps, log = self._steps(fail_at="auth")
        with self.assertRaises(StartupError):
            run_startup(steps)
        steps, log2 = self._steps()
        acquired, stack = run_startup(steps)
        self.assertEqual(sorted(acquired),
                         ["auth", "listener", "state-file", "upstream"])
        stack.close_all()
        self.assertEqual(log2[-4:], ["close:auth", "close:upstream",
                                     "close:state-file", "close:listener"])

    def test_rollback_cleanup_error_counted_not_masking(self):
        def bad_close(r):
            raise OSError("stuck")

        steps = [("listener", lambda: "L", bad_close),
                 ("upstream", lambda: (_ for _ in ()).throw(
                     ConnectionError("down")), lambda r: None)]
        with self.assertRaises(StartupError) as ctx:
            run_startup(steps)
        self.assertEqual(ctx.exception.cleanup_errors, ["listener"])
        self.assertEqual(ctx.exception.stage, "upstream")

    def test_no_state_published_on_failure(self):
        steps, _ = self._steps(fail_at="state-file")
        published = {}
        try:
            published, _stack = run_startup(steps)
        except StartupError:
            pass
        self.assertEqual(published, {})


class LockAndRedactionTests(unittest.TestCase):
    def test_lock_released_on_panic_via_stack(self):
        lock = GuardedLock()
        token = lock.acquire()
        with self.assertRaises(RuntimeError):
            with ResourceStack() as stack:
                stack.push("lock", lambda: lock.release(token))
                raise RuntimeError("panic while holding lock")
        token2 = lock.acquire()  # would deadlock if lock had leaked
        self.assertTrue(lock.release(token2))

    def test_double_release_counted_noop(self):
        lock = GuardedLock()
        token = lock.acquire()
        self.assertTrue(lock.release(token))
        self.assertFalse(lock.release(token))
        self.assertEqual(lock.double_releases, 1)

    def test_foreign_release_refused(self):
        lock = GuardedLock()
        token = lock.acquire()
        with self.assertRaises(RuntimeError):
            lock.release(object())
        self.assertTrue(lock.release(token))

    def test_panic_error_has_no_secret_values(self):
        exc = ConnectionError("auth failed token=sekrit password=hunter2")
        msg = panic_error("auth", exc, secrets=["sekrit", "hunter2"])
        self.assertEqual(msg, "panic at stage auth: ConnectionError")
        self.assertNotIn("sekrit", msg)
        self.assertNotIn("hunter2", msg)

    def test_redact_scrubs_known_secrets(self):
        out = redact("dial wss://x/?token=sekrit failed", ["sekrit"])
        self.assertEqual(out, "dial wss://x/?token=[redacted] failed")

    def test_startup_error_message_secret_free(self):
        steps, _ = PartialStartupTests()._steps(fail_at="upstream")
        with self.assertRaises(StartupError) as ctx:
            run_startup(steps, secrets=["sekrit"])
        self.assertNotIn("sekrit", str(ctx.exception))


class AuditRecordTests(unittest.TestCase):
    def test_audit_record_shape(self):
        with open(os.path.join(
                HERE, "panic-recover-cleanup-audit.v1.json")) as fh:
            rec = json.load(fh)
        self.assertEqual(rec["task"], "TW-CORE-86")
        self.assertEqual(rec["base"], "dev")
        self.assertEqual(len(rec["gaps"]), 3)
        for gap in rec["gaps"]:
            self.assertTrue(gap["owner"])
            self.assertTrue(gap["reference_semantics"])


if __name__ == "__main__":
    unittest.main()
