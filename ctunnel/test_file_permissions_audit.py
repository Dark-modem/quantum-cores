"""TW-CORE-84 reference semantics: ctunnel config/state/key file permissions.

Executable reference for the three gaps in file-permissions-audit.v1.json:
secure creation (0700 dir, 0600 files, umask-proof, atomic replace),
refusal of unsafe existing files (world/group-readable, wrong owner,
symlink), and unpredictable temp paths with O_EXCL/O_NOFOLLOW so a
pre-planted symlink or predictable name cannot redirect a write.
Models the contract a future driver must satisfy; not runtime code.
"""
import json
import os
import secrets
import shutil
import stat
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FILE_MODE = 0o600
DIR_MODE = 0o700


class UnsafeFileError(Exception):
    pass


def ensure_private_dir(path):
    """Create dir 0700 (umask-proof); refuse symlink or loose existing dir."""
    if os.path.islink(path):
        raise UnsafeFileError(f"symlink directory refused: {path}")
    if not os.path.isdir(path):
        os.mkdir(path, DIR_MODE)
        os.chmod(path, DIR_MODE)  # umask may only narrow; force exact
    st = os.lstat(path)
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise UnsafeFileError(f"directory too permissive: {path}")
    if st.st_uid != os.getuid():
        raise UnsafeFileError(f"directory wrong owner: {path}")
    return path


def check_existing(path, kind="key", expected_uid=None):
    """lstat-based gate before use. Returns 'ok' or raises UnsafeFileError.

    kind 'key'/'config': any group/other bit refused.
    kind 'state': group/other read is a counted warning, returned as 'warn'.
    """
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise UnsafeFileError(f"symlink refused: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise UnsafeFileError(f"not a regular file: {path}")
    uid = os.getuid() if expected_uid is None else expected_uid
    if st.st_uid != uid:
        raise UnsafeFileError(f"wrong owner: {path}")
    loose = stat.S_IMODE(st.st_mode) & 0o077
    if loose:
        if kind in ("key", "config"):
            raise UnsafeFileError(f"group/other access on {kind} file: {path}")
        return "warn"
    return "ok"


def write_private(path, data):
    """Atomic 0600 write: unpredictable O_EXCL temp in same dir, fsync, rename."""
    directory = os.path.dirname(os.path.abspath(path))
    ensure_private_dir(directory)
    if os.path.lexists(path):
        check_existing(path, kind="key")  # never write through a planted link
    for _ in range(16):
        tmp = os.path.join(directory, ".tmp-" + secrets.token_hex(12))
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
            break
        except FileExistsError:
            continue
    else:
        raise UnsafeFileError("could not allocate unpredictable temp file")
    try:
        os.fchmod(fd, FILE_MODE)  # exact mode regardless of umask
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)  # atomic; target never exists world-readable
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise
    return path


def open_private(path, kind="key"):
    """Open with O_NOFOLLOW and fstat the fd actually used (no TOCTOU gap)."""
    check_existing(path, kind=kind)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    st = os.fstat(fd)
    if st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o077 and kind != "state"):
        os.close(fd)
        raise UnsafeFileError(f"unsafe file on open: {path}")
    return fd


class TestSecureCreation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.dir = os.path.join(self.tmp, "ctunnel")
        self.old_umask = os.umask(0o022)  # permissive umask must not widen

    def tearDown(self):
        os.umask(self.old_umask)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def mode(self, p):
        return stat.S_IMODE(os.lstat(p).st_mode)

    def test_dir_created_0700_despite_umask(self):
        ensure_private_dir(self.dir)
        self.assertEqual(self.mode(self.dir), 0o700)

    def test_file_created_0600_despite_umask(self):
        p = os.path.join(self.dir, "key.pem")
        write_private(p, b"secret")
        self.assertEqual(self.mode(p), 0o600)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"secret")

    def test_no_temp_left_behind(self):
        write_private(os.path.join(self.dir, "config.json"), b"{}")
        self.assertEqual(os.listdir(self.dir), ["config.json"])

    def test_atomic_replace_preserves_0600_and_content(self):
        p = os.path.join(self.dir, "state.json")
        write_private(p, b"v1")
        write_private(p, b"v2-longer")
        self.assertEqual(self.mode(p), 0o600)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"v2-longer")

    def test_loose_existing_dir_refused(self):
        os.mkdir(self.dir, 0o755)
        os.chmod(self.dir, 0o755)
        with self.assertRaises(UnsafeFileError):
            ensure_private_dir(self.dir)

    def test_symlink_dir_refused(self):
        real = os.path.join(self.tmp, "real")
        os.mkdir(real)
        os.symlink(real, self.dir)
        with self.assertRaises(UnsafeFileError):
            ensure_private_dir(self.dir)


class TestUnsafeExisting(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.p = os.path.join(self.tmp, "key.pem")
        with open(self.p, "wb") as f:
            f.write(b"secret")
        os.chmod(self.p, 0o600)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ok_0600(self):
        self.assertEqual(check_existing(self.p), "ok")

    def test_world_readable_key_refused(self):
        os.chmod(self.p, 0o644)
        with self.assertRaises(UnsafeFileError):
            check_existing(self.p, kind="key")

    def test_group_readable_config_refused(self):
        os.chmod(self.p, 0o640)
        with self.assertRaises(UnsafeFileError):
            check_existing(self.p, kind="config")

    def test_group_readable_state_warns_not_silent(self):
        os.chmod(self.p, 0o640)
        self.assertEqual(check_existing(self.p, kind="state"), "warn")

    def test_wrong_owner_refused(self):
        with self.assertRaises(UnsafeFileError):
            check_existing(self.p, expected_uid=os.getuid() + 12345)

    def test_symlink_refused_even_to_safe_target(self):
        link = os.path.join(self.tmp, "link.pem")
        os.symlink(self.p, link)
        with self.assertRaises(UnsafeFileError):
            check_existing(link)

    def test_write_through_planted_symlink_refused(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as f:
            f.write(b"original")
        target = os.path.join(self.tmp, "sub", "config.json")
        os.mkdir(os.path.join(self.tmp, "sub"))
        os.chmod(os.path.join(self.tmp, "sub"), 0o700)
        os.symlink(victim, target)
        with self.assertRaises(UnsafeFileError):
            write_private(target, b"pwned")
        with open(victim, "rb") as f:
            self.assertEqual(f.read(), b"original")

    def test_open_private_reads_safe_file(self):
        fd = open_private(self.p)
        try:
            self.assertEqual(os.read(fd, 100), b"secret")
        finally:
            os.close(fd)

    def test_open_private_refuses_world_readable(self):
        os.chmod(self.p, 0o644)
        with self.assertRaises(UnsafeFileError):
            open_private(self.p)


class TestPredictablePath(unittest.TestCase):
    def test_temp_names_unpredictable_and_unique(self):
        names = {".tmp-" + secrets.token_hex(12) for _ in range(200)}
        self.assertEqual(len(names), 200)

    def test_o_excl_collision_not_followed(self):
        tmp = tempfile.mkdtemp()
        try:
            planted = os.path.join(tmp, ".tmp-fixed")
            with open(planted, "wb") as f:
                f.write(b"planted")
            with self.assertRaises(FileExistsError):
                os.open(planted, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        finally:
            os.unlink(os.path.join(tmp, ".tmp-fixed"))
            os.rmdir(tmp)


class TestAuditRecord(unittest.TestCase):
    def test_audit_record_shape(self):
        with open(os.path.join(HERE, "file-permissions-audit.v1.json")) as f:
            rec = json.load(f)
        self.assertEqual(rec["task"], "TW-CORE-84")
        self.assertEqual(rec["base"], "dev")
        self.assertEqual(len(rec["gaps"]), 3)
        for gap in rec["gaps"]:
            self.assertTrue(gap["owner"])
            self.assertTrue(gap["reference_semantics"])


if __name__ == "__main__":
    unittest.main()
