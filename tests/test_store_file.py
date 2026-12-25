"""Several programs at one store. Stand-ins force the order of events; nothing waits and hopes."""

from __future__ import annotations

import errno
import os
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

import checkseal.files as files
from checkseal.model import VCRError
from checkseal.store import CheckResult, JsonlSealStore
from conftest import make_entry, make_subject

RESULTS = [CheckResult(make_subject(b"body"), make_entry(check_id=f"guard/c{i}")) for i in range(3)]
needs_flock = pytest.mark.skipif(files.fcntl is None, reason="needs flock")


class WindowsLocks:
    """A stand-in for msvcrt: one byte range per place, for one handle at a time, readers included."""

    LK_UNLCK, LK_NBLCK = 0, 2

    def __init__(self):
        self.held, self.places, self.waited = {}, set(), threading.Event()

    def locking(self, fd, how, length):
        assert length == 1
        place = (os.fstat(fd).st_ino, os.lseek(fd, 0, os.SEEK_CUR))
        self.places.add(place[1])
        if how == self.LK_UNLCK:
            assert self.held.pop(place) == fd
        elif self.held.setdefault(place, fd) != fd:
            self.waited.set()
            raise PermissionError(errno.EACCES, "Permission denied")


@pytest.fixture(params=["flock", "windows"])
def locks(request, monkeypatch):
    if request.param == "windows":
        fake = WindowsLocks()
        monkeypatch.setattr(files, "fcntl", None)
        monkeypatch.setattr(files, "msvcrt", fake, raising=False)
        return fake
    if files.fcntl is None:
        pytest.skip("needs flock")
    return None


@pytest.fixture
def store(tmp_path):
    made = JsonlSealStore(str(tmp_path / "store"))
    made.append(RESULTS[0])
    return made


def _ids(store):
    return [row.id for row in store.read()]


def _in_the_middle(monkeypatch, action):
    real, calls = files._write, []  # noqa: SLF001

    def write(fh, data):
        calls.append(data)
        done = real(fh, data[: len(data) // 2] if len(calls) == 1 else data)
        if len(calls) == 1:
            action()
        return done

    monkeypatch.setattr(files, "_write", write)


@pytest.mark.parametrize("what", ["read", "append"])
def test_everyone_waits_until_a_write_is_complete(store, monkeypatch, locks, what):
    seen, waited = [], threading.Event()
    job = (lambda: seen.append(_ids(store))) if what == "read" else (lambda: store.append(RESULTS[0]))
    other = threading.Thread(target=job)
    monkeypatch.setattr(files, "time", SimpleNamespace(monotonic=lambda: 0, sleep=lambda _s: waited.set()))

    def start_other():
        other.start()
        assert waited.wait(10)

    _in_the_middle(monkeypatch, start_other)
    assert store.append_new(RESULTS) == 2
    other.join(10)
    assert (seen == [[1, 2, 3]]) if what == "read" else (_ids(store) == [1, 2, 3, 4])
    if locks:
        assert not locks.held
        assert locks.places == {0x7FFFFFFE}  # far behind the content, which stays readable


@pytest.mark.parametrize("what", ["read", "append"])
def test_a_lock_that_is_never_released_ends_in_a_clear_error(store, monkeypatch, locks, what):
    monkeypatch.setattr(files, "_WAIT", 0)

    def meanwhile():
        with pytest.raises(TimeoutError, match="another program has kept the store locked"):
            store.read() if what == "read" else store.append(RESULTS[0])

    _in_the_middle(monkeypatch, meanwhile)
    store.append(RESULTS[1])
    assert _ids(store) == [1, 2]


@needs_flock
@pytest.mark.parametrize("what", ["read", "append"])
@pytest.mark.parametrize("new", ["another store", "nothing"])
def test_a_store_replaced_during_the_wait_is_opened_again(store, tmp_path, monkeypatch, what, new):
    path, other = tmp_path / "store", JsonlSealStore(str(tmp_path / "other"))
    other.append_new(RESULTS)
    real, pending = files.fcntl.flock, [1]

    def flock(fh, how):
        if pending:
            pending.pop()
            os.replace(tmp_path / "other", path) if new == "another store" else path.unlink()
        return real(fh, how)

    monkeypatch.setattr(files.fcntl, "flock", flock)
    rows = [1, 2, 3] if new == "another store" else []
    if what == "read":
        assert _ids(store) == rows
    else:
        assert store.append(RESULTS[0]) == len(rows) + 1
        assert len(_ids(store)) == len(rows) + 1


@needs_flock
def test_a_store_replaced_during_the_write_is_an_error(store, tmp_path, monkeypatch):
    (tmp_path / "new").write_bytes(b"")
    _in_the_middle(monkeypatch, lambda: os.replace(tmp_path / "new", tmp_path / "store"))
    with pytest.raises(OSError, match="replaced"):
        store.append(RESULTS[1])


@needs_flock
@pytest.mark.parametrize("what", ["read", "append"])
def test_a_store_that_is_replaced_every_time_is_given_up(store, tmp_path, monkeypatch, what):
    def flock(_fh, _how):
        (tmp_path / "new").write_bytes((tmp_path / "store").read_bytes())
        os.replace(tmp_path / "new", tmp_path / "store")

    monkeypatch.setattr(files.fcntl, "flock", flock)
    with pytest.raises(OSError, match="again and again"):
        store.read() if what == "read" else store.append(RESULTS[1])
    monkeypatch.undo()
    assert _ids(store) == [1]


@pytest.mark.parametrize("part", [2, 1])
def test_an_interrupt_right_after_a_write_leaves_nothing(store, tmp_path, monkeypatch, locks, part):
    before, real = (tmp_path / "store").read_bytes(), files._write  # noqa: SLF001

    def write(fh, data):
        real(fh, data[: len(data) // part])
        raise KeyboardInterrupt

    monkeypatch.setattr(files, "_write", write)
    with pytest.raises(KeyboardInterrupt):
        store.append(RESULTS[1])
    assert (tmp_path / "store").read_bytes() == before


def test_without_locks_a_row_that_another_writer_covered_is_noticed(store, tmp_path, monkeypatch):
    monkeypatch.setattr(files, "fcntl", None)
    real = files._write  # noqa: SLF001

    def write(fh, data):
        size = os.path.getsize(tmp_path / "store")
        done = real(fh, data)
        with open(tmp_path / "store", "r+b") as other:
            other.seek(size)
            other.write(b"x" * 9)
        return done

    assert store.append(RESULTS[1]) == 2
    monkeypatch.setattr(files, "_write", write)
    with pytest.raises(OSError, match="same place"):
        store.append(RESULTS[2])


@needs_flock
def test_a_writer_that_is_killed_leaves_no_lock_and_a_line_that_is_named(store, tmp_path):
    code = "import os, sys, checkseal.files as f; real = f._write\n"
    code += "f._write = lambda fh, data: (real(fh, data[:9]), os.kill(os.getpid(), 9))\n"
    code += "f.append_whole(sys.argv[1], lambda _content: b'a line that is cut short\\n')"
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path / "store")], timeout=20)
    assert done.returncode == -9
    for use in (store.read, lambda: store.append(RESULTS[1])):
        with pytest.raises(VCRError, match="line 2"):
            use()


@pytest.mark.skipif(not os.path.exists("/dev/stdin"), reason="needs /dev/stdin")
def test_a_store_can_be_given_as_standard_input(store, tmp_path):
    code = "from checkseal.store import JsonlSealStore; print(len(JsonlSealStore('/dev/stdin').read()))"
    with open(tmp_path / "store", "rb") as fh:
        assert subprocess.check_output([sys.executable, "-c", code], stdin=fh, timeout=20) == b"1\n"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs file modes that bind")
@pytest.mark.parametrize("kind", ["file", "link", "folder"])
def test_a_store_that_cannot_be_written_stops_a_scan_before_the_seal(store, tmp_path, capsys, kind):
    from checkseal.__main__ import main
    from checkseal.sign.local import LocalKeySigner, write_private_pem
    from test_skillscan import FIXTURE_BUNDLE, make_report

    write_private_pem(LocalKeySigner.generate(), str(tmp_path / "key"))
    (tmp_path / "report").write_bytes(make_report())
    locked, path = tmp_path / "store", tmp_path / "store"
    if kind == "folder":
        locked = tmp_path / "locked"
        locked.mkdir()
        path = locked / "store"
    elif kind == "link":
        path = tmp_path / "link"
        path.symlink_to(locked)
    locked.chmod(0o500 if kind == "folder" else 0o400)
    words = ["seal-skillscan", f"--report={tmp_path / 'report'}", f"--bundle={FIXTURE_BUNDLE}"]
    words += [f"--store={path}", f"--key={tmp_path / 'key'}", f"--out={tmp_path / 'out'}"]
    try:
        assert main([*words, f"--manifest-out={tmp_path / 'manifest'}"]) == 2
        assert _ids(store) == [1]  # reading needs no right to write
    finally:
        locked.chmod(0o700)
    assert not (tmp_path / "out").exists() and not (tmp_path / "manifest").exists()
    assert capsys.readouterr().err.count("\n") == 1


@pytest.mark.parametrize("stream", ["stderr", "stdout"])
def test_a_public_seal_is_printed_even_when_nothing_else_works(tmp_path, monkeypatch, capsys, stream):
    """The disk has gone: neither writing nor tidying up works, and perhaps not even standard error."""

    def fail(*_args, **_kwargs):
        raise OSError(errno.EROFS, "read-only file system")

    if stream == "stdout":
        monkeypatch.setattr(sys, "stderr", SimpleNamespace(write=fail, flush=fail))
    monkeypatch.setattr(os, "fsync", fail)
    monkeypatch.setattr(os, "unlink", fail)
    with pytest.raises(OSError, match="read-only"):
        files.write_after(str(tmp_path / "out"), lambda: b'{"public": "seal"}')
    monkeypatch.undo()
    assert '\n{"public": "seal"}\n-----END' in getattr(
        capsys.readouterr(), {"stderr": "err", "stdout": "out"}[stream]
    )


@pytest.mark.parametrize(("code", "stored"), [(errno.EINVAL, True), (errno.EIO, False)])
def test_a_disk_that_does_not_know_fsync_can_hold_a_store(tmp_path, monkeypatch, code, stored):
    def fsync(_fd):
        raise OSError(code, "fsync")

    path = tmp_path / "t0.jsonl"
    monkeypatch.setattr(os, "fsync", fsync)
    if stored:
        files.append_whole(str(path), lambda _before: b"row\n")
    else:
        with pytest.raises(OSError, match="fsync"):
            files.append_whole(str(path), lambda _before: b"row\n")
    assert path.read_bytes() == (b"row\n" if stored else b"")


UNLOCKED, STOPS, AGAIN = "goes on without a lock", "stops", "tries again"


@pytest.mark.parametrize("what", ["read", "append"])
@pytest.mark.parametrize(
    ("system", "error", "then"),
    [
        *[("flock", e, UNLOCKED) for e in ("ENOTSUP", "EOPNOTSUPP", "ENOSYS", "EINVAL")],
        *[("flock", e, AGAIN) for e in ("EINTR", "EWOULDBLOCK")],
        *[("flock", e, STOPS) for e in ("ENOLCK", "EIO", "EBADF", "EACCES")],
        *[("windows", e, then) for e, then in (("EINVAL", UNLOCKED), ("EBADF", STOPS), ("EIO", STOPS))],
        *[("windows", e, AGAIN) for e in ("EINTR", "EACCES", "EDEADLK")],
    ],
)
def test_what_an_error_from_the_lock_means(store, tmp_path, monkeypatch, system, error, then, what):
    number, calls, locked = getattr(errno, error), [], []
    if system == "flock" and files.fcntl is None:
        pytest.skip("needs flock")

    def lock(*_args):
        calls.append(1)
        if then != AGAIN or len(calls) == 1:
            raise OSError(number, "from the system")

    if system == "windows":
        monkeypatch.setattr(files, "fcntl", None)
        monkeypatch.setattr(files, "msvcrt", SimpleNamespace(locking=lock, LK_NBLCK=2, LK_UNLCK=0))
    else:
        monkeypatch.setattr(files.fcntl, "flock", lock)
    real = files._lock  # noqa: SLF001
    monkeypatch.setattr(files, "_lock", lambda *a, **k: locked.append(real(*a, **k)) or locked[-1])
    before = (tmp_path / "store").read_bytes()
    use = store.read if what == "read" else lambda: store.append(RESULTS[1])
    if then == STOPS:
        with pytest.raises(OSError, match="cannot be locked") as caught:
            use()
        assert caught.value.errno == number
        assert (tmp_path / "store").read_bytes() == before
    else:
        use()
        assert locked == [then == AGAIN]


@needs_flock
@pytest.mark.parametrize("fd", ["/dev/fd/{}", "/proc/self/fd/{}"])
def test_an_open_file_has_no_path_to_be_replaced_at(store, tmp_path, monkeypatch, fd):
    with open(tmp_path / "store", "rb") as fh:
        name = fd.format(fh.fileno())
        if not os.path.exists(name):
            pytest.skip("this system has no such names")
        monkeypatch.setattr(os.path, "realpath", lambda *_a, **_k: "/proc/1/fd")  # as on Linux
        name = files.place_of(name)
        files.fcntl.flock(fh, files.fcntl.LOCK_SH)
        os.replace(tmp_path / "store", tmp_path / "moved")
        assert _ids(JsonlSealStore(name)) == [1]
        with open(tmp_path / "moved", "rb") as other, pytest.raises(BlockingIOError):  # still locked
            files.fcntl.flock(other, files.fcntl.LOCK_EX | files.fcntl.LOCK_NB)
