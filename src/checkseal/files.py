"""Safe output files for every command.

``check_outputs`` runs once per command, before anything is written or signed: no output may
be a file the command also reads or writes, and each must be writable. ``write_atomic`` then
writes a file as a whole or not at all, and ``append_whole`` adds to one in the same way;
``read_whole`` is its counterpart.
``write_after`` is for content that must not get lost once it is made.
"""

from __future__ import annotations

import errno
import os
import re
import secrets
import shutil
import signal
import stat
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from typing import IO, Any

from .model import NotSigned


def _module(name: str) -> Any:
    try:
        return import_module(name)
    except ImportError:
        return None


fcntl = _module("fcntl")  # everywhere but on Windows
msvcrt = _module("msvcrt")  # only on Windows

_WAIT, _ATTEMPTS = 30, 10  # seconds for the lock; tries to open a store that is being replaced
_LOCK_BYTE = 0x7FFFFFFE  # msvcrt takes no higher place
# How systems say that a kind of disk cannot do something at all. flock documents EINVAL only for a
# wrong request and msvcrt.locking for a wrong argument; ours are right, so there it means the same.
_UNSUPPORTED = (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL)
# Names of an open file. No other file can take its place there, and macOS describes them differently.
_DESCRIPTOR = re.compile(r"/dev/stdin|/dev/fd/[0-9]+|/proc/self/fd/[0-9]+")


class Place(str):
    """A path whose links were followed once. README.md, "Known risks", says what that is good for."""


def place_of(path: str, *, follow: bool = False) -> Place:
    """Whatever writes asks this once and then uses only the answer. A link at the end is one of the
    path only with `follow`; else it is a file of its own, which can be replaced."""
    for _link in range(40):  # as many as Linux follows
        if isinstance(path, Place) or _DESCRIPTOR.fullmatch(os.fsdecode(path)):
            return Place(path)
        os.stat(_folder(path))  # the system's own answer: "missing/.." is an error, not the folder before it
        place = os.path.join(os.path.realpath(_folder(path), strict=True), os.path.basename(path))
        if not follow or not os.path.islink(place):
            return Place(place)
        path = os.path.join(os.path.dirname(place), os.readlink(place))
    raise OSError(errno.ELOOP, "too many links", path)


def check_outputs(
    outputs: Mapping[str, str | None], inputs: Mapping[str, str | None], *, grows: Collection[str] = ()
) -> dict[str, Place]:
    """Raise OSError or ValueError unless every output is a writable file of its own. Returns the
    checked places by option; write only to these.

    Both map an option name, for the message, to its path; None means the option was not given.
    `grows` names the outputs that are not replaced but written on, so the file itself has to
    let us. An input may be a folder; then no output may lie inside it, or be a file in it under
    another name (a hard link).
    """
    paths = [(option, path) for option, path in outputs.items() if path is not None]
    given = [(option, _check_writable(option, path, grows=option in grows)) for option, path in paths]
    # As Path does when an input is read: "scan.zip/" opens scan.zip.
    others = [(option, str(Path(path))) for option, path in inputs.items() if path]
    for index, (option, path) in enumerate(given):
        for other, other_path in given[index + 1 :] + others:
            if _same_file(path, other_path):
                raise ValueError(f"{option} and {other} are the same file: {path!r}")
            if os.path.isdir(other_path) and (_is_inside(path, other_path) or _holds(other_path, path)):
                raise ValueError(f"{option} lies inside the folder given with {other}: {path!r}")
    return dict(given)


def _check_writable(option: str, path: str, *, grows: bool) -> Place:
    separators = tuple(s for s in (os.sep, os.altsep) if s)
    if not path or path.endswith(separators):
        raise ValueError(f"{option} must name a file, not {path!r}")
    if os.path.isdir(path):
        raise IsADirectoryError(errno.EISDIR, f"{option} is a folder", path)
    folder = _folder(path)
    if not os.path.isdir(folder):
        raise FileNotFoundError(errno.ENOENT, f"the folder for {option} does not exist", folder)
    path = place = place_of(path, follow=grows)
    if grows:
        _refuse_special(option, path)
        if os.path.exists(path):
            os.close(os.open(path, os.O_WRONLY | os.O_APPEND))
        elif not os.access(os.path.dirname(os.path.realpath(path)), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, f"{option} cannot be created in its folder", path)
    try:
        linked = stat.S_ISLNK(os.lstat(path).st_mode)  # also refuses a name that is too long
    except FileNotFoundError:
        return place
    _refuse_special(option, path)
    if not linked:
        # A read-only file (EACCES) or a running program (ETXTBSY) can still be replaced, except on
        # Windows. A locked (immutable) file says EPERM, a read-only disk EROFS.
        try:
            os.close(os.open(path, os.O_WRONLY))
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.ETXTBSY) or os.name == "nt":
                raise OSError(exc.errno, f"{option} cannot be written ({exc.strerror})", path) from exc
    return place


def _refuse_special(what: str, path: str) -> None:
    """A pipe, socket or device is never replaced, and never opened: that could wait for ever."""
    if os.path.exists(path) and not os.path.isfile(path):
        raise OSError(errno.EINVAL, f"{what} is not a regular file", path)


def _folder(path: str) -> str:
    """The folder as given. abspath would turn "missing/../x" into a path that exists."""
    return os.path.dirname(path) or os.curdir


def _same_file(a: str, b: str) -> bool:
    if os.path.exists(a) and os.path.exists(b):
        return os.path.samefile(a, b)
    if os.path.exists(a) or os.path.exists(b):
        return False  # where case does not matter, both spellings would exist
    # Neither exists yet. Whether case will matter is unknown, so assume it does not.
    folder_a, name_a = os.path.split(os.path.realpath(a))
    folder_b, name_b = os.path.split(os.path.realpath(b))
    return _spelling(name_a) == _spelling(name_b) and (
        os.path.samefile(folder_a, folder_b)
        if os.path.isdir(folder_a) and os.path.isdir(folder_b)
        else folder_a == folder_b
    )


def _spelling(name: str) -> str:
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _is_inside(path: str, folder: str) -> bool:
    # Both the place that gets the new file and, for a link, the file it leads to.
    for start in (os.path.realpath(_folder(path)), os.path.realpath(path)):
        current = start
        while True:
            if os.path.isdir(current) and os.path.samefile(current, folder):
                return True
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
    return False


def _holds(folder: str, path: str) -> bool:
    """Whether a file somewhere in the folder is the same file as `path`. Subfolders that cannot be
    listed are passed over: a scan refuses them itself, or does not cover them (``.git``)."""
    if not os.path.exists(path):
        return False
    wanted = os.stat(path)
    for parent, _folders, names in os.walk(folder):
        if any(os.path.samestat(wanted, os.lstat(os.path.join(parent, name))) for name in names):
            return True
    return False


@contextmanager
def _signals() -> Iterator[Callable[[], None]]:
    """Signals that end a program raise here, and end it after the block. While one is dealt with, and
    after a call of the given function, others wait; so nothing else may be waited for from then on."""
    before: dict[int, Any] = {}
    waiting: list[int] = []
    holding: list[bool] = []

    def arrive(number: int, frame: Any) -> None:
        if holding or before[number] in (signal.SIG_DFL, signal.default_int_handler):
            waiting.append(number)
        else:
            before[number](number, frame)  # of a program that uses this library
        if waiting and not holding:
            holding.append(True)
            raise KeyboardInterrupt

    try:
        for number in {signal.SIGTERM, getattr(signal, "SIGHUP", signal.SIGTERM), signal.SIGINT}:
            old = signal.getsignal(number)
            if old not in (None, signal.SIG_IGN) and threading.current_thread() is threading.main_thread():
                before[number] = old
                signal.signal(number, arrive)
        yield lambda: holding.append(True)
    finally:
        holding.append(True)
        for number, old in before.items():
            signal.signal(number, old)
        for number in sorted(waiting, key=lambda number: number == signal.SIGINT):  # it ends the loop
            signal.raise_signal(number)


@contextmanager
def undisturbed(*paths: str) -> Iterator[None]:
    """For a short block that writes these files: it takes its turn at their folders, then signals wait.
    The order is always folders, a store, signals. So the block takes no lock itself, and must not
    stand in one of `written_together`, which has the folders already."""
    with _signals() as hold, _folders_locked({os.path.realpath(_folder(path)) for path in paths}):
        hold()
        yield


def write_atomic(path: str, content: str | bytes) -> None:
    """Write a file as a whole or not at all."""
    data = content.encode("utf-8") if isinstance(content, str) else content
    with written_together({path: data}):
        pass


def write_after(path: str, make: Callable[[], bytes]) -> None:
    """Write what `make` returns, when making it cannot be undone, such as a public signature.

    The temporary file is there before `make` runs. If a later step fails, the content is not
    lost: it stays in that file, which only its owner can read, or is printed whole. If `make`
    has started but returns nothing, a line says so: what it did in public may stand.
    """
    path = place_of(path)
    fd, temporary, data, written = -1, "", None, False
    started = False
    with _signals() as hold:
        try:
            with undisturbed(path):  # also shows before `make` whether the folder can be locked
                fd, temporary = _temporary_beside(path)
            started = True
            data = make()
            _write_and_sync(fd, data)
            written = True
            with undisturbed(path):
                os.replace(temporary, path)
            hold()
        except BaseException as exc:
            hold()
            if started and data is None and not isinstance(exc, NotSigned):
                _say(f"checkseal: signing for {path} stopped; a public log entry may exist without a seal")
            _keep_or_say(path, fd, temporary, data, written=written)
            raise


def _keep_or_say(path: str, fd: int, temporary: str, data: bytes | None, *, written: bool) -> None:
    if data is None:
        if fd >= 0:
            os.close(fd)
        _drop(temporary, b"")
    elif written and _content(temporary) == data:
        _say(f"checkseal: could not write {path}; the signed seal is in {temporary}")
    elif written and _content(path) == data:  # an interrupt just after it worked
        _say(f"checkseal: interrupted, but the signed seal is in {path}")
    else:
        text = data.decode("utf-8", errors="replace").rstrip("\n")
        # First print, then tidy up: on a disk that has just gone, that fails as well.
        said = _say(
            f"checkseal: could not write {path}; this is the signed seal, save the text between the lines:\n"
            f"-----BEGIN CHECKSEAL SEAL-----\n{text}\n-----END CHECKSEAL SEAL-----"
        )
        if said:  # else what is in the file may be all there is
            _drop(temporary, data)


def _temporary_beside(path: str) -> tuple[int, str]:
    # realpath, because tempfile would shorten "link/.." without following the link.
    return tempfile.mkstemp(prefix=".checkseal-", dir=os.path.realpath(_folder(path)))


def _write_and_sync(fd: int, data: bytes) -> None:
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        _sync(fh)


def remove_made(path: str, data: bytes, *, begun: bool = False) -> None:
    """Remove a new file of this run, known by its content, which every disk can tell. Any other stays."""
    if not (begun or _content(path) == data) or not _drop(path, data):
        _say(f"checkseal: {path} was not removed: it is not the file just made, which may be elsewhere now")


def _drop(path: str, data: bytes) -> bool:
    """Remove a file that holds what we wrote, or the start of it if writing failed."""
    if (there := _content(path)) is not None and data.startswith(there):
        _remove(path)
    return there is not None and not os.path.lexists(path)


def _content(path: str) -> bytes | None:
    """What the file at `path` holds. None for a link, for anything else and if it cannot be read."""
    try:
        return Path(path).read_bytes() if stat.S_ISREG(os.lstat(path).st_mode) else None
    except OSError:
        return None


def _sync(fh: IO[bytes]) -> None:
    """Make sure that it is on the disk, unless this kind of disk cannot say so."""
    try:
        os.fsync(fh.fileno())
    except OSError as exc:
        if exc.errno not in _UNSUPPORTED:
            raise


def _remove(path: str) -> None:
    """Tidy up. A file that cannot be removed must not hide what went wrong before."""
    try:
        os.unlink(path)
    except OSError:
        pass


def _say(text: str) -> bool:
    """Print what must not get lost: on standard error or, if that fails, on standard output.
    False if neither took it."""
    for stream in (sys.stderr, sys.stdout):
        if stream is None:  # closed before Python started
            continue
        try:
            print(text, file=stream, flush=True)
            return True
        except (OSError, ValueError):  # closed, full, or a character it cannot show
            text = text.encode("ascii", errors="backslashreplace").decode("ascii")
    return False


def read_whole(path: str) -> bytes:
    """The content of a store, never with half of what `append_whole` is just adding.

    Also reads what cannot be locked: a pipe, or a file on a disk without locks.
    """
    with _opened(path, "rb") as (fh, _locked):
        return fh.read()


def append_whole(path: str, make: Callable[[bytes], bytes]) -> None:
    """Append complete lines, without touching what others append meanwhile.

    `make` gets the content and returns the lines. Both happen under one lock, so what it
    finds there is still true when they are written. After a failure our own bytes are cut
    off again, so it is all or none. Without a lock they stay, because cutting could take
    another writer's lines, and the error names the incomplete one; and as two writers can
    then use the same place, the lines are read back. That finds a loss only if it has happened
    by then and this computer sees what the others write. The file is never removed.
    """
    _refuse_special("the store", path)
    with _opened(path, "ab+") as (fh, locked):
        before = fh.read()
        data = make(before)
        if not data:
            return
        # An editor may have dropped the last line end; two records on one line are unreadable.
        if before and not before.endswith(b"\n"):
            data = b"\n" + data
        written = 0
        try:
            while written < len(data):
                written += _write(fh, data[written:])
            _sync(fh)
            if not _is_at(fh, path):
                raise OSError("the store was replaced by another file meanwhile")
            if not locked:
                fh.seek(-len(data), os.SEEK_CUR)
                if fh.read(len(data)) != data:
                    raise OSError("another program wrote to the same place")
        except BaseException as exc:
            _cut_back(fh, path, before, data, written, exc, locked=locked)
            raise


def _write(fh: IO[bytes], data: bytes) -> int:
    return fh.write(data)


@contextmanager
def _opened(path: str, mode: str) -> Iterator[tuple[IO[bytes], bool]]:
    """The one way to a store: open it, lock it, and make sure that it still is the file at
    `path`, because one that was replaced during the wait gets no more readers.

    Gives the file, at its start, and whether it is locked: against everyone for "ab+", only
    against writers for "rb".
    """
    writing = mode != "rb"
    final = getattr(os, "O_NOFOLLOW", 0) * (isinstance(path, Place) and not _DESCRIPTOR.fullmatch(path))
    for _attempt in range(_ATTEMPTS):
        with open(path, mode, buffering=0, opener=lambda name, how: os.open(name, how | final, 0o666)) as fh:
            regular = stat.S_ISREG(os.fstat(fh.fileno()).st_mode)
            # An open file is the caller's: locking and unlocking it here could end the caller's lock.
            locked = regular and not _DESCRIPTOR.fullmatch(path) and _lock(fh, path, writing=writing)
            try:
                if not regular or _is_at(fh, path):
                    if writing:
                        fh.seek(0)
                    yield fh, locked
                    return
            finally:
                if locked:
                    _unlock(fh)
    raise OSError(errno.EBUSY, "the store is replaced by another file again and again", path)


def _is_at(fh: IO[bytes], path: str) -> bool:
    # On Windows a file that Python has open cannot be replaced, and the numbers may differ.
    if os.name == "nt" or _DESCRIPTOR.fullmatch(path):
        return True
    try:
        return os.path.samestat(os.fstat(fh.fileno()), os.stat(path))
    except FileNotFoundError:
        return False


def _lock(fh: Any, path: str, *, writing: bool, what: str = "the store") -> bool:
    """Wait for others, but not for ever. False only where the system or the disk says that it
    has no locks. Any other error stops here, before the content is read or changed."""
    end = time.monotonic() + _WAIT
    while fcntl is not None or msvcrt is not None:
        try:
            if fcntl is not None:
                fcntl.flock(fh, (fcntl.LOCK_EX if writing else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            else:
                _windows_lock(fh, msvcrt.LK_NBLCK)
            return True
        except OSError as exc:
            busy = (errno.EWOULDBLOCK,) if fcntl is not None else (errno.EACCES, errno.EDEADLK)
            # On network disks a folder, which cannot be opened for writing, gives EBADF.
            if exc.errno in _UNSUPPORTED or (exc.errno == errno.EBADF and isinstance(fh, int)):
                return False
            if exc.errno not in (*busy, errno.EINTR):
                hint = "start the lock service of this disk or its server, or " * (exc.errno == errno.ENOLCK)
                text = f"{what} cannot be locked ({exc.strerror}); {hint}use another disk"
                raise OSError(exc.errno, text, path) from exc
        if time.monotonic() >= end:
            raise TimeoutError(
                errno.ETIMEDOUT, f"another program has kept {what} locked for {_WAIT} seconds", path
            )
        time.sleep(0.01)
    return False


def _unlock(fh: Any) -> None:
    try:
        fcntl.flock(fh, fcntl.LOCK_UN) if fcntl is not None else _windows_lock(fh, msvcrt.LK_UNLCK)
    except OSError:
        pass  # closing the file does it as well


def _windows_lock(fh: IO[bytes], how: int) -> None:
    """Windows keeps others from reading a locked byte, so this takes one far behind the content."""
    fh.seek(_LOCK_BYTE)
    try:
        msvcrt.locking(fh.fileno(), how, 1)
    finally:
        fh.seek(0)


def _cut_back(
    fh: IO[bytes], path: str, before: bytes, data: bytes, written: int, cause: BaseException, *, locked: bool
) -> None:
    size, line = len(before), "the last line"
    try:
        # The file knows best: an interrupt can come after a write, but before it is counted.
        fh.seek(size)
        added = fh.read()
        ours = added if data.startswith(added) else data[:written]
        if not ours:
            return
        if locked and added.endswith(ours):  # a writer that ignores the lock may have added more
            fh.truncate(size + len(added) - len(ours))
            return
        half = added.rfind(ours) + len(ours) - 1  # the last byte we wrote
        line = f"line {(before + added[: max(half, 0)]).count(b'\n') + 1}"
    except OSError:
        pass
    raise OSError(f"{path}: {line} may be incomplete, because writing failed: {cause}") from cause


@contextmanager
def written_together(files: Mapping[str, bytes]) -> Iterator[None]:
    """Write several files, all or none. The block runs when their content is safely on the disk,
    but before any of them takes its name, and an error in it leaves everything as it was.

    Old files stay beside the new ones until all are in place, and are put back on a failure.
    The folders stay locked, so two runs for the same files take turns. A store is locked only
    inside the block. Without folder locks a mixture of two runs is found at the end, an error.
    """
    places = {path: place_of(path) for path in files}
    ready: dict[str, tuple[str, os.stat_result]] = {}
    old: dict[str, str | None] = {}
    with _signals() as hold, _folders_locked({os.path.dirname(p) for p in places.values()}) as locked:
        try:
            for path, data in files.items():
                with undisturbed():
                    fd, temporary = _temporary_beside(places[path])
                    ready[path] = temporary, os.fstat(fd)
                _write_and_sync(fd, data)
            yield
            hold()
            for path, (temporary, _made) in ready.items():
                old[path] = _kept(places[path], temporary)
                os.replace(temporary, places[path])
            for path in files if not locked else ():
                if _content(places[path]) != files[path]:
                    raise OSError(f"another program wrote {path} at the same time; run this again")
        except BaseException:
            hold()
            for path, kept in old.items():
                _put_back(places[path], kept, *ready[path], files[path], locked=locked)
            raise
        finally:
            for path, (temporary, _made) in ready.items():
                _drop(temporary, files[path])
        for path, kept in old.items():
            if kept is not None:
                _remove(kept)
            if kept is not None and os.path.lexists(kept):
                _say(f"checkseal: {path} is written, but its old version could not be removed: {kept}")


@contextmanager
def _folders_locked(folders: Collection[str]) -> Iterator[bool]:
    """Keep other runs out. All take the folders in one order, so two cannot wait for each other.
    Gives whether every folder could be locked."""
    opened: dict[tuple[int, int], tuple[int, str]] = {}
    locked = True
    try:
        for folder in folders:
            try:
                fd = os.open(folder, os.O_RDONLY)
            except PermissionError:  # Windows opens no folder, and one may be writable but not readable
                locked = False
                continue
            state = os.fstat(fd)
            if opened.setdefault((state.st_dev, state.st_ino), (fd, folder))[0] != fd:
                os.close(fd)
        for _place, (fd, folder) in sorted(opened.items()):
            locked = _lock(fd, folder, writing=True, what="the output folder") and locked
        for fd, folder in opened.values():  # the wait may have been long
            if not os.path.samestat(os.fstat(fd), os.lstat(folder)):
                raise OSError(errno.EBUSY, "the output folder was replaced meanwhile; run this again", folder)
        yield locked
    finally:
        for fd, _folder_name in opened.values():
            if fcntl is not None:
                _unlock(fd)  # closing is not enough if another thread has started a process meanwhile
            os.close(fd)


def _kept(path: str, temporary: str) -> str | None:
    """A second name for the file at `path`, or a copy where there are no hard links. Never one that is
    taken: linking and creating are both exclusive, and do not follow a link."""
    name = f"{temporary}.old"
    while os.path.lexists(path):
        try:
            _second(path, name)
            return name
        except FileExistsError:
            name = f"{temporary}.{secrets.token_hex(4)}.old"
    return None


def _second(path: str, name: str) -> None:
    try:
        return os.link(path, name, follow_symlinks=False)
    except FileExistsError:  # another name may do, without any reading
        raise
    except (OSError, NotImplementedError):
        if os.path.islink(path):
            return os.symlink(os.readlink(path), name)
    with open(path, "rb") as old, open(name, "xb", opener=lambda n, how: os.open(n, how, 0o600)) as new:
        try:
            shutil.copyfileobj(old, new)
            new.flush()
            shutil.copystat(path, name, follow_symlinks=False)
        except BaseException:
            new.close()  # Windows removes no open file
            _remove(name)
            raise


def _put_back(
    path: str, kept: str | None, temporary: str, made: os.stat_result, data: bytes, *, locked: bool
) -> None:
    """Undo our own replacement, if it happened. Someone else's newer file stays. In doubt the old one
    is kept and named."""
    try:
        there = _content(path)
        same = os.path.samestat(os.lstat(path), made)  # not on every disk does a file keep its number
    except OSError:
        there, same = None, False
    if os.path.lexists(temporary):
        done = kept is None or os.path.lexists(path)  # nothing has changed
    elif there == data and (same or locked):
        try:
            return os.unlink(path) if kept is None else os.replace(kept, path)
        except OSError:
            done = False
    else:
        done = there is not None and there != data and not same
    if done and kept is not None:
        _remove(kept)
    elif not done:
        _say(f"checkseal: {path} may not be as it was before" + (f"; the old one is {kept}" if kept else ""))
