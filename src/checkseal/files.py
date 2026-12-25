"""Safe output files for every command.

``check_outputs`` runs once per command, before anything is written or signed: no output may
be a file the command also reads or writes, and each must be writable. ``write_atomic`` then
writes a file as a whole or not at all, and ``append_whole`` adds to one in the same way.
``write_after`` is for content that must not get lost once it is made.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Callable, Mapping
from typing import IO

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]


def check_outputs(outputs: Mapping[str, str | None], inputs: Mapping[str, str | None]) -> None:
    """Raise OSError or ValueError unless every output is a writable file of its own.

    Both map an option name, for the message, to its path; None means the option was not given.
    An input may be a folder; then no output may lie inside it, or be a file in it under
    another name (a hard link).
    """
    given = [(option, path) for option, path in outputs.items() if path is not None]
    for option, path in given:
        _check_writable(option, path)
    others = [(option, path) for option, path in inputs.items() if path]
    for index, (option, path) in enumerate(given):
        for other, other_path in given[index + 1 :] + others:
            if _same_file(path, other_path):
                raise ValueError(f"{option} and {other} are the same file: {path!r}")
            if os.path.isdir(other_path) and (_is_inside(path, other_path) or _holds(other_path, path)):
                raise ValueError(f"{option} lies inside the folder given with {other}: {path!r}")


def _check_writable(option: str, path: str) -> None:
    separators = tuple(s for s in (os.sep, os.altsep) if s)
    if not path or path.endswith(separators):
        raise ValueError(f"{option} must name a file, not {path!r}")
    if os.path.isdir(path):
        raise IsADirectoryError(errno.EISDIR, f"{option} is a folder", path)
    folder = _folder(path)
    if not os.path.isdir(folder):
        raise FileNotFoundError(errno.ENOENT, f"the folder for {option} does not exist", folder)
    try:
        linked = stat.S_ISLNK(os.lstat(path).st_mode)  # also refuses a name that is too long
    except FileNotFoundError:
        return
    _refuse_special(option, path)
    if not linked:
        # A locked (immutable) file refuses this with EPERM. A read-only file (EACCES) can
        # still be replaced, except on Windows.
        try:
            os.close(os.open(path, os.O_WRONLY))
        except OSError as exc:
            if exc.errno == errno.EPERM or os.name == "nt":
                raise PermissionError(exc.errno, f"{option} is locked", path) from exc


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
    """Whether a file somewhere in the folder is the same file as `path`."""
    if not os.path.exists(path):
        return False
    wanted = os.stat(path)
    for parent, _folders, names in os.walk(folder):
        if any(os.path.samestat(wanted, os.lstat(os.path.join(parent, name))) for name in names):
            return True
    return False


def write_atomic(path: str, content: str | bytes) -> None:
    """Write a file as a whole or not at all."""
    data = content.encode("utf-8") if isinstance(content, str) else content
    fd, temporary = _temporary_beside(path)
    try:
        _write_and_sync(fd, data)
        os.replace(temporary, path)
    except BaseException:
        _remove(temporary)
        raise


def write_after(path: str, make: Callable[[], bytes]) -> None:
    """Write what `make` returns, when making it cannot be undone, such as a public signature.

    The temporary file is there before `make` runs. If a later step fails, the content is not
    lost: it stays in that file, which only its owner can read, or is printed whole.
    """
    fd, temporary = _temporary_beside(path)
    try:
        data = make()
    except BaseException:
        os.close(fd)
        _remove(temporary)
        raise
    try:
        _write_and_sync(fd, data)
    except BaseException:
        _remove(temporary)
        text = data.decode("utf-8", errors="replace").rstrip("\n")
        print(
            f"checkseal: could not write {path}; this is the signed seal, save the text between the lines:\n"
            f"-----BEGIN CHECKSEAL SEAL-----\n{text}\n-----END CHECKSEAL SEAL-----",
            file=sys.stderr,
        )
        raise
    try:
        os.replace(temporary, path)
    except BaseException:
        print(f"checkseal: could not write {path}; the signed seal is in {temporary}", file=sys.stderr)
        raise


def _temporary_beside(path: str) -> tuple[int, str]:
    # realpath, because tempfile would shorten "link/.." without following the link.
    return tempfile.mkstemp(prefix=".checkseal-", dir=os.path.realpath(_folder(path)))


def _write_and_sync(fd: int, data: bytes) -> None:
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def append_whole(path: str, make: Callable[[], bytes]) -> None:
    """Append complete lines, without touching what others append meanwhile.

    The file is locked where the system can do that. `make` runs under the lock and returns
    the lines, so what it reads from the file is still true when they are written. After a
    failure our own bytes are cut off again, so it is all or none. Without a lock they stay,
    because cutting could take another writer's lines, and the error names the incomplete one.
    The file is never removed.
    """
    _refuse_special("the store", path)
    with open(path, "ab+", buffering=0) as fh:
        locked = _lock(fh)
        data = make()
        size = fh.seek(0, os.SEEK_END)
        # An editor may have dropped the last line end; two records on one line are unreadable.
        if data and size > 0:
            fh.seek(-1, os.SEEK_END)
            if fh.read(1) != b"\n":
                data = b"\n" + data
        written = 0
        try:
            while written < len(data):
                written += _write(fh, data[written:])
        except BaseException as exc:
            _cut_back(fh, path, size, data[:written], exc, locked=locked)
            raise


def _write(fh: IO[bytes], data: bytes) -> int:
    return fh.write(data)


def _lock(fh: IO[bytes]) -> bool:
    """Wait for other writers. Released on closing. False without locks (Windows, some network disks)."""
    if fcntl is None:
        return False
    try:
        fcntl.flock(fh, fcntl.LOCK_EX)
    except OSError:
        return False
    return True


def _cut_back(
    fh: IO[bytes], path: str, size: int, ours: bytes, cause: BaseException, *, locked: bool
) -> None:
    if not ours:
        return
    line = "the last line"
    try:
        end = fh.seek(0, os.SEEK_END)
        fh.seek(size)
        added = fh.read(end - size)
        if locked and added.endswith(ours):  # a writer that ignores the lock may have added more
            fh.truncate(end - len(ours))
            return
        fh.seek(0)
        before = fh.read(size)
        half = added.rfind(ours) + len(ours) - 1  # the last byte we wrote
        line = f"line {(before + added[: max(half, 0)]).count(b'\n') + 1}"
    except OSError:
        pass
    raise OSError(f"{path}: {line} may be incomplete, because writing failed: {cause}") from cause
