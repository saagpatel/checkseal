"""Safe output files for every command.

``check_outputs`` runs once per command, before anything is written or signed: no output may
be a file the command also reads or writes, and each must be writable. ``atomic_output`` then
writes a file as a whole or not at all, and ``append_whole`` adds to one in the same way.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import IO

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]


def check_outputs(outputs: Mapping[str, str | None], inputs: Mapping[str, str | None]) -> None:
    """Raise OSError or ValueError unless every output is a writable file of its own.

    Both map an option name, for the message, to its path; None means the option was not given.
    An input may be a folder; then no output may lie inside it.
    """
    given = [(option, path) for option, path in outputs.items() if path is not None]
    for option, path in given:
        _check_writable(option, path)
    others = [(option, path) for option, path in inputs.items() if path]
    for index, (option, path) in enumerate(given):
        for other, other_path in given[index + 1 :] + others:
            if _same_file(path, other_path):
                raise ValueError(f"{option} and {other} are the same file: {path!r}")
            if os.path.isdir(other_path) and _is_inside(path, other_path):
                raise ValueError(f"{option} lies inside the folder given with {other}: {path!r}")


def _check_writable(option: str, path: str) -> None:
    separators = tuple(s for s in (os.sep, os.altsep) if s)
    if not path or path.endswith(separators):
        raise ValueError(f"{option} must name a file, not {path!r}")
    if os.path.isdir(path):
        raise IsADirectoryError(errno.EISDIR, f"{option} is a folder", path)
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        raise FileNotFoundError(errno.ENOENT, f"the folder for {option} does not exist", folder)
    try:
        mode = os.lstat(path).st_mode  # also refuses a name that is too long
    except FileNotFoundError:
        return
    if stat.S_ISREG(mode):
        # A locked (immutable) file refuses this with EPERM. A read-only file (EACCES) can
        # still be replaced, except on Windows.
        try:
            os.close(os.open(path, os.O_WRONLY))
        except OSError as exc:
            if exc.errno == errno.EPERM or os.name == "nt":
                raise PermissionError(exc.errno, f"{option} is locked", path) from exc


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
    for start in (os.path.realpath(os.path.dirname(os.path.abspath(path))), os.path.realpath(path)):
        current = start
        while True:
            if os.path.isdir(current) and os.path.samefile(current, folder):
                return True
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
    return False


@contextmanager
def atomic_output(path: str, *, keep: bool = False) -> Iterator[IO[bytes]]:
    """A temporary file in the same folder that takes the name `path` once the block succeeds.

    Entering fails when the folder cannot be written, so work that cannot be undone, such as
    a public signature, belongs inside the block. If the block fails, nothing is left behind.
    If only the last step fails, `keep` leaves the content in the temporary file, which only
    its owner can read, and says where it is.
    """
    fd, temporary = tempfile.mkstemp(prefix=".checkseal-", dir=os.path.dirname(os.path.abspath(path)))
    complete = False
    try:
        with os.fdopen(fd, "wb") as fh:
            yield fh
            complete = True
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    except BaseException:
        if keep and complete:
            print(f"checkseal: could not write {path}; the signed seal is in {temporary}", file=sys.stderr)
        else:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
        raise


def write_atomic(path: str, content: str | bytes) -> None:
    with atomic_output(path) as fh:
        fh.write(content.encode("utf-8") if isinstance(content, str) else content)


def append_whole(path: str, data: bytes) -> None:
    """Append complete lines, all or none, without touching what others append meanwhile.

    The file is locked where the system can do that. After a failure our own bytes are cut
    off again, but only if they are still the end of the file. The file is never removed.
    """
    with open(path, "ab+", buffering=0) as fh:
        _lock(fh)
        size = fh.seek(0, os.SEEK_END)
        # An editor may have dropped the last line end; two records on one line are unreadable.
        if size > 0:
            fh.seek(-1, os.SEEK_END)
            if fh.read(1) != b"\n":
                data = b"\n" + data
        written = 0
        try:
            while written < len(data):
                written += _write(fh, data[written:])
        except BaseException as exc:
            _cut_back(fh, path, size, data[:written], exc)
            raise


def _write(fh: IO[bytes], data: bytes) -> int:
    return fh.write(data)


def _lock(fh: IO[bytes]) -> None:
    """Wait for other writers. Released on closing. Without locks (Windows, some network disks) go on."""
    if fcntl is not None:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX)
        except OSError:
            pass


def _cut_back(fh: IO[bytes], path: str, size: int, ours: bytes, cause: BaseException) -> None:
    if not ours:
        return
    line = "the last line"
    try:
        end = fh.seek(0, os.SEEK_END)
        fh.seek(size)
        added = fh.read(end - size)
        if added.endswith(ours):
            fh.truncate(end - len(ours))
            return
        fh.seek(0)
        before = fh.read(size)
        half = added.rfind(ours) + len(ours) - 1  # the last byte we wrote
        line = f"line {(before + added[: max(half, 0)]).count(b'\n') + 1}"
    except OSError:
        pass
    raise OSError(f"{path}: {line} may be incomplete, because writing failed: {cause}") from cause
