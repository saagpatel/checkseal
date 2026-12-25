"""Subject identity for agent tooling: directory bundles and archives.

Registry poisoning makes names untrusted, so an agent-tooling subject is
identified by bytes, never by a registry name. Two forms:

* A directory-shaped bundle (a skill with a ``SKILL.md``, an Agent Plugin with
  a ``plugin.json``) is identified by its **canonical content manifest**: sorted
  posix-relative paths (NFC-normalized) mapped to per-file sha256, serialized
  canonically. The manifest JSON is itself the subject artifact — publishable,
  per-file inspectable, and recomputable from the installed tree with
  ``canonical_manifest``. The verifier only hashes the file it is given, so whoever checks an
  installed tree builds its manifest first.
* An archive-shaped distribution (a ``.mcpb`` zip, an npm/PyPI artifact) is
  identified by the sha256 of its exact bytes as distributed.

Unlike a harness config (where docs are excluded from identity), NOTHING
human-readable is excluded here beyond filesystem noise: every file in a skill
bundle is model-readable behavior — a README is prompt-injectable content — so
docs are identity. For the same reason a bare ``.pyc`` is identity (it is
importable behavior). A ``__pycache__`` folder with anything in it is REFUSED:
Python can run what lies there without comparing it with the source, and its
content differs between machines, so it can be neither left out nor covered.

What is in ``.git/`` and ``.DS_Store`` is NOT covered. It can change without
changing the digest, so do not read the digest as a statement about it.

Symlinks are REFUSED in v0.1, fail-closed: a symlinked directory is invisible
to a naive walk (content the model can reach would be absent from identity),
and a link out of the tree makes the digest depend on out-of-tree state. A
bundle that needs a link must ship real files.
"""

from __future__ import annotations

import hashlib
import os
import stat
import unicodedata
from pathlib import Path

from .digest import canonical_bytes, sha256_file, sha256_hex
from .model import VCRError

# Not covered by the digest. Deliberately NOT excluded: README/docs and bare .pyc
# files (see module doc).
_EXCLUDE_NAMES = {".DS_Store"}
_EXCLUDE_DIRS = {".git"}
_COMPILED_DIR = "__pycache__"  # refused unless empty

# Never follow a link that took a file's place, nor wait for a pipe that did.
_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
)

_State = tuple[int, int, int, int, int]


def _state(st: os.stat_result) -> _State:
    """What tells one version of a file from another without reading it."""
    return stat.S_IFMT(st.st_mode), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


def _content_files(base: Path) -> dict[Path, _State]:
    """Every regular file that belongs to the identity, with its state.

    Written out rather than using ``Path.rglob``, which skips a directory it cannot read
    without a word. Anything that cannot be looked at raises VCRError here.
    """
    files: dict[Path, _State] = {}
    pending = [base]
    while pending:
        directory = pending.pop()
        rel = directory.relative_to(base).as_posix()
        try:
            found = [(path, path.lstat()) for path in sorted(directory.iterdir())]
        except OSError as exc:
            raise VCRError(f"bundle directory {rel} could not be read: {exc}") from exc
        if found and directory.name == _COMPILED_DIR and directory != base:
            raise VCRError(
                f"bundle contains compiled Python files in {rel!r}, which can run although "
                "the manifest does not cover them; delete that folder and scan again"
            )
        for path, st in found:
            mode = st.st_mode
            rel = path.relative_to(base).as_posix()
            if stat.S_ISLNK(mode) or os.path.isjunction(path):  # a junction is the Windows folder link
                raise VCRError(
                    f"bundle contains a symlink or junction ({rel}); links are refused — "
                    "identity must cover exactly the tree's own bytes, and a symlinked "
                    "directory would hide reachable content from the manifest"
                )
            if stat.S_ISDIR(mode):
                if path.name not in _EXCLUDE_DIRS:
                    pending.append(path)
            elif not stat.S_ISREG(mode):
                raise VCRError(f"bundle entry {rel} is neither a file nor a directory; refusing to skip it")
            elif path.name not in _EXCLUDE_NAMES:
                files[path] = _state(st)
    return files


def _file_sha256(path: Path, listed: _State) -> str:
    """Hash the file that was listed. Raises OSError when it cannot be opened as such."""
    with open(os.open(path, _OPEN_FLAGS), "rb") as fh:
        # Windows can describe one file differently by name and by handle, so there only the
        # second listing in canonical_manifest looks for changes.
        if hasattr(os, "O_NOFOLLOW") and _state(os.fstat(fh.fileno())) != listed:
            raise OSError("it changed while the manifest was being made")
        return hashlib.file_digest(fh, "sha256").hexdigest()


def canonical_manifest(root: str | Path) -> tuple[bytes, str]:
    """Return (manifest_bytes, sha256_hex) for a directory-shaped bundle.

    The manifest maps each posix relative path (NFC-normalized, so the digest
    does not depend on the producer's filesystem normalization) to the sha256
    of that file's bytes; serialization is the library-wide canonical encoding,
    so the digest is reproducible from the tree alone, independent of machine
    paths. Any symlink in the tree raises VCRError (see module doc), and so does
    anything that cannot be read: a partial manifest would be a wrong identity.

    The tree is listed again at the end, and a difference raises VCRError too. That finds
    files added, removed, replaced or written to meanwhile, as far as size, modification time
    and file number show it. It is no lock: keep others from writing to the tree.
    """
    base = Path(root).resolve()
    if not base.is_dir():
        raise VCRError(f"bundle root is not a directory: {base}")
    manifest: dict[str, str] = {}
    files = _content_files(base)
    for path, listed in files.items():
        rel = path.relative_to(base).as_posix()
        key = unicodedata.normalize("NFC", rel)
        try:
            key.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise VCRError(f"bundle file name {rel!r} is not valid Unicode; rename the file") from exc
        if key in manifest:
            raise VCRError(
                f"bundle has two files whose paths NFC-normalize to {key!r}; refusing an ambiguous identity"
            )
        try:
            manifest[key] = _file_sha256(path, listed)
        except OSError as exc:
            raise VCRError(f"bundle file {rel} could not be read: {exc}") from exc
    if _content_files(base) != files:
        raise VCRError(f"bundle at {base} changed while its manifest was being made; try again")
    if not manifest:
        raise VCRError(f"bundle at {base} has no content files; refusing an empty identity")
    raw = canonical_bytes(manifest)
    return raw, sha256_hex(raw)


def archive_digest(path: str | Path) -> str:
    """The identity of an archive-shaped distribution: sha256 of its exact bytes."""
    return sha256_file(str(path))
