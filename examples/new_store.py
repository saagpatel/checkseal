"""Shared by the example producers: make a store that is there whole or not at all."""

from __future__ import annotations

import os
import tempfile

from checkseal.files import place_of
from checkseal.model import CheckEntry, Subject
from checkseal.store import CheckResult, JsonlSealStore


def create_store(path: str, subject: Subject, entries: list[CheckEntry]) -> JsonlSealStore:
    """Store all entries in a new file at `path`. An existing file there is never touched.

    The store is written under another name first. After a failure there is nothing at
    `path`, or the whole store, so nobody can seal a part of the results as if it were all of them.
    """
    path = place_of(path)
    with tempfile.TemporaryDirectory(prefix=".checkseal-", dir=os.path.dirname(path) or ".") as folder:
        whole = os.path.join(folder, "store")
        JsonlSealStore(whole).append_new([CheckResult(subject, entry) for entry in entries])
        try:
            os.link(whole, path)  # unlike a rename, this never replaces a file
        except FileExistsError:
            raise SystemExit(
                f"--store {path} already exists; use a fresh path. The store is append-only, "
                "so reusing it would double the sealed checks."
            ) from None
        except OSError as exc:
            raise SystemExit(f"cannot create --store {path} ({exc}); try a folder on another disk") from exc
    return JsonlSealStore(path)
