"""Print the name a store gives its subject: stored_name.py STORE SUBJECT GIVEN

The seal workflows sign under this name, so nobody can publish one subject under the name of
another. GIVEN is what the person who starts the run typed; it may be empty, or must be equal.
"""

import sys

from checkseal.digest import sha256_file
from checkseal.store import JsonlSealStore, claimed_subject

store, path, given = sys.argv[1:]
digest = sha256_file(path)
# A malformed result about another file does not matter here, as in `checkseal seal`.
rows = [row for row in JsonlSealStore(store).read() if claimed_subject(row.payload) in (digest, None)]
names = sorted({row.result().subject.name for row in rows})
if len(names) != 1:
    sys.exit(f"::error::{store} must hold one name for {path!r}, but it holds {names!r}")
if not names[0].isprintable() or not names[0].strip():
    sys.exit(f"::error::the stored name {names[0]!r} is empty or has invisible characters")
if given not in ("", names[0]):
    sys.exit(f"::error::{given!r} is not the name stored for {path!r}, which is {names[0]!r}")
sys.stdout.buffer.write(names[0].encode("utf-8"))
