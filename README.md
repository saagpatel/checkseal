# CheckSeal

CheckSeal creates and verifies signed check receipts for artifacts. A receipt
records which checks ran, their results, and how strongly each result binds. It
uses in-toto Statement v1, DSSE, and Sigstore keyless signing for public seals.

Its trust floor is the weaker of a check's enforcement binding and its evidence
grade. Evidence digests are producer assertions: signing authenticates the
assertion, and verification does not resolve or recompute the evidence bytes.
The verifier recomputes the live subject digest.

## Install

```bash
pip install checkseal
pip install 'checkseal[sign]'      # local Ed25519 signing
pip install 'checkseal[keyless]'   # Sigstore keyless signing
```

## Quickstart (local T1)

Local signing needs the `sign` extra. A seal is made from stored check results. This
example checks that the file `artifact` is valid UTF-8 and stores the result in
`checks.jsonl`. Save it as `make_checks.py`:

```python
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from checkseal import CheckEntry, CheckResult, JsonlSealStore, Subject

data = Path("artifact").read_bytes()
try:
    data.decode("utf-8")
    result, log = "pass", b"valid UTF-8"
except UnicodeDecodeError as exc:
    result, log = "fail", str(exc).encode()
Path("utf8.log").write_bytes(log)  # the evidence: keep it, the seal holds only its digest

entry = CheckEntry.from_jsonable({
    "check": {"id": "review/utf8", "kind": "review", "version": "1"},
    "verdict": {"result": result, "enforced": "observed"},
    "evidence": {"kind": "log-digest", "grade": "B", "digest": {"sha256": sha256(log).hexdigest()}},
    "runtime": {"ran_at": datetime.now(UTC).isoformat(), "runner": "human"},
    "provenance": {
        "authority": "agent",
        "instruction_boundary": {"kind": "stored_data_not_instructions"},
    },
})
subject = Subject(kind="artifact", digest=sha256(data).hexdigest(), name="artifact/name")
JsonlSealStore("checks.jsonl").append(CheckResult(subject, entry))
```

Then store the result, seal it and verify the seal. Each run of `make_checks.py` adds a result:

```bash
python make_checks.py
checkseal keygen --out key.pem --pub pub.pem
checkseal seal --store checks.jsonl --subject ./artifact --name artifact/name \
  --key key.pem --out artifact.intoto.jsonl
checkseal verify artifact.intoto.jsonl --subject ./artifact --pubkey pub.pem
```

Public seals must use T2 Sigstore keyless signing from an environment with an
OIDC credential. The manual workflow is
[`.github/workflows/seal.yml`](https://github.com/saagpatel/checkseal/blob/main/.github/workflows/seal.yml). It hands over every
authentic seal, also one that records a failed check, so read the results before
you publish it. Before it signs publicly, it makes the same seal with a throwaway
key and stops if that one does not verify. For enforced checks, `proof_root` is the
folder that the proof paths in the store are relative to. Use `.` when they start at
the repository root, as in the bundled example. The seal gets the name that is stored with
the results; a different `name` stops the run. For a skill or an MCP server, give it the `media_type`
that `checkseal seal-skillscan` recorded in the store. If the check after signing fails
or cannot run, the job fails and the seal comes as `checkseal-t2-seal-unverified`. Do
not publish that one before `checkseal verify-keyless` accepts it. If only the upload
failed, the checked seal comes as `checkseal-t2-seal-second-upload`.

## What the words mean

- **enforced**: the check blocks. It needs a proof, a HarnessBench report that measured this very config.
- **advisory**: the check warns, and nothing is blocked.
- **observed**: the result was only written down.
- **Grade A**: anyone can run the check again. An enforced one is confirmed with `--reexec`.
- **Grade B**: a fixed record, such as a log, known by its digest.
- **Grade C**: a person's word. It needs the authority `operator` and cannot back an enforced check.
- **T1**: signed with your own Ed25519 key, offline.
- **T2**: signed through Sigstore, tied to an identity and written to a public log. Public seals need it.

## Verification

For a T2 seal, say who must have signed it:

```bash
checkseal verify-keyless seal.sigstore.json --subject ./artifact \
  --identity https://github.com/OWNER/REPO/.github/workflows/seal.yml@refs/heads/main \
  --issuer https://token.actions.githubusercontent.com
```

The CLI checks the live subject digest, signature, requested freshness, Grade A
re-execution, and HarnessBench proof resolution when an explicit proof root or
resolver is supplied. Proof and re-execution work runs only after authentication
and subject binding succeed. The browser verifier at
[`examples/receipts.html`](https://github.com/saagpatel/checkseal/blob/main/examples/receipts.html) checks a smaller subset: the
subject digest, Statement/predicate coupling, Ed25519 signature, and trust floor.
It says when not every check in a genuine seal passed or can be trusted. It does not verify
Rekor inclusion, re-execution, or HarnessBench proofs.

## Profiles

The N1 profile applies to every seal. The agent-tooling profile constrains
receipts for skills and MCP servers; see
[`docs/profile-agent-tooling.md`](https://github.com/saagpatel/checkseal/blob/main/docs/profile-agent-tooling.md). The
[Article 12 mapping](https://github.com/saagpatel/checkseal/blob/main/docs/article-12-mapping.md) is a schema note, not legal
advice.

## Development verification

Use the versions pinned by `.python-version` and `.node-version`. Run
`make check` from the repository root for dependency sync, lint, format, strict
typing, Python and Node tests, and a wheel install smoke check. The keyless API
tests do not contact Sigstore; live T2 behavior requires OIDC and trust
infrastructure.

## Status

### Stack

Python 3.12+, Node.js 26, uv, Ruff, mypy, pytest, Node's built-in test
runner, and wheel packaging.

### Known risks

- Evidence digests are producer assertions; verification does not recompute them.
- Windows is not tested. The code has parts of its own for it, such as another way to
  lock files, but they only ran against stand-ins on other systems.
- Reading and writing a JSONL store lock the file where the disk allows it (some network
  disks do not). Without a lock, or when a program is killed while it writes, an
  incomplete line can stay. The next use names it; nothing repairs it. On a disk without
  locks, let only one program write to a store at a time.
- checkseal follows the links in the path of an output once, when it checks it, and then writes to that
  place, also if a link is turned while it runs. After waiting for another run it looks whether the
  output folder is still the same. It does not protect against another program that can write to the
  same folders and renames or replaces folders or files there while checkseal writes.
- Browser checks do not establish Rekor inclusion or live Sigstore behavior.
- Hosted receipt delivery and runtime receipts are outside this repository's
  current verification contract.

### Next steps

- Run `make check` after changes.
- Scope any hosted delivery or live T2 work separately.
