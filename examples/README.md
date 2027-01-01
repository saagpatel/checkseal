# Check every signed example with one command

```bash
git clone https://github.com/saagpatel/checkseal && cd checkseal
make verify-examples        # needs uv and the internet (Sigstore's trust root)
```

It asks for no key and no file from anyone. For each example it checks the
Sigstore signature, that the signer is this repository's own seal workflow on
`main`, and that the file is the one that was sealed. Then it tampers with a
copy (one letter in the receipt, one bit in the bundle, a wrong signer) and
expects each to be refused. Exit 0 means all of that held.

| Example | Signed by | Files in `examples/artifacts/` |
| --- | --- | --- |
| Harness config, enforced (with its HarnessBench report) | `seal-harness-config.yml` | `harness-config.sigstore.json`, the config manifest, the report |
| Public PDF skill scan | `seal-skillscan.yml` | `anthropic-skills-pdf.sigstore.json`, its subject manifest, `anthropic-skills-pdf.skillscan.v1.json` |
| Five judge receipts (OPERANT-J) | `seal-operant-j.yml` | `operant-j-*-refusal-probe.sigstore.json` and the matching `.vcr.jsonl` |

**The PDF skill scan row is not signed yet**, so `make verify-examples` fails on it until
`anthropic-skills-pdf.sigstore.json` is added. That failure is on purpose.

The judge receipts are real results, and four of the five record failed checks.
They are checked with `--authentic-only`: the signature and the file are proven,
not that the judge did well. The signer's name includes the branch, so seals
only count when made on `main`. The expected signer is written in
`verify_all.py`, not in the list. Compare it with the repository you cloned.
`examples/local-key/` holds older examples signed with a local key; they prove
the format, not the signer, and are not counted.

---

# Worked example: sealing the Field Manual

A CheckSeal over a **real artifact with real evidence**, end to end. The subject
is the operator's vendored *Operator Field Manual* source; the checks are its
actual publication rights-gate and provenance ledger, bound to the artifact's
exact bytes. Nothing here is fabricated.

## What the seal asserts

- **subject**: `field-manual` (sha256 `3f755a52…`, the vendored source).
- **review/rights-gate** (advisory, grade B): publication authorized — MIT,
  operator consent recorded, no revocation. Evidence = the digest of
  `field-manual-publication-rights.json` (schema `field-manual-publication-rights.v2`),
  whose own `artifact.sha256` equals this subject, so the record provably concerns
  this artifact.
- **review/provenance-ledger** (advisory, grade B): evidence = the
  `fable-provenance-rights-ledger` digest the rights record cites.

Both checks are **advisory** on purpose: they are human/review attestations, not
mechanically-enforced gates. So the seal claims no `enforced` verdict and needs
no HarnessBench proof — it renders `trust_floor: surfaced`, never a bare
"enforced". This is the honesty rule in practice: assert only what the evidence
supports.

## You cannot verify this one yourself

The sealed file is the author's private copy of the manual and is not in this
repo, so `checkseal verify` has no subject to check
`examples/local-key/field-manual.intoto.jsonl` against. Read it as a format
example. To check a seal with files you do have, run `make verify-examples`, or
use the local-key harness config command further down.

## Tiers

This demo is **T1** (local Ed25519 — the committed `.verify-key.pem` is the
matching public key). A *public* seal on saagarpatel.dev must be **T2** (Sigstore
keyless), produced by `.github/workflows/seal.yml` so the signature is
identity-bound with a Rekor transparency-log entry. Regenerate with
`examples/seal_field_manual.py`. It takes only the rights record named above, by its
digest, because it always seals a pass. Any other record stops it.

---

# Worked example: the first ENFORCED seal (harness config)

The Field Manual seal is advisory; this one is **enforced**, and it is the reason
the CONTRACT-DELTA mattered. The subject is a harness config (HarnessBench's
`semantic-clean-room` subject), and the single check asserts its
destructive-execution guard is mechanically **enforced** — backed by the actual
HarnessBench report that measured it.

## What makes the claim honest

The claim binds cryptographically, not by name. Three hashes are the same value:

- **subject digest** = sha256 of the config's canonical content manifest
  (`harnessbench-semantic-clean-room.config-manifest.json`, listing `settings.json`,
  `CLAUDE.md`, and `hooks/guard.py`).
- **check.config_ref** = the same `config_sha256`.
- the vendored HarnessBench report's **`config_sha256`** = the same value.

So the seal cannot cite a report of some *other* config: the verifier resolves the
`enforced_proof` only when `config_sha256 == check.config_ref` (see
`src/checkseal/hbresolve.py`). A producer who renames the check cannot borrow this
report. Before HarnessBench declared `config_sha256`, this seal could not resolve
at all and rendered "gate unproven (weak binding)".

The check is **Grade B** (the immutable report is the evidence) with a rerunnable
`config_ref`, which is exactly what invariant E1 requires to back an `enforced`
verdict without re-executing the guard at verify time. It renders
`trust_floor: surfaced` — enforced binding, immutable-artifact evidence — and the
proof line shows the resolution.

## Verify it yourself

The public check is the keyless seal (`harness-config.sigstore.json`), covered
above. The older local-key twin is checked like this:

```bash
checkseal verify examples/local-key/harness-config.intoto.jsonl \
  --subject examples/artifacts/harnessbench-semantic-clean-room.config-manifest.json \
  --pubkey examples/local-key/harness-config.verify-key.pem \
  --proof-root .
```

Run from the repo root: `--proof-root .` lets the verifier open the report at its
repo-relative `enforced_proof.uri`. Without it the enforced claim stays unproven.
`examples/seal_harness_config.py` can create a new demonstration seal with your
own local key; direct its store/seal outputs to a temporary directory and keep
the vendored receipt intact. With `--runner` you say where HarnessBench ran, not where
you sign. The vendored seal is older and says `ci`, although that run was made outside CI.
