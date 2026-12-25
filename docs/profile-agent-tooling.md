# Agent-Tooling Profile v0.1 (N3)

**Designation N3, confirmed by the operator 2026-08-24.** Third numbered instrument profile of
the Verification Chain program, alongside N1 (CheckSeal seals) and N2 (HarnessBench dataset
rows).

**Consumes** the VCR v0.2 predicate exactly as CheckSeal produces it (`src/checkseal/model.py`).
This profile constrains which **values** an agent-tooling seal may carry; it changes **no core
field** — no name, no type, no enum value. An agent-tooling seal is an N1 sealed assertion and
must additionally satisfy the N1 profile (`src/checkseal/profile.py`); the validator here
(`src/checkseal/profile_agent_tooling.py`) composes both. It runs before signing
and again in the verifier; see [When the rules apply](#when-the-rules-apply).

## What this profile is for

A skill or MCP server cannot be certified *safe* — absence of malice is unprovable, a standing
VCR boundary. What can be attested: **these checks ran against these exact bytes, at this time,
with this verdict, and here is the signed evidence.** The receipt model turns the known evasion
channel (artifacts that fetch and execute content at runtime, so the reviewed artifact is not the
artifact that runs) into the strongest argument for byte-pinned evidence.

Positioning against adjacent mechanisms: `mcpb sign` and registry signatures prove **who
published** an artifact; this profile's receipts attest **which checks ran against these exact
bytes**. Identity signing and check receipts are complementary layers, not competitors.

## Subject identity (the registry-poisoning defense)

Registries accept planted entries; names are therefore untrusted. **Identity is bytes.**

| Form | Subject artifact | `digest.sha256` | `mediaType` |
|---|---|---|---|
| Skill directory (`SKILL.md` convention) | canonical content manifest | sha256(manifest bytes) | `application/vnd.checkseal.bundle-manifest+json` |
| Agent Plugin directory (`plugin.json`, Agent Plugins 1.0) | canonical content manifest | sha256(manifest bytes) | `application/vnd.checkseal.bundle-manifest+json` |
| MCP Bundle (`.mcpb` zip) | the zip bytes as distributed | sha256(zip bytes) | `application/vnd.mcpb+zip` |
| Registry package (npm / PyPI artifact) | the published artifact bytes | sha256(artifact bytes) | the artifact's own media type |

Rules:

- `subject.kind` is `"skill_bundle"` for directory- or archive-shaped skills and plugins, and
  `"mcp_server"` for MCP server distributions — first-class kinds added to the core schema by an
  additive delta **signed off 2026-08-24** (same predicateType; every prior record stays valid).
  `"artifact"` remains accepted for records minted before the delta.
- `subject.mediaType` is **mandatory**: it says which bytes the digest covers. With the manifest
  media type those are the bytes of the canonical manifest file. With any other media type they are
  the raw bytes of the artifact itself. The verifier hashes the file it is given in both cases. It
  never builds a manifest, so [compare an installed folder](#comparing-an-installed-folder) in two steps.
- `subject.name` (`skill/<slug>@<ref>`, `mcp-server/<name>@<version>`) is inert display metadata,
  **never identity**. A subject without a digest is structurally invalid in the base model.

### Canonical content manifest

For directory-shaped bundles, the subject artifact is a JSON object mapping each posix relative
path to the sha256 of that file's bytes, serialized with the library's canonical encoding
(sorted keys, compact separators, UTF-8, no ASCII escaping) — `checkseal.bundle.canonical_manifest`.

Excluded from identity: `.DS_Store` and anything under `.git/`. **Their content is not covered**: it
can change, and can hold text or code, without changing the digest. Every other file is covered,
including a bare `.pyc`, which is importable behavior. This deliberately differs from HarnessBench's harness-config manifest (which excludes READMEs,
because docs do not change a guard's behavior): every file in a skill bundle is model-readable
behavior — a README is prompt-injectable content — so **docs are identity**.

**A `__pycache__` folder with anything in it is refused**, wherever it is in the bundle. Python can run
the compiled files there without comparing them with the source, and they differ from machine to
machine. Delete the folder and scan again; Python makes a new one when it needs it. An empty one is
ignored.

Fail-closed rules: an empty directory has no identity and is refused. **Symlinks are refused** —
a symlinked directory hides reachable content from the manifest, and a link out of the tree
makes the digest depend on out-of-tree state; a bundle that needs a link must ship real files.
Manifest paths are **NFC-normalized**, so the digest does not depend on the producer's
filesystem normalization (APFS vs HFS+/archive round-trips); two files whose paths normalize to
the same key are refused as an ambiguous identity. **What cannot be read is refused**: a file or
directory that cannot be opened, and anything that is neither a file nor a directory, such as a
named pipe. **A change that shows is refused**: the folder is listed again at the end, and a file that
was added, removed, replaced or written to meanwhile stops the manifest. Only size, modification time
and file number are compared, so this is no protection against someone who can write to the folder and
hides it. Only what is excluded may be unreadable, and only a real directory named `.git` is excluded;
a file with that name is covered and a symlink is refused.

The manifest JSON is itself the publishable evidence artifact: per-file inspectable, and anyone who
has the folder can build it again with `checkseal.bundle.canonical_manifest`.

## Check vocabulary

Review-time scan checks: `check.kind = "review"`, ids in the `scan/` namespace, chosen to map
onto scanner detector families (MCPAudit is the reference emitter, arriving in Phase 2):

| `check.id` | Attests presence/absence-of-findings for |
|---|---|
| `scan/injection-patterns` | prompt-injection patterns in model-readable text |
| `scan/obfuscated-egress` | obfuscated network egress in code or config |
| `scan/dynamic-fetch-presence` | runtime fetch-and-execute constructs |
| `scan/permission-surface` | declared/derived permission and capability surface |
| `scan/provenance-integrity` | artifact-vs-registry integrity (published hash match) |

- `check.version` = the scanner version that ran.
- `check.config_ref` = sha256 of the scan-configuration manifest, **mandatory** — it pins which
  ruleset produced the verdict. A verdict from an unpinned ruleset is not reproducible.
- `runtime.ran_at` = when the scan ran: an ISO 8601 date and time with a time zone, checked when
  storing and sealing. It is the producer's word; the verifier prints it but cannot check it.
- The **`runtime/` namespace is reserved** for runtime-behavior receipts (sandboxed observation
  with fetched payloads pinned by digest). Profile v0.1 **rejects** any `runtime/` check so
  half-specified runtime claims cannot ship; the namespace unlocks when the runtime receipt is
  specified (profile v0.2, program Phase 3).
- Any id outside `scan/` is rejected in v0.1. Human editorial review of a skill is a fine thing
  to seal — as a plain N1 seal, outside this profile.

## Verdict rules

- `verdict.enforced` ∈ {`observed`, `advisory`}; **`enforced` is forbidden.** No HarnessBench
  corpus covers scan-gate threat classes, so an `enforced_proof` could never resolve
  (the resolver renders "gate unproven (corpus mismatch)"); the profile refuses the over-claim
  itself, before signing and when verifying. If a future HarnessBench corpus
  measures sandboxed skill-execution configs, that is the upgrade path, and it arrives as a
  profile revision, not a producer's decision.
- Scan verdicts SHOULD be `observed` (the scan observed properties of the bytes); `advisory` is
  for checks whose verdict a human review chain acts on. Nothing defaults this for you — the
  emitter states it.
- `verdict.result` ∈ {`pass`, `fail`, `error`} — a whitelist. **`skip` and `n/a` are forbidden**:
  a check that was not attempted must be **absent**, and absence is not claimable (see boundary
  below). `over_blocked` is ground-truth-relative and belongs to the N2 profile only. A scanner
  failure is `result: "error"`, and an error can never render as clean: the verifier counts
  `error` against `checks_passed`.

## Evidence rules

- `evidence.digest` mandatory; inline evidence forbidden (base-model rule, restated).
- `evidence.grade` ∈ {A, B}: **A** when the scan is deterministically re-executable (pinned
  scanner version + `config_ref` + subject digest), **B** when the evidence is an immutable scan
  report identified by digest. A `log-digest` evidence kind may carry grade A when the scan
  meets that re-executability bar; when in doubt, emit B — the honest default for a report you
  cannot promise to reproduce. **Grade C (human attestation) is forbidden** for `scan/` checks —
  a human cannot attest a scanner's verdict. Evidence of kind `reviewer-id` is human attestation
  and must have grade C, so no `scan/` check may use it.

## Honesty boundaries (inherited, applied)

- A receipt asserts **presence with evidence, never absence**. The verifier never says "safe";
  it says which checks ran, their verdicts, and the trust floor.
- Consumers display `trust_floor = min(binding_rank, grade_rank)`, never a bare enforcement
  word. An `observed` scan check floors at "telemetry only" — deliberately modest.
- **Freshness is first-class.** Public seals are T2 (Sigstore keyless); a requested freshness
  bound that cannot be evaluated fails closed. A skill that updates has new bytes, a new digest,
  and therefore **no inherited receipt**. That is the feature: it is what makes a registry-level
  "verified" badge — which survives the artifact changing underneath it — dishonest by
  comparison.
- **v0.1 boundary, stated:** this profile cannot express "every required check was present"
  (missing-check detection is the Check-Set Manifest, deferred to VCR v2 with an extension point
  reserved). A consumer that needs a required-check policy must impose it consumer-side.

## Worked example: skill-directory subject

The committed fixture `tests/fixtures/agent-tooling/skill-demo/` has this canonical manifest:

```json
{"SKILL.md":"7cddfb3d1b6dd44ec694e9804a63a1af7ea45decd9b2eb06716aca57a948f817","scripts/summarize.py":"78e5a4b956596ec23648f3283c28b49021ec99a3b5f3be56b5e4f3b88011d666"}
```

whose sha256 — the subject digest — is:

```
c3b66f7c14f62ec11e66b301c931726554c7bfc2ab6311cc6e5b76d680818469
```

(`test_spec_example_digest_is_reproducible` keeps this value in lock-step with the fixture.)
A well-formed record over it:

```json
{
  "vcr_version": "0.2",
  "subject": {
    "kind": "skill_bundle",
    "digest": {"sha256": "c3b66f7c14f62ec11e66b301c931726554c7bfc2ab6311cc6e5b76d680818469"},
    "name": "skill/demo-summarizer@fixture",
    "mediaType": "application/vnd.checkseal.bundle-manifest+json"
  },
  "checks": [{
    "check": {
      "id": "scan/injection-patterns",
      "kind": "review",
      "version": "1",
      "config_ref": {"sha256": "<sha256 of the scan-configuration manifest>"}
    },
    "verdict": {"result": "pass", "enforced": "observed"},
    "evidence": {"kind": "log-digest", "grade": "B", "digest": {"sha256": "<sha256 of the scan report>"}},
    "runtime": {"ran_at": "2026-08-24T00:00:00Z", "runner": "ci"},
    "provenance": {"authority": "operator", "instruction_boundary": {"kind": "stored_data_not_instructions"}}
  }]
}
```

## Worked example: `.mcpb` subject

For an archive-shaped distribution the subject is the bytes as distributed — no manifest step:

```json
{
  "kind": "mcp_server",
  "digest": {"sha256": "<sha256 of the .mcpb zip bytes>"},
  "name": "mcp-server/demo-server@1.0.0",
  "mediaType": "application/vnd.mcpb+zip"
}
```

`test_mcpb_archive_subject_verifies` builds and verifies exactly this shape.

## Conformance

The profile's conformance cases are `tests/test_profile_agent_tooling.py`: well-formed seals
verify; a forged subject digest fails `authentic`; drifted bytes break the receipt; a missing
live subject fails closed; `enforced`, `skip`/`n/a`/`over_blocked`, grade C, missing
`config_ref`, and the `runtime/` namespace are unmintable (including when spelled as plain
strings rather than enums); a scanner `error` seals honestly and never renders clean; a stale T2
seal fails closed; the canonical manifest is deterministic, refuses symlinks, normalizes
unicode paths, refuses compiled Python folders, and excludes only `.DS_Store` and `.git/`.

### When the rules apply

The rules run twice: in the sealer before signing, and in the verifier on every seal, whoever made
it. "Unmintable" above means through this library; a seal made elsewhere can still break a rule,
and then the verifier refuses it.

Sealer and verifier select this profile from the subject alone. It applies when either is true:

- `subject.kind` is `skill_bundle` or `mcp_server`, with any media type or none;
- `subject.mediaType` is `application/vnd.checkseal.bundle-manifest+json` or
  `application/vnd.mcpb+zip`, with any kind.

Another spelling of these, such as upper case, extra spaces or a `; charset=utf-8`, selects the profile
too and is then refused. A selected subject needs a plain `type/subtype` without parameters.

Any other subject gets only the base-model and N1 rules. That includes a registry package sealed
as kind `artifact` with its own media type, so use the first-class kinds for new seals.

For a selected seal the verifier applies every rule in this document that can be read from the seal:
an allowed subject kind and a media type; ids in `scan/` and none in `runtime/`; `check.kind`
`review`; a `config_ref`; no `enforced`; result `pass`, `fail` or `error`; evidence grade A or B;
and the N1 rules. One broken rule makes **every** check of the seal untrusted, so the seal is not
authentic and `--authentic-only` fails too. Re-execution and proof lookup are then skipped.

The browser verifier (`js/checkseal_verify.mjs`) does not apply this profile and says so in its report.

### Comparing an installed folder

`checkseal verify` hashes the one file given with `--subject` and compares that with the digest in the
seal. It does not open a manifest, does not look for the files listed in it, and stops with an error
when `--subject` is a folder. So a PASS with a manifest that came with the seal says nothing about
the folder on your disk.

To check your folder, build its manifest yourself and verify against that file. Write the manifest
outside the folder. The shell creates the file first, so inside the folder it would be listed in its
own manifest, and the verdict would be FAIL. From the folder that contains `skill`:

```bash
python -I -c 'import sys; sys.tracebacklimit = 0; from checkseal.bundle import canonical_manifest as m; sys.stdout.buffer.write(m(sys.argv[1])[0])' ./skill > installed.json &&
checkseal verify skill.intoto.jsonl --subject installed.json --pubkey pub.pem
```

From inside the skill folder, with the seal and the key next to that folder:

```bash
python -I -c 'import sys; sys.tracebacklimit = 0; from checkseal.bundle import canonical_manifest as m; sys.stdout.buffer.write(m(sys.argv[1])[0])' . > ../installed.json &&
checkseal verify ../skill.intoto.jsonl --subject ../installed.json --pubkey ../pub.pem
```

Keep the `-I`. Without it Python looks for `checkseal` in the current folder first, so a skill could
bring its own `checkseal` package, run its code and report the manifest you hoped for. Running
CheckSeal as a module (`-m checkseal`) needs it as well. `-I` also ignores packages installed with
`pip install --user`, so use the `python` of the environment that holds CheckSeal.

If the folder cannot get a manifest, for example because it holds a link or a `__pycache__` folder
with files, the command says why and nothing is compared. A skill that you have already
used often has `__pycache__` folders: delete them first.

If a file was changed, added, removed or renamed, the manifest is different and the verdict is FAIL.
To see which file, compare `installed.json` with the manifest that came with the seal. What the
manifest leaves out is not compared: `.DS_Store`, everything in `.git/`, empty folders and file
permissions.
