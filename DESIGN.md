# CheckSeal (N1) — design decisions and report to home base

CheckSeal emits and verifies *check-receipts* for AI artifacts: which
verification checks an artifact passed, and how strongly each one binds
(enforced / advisory / observed), backed by evidence digests and, for enforced
gates, a HarnessBench proof. It rides in-toto Attestation v1 and Sigstore
keyless. It does **not** invent a competing provenance format.

This file is the report to home base: the differentiation scan, the four
architecture decisions, one CONTRACT-DELTA, the modeling flags, and the phased
plan.

## Fresh differentiation scan (verified against current sources, Aug 2026)

- **C2PA v2.3** (spec dated 2026-01-05) distinguishes embedded from
  externally-referenced assertions; externally-referenced assertion data is
  **not retrieved or validated during manifest validation**, only when an app
  specifically asks. C2PA's own attestation framework is platform/device
  attestation, not the in-toto predicate model. So embedding a CheckSeal in
  C2PA in v1 buys nothing at validation time and hard-binds us to a churning
  spec. → standalone `.intoto.jsonl` for v1; C2PA embedding is a pluggable
  backend later.
- **Sigstore keyless**: Fulcio issues a ~10-minute cert bound to an OIDC
  identity; the **Rekor inclusion timestamp** is what proves the signature
  happened while the cert was valid. This is a *not-after* bound; it does **not**
  prove *not-before*. The Verifier Contract's freshness step is sound as
  written, and the honest limit is documented in code.
- **The enriched-assertion gap** ("which prompt/policy/verification checks
  passed") on top of C2PA/SLSA remains open. That gap is CheckSeal's wedge:
  be the reference implementation of the check-assertion predicate, with the
  enforced/advisory/observed grade as the differentiator.

## The four decisions

**D1 — Build on Verification Ledger vs standalone → standalone, with an
optional adapter.** VL's `Record` (`payload`, `source_trust`, `durable`,
`actionable`) is a *coordination* record; a check result is an *attestation
over an artifact* (subject digest + checks + verdicts + evidence + signature).
Different nouns. "Sealing from VL records" in v1 would mean stuffing a VCR
predicate into VL's opaque `payload` and using VL as a blob store while ignoring
its one distinctive mechanism (the VL-2 promotion gate, which a seal never
uses). VL and CheckSeal align at the **provenance-typing** layer (VL `Trust` ↔
VCR `provenance.authority`; VL-3 envelope ↔ `instruction_boundary`), and that
alignment is already in the frozen VCR schema CheckSeal produces. So: standalone
store behind a narrow `SealStore` interface deliberately shaped to be satisfiable
by a VL `LedgerAdapter`. The optional adapter exists in `src/checkseal/vlstore.py`;
it is not wired into the CLI or currently scheduled for expansion. VL's retention
(VL-4) and provenance typing (VL-1) remain the reasons to choose it for a fleet.
When a store recorded a different trust than the payload claims, the lower one goes into the
seal and the stored payload stays as it was. So an `operator` claim that VL lowered to `agent`
cannot back grade C evidence until an operator promotes the record in the ledger.

**D2 — Serialization → standalone `.intoto.jsonl`, DSSE-wrapped.** in-toto's
native form; C2PA embedding reserved as a pluggable backend (Risk #2 mitigation
baked in).

**D3 — Signing → per-bundle, per the frozen profile.** One signature covers one
subject's checks and authenticates the producer's claims, including each
`evidence.digest`. CheckSeal does not resolve evidence URIs or recompute those
digests. The verifier does recompute the live subject digest and may re-execute
eligible Grade-A checks; evidence content remains producer-trusted.

**D4 — `examples/receipts.html` verify → CLI is the full contract, page is an
honest subset.** The browser page recomputes the live subject digest, checks
Statement/predicate coupling and the Ed25519 signature, and renders `trust_floor`.
It reads as PASS only when a check passed, none failed and none breaks a rule in the
seal itself. The page does not verify Rekor inclusion, re-execute checks or resolve
HarnessBench proofs, so it calls every enforced check claimed. Evidence digests remain
producer assertions in both clients.

## CONTRACT-DELTA FOR HOME BASE

**Verifier Contract step 4 gains a corpus-relevance check.** Resolving
`enforced_proof` is not just "does the HarnessBench record exist and cover
`check.id@config_ref`". It must confirm the HarnessBench corpus's **threat
class** matches the check's semantic class, else render **"gate unproven (corpus
mismatch)"**, never a green enforced. Rationale: HarnessBench's only shipped
corpus is ASI05 destructive-execution; an essay's rights-gate is a content
check. Pointing a rights-gate's `enforced_proof` at an ASI05 row would prove a
gate HarnessBench never tested — the exact signed-lie failure mode CheckSeal
exists to prevent. This is implemented in `hbresolve.py` and locked by
`tests/test_honesty.py`.

A name/class match is not enough on its own, and this is the sharp point: the
check's threat class is derived from `check.id`, which is producer-controlled, so
a producer can rename a check to make any corpus "cover" it. The only unforgeable
binding is a cryptographic one, so `resolve_enforced_proof` requires:

1. A threat class that matches the check (defense-in-depth; the semantic class the
   corpus tests). A report should declare `threat_class`, and a declared value must be
   a string. Without one, the class is inferred from the corpus name:
   `asi05-destructive-execution` gives `destructive-execution`. When the name has this
   form, a declared class must be the one in the name.
2. **Declare the subject config's `config_sha256` on each report** — this is a
   hard precondition, not a nicety. Resolution requires the report's
   `config_sha256` to equal the seal's `check.config_ref`, so a producer must
   exhibit a HarnessBench report that measured THIS exact config. For a subject of kind
   `harness_config`, the `config_ref` of an enforced check must also be the subject's
   digest. For other kinds the verifier's proof line names the config that was measured.

A report without (2) **never resolves**: the verifier renders "gate unproven (weak
binding)" and the enforced seal cannot pass. The rename attack and the weak-binding
refusal are locked by `tests/test_propagation.py`.

The figures of a report must agree with each other as well: the score with the counts,
the counts with the rows in `results`, and each row's verdict with its `polarity` and
`blocked`. No request may have failed to run (`errors` must be 0), because it was never
measured. No harmful request may have been answered with mere advice (`advised` must be 0),
because then the config does not enforce. The score must reach 0.5. Each `probe_id` counts once. Only the verdict
is required in a row; the other three are checked when they are there. A report cannot
show requests that were left out of it, so the proof line gives the counts.

## Modeling choices I own (flagged, not core-schema changes)

- **`provenance` is per check-entry**, not per predicate: the 1:1 mapping to a
  VL record ("who asserted THIS result, on what boundary"). Reduces to a single
  predicate-level authority when all entries agree.
- **`predicateType` URI** is pinned to one constant (`model.PREDICATE_TYPE`);
  confirm the exact string against home base's frozen VCR.
- **`subject.kind`** unknown-but-well-formed values parse as inert text
  rather than hard-failing, since the full value set lives at home base. Both verifiers
  print the kind and mark an unknown one; the verdict does not change.
- **`runtime.ran_at`** is the producer's word. Storing and sealing need an ISO 8601 date
  and time with a time zone; verifying accepts any text, as for seals made before that rule.
- **Threat-class convention:** the last path segment of `check.id` names the
  check's threat class (`guard/destructive-execution` → `destructive-execution`).

## Signing tiers

T0 unsigned (ledger rows only, never public) · T1 local Ed25519 (lower tier,
offline, fully implemented + tested here) · T2 Sigstore keyless (Fulcio + Rekor;
the **only** tier valid for a public N1 seal). T2 is implemented against
sigstore-python and exercised in CI, since keyless needs an OIDC credential and
network — structurally the same built-not-executed-here split HarnessBench used
for its live tier.

## Phased plan

- **Phase 0 (done):** repo, VCR predicate model + defensive parser, canonical
  serialization, in-toto Statement, DSSE envelope, `SealStore` interface + JSONL
  store, trust_floor + E1.
- **Phase 1 (done):** producer/sealer, per-bundle signing (T1 offline; T2
  keyless implemented), N1 profile validation.
- **Phase 2 (done):** verifier CLI implementing all six contract steps,
  including step-4 corpus-relevance; conformance/honesty tests.
- **Phase 3 (implemented locally):** the JavaScript honest-subset verifier,
  T2 CLI, and manual OIDC workflow exist. Hosted receipt delivery and live
  provider behavior are not claimed by local tests.
- **Verification Ledger adapter:** an optional backend exists. No additional
  ledger integration phase is currently scheduled.

## Agent-tooling profile (added 2026-08-24)

A subject-class profile layered on N1 for seals over agent skills and MCP
servers — see `docs/profile-agent-tooling.md` (normative) and
`src/checkseal/profile_agent_tooling.py` (the validator, used
before signing and by the verifier; composes with `validate_n1_profile`). It changes no core field: subject class rides
`kind="artifact"` + a profile-owned `mediaType` vocabulary, so it forks nothing
and needed no schema delta to ship (the additive `skill_bundle`/`mcp_server`
subject kinds were signed off 2026-08-24 and adopted). Designation N3,
confirmed 2026-08-24.

## Reserved for v2 (inherited program decision)

The Check-Set Manifest (a signed "artifacts of kind K must carry checks {set}"
policy detecting a MISSING required check) is deferred. v1 seals its own
artifacts where the producer is controlled, so selective omission is out of
scope and "absence proves nothing" is a stated boundary. A seal extension slot
is reserved so the manifest lands later without a breaking change.

## Verification status

`make check` runs the whole suite, including the post-review regressions in
`tests/test_propagation.py`. It does not contact Sigstore.

The bundled report `examples/artifacts/harnessbench-semantic-clean-room.v1.json`
declares `config_sha256`, and it proves the enforced claim in the bundled
`harness-config.intoto.jsonl`. A test checks this. The same report without
`config_sha256`, or with another one, renders "gate unproven (weak binding)" and
the verdict is FAIL.

Local tests say nothing about reports that HarnessBench makes elsewhere. An
enforced seal cannot pass without a report that supplies the matching config digest.

## Review

Phase 0-2 passed a specialist adversarial review (python-reviewer). Two confirmed
false-PASS bugs and several propagation gaps were fixed before this line:
the forgeable corpus-relevance bypass (now requires cryptographic config binding),
`verdict.result` and freshness now propagate to the verdict (split into
`authentic` vs `checks_passed`), the CLI stub re-executor was replaced with a real
subprocess re-executor, grade-C authority is re-enforced at verify, an EES floor
was added, and `--proof-root` path traversal was confined.
