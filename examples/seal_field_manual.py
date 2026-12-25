"""Produce a real, honest CheckSeal for the operator's Field Manual.

This is a worked example on a REAL artifact with REAL evidence: the vendored
Field Manual source, its publication-rights record (a rights-gate verdict bound
to the artifact's exact sha256), and the upstream provenance ledger the record
cites. Both checks are ADVISORY (they are human/review attestations, not
mechanically-enforced gates), so no enforced_proof is claimed and nothing is
over-stated. Paths are arguments, so no local paths are baked into the repo.

    python examples/seal_field_manual.py \
        --subject <field-manual.md> --name field-manual \
        --rights <field-manual-publication-rights.json> \
        --key <t1-key.pem> --store /tmp/fm.jsonl --out field-manual.intoto.jsonl

The script says "pass", so it takes only the record that it was written for, named by its
digest in REVIEWED_RIGHTS_SHA256. Any other record, such as a later one that denies or
revokes publication, stops it. Read a new record yourself before you change that digest.

The rights record supplies the provenance-ledger digest (its upstream_evidence
.ledger_sha256), so the provenance check's evidence is the operator's own ledger.
"""

from __future__ import annotations

import argparse
import json

from checkseal.digest import sha256_file, sha256_hex
from checkseal.files import check_outputs
from checkseal.model import (
    Authority,
    Check,
    CheckEntry,
    CheckKind,
    Enforced,
    Evidence,
    EvidenceKind,
    Provenance,
    Result,
    Runner,
    Runtime,
    Subject,
    SubjectKind,
    one_line,
)
from checkseal.seal import sign_local
from checkseal.sign.local import load_private_signer
from checkseal.store import CheckResult, JsonlSealStore

# The record behind examples/artifacts/field-manual.intoto.jsonl.
REVIEWED_RIGHTS_SHA256 = "15831be752812348006b304bb986278756107ad7400299d7d1c35aa13526b454"


def build(subject_path: str, name: str, rights_path: str, as_of: str) -> Subject:
    return Subject(kind=SubjectKind.ARTIFACT.value, digest=sha256_file(subject_path), name=name)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--subject", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--rights", required=True, help="field-manual-publication-rights.json")
    ap.add_argument("--key", required=True)
    ap.add_argument("--store", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    check_outputs(
        {"--store": args.store, "--out": args.out},
        {"--subject": args.subject, "--rights": args.rights, "--key": args.key},
    )

    signer = load_private_signer(args.key)  # before anything is stored

    # Read once, so the evidence digest belongs to the record that was checked.
    with open(args.rights, "rb") as fh:
        rights_raw = fh.read()
    rights_digest = sha256_hex(rights_raw)
    if rights_digest != REVIEWED_RIGHTS_SHA256:
        raise SystemExit(
            f"this is not the rights record that was reviewed ({REVIEWED_RIGHTS_SHA256[:12]}...) but "
            f"{rights_digest[:12]}... - refusing to seal a pass that nobody checked"
        )
    rights = json.loads(rights_raw)
    as_of = str(rights.get("as_of", "2026-08-05"))
    ledger_sha = rights["upstream_evidence"]["ledger_sha256"]
    # Sanity: the rights record must actually be about this artifact.
    subject_digest = sha256_file(args.subject)
    if rights["artifact"]["sha256"] != subject_digest:
        raise SystemExit(
            f"rights record is about {rights['artifact']['sha256'][:12]}..., "
            f"but subject is {subject_digest[:12]}... - refusing to seal a mismatched claim"
        )

    subject = Subject(kind=SubjectKind.ARTIFACT.value, digest=subject_digest, name=args.name)

    rights_gate = CheckEntry(
        check=Check(id="review/rights-gate", kind=CheckKind.HUMAN, version="v2"),
        verdict=Verdict_pass(),  # what the reviewed record says; any other one stopped above
        evidence=Evidence(kind=EvidenceKind.LOG_DIGEST, grade=Grade_B(), digest=rights_digest),
        runtime=Runtime(ran_at=as_of + "T00:00:00Z", runner=Runner.HUMAN),
        provenance=Provenance(authority=Authority.OPERATOR),
    )
    provenance = CheckEntry(
        check=Check(id="review/provenance-ledger", kind=CheckKind.HUMAN, version="v1"),
        verdict=Verdict_pass(),
        evidence=Evidence(kind=EvidenceKind.LOG_DIGEST, grade=Grade_B(), digest=ledger_sha),
        runtime=Runtime(ran_at=as_of + "T00:00:00Z", runner=Runner.HUMAN),
        provenance=Provenance(authority=Authority.OPERATOR),
    )

    store = JsonlSealStore(args.store)
    store.append(CheckResult(subject, rights_gate))
    store.append(CheckResult(subject, provenance))

    from checkseal.seal import assemble

    predicate = assemble(store, subject)
    seal = sign_local(predicate, signer, public=False)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(seal.to_intoto_jsonl() + "\n")
    print(f"sealed {len(predicate.checks)} real checks for {one_line(name_of(subject))} -> {args.out}")
    print(f"subject sha256 {subject_digest[:16]}...  rights digest {rights_digest[:16]}...")


def name_of(s: Subject) -> str:
    return s.name


def Verdict_pass():
    from checkseal.model import Verdict

    return Verdict(result=Result.PASS, enforced=Enforced.ADVISORY)


def Grade_B():
    from checkseal.model import Grade

    return Grade.B


if __name__ == "__main__":
    main()
