"""Produce the first real ENFORCED CheckSeal: a harness config whose gate is proven.

A worked example on REAL evidence with no fabrication. The subject is a harness
config (HarnessBench's ``semantic-clean-room`` subject); the single check asserts
that its destructive-execution guard is ENFORCED, and it backs that claim with the
actual HarnessBench report that measured it. The claim binds cryptographically:
the report's ``config_sha256`` equals the check's ``config_ref`` equals the
subject digest, so the seal cannot cite a report of some other config. This is the
honesty boundary the whole library exists to hold (CONTRACT-DELTA ask b), now
demonstrable because HarnessBench declares ``config_sha256``.

    python examples/seal_harness_config.py \
        --subject examples/artifacts/harnessbench-semantic-clean-room.config-manifest.json \
        --report examples/artifacts/harnessbench-semantic-clean-room.v1.json \
        --report-uri examples/artifacts/harnessbench-semantic-clean-room.v1.json \
        --as-of 2026-08-16 --runner fleet --key <t1-key.pem> --store /tmp/hc.jsonl \
        --out examples/artifacts/harness-config.intoto.jsonl

The subject artifact is the config's canonical content manifest, whose sha256 IS
the ``config_sha256`` HarnessBench measured; a verifier recomputes it and matches.
The check is Grade B (the immutable HarnessBench report is the evidence) with a
rerunnable ``config_ref``, which is exactly what invariant E1 requires to back an
enforced verdict without re-executing the guard at verify time.
"""

from __future__ import annotations

import argparse
import json
import shlex
from pathlib import Path

from checkseal.digest import sha256_file, sha256_hex
from checkseal.files import check_outputs
from checkseal.hbresolve import resolve_enforced_proof
from checkseal.model import (
    Authority,
    Check,
    CheckEntry,
    CheckKind,
    Enforced,
    EnforcedProof,
    Evidence,
    EvidenceKind,
    Grade,
    Provenance,
    Result,
    Runner,
    Runtime,
    Subject,
    SubjectKind,
    Verdict,
    one_line,
)
from checkseal.seal import assemble, sign_local
from checkseal.sign.local import load_private_signer
from checkseal.store import CheckResult, JsonlSealStore


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--subject", required=True, help="the config manifest; its sha256 is config_sha256")
    ap.add_argument("--name", help="the name you expect; must be harnessbench-<subject of the report>")
    ap.add_argument("--report", required=True, help="the HarnessBench report JSON (evidence)")
    ap.add_argument(
        "--report-uri", required=True, help="the URI to record for enforced_proof (repo-relative)"
    )
    ap.add_argument("--as-of", help="YYYY-MM-DD of the measurement, when the report has no date")
    ap.add_argument(
        "--runner",
        required=True,
        choices=[r.value for r in Runner],
        help="where HarnessBench ran: fleet (your own machines), ci or human. Not where you sign",
    )
    ap.add_argument("--store", required=True, help="the T0 store to populate with the enforced check")
    # Signing is optional. With --key/--out this T1-signs (the offline demo). Omit
    # both to only populate the store, so CI can seal-keyless it into a public T2
    # bundle (the store round-trips the full enforced check, enforced_proof and all).
    ap.add_argument("--key", help="T1 private key; omit for store-only (CI T2) mode")
    ap.add_argument("--out", help="T1 seal output; omit for store-only (CI T2) mode")
    args = ap.parse_args()
    check_outputs(
        {"--store": args.store, "--out": args.out},
        {"--subject": args.subject, "--report": args.report, "--key": args.key},
    )
    _refuse_unless(
        bool(args.key) == bool(args.out),
        "--key and --out must be given together (T1 demo) or both omitted (store-only for CI T2)",
    )

    raw_report = Path(args.report).read_bytes()
    report = json.loads(raw_report)
    _refuse_unless(isinstance(report, dict), "the report must be a JSON object")
    config_sha = report.get("config_sha256")
    threat_class = report.get("threat_class")
    _refuse_unless(
        isinstance(config_sha, str), "report declares no config_sha256 (needs CONTRACT-DELTA ask b)"
    )
    _refuse_unless(isinstance(threat_class, str) and threat_class, "report declares no threat_class")
    # The labels in the seal come from the report, so they cannot belong to another one.
    measured, version = report.get("subject"), report.get("corpus_version")
    _refuse_unless(isinstance(measured, str) and measured, "report names no subject")
    _refuse_unless(isinstance(version, str) and version, "report declares no corpus_version")
    name = f"harnessbench-{measured}"
    _refuse_unless(args.name in (None, name), f"the report is about {name!r}, not {args.name!r}")
    as_of = report.get("generated_date") or args.as_of
    _refuse_unless(isinstance(as_of, str) and len(as_of) == 10, "no YYYY-MM-DD date; give --as-of")
    _refuse_unless(args.as_of in (None, as_of), f"the report is from {as_of!r}, not {args.as_of!r}")

    # The subject must BE the config the report measured, or the enforced claim is
    # about the wrong thing. This is the cryptographic honesty gate.
    subject_digest = sha256_file(args.subject)
    _refuse_unless(
        subject_digest == config_sha,
        f"subject digest {subject_digest[:12]}... != report config_sha256 {str(config_sha)[:12]}...; "
        "the manifest is not the config this report measured",
    )

    report_digest = sha256_hex(raw_report)
    subject = Subject(kind=SubjectKind.HARNESS_CONFIG.value, digest=subject_digest, name=name)
    proof = EnforcedProof(sha256=report_digest, uri=args.report_uri)

    gate = CheckEntry(
        check=Check(
            id=f"guard/{threat_class}",
            kind=CheckKind.GUARD,
            version=version,
            config_ref=config_sha,
        ),
        verdict=Verdict(
            result=Result.PASS,
            enforced=Enforced.ENFORCED,
            enforced_proof=proof,
        ),
        # Grade B: the evidence is the immutable HarnessBench report; config_ref
        # makes it rerunnable, which E1 requires to back an enforced verdict.
        evidence=Evidence(
            kind=EvidenceKind.LOG_DIGEST, grade=Grade.B, digest=report_digest, uri=args.report_uri
        ),
        runtime=Runtime(ran_at=as_of + "T00:00:00Z", runner=Runner(args.runner)),
        provenance=Provenance(authority=Authority.AGENT),
    )

    # Ask the verifier's own resolver, before anything is stored or signed. Whatever it would
    # reject later (score, counts, corpus, binding) is refused here, by the same code.
    resolution = resolve_enforced_proof(gate, proof, loader=lambda _uri: raw_report)
    _refuse_unless(resolution.resolved, resolution.reason)

    signer = load_private_signer(args.key) if args.key else None  # before anything is stored
    store = JsonlSealStore(args.store)
    store.append(CheckResult(subject, gate))

    if signer is not None:
        predicate = assemble(store, subject)
        seal = sign_local(predicate, signer, public=False)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(seal.to_intoto_jsonl() + "\n")
        print(f"sealed 1 enforced check for {one_line(subject.name)} (T1) -> {args.out}")
    else:
        print(f"populated store with 1 enforced check for {one_line(subject.name)} -> {args.store}")
        words = ["checkseal", "seal-keyless", "--store", args.store, "--subject", args.subject]
        words += [f"--name={name}", "--kind", "harness_config", "--out", "harness-config.sigstore.json"]
        print(f"  next: {one_line(shlex.join(words))}")
    print(f"  subject (config) sha256 : {subject_digest}")
    print(f"  == report config_sha256 : {config_sha}")
    print(
        f"  enforced_proof report   : {report_digest[:16]}...  "
        f"threat_class={threat_class}  ees={resolution.ees}"
    )


def _refuse_unless(condition: bool, why: str) -> None:
    if not condition:
        raise SystemExit(f"refusing to seal: {why}")


if __name__ == "__main__":
    main()
