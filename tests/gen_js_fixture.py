"""Emit a JSON fixture for the JS verifier test: a real Python-signed T1 seal,
the artifact bytes, and the raw Ed25519 public key. Proves the seal format is
language-agnostic (Python signs, JavaScript verifies the same bytes).

Usage: PYTHONPATH=src python3 tests/gen_js_fixture.py  ->  JSON on stdout
"""

from __future__ import annotations

import base64
import json
from dataclasses import replace

from cryptography.hazmat.primitives import serialization

from checkseal.digest import sha256_hex
from checkseal.dsse import PAYLOAD_TYPE, Envelope, pae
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
    Predicate,
    Provenance,
    Result,
    Runner,
    Runtime,
    Subject,
    Verdict,
)
from checkseal.seal import sign_local
from checkseal.sign.local import LocalKeySigner


def _raw_pub_b64(signer: LocalKeySigner) -> str:
    raw = signer.public_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.standard_b64encode(raw).decode("ascii")


def main() -> None:
    artifact = b"js cross-language artifact"
    subject = Subject(kind="artifact", digest=sha256_hex(artifact), name="essay/stranded")
    entry = CheckEntry(
        check=Check(id="review/rights-gate", kind=CheckKind.REVIEW, version="1"),
        verdict=Verdict(result=Result.PASS, enforced=Enforced.ADVISORY),
        evidence=Evidence(kind=EvidenceKind.TRANSCRIPT_DIGEST, grade=Grade.B, digest=sha256_hex(b"ev")),
        runtime=Runtime(ran_at="2026-08-16T00:00:00Z", runner=Runner.HUMAN),
        provenance=Provenance(authority=Authority.OPERATOR),
    )
    predicate = Predicate(subject=subject, checks=[entry])

    signer = LocalKeySigner.generate()
    seal = sign_local(predicate, signer, public=False)
    # The same seal with other results, keyed by them: {"skip,n/a": envelope, ...}
    recorded = {
        ",".join(results): sign_local(
            Predicate(
                subject=subject,
                checks=[
                    replace(entry, verdict=Verdict(result=Result(r), enforced=Enforced.ADVISORY))
                    for r in results
                ],
            ),
            signer,
        ).envelope.to_jsonable()
        for results in (["skip", "n/a"], ["fail"], ["fail", "skip"], ["pass", "skip"], ["pass", "fail"])
    }
    config = replace(entry.check, config_ref=subject.digest)
    for name, proof in (("no proof", None), ("proof", EnforcedProof(sha256=subject.digest, uri="r.json"))):
        verdict = Verdict(result=Result.PASS, enforced=Enforced.ENFORCED, enforced_proof=proof)
        check = replace(entry, check=config, verdict=verdict, evidence=replace(entry.evidence, grade=Grade.A))
        recorded[name] = sign_local(Predicate(subject=subject, checks=[check]), signer).envelope.to_jsonable()
    other = LocalKeySigner.generate()

    raw = seal.envelope.payload
    duplicate_identity = raw.replace(
        b'"name":"essay/stranded"',
        b'"name":"forged/identity","na\\u006de":"essay/stranded"',
        1,
    )
    digest_marker = b'"subject":{"digest":{"sha256":"' + subject.digest.encode() + b'"'
    duplicate_digest = raw.replace(
        digest_marker,
        b'"subject":{"digest":{"sha256":"' + b"f" * 64 + b'","sha256":"' + subject.digest.encode() + b'"',
        1,
    )
    assert duplicate_identity != raw and duplicate_digest != raw
    duplicate_identity_envelope = Envelope(
        duplicate_identity, PAYLOAD_TYPE, [signer.sign(pae(PAYLOAD_TYPE, duplicate_identity))]
    ).to_jsonable()
    duplicate_digest_envelope = Envelope(
        duplicate_digest, PAYLOAD_TYPE, [signer.sign(pae(PAYLOAD_TYPE, duplicate_digest))]
    ).to_jsonable()

    print(
        json.dumps(
            {
                "envelope": seal.envelope.to_jsonable(),
                "recorded": recorded,
                "duplicate_identity_envelope": duplicate_identity_envelope,
                "duplicate_digest_envelope": duplicate_digest_envelope,
                "artifact_b64": base64.standard_b64encode(artifact).decode("ascii"),
                "pubkey_raw_b64": _raw_pub_b64(signer),
                "wrong_pubkey_raw_b64": _raw_pub_b64(other),
            }
        )
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=1, help="one fresh signed fixture per line")
    for _ in range(parser.parse_args().count):
        main()
