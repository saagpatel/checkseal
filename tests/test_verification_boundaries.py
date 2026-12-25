from __future__ import annotations

import json

import pytest

from checkseal.dsse import PAYLOAD_TYPE, Envelope, pae
from checkseal.model import Enforced, Predicate, VCRError
from checkseal.sign.base import Identity, SigningTier
from checkseal.sign.local import LocalKeySigner
from checkseal.statement import statement_bytes
from checkseal.verify import VerificationReport, load_envelope, verify_keyless_seal, verify_local_seal
from conftest import make_entry, make_subject, write_hb_report
from test_end_to_end import _seal_two_checks


def test_bad_signature_does_not_call_external_callbacks(tmp_path):
    signer = LocalKeySigner.generate()
    other = LocalKeySigner.generate()
    proof = write_hb_report(tmp_path / "hb.json")
    subject, seal = _seal_two_checks(tmp_path, signer, proof)
    called = []
    report = verify_local_seal(
        str(seal),
        other.verifier(),
        subject_path=str(subject),
        reexecutor=lambda _entry: called.append("reexec") or True,
        loader=lambda _uri: called.append("loader") or b"{}",
    )
    assert not report.signature_ok
    assert called == []


def test_wrong_subject_does_not_call_external_callbacks(tmp_path):
    signer = LocalKeySigner.generate()
    proof = write_hb_report(tmp_path / "hb.json")
    subject, seal = _seal_two_checks(tmp_path, signer, proof)
    other_subject = tmp_path / "wrong.txt"
    other_subject.write_text("wrong")
    called = []
    report = verify_local_seal(
        str(seal),
        signer.verifier(),
        subject_path=str(other_subject),
        reexecutor=lambda _entry: called.append("reexec") or True,
        loader=lambda _uri: called.append("loader") or b"{}",
    )
    assert not report.subject_digest_ok
    assert called == []


def test_stale_keyless_bundle_does_not_call_external_callbacks(tmp_path, monkeypatch):
    import checkseal.sign.keyless as keyless

    signer = LocalKeySigner.generate()
    proof = write_hb_report(tmp_path / "hb.json")
    subject, seal_path = _seal_two_checks(tmp_path, signer, proof)
    payload = load_envelope(str(seal_path)).payload
    identity = Identity(tier=SigningTier.T2, subject="ci@example", attested_authority=True)
    monkeypatch.setattr(keyless, "verify_bundle_keyless", lambda *_args, **_kwargs: (payload, identity))
    monkeypatch.setattr(keyless, "as_sigstore_reads", lambda text: text)
    called = []
    report = verify_keyless_seal(
        '{"verificationMaterial":{"tlogEntries":[{"integratedTime":1,'
        '"inclusionPromise":{"signedEntryTimestamp":"eA=="}}]}}',
        expected_identity="ci@example",
        expected_issuer="issuer",
        subject_path=str(subject),
        reexecutor=lambda _entry: called.append("reexec") or True,
        loader=lambda _uri: called.append("loader") or b"{}",
        max_age_seconds=1,
        now=100,
    )
    assert not report.freshness_ok
    assert "STALE" in report.freshness_reason
    assert called == []


def test_the_log_time_comes_from_sigstores_reading_of_the_bundle(tmp_path, monkeypatch):
    import checkseal.sign.keyless as keyless

    def bundle(time: int) -> str:
        entry = {"integratedTime": time, "inclusionPromise": {"signedEntryTimestamp": "eA=="}}
        return json.dumps({"verificationMaterial": {"tlogEntries": [entry]}})

    signer = LocalKeySigner.generate()
    subject, seal_path = _seal_two_checks(tmp_path, signer, write_hb_report(tmp_path / "hb.json"))
    payload = load_envelope(str(seal_path)).payload
    identity = Identity(tier=SigningTier.T2, subject="ci@example", attested_authority=True)
    monkeypatch.setattr(keyless, "verify_bundle_keyless", lambda *_args, **_kwargs: (payload, identity))
    for given, read, fresh in ((99, 1, False), (1, 99, True)):
        monkeypatch.setattr(keyless, "as_sigstore_reads", lambda _text, read=read: bundle(read))
        report = verify_keyless_seal(
            bundle(given),
            expected_identity="ci@example",
            expected_issuer="issuer",
            subject_path=str(subject),
            max_age_seconds=10,
            now=100,
        )
        assert report.freshness_ok is fresh


@pytest.mark.parametrize("fault", ["name", "check id"])
def test_a_seal_the_verifier_could_not_read_is_never_signed_publicly(monkeypatch, fault):
    import checkseal.sign.keyless as keyless
    from checkseal.seal import sign_keyless

    signed = []
    monkeypatch.setattr(keyless, "sign_statement_keyless", lambda *a, **_k: signed.append(a) or "{}")
    subject = make_subject(name="x" * 257 if fault == "name" else "n")
    entry = make_entry(enforced=Enforced.ADVISORY, check_id="review/" if fault == "check id" else "review/ok")
    with pytest.raises(VCRError):
        sign_keyless(Predicate(subject=subject, checks=[entry]))
    assert signed == []


def test_a_subject_given_as_path_and_as_bytes_is_refused(tmp_path, monkeypatch):
    import checkseal.sign.keyless as keyless

    signer = LocalKeySigner.generate()
    subject, seal_path = _seal_two_checks(tmp_path, signer, write_hb_report(tmp_path / "hb.json"))
    both = {"subject_path": str(subject), "subject_bytes": b"other"}
    with pytest.raises(VCRError, match="subject_path.*subject_bytes"):
        verify_local_seal(str(seal_path), signer.verifier(), **both)
    payload = load_envelope(str(seal_path)).payload
    identity = Identity(tier=SigningTier.T2, subject="ci@example", attested_authority=True)
    monkeypatch.setattr(keyless, "verify_bundle_keyless", lambda *_args, **_kwargs: (payload, identity))
    with pytest.raises(VCRError, match="subject_path.*subject_bytes"):
        verify_keyless_seal("{}", expected_identity="ci@example", expected_issuer="issuer", **both)


@pytest.mark.parametrize("more", ["again", "{}", "words", "\n\nwords", "\u00a0"])
def test_a_seal_file_with_a_second_line_is_refused(tmp_path, more):
    signer = LocalKeySigner.generate()
    _subject, seal_path = _seal_two_checks(tmp_path, signer, write_hb_report(tmp_path / "hb.json"))
    line = seal_path.read_text(encoding="utf-8").rstrip("\n")
    for ending in ("", "\n", "\r\n", "\n \t\n\n"):
        seal_path.write_text(line + ending, encoding="utf-8")
        assert load_envelope(str(seal_path)).payload
    seal_path.write_text(line + "\n" + (line if more == "again" else more) + "\n", encoding="utf-8")
    with pytest.raises(VCRError, match="one seal"):
        load_envelope(str(seal_path))


def test_another_payload_type_is_refused_even_when_honestly_signed(tmp_path):
    signer, subject = LocalKeySigner.generate(), make_subject(b"body")
    payload = statement_bytes(Predicate(subject=subject, checks=[make_entry(enforced=Enforced.ADVISORY)]))
    path = tmp_path / "seal"

    def verify(kind: str) -> VerificationReport:
        envelope = Envelope(payload, kind, [signer.sign(pae(kind, payload))])
        path.write_text(json.dumps(envelope.to_jsonable()))
        return verify_local_seal(str(path), signer.verifier(), subject_bytes=b"body")

    assert verify(PAYLOAD_TYPE).ok
    with pytest.raises(VCRError, match="unexpected DSSE payloadType"):
        verify("application/json")
