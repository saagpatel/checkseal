"""What honest programs do with the library, and what it makes of answers from their own parts."""

from __future__ import annotations

import json
import os
import warnings
from dataclasses import replace
from enum import Enum, StrEnum
from types import SimpleNamespace

import pytest

import checkseal.sign.keyless as keyless
from checkseal.__main__ import main
from checkseal.digest import sha256_hex
from checkseal.hbresolve import confined_report_loader
from checkseal.model import (
    Authority,
    CheckKind,
    Enforced,
    EvidenceKind,
    Grade,
    Predicate,
    Result,
    SubjectKind,
    VCRError,
)
from checkseal.seal import assemble, sign_keyless, sign_local
from checkseal.sign.base import Identity, SigningTier
from checkseal.sign.local import (
    load_private_signer,
    load_public_verifier,
    write_private_pem,
    write_public_pem,
)
from checkseal.store import CheckResult, JsonlSealStore, SealStore
from checkseal.verify import load_envelope, verify_keyless_seal, verify_local_seal
from checkseal.vlstore import VerificationLedgerSealStore
from conftest import make_entry, make_subject, write_hb_report

ME = Identity(tier=SigningTier.T1, subject="me", issuer="my own list")


BODY = sha256_hex(b"body")


def _entry(**changes):
    return make_entry(enforced=Enforced.ADVISORY, authority=Authority.AGENT, **changes)


def _seal(tmp_path, signer, predicate=None):
    predicate = predicate or Predicate(subject=make_subject(b"body"), checks=[_entry()])
    path = tmp_path / "seal"
    path.write_text(sign_local(predicate, signer).to_intoto_jsonl() + "\n")
    return path


def _own(value: str) -> Enum:
    """A member of the caller's own enum; str() of it is not its value."""
    return Enum("Own", {"MEMBER": value}, type=str)["MEMBER"]


@pytest.mark.parametrize("stored", [SubjectKind.ARTIFACT, "artifact", _own("artifact")])
@pytest.mark.parametrize("asked", [SubjectKind.ARTIFACT, "artifact", _own("artifact")])
@pytest.mark.parametrize("spell", [None, str, _own])
def test_an_enum_and_its_text_mean_the_same(tmp_path, local_signer, stored, asked, spell):
    entry = _entry()
    for part, value in vars(entry).items() if spell else ():
        words = {name: spell(item.value) for name, item in vars(value).items() if isinstance(item, StrEnum)}
        entry = replace(entry, **{part: replace(value, **words)})
    store = JsonlSealStore(str(tmp_path / "t0"))
    subject = replace(make_subject(b"body"), media_type=_own("text/plain"))
    store.append(CheckResult(replace(subject, kind=stored), entry))
    predicate = assemble(store, replace(subject, kind=asked))
    for each in (predicate, replace(predicate, checks=[entry])):
        seal = _seal(tmp_path, local_signer, each)
        assert verify_local_seal(str(seal), local_signer.verifier(), subject_bytes=b"body").ok
    wrong = replace(entry, verdict=replace(entry.verdict, result="passed"))
    with pytest.raises(ValueError):
        sign_local(replace(predicate, checks=[wrong]), local_signer)


def test_paths_may_be_path_objects(tmp_path, local_signer):
    key, pub, artifact = tmp_path / "k", tmp_path / "p", tmp_path / "a"
    artifact.write_bytes(b"body")
    write_private_pem(local_signer, key)
    write_public_pem(local_signer, pub)
    JsonlSealStore(tmp_path / "t0").append(CheckResult(make_subject(b"body"), _entry()))
    seal = _seal(
        tmp_path, load_private_signer(key), assemble(JsonlSealStore(tmp_path / "t0"), make_subject(b"body"))
    )
    assert len(JsonlSealStore(os.fsencode(tmp_path / "t0")).read()) == 1
    assert load_envelope(seal).payload
    assert verify_local_seal(seal, load_public_verifier(pub), subject_path=artifact).ok
    assert confined_report_loader(tmp_path)("a") == b"body"


def test_a_store_may_answer_with_a_generator_but_needs_read(tmp_path):
    inner, subject = JsonlSealStore(str(tmp_path / "t0")), make_subject(b"body")
    inner.append(CheckResult(subject, _entry()))
    for make in (list, tuple, iter):
        own = SimpleNamespace(read_for_subject=lambda digest, m=make: m(inner.read_for_subject(digest)))
        with pytest.raises(VCRError, match="read"):
            assemble(own, subject)
        own.read = lambda m=make: m(inner.read())
        assert len(assemble(own, subject).checks) == 1


@pytest.mark.parametrize("missing", ["read", "read_for_subject"])
def test_a_store_derived_from_the_protocol_says_what_is_missing(missing):
    methods = {"read": lambda _self: [], "read_for_subject": lambda _self, _digest: []}
    del methods[missing]
    with pytest.raises(VCRError, match=f"`{missing}`"):
        assemble(type("Own", (SealStore,), methods)(), make_subject(b"body"))


async def _later(*_args):
    return True


def _raise(*_args):
    raise RuntimeError("no idea")


@pytest.mark.parametrize(
    ("answer", "valid"),
    [
        (lambda *_: ME, True),
        (lambda *_: replace(ME, tier="T1"), True),
        (lambda *_: None, False),
        (lambda *_: False, False),
        (lambda *_: True, False),
        (lambda *_: "me", False),
        (_later, False),
        (_raise, False),
    ],
)
def test_only_an_identity_makes_a_signature_valid(tmp_path, local_signer, answer, valid):
    seal = _seal(tmp_path, local_signer)
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # a coroutine that nobody awaits would warn
        report = verify_local_seal(str(seal), SimpleNamespace(verify=answer), subject_bytes=b"body")
    assert (report.signature_ok, report.ok) == (valid, valid)
    assert ("me" in report.render() and "my own list" in report.render()) is valid


@pytest.mark.parametrize("answer", [1, "yes", SimpleNamespace(returncode=1), _later, None, False, True])
def test_only_true_confirms_a_re_execution(tmp_path, local_signer, answer):
    proof = write_hb_report(tmp_path / "hb.json")
    predicate = Predicate(subject=make_subject(b"body"), checks=[make_entry(proof=proof, grade=Grade.A)])
    seal = _seal(tmp_path, local_signer, predicate)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        report = verify_local_seal(
            str(seal),
            local_signer.verifier(),
            subject_bytes=b"body",
            reexecutor=answer if callable(answer) else lambda _entry: answer,
            loader=lambda _uri: (tmp_path / "hb.json").read_bytes(),
        )
    assert report.ok is (answer is True)
    if answer is False:
        assert report.entries[0].reexecution == "FAILED"


class _Changing(list):
    """Gives a harmless check at the first look and another one later."""

    def __iter__(self):
        self.looks = getattr(self, "looks", 0) + 1
        return iter([_entry() if self.looks == 1 else _entry(check_id="guard/later", result=Result.FAIL)])


@pytest.mark.parametrize("public", [False, True])
def test_what_is_checked_signed_and_returned_are_the_same_bytes(monkeypatch, local_signer, public):
    signed = []
    monkeypatch.setattr(keyless, "sign_statement_keyless", lambda s, **_k: signed.append(s) or "{}")
    predicate = Predicate(subject=make_subject(b"body"), checks=_Changing([_entry()]))
    seal = sign_keyless(predicate) if public else sign_local(predicate, local_signer)
    [payload] = signed or [seal.envelope.payload]
    assert json.loads(payload) == seal.statement
    assert [c["check"]["id"] for c in seal.statement["predicate"]["checks"]] == [_entry().check.id]


@pytest.mark.parametrize("empty", ["", "  ", None])
@pytest.mark.parametrize("name", ["expected_identity", "expected_issuer"])
def test_a_keyless_check_needs_an_identity_and_an_issuer(monkeypatch, name, empty):
    monkeypatch.setattr(keyless, "_import_sigstore", lambda: pytest.fail("asked Sigstore"))
    given = {"expected_identity": "me", "expected_issuer": "issuer", name: empty}
    with pytest.raises(VCRError, match=name.removeprefix("expected_")):
        verify_keyless_seal("{}", **given, subject_bytes=b"body")


@pytest.mark.parametrize("token", ["", " \n"])
def test_an_empty_identity_token_is_refused(tmp_path, monkeypatch, capsys, token):
    monkeypatch.setattr(keyless, "_import_sigstore", lambda: pytest.fail("asked Sigstore"))
    with pytest.raises(VCRError, match="token"):
        sign_keyless(Predicate(subject=make_subject(b"body"), checks=[_entry()]), identity_token=token)
    (tmp_path / "a").write_bytes(b"body")
    JsonlSealStore(str(tmp_path / "t0")).append(CheckResult(make_subject(b"body"), _entry()))
    command = ["seal-keyless", "--store", str(tmp_path / "t0"), "--subject", str(tmp_path / "a"), "--name=n"]
    assert main([*command, f"--identity-token={token}", "--out", str(tmp_path / "out")]) == 2
    assert not (tmp_path / "out").exists()
    assert "public log entry" not in capsys.readouterr().err  # nothing was sent


@pytest.mark.parametrize("kind", [None, 5, True, ["artifact"]])
def test_a_kind_that_is_no_text_is_refused_not_spelled_out(tmp_path, local_signer, kind):
    subject = replace(make_subject(b"body"), kind=kind)
    with pytest.raises(VCRError):
        JsonlSealStore(tmp_path / "s").append(CheckResult(subject, _entry()))
    with pytest.raises(VCRError):
        sign_local(Predicate(subject=subject, checks=[_entry()]), local_signer)


_SCAN = {"kind": CheckKind.REVIEW, "check_id": "scan/a"}


@pytest.mark.parametrize("make", [JsonlSealStore, VerificationLedgerSealStore])
@pytest.mark.parametrize(
    ("kind", "wrong", "right"),
    [
        ("artifact", {"evidence_kind": EvidenceKind.REVIEWER_ID, "grade": Grade.B}, {}),
        ("artifact", {"grade": Grade.C}, {}),
        ("artifact", {"enforced": Enforced.ENFORCED, "grade": Grade.B, "config_ref": None}, {}),
        # Only a public seal needs a proof for this one, so a store takes it.
        (
            "harness_config",
            {"enforced": Enforced.ENFORCED},
            {"enforced": Enforced.ENFORCED, "config_ref": BODY},
        ),
        ("skill_bundle", {"check_id": "guard/a"}, _SCAN),
        ("skill_bundle", {**_SCAN, "result": Result.SKIP}, {**_SCAN, "result": Result.FAIL}),
    ],
)
def test_a_result_no_seal_could_hold_does_not_block_the_right_one(
    tmp_path, local_signer, make, kind, wrong, right
):
    if make is VerificationLedgerSealStore:
        pytest.importorskip("verification_ledger")
    media_type = "application/x" if kind == "skill_bundle" else None
    subject = replace(make_subject(b"body"), kind=kind, media_type=media_type)
    store = make(str(tmp_path / "store"))
    usual = {"enforced": Enforced.ADVISORY, "authority": Authority.AGENT}
    with pytest.raises(VCRError):
        store.append(CheckResult(subject, make_entry(**{**usual, **wrong})))
    store.append(CheckResult(subject, make_entry(**{**usual, **right})))
    assert len(sign_local(assemble(store, subject), local_signer).statement["predicate"]["checks"]) == 1
