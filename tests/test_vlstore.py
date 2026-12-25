"""The VL-backed SealStore round-trips check-results faithfully through a real ledger.

Skips cleanly when the optional ``vl`` extra (verification-ledger) is not installed.
"""

import json
from dataclasses import replace

import pytest

pytest.importorskip("verification_ledger")

from checkseal.digest import canonical_bytes  # noqa: E402
from checkseal.model import (  # noqa: E402
    Authority,
    Check,
    CheckEntry,
    CheckKind,
    Enforced,
    Evidence,
    EvidenceKind,
    Grade,
    Provenance,
    Result,
    Runner,
    Runtime,
    Subject,
    SubjectKind,
    VCRError,
    Verdict,
)
from checkseal.seal import assemble, sign_local  # noqa: E402
from checkseal.store import CheckResult, JsonlSealStore, SealStore  # noqa: E402
from checkseal.vlstore import VerificationLedgerSealStore  # noqa: E402
from conftest import make_entry, make_subject  # noqa: E402


def _result(
    digest: str,
    *,
    authority: Authority = Authority.AGENT,
    ran_at: str = "2026-08-16T00:00:00Z",
    grade: Grade = Grade.B,
    check_id: str = "guard/x/destructive-execution",
) -> CheckResult:
    subject = Subject(
        kind=SubjectKind.HARNESS_CONFIG.value, digest=digest, name="x", media_type="application/json"
    )
    entry = CheckEntry(
        check=Check(id=check_id, kind=CheckKind.GUARD, version="1", config_ref=digest),
        verdict=Verdict(result=Result.PASS, enforced=Enforced.OBSERVED),
        evidence=Evidence(kind=EvidenceKind.LOG_DIGEST, grade=grade, digest="00" * 32),
        runtime=Runtime(ran_at=ran_at, runner=Runner.CI),
        provenance=Provenance(authority=authority),
    )
    return CheckResult(subject=subject, entry=entry)


def test_satisfies_sealstore_protocol():
    assert isinstance(VerificationLedgerSealStore(":memory:"), SealStore)


def test_payload_byte_identical_to_jsonl_store(tmp_path):
    # The core contract: a CheckResult sealed via VL must reconstruct the SAME predicate
    # as the reference JSONL store, i.e. byte-identical canonical payloads.
    result = _result("aa" * 32)
    vl = VerificationLedgerSealStore(str(tmp_path / "vl.db"))
    vl.append(result)
    jsonl = JsonlSealStore(str(tmp_path / "store.jsonl"))
    jsonl.append(result)
    assert vl.read()[0].payload == jsonl.read()[0].payload


def test_created_at_is_ran_at_not_ledger_write_time(tmp_path):
    vl = VerificationLedgerSealStore(str(tmp_path / "vl.db"))
    vl.append(_result("aa" * 32, ran_at="2020-01-02T03:04:05Z"))
    assert vl.read()[0].created_at == "2020-01-02T03:04:05Z"


def test_agent_trust_roundtrips(tmp_path):
    vl = VerificationLedgerSealStore(str(tmp_path / "vl.db"))
    vl.append(_result("aa" * 32, authority=Authority.AGENT))
    assert vl.read()[0].source_trust is Authority.AGENT


def test_operator_clamped_to_agent_but_payload_preserved(tmp_path):
    # VL-1: an in-band writer cannot mint operator trust, so the record-level trust
    # clamps to agent. The stored payload keeps what the writer claimed, for audit.
    vl = VerificationLedgerSealStore(str(tmp_path / "op.db"))
    vl.append(_result("aa" * 32, authority=Authority.OPERATOR))
    row = vl.read()[0]
    assert row.source_trust is Authority.AGENT
    assert row.result().entry.provenance.authority is Authority.OPERATOR


def test_multiple_checks_one_subject_are_id_ordered(tmp_path):
    vl = VerificationLedgerSealStore(str(tmp_path / "vl.db"))
    for i in range(3):
        vl.append(_result("aa" * 32, ran_at=f"2026-08-16T00:00:0{i}Z"))
    entries = vl.read_for_subject("aa" * 32)
    assert [e.runtime.ran_at for e in entries] == [
        "2026-08-16T00:00:00Z",
        "2026-08-16T00:00:01Z",
        "2026-08-16T00:00:02Z",
    ]
    assert vl.read_for_subject("bb" * 32) == []


def test_durable_false_roundtrips(tmp_path):
    vl = VerificationLedgerSealStore(str(tmp_path / "vl.db"))
    vl.append(_result("aa" * 32), durable=False)
    assert vl.read()[0].durable is False


def test_skips_foreign_records_on_a_shared_ledger(tmp_path):
    # A shared fleet ledger may hold records written by other producers; read() must
    # skip them, not crash, and surface only CheckSeal check-results.
    from verification_ledger.ledger import Ledger
    from verification_ledger.model import Trust

    db = str(tmp_path / "shared.db")
    with Ledger(db) as ledger:
        ledger.write(json.dumps({"not": "a check result"}), source_trust=Trust.AGENT, durable=True)
    vl = VerificationLedgerSealStore(db)
    vl.append(_result("aa" * 32))

    rows = vl.read()
    assert len(rows) == 1
    assert rows[0].result().subject.digest == "aa" * 32
    assert len(vl.read_for_subject("aa" * 32)) == 1


def _promote(db: str, record_id: int) -> None:
    from verification_ledger.ledger import Ledger
    from verification_ledger.model import Channel

    with Ledger(db) as ledger:
        assert ledger.promote(record_id, channel=Channel.OUT_OF_BAND).promoted


def test_a_clamped_row_cannot_supply_operator_only_evidence(tmp_path, local_signer):
    db = str(tmp_path / "vl.db")
    vl = VerificationLedgerSealStore(db)
    result = _result("aa" * 32, authority=Authority.OPERATOR, grade=Grade.C)
    record_id = vl.append(result)

    predicate = assemble(vl, result.subject)
    assert predicate.checks[0].provenance.authority is Authority.AGENT
    with pytest.raises(VCRError, match="grade C requires operator"):
        sign_local(predicate, local_signer)

    # Once the operator has promoted the record in the ledger, both sides agree.
    _promote(db, record_id)
    predicate = assemble(vl, result.subject)
    assert predicate.checks[0].provenance.authority is Authority.OPERATOR
    sign_local(predicate, local_signer)


def test_the_stricter_of_payload_and_ledger_trust_wins(tmp_path):
    from verification_ledger.ledger import Ledger
    from verification_ledger.model import Trust

    db = str(tmp_path / "vl.db")
    vl = VerificationLedgerSealStore(db)
    # Promotion in the ledger does not raise what the payload itself claims.
    _promote(db, vl.append(_result("aa" * 32, authority=Authority.AGENT)))
    assert vl.read_for_subject("aa" * 32)[0].provenance.authority is Authority.AGENT

    payload = canonical_bytes(_result("bb" * 32, authority=Authority.AGENT).to_jsonable()).decode()
    with Ledger(db) as ledger:
        ledger.write(payload, source_trust=Trust.INGESTED, durable=True)
    assert vl.read_for_subject("bb" * 32)[0].provenance.authority is Authority.INGESTED


def test_a_broken_check_result_is_an_error_for_its_own_subject_only(tmp_path):
    from verification_ledger.ledger import Ledger
    from verification_ledger.model import Trust

    db = str(tmp_path / "vl.db")
    vl = VerificationLedgerSealStore(db)
    vl.append(_result("aa" * 32))
    vl.append(_result("bb" * 32))
    broken = _result("aa" * 32).to_jsonable()
    broken["check_entry"]["verdict"]["result"] = "failed"  # a failure, misspelled
    with Ledger(db) as ledger:
        ledger.write(json.dumps(broken), source_trust=Trust.AGENT, durable=True)
    with pytest.raises(VCRError, match="record 3"):
        vl.read_for_subject("aa" * 32)
    assert len(vl.read_for_subject("bb" * 32)) == 1


def test_a_result_that_could_not_be_read_back_is_not_stored(tmp_path):
    vl = VerificationLedgerSealStore(str(tmp_path / "vl.db"))
    with pytest.raises(VCRError):
        vl.append(_result("aa" * 32, check_id="scan/"))
    assert vl.read() == []


@pytest.mark.parametrize("digest", [None, "aa", {"sha256": 5}, {"sha256": "AA" * 32}])
def test_a_check_result_with_an_unreadable_subject_is_an_error(tmp_path, digest):
    from verification_ledger.ledger import Ledger
    from verification_ledger.model import Trust

    db = str(tmp_path / "vl.db")
    vl = VerificationLedgerSealStore(db)
    vl.append(_result("aa" * 32))
    broken = _result("aa" * 32).to_jsonable()
    broken["subject"]["digest"] = digest
    with Ledger(db) as ledger:
        ledger.write(json.dumps(broken), source_trust=Trust.AGENT, durable=True)
    with pytest.raises(VCRError, match="record 2"):
        vl.read_for_subject("aa" * 32)


def _failing_row(damage: str) -> str:
    """A failed check about subject aa…, damaged so that it is no longer a check result."""
    row = _result("aa" * 32).to_jsonable()
    row["check_entry"]["verdict"]["result"] = "fail"
    text = canonical_bytes(row).decode()
    if damage == "cut off":
        return text[:-10]
    if damage == "cut off before the subject":
        return text[: text.index('"subject"')]
    if damage == "byte order mark":
        return "\ufeff" + text
    if damage == "nested too deeply":
        return text[:-1] + ',"more":' + "[" * 100 + "]" * 100 + "}"
    if damage == "nested far too deeply":
        return text[:-1] + ',"more":' + "[" * 200_000 + "]" * 200_000 + "}"
    if damage == "check_entry misspelled":
        return text.replace('"check_entry"', '"check_entri"')
    if damage == "subject misspelled":
        return text.replace('"subject"', '"subjekt"')
    assert damage == "subject twice"
    return text[:-1] + ',"subject":' + json.dumps(_result("bb" * 32).subject.to_jsonable()) + "}"


DAMAGES = [
    "cut off",
    "cut off before the subject",
    "byte order mark",
    "nested too deeply",
    "nested far too deeply",
    "check_entry misspelled",
    "subject misspelled",
    "subject twice",
]


@pytest.mark.parametrize("damage", DAMAGES)
def test_a_damaged_failure_never_vanishes(tmp_path, damage):
    from verification_ledger.ledger import Ledger
    from verification_ledger.model import Trust

    db = str(tmp_path / "vl.db")
    vl = VerificationLedgerSealStore(db)
    vl.append(_result("aa" * 32))
    with Ledger(db) as ledger:
        ledger.write(_failing_row(damage), source_trust=Trust.AGENT, durable=True)
    with pytest.raises(VCRError, match="record 2"):
        vl.read_for_subject("aa" * 32)


@pytest.mark.parametrize(
    "payload",
    ["", "plain words", "{cut", "[1]", '{"subject": "a mail"}', json.dumps({"note": "sealed " + "aa" * 32})],
)
def test_records_of_other_producers_do_not_stop_sealing(tmp_path, payload):
    from verification_ledger.ledger import Ledger
    from verification_ledger.model import Trust

    db = str(tmp_path / "vl.db")
    vl = VerificationLedgerSealStore(db)
    vl.append(_result("aa" * 32))
    with Ledger(db) as ledger:
        ledger.write(payload, source_trust=Trust.AGENT, durable=True)
    assert len(vl.read_for_subject("aa" * 32)) == 1


def test_a_ledger_that_changes_meanwhile_cannot_skip_the_kind_check(tmp_path, monkeypatch):
    vl = VerificationLedgerSealStore(str(tmp_path / "vl.db"))
    result = _result("aa" * 32)
    vl.append(result)
    answers = [vl._rows()]  # noqa: SLF001
    monkeypatch.setattr(vl, "_rows", lambda: answers.pop() if answers else [])
    with pytest.raises(VCRError, match="stored for"):
        assemble(vl, Subject(kind="artifact", digest="aa" * 32, name="x", media_type="application/json"))


@pytest.mark.parametrize("make", [JsonlSealStore, VerificationLedgerSealStore])
def test_a_subclass_with_a_read_of_its_own_decides_what_is_sealed(tmp_path, make):
    """As in 0.1.1: it may add results, here a failed check from an archive, or lower trust."""
    archive, subject = JsonlSealStore(str(tmp_path / "archive")), make_subject()
    archive.append(CheckResult(subject, make_entry(check_id="review/bad", result=Result.FAIL)))

    class Archived(make):
        def read(self):
            return [replace(row, source_trust=Authority.INGESTED) for row in archive.read() + super().read()]

    store = Archived(str(tmp_path / "store"))
    assert store.read_for_subject(subject.digest)[0].check.id == "review/bad"
    assert not (tmp_path / "store").exists()  # reading creates nothing
    store.append(CheckResult(subject, make_entry(check_id="review/ok")))
    for entries in (store.read_for_subject(subject.digest), assemble(store, subject).checks):
        assert [(e.check.id, e.provenance.authority) for e in entries] == [
            ("review/bad", Authority.INGESTED),
            ("review/ok", Authority.INGESTED),
        ]
    borrowed = make(str(tmp_path / "other"))
    borrowed.read = archive.read  # a method of another store is one of its own as well
    assert borrowed.read_for_subject(subject.digest)[0].check.id == "review/bad"
