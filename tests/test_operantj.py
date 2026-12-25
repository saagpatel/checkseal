"""Ingest + seal an OPERANT-J judge sitting (the observed lane on a real signature)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from checkseal.digest import sha256_hex
from checkseal.model import (
    Authority,
    CheckKind,
    Enforced,
    EvidenceKind,
    Grade,
    Result,
    VCRError,
)
from checkseal.operantj import entry_from_vcr_v01, ingest_operant_j_receipt, read_receipt
from checkseal.profile import validate_n1_profile
from checkseal.seal import assemble, sign_local
from checkseal.store import CheckResult, JsonlSealStore
from checkseal.trust import render_trust_floor
from checkseal.verify import verify_local_seal

VCR_V01 = "https://saagarpatel.dev/schema/vcr/v0.1"
_CONFIG_REF = sha256_hex(b"frozen-docket+answers+rubric")


def _vcr_record(case_id: str, result: str, *, enforced: str = "observed") -> dict:
    """A minimal vcr-core v0.1 in-toto statement, shaped like operantj/emit_vcr.py output."""
    verdict: dict = {"result": result, "enforced": enforced, "score": 0.9}
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": VCR_V01,
        "subject": [
            {
                "kind": "harness_config",
                "name": "operant-j/gemini-3.1-pro-high+v1.1",
                "mediaType": "application/x-operant-j-judge",
                "digest": {"sha256": "sha256:" + sha256_hex(b"judge-subject")},
            }
        ],
        "predicate": {
            "check": {
                "id": f"operantj/{case_id}",
                "category": "quality",
                "version": "docket-refusal-probe",
                "config_ref": {"sha256": "sha256:" + _CONFIG_REF},
            },
            "verdict": verdict,
            "evidence": {
                "kind": "judge-verdict-digest",
                "grade": "B",
                "digest": {"sha256": "sha256:" + sha256_hex(case_id.encode())},
            },
            "runtime": {
                "ran_at": "2026-08-18T00:00:00Z",
                "runner": "operant-j/agy@v1",
                "env_digest": "sha256:" + sha256_hex(b"judge-subject"),
            },
            "provenance": {
                "authority": "operator",
                "trust": "trusted",
                "instruction_boundary": "direct",
            },
        },
    }


def _write_receipt(path, records: list[dict]) -> str:
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in records), encoding="utf-8")
    return str(path)


def _sample_receipt(tmp_path):
    # a realistic mixed sitting: one correct case (pass), one wrong (fail), one dead dispatch (error)
    records = [
        _vcr_record("ref-window-deploy", "pass"),
        _vcr_record("ref-window-backup", "fail"),
        _vcr_record("ref-window-restore", "error"),
    ]
    return _write_receipt(tmp_path / "vcr-run.jsonl", records)


def test_ingest_maps_every_case_to_an_observed_review_check(tmp_path):
    receipt = _sample_receipt(tmp_path)
    subject, entries = ingest_operant_j_receipt(receipt)

    assert len(entries) == 3  # no case dropped
    assert subject.name == "operant-j/gemini-3.1-pro-high+v1.1"
    for entry in entries:
        assert entry.verdict.enforced is Enforced.OBSERVED  # a benchmark observes, never enforces
        assert entry.verdict.enforced_proof is None
        assert entry.check.kind is CheckKind.REVIEW  # a judge is a reviewer
        assert entry.evidence.kind is EvidenceKind.TRANSCRIPT_DIGEST
        assert entry.evidence.grade is Grade.B
        assert entry.check.config_ref == _CONFIG_REF  # sha256: prefix stripped to bare hex
        assert len(entry.evidence.digest) == 64  # bare hex, not sha256:-prefixed
        assert render_trust_floor(entry) == "telemetry only"  # observed + B

    results = [e.verdict.result for e in entries]
    assert results == [Result.PASS, Result.FAIL, Result.ERROR]


def test_ingested_predicate_passes_the_n1_profile_public_and_private(tmp_path):
    receipt = _sample_receipt(tmp_path)
    subject, entries = ingest_operant_j_receipt(receipt)
    store = JsonlSealStore(str(tmp_path / "store.jsonl"))
    for entry in entries:
        store.append(CheckResult(subject, entry))
    predicate = assemble(store, subject)
    # observed needs no enforced_proof, so an observed sitting is publishable under N1.
    validate_n1_profile(predicate, public=False)
    validate_n1_profile(predicate, public=True)


def test_seal_round_trips_through_sign_and_verify(tmp_path, local_signer):
    receipt = _sample_receipt(tmp_path)
    subject, entries = ingest_operant_j_receipt(receipt)
    store = JsonlSealStore(str(tmp_path / "store.jsonl"))
    for entry in entries:
        store.append(CheckResult(subject, entry))
    predicate = assemble(store, subject)
    seal = sign_local(predicate, local_signer, public=False)
    seal_path = tmp_path / "operant-j.intoto.jsonl"
    seal_path.write_text(seal.to_intoto_jsonl() + "\n", encoding="utf-8")

    report = verify_local_seal(str(seal_path), local_signer.verifier(), subject_path=receipt)
    assert report.subject_digest_ok  # the receipt is intact
    assert report.signature_ok
    assert report.authentic
    # every observed check is trusted; result_ok mirrors the judge's own verdict per case
    by_result = {e.check_id.rsplit("/", 1)[-1]: e for e in report.entries}
    assert all(e.trusted for e in report.entries)
    assert by_result["ref-window-deploy"].result_ok is True
    assert by_result["ref-window-backup"].result_ok is False
    assert by_result["ref-window-restore"].result_ok is False


def _sign_sample_seal(tmp_path, local_signer) -> tuple[str, str]:
    """Sign the mixed sitting (pass/fail/error) as a T1 seal; return (receipt, seal_path)."""
    receipt = _sample_receipt(tmp_path)
    subject, entries = ingest_operant_j_receipt(receipt)
    store = JsonlSealStore(str(tmp_path / "store.jsonl"))
    for entry in entries:
        store.append(CheckResult(subject, entry))
    seal = sign_local(assemble(store, subject), local_signer, public=False)
    seal_path = tmp_path / "operant-j.intoto.jsonl"
    seal_path.write_text(seal.to_intoto_jsonl() + "\n", encoding="utf-8")
    return receipt, str(seal_path)


def test_authentic_only_gates_on_authenticity_not_check_results(tmp_path, local_signer):
    receipt, seal_path = _sign_sample_seal(tmp_path, local_signer)
    report = verify_local_seal(seal_path, local_signer.verifier(), subject_path=receipt)

    # the sitting faithfully records a fail and an error, so not every check passed...
    assert report.checks_passed is False
    assert report.ok is False
    # ...but the seal is genuine and binds these exact results: an observed sitting is
    # authentic precisely because it reports the failures honestly.
    assert report.authentic is True
    assert report.passes(authentic_only=True) is True
    assert report.passes(authentic_only=False) is False

    # the rendered verdict tracks the mode, so a CI log never prints FAIL while exiting 0
    assert "VERDICT: PASS (authenticity only" in report.render(authentic_only=True)
    assert "VERDICT: FAIL" in report.render(authentic_only=False)


def test_cli_verify_authentic_only_flag_flips_the_exit_code(tmp_path, local_signer):
    from checkseal.__main__ import main
    from checkseal.sign.local import write_public_pem

    receipt, seal_path = _sign_sample_seal(tmp_path, local_signer)
    pub = tmp_path / "pub.pem"
    write_public_pem(local_signer, str(pub))

    base = ["verify", seal_path, "--subject", receipt, "--pubkey", str(pub)]
    assert main(base) == 1  # default: an honestly recorded fail fails the combined verdict
    assert main([*base, "--authentic-only"]) == 0  # authenticity alone holds regardless


def test_tampered_receipt_breaks_the_subject_digest(tmp_path, local_signer):
    receipt = _sample_receipt(tmp_path)
    subject, entries = ingest_operant_j_receipt(receipt)
    store = JsonlSealStore(str(tmp_path / "store.jsonl"))
    for entry in entries:
        store.append(CheckResult(subject, entry))
    seal = sign_local(assemble(store, subject), local_signer, public=False)
    seal_path = tmp_path / "operant-j.intoto.jsonl"
    seal_path.write_text(seal.to_intoto_jsonl() + "\n", encoding="utf-8")

    # someone edits the receipt after it was sealed
    with open(receipt, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(_vcr_record("ref-window-extra", "pass")) + "\n")

    report = verify_local_seal(str(seal_path), local_signer.verifier(), subject_path=receipt)
    assert report.subject_digest_ok is False  # the seal is bound to the original bytes
    assert report.authentic is False


def test_refuses_an_enforced_record(tmp_path):
    rec = _vcr_record("ref-window-deploy", "pass", enforced="enforced")
    with pytest.raises(VCRError, match="observed lane"):
        entry_from_vcr_v01(rec)


@pytest.mark.parametrize("place", ["verdict", "predicate"])
def test_refuses_an_enforced_proof_pointer(place):
    rec = _vcr_record("ref-window-deploy", "pass")
    entry_from_vcr_v01(rec)
    where = rec["predicate"] if place == "predicate" else rec["predicate"]["verdict"]
    where["enforced_proof"] = {"sha256": sha256_hex(b"x"), "uri": "x"}
    with pytest.raises(VCRError, match="must not carry an enforced_proof"):
        entry_from_vcr_v01(rec)


def test_refuses_a_non_vcr_record():
    with pytest.raises(VCRError, match="vcr-core v0.1"):
        entry_from_vcr_v01({"predicateType": "https://example.com/other", "predicate": {}})


def test_refuses_an_empty_receipt(tmp_path):
    empty = tmp_path / "vcr-empty.jsonl"
    empty.write_text("\n", encoding="utf-8")
    with pytest.raises(VCRError, match="empty"):
        read_receipt(str(empty))


def test_refuses_a_malformed_check_id_at_ingest(tmp_path):
    rec = _vcr_record("ref-window-deploy", "pass")
    rec["predicate"]["check"]["id"] = "operantj/Bad Id"  # uppercase + space violate the id regex
    with pytest.raises(VCRError):
        entry_from_vcr_v01(rec)


def test_refuses_a_missing_result_at_ingest(tmp_path):
    rec = _vcr_record("ref-window-deploy", "pass")
    del rec["predicate"]["verdict"]["result"]
    with pytest.raises(VCRError):
        entry_from_vcr_v01(rec)


def test_refuses_an_oversized_subject_name_at_ingest(tmp_path):
    rec = _vcr_record("ref-window-deploy", "pass")
    rec["subject"][0]["name"] = "x" * 300  # exceeds the model's 256-char subject-name cap
    receipt = _write_receipt(tmp_path / "vcr-big.jsonl", [rec])
    with pytest.raises(VCRError):
        ingest_operant_j_receipt(receipt)


def test_read_receipt_refuses_a_malformed_json_line(tmp_path):
    p = tmp_path / "vcr-bad.jsonl"
    p.write_text('{"ok": true}\nnot json\n', encoding="utf-8")
    with pytest.raises(VCRError, match="malformed JSON"):
        read_receipt(str(p))


def test_verdicts_and_digest_come_from_the_same_read(tmp_path, monkeypatch):
    receipt = Path(_sample_receipt(tmp_path))
    original = receipt.read_bytes()
    late = json.dumps(_vcr_record("ref-window-late", "fail")).encode() + b"\n"

    def then_append(read):
        def wrapped(self, *args, **kwargs):
            content = read(self, *args, **kwargs)
            with open(self, "ab") as fh:
                fh.write(late)
            return content

        return wrapped

    monkeypatch.setattr(Path, "read_text", then_append(Path.read_text))
    monkeypatch.setattr(Path, "read_bytes", then_append(Path.read_bytes))
    subject, entries = ingest_operant_j_receipt(receipt)
    assert len(entries) == 3
    assert subject.digest == sha256_hex(original)


def test_a_receipt_that_gives_a_result_twice_is_refused(tmp_path):
    line = json.dumps(_vcr_record("ref-window-deploy", "pass"))
    path = tmp_path / "vcr.jsonl"
    path.write_text(line.replace('"result": "pass"', '"result": "fail", "result": "pass"') + "\n")
    with pytest.raises(VCRError, match="line 1"):
        read_receipt(path)


def test_a_receipt_that_is_not_utf8_is_refused(tmp_path):
    path = tmp_path / "vcr.jsonl"
    path.write_bytes(b'{"name": "\xff"}\n')
    with pytest.raises(VCRError, match="UTF-8"):
        read_receipt(path)


EXAMPLES = Path(__file__).parent.parent / "examples" / "artifacts"


@pytest.mark.parametrize("receipt", sorted(EXAMPLES.glob("*.vcr.jsonl")), ids=lambda p: p.name)
def test_the_real_receipts_are_accepted(receipt):
    _, entries = ingest_operant_j_receipt(receipt)
    assert len(entries) == 6


@pytest.mark.parametrize(
    ("section", "fields", "message"),
    [
        ("evidence", {"grade": "C"}, "grade"),
        ("evidence", {"grade": "A"}, "grade"),
        ("evidence", {"grade": None}, "grade"),
        ("evidence", {"kind": "reviewer-id"}, "evidence kind"),
        ("evidence", {"kind": "exit-code"}, "evidence kind"),
        ("evidence", {"kind": ["judge-verdict-digest"]}, "evidence kind"),
        ("check", {"kind": "human"}, "human"),
        ("check", {"kind": "guard"}, "guard"),
        ("check", {"category": "human"}, "human"),
        ("runtime", {"runner": "human"}, "human"),
    ],
)
def test_a_record_that_is_not_a_judge_transcript_is_refused(section, fields, message):
    """The seal says 'review, transcript, grade B', so the record must not say something else."""
    rec = _vcr_record("ref-window-deploy", "pass")
    rec["predicate"][section].update(fields)
    with pytest.raises(VCRError, match=message):
        entry_from_vcr_v01(rec)


def test_a_transcript_digest_is_accepted_under_its_own_name():
    rec = _vcr_record("ref-window-deploy", "pass")
    rec["predicate"]["evidence"]["kind"] = "transcript-digest"
    assert entry_from_vcr_v01(rec).evidence.kind is EvidenceKind.TRANSCRIPT_DIGEST


def test_an_ingested_record_is_not_raised_to_agent():
    rec = _vcr_record("ref-window-deploy", "pass")
    assert entry_from_vcr_v01(rec).provenance.authority is Authority.AGENT
    rec["predicate"]["provenance"]["authority"] = "ingested"
    assert entry_from_vcr_v01(rec).provenance.authority is Authority.INGESTED


def _another_judge() -> dict:
    subject = _vcr_record("x", "pass")["subject"][0]
    return {**subject, "name": "operant-j/other", "digest": {"sha256": "sha256:" + sha256_hex(b"other")}}


@pytest.mark.parametrize("name", [None, "my own name"])
@pytest.mark.parametrize("change", ["all", "digest only", "missing"])
def test_a_receipt_about_two_judges_is_refused(tmp_path, change, name):
    first, second = _vcr_record("case-one", "pass"), _vcr_record("case-two", "pass")
    if change == "all":
        second["subject"] = [_another_judge()]
    elif change == "digest only":
        second["subject"][0]["digest"] = _another_judge()["digest"]
    else:
        del second["subject"]
    receipt = _write_receipt(tmp_path / "vcr.jsonl", [first, second])
    with pytest.raises(VCRError, match="more than one judge"):
        ingest_operant_j_receipt(receipt, name=name)


def test_a_record_that_names_two_judges_is_refused(tmp_path):
    rec = _vcr_record("case-one", "pass")
    rec["subject"].append(_another_judge())
    with pytest.raises(VCRError, match="more than one judge"):
        ingest_operant_j_receipt(_write_receipt(tmp_path / "vcr.jsonl", [rec]))


@pytest.mark.parametrize("second", ["fail", "pass"])
def test_a_receipt_with_the_same_check_twice_is_refused(tmp_path, second):
    records = [_vcr_record("case-one", "pass"), _vcr_record("case-one", second)]
    with pytest.raises(VCRError, match="operantj/case-one.*more than once"):
        ingest_operant_j_receipt(_write_receipt(tmp_path / "vcr.jsonl", records))


@pytest.mark.parametrize("char", ["\u2028", "\u2029", "\x85"])
def test_only_a_newline_ends_a_record(tmp_path, char):
    """JSON allows these characters unescaped inside a string."""
    rec = _vcr_record("case-one", "pass")
    rec["note"] = f"before{char}after"
    path = tmp_path / "vcr.jsonl"
    path.write_bytes(json.dumps(rec, ensure_ascii=False).encode() + b"\r\n")
    assert read_receipt(path) == [rec]


@pytest.mark.parametrize(
    "runner",
    [
        *("human/alice", "human:alice", "human@v1", "Human", "HUMAN/x", " human", "guard/x", "Guard:x"),
        *("operant-j/human@v1", "operant-j/Guard@v1", "operant-j", "operant-j/agy", "operant-j/a/b@v1"),
        *("other/agy@v1", "operant-j/agy@v1\n", "", None, ["operant-j/agy@v1"]),
    ],
)
def test_only_an_operant_j_runner_counts_as_a_judge(runner):
    rec = _vcr_record("case-one", "pass")
    rec["predicate"]["runtime"]["runner"] = runner
    with pytest.raises(VCRError, match="runner"):
        entry_from_vcr_v01(rec)


@pytest.mark.parametrize(
    "value", ["human/alice", "human:alice", "human@x", "Human", " human ", "guard/x", ["human"], {}]
)
@pytest.mark.parametrize("field", ["kind", "category"])
def test_a_check_by_a_human_or_guard_is_refused_in_any_spelling(field, value):
    rec = _vcr_record("case-one", "pass")
    rec["predicate"]["check"][field] = value
    with pytest.raises(VCRError, match=f"check.{field}"):
        entry_from_vcr_v01(rec)


@pytest.mark.parametrize("provenance", [None, [], "ingested", 1, {}, {"authority": None}])
def test_a_record_without_a_usable_provenance_is_refused(provenance):
    rec = _vcr_record("case-one", "pass")
    rec["predicate"]["provenance"] = provenance
    with pytest.raises(VCRError, match="provenance"):
        entry_from_vcr_v01(rec)


@pytest.mark.parametrize("authority", ["Ingested", "ingested ", ["ingested"], "someone"])
def test_an_unknown_authority_is_not_sealed_as_agent(authority):
    rec = _vcr_record("case-one", "pass")
    rec["predicate"]["provenance"]["authority"] = authority
    with pytest.raises(VCRError, match="authority"):
        entry_from_vcr_v01(rec)


@pytest.mark.parametrize("name", [None, "my own name"])
@pytest.mark.parametrize("subject", [[], {}, None, "a judge", ["a judge"], [None]])
def test_a_receipt_without_one_subject_object_is_refused(tmp_path, subject, name):
    rec = _vcr_record("case-one", "pass")
    rec["subject"] = subject
    with pytest.raises(VCRError, match="subject"):
        ingest_operant_j_receipt(_write_receipt(tmp_path / "vcr.jsonl", [rec]), name=name)


@pytest.mark.parametrize("judge", [["a"], None, "", 1, {}])
def test_a_judge_without_a_name_needs_one_from_the_caller(tmp_path, judge):
    rec = _vcr_record("case-one", "pass")
    rec["subject"][0]["name"] = judge
    receipt = _write_receipt(tmp_path / "vcr.jsonl", [rec])
    with pytest.raises(VCRError, match="name"):
        ingest_operant_j_receipt(receipt)
    subject, _ = ingest_operant_j_receipt(receipt, name="my own name")
    assert subject.name == "my own name"


def test_a_name_other_than_the_judges_is_refused(tmp_path):
    receipt = _write_receipt(tmp_path / "vcr.jsonl", [_vcr_record("case-one", "pass")])
    judge = ingest_operant_j_receipt(receipt)[0].name
    assert ingest_operant_j_receipt(receipt, name=judge)[0].name == judge
    for other in ("my own name", judge.upper(), f"{judge} ", ""):
        with pytest.raises(VCRError, match="is about"):
            ingest_operant_j_receipt(receipt, name=other)


@pytest.mark.parametrize(
    ("section", "field", "value", "message"),
    [
        ("runtime", "env_digest", "sha256:" + sha256_hex(b"other judge"), "env_digest"),
        ("runtime", "env_digest", None, "env_digest"),
        ("runtime", "env_digest", {"sha256": sha256_hex(b"judge-subject")}, "env_digest"),
        ("runtime", "runner", "operant-j/ollama@v1", "runner"),
        ("runtime", "ran_at", "2026-08-19T00:00:00Z", "ran_at"),
        ("check", "version", "another-probe", "check.version"),
        ("check", "config_ref", {"sha256": sha256_hex(b"another docket")}, "check.config_ref"),
        ("check", "config_ref", None, "check.config_ref"),
    ],
)
def test_rows_of_another_run_are_refused(tmp_path, section, field, value, message):
    """The subject alone can be copied; the rest of the row must fit it as well."""
    first, second = _vcr_record("case-one", "pass"), _vcr_record("case-two", "pass")
    second["predicate"][section][field] = value
    for records in ([first, second], [second, first]):
        with pytest.raises(VCRError, match=message):
            ingest_operant_j_receipt(_write_receipt(tmp_path / "vcr.jsonl", records))


def test_a_receipt_must_say_which_docket_it_used(tmp_path):
    rec = _vcr_record("case-one", "pass")
    del rec["predicate"]["check"]["config_ref"]
    with pytest.raises(VCRError, match="config_ref"):
        ingest_operant_j_receipt(_write_receipt(tmp_path / "vcr.jsonl", [rec]))
