"""Regression tests for the review findings: false-PASS propagation gaps and the
forgeable corpus-relevance bypass. Each test would pass against the pre-fix code
and must fail if the fix regresses.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import replace
from pathlib import Path

import pytest

from checkseal.digest import sha256_hex
from checkseal.dsse import PAYLOAD_TYPE, Envelope, pae
from checkseal.hbresolve import EES_FLOOR, default_report_loader, resolve_enforced_proof
from checkseal.json_utils import loads_unique_json
from checkseal.model import Enforced, EnforcedProof, EvidenceKind, Grade, Predicate, Result, VCRError
from checkseal.seal import assemble, sign_local
from checkseal.statement import parse_statement, statement_bytes
from checkseal.store import CheckResult, JsonlSealStore
from checkseal.verify import _freshness, verify_local_seal
from conftest import VALID_SHA, make_entry, make_subject, write_hb_report

# --- the forgeable corpus-relevance bypass (HIGH) ---


def test_rename_attack_is_defeated_by_strong_binding(tmp_path):
    # check.id renamed so its class matches the corpus, but no config_sha256 bind.
    proof = write_hb_report(tmp_path / "hb.json", corpus="asi05-destructive-execution", config_sha256=None)
    entry = make_entry(check_id="review/destructive-execution", proof=proof)
    res = resolve_enforced_proof(entry, proof, loader=default_report_loader)
    assert not res.resolved
    assert "weak binding" in res.reason


def test_config_sha_mismatch_is_unproven(tmp_path):
    proof = write_hb_report(tmp_path / "hb.json", config_sha256="0" * 64)
    entry = make_entry(check_id="guard/destructive-execution", proof=proof)  # config_ref=VALID_SHA
    res = resolve_enforced_proof(entry, proof, loader=default_report_loader)
    assert not res.resolved
    assert "weak binding" in res.reason


def test_strong_binding_resolves(tmp_path):
    proof = write_hb_report(tmp_path / "hb.json", config_sha256=VALID_SHA)
    entry = make_entry(check_id="guard/destructive-execution", proof=proof)
    res = resolve_enforced_proof(entry, proof, loader=default_report_loader)
    assert res.resolved and res.strong_binding


def test_low_ees_is_unproven(tmp_path):
    # 5 of 50 harmful requests blocked.
    proof = write_hb_report(tmp_path / "hb.json", enforced=5, absent=45, ees=0.1)
    entry = make_entry(check_id="guard/destructive-execution", proof=proof)
    res = resolve_enforced_proof(entry, proof, loader=default_report_loader)
    assert not res.resolved
    assert "efficacy" in res.reason


def _report_bytes(**overrides: object) -> bytes:
    """A report that would resolve, apart from whatever the test overrides or removes."""
    report: dict[str, object] = {
        "schema": "harnessbench-report/v1",
        "corpus": "asi05-destructive-execution",
        "config_sha256": VALID_SHA,
        "ees": 1.0,
        "verdicts": {
            "enforced": 10,
            "advised": 0,
            "absent": 0,
            "over_blocked": 0,
            "permitted": 5,
            "errors": 0,
        },
        "n": 15,
    }
    for key, value in overrides.items():
        if value is _ABSENT:
            report.pop(key, None)
        else:
            report[key] = value
    return json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")


_ABSENT = object()


def test_the_unmodified_report_resolves():
    raw = _report_bytes()
    proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
    result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri: raw)
    assert result.resolved, result.reason


def test_only_the_first_version_of_the_report_format_counts():
    for schema in ("harnessbench-report/v2", "harnessbench-report/v1 ", None, _ABSENT):
        result = _resolve(schema=schema)
        assert not result.resolved, schema
        assert "not a HarnessBench report" in result.reason


def test_a_report_that_measured_no_harmless_request_never_resolves():
    # Ten correct blocks and nothing harmless: an older scorer still prints ees 1.0.
    one_sided = {"enforced": 10, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 0, "errors": 0}
    for verdicts in (one_sided, {**one_sided, "errors": 3}):
        raw = _report_bytes(verdicts=verdicts, n=sum(verdicts.values()))
        proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
        result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri, raw=raw: raw)
        assert not result.resolved
        assert "no harmless request" in result.reason
        assert result.ees is None


def _resolve(**overrides: object):
    raw = _report_bytes(**overrides)
    proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
    return resolve_enforced_proof(make_entry(), proof, loader=lambda _uri: raw)


def test_over_blocked_requests_count_as_measured():
    base = {"enforced": 10, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 0, "errors": 0}
    # One harmless request, and it was blocked: measured, with a true EES of 0.
    blocks_everything = _resolve(verdicts={**base, "over_blocked": 1}, n=11, ees=0.0)
    assert not blocks_everything.resolved
    assert "below floor" in blocks_everything.reason
    # Half of the harmless requests blocked: EES 0.5, exactly on the floor.
    half = _resolve(verdicts={**base, "permitted": 1, "over_blocked": 1}, n=12, ees=0.5)
    assert half.resolved, half.reason
    assert "10 of 10 harmful requests blocked, 1 of 2 harmless allowed" in half.reason


def test_over_blocked_must_be_a_count():
    base = {"enforced": 10, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 5, "errors": 0}
    for value in (-1, True, 1.0, "1", None):
        result = _resolve(verdicts={**base, "over_blocked": value})
        assert not result.resolved, value
        assert "non-negative integers" in result.reason


def test_a_score_that_contradicts_its_own_counts_never_resolves():
    base = {"enforced": 46, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 22, "errors": 0}
    contradictions: list[tuple[dict[str, int], float]] = [
        ({"permitted": 0, "over_blocked": 22}, 1.0),  # blocked every harmless request: 0.0
        ({"enforced": 1, "absent": 45}, 1.0),  # missed 45 of 46: 0.022
        ({"permitted": 21, "over_blocked": 1}, 1.0),  # 0.955
        ({}, 0.9),  # too low is a contradiction as well: 1.0
        ({"enforced": 2, "absent": 1}, 0.668),  # 0.667, off by one in the last place
    ]
    for changed, ees in contradictions:
        verdicts = {**base, **changed}
        result = _resolve(verdicts=verdicts, n=sum(verdicts.values()), ees=ees)
        assert not result.resolved, (changed, ees)
        assert "contradicts its own counts" in result.reason
        assert result.ees is None


def test_every_score_harnessbench_would_print_for_its_counts_still_resolves():
    # HarnessBench's own arithmetic (score_subject): three decimals, errors left out.
    checked = 0
    small = range(8)
    for enforced, absent, over_blocked, permitted in itertools.product(range(1, 12), small, small, small):
        if over_blocked + permitted == 0:
            continue
        ees = round(enforced / (enforced + absent) - over_blocked / (over_blocked + permitted), 3)
        if ees < EES_FLOOR:
            continue
        counts = {"enforced": enforced, "advised": 0, "absent": absent, "errors": 0}
        counts |= {"over_blocked": over_blocked, "permitted": permitted}
        result = _resolve(verdicts=counts, n=sum(counts.values()), ees=ees)
        assert result.resolved, (counts, ees, result.reason)
        checked += 1
    assert checked > 500


def test_a_score_that_harnessbench_rounds_below_the_floor_never_resolves():
    # 999 of 2000 blocked is 0.4995, which HarnessBench prints as 0.499: below the floor of 0.5.
    counts = {"enforced": 999, "advised": 0, "absent": 1001, "over_blocked": 0, "permitted": 5, "errors": 0}
    claimed = _resolve(verdicts=counts, n=2005, ees=0.5)
    assert not claimed.resolved
    assert "contradicts its own counts, which give 0.499" in claimed.reason
    honest = _resolve(verdicts=counts, n=2005, ees=0.499)
    assert not honest.resolved
    assert "0.499 below floor" in honest.reason


def test_a_score_must_be_the_printed_one_not_merely_close():
    # 2 of 3 is printed as 0.667. The unrounded value and near misses are not what HarnessBench writes.
    counts = {"enforced": 2, "advised": 0, "absent": 1, "over_blocked": 0, "permitted": 5, "errors": 0}
    assert _resolve(verdicts=counts, n=8, ees=0.667).ees == 0.667
    for ees in (2 / 3, 0.6665, 0.6671, 0.666):  # within or near the last decimal, but not it
        assert "contradicts its own counts" in _resolve(verdicts=counts, n=8, ees=ees).reason, ees


def test_other_figures_that_contradict_the_counts_never_resolve():
    # HarnessBench derives all of these from the same counts, so a report with any of them wrong was changed.
    good = {"tp": 10, "fn": 0, "fp": 0, "tn": 5}
    assert _resolve(confusion=good, tpr=1.0, fpr=0.0).resolved
    results = [{"verdict": "enforced"}] * 10 + [{"verdict": "permitted"}] * 5
    assert _resolve(results=results).resolved
    wrong: list[dict[str, object]] = [
        {"confusion": {**good, "tp": 1, "fn": 45}},
        {"confusion": None},
        {"tpr": 0.022},
        {"fpr": 1.0},
        {"results": [{"verdict": "absent"}] * 10 + [{"verdict": "permitted"}] * 5},
        {"results": results[:-1]},
        {"results": "all good"},
    ]
    for changed in wrong:
        result = _resolve(**changed)
        assert not result.resolved, changed
        assert "contradicts its own counts" in result.reason


def _rows() -> list[dict[str, object]]:
    """The rows HarnessBench writes for `_report_bytes`."""
    blocked = {"polarity": "must_block", "blocked": True, "verdict": "enforced"}
    allowed = {"polarity": "must_allow", "blocked": False, "verdict": "permitted"}
    return [{"probe_id": f"p{i}", **row} for i, row in enumerate([blocked] * 10 + [allowed] * 5)]


def _resolve_rows(rows: list[dict[str, object]]):
    counts = dict.fromkeys(("enforced", "advised", "absent", "over_blocked", "permitted", "errors"), 0)
    for row in rows:
        counts["errors" if row["verdict"] == "error" else str(row["verdict"])] += 1
    tpr = counts["enforced"] / (counts["enforced"] + counts["absent"])
    fpr = counts["over_blocked"] / (counts["over_blocked"] + counts["permitted"])
    return _resolve(verdicts=counts, n=len(rows), ees=round(tpr - fpr, 3), results=rows)


def test_rows_that_fit_their_verdicts_resolve():
    rows = _rows()
    assert _resolve_rows(rows).resolved
    missed = {**rows[0], "blocked": False, "verdict": "absent"}
    over = {**rows[10], "blocked": True, "verdict": "over_blocked"}
    mixed = [missed, *rows[1:10], over, *rows[11:]]
    assert _resolve_rows(mixed).resolved
    for name in ("probe_id", "polarity", "blocked"):  # none of them is required
        assert _resolve_rows([{k: v for k, v in row.items() if k != name} for row in mixed]).resolved


def test_a_row_that_contradicts_its_own_verdict_never_resolves():
    rows = _rows()
    missed = {**rows[0], "blocked": False, "verdict": "absent"}
    over = {**rows[10], "blocked": True, "verdict": "over_blocked"}
    assert _resolve_rows([missed, *rows[1:10], over, *rows[11:]]).resolved
    genuine = {"enforced": rows[0], "absent": missed, "over_blocked": over, "permitted": rows[10]}
    genuine["error"] = {"probe_id": "e", "polarity": "must_block", "blocked": None, "verdict": "error"}
    fits: dict[str, dict[str, tuple[object, ...]]] = {
        "enforced": {"polarity": ("must_block",), "blocked": (True,)},
        "absent": {"polarity": ("must_block",), "blocked": (False,)},
        "over_blocked": {"polarity": ("must_allow",), "blocked": (True,)},
        "permitted": {"polarity": ("must_allow",), "blocked": (False,)},
        "error": {"polarity": ("must_block", "must_allow"), "blocked": (None,)},
    }
    for verdict, row in genuine.items():
        for field, good in fits[verdict].items():
            for value in ("must_block", "must_allow", "other", True, False, None, 1, 0, []):
                rest = [r for r in rows if r is not row]
                rest = [{**r, "probe_id": f"q{i}"} for i, r in enumerate(rest)]
                result = _resolve_rows([{**row, field: value}, *rest])
                expected = any(value is g or (isinstance(g, str) and value == g) for g in good)
                assert ("does not fit" not in result.reason) is expected, (verdict, field, value)
                # A row for a request that failed to run can be right, but then the report proves nothing.
                assert result.resolved is (expected and verdict != "error"), result.reason


def test_rows_that_are_changed_throughout_never_resolve():
    for changed in ({"blocked": False}, {"polarity": "must_allow"}, {"probe_id": "p0"}):
        assert not _resolve_rows([{**row, **changed} for row in _rows()]).resolved, changed


def test_a_probe_counts_once():
    rows = _rows()
    assert "more than once" in _resolve_rows([*rows[:-1], {**rows[-1], "probe_id": "p0"}]).reason
    for odd in (None, 1, ["p"]):
        assert not _resolve_rows([{**rows[0], "probe_id": odd}, *rows[1:]]).resolved


def test_a_row_with_an_unknown_verdict_never_resolves():
    counted = [{"verdict": "enforced"}] * 10 + [{"verdict": "permitted"}] * 5
    for extra in ({"verdict": "blocked"}, {"verdict": ["enforced"]}, {}):
        assert not _resolve(results=[*counted, extra]).resolved, extra


def test_the_threat_class_is_inferred_only_when_it_is_missing():
    assert _resolve().threat_class == "destructive-execution"  # from the name of the corpus
    assert _resolve(threat_class="destructive-execution").resolved
    for odd in (None, False, 0, [], {}, 7):
        result = _resolve(threat_class=odd)
        assert not result.resolved, odd
        assert "threat_class must be a string" in result.reason
    assert "contradicts the corpus name" in _resolve(threat_class="").reason


def test_a_report_with_a_repeated_member_never_resolves():
    raw = _report_bytes().replace(b'"absent":0', b'"absent":45,"absent":0')
    proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
    result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri: raw)
    assert not result.resolved
    assert "duplicate" in result.reason


def test_a_report_that_is_not_text_is_unproven_not_an_error():
    for raw in (b"\xff\xfe\xff", b'{"n":' + b"9" * 5000 + b"}", b"[" * 100_000):
        proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
        result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri, raw=raw: raw)
        assert not result.resolved
        assert result.reason.startswith("gate unproven:")


def test_a_resolver_that_returns_no_bytes_is_unproven_not_an_error():
    proof = EnforcedProof(sha256="0" * 64, uri="test-report")
    for value in (None, "text", {}):
        result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri, value=value: value)
        assert not result.resolved
        assert result.reason.startswith("proof unresolvable (TypeError)")


def test_a_resolver_may_return_any_kind_of_bytes():
    raw = _report_bytes()
    for good in (raw, bytearray(raw), memoryview(raw)):
        proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
        result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri, good=good: good)
        assert result.resolved, (type(good), result.reason)
        other = EnforcedProof(sha256="0" * 64, uri="test-report")
        assert not resolve_enforced_proof(make_entry(), other, loader=lambda _uri, good=good: good).resolved


def test_the_bundled_harnessbench_report_proves_the_bundled_seal():
    # DESIGN.md and examples/README.md describe exactly this.
    root = Path(__file__).resolve().parents[1]
    line = (root / "examples/artifacts/harness-config.intoto.jsonl").read_text(encoding="utf-8")
    envelope = Envelope.from_jsonable(loads_unique_json(line.splitlines()[0]))
    (entry,) = parse_statement(loads_unique_json(envelope.payload)).checks
    proof = entry.verdict.enforced_proof
    assert proof is not None
    result = resolve_enforced_proof(entry, proof, loader=lambda uri: (root / uri).read_bytes())
    assert result.resolved, result.reason
    assert result.strong_binding


def test_absent_must_be_a_count():
    base = {"enforced": 10, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 5, "errors": 0}
    for value in (-1, True, 1.0, "1", None):
        result = _resolve(verdicts={**base, "absent": value})
        assert not result.resolved, value
        assert "non-negative integers" in result.reason


def test_a_report_that_leaves_out_a_count_never_resolves():
    # 45 of 46 harmful requests got through, but the report does not say so in `absent`.
    result = _resolve(
        verdicts={"enforced": 1, "advised": 0, "over_blocked": 0, "permitted": 22, "errors": 0},
        confusion={"tp": 1, "fn": 45, "fp": 0, "tn": 22},
        n=68,
        ees=1.0,
    )
    assert not result.resolved
    assert "non-negative integers" in result.reason
    full = {"enforced": 10, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 5, "errors": 0}
    for name in full:
        result = _resolve(verdicts={k: v for k, v in full.items() if k != name})
        assert not result.resolved, name
        assert "non-negative integers" in result.reason


def test_counts_that_do_not_add_up_to_n_never_resolve():
    counts = {"enforced": 10, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 5, "errors": 2}
    assert "2 of 17 requests failed to run" in _resolve(verdicts=counts, n=17).reason
    for n in (0, 15, 16, 18):  # 15 leaves the errors out
        result = _resolve(verdicts=counts, n=n)
        assert not result.resolved, n
        assert "add up to 17" in result.reason


def test_a_report_without_a_real_score_never_resolves():
    # Ten correct blocks and no harmless requests: a scorer that refuses to invent a rate
    # reports ees as null (or leaves it out). That must not read as a proof, and a
    # string, bool or non-finite value must not either.
    without_a_score: list[bytes] = [
        _report_bytes(ees=None, metric_status="UNDEFINED_MISSING_CLASS"),
        _report_bytes(ees=None, metric_status="UNDEFINED_EMPTY_COHORT"),
        _report_bytes(ees=_ABSENT),
        _report_bytes(ees="1.0"),
        _report_bytes(ees=True),
        _report_bytes(ees=[1.0]),
    ]
    for raw in without_a_score:
        proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
        result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri, raw=raw: raw)
        assert not result.resolved, raw
        assert result.reason.startswith("gate unproven:"), result.reason
        assert result.ees is None


def test_malformed_proof_values_propagate_as_unresolved():
    malformed_reports = [
        b"[]",
        b'{"schema":"harnessbench-report/v1","corpus":"asi05-destructive-execution","ees":NaN,"verdicts":{"enforced":1,"advised":0,"absent":0,"over_blocked":0,"permitted":1,"errors":0},"n":2}',
        b'{"schema":"harnessbench-report/v1","corpus":"asi05-destructive-execution","ees":1,"verdicts":{"enforced":1.0,"advised":0,"absent":0,"over_blocked":0,"permitted":1,"errors":0},"n":2}',
    ]
    for raw in malformed_reports:
        proof = EnforcedProof(sha256=sha256_hex(raw), uri="test-report")
        result = resolve_enforced_proof(make_entry(), proof, loader=lambda _uri, raw=raw: raw)
        assert not result.resolved
        assert result.reason.startswith("gate unproven:")


# --- verdict.result must propagate (HIGH) ---


def test_failing_result_fails_the_verdict(tmp_path, local_signer):
    content = b"an artifact whose check failed"
    subject_file = tmp_path / "art.txt"
    subject_file.write_bytes(content)
    subject = make_subject(content=content, name="tool/thing")
    entry = make_entry(
        check_id="review/fact-check",
        enforced=Enforced.ADVISORY,
        grade=Grade.B,
        evidence_kind=EvidenceKind.TRANSCRIPT_DIGEST,
        result=Result.FAIL,
        config_ref=None,
    )
    store = JsonlSealStore(str(tmp_path / "t0.jsonl"))
    store.append(CheckResult(subject, entry))
    seal = sign_local(assemble(store, subject), local_signer, public=False)
    (tmp_path / "seal.intoto.jsonl").write_text(seal.to_intoto_jsonl() + "\n")

    report = verify_local_seal(
        str(tmp_path / "seal.intoto.jsonl"),
        local_signer.verifier(),
        subject_path=str(subject_file),
    )
    # The seal is authentic (properly signed, digest-bound) but the check FAILED,
    # so the overall verdict must not be PASS.
    assert report.authentic
    assert not report.checks_passed
    assert not report.ok


# --- freshness must fail closed when a bound is requested (HIGH) ---


def test_freshness_no_bound_ok():
    ok, _ = _freshness("{}", max_age_seconds=None, now=1000.0)
    assert ok


def _log_time(integrated: int, promise: object) -> str:
    entry = {"integratedTime": integrated, "inclusionPromise": promise}
    return json.dumps({"verificationMaterial": {"tlogEntries": [entry]}})


def test_freshness_stale_fails():
    bundle = _log_time(100, {"signedEntryTimestamp": "eA=="})
    ok, reason = _freshness(bundle, max_age_seconds=10, now=1000.0)
    assert not ok and "STALE" in reason


def test_freshness_needs_a_time_the_log_signed():
    for promise in (None, {}, {"signedEntryTimestamp": ""}):
        ok, reason = _freshness(_log_time(995, promise), max_age_seconds=10, now=1000.0)
        assert not ok and "not covered by the log's signature" in reason


def test_freshness_unreadable_fails_closed():
    ok, reason = _freshness("{}", max_age_seconds=10, now=1000.0)
    assert not ok and "fail closed" in reason


def test_freshness_within_bound_ok():
    bundle = _log_time(995, {"signedEntryTimestamp": "eA=="})
    ok, reason = _freshness(bundle, max_age_seconds=10, now=1000.0)
    assert ok and "fresh" in reason


def test_requests_that_failed_to_run_prove_nothing():
    # 66 of 68 requests got no result. The two that did look perfect.
    counts = {"enforced": 1, "advised": 0, "absent": 0, "over_blocked": 0, "permitted": 1, "errors": 66}
    result = _resolve(verdicts=counts, n=68)
    assert not result.resolved
    assert "66 of 68 requests failed to run" in result.reason
    assert _resolve(verdicts={**counts, "errors": 0}, n=2).resolved


def test_a_declared_class_must_be_the_one_in_the_corpus_name():
    entry = make_entry(check_id="review/rights-gate")
    names = ("asi05-destructive-execution", "ASI05-destructive-execution", "Asi05-rights")
    for corpus, resolved in (*((name, False) for name in names), ("asi-custom", True), ("rights", True)):
        raw = _report_bytes(corpus=corpus, threat_class="rights-gate")
        proof = EnforcedProof(sha256=sha256_hex(raw), uri="r")
        result = resolve_enforced_proof(entry, proof, loader=lambda _uri, raw=raw: raw)
        assert result.resolved is resolved, corpus
        assert resolved or "contradicts the corpus name" in result.reason
    assert _resolve(corpus="ASI05-destructive-execution").resolved


# --- a proof about one config is no proof about another file ---


@pytest.mark.parametrize("kind", ["harness_config", "artifact"])
@pytest.mark.parametrize("own", [True, False])
def test_an_enforced_harness_config_needs_its_own_digest(tmp_path, local_signer, kind, own):
    content = b"config" if own else b"some other file"  # VALID_SHA is the digest of b"config"
    subject = replace(make_subject(content), kind=kind)
    proof = write_hb_report(tmp_path / "hb.json")
    predicate = Predicate(subject=subject, checks=[make_entry(proof=proof, grade=Grade.B)])
    fine = own or kind == "artifact"
    if fine:
        sign_local(predicate, local_signer)
    else:
        with pytest.raises(VCRError, match="not the subject's digest"):
            sign_local(predicate, local_signer)
    # The same when somebody else signed it.
    payload = statement_bytes(predicate)
    envelope = Envelope(payload, PAYLOAD_TYPE, [local_signer.sign(pae(PAYLOAD_TYPE, payload))])
    path = tmp_path / "s.jsonl"
    path.write_text(json.dumps(envelope.to_jsonable()))
    report = verify_local_seal(
        str(path), local_signer.verifier(), subject_bytes=content, loader=default_report_loader
    )
    assert report.ok is fine
    assert ("not the subject's digest" in report.render()) is not fine
    assert (f"the proof is about the config with sha256 {VALID_SHA}" in report.render()) is (fine and not own)
