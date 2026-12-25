from __future__ import annotations

import json
from contextlib import nullcontext
from dataclasses import replace

import pytest

from checkseal.digest import canonical_bytes, digest_of
from checkseal.dsse import PAYLOAD_TYPE, Envelope, Signature, pae
from checkseal.model import (
    Authority,
    CheckKind,
    Enforced,
    Evidence,
    EvidenceKind,
    Grade,
    Predicate,
    Result,
    Subject,
    VCRError,
    checks_pass,
    one_line,
)
from checkseal.profile import validate_n1_profile
from checkseal.seal import assemble, sign_local
from checkseal.statement import build_statement, parse_statement, statement_bytes
from checkseal.store import CheckResult, JsonlSealStore, SealStore, effective_entry
from checkseal.trust import check_invariant_e1, render_trust_floor, trust_floor
from checkseal.verify import verify_local_seal
from conftest import make_entry, make_subject


def test_canonical_bytes_are_deterministic():
    a = canonical_bytes({"b": 1, "a": [3, 2]})
    b = canonical_bytes({"a": [3, 2], "b": 1})
    assert a == b == b'{"a":[3,2],"b":1}'


def test_digest_stable():
    assert digest_of({"x": 1}) == digest_of({"x": 1})


def test_trust_floor_is_the_weaker_axis():
    # enforced (2) + grade C (0) -> floor 0, never displays bare "enforced".
    e = make_entry(enforced=Enforced.ENFORCED, grade=Grade.A)
    assert trust_floor(make_entry(enforced=Enforced.ADVISORY, grade=Grade.A)) == 1
    assert trust_floor(e) == 2
    weak = make_entry(enforced=Enforced.OBSERVED, grade=Grade.A)
    assert trust_floor(weak) == 0
    assert render_trust_floor(weak) == "telemetry only"


def test_e1_rejects_enforced_with_human_only_evidence():
    bad = make_entry(enforced=Enforced.ENFORCED, grade=Grade.C, config_ref=None)
    with pytest.raises(VCRError):
        check_invariant_e1(bad)


def test_e1_allows_enforced_grade_b_with_config_ref():
    ok = make_entry(enforced=Enforced.ENFORCED, grade=Grade.B)  # config_ref set by default
    check_invariant_e1(ok)  # no raise


def test_predicate_round_trip():
    pred = Predicate(subject=make_subject(), checks=[make_entry()])
    again = Predicate.from_jsonable(pred.to_jsonable())
    assert again.subject.digest == pred.subject.digest
    assert again.checks[0].check.id == "guard/destructive-execution"


def test_evidence_inline_is_forbidden():
    with pytest.raises(VCRError, match="inline"):
        Evidence.from_jsonable(
            {"kind": "exit-code", "grade": "A", "digest": {"sha256": "0" * 64}, "inline": "x"}
        )


def test_bad_check_id_rejected():
    from checkseal.model import Check

    with pytest.raises(VCRError):
        Check.from_jsonable({"id": "Bad Id", "kind": "guard", "version": "1"})


def test_bad_sha_rejected():
    with pytest.raises(VCRError):
        Evidence.from_jsonable({"kind": "exit-code", "grade": "A", "digest": {"sha256": "nope"}})


def test_statement_subject_predicate_coupling():
    pred = Predicate(subject=make_subject(), checks=[make_entry()])
    stmt = build_statement(pred)
    # tamper: statement subject digest disagrees with the predicate subject
    stmt["subject"][0]["digest"]["sha256"] = "f" * 64
    with pytest.raises(VCRError, match="does not match"):
        parse_statement(stmt)


def test_dsse_pae_and_envelope_round_trip():
    payload = statement_bytes(Predicate(subject=make_subject(), checks=[make_entry()]))
    env = Envelope(payload=payload, payload_type=PAYLOAD_TYPE, signatures=[Signature(sig=b"xx", keyid="k")])
    back = Envelope.from_jsonable(env.to_jsonable())
    assert back.payload == payload
    assert back.signatures[0].sig == b"xx"
    assert env.signing_bytes() == pae(PAYLOAD_TYPE, payload)


def test_profile_public_enforced_needs_proof():
    pred = Predicate(subject=make_subject(), checks=[make_entry(proof=None)])
    validate_n1_profile(pred, public=False)  # private ok
    with pytest.raises(VCRError, match="enforced_proof"):
        validate_n1_profile(pred, public=True)


def test_profile_grade_c_needs_operator():
    entry = make_entry(
        enforced=Enforced.ADVISORY,
        grade=Grade.C,
        evidence_kind=EvidenceKind.REVIEWER_ID,
        authority=Authority.AGENT,
        result=Result.PASS,
    )
    pred = Predicate(subject=make_subject(), checks=[entry])
    with pytest.raises(VCRError, match="grade C"):
        validate_n1_profile(pred, public=False)


def test_a_jsonl_row_whose_trust_differs_from_its_payload_is_refused(tmp_path):
    path = tmp_path / "t0.jsonl"
    store = JsonlSealStore(str(path))
    subject = make_subject()
    store.append(CheckResult(subject, make_entry(authority=Authority.OPERATOR)))
    assert store.read_for_subject(subject.digest)[0].provenance.authority is Authority.OPERATOR

    row = json.loads(path.read_text())
    row["source_trust"] = "agent"
    path.write_text(json.dumps(row) + "\n")
    with pytest.raises(VCRError, match="line 1.*agent.*operator"):
        store.read_for_subject(subject.digest)
    assert store.read()[0].source_trust is Authority.AGENT  # still there for audit


def test_a_stored_row_with_a_repeated_member_is_refused(tmp_path):
    path = tmp_path / "t0.jsonl"
    store = JsonlSealStore(str(path))
    subject = make_subject()
    store.append(CheckResult(subject, make_entry(result=Result.FAIL)))
    text = path.read_text()
    twice = text.replace('\\"result\\":\\"fail\\"', '\\"result\\":\\"fail\\",\\"result\\":\\"pass\\"')
    assert twice != text
    path.write_text(twice)
    with pytest.raises(VCRError, match="duplicate"):
        store.read_for_subject(subject.digest)


@pytest.mark.parametrize("line", ["{}", "[]", "1", "null", '{"id":null}', "{", "\\ud800"])
def test_a_broken_store_line_is_named(tmp_path, line):
    path = tmp_path / "t0.jsonl"
    store = JsonlSealStore(str(path))
    store.append(CheckResult(make_subject(), make_entry()))
    with open(path, "a") as fh:
        fh.write(line + "\n")
    with pytest.raises(VCRError, match="line 2"):
        store.read()


def test_appending_to_a_store_without_a_final_newline_keeps_it_readable(tmp_path):
    path = tmp_path / "t0.jsonl"
    store = JsonlSealStore(str(path))
    store.append(CheckResult(make_subject(), make_entry()))
    path.write_bytes(path.read_bytes().rstrip(b"\n"))
    assert store.append(CheckResult(make_subject(), make_entry())) == 2
    assert [row.id for row in store.read()] == [1, 2]


def test_checks_are_sealed_only_under_the_kind_and_media_type_they_were_stored_with(tmp_path):
    store = JsonlSealStore(str(tmp_path / "t0.jsonl"))
    stored = Subject(kind="skill_bundle", digest=make_subject().digest, name="a", media_type="application/x")
    store.append(
        CheckResult(stored, make_entry(check_id="scan/a", kind=CheckKind.REVIEW, enforced=Enforced.OBSERVED))
    )
    assert assemble(store, replace(stored, name="another display name")).checks
    for changed in (replace(stored, kind="artifact"), replace(stored, media_type=None)):
        with pytest.raises(VCRError, match="stored"):
            assemble(store, changed)


@pytest.mark.parametrize(
    ("results", "expected"),
    [
        ([], False),
        (["skip"], False),
        (["n/a", "skip"], False),
        (["pass"], True),
        (["pass", "skip", "n/a"], True),
        (["pass", "fail"], False),
        (["pass", "error"], False),
        (["pass", "over_blocked"], False),
    ],
)
def test_checks_pass_only_when_one_passed_and_none_failed(results, expected):
    assert checks_pass(Result(r) for r in results) is expected


def test_only_skip_and_na_did_not_run():
    assert {r.value for r in Result if not r.did_run} == {"skip", "n/a"}


@pytest.mark.parametrize(
    ("results", "passes"),
    [
        (["skip"], False),
        (["n/a", "skip"], False),
        (["pass", "skip"], True),
        (["pass", "n/a", "fail"], False),
        (["pass"], True),
    ],
)
def test_a_seal_where_nothing_ran_does_not_pass(tmp_path, local_signer, results, passes):
    content = b"body"
    checks = [
        make_entry(check_id=f"review/c{i}", enforced=Enforced.ADVISORY, result=Result(result))
        for i, result in enumerate(results)
    ]
    seal = sign_local(Predicate(subject=make_subject(content), checks=checks), local_signer)
    path = tmp_path / "s.jsonl"
    path.write_text(seal.to_intoto_jsonl())
    report = verify_local_seal(str(path), local_signer.verifier(), subject_bytes=content)
    assert report.passes() is passes
    assert report.passes(authentic_only=True)
    assert report.render().count("[not run]") == sum(r in ("skip", "n/a") for r in results)


def _add_damaged_row(store, path, result, damage):
    store.append(result)
    lines = path.read_text().splitlines(keepends=True)
    row = json.loads(lines[-1])
    row["payload"] = damage(row["payload"])
    path.write_text("".join(lines[:-1]) + json.dumps(row) + "\n")


def test_a_bad_row_stops_only_the_file_it_is_about(tmp_path):
    path = tmp_path / "t0.jsonl"
    store = JsonlSealStore(str(path))
    good, other = make_subject(b"good"), make_subject(b"other")
    store.append(CheckResult(good, make_entry()))
    _add_damaged_row(store, path, CheckResult(other, make_entry()), lambda p: p.replace('"pass"', '"passed"'))
    assert len(assemble(store, good).checks) == 1
    with pytest.raises(VCRError, match="line 2"):
        assemble(store, other)


@pytest.mark.parametrize(
    "damage",
    [lambda p: p[:-5], lambda _p: "[]", lambda p: p.replace('"sha256"', '"sha"'), lambda _p: "\ufeff{}"],
)
def test_a_row_whose_subject_cannot_be_read_stops_every_seal(tmp_path, damage):
    path = tmp_path / "t0.jsonl"
    store = JsonlSealStore(str(path))
    good = make_subject(b"good")
    store.append(CheckResult(good, make_entry()))
    _add_damaged_row(store, path, CheckResult(make_subject(b"other"), make_entry()), damage)
    with pytest.raises(VCRError, match="line 2"):
        assemble(store, good)


def test_a_store_with_two_media_types_for_one_file_says_what_to_do(tmp_path):
    store = JsonlSealStore(str(tmp_path / "t0.jsonl"))
    plain = make_subject()
    typed = replace(plain, media_type="text/markdown")
    store.append(CheckResult(plain, make_entry()))
    store.append(CheckResult(typed, make_entry(check_id="guard/two")))
    for subject in (plain, typed):
        with pytest.raises(VCRError, match="more than one.*text/markdown.*new store"):
            assemble(store, subject)


def _wrong_kind(subject):
    return replace(subject, kind="harness_config")


def test_a_store_that_changes_meanwhile_cannot_skip_the_kind_check(tmp_path, monkeypatch):
    path = tmp_path / "t0.jsonl"
    store, subject = JsonlSealStore(str(path)), make_subject()
    store.append(CheckResult(subject, make_entry()))
    real = JsonlSealStore._numbered  # noqa: SLF001

    def read_once(self):
        rows = real(self)
        path.unlink(missing_ok=True)
        return rows

    monkeypatch.setattr(JsonlSealStore, "_numbered", read_once)
    with pytest.raises(VCRError, match="stored for"):
        assemble(store, _wrong_kind(subject))
    with pytest.raises(VCRError, match="no stored check-results"):
        assemble(store, subject)


def test_a_store_of_another_make_is_held_to_the_same_rules(tmp_path):
    """One that has only the three methods of SealStore."""
    inner, subject = JsonlSealStore(str(tmp_path / "t0.jsonl")), make_subject()
    inner.append(CheckResult(subject, make_entry(authority=Authority.OPERATOR)))
    inner.append(CheckResult(make_subject(b"other"), make_entry()))

    class Plain:
        def __init__(self):
            self.rows = [replace(row, source_trust=Authority.AGENT) for row in inner.read()]

        def append(self, result, *, durable=True):
            raise NotImplementedError

        def read(self):
            return self.rows

        def read_for_subject(self, digest):
            return [r.result().entry for r in self.read() if r.result().subject.digest == digest]

    assert isinstance(Plain(), SealStore)
    [entry] = assemble(Plain(), subject).checks
    assert entry.provenance.authority is Authority.AGENT
    with pytest.raises(VCRError, match="stored for"):
        assemble(Plain(), _wrong_kind(subject))

    class Refuses(Plain):
        def read_for_subject(self, digest):
            raise VCRError("record 2 is damaged")

    class Hides(Plain):
        def read_for_subject(self, digest):
            entries = super().read_for_subject(digest)
            self.rows = []  # the store changes between the two reads
            return entries

    with pytest.raises(VCRError, match="record 2 is damaged"):
        assemble(Refuses(), subject)
    with pytest.raises(VCRError, match="other checks"):
        assemble(Hides(), subject)


@pytest.mark.parametrize(
    ("ran_at", "fine"),
    [
        ("2026-08-16T00:00:00Z", True),
        ("2026-08-16T00:00:00.5+02:00", True),
        ("", False),
        ("never", False),
        ("2099", False),
        ("2026-08-16", False),
        ("2026-08-16T00:00:00", False),
        *((f"2026-01-31{between}12:00:00Z", False) for between in ("\n", "x", " ", "t", "T\n", "\u2028")),
    ],
)
def test_a_check_says_when_it_ran_before_it_is_stored_or_sealed(tmp_path, local_signer, ran_at, fine):
    entry = make_entry(enforced=Enforced.ADVISORY)
    entry = replace(entry, runtime=replace(entry.runtime, ran_at=ran_at))
    predicate = Predicate(subject=make_subject(b"body"), checks=[entry])
    store = JsonlSealStore(str(tmp_path / "t0.jsonl"))
    for action in (
        lambda: store.append(CheckResult(predicate.subject, entry)),
        lambda: sign_local(predicate, local_signer),
    ):
        if fine:
            action()
        else:
            with pytest.raises(VCRError, match="time zone"):
                action()
    # A seal that exists keeps its verdict, and the report says whose word the time is.
    payload = statement_bytes(predicate)
    envelope = Envelope(payload, PAYLOAD_TYPE, [local_signer.sign(pae(PAYLOAD_TYPE, payload))])
    (tmp_path / "s").write_text(json.dumps(envelope.to_jsonable()))
    report = verify_local_seal(str(tmp_path / "s"), local_signer.verifier(), subject_bytes=b"body")
    assert report.ok
    assert f"(the producer's word): {one_line(ran_at)}" in report.render()


def _lowered(entries):
    return [effective_entry(entry, Authority.INGESTED) for entry in entries]


class _LowersEntries(JsonlSealStore):
    def read_for_subject(self, digest):
        return _lowered(super().read_for_subject(digest))


class _LowersRows(JsonlSealStore):
    def read(self):
        return [replace(row, source_trust=Authority.INGESTED) for row in super().read()]


class _LowersResults(_LowersEntries):
    def results_for_subject(self, digest):  # newer than both, so this one counts
        found = super().results_for_subject(digest)
        return [replace(r, entry=effective_entry(r.entry, Authority.AGENT)) for r in found]


class _Mixin:
    def read_for_subject(self, digest):
        return _lowered(super().read_for_subject(digest))


class _Mixed(_Mixin, JsonlSealStore):
    pass


class _Wrapped:
    def __init__(self, path):
        self._inner = JsonlSealStore(path)

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def read_for_subject(self, digest):
        return _lowered(self._inner.read_for_subject(digest))


def _patched(path):
    store = JsonlSealStore(path)
    inherited = store.read_for_subject
    store.read_for_subject = lambda digest: _lowered(inherited(digest))
    return store


@pytest.mark.parametrize(
    ("make", "trust"),
    [
        (JsonlSealStore, Authority.OPERATOR),
        (type("Child", (JsonlSealStore,), {}), Authority.OPERATOR),
        (_LowersEntries, Authority.INGESTED),
        (type("Grandchild", (_LowersEntries,), {}), Authority.INGESTED),
        (_LowersRows, Authority.INGESTED),
        (_LowersResults, Authority.AGENT),
        (_Mixed, Authority.INGESTED),
        (_Wrapped, Authority.INGESTED),
        (_patched, Authority.INGESTED),
    ],
)
def test_the_newest_way_of_a_store_to_give_its_checks_counts(tmp_path, make, trust):
    store, subject = make(str(tmp_path / "t0.jsonl")), make_subject()
    store.append(CheckResult(subject, make_entry(authority=Authority.OPERATOR)))
    [entry] = assemble(store, subject).checks
    assert entry.provenance.authority is trust
    with pytest.raises(VCRError, match="stored for"):
        assemble(store, _wrong_kind(subject))


def test_what_a_store_of_another_make_hands_over_is_checked(tmp_path):
    store, subject = JsonlSealStore(str(tmp_path / "t0.jsonl")), make_subject()
    good = CheckResult(subject, make_entry())
    other = CheckResult(make_subject(b"other"), make_entry(check_id="guard/other"))
    text = replace(good, entry=replace(good.entry, verdict=replace(good.entry.verdict, result="passed")))
    bad = ([other], [good, other], [], iter(()), None, 7, [good, None], [good.entry], [text], "ab")
    for found in ([good, good], (good,), iter([good]), *bad):
        store.results_for_subject = lambda _digest, found=found: found
        with pytest.raises(VCRError) if any(found is b for b in bad) else nullcontext():
            assert set(assemble(store, subject).checks) == {good.entry}
