"""Ingest an OPERANT-J VCR receipt and shape it into a sealable predicate.

OPERANT-J (the judge-lane benchmark) emits Verified-Check Records through vcr-core
(VCR v0.1: ``sha256:``-prefixed digests, one ``check`` per record). CheckSeal consumes
that receipt here and re-expresses each case as a v0.2 ``CheckEntry`` so a judge sitting
can be signed and verified like any other seal. This is a one-way consumer adapter --
the judge lane's counterpart to ``hbresolve.py`` -- and it never changes vcr-core's
records.

The judge lane is honestly OBSERVED: a benchmark watches a judge produce rulings; it
enforces nothing. So every ingested check is ``enforced=observed`` with no
``enforced_proof``, kind ``review`` (a judge is a reviewer), and evidence a transcript
digest at grade B (the judge's output is an immutable transcript, not re-executable).
The adapter REFUSES any receipt that says otherwise: an ``enforced``/``advisory``
record, an ``enforced_proof`` pointer, another evidence kind or grade, or a check made by a
human or a guard is the wrong lane and must not ride out under a judge-run seal. A receipt
covers one judge in one run, and each check once. A sealed judge sitting is therefore tamper-evident and
attributable without re-running it, while claiming exactly the enforcement it has -- none.
A receipt does not say how many rows it had, so one that lost rows cannot be recognized.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .digest import sha256_hex
from .json_utils import loads_unique_json
from .model import (
    Authority,
    CheckEntry,
    CheckKind,
    Enforced,
    EvidenceKind,
    Grade,
    Runner,
    Subject,
    SubjectKind,
    VCRError,
)

# The vcr-core (home-base) predicate OPERANT-J stamps on every receipt record.
VCR_V01_PREDICATE = "https://saagarpatel.dev/schema/vcr/v0.1"
_SHA256_PREFIX = "sha256:"
# What a judge record calls its evidence; both are sealed as a transcript digest.
_EVIDENCE_KINDS = ("judge-verdict-digest", EvidenceKind.TRANSCRIPT_DIGEST.value)
# operant-j/<harness>@<version>, as in every receipt under examples/artifacts.
_JUDGE_RUNNER = re.compile(r"operant-j/([A-Za-z0-9._-]+)@[A-Za-z0-9._-]+")
_NOT_A_JUDGE = (CheckKind.HUMAN.value, CheckKind.GUARD.value)
_SUBJECT_MEDIA_TYPE = "application/x-operant-j-vcr+jsonl"


def _bare_hex(value: Any, ctx: str) -> str:
    """vcr-core writes ``sha256:<hex>``; CheckSeal's model wants bare lowercase 64-hex.

    Validates fail-fast so a malformed receipt is refused at ingest, not at verify time.
    """
    if not isinstance(value, str):
        raise VCRError(f"{ctx}: digest must be a string")
    s = value[len(_SHA256_PREFIX) :] if value.startswith(_SHA256_PREFIX) else value
    s = s.strip().lower()
    if len(s) != 64 or any(c not in "0123456789abcdef" for c in s):
        raise VCRError(f"{ctx}: not a sha256 hex digest ({value!r})")
    return s


def _digest_of(node: Any, ctx: str) -> str:
    if not isinstance(node, dict):
        raise VCRError(f"{ctx}: expected a digest object")
    return _bare_hex(node.get("sha256"), ctx)


def entry_from_vcr_v01(record: dict[str, Any], *, runner: Runner = Runner.FLEET) -> CheckEntry:
    """Translate one vcr-core v0.1 in-toto statement into a v0.2 observed CheckEntry.

    Every field is validated at ingest: the translated record is routed through the
    model's own ``CheckEntry.from_jsonable``, so a malformed receipt (bad check.id,
    missing timestamp, non-hex digest, ...) is refused HERE with VCRError rather than at
    seal time. Also raises VCRError if the record is not a vcr-core v0.1 record, or if it
    claims any enforcement (the judge lane is observed-only) or is anything other than a
    judge's transcript at grade B. An unrecognised enum value (e.g. an unknown verdict
    result) raises ValueError, matching the model's parsing behaviour throughout the library.
    """
    if record.get("predicateType") != VCR_V01_PREDICATE:
        raise VCRError(f"not a vcr-core v0.1 record (predicateType={record.get('predicateType')!r})")
    pred = record.get("predicate")
    if not isinstance(pred, dict):
        raise VCRError("record has no predicate object")
    check = pred.get("check") if isinstance(pred.get("check"), dict) else {}
    verdict = pred.get("verdict") if isinstance(pred.get("verdict"), dict) else {}
    evidence = pred.get("evidence") if isinstance(pred.get("evidence"), dict) else {}
    runtime = pred.get("runtime") if isinstance(pred.get("runtime"), dict) else {}
    provenance = pred.get("provenance")
    assert isinstance(check, dict) and isinstance(verdict, dict)
    assert isinstance(evidence, dict) and isinstance(runtime, dict)

    enforced = verdict.get("enforced")
    if enforced != Enforced.OBSERVED.value:
        raise VCRError(
            f"refusing to seal check {check.get('id')!r} as a judge run: OPERANT-J is an "
            f"observed lane, but this record declares enforced={enforced!r}"
        )
    # An observed record carries no enforced_proof; a proof pointer is the wrong lane.
    if pred.get("enforced_proof") is not None or verdict.get("enforced_proof") is not None:
        raise VCRError(
            f"refusing to seal check {check.get('id')!r}: an observed judge record must not "
            "carry an enforced_proof"
        )

    _require_judge_transcript(check, evidence, runtime)

    # Re-express the v0.1 record as a v0.2 check entry: translate digests to bare hex and
    # fix the judge-lane profile (review / observed / transcript-digest at grade B).
    # from_jsonable then validates check.id, version, ran_at, and digests uniformly.
    check_field: dict[str, Any] = {
        "id": check.get("id"),
        "kind": CheckKind.REVIEW.value,  # a judge is a reviewer
        "version": check.get("version"),
    }
    cref = check.get("config_ref")
    if cref is not None:
        if not isinstance(cref, dict):
            raise VCRError("check.config_ref: expected a digest object")
        check_field["config_ref"] = {"sha256": _bare_hex(cref.get("sha256"), "check.config_ref")}

    # The judge (an agent) asserted the ruling, whatever more the record claims. Never raise
    # a record that says it was only ingested, nor one that does not say who stands behind it.
    if not isinstance(provenance, dict):
        raise VCRError(f"record for check {check.get('id')!r} has no provenance object")
    claimed = provenance.get("authority")
    if claimed not in [a.value for a in Authority]:
        raise VCRError(f"record for check {check.get('id')!r}: unknown provenance.authority {claimed!r}")
    authority = Authority.INGESTED if claimed == Authority.INGESTED.value else Authority.AGENT

    entry_dict: dict[str, Any] = {
        "check": check_field,
        "verdict": {"result": verdict.get("result"), "enforced": Enforced.OBSERVED.value},
        "evidence": {
            "kind": EvidenceKind.TRANSCRIPT_DIGEST.value,  # the judge's output is a transcript
            "grade": Grade.B.value,  # an immutable transcript digest, not re-executable -> B
            "digest": {"sha256": _digest_of(evidence.get("digest"), "evidence.digest")},
        },
        "runtime": {"ran_at": runtime.get("ran_at"), "runner": runner.value},
        "provenance": {
            "authority": authority.value,
            "instruction_boundary": {"kind": "stored_data_not_instructions"},
        },
    }
    return CheckEntry.from_jsonable(entry_dict)


def _require_judge_transcript(
    check: dict[str, Any], evidence: dict[str, Any], runtime: dict[str, Any]
) -> None:
    """Refuse a record that says something other than the fixed values the seal will carry."""
    ctx = f"refusing to seal check {check.get('id')!r} as a judge run"
    grade, kind = evidence.get("grade"), evidence.get("kind")
    if grade != Grade.B.value:
        raise VCRError(f"{ctx}: a judge transcript is grade 'B', but this record has grade {grade!r}")
    if kind not in _EVIDENCE_KINDS:
        raise VCRError(f"{ctx}: evidence kind {kind!r} is not one of {_EVIDENCE_KINDS}")
    # v0.1 has `category` where v0.2 has `kind`, so look at both.
    for field in ("kind", "category"):
        if field in check and (not isinstance(check[field], str) or _names_no_judge(check[field])):
            raise VCRError(f"{ctx}: check.{field} is {check[field]!r}, not a judge")
    runner = runtime.get("runner")
    match = _JUDGE_RUNNER.fullmatch(runner) if isinstance(runner, str) else None
    if match is None or _names_no_judge(match[1]):
        raise VCRError(f"{ctx}: runner {runner!r} does not look like 'operant-j/<harness>@<version>'")


def _names_no_judge(value: str) -> bool:
    """Whether the part before the first ``/``, ``:`` or ``@`` is a human or a guard."""
    return re.split("[/:@]", value)[0].strip().lower() in _NOT_A_JUDGE


def _receipt_judge(records: list[dict[str, Any]], receipt_path: str | Path) -> dict[str, Any]:
    """The one subject every record is about; a seal names only one."""
    subject = records[0].get("subject")
    several = isinstance(subject, list) and len(subject) > 1
    if several or any(r.get("subject") != subject for r in records):
        raise VCRError(f"{receipt_path} is about more than one judge; seal each judge's receipt on its own")
    judge = subject[0] if isinstance(subject, list) and subject else None
    if not isinstance(judge, dict):
        raise VCRError(f"{receipt_path} does not name its judge: subject must be a list with one object")
    return judge


def _require_one_run(
    records: list[dict[str, Any]], entries: list[CheckEntry], judge: dict[str, Any], receipt_path: str | Path
) -> None:
    """Refuse rows of another run that only carry this judge's subject.

    OPERANT-J writes the judge's digest into every row a second time, as env_digest.
    """
    digest = _digest_of(judge.get("digest"), "subject.digest")
    first = entries[0].check
    if first.config_ref is None:
        raise VCRError(f"{receipt_path} does not say which docket it used: check.config_ref is missing")
    for record, entry in zip(records, entries, strict=True):
        ctx = f"{receipt_path}: check {entry.check.id!r}"
        runtime = record["predicate"]["runtime"]
        if _bare_hex(runtime.get("env_digest"), f"{ctx}: runtime.env_digest") != digest:
            raise VCRError(f"{ctx}: runtime.env_digest is not the digest of the judge in subject")
        for field, value, expected in (
            ("runtime.runner", runtime["runner"], records[0]["predicate"]["runtime"]["runner"]),
            ("runtime.ran_at", entry.runtime.ran_at, entries[0].runtime.ran_at),
            ("check.version", entry.check.version, first.version),
            ("check.config_ref", entry.check.config_ref, first.config_ref),
        ):
            if value != expected:
                raise VCRError(f"{ctx}: {field} is {value!r}, but {expected!r} in the first row")


def read_receipt(receipt_path: str | Path) -> list[dict[str, Any]]:
    """Parse a JSONL OPERANT-J receipt into its records; refuse an empty or malformed one.

    A bad JSON line or a non-object record raises VCRError (not a bare JSONDecodeError),
    so callers see the module's single failure type.
    """
    return _parse_receipt(Path(receipt_path).read_bytes(), receipt_path)


def _parse_receipt(raw: bytes, receipt_path: str | Path) -> list[dict[str, Any]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VCRError(f"{receipt_path} is not valid UTF-8: {exc}") from exc
    records: list[dict[str, Any]] = []
    # Not splitlines(): it also splits at characters JSON allows inside a string, like U+2028.
    for lineno, line in enumerate(text.split("\n"), 1):
        line = line.strip(" \t\r")
        if not line:
            continue
        try:
            rec = loads_unique_json(line)
        except (VCRError, json.JSONDecodeError) as exc:
            raise VCRError(f"malformed JSON on line {lineno} of {receipt_path}: {exc}") from exc
        if not isinstance(rec, dict):
            raise VCRError(f"line {lineno} of {receipt_path} is not a JSON object")
        assert isinstance(rec, dict)
        records.append(rec)
    if not records:
        raise VCRError(f"empty OPERANT-J receipt: {receipt_path}")
    return records


def ingest_operant_j_receipt(
    receipt_path: str | Path,
    *,
    name: str | None = None,
    runner: Runner = Runner.FLEET,
) -> tuple[Subject, list[CheckEntry]]:
    """Read an OPERANT-J VCR receipt and return (subject, observed check entries).

    The subject is the receipt file itself, so a seal over it binds these exact results:
    altering the receipt breaks the subject digest at verify time. ``name`` defaults to
    the judge identity recorded in the receipt. It may only differ, and must be given, when
    that has no usable name. Raises VCRError when the records are not all about one judge,
    do not all come from one run (runner, ran_at, check version, config_ref), or repeat a check id.
    """
    # One read for both, so the digest always belongs to the results that are sealed,
    # even when something writes to the file meanwhile.
    raw = Path(receipt_path).read_bytes()
    records = _parse_receipt(raw, receipt_path)
    judge = _receipt_judge(records, receipt_path)
    entries = [entry_from_vcr_v01(r, runner=runner) for r in records]
    _require_one_run(records, entries, judge, receipt_path)
    seen: set[str] = set()
    for entry in entries:
        if entry.check.id in seen:
            raise VCRError(f"{receipt_path} has check {entry.check.id!r} more than once")
        seen.add(entry.check.id)
    named = judge.get("name")
    if isinstance(named, str) and named:
        if name not in (None, named):
            raise VCRError(f"{receipt_path} is about {named!r}, not {name!r}")
        name = named
    elif name is None:
        raise VCRError(f"{receipt_path} gives its judge no usable name ({named!r}); pass name=")
    # Route through from_jsonable so the (untrusted) name is length-checked at ingest.
    subject = Subject.from_jsonable(
        {
            "kind": SubjectKind.ARTIFACT.value,
            "name": name,
            "mediaType": _SUBJECT_MEDIA_TYPE,
            "digest": {"sha256": sha256_hex(raw)},
        }
    )
    return subject, entries
