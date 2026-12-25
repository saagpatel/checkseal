"""Seal a ``skillscan-report/v1``: the review-time receipt path for agent tooling.

Contract: ``docs/skillscan-report-v1.md``. The report is UNTRUSTED input from a
scanner this library shares no code with. The subject identity is re-derived
here from the bundle bytes; a report whose subject digest cannot be reproduced
is refused, so a drifting or lying scanner yields a refusal, never a wrong
seal. The agent-tooling profile validates before anything is stored or signed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from .bundle import archive_digest, canonical_manifest
from .digest import sha256_hex
from .json_utils import loads_unique_json
from .model import (
    Authority,
    Check,
    CheckEntry,
    CheckKind,
    Enforced,
    Evidence,
    EvidenceKind,
    Grade,
    Predicate,
    Provenance,
    Result,
    Runner,
    Runtime,
    Subject,
    SubjectKind,
    VCRError,
    Verdict,
    _require,
    _sha256,
    _str,
)
from .profile_agent_tooling import BUNDLE_MANIFEST_MEDIA_TYPE

REPORT_SCHEMA = "skillscan-report/v1"

_RESULTS = {"pass": Result.PASS, "fail": Result.FAIL, "error": Result.ERROR}
_KINDS = (SubjectKind.SKILL_BUNDLE.value, SubjectKind.MCP_SERVER.value)


@dataclass(frozen=True)
class SkillscanSeed:
    """Everything derived from one report: the predicate input plus its evidence digest."""

    predicate: Predicate
    report_digest: str  # sha256 of the exact report bytes = evidence for every entry
    manifest_bytes: bytes | None  # the canonical manifest (directory-form subjects only)


def parse_report(report_bytes: bytes) -> dict[str, Any]:
    """Structurally validate the untrusted report JSON. Raises VCRError."""
    try:
        d = loads_unique_json(report_bytes)
    except (VCRError, json.JSONDecodeError) as exc:
        raise VCRError(f"skillscan report is not valid UTF-8 JSON: {exc}") from exc
    _require(isinstance(d, dict), "skillscan report: must be an object")
    assert isinstance(d, dict)
    schema = _str(d.get("schema"), "report.schema")
    _require(schema == REPORT_SCHEMA, f"report.schema: expected {REPORT_SCHEMA!r}, got {schema!r}")
    for field in ("scanner", "scanner_version"):
        _require(_filled(d.get(field)), f"report.{field}: must be a non-empty string")
    _str(d.get("ran_at"), "report.ran_at")
    _require(isinstance(d.get("subject"), dict), "report.subject: must be an object")
    ruleset = d.get("ruleset")
    _require(isinstance(ruleset, dict), "report.ruleset: must be an object")
    assert isinstance(ruleset, dict)
    _sha256(ruleset.get("config_sha256"), "report.ruleset.config_sha256")
    known = ruleset.get("rules")
    _require(
        isinstance(known, list) and len(known) > 0 and all(_filled(r) for r in known),
        "report.ruleset.rules: must name the rules that ran",
    )
    assert isinstance(known, list)
    checks = d.get("checks")
    _require(isinstance(checks, list) and len(checks) >= 1, "report.checks: non-empty list")
    assert isinstance(checks, list)
    seen: set[str] = set()
    for c in checks:
        _require(isinstance(c, dict), "report check: must be an object")
        cid = _str(c.get("id"), "report check.id")
        _require(cid not in seen, f"report check {cid!r} is listed more than once")
        seen.add(cid)
        result = _str(c.get("result"), "report check.result")
        _require(
            result in _RESULTS,
            f"report check.result: {result!r} not in pass/fail/error (skip and n/a are not emittable)",
        )
        rules = c.get("rule_ids")
        _require(
            isinstance(rules, list) and len(rules) > 0 and all(_filled(r) for r in rules),
            f"report check {cid!r}: rule_ids must name the rules that ran",
        )
        unknown = [r for r in rules if r not in known]
        _require(not unknown, f"report check {cid!r}: rule_ids {unknown} are not in ruleset.rules")
        _require_consistent_findings(c, result)
    return cast(dict[str, Any], d)


def _filled(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _require_consistent_findings(check: dict[str, Any], result: str) -> None:
    """The contract's meaning of a result: pass = no findings, fail = at least one."""
    ctx = f"report check {check['id']!r}"
    findings = check.get("findings")
    _require(
        isinstance(findings, int) and not isinstance(findings, bool) and findings >= 0,
        f"{ctx}: findings must be a non-negative integer",
    )
    detail = check.get("detail")
    if result == "pass":
        _require(findings == 0 and detail in (None, []), f"{ctx}: result 'pass' contradicts its own findings")
    elif result == "fail":
        _require(findings != 0, f"{ctx}: result 'fail' contradicts its own findings (none)")
        _require(
            isinstance(detail, list)
            and len(detail) > 0
            and all(
                isinstance(f, dict) and _filled(f.get("rule_id")) and _filled(f.get("path")) for f in detail
            ),
            f"{ctx}: a 'fail' needs its findings in detail, each with rule_id and path",
        )
        assert isinstance(detail, list)
        _require(
            findings == len(detail), f"{ctx}: findings is {findings}, but there are {len(detail)} in detail"
        )
        foreign = [f["rule_id"] for f in detail if f["rule_id"] not in check["rule_ids"]]
        _require(not foreign, f"{ctx}: detail has findings of {foreign}, which are not in rule_ids")
    else:
        reasons = detail if isinstance(detail, list) else [detail]
        _require(
            any(_filled(r.get("excerpt") if isinstance(r, dict) else r) for r in reasons),
            f"{ctx}: an 'error' needs its reason in detail",
        )


def derive_subject(report: dict[str, Any], bundle_path: str | Path) -> tuple[Subject, bytes | None]:
    """Rebuild the subject from the bundle bytes and refuse a report that disagrees.

    Returns (subject, manifest_bytes) — manifest_bytes only for the directory form.
    """
    rsub = report["subject"]
    kind = _str(rsub.get("kind"), "report.subject.kind")
    _require(
        kind in _KINDS,
        f"report.subject.kind: {kind!r} not in {_KINDS}; new emissions use the first-class kinds",
    )
    name = _str(rsub.get("name"), "report.subject.name", max_len=256)
    claimed = _sha256(rsub.get("digest"), "report.subject.digest")
    media_type = _str(rsub.get("media_type"), "report.subject.media_type")

    path = Path(bundle_path)
    manifest_bytes: bytes | None = None
    if path.is_dir():
        _require(
            media_type == BUNDLE_MANIFEST_MEDIA_TYPE,
            f"directory bundle must use media_type {BUNDLE_MANIFEST_MEDIA_TYPE!r}; got {media_type!r}",
        )
        manifest_bytes, live = canonical_manifest(path)
    elif path.is_file():
        _require(
            media_type != BUNDLE_MANIFEST_MEDIA_TYPE,
            f"media_type {BUNDLE_MANIFEST_MEDIA_TYPE!r} is only for a directory; "
            f"{path} is a file and needs its own media type",
        )
        live = archive_digest(path)
    else:
        raise VCRError(f"bundle path does not exist: {path}")

    if live != claimed:
        raise VCRError(
            f"REFUSED: report claims subject digest {claimed[:12]}... but the bundle at "
            f"{path} digests to {live[:12]}...; the scanned bytes are not these bytes"
        )
    return Subject(kind=kind, digest=live, name=name, media_type=media_type), manifest_bytes


def seed_from_report(
    report_bytes: bytes,
    bundle_path: str | Path,
    *,
    authority: Authority = Authority.AGENT,
    runner: Runner = Runner.FLEET,
) -> SkillscanSeed:
    """Parse, re-derive identity, and build the profile-shaped predicate."""
    report = parse_report(report_bytes)
    subject, manifest_bytes = derive_subject(report, bundle_path)
    report_digest = sha256_hex(report_bytes)
    config_ref = _sha256(report["ruleset"]["config_sha256"], "report.ruleset.config_sha256")

    entries = [
        CheckEntry(
            check=Check(
                id=_str(c["id"], "report check.id"),
                kind=CheckKind.REVIEW,
                version=_str(report["scanner_version"], "report.scanner_version"),
                config_ref=config_ref,
            ),
            verdict=Verdict(result=_RESULTS[c["result"]], enforced=Enforced.OBSERVED),
            evidence=Evidence(kind=EvidenceKind.LOG_DIGEST, grade=Grade.B, digest=report_digest),
            runtime=Runtime(ran_at=_str(report["ran_at"], "report.ran_at"), runner=runner),
            provenance=Provenance(authority=authority),
        )
        for c in report["checks"]
    ]
    # Built directly, so apply what reading applies (check ids, lengths, digests) before use.
    predicate = Predicate.from_jsonable(Predicate(subject=subject, checks=entries).to_jsonable())
    seed = SkillscanSeed(
        predicate=predicate,
        report_digest=report_digest,
        manifest_bytes=manifest_bytes,
    )
    from .profile_agent_tooling import validate_agent_tooling_profile

    validate_agent_tooling_profile(seed.predicate, public=False)
    return seed
