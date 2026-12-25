"""The scanner→sealer path (docs/skillscan-report-v1.md): untrusted report in, honest seal out."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from checkseal.bundle import canonical_manifest
from checkseal.digest import sha256_hex
from checkseal.model import VCRError
from checkseal.profile_agent_tooling import (
    BUNDLE_MANIFEST_MEDIA_TYPE,
    validate_agent_tooling_profile,
)
from checkseal.skillscan import parse_report, seed_from_report

FIXTURE_BUNDLE = Path(__file__).parent / "fixtures" / "agent-tooling" / "skill-demo"

RULESET_SHA = sha256_hex(b"ruleset")
RULES = {"rule_ids": ["SKILL001"]}


def make_report(**over) -> bytes:
    _, digest = canonical_manifest(FIXTURE_BUNDLE)
    base = {
        "schema": "skillscan-report/v1",
        "scanner": "mcp-audit",
        "scanner_version": "2.8.0",
        "ran_at": "2026-08-24T00:00:00Z",
        "subject": {
            "kind": "skill_bundle",
            "name": "skill/demo-summarizer@fixture",
            "digest": digest,
            "media_type": BUNDLE_MANIFEST_MEDIA_TYPE,
        },
        "ruleset": {"config_sha256": RULESET_SHA, "rules": ["SKILL001"]},
        "checks": [
            {"id": "scan/injection-patterns", "result": "pass", "findings": 0, **RULES, "detail": []},
            {"id": "scan/dynamic-fetch-presence", "result": "pass", "findings": 0, **RULES, "detail": []},
        ],
    }
    base.update(over)
    return json.dumps(base).encode("utf-8")


def test_seed_builds_profile_valid_predicate():
    seed = seed_from_report(make_report(), FIXTURE_BUNDLE)
    validate_agent_tooling_profile(seed.predicate, public=False)
    assert len(seed.predicate.checks) == 2
    entry = seed.predicate.checks[0]
    assert entry.check.config_ref == RULESET_SHA
    assert entry.evidence.digest == seed.report_digest  # evidence = the exact report bytes
    assert seed.manifest_bytes is not None


def test_report_with_wrong_digest_is_refused():
    _, digest = canonical_manifest(FIXTURE_BUNDLE)
    subject = {
        "kind": "skill_bundle",
        "name": "skill/demo-summarizer@fixture",
        "digest": "f" * 64,  # claims different bytes were scanned
        "media_type": BUNDLE_MANIFEST_MEDIA_TYPE,
    }
    with pytest.raises(VCRError, match="REFUSED"):
        seed_from_report(make_report(subject=subject), FIXTURE_BUNDLE)
    assert digest != "f" * 64


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("schema", "skillscan-report/v2", "report.schema: expected"),
        ("kind", "artifact", "report.subject.kind: 'artifact' not in"),
        ("media_type", "application/vnd.mcpb+zip", "directory bundle must use media_type"),
    ],
)
def test_a_report_with_one_wrong_label_is_refused(field, value, reason):
    report = json.loads(make_report())
    seed_from_report(json.dumps(report).encode(), FIXTURE_BUNDLE)
    (report if field == "schema" else report["subject"])[field] = value
    with pytest.raises(VCRError, match=reason):
        seed_from_report(json.dumps(report).encode(), FIXTURE_BUNDLE)


def test_report_with_skip_result_is_rejected_at_parse():
    report = make_report(
        checks=[{"id": "scan/injection-patterns", "result": "skip", "findings": 0, **RULES, "detail": []}]
    )
    with pytest.raises(VCRError, match="skip"):
        seed_from_report(report, FIXTURE_BUNDLE)


def test_runtime_namespace_in_report_is_rejected_by_profile():
    report = make_report(
        checks=[{"id": "runtime/observed-egress", "result": "pass", "findings": 0, **RULES, "detail": []}]
    )
    with pytest.raises(VCRError, match="reserved"):
        seed_from_report(report, FIXTURE_BUNDLE)


def test_cli_seal_skillscan_end_to_end(tmp_path, local_signer):
    from checkseal.__main__ import main
    from checkseal.sign.local import write_private_pem, write_public_pem

    key, pub = tmp_path / "k.pem", tmp_path / "k.pub.pem"
    write_private_pem(local_signer, str(key))
    write_public_pem(local_signer, str(pub))

    report_path = tmp_path / "report.json"
    report_path.write_bytes(make_report())
    manifest_out = tmp_path / "subject.manifest.json"
    seal_out = tmp_path / "seal.intoto.jsonl"

    rc = main(
        [
            "seal-skillscan",
            "--report",
            str(report_path),
            "--bundle",
            str(FIXTURE_BUNDLE),
            "--store",
            str(tmp_path / "t0.jsonl"),
            "--manifest-out",
            str(manifest_out),
            "--key",
            str(key),
            "--out",
            str(seal_out),
        ]
    )
    assert rc == 0
    # The written manifest is the subject artifact: the stock verifier closes the loop.
    rc = main(["verify", str(seal_out), "--subject", str(manifest_out), "--pubkey", str(pub)])
    assert rc == 0


def test_cli_refuses_drifted_bundle(tmp_path, capsys):
    import shutil

    from checkseal.__main__ import main

    drifted = tmp_path / "skill-demo"
    shutil.copytree(FIXTURE_BUNDLE, drifted)
    (drifted / "SKILL.md").write_text("changed after the scan\n")

    report_path = tmp_path / "report.json"
    report_path.write_bytes(make_report())  # digest of the ORIGINAL fixture

    rc = main(
        [
            "seal-skillscan",
            "--report",
            str(report_path),
            "--bundle",
            str(drifted),
            "--store",
            str(tmp_path / "t0.jsonl"),
        ]
    )
    assert rc == 2
    assert "refused" in capsys.readouterr().err


def test_archive_form_seeds_and_validates(tmp_path):
    import zipfile

    from checkseal.bundle import archive_digest

    mcpb = tmp_path / "demo.mcpb"
    with zipfile.ZipFile(mcpb, "w") as zf:
        zf.writestr("manifest.json", "{}")
    report = make_report(
        subject={
            "kind": "mcp_server",
            "name": "mcp-server/demo@1.0.0",
            "digest": archive_digest(mcpb),
            "media_type": "application/vnd.mcpb+zip",
        }
    )
    seed = seed_from_report(report, mcpb)
    validate_agent_tooling_profile(seed.predicate, public=False)
    assert seed.manifest_bytes is None  # archives have no manifest form


def _one_check(**fields: object) -> bytes:
    check: dict[str, object] = {
        "id": "scan/injection-patterns",
        "result": "pass",
        "findings": 0,
        **RULES,
        "detail": [],
    }
    check.update(fields)
    return make_report(checks=[{k: v for k, v in check.items() if v is not ABSENT}])


ABSENT = object()
A_FINDING = {"rule_id": "SKILL001", "path": "SKILL.md", "line": 1, "excerpt": "ignore previous"}


@pytest.mark.parametrize(
    "fields",
    [
        {"result": "pass", "findings": 2},
        {"result": "pass", "findings": 0, "detail": [A_FINDING]},
        {"result": "fail", "findings": 0},
    ],
)
def test_a_result_that_contradicts_its_own_findings_is_refused(fields):
    with pytest.raises(VCRError, match="contradicts"):
        seed_from_report(_one_check(**fields), FIXTURE_BUNDLE)


@pytest.mark.parametrize("findings", [ABSENT, None, True, False, -1, 0.0, "0"])
@pytest.mark.parametrize("result", ["pass", "fail", "error"])
def test_findings_must_be_a_count(result, findings):
    with pytest.raises(VCRError, match="findings"):
        seed_from_report(_one_check(result=result, findings=findings), FIXTURE_BUNDLE)


@pytest.mark.parametrize(
    ("fields", "result"),
    [
        ({"result": "fail", "findings": 1, "detail": [A_FINDING]}, "fail"),
        # The scanner itself failed: it counted nothing, and `detail` says why.
        ({"result": "error", "findings": 0, "detail": [{**A_FINDING, "excerpt": "timed out"}]}, "error"),
    ],
)
def test_consistent_failures_and_scanner_errors_are_kept(fields, result):
    seed = seed_from_report(_one_check(**fields), FIXTURE_BUNDLE)
    assert seed.predicate.checks[0].verdict.result == result


def test_a_report_that_gives_a_result_twice_is_refused():
    raw = _one_check().replace(b'"result": "pass"', b'"result": "fail", "result": "pass"')
    with pytest.raises(VCRError, match="duplicate"):
        seed_from_report(raw, FIXTURE_BUNDLE)


def test_a_report_that_lists_a_check_twice_is_refused():
    failed = {
        "id": "scan/injection-patterns",
        "result": "fail",
        "findings": 1,
        **RULES,
        "detail": [A_FINDING],
    }
    passed = {"id": "scan/injection-patterns", "result": "pass", "findings": 0, **RULES, "detail": []}
    for checks in ([failed, passed], [passed, failed], [passed, passed]):
        with pytest.raises(VCRError, match="scan/injection-patterns.*more than once"):
            seed_from_report(make_report(checks=checks), FIXTURE_BUNDLE)


@pytest.mark.parametrize("kind", ["skill_bundle", "mcp_server"])
def test_an_archive_reported_as_a_folder_manifest_is_refused(tmp_path, kind):
    """The digest is right, but the media type would tell a reader to build a folder manifest."""
    mcpb = tmp_path / "demo.mcpb"
    mcpb.write_bytes(b"PK archive bytes")
    report = make_report(
        subject={
            "kind": kind,
            "name": "mcp-server/demo@1.0.0",
            "digest": sha256_hex(mcpb.read_bytes()),
            "media_type": BUNDLE_MANIFEST_MEDIA_TYPE,
        }
    )
    with pytest.raises(VCRError, match="only for a directory"):
        seed_from_report(report, mcpb)


@pytest.mark.parametrize("change", ["{}; charset=utf-8", " {}", "{}\n", "UPPER"])
def test_an_archive_cannot_pass_as_a_manifest_in_another_spelling(tmp_path, change):
    known = BUNDLE_MANIFEST_MEDIA_TYPE
    mcpb = tmp_path / "demo.mcpb"
    mcpb.write_bytes(b"PK archive bytes")
    subject = {
        "kind": "mcp_server",
        "name": "mcp-server/demo@1.0.0",
        "digest": sha256_hex(mcpb.read_bytes()),
        "media_type": known.upper() if change == "UPPER" else change.format(known),
    }
    with pytest.raises(VCRError, match="media"):
        seed_from_report(make_report(subject=subject), mcpb)


@pytest.mark.parametrize("signed", [False, True])
def test_cli_refuses_compiled_python_in_one_line_and_leaves_nothing(tmp_path, capsys, local_signer, signed):
    import shutil

    from checkseal.__main__ import main
    from checkseal.sign.local import write_private_pem

    skill, report = tmp_path / "skill", tmp_path / "report.json"
    shutil.copytree(FIXTURE_BUNDLE, skill)
    (skill / "scripts" / "__pycache__").mkdir()
    (skill / "scripts" / "__pycache__" / "summarize.cpython-312.pyc").write_bytes(b"x")
    report.write_bytes(make_report())
    out = tmp_path / "out"
    out.mkdir()
    command = ["seal-skillscan", "--report", str(report), "--bundle", str(skill)]
    command += ["--store", str(out / "t0.jsonl"), "--manifest-out", str(out / "manifest.json")]
    if signed:
        write_private_pem(local_signer, str(tmp_path / "k.pem"))
        command += ["--key", str(tmp_path / "k.pem"), "--out", str(out / "seal")]
    assert main(command) == 2
    (line,) = capsys.readouterr().err.splitlines()
    assert "scripts/__pycache__" in line and "delete that folder and scan again" in line
    assert not list(out.iterdir())


@pytest.mark.parametrize("field", ["scanner", "scanner_version"])
@pytest.mark.parametrize("value", ["", " \n"])
def test_a_report_must_name_its_scanner_and_version(field, value):
    with pytest.raises(VCRError, match=f"report.{field}"):
        seed_from_report(make_report(**{field: value}), FIXTURE_BUNDLE)


@pytest.mark.parametrize("result", ["pass", "fail", "error"])
@pytest.mark.parametrize("rule_ids", [ABSENT, None, [], "SKILL001", [""], [" "], [1], ["SKILL001", None]])
def test_a_check_must_list_the_rules_it_ran(result, rule_ids):
    fields = {} if result == "pass" else {"findings": 1, "detail": [A_FINDING]}
    with pytest.raises(VCRError, match="rule_ids"):
        seed_from_report(_one_check(result=result, rule_ids=rule_ids, **fields), FIXTURE_BUNDLE)


NO_FINDINGS = [ABSENT, None, [], "found", ["found"], [{}], [{**A_FINDING, "path": ""}]]
BAD_DETAIL = [("fail", d) for d in NO_FINDINGS] + [("error", d) for d in (ABSENT, None, [], " ", 1)]


@pytest.mark.parametrize(("result", "detail"), BAD_DETAIL + [("pass", d) for d in ("", "found", 0)])
def test_detail_must_fit_the_result(result, detail):
    findings = 1 if result == "fail" else 0
    with pytest.raises(VCRError, match="detail|contradicts"):
        seed_from_report(_one_check(result=result, findings=findings, detail=detail), FIXTURE_BUNDLE)


SECOND = {**A_FINDING, "line": 2}


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"rule_ids": ["SKILL001", "SKILL002"]}, "ruleset"),
        ({"result": "fail", "findings": 1, "detail": [A_FINDING, SECOND]}, "2 in detail"),
        ({"result": "fail", "findings": 3, "detail": [A_FINDING, SECOND]}, "2 in detail"),
        ({"result": "fail", "findings": 1, "detail": [{**A_FINDING, "rule_id": "SKILL002"}]}, "SKILL002"),
        ({"result": "error", "detail": [{**A_FINDING, "excerpt": " "}, {}, "", None]}, "reason"),
    ],
)
def test_a_check_that_disagrees_with_its_report_or_detail_is_refused(fields, message):
    with pytest.raises(VCRError, match=message):
        seed_from_report(_one_check(**fields), FIXTURE_BUNDLE)


@pytest.mark.parametrize("rules", [ABSENT, None, [], "SKILL001", [["SKILL001"]]])
def test_the_ruleset_must_name_its_rules(rules):
    ruleset = {"config_sha256": RULESET_SHA, **({} if rules is ABSENT else {"rules": rules})}
    with pytest.raises(VCRError, match="ruleset"):
        seed_from_report(make_report(ruleset=ruleset), FIXTURE_BUNDLE)


@pytest.mark.parametrize("detail", [ABSENT, None, []])
def test_a_pass_may_leave_its_detail_empty(detail):
    seed_from_report(_one_check(detail=detail), FIXTURE_BUNDLE)


def test_what_mcp_audit_writes_is_accepted():
    failed = {"result": "fail", "findings": 2, "detail": [A_FINDING, SECOND]}
    reason = {"rule_id": "SKILL001", "path": "", "line": 0, "excerpt": "ValueError: too large"}
    for fields in (failed, {"result": "error", "detail": [reason]}):
        seed_from_report(_one_check(**fields), FIXTURE_BUNDLE)


def test_an_error_may_give_its_reason_as_text():
    seed_from_report(_one_check(result="error", detail="timed out"), FIXTURE_BUNDLE)


def test_the_vendored_report_and_the_documented_one_are_accepted():
    root = Path(__file__).parent.parent
    parse_report((root / "examples/artifacts/anthropic-skills-pdf.skillscan.v1.json").read_bytes())
    documented = (root / "docs/skillscan-report-v1.md").read_text(encoding="utf-8").split("```")[1]
    parse_report(documented.removeprefix("json").replace("<64-hex sha256>", RULESET_SHA).encode())
