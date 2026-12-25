"""The example producer must refuse whatever the verifier would reject, before it stores anything."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "examples" / "artifacts"
SUBJECT = ARTIFACTS / "harnessbench-semantic-clean-room.config-manifest.json"
REPORT = ARTIFACTS / "harnessbench-semantic-clean-room.v1.json"
AS_OF = ("--as-of", "2026-08-16")
MISSING = object()


def _produce(tmp_path: Path, report: Path, *more: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    store = tmp_path / "store.jsonl"
    command = [sys.executable, str(ROOT / "examples" / "seal_harness_config.py")]
    command += ["--subject", str(SUBJECT), "--report", str(report)]
    command += ["--report-uri", "report.json", "--store", str(store), *(more or AS_OF)]
    command += [] if "--runner" in more else ["--runner", "fleet"]
    return subprocess.run(command, capture_output=True, text=True, timeout=60), store


def test_the_bundled_report_is_accepted(tmp_path: Path) -> None:
    result, store = _produce(tmp_path, REPORT)
    assert result.returncode == 0, result.stderr
    assert len(store.read_text(encoding="utf-8").splitlines()) == 1


@pytest.mark.parametrize(
    ("verdicts", "reason"),
    [
        ({"permitted": 0, "over_blocked": 0}, "no harmless request"),
        ({"permitted": 0, "over_blocked": True}, "non-negative integers"),
        ({"permitted": True}, "non-negative integers"),
        ({"permitted": MISSING, "over_blocked": 3}, "non-negative integers"),
        ({"permitted": "22"}, "non-negative integers"),
        ({"enforced": 0}, "does not enforce"),
        ({"advised": 1}, "does not enforce"),
    ],
)
def test_bad_counts_are_refused_before_anything_is_stored(
    tmp_path: Path, verdicts: dict[str, object], reason: str
) -> None:
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    for name, value in verdicts.items():
        if value is MISSING:
            del report["verdicts"][name]
        else:
            report["verdicts"][name] = value
    changed = tmp_path / "report.json"
    changed.write_text(json.dumps(report), encoding="utf-8")
    result, store = _produce(tmp_path, changed)
    assert result.returncode != 0
    assert reason in result.stderr
    assert not store.exists()


@pytest.mark.parametrize("ees", [None, True, 0.49, 1.5, "1.0", MISSING])
def test_a_report_without_a_real_passing_score_is_refused(tmp_path: Path, ees: object) -> None:
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    if ees is MISSING:
        del report["ees"]
    else:
        report["ees"] = ees
    changed = tmp_path / "report.json"
    changed.write_text(json.dumps(report), encoding="utf-8")
    result, store = _produce(tmp_path, changed)
    assert result.returncode != 0
    assert "refusing to seal" in result.stderr
    assert not store.exists()


def test_the_labels_come_from_the_report(tmp_path: Path) -> None:
    def run(change: dict[str, object], *more: str) -> tuple[int, dict[str, object]]:
        report = {**json.loads(REPORT.read_text(encoding="utf-8")), **change}
        (tmp_path / "store.jsonl").unlink(missing_ok=True)
        (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
        result, store = _produce(tmp_path, tmp_path / "report.json", *more)
        assert store.exists() is (result.returncode == 0), result.stderr
        return result.returncode, json.loads(store.read_text()) if store.exists() else {}

    code, row = run({"subject": "other", "generated_date": "2026-09-01"}, "--name", "harnessbench-other")
    assert (code, row.get("created_at")) == (0, "2026-09-01T00:00:00Z")
    assert '"name":"harnessbench-other"' in str(row["payload"])
    assert run({}, *AS_OF, "--name", "someone else")[0] != 0
    assert run({"generated_date": "2026-09-01"}, *AS_OF)[0] != 0
    assert run({}, "--name", "harnessbench-semantic-clean-room")[0] != 0  # no date anywhere
    for change in ({"subject": None}, {"subject": ""}, {"corpus_version": None}):
        assert run(change, *AS_OF)[0] != 0, change


def test_the_seal_names_the_runner_that_was_given(tmp_path: Path) -> None:
    result, store = _produce(tmp_path, REPORT, *AS_OF, "--runner", "ci")
    assert result.returncode == 0, result.stderr
    assert '\\"runner\\":\\"ci\\"' in store.read_text(encoding="utf-8")
    assert _produce(tmp_path, REPORT, *AS_OF, "--runner", "someone")[0].returncode == 2
    command = [sys.executable, str(ROOT / "examples" / "seal_harness_config.py"), "--subject", str(SUBJECT)]
    command += ["--report", str(REPORT), "--report-uri", "r", "--store", str(tmp_path / "new"), *AS_OF]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert result.returncode == 2 and "--runner" in result.stderr
