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
MISSING = object()


def _produce(tmp_path: Path, report: Path) -> tuple[subprocess.CompletedProcess[str], Path]:
    store = tmp_path / "store.jsonl"
    command = [sys.executable, str(ROOT / "examples" / "seal_harness_config.py")]
    command += ["--subject", str(SUBJECT), "--report", str(report)]
    command += ["--report-uri", "report.json", "--store", str(store)]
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
