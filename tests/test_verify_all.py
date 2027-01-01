"""examples/verify_all.py: the signer is built in the script, and the list cannot widen it."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verify_all", ROOT / "examples" / "verify_all.py")
assert spec is not None and spec.loader is not None
va = importlib.util.module_from_spec(spec)
spec.loader.exec_module(va)


def write_list(tmp_path: Path, entry: dict[str, object]) -> Path:
    p = tmp_path / "list.json"
    p.write_text(json.dumps({"schema": 1, "entries": [entry]}), encoding="utf-8")
    return p


GOOD = {
    "name": "x",
    "bundle": "artifacts/a.sigstore.json",
    "subject": "artifacts/a.json",
    "workflow": "seal.yml",
}


def test_identity_is_built_from_constants() -> None:
    assert (
        va.identity("seal.yml")
        == "https://github.com/saagpatel/checkseal/.github/workflows/seal.yml@refs/heads/main"
    )


@pytest.mark.parametrize(
    "bad",
    [
        "https://github.com/evil/repo/.github/workflows/seal.yml@refs/heads/main",
        "../seal.yml",
        "seal.yml@refs/heads/dev",
        "other.yml",
    ],
)
def test_list_cannot_name_another_signer(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError, match="workflow must be"):
        va.load_entries(write_list(tmp_path, {**GOOD, "workflow": bad}))


def test_list_cannot_point_outside_examples(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="leaves examples/"):
        va.load_entries(write_list(tmp_path, {**GOOD, "subject": "../pyproject.toml"}))


def test_committed_list_names_real_workflows() -> None:
    for e in va.load_entries(ROOT / "examples" / "verify-list.json"):
        assert (ROOT / ".github" / "workflows" / e["workflow"]).is_file()


def test_tamper_helpers_change_exactly_one_thing(tmp_path: Path) -> None:
    src = tmp_path / "s.txt"
    src.write_bytes(b"123 hello")
    dst = tmp_path / "d.txt"
    va.change_one_letter(src, dst)
    a, b = src.read_bytes(), dst.read_bytes()
    assert len(a) == len(b) and sum(x != y for x, y in zip(a, b, strict=True)) == 1
    bundle = tmp_path / "b.json"
    bundle.write_text(json.dumps({"dsseEnvelope": {"signatures": [{"sig": "QUJDREVGRw=="}]}}))
    out = tmp_path / "o.json"
    va.change_bundle(bundle, out)
    assert json.loads(out.read_text())["dsseEnvelope"]["signatures"][0]["sig"] != "QUJDREVGRw=="


def test_missing_bundle_fails_honestly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "artifacts" / "a.json").write_text("{}")
    write_list(tmp_path, GOOD).rename(tmp_path / "verify-list.json")
    monkeypatch.setattr(va, "EXAMPLES", tmp_path)
    assert va.main() == 1
    assert "FAIL" in capsys.readouterr().out
