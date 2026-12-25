"""The Field Manual example may say `pass` only for the rights record it was written for."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from checkseal.digest import sha256_hex
from checkseal.model import Result
from checkseal.sign.local import LocalKeySigner, write_private_pem
from checkseal.store import JsonlSealStore

ROOT = Path(__file__).resolve().parents[1]
BODY = b"manual"


def _record(**changes: object) -> bytes:
    record: dict[str, object] = {
        "artifact": {"sha256": sha256_hex(BODY)},
        "upstream_evidence": {"ledger_sha256": "0" * 64},
    }
    return json.dumps(record | changes).encode()


def _seal(tmp_path: Path, monkeypatch, rights: bytes, reviewed: bytes | None = None) -> Path:
    spec = importlib.util.spec_from_file_location("fm", ROOT / "examples" / "seal_field_manual.py")
    assert spec is not None and spec.loader is not None
    monkeypatch.syspath_prepend(ROOT / "examples")  # as when the script is run
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    if reviewed is not None:
        monkeypatch.setattr(example, "REVIEWED_RIGHTS_SHA256", sha256_hex(reviewed), raising=False)
    files = {"--subject": BODY, "--rights": rights}
    arguments = ["seal_field_manual.py", "--name", "n"]
    for option, content in files.items():
        (tmp_path / option[2:]).write_bytes(content)
        arguments += [option, str(tmp_path / option[2:])]
    write_private_pem(LocalKeySigner.generate(), str(tmp_path / "key"))
    store = tmp_path / "store"
    arguments += ["--key", str(tmp_path / "key"), "--store", str(store), "--out", str(tmp_path / "out")]
    monkeypatch.setattr(sys, "argv", arguments)
    example.main()
    return store


@pytest.mark.parametrize(
    "rights",
    [
        _record(),
        _record(decision="DENIED"),
        _record(publication_authorized=False),
        _record(revoked=True),
        _record(decision="AUTHORIZED"),
    ],
)
def test_any_other_record_is_refused_before_anything_is_stored(tmp_path, monkeypatch, rights):
    with pytest.raises(SystemExit, match="rights record"):
        _seal(tmp_path, monkeypatch, rights)
    assert not (tmp_path / "store").exists()
    assert not (tmp_path / "out").exists()


def test_the_reviewed_record_is_sealed(tmp_path, monkeypatch):
    rights = _record()
    rows = JsonlSealStore(str(_seal(tmp_path, monkeypatch, rights, reviewed=rights))).read()
    assert [row.result().entry.verdict.result for row in rows] == [Result.PASS, Result.PASS]
    assert (tmp_path / "out").exists()


def test_the_reviewed_record_is_the_one_in_the_committed_seal():
    from checkseal.verify import load_envelope

    envelope = load_envelope(str(ROOT / "examples" / "artifacts" / "field-manual.intoto.jsonl"))
    checks = json.loads(envelope.payload)["predicate"]["checks"]
    digest = {c["check"]["id"]: c["evidence"]["digest"]["sha256"] for c in checks}["review/rights-gate"]
    source = (ROOT / "examples" / "seal_field_manual.py").read_text(encoding="utf-8")
    assert f'REVIEWED_RIGHTS_SHA256 = "{digest}"' in source
