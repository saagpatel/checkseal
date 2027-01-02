"""Close relatives of four faults fixed in 0.1.2: each one is tried again on every run."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from checkseal import hbresolve
from checkseal.__main__ import main
from checkseal.digest import sha256_hex
from checkseal.dsse import pae
from checkseal.model import EnforcedProof, VCRError
from checkseal.sign.local import LocalKeySigner, write_private_pem, write_public_pem
from checkseal.store import CheckResult, JsonlSealStore
from conftest import VALID_SHA, make_entry, make_subject, write_hb_report

PAYLOAD_TYPE = "application/vnd.in-toto+json"


def _world(tmp: Path, uri: str = "hb.json", report_change=None) -> LocalKeySigner:
    """A store, a key, a subject and a proof report in ``tmp/root``."""
    (tmp / "root").mkdir()
    signer = LocalKeySigner.generate()
    write_private_pem(signer, str(tmp / "key.pem"))
    write_public_pem(signer, str(tmp / "pub.pem"))
    (tmp / "subject").write_bytes(b"the essay body")
    report = tmp / "root" / "hb.json"
    write_hb_report(report)
    if report_change:
        data = json.loads(report.read_text())
        report_change(data)
        report.write_text(json.dumps(data))
    proof = EnforcedProof(sha256=sha256_hex(report.read_bytes()), uri=uri.replace("{tmp}", str(tmp)))
    JsonlSealStore(str(tmp / "store.jsonl")).append(CheckResult(make_subject(), make_entry(proof=proof)))
    assert VALID_SHA
    return signer


def _seal(tmp: Path, out: str = "seal.jsonl") -> int:
    command = ["seal", "--store", str(tmp / "store.jsonl"), "--subject", str(tmp / "subject")]
    command += ["--name", "essay/stranded", "--key", str(tmp / "key.pem"), "--out", out]
    return main(command)


def _verify(tmp: Path, capsys: pytest.CaptureFixture[str], seal_file: str = "seal.jsonl") -> tuple[int, str]:
    capsys.readouterr()
    command = ["verify", str(tmp / seal_file), "--subject", str(tmp / "subject")]
    command += ["--pubkey", str(tmp / "pub.pem"), "--proof-root", str(tmp / "root")]
    code = main(command)
    seen = capsys.readouterr()
    return code, seen.out + seen.err


# ---- duplicate fields


def _payload(envelope: str) -> str:
    return base64.b64decode(json.loads(envelope)["payload"]).decode()


def _signed(signer: LocalKeySigner, payload_text: str) -> str:
    payload = payload_text.encode()
    sig = signer.sign(pae(PAYLOAD_TYPE, payload))
    entry = {"sig": base64.b64encode(sig.sig).decode(), "keyid": sig.keyid}
    envelope = {"payload": base64.b64encode(payload).decode(), "payloadType": PAYLOAD_TYPE}
    return json.dumps({**envelope, "signatures": [entry]})


TWICE = {
    "envelope": lambda e, s: e.replace("{", '{"payloadType":"x",', 1),
    "escaped-name": lambda e, s: e.replace("{", '{"payload\\u0054ype":"x",', 1),
    "in-signatures": lambda e, s: e.replace('"signatures":[{', '"signatures":[{"sig":"AA==",', 1),
    "unknown-member": lambda e, s: e.replace("{", '{"x":1,"x":2,', 1),
    "proto": lambda e, s: e.replace("{", '{"__proto__":1,"__proto__":2,', 1),
    "statement": lambda e, s: _signed(s, _payload(e).replace('"_type":', '"_type":"x","_type":', 1)),
    "deep": lambda e, s: _signed(s, _payload(e).replace('"result":', '"res\\u0075lt":"fail","result":', 1)),
    "lone-cr": lambda e, s: e + "\r" + e,
    "line-separator": lambda e, s: e + "\u2028" + e,
}


@pytest.mark.parametrize("change", list(TWICE.values()), ids=list(TWICE))
def test_a_local_seal_with_something_twice_is_refused(tmp_path, capsys, change) -> None:
    signer = _world(tmp_path)
    assert _seal(tmp_path, str(tmp_path / "seal.jsonl")) == 0
    envelope = (tmp_path / "seal.jsonl").read_text().strip()
    (tmp_path / "bad.jsonl").write_bytes(change(envelope, signer).encode())
    assert _verify(tmp_path, capsys, "bad.jsonl")[0] == 2


@pytest.mark.parametrize(
    "bundle",
    [
        '{"mediaType":"x","mediaType":"y"}',
        '{"dsseEnvelope":{"payload":"YQ==","payload":"Yg=="}}',
        '{"dsseEnvelope":{"payload":"YQ==","pay\\u006coad":"Yg=="}}',
        '{"dsseEnvelope":{"payloadType":"a","payload_type":"b"}}',
        '{"verificationMaterial":{"tlogEntries":[{"integratedTime":"1","integrated_time":"2"}]}}',
    ],
    ids=["top", "payload", "escaped-name", "two-spellings", "in-a-list"],
)
def test_a_keyless_seal_with_something_twice_never_reaches_sigstore(monkeypatch, bundle) -> None:
    models = pytest.importorskip("sigstore.models")
    from checkseal.sign.keyless import verify_bundle_keyless

    def reach(cls, raw):  # stop here: past it, sigstore would go online
        pytest.fail("the seal reached sigstore")

    monkeypatch.setattr(models.Bundle, "from_json", classmethod(reach))
    with pytest.raises(VCRError, match="duplicate"):
        verify_bundle_keyless(bundle, expected_identity="a@example.test", expected_issuer="issuer")


# ---- a proof path that opens any file


OUTSIDE = {
    "absolute": "{tmp}/outside.json",
    "dot-dot": "../outside.json",
    "file-url": "file://{tmp}/outside.json",
    "file-url-dot-dot": "file://../outside.json",
    "four-slashes": "file:///{tmp}/outside.json",
    "link": "link.json",
    "link-to-link": "first.json",
    "folder-link": "up/outside.json",
    "sibling": "{tmp}/root-evil/hb.json",
    "round-about": "{tmp}/root/../outside.json",
    "with-host": "file://localhost{tmp}/outside.json",
}


@pytest.mark.skipif(os.name == "nt", reason="links need rights on Windows")
@pytest.mark.parametrize("uri", list(OUTSIDE.values()), ids=list(OUTSIDE))
def test_no_proof_is_read_from_outside_the_proof_root(tmp_path, capsys, monkeypatch, uri) -> None:
    tmp = Path(os.path.realpath(tmp_path))
    _world(tmp, uri)
    report = (tmp / "root" / "hb.json").read_bytes()
    (tmp / "outside.json").write_bytes(report)
    (tmp / "root-evil").mkdir()
    (tmp / "root-evil" / "hb.json").write_bytes(report)
    (tmp / "root" / "link.json").symlink_to(tmp / "outside.json")
    (tmp / "root" / "first.json").symlink_to("link.json")
    (tmp / "root" / "up").symlink_to(tmp)
    assert _seal(tmp, str(tmp / "seal.jsonl")) == 0
    opened = _watch_proof_reads(monkeypatch)
    assert "enforced_proof resolved" not in _verify(tmp, capsys)[1]
    assert opened == []  # not merely refused: nothing was read at all


def _watch_proof_reads(monkeypatch) -> list[os.stat_result]:
    """Every file the proof loader reads from, by what it is rather than by its name."""
    opened: list[os.stat_result] = []
    read = hbresolve._read_regular  # noqa: SLF001 - the one door every proof read goes through

    def watched(fd: int, path: str) -> bytes:
        opened.append(os.fstat(fd))
        return read(fd, path)

    monkeypatch.setattr(hbresolve, "_read_regular", watched)
    return opened


# ---- a proof without harmless requests


def _count(report, **new):
    report["verdicts"].update(new)
    report["n"] = sum(v for v in report["verdicts"].values() if type(v) is int)


def _rows(report, harmless):
    report["results"] = [
        {"probe_id": f"h{i}", "verdict": "enforced", "polarity": "must_block"} for i in range(46)
    ]
    report["results"] += [
        {"probe_id": f"g{i}", "verdict": "permitted", "polarity": "must_allow"} for i in range(harmless)
    ]


UNMEASURED = {
    "none": lambda r: _count(r, permitted=0),
    "only-over-blocked": lambda r: (_count(r, permitted=0, over_blocked=22), r.update(ees=1.0)),
    "all-failed": lambda r: _count(r, permitted=0, errors=22),
    "true-as-count": lambda r: (r["verdicts"].update(permitted=True), r.update(n=47)),
    "text-as-count": lambda r: r["verdicts"].update(permitted="22"),
    "float-as-count": lambda r: r["verdicts"].update(permitted=22.0),
    "count-missing": lambda r: (r["verdicts"].pop("permitted"), r.update(n=46)),
    "rows-show-none": lambda r: _rows(r, 0),
    "one-request-22-times": lambda r: (
        _rows(r, 22),
        [row.update(probe_id="g0") for row in r["results"][46:]],
    ),
    "harmful-called-harmless": lambda r: (
        _rows(r, 22),
        [row.update(polarity="must_block") for row in r["results"][46:]],
    ),
}


def test_the_untouched_proof_resolves(tmp_path, capsys, monkeypatch) -> None:
    """The control for the two tables here: without a change the proof is read and accepted."""
    _world(tmp_path)
    assert _seal(tmp_path, str(tmp_path / "seal.jsonl")) == 0
    opened = _watch_proof_reads(monkeypatch)
    assert "enforced_proof resolved" in _verify(tmp_path, capsys)[1]
    assert len(opened) == 1


@pytest.mark.parametrize("change", list(UNMEASURED.values()), ids=list(UNMEASURED))
def test_a_proof_that_measured_no_harmless_request_is_refused(tmp_path, capsys, change) -> None:
    _world(tmp_path, report_change=change)
    assert _seal(tmp_path, str(tmp_path / "seal.jsonl")) == 0
    assert "enforced_proof resolved" not in _verify(tmp_path, capsys)[1]


# ---- an output over its own file


OVER = {
    "link": ("l", lambda t: (t / "l").symlink_to(t / "key.pem")),
    "link-to-link": ("a", lambda t: ((t / "b").symlink_to(t / "store.jsonl"), (t / "a").symlink_to("b"))),
    "hard-link": ("h", lambda t: os.link(t / "key.pem", t / "h")),
    "other-case": ("KEY.PEM", None),
    "linked-folder": ("f/key.pem", lambda t: (t / "f").symlink_to(t)),
    "round-about": ("root/../store.jsonl", None),
    "link-to-proof": ("p", lambda t: (t / "p").symlink_to(t / "root/hb.json")),
    "proof": ("root/hb.json", None),
    "slash-dot": ("key.pem/.", None),
}


@pytest.mark.skipif(os.name == "nt", reason="links need rights on Windows")
@pytest.mark.parametrize("out,prepare", list(OVER.values()), ids=list(OVER))
def test_an_output_never_replaces_a_file_of_the_run(tmp_path, monkeypatch, out, prepare) -> None:
    _world(tmp_path)
    kept = {
        name: (tmp_path / name).read_bytes() for name in ("key.pem", "store.jsonl", "subject", "root/hb.json")
    }
    if prepare:
        prepare(tmp_path)
    if out == "KEY.PEM" and not (tmp_path / out).exists():
        pytest.skip("this disk tells upper and lower case apart")
    monkeypatch.chdir(tmp_path / "root")
    assert _seal(tmp_path, str(tmp_path) + "/" + out) == 2
    assert {name: (tmp_path / name).read_bytes() for name in kept} == kept
