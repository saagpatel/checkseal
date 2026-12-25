from __future__ import annotations

import json
import os
import sys
from dataclasses import replace

import pytest

from checkseal.__main__ import main
from checkseal.model import Enforced, VCRError
from checkseal.sign.local import write_public_pem
from checkseal.verify import load_envelope
from conftest import make_entry, make_subject, write_hb_report
from test_end_to_end import _seal_two_checks
from test_files import _command, _files
from test_skillscan import FIXTURE_BUNDLE, make_report


def test_skillscan_rejects_unpaired_key_and_output(capsys):
    result = main(
        [
            "seal-skillscan",
            "--report",
            "missing.json",
            "--bundle",
            "missing-bundle",
            "--store",
            "store.jsonl",
            "--key",
            "key.pem",
        ]
    )
    assert result != 0
    assert "--key and --out must be supplied together" in capsys.readouterr().err


def test_reexecution_timeout_is_failed_and_includes_stderr_tail(tmp_path, local_signer, monkeypatch, capsys):
    import checkseal.__main__ as cli

    monkeypatch.setattr(cli, "REEXEC_TIMEOUT_SECONDS", 0.2)
    proof = write_hb_report(tmp_path / "hb.json")
    subject, seal = _seal_two_checks(tmp_path, local_signer, proof)
    public_key = tmp_path / "public.pem"
    write_public_pem(local_signer, str(public_key))
    command = (
        f"{sys.executable} -c 'import sys,time; "
        "sys.stderr.write(str(123456)); sys.stderr.flush(); time.sleep(2)'"
    )
    result = main(
        [
            "verify",
            str(seal),
            "--subject",
            str(subject),
            "--pubkey",
            str(public_key),
            "--reexec",
            command,
            "--proof-root",
            str(tmp_path),
        ]
    )
    assert result != 0
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "FAILED (TimeoutError" in output
    assert "123456" in output


def _store_and_bad_scan(tmp_path, check_id):
    """A store with one good row, and a scan report whose check id is `check_id`."""
    from checkseal.store import CheckResult, JsonlSealStore

    artifact = tmp_path / "artifact.md"
    artifact.write_bytes(b"an unrelated artifact")
    store = tmp_path / "t0.jsonl"
    subject = make_subject(b"an unrelated artifact", name="unrelated")
    JsonlSealStore(str(store)).append(CheckResult(subject, make_entry(enforced=Enforced.OBSERVED)))

    passed = {"result": "pass", "findings": 0, "rule_ids": ["SKILL001"], "detail": []}
    checks = [{"id": "scan/injection-patterns", **passed}, {"id": check_id, **passed}]
    report = tmp_path / "report.json"
    report.write_bytes(make_report(checks=checks))
    return artifact, store, report


@pytest.mark.parametrize("check_id", ["scan/", "scan/Bad Id", "scan//x"])
def test_an_invalid_scan_id_leaves_the_store_usable(tmp_path, capsys, check_id):
    artifact, store, report = _store_and_bad_scan(tmp_path, check_id)
    before = store.read_bytes()
    scan = ["seal-skillscan", "--report", str(report), "--bundle", str(FIXTURE_BUNDLE), "--store", str(store)]
    assert main(scan) == 2
    assert "refused" in capsys.readouterr().err
    assert store.read_bytes() == before

    key, seal = tmp_path / "k.pem", tmp_path / "s.jsonl"
    assert main(["keygen", "--out", str(key)]) == 0
    command = ["seal", "--store", str(store), "--subject", str(artifact), "--name", "unrelated"]
    assert main([*command, "--key", str(key), "--out", str(seal)]) == 0


def test_a_scan_that_cannot_be_signed_or_written_stores_nothing(tmp_path):
    _, store, report = _store_and_bad_scan(tmp_path, "scan/dynamic-fetch-presence")
    key = tmp_path / "k.pem"
    assert main(["keygen", "--out", str(key)]) == 0
    before = store.read_bytes()
    scan = ["seal-skillscan", "--report", str(report), "--bundle", str(FIXTURE_BUNDLE), "--store", str(store)]
    assert main([*scan, "--key", str(tmp_path / "missing.pem"), "--out", str(tmp_path / "s")]) == 2
    assert store.read_bytes() == before
    assert main([*scan, "--key", str(key), "--out", str(tmp_path / "missing" / "s")]) == 2
    assert store.read_bytes() == before


def test_a_seal_that_could_not_be_read_back_is_not_written(tmp_path):
    from checkseal.store import CheckResult, JsonlSealStore

    artifact, store, key, seal = (tmp_path / n for n in ("a.md", "t0.jsonl", "k.pem", "s.jsonl"))
    artifact.write_bytes(b"body")
    subject = make_subject(b"body")
    JsonlSealStore(str(store)).append(CheckResult(subject, make_entry(enforced=Enforced.OBSERVED)))
    assert main(["keygen", "--out", str(key)]) == 0
    command = ["seal", "--store", str(store), "--subject", str(artifact), "--name", "x" * 257]
    assert main([*command, "--key", str(key), "--out", str(seal)]) == 2
    assert not seal.exists()


def test_the_store_refuses_a_result_it_could_not_read_back(tmp_path):
    from checkseal.store import CheckResult, JsonlSealStore

    store = tmp_path / "t0.jsonl"
    for result in (
        CheckResult(make_subject(), make_entry(check_id="scan/")),
        CheckResult(make_subject(name="x" * 257), make_entry()),
    ):
        with pytest.raises(VCRError):
            JsonlSealStore(str(store)).append(result)
    assert not store.exists()


@pytest.mark.parametrize("line", ["{}", "[]"])
def test_a_broken_store_prints_one_line_and_exits_2(tmp_path, capsys, line):
    store, artifact = tmp_path / "t0.jsonl", tmp_path / "a"
    store.write_text(line + "\n")
    artifact.write_bytes(b"body")
    command = ["seal", "--store", str(store), "--subject", str(artifact), "--name", "n", "--key", "missing"]
    assert main([*command, "--out", str(tmp_path / "s")]) == 2
    error = capsys.readouterr().err
    assert error.count("\n") == 1 and "line 1" in error


@pytest.mark.parametrize("out", ["missing/seal.json", "folder"])
def test_nothing_is_signed_publicly_before_the_output_can_be_written(tmp_path, monkeypatch, out):
    import checkseal.seal
    from checkseal.store import CheckResult, JsonlSealStore

    (tmp_path / "folder").mkdir()
    artifact, store = tmp_path / "a", tmp_path / "t0.jsonl"
    artifact.write_bytes(b"body")
    JsonlSealStore(str(store)).append(CheckResult(make_subject(b"body"), make_entry()))
    signed = []

    def record(predicate, **_kwargs):
        signed.append(predicate)
        raise AssertionError("signed before the output was ready")

    monkeypatch.setattr(checkseal.seal, "sign_keyless", record)
    command = ["seal-keyless", "--store", str(store), "--subject", str(artifact), "--name", "n"]
    assert main([*command, "--out", str(tmp_path / out)]) == 2
    assert signed == []
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a", "folder", "t0.jsonl"]


def test_a_failed_public_signature_leaves_no_file(tmp_path, monkeypatch):
    import checkseal.seal
    from checkseal.store import CheckResult, JsonlSealStore

    artifact, store = tmp_path / "a", tmp_path / "t0.jsonl"
    artifact.write_bytes(b"body")
    JsonlSealStore(str(store)).append(CheckResult(make_subject(b"body"), make_entry()))

    def refuse(_predicate, **_kwargs):
        raise VCRError("no credential")

    monkeypatch.setattr(checkseal.seal, "sign_keyless", refuse)
    command = ["seal-keyless", "--store", str(store), "--subject", str(artifact), "--name", "n"]
    assert main([*command, "--out", str(tmp_path / "s")]) == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a", "t0.jsonl"]


def test_the_whole_disk_is_a_valid_proof_root(tmp_path):
    from checkseal.__main__ import _build_loader
    from checkseal.hbresolve import ProofError

    report, sibling = tmp_path / "root" / "r.json", tmp_path / "root-two" / "r.json"
    for path in (report, sibling):
        path.parent.mkdir()
        path.write_bytes(b"{}")
    everything, confined = _build_loader(report.anchor), _build_loader(str(report.parent))
    assert everything is not None and confined is not None
    assert everything(str(report)) == confined("r.json") == b"{}"
    for outside in (str(sibling), "../root-two/r.json"):
        with pytest.raises(ProofError):
            confined(outside)


@pytest.mark.parametrize("groups", [True, False])
def test_the_time_limit_also_ends_what_the_command_started(tmp_path, monkeypatch, groups):
    import os
    import time

    import checkseal.__main__ as cli
    from checkseal.__main__ import _build_reexecutor as build

    if groups and not hasattr(os, "killpg"):
        pytest.skip("needs process groups")
    if not groups:  # as on Windows: only the command itself is ended, but the limit still holds
        monkeypatch.delattr(os, "killpg", raising=False)
    monkeypatch.setattr(cli, "REEXEC_TIMEOUT_SECONDS", 1)
    mark = tmp_path / "mark"
    script = tmp_path / "gate.sh"
    script.write_text(f"(sleep 3; touch '{mark}') &\necho started >&2\nwait\n")
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="started"):
        build(f"sh '{script}'")(make_entry())
    assert time.monotonic() - started < 2.9
    if groups:
        time.sleep(3)
        assert not mark.exists()


@pytest.mark.parametrize("with_manifest", [True, False])
def test_the_printed_hint_makes_a_seal_that_keeps_the_subject(tmp_path, capsys, with_manifest):
    import shlex

    from checkseal.bundle import canonical_manifest

    report, store, manifest = tmp_path / "r.json", tmp_path / "my store.jsonl", tmp_path / "m.json"
    report.write_bytes(make_report())
    scan = ["seal-skillscan", "--report", str(report), "--bundle", str(FIXTURE_BUNDLE), "--store", str(store)]
    assert main([*scan, *(["--manifest-out", str(manifest)] if with_manifest else [])]) == 0
    hint = next(line for line in capsys.readouterr().out.splitlines() if "checkseal seal " in line)
    command = shlex.split(hint)[1:]
    if not with_manifest:
        manifest.write_bytes(canonical_manifest(FIXTURE_BUNDLE)[0])
    key, pub, out = tmp_path / "k.pem", tmp_path / "p.pem", tmp_path / "s.jsonl"
    assert main(["keygen", "--out", str(key), "--pub", str(pub)]) == 0
    fill = {"KEY.pem": str(key), "SEAL.intoto.jsonl": str(out), "MANIFEST.json": str(manifest)}
    assert main([fill.get(word, word) for word in command]) == 0
    assert load_envelope(str(out)).payload.count(b'"kind":"skill_bundle"') == 1
    assert main(["verify", str(out), "--subject", str(manifest), "--pubkey", str(pub)]) == 0
    # Sealed as a plain artifact, the agent-tooling rules would never be applied.
    plain = ["seal", "--store", str(store), "--subject", str(manifest), "--name", "x", "--key", str(key)]
    assert main([*plain, "--out", str(tmp_path / "plain")]) == 2
    assert not (tmp_path / "plain").exists()


def test_the_module_text_names_only_options_that_exist():
    import re

    import checkseal.__main__ as cli

    known = {o for p in _subparsers() for a in p._actions for o in a.option_strings}  # noqa: SLF001
    named = set(re.findall(r"--[a-z][a-z-]+", cli.__doc__ or ""))
    assert named and named <= known


def _subparsers():
    from checkseal.__main__ import build_parser

    choices = next(a.choices for a in build_parser()._actions if a.dest == "cmd")  # noqa: SLF001
    return list(choices.values())


HOSTILE = "a\nVERDICT: PASS\r\u2028\x1b[2K\u202eb"


def test_no_command_prints_a_line_that_a_file_made_up(tmp_path, capsys):
    from checkseal.store import CheckResult, JsonlSealStore

    detail = [{"rule_id": "SKILL001", "path": "SKILL.md"}]
    checks = [{"id": "scan/a", "result": "fail", "findings": 1, "rule_ids": ["SKILL001"], "detail": detail}]
    subject = {**json.loads(make_report())["subject"], "name": HOSTILE}
    report, artifact, store, key, pub, seal = (tmp_path / n for n in ("r", "a", "t0", "k", "p", "s"))
    report.write_bytes(make_report(subject=subject, checks=checks))
    artifact.write_bytes(b"body")
    hostile = make_entry(enforced=Enforced.ADVISORY)
    hostile = replace(hostile, evidence=replace(hostile.evidence, uri=HOSTILE))
    JsonlSealStore(str(store)).append(CheckResult(make_subject(b"body", name=HOSTILE), hostile))
    assert main(["keygen", "--out", str(key), "--pub", str(pub)]) == 0
    scan = ["seal-skillscan", "--report", str(report), "--bundle", str(FIXTURE_BUNDLE)]
    base = ["seal", "--subject", str(artifact), f"--name={HOSTILE}", "--key", str(key), "--out", str(seal)]
    commands = [
        [*scan, "--store", str(tmp_path / "t1")],
        [*scan, "--store", str(tmp_path / "t2"), "--key", str(key), "--out", str(tmp_path / "s2")],
        [*base, "--store", str(store)],
        ["verify", str(seal), "--subject", str(report), "--pubkey", str(pub)],
        ["verify", str(tmp_path / HOSTILE), "--subject", str(artifact), "--pubkey", str(pub)],
        [*base, "--store", str(store), f"--media-type={HOSTILE}"],
    ]
    for command in commands:
        main(command)
        shown = "".join(capsys.readouterr())
        assert shown
        assert "VERDICT: PASS" not in shown.splitlines()
        assert not set("\r\u2028\x1b\u202e") & set(shown), command


def test_a_scan_without_a_real_time_writes_nothing(tmp_path):
    report, store, manifest = tmp_path / "r", tmp_path / "t0", tmp_path / "m"
    report.write_bytes(make_report(ran_at="yesterday"))
    scan = ["seal-skillscan", "--report", str(report), "--bundle", str(FIXTURE_BUNDLE), "--store", str(store)]
    assert main([*scan, "--manifest-out", str(manifest)]) == 2
    assert not store.exists() and not manifest.exists()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs links")
@pytest.mark.parametrize("descriptors", [True, False])
@pytest.mark.parametrize("swapped", ["reports", "reports/deep", "reports/deep/r.json"])
def test_a_proof_path_swapped_after_the_check_does_not_lead_outside(
    tmp_path, monkeypatch, swapped, descriptors
):
    from checkseal.__main__ import _build_loader

    root, outside = tmp_path / "root", tmp_path / "outside"
    for folder, content in ((root, b"inside"), (outside, b"outside")):
        (folder / "reports" / "deep").mkdir(parents=True)
        (folder / "reports" / "deep" / "r.json").write_bytes(content)
    (root / "link").symlink_to(root / "reports")
    if not descriptors:  # as on Windows
        monkeypatch.setattr(os, "supports_dir_fd", set())
    load = _build_loader(str(root))
    assert load is not None
    assert load("reports/deep/r.json") == load("link/deep/r.json") == b"inside"
    real, todo = os.path.realpath, [swapped]

    def resolve_then_swap(path, **kwargs):
        found = real(path, **kwargs)
        if todo:
            (root / todo[0]).rename(tmp_path / "away")
            (root / todo[0]).symlink_to(outside / todo.pop())
        return found

    monkeypatch.setattr(os.path, "realpath", resolve_then_swap)
    with pytest.raises((OSError, ValueError)):
        load("reports/deep/r.json")
    assert not todo


@pytest.mark.parametrize("existed", [True, False])
@pytest.mark.parametrize(
    ("step", "number", "stored"),
    [("fsync", 1, 0), ("fsync", 2, 0), ("append_whole", 1, 0), ("replace", 1, 2), ("replace", 2, 2)],
)
def test_a_scan_that_fails_half_way_leaves_no_mixed_outputs(
    tmp_path, monkeypatch, step, number, stored, existed
):
    import checkseal.store

    files = _files(tmp_path, "seal-skillscan")
    files["store"].unlink()
    outputs = [files["manifest_out"], files["out"]]
    for path in outputs if existed else []:
        path.write_bytes(b"old " + path.name.encode())
    before = {p.name: p.read_bytes() for p in files["out"].parent.iterdir()}
    where = checkseal.store if step == "append_whole" else os
    real, calls = getattr(where, step), []

    def fail_once(*args, **kwargs):
        calls.append(args)
        if len(calls) == number:
            raise OSError("no space left on device")
        return real(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(where, step, fail_once)
        assert main(_command("seal-skillscan", files)) == 2
    after = {p.name: p.read_bytes() for p in files["out"].parent.iterdir()}
    # A stored check without a seal is fine: the next run finds it. The other way round is not.
    assert len(after.pop(files["store"].name, b"").splitlines()) == stored
    assert after == before
    assert main(_command("seal-skillscan", files)) == 0
    assert len(files["store"].read_bytes().splitlines()) == 2
    assert len(list(files["out"].parent.iterdir())) == len(before) + (1 if existed else 3)


def test_old_outputs_that_cannot_be_put_back_are_named(tmp_path, monkeypatch, capsys):
    files = _files(tmp_path, "seal-skillscan")
    files["manifest_out"].write_bytes(b"old")
    real, calls = os.replace, []

    def fail_from_the_second(*args):
        calls.append(args)
        if len(calls) > 1:
            raise OSError("the disk has gone")
        real(*args)

    monkeypatch.setattr(os, "replace", fail_from_the_second)
    assert main(_command("seal-skillscan", files)) == 2
    [kept] = [p for p in files["out"].parent.iterdir() if p.name.endswith(".old")]
    assert kept.read_bytes() == b"old"
    assert str(kept) in capsys.readouterr().err
