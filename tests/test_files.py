"""No command may destroy one of its own files, or sign what it then cannot write.

Every command, every output, every other file it is given, and every way to name one file twice.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

import checkseal.files
import checkseal.seal
from checkseal.__main__ import build_parser, main
from checkseal.bundle import canonical_manifest
from checkseal.files import append_whole, written_together
from checkseal.model import Enforced, EnforcedProof
from checkseal.seal import Seal
from checkseal.sign.base import SigningTier
from checkseal.sign.local import LocalKeySigner, write_private_pem
from checkseal.store import CheckResult, JsonlSealStore, readable_payload
from conftest import make_entry, make_subject, write_hb_report
from test_skillscan import FIXTURE_BUNDLE, make_report

# What each command writes, and what it reads. The store of seal-skillscan is written to.
WRITES = {
    "keygen": ["out", "pub"],
    "seal": ["out"],
    "seal-skillscan": ["out", "manifest_out", "store"],
    "seal-keyless": ["out"],
}
READS = {
    "keygen": [],
    "seal": ["store", "subject", "key"],
    "seal-skillscan": ["report", "key"],
    "seal-keyless": ["store", "subject"],
}
READ_ONLY = {"verify", "verify-keyless"}
NOT_PATHS = {"help", "name", "kind", "media_type", "authority", "runner", "identity_token"}
PAIRS = [
    (command, output, other)
    for command, outputs in WRITES.items()
    for i, output in enumerate(outputs)
    for other in READS[command] + outputs[i + 1 :]
]
OUTPUTS = [(command, output) for command, outputs in WRITES.items() for output in outputs]


@pytest.fixture
def signed(monkeypatch):
    """Records public signatures instead of making them."""
    made = []

    def sign(predicate, **_kwargs):
        made.append(predicate)
        return Seal(tier=SigningTier.T2, statement={}, bundle_json='{"public": "seal"}')

    monkeypatch.setattr(checkseal.seal, "sign_keyless", sign)
    return made


def _files(tmp_path: Path, command: str) -> dict[str, Path]:
    """A complete, working set of files for one command."""
    folder = tmp_path / "work"
    folder.mkdir()
    files = {name: folder / f"{name}.file" for name in {*WRITES[command], *READS[command]}}
    if "key" in files:
        write_private_pem(LocalKeySigner.generate(), str(files["key"]))
    if "subject" in files:
        files["subject"].write_bytes(b"body")
    if "report" in files:
        files["report"].write_bytes(make_report())
        files["bundle"] = FIXTURE_BUNDLE
    if "store" in files:
        row = CheckResult(make_subject(b"body"), make_entry(enforced=Enforced.OBSERVED))
        JsonlSealStore(str(files["store"])).append(row)
    return files


def _command(command: str, files: dict[str, object]) -> list[str]:
    words = [command]
    for name, path in files.items():
        words += [f"--{name.replace('_', '-')}={path}"]
    return [*words, "--name=n"] if command in ("seal", "seal-keyless") else words


def _snapshot(folder: Path) -> dict[str, object]:
    return {
        str(p.relative_to(folder)): os.readlink(p) if p.is_symlink() else p.read_bytes()
        for p in folder.rglob("*")
        if p.is_symlink() or p.is_file()
    }


def test_every_option_of_every_command_is_covered_here():
    commands = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))  # noqa: SLF001
    assert set(commands.choices) == set(WRITES) | READ_ONLY
    for command in WRITES:
        options = {a.dest for a in commands.choices[command]._actions} - NOT_PATHS - {"bundle"}  # noqa: SLF001
        assert options == {*WRITES[command], *READS[command]}, command


@pytest.mark.parametrize("command", list(WRITES))
def test_the_files_used_here_work(tmp_path, signed, command):
    assert main(_command(command, _files(tmp_path, command))) == 0


@pytest.mark.parametrize("how", ["same", "dotted", "symlink", "hard link", "folder link", "case"])
@pytest.mark.parametrize(("command", "output", "other"), PAIRS)
def test_no_output_may_be_another_file_of_the_command(tmp_path, signed, capsys, command, output, other, how):
    files = _files(tmp_path, command)
    target = files[other]
    if how == "same":
        alias = target
    elif how == "dotted":
        alias = target.parent / ".." / target.parent.name / target.name
    elif how == "folder link":
        (tmp_path / "way").symlink_to(target.parent, target_is_directory=True)
        alias = tmp_path / "way" / target.name
    elif how == "case":
        alias = target.with_name(target.name.upper())
        if target.exists() and not alias.exists():
            pytest.skip("upper and lower case are different files here")
    else:
        if how == "hard link" and not target.exists():
            pytest.skip("nothing to link to")
        alias = target.parent / "alias"
        alias.symlink_to(target) if how == "symlink" else alias.hardlink_to(target)
    if files[output].exists():
        files[output].unlink()
    files[output] = alias
    before = _snapshot(tmp_path)
    assert main(_command(command, files)) == 2
    assert _snapshot(tmp_path) == before
    assert signed == []
    error = capsys.readouterr().err
    assert error.count("\n") == 1 and "same file" in error, error


@pytest.mark.parametrize("what", ["empty", "slash", "long", "no folder", "folder", "locked"])
@pytest.mark.parametrize(("command", "output"), OUTPUTS)
def test_an_output_that_cannot_be_written_stops_everything_first(
    tmp_path, signed, capsys, command, output, what
):
    files: dict[str, object] = dict(_files(tmp_path, command))
    path = tmp_path / "work" / "target"
    value: object = {
        "empty": "",
        "slash": f"{path}{os.sep}",
        "long": path.with_name("x" * 300),
        "no folder": tmp_path / "missing" / "target",
        "folder": tmp_path,
        "locked": path,
    }[what]
    files[output] = value
    if what == "locked":
        if not hasattr(os, "chflags"):
            pytest.skip("needs a way to lock a file")
        path.write_bytes(b"locked")
        os.chflags(path, stat.UF_IMMUTABLE)
    before = _snapshot(tmp_path)
    try:
        assert main(_command(command, files)) == 2
        assert _snapshot(tmp_path) == before
    finally:
        if what == "locked":
            os.chflags(path, 0)
    assert signed == []
    assert capsys.readouterr().err.count("\n") == 1


@pytest.mark.parametrize("command", ["seal", "seal-keyless"])
@pytest.mark.parametrize("prefix", ["", "file://"])
def test_no_seal_replaces_the_report_that_proves_it(tmp_path, signed, command, prefix):
    files = _files(tmp_path, command)
    files["store"].unlink()
    proof = write_hb_report(tmp_path / "work" / "hb.json")
    entry = make_entry(proof=type(proof)(sha256=proof.sha256, uri=prefix + proof.uri))
    JsonlSealStore(str(files["store"])).append(CheckResult(make_subject(b"body"), entry))
    files["out"] = tmp_path / "work" / "hb.json"
    before = _snapshot(tmp_path)
    assert main(_command(command, files)) == 2
    assert _snapshot(tmp_path) == before
    assert signed == []


@pytest.mark.parametrize("output", ["out", "manifest_out", "store"])
def test_nothing_is_written_into_the_scanned_folder(tmp_path, output):
    files = _files(tmp_path, "seal-skillscan")
    files["bundle"] = Path(shutil.copytree(FIXTURE_BUNDLE, tmp_path / "bundle"))
    files[output] = files["bundle"] / "SKILL.md"
    before = _snapshot(tmp_path)
    assert main(_command("seal-skillscan", files)) == 2
    assert _snapshot(tmp_path) == before


def _fail(*_args, **_kwargs):
    raise OSError("no space left on device")


def test_a_public_seal_that_cannot_take_its_name_is_kept(tmp_path, signed, monkeypatch, capsys):
    files = _files(tmp_path, "seal-keyless")
    monkeypatch.setattr(os, "replace", _fail)
    assert main(_command("seal-keyless", files)) == 2
    kept = [p for p in files["out"].parent.iterdir() if p.name.startswith(".checkseal-")]
    assert len(kept) == 1 and str(kept[0]) in capsys.readouterr().err
    assert kept[0].read_bytes() == b'{"public": "seal"}'
    if os.name == "posix":
        assert stat.S_IMODE(kept[0].stat().st_mode) == 0o600


@pytest.mark.parametrize("step", ["write", "fsync"])
def test_a_public_seal_that_cannot_be_written_is_printed_whole(tmp_path, signed, monkeypatch, capsys, step):
    files = _files(tmp_path, "seal-keyless")
    before = _snapshot(tmp_path)
    if step == "fsync":
        monkeypatch.setattr(os, "fsync", _fail)
    else:
        real = os.fdopen

        def full_disk(fd, mode):
            fh = real(fd, mode, buffering=0)

            class Full:
                def __enter__(self):
                    return self

                def __exit__(self, *_exc):
                    fh.close()

                def write(self, data):
                    fh.write(data[:5])
                    _fail()

            return Full()

        monkeypatch.setattr(os, "fdopen", full_disk)
    assert main(_command("seal-keyless", files)) == 2
    assert len(signed) == 1
    lines = capsys.readouterr().err.splitlines()
    begin, end = lines.index("-----BEGIN CHECKSEAL SEAL-----"), lines.index("-----END CHECKSEAL SEAL-----")
    assert lines[begin + 1 : end] == ['{"public": "seal"}']
    assert not any("seal is in" in line for line in lines)
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize(("command", "output"), OUTPUTS)
def test_a_folder_that_only_exists_after_tidying_the_path_does_not_count(
    tmp_path, signed, monkeypatch, command, output
):
    monkeypatch.chdir(tmp_path)
    files: dict[str, object] = dict(_files(tmp_path, command))
    files[output] = os.path.join("nolink", "..", "x")
    before = _snapshot(tmp_path)
    assert main(_command(command, files)) == 2
    assert signed == []
    assert _snapshot(tmp_path) == before


def test_a_path_through_a_link_and_back_goes_where_the_system_says(tmp_path, signed):
    files = _files(tmp_path, "seal-keyless")
    (tmp_path / "far" / "deep").mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "far" / "deep", target_is_directory=True)
    files["out"] = Path(os.path.join(str(tmp_path), "link", "..", "seal"))
    assert main(_command("seal-keyless", files)) == 0
    assert (tmp_path / "far" / "seal").read_bytes() == b'{"public": "seal"}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["far", "link", "work"]


def test_an_input_given_with_a_slash_at_the_end_is_not_overwritten(tmp_path):
    files = {**_files(tmp_path, "seal-skillscan")}
    archive = tmp_path / "scan.mcpb"
    archive.write_bytes(b"scanned")
    for option in ("bundle", "report", "key"):
        with pytest.raises(ValueError, match="the same file"):
            checkseal.files.check_outputs({"--out": str(archive)}, {f"--{option}": f"{archive}/"})
    files["bundle"], files["out"] = f"{archive}/", archive
    assert main(_command("seal-skillscan", files)) == 2
    assert archive.read_bytes() == b"scanned"


@pytest.mark.parametrize(
    ("link", "written"),
    [
        ("missing/../rows.jsonl", None),
        ("rows.jsonl/../rows.jsonl", None),
        ("rows.jsonl/", None),
        ("store", None),  # itself
        ("rows.jsonl", "rows.jsonl"),
        ("other/../new.jsonl", "new.jsonl"),
        ("second", "other/new.jsonl"),  # a link to a link to a file that is not there yet
    ],
)
def test_a_store_link_leads_only_where_the_system_would_go(tmp_path, link, written):
    files = _files(tmp_path, "seal-skillscan")
    place = tmp_path / "place"
    (place / "other").mkdir(parents=True)
    (place / "second").symlink_to("other/new.jsonl")
    files["store"].rename(place / "rows.jsonl")
    files["store"] = place / "store"
    files["store"].symlink_to(link)
    before = _snapshot(place)
    assert main(_command("seal-skillscan", files)) == (0 if written else 2)
    after = _snapshot(place)
    assert {name for name in after if after[name] != before.get(name)} == ({written} if written else set())


@pytest.mark.parametrize("command", ["seal", "seal-keyless"])
@pytest.mark.parametrize("uri", [".", "", "/", "https://example.test/r.json", "missing.json"])
def test_a_proof_address_that_is_no_file_does_not_block_a_seal(tmp_path, signed, monkeypatch, command, uri):
    monkeypatch.chdir(tmp_path)
    files = _files(tmp_path, command)
    files["store"].unlink()
    entry = make_entry(proof=EnforcedProof(sha256="0" * 64, uri=uri))
    JsonlSealStore(str(files["store"])).append(CheckResult(make_subject(b"body"), entry))
    assert main(_command(command, files)) == 0


def test_a_local_seal_that_cannot_take_its_name_leaves_nothing(tmp_path, monkeypatch):
    files = _files(tmp_path, "seal")
    before = _snapshot(tmp_path)

    def fail(*_args, **_kwargs):
        raise PermissionError("the name is taken")

    monkeypatch.setattr(os, "replace", fail)
    assert main(_command("seal", files)) == 2
    assert _snapshot(tmp_path) == before


def test_an_unusable_key_stops_a_scan_before_anything_is_written(tmp_path):
    files = _files(tmp_path, "seal-skillscan")
    files["key"].write_bytes(b"not a key")
    before = _snapshot(tmp_path)
    assert main(_command("seal-skillscan", files)) == 2
    assert _snapshot(tmp_path) == before


def _half_then(action):
    """A stand-in for one write: puts three quarters on disk, runs `action`, then the disk is full."""
    real, calls = checkseal.files._write, []  # noqa: SLF001

    def write(fh, data):
        calls.append(len(data))
        if len(calls) == 1:
            return real(fh, data[: len(data) * 3 // 4])  # all of the first row, part of the second
        if len(calls) == 2:
            action()
            _fail()
        return real(fh, data)

    return write


@pytest.mark.parametrize("existed", [True, False])
def test_a_half_failed_store_write_is_taken_back(tmp_path, monkeypatch, existed):
    files = _files(tmp_path, "seal-skillscan")
    if not existed:
        files["store"].unlink()
    before = files["store"].read_bytes() if existed else b""
    with monkeypatch.context() as patch:
        patch.setattr(checkseal.files, "_write", _half_then(lambda: None))
        assert main(_command("seal-skillscan", files)) == 2
    assert files["store"].read_bytes() == before  # a store is never removed
    assert main(_command("seal-skillscan", files)) == 0
    assert len(JsonlSealStore(str(files["store"])).read()) == 2 + existed


ROW = b'{"writer": "B", "result": "fail"}\n'


@pytest.mark.skipif(checkseal.files.fcntl is None, reason="needs file locks")
@pytest.mark.parametrize("existed", [True, False])
def test_a_second_writer_waits_and_keeps_its_row(tmp_path, monkeypatch, existed):
    store = tmp_path / "store"
    if existed:
        store.write_bytes(b"old\n")
    other = threading.Thread(target=append_whole, args=(str(store), lambda _: ROW))

    def start_other():
        other.start()
        other.join(0.3)
        assert other.is_alive()  # it waits for the lock

    monkeypatch.setattr(checkseal.files, "_write", _half_then(start_other))
    with pytest.raises(OSError, match="no space"):
        append_whole(str(store), lambda _: b"A one\nA two\n")
    other.join(10)
    assert store.read_bytes() == (b"old\n" if existed else b"") + ROW


@pytest.mark.parametrize("lock", ["missing", "refused"])
@pytest.mark.parametrize("other", ["nobody", "before", "between"])
def test_without_a_lock_nothing_is_cut_off_and_the_line_is_named(tmp_path, monkeypatch, lock, other):
    store = tmp_path / "store"
    store.write_bytes(b"old\n")
    if lock == "missing":
        monkeypatch.setattr(checkseal.files, "fcntl", None)
    else:
        if checkseal.files.fcntl is None:
            pytest.skip("needs file locks")

        def refuse(*_args):
            raise OSError(errno.ENOTSUP, "no locks on this disk")

        monkeypatch.setattr(checkseal.files.fcntl, "flock", refuse)
    real, calls = checkseal.files._write, []  # noqa: SLF001

    def add_row():
        with open(store, "ab") as fh:
            fh.write(ROW)

    def write(fh, data):
        calls.append(data)
        if len(calls) == 1:
            if other == "before":
                add_row()
            return real(fh, data[:9])
        if other == "between":
            add_row()
        return _fail()

    monkeypatch.setattr(checkseal.files, "_write", write)
    line = 4 if other == "before" else 3
    with pytest.raises(OSError, match=f"line {line} may be incomplete.*no space"):
        append_whole(str(store), lambda _: b"A one\nA two\n")
    rest = {"before": ROW + b"A one\nA t", "between": b"A one\nA t" + ROW}
    assert store.read_bytes() == b"old\n" + rest.get(other, b"A one\nA t")


def test_a_second_run_does_not_store_the_same_rows_again(tmp_path, capsys):
    files = _files(tmp_path, "seal-skillscan")
    assert main(_command("seal-skillscan", files)) == 0
    assert "already" not in capsys.readouterr().out
    stored = files["store"].read_bytes()
    assert main(_command("seal-skillscan", files)) == 0
    assert files["store"].read_bytes() == stored
    assert "2 of 2 were already in the store" in capsys.readouterr().out


@pytest.mark.skipif(checkseal.files.fcntl is None, reason="needs file locks")
def test_two_commands_at_once_number_and_compare_rows_one_after_the_other(tmp_path, monkeypatch):
    store = JsonlSealStore(str(tmp_path / "store"))
    results = [CheckResult(make_subject(b"body"), make_entry(check_id=f"guard/c{i}")) for i in range(3)]
    real = JsonlSealStore._parsed  # noqa: SLF001

    def slow_read(self, content):
        rows = real(self, content)
        time.sleep(0.05)  # long enough for the others to read the same rows, if nothing stops them
        return rows

    monkeypatch.setattr(JsonlSealStore, "_parsed", slow_read)
    new: list[int] = []
    jobs = [threading.Thread(target=lambda: new.append(store.append_new(results))) for _ in range(4)]
    jobs += [threading.Thread(target=store.append, args=(results[0],)) for _ in range(4)]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join(20)
    rows = store.read()
    assert [row.id for row in rows] == list(range(1, len(rows) + 1))
    kept = [row.payload for row in rows]
    assert sum(new) + 4 == len(kept)
    assert kept.count(readable_payload(results[1])) == kept.count(readable_payload(results[2])) == 1


def test_the_same_result_twice_in_one_call_is_stored_once(tmp_path):
    store = JsonlSealStore(str(tmp_path / "store"))
    result = CheckResult(make_subject(b"body"), make_entry())
    assert store.append_new([result, result]) == 1
    assert len(store.read()) == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("what", ["pipe", "socket"])
@pytest.mark.parametrize(("command", "output"), [pair for pair in OUTPUTS if pair[0] != "keygen"])
def test_an_output_that_is_no_regular_file_is_refused_and_left(tmp_path, command, output, what, linked):
    files = _files(tmp_path, command)
    path = tmp_path / "p"
    if what == "pipe":
        os.mkfifo(path)
    else:
        with socket.socket(socket.AF_UNIX) as listener:
            here = os.getcwd()
            os.chdir(tmp_path)  # the full path is too long for a socket
            try:
                listener.bind("p")
            finally:
                os.chdir(here)
    kind = path.stat().st_mode
    files[output] = path
    if linked:
        files[output] = tmp_path / "link"
        files[output].symlink_to(path)
    words = _command(command, files) + (["--identity-token=x"] if command == "seal-keyless" else [])
    # In a process of its own, with a time limit: opening a pipe can wait for ever.
    done = subprocess.run(
        [sys.executable, "-m", "checkseal", *words], capture_output=True, text=True, timeout=20
    )
    assert done.returncode == 2
    assert "not a regular file" in done.stderr
    assert path.stat().st_mode == kind


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_store_never_appends_to_something_else(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(OSError, match="not a regular file"):
        append_whole(str(tmp_path / "pipe"), lambda _: ROW)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_a_store_can_be_read_from_a_process_substitution(tmp_path):
    files = _files(tmp_path, "seal")
    store = files.pop("store")
    words = [sys.executable, "-m", "checkseal", *_command("seal", files)]
    script = f"{shlex.join(words)} --store <(cat {shlex.quote(str(store))})"
    for kind, code in (("artifact", 0), ("harness_config", 2)):  # its one read also checks the kind
        done = subprocess.run(["bash", "-c", f"{script} --kind {kind}"], capture_output=True, timeout=20)
        assert done.returncode == code, done.stderr


@pytest.mark.parametrize("through_link", [False, True])
def test_a_store_that_is_a_scanned_file_under_another_name_is_refused(tmp_path, through_link):
    files = _files(tmp_path, "seal-skillscan")
    files["bundle"] = Path(shutil.copytree(FIXTURE_BUNDLE, tmp_path / "bundle"))
    inside = files["bundle"] / "log.jsonl"
    inside.write_bytes(b"")  # an empty store, and a scanned file
    digest = canonical_manifest(files["bundle"])[1]
    subject = {**json.loads(make_report())["subject"], "digest": digest}
    files["report"].write_bytes(make_report(subject=subject))
    files["store"].unlink()
    files["store"].hardlink_to(inside)
    if through_link:
        (tmp_path / "link").symlink_to(files["store"])
        files["store"] = tmp_path / "link"
    before = _snapshot(tmp_path)
    assert main(_command("seal-skillscan", files)) == 2
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize("output", ["cp1252", "gone"])
@pytest.mark.parametrize("command", list(WRITES))
def test_a_message_that_cannot_be_shown_does_not_undo_finished_work(tmp_path, signed, command, output):
    files = _files(tmp_path, command)
    code = (  # in a process of its own, because the end of the process writes too
        "import sys, checkseal.seal as s; from checkseal.sign.base import SigningTier; "
        "s.sign_keyless = lambda *a, **k: s.Seal(tier=SigningTier.T2, statement={}, bundle_json='{}'); "
        "from checkseal.__main__ import main; sys.exit(main(sys.argv[1:]))"
    )
    words = [w.replace("--name=n", "--name=日本") for w in _command(command, files)]
    read_end, write_end = os.pipe()
    if output == "gone":
        os.close(read_end)
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    done = subprocess.run(
        [sys.executable, "-c", code, *words], stdout=write_end, stderr=subprocess.PIPE, env=env, timeout=30
    )
    os.close(write_end)
    assert (done.returncode, done.stderr) == (0, b"")
    assert all(files[name].exists() for name in WRITES[command])
    if output != "gone":
        with os.fdopen(read_end, "rb") as fh:
            shown = fh.read()
        assert (b"\\u65e5\\u672c" in shown) is (command in ("seal", "seal-keyless"))


@pytest.mark.parametrize("step", ["replace", "both streams"])
def test_a_public_seal_is_where_the_error_says(tmp_path, monkeypatch, capsys, step):
    """Interrupted just after it took its name; or nothing can be printed, so the file has to stay."""
    out, real = tmp_path / "out", os.replace

    def then_interrupt(*args):
        real(*args)
        raise KeyboardInterrupt

    if step == "replace":
        monkeypatch.setattr(os, "replace", then_interrupt)
    else:
        monkeypatch.setattr(os, "fsync", _fail)
        monkeypatch.setattr(sys, "stderr", None)
        monkeypatch.setattr(sys, "stdout", SimpleNamespace(write=_fail, flush=_fail))
    with pytest.raises((KeyboardInterrupt, OSError)):
        checkseal.files.write_after(str(out), lambda: b"seal")
    monkeypatch.undo()
    [left] = tmp_path.iterdir()
    assert left.read_bytes() == b"seal"
    assert step == "both streams" or capsys.readouterr().err.endswith(f" {left}\n")


@pytest.mark.parametrize(("error", "refused"), [("EACCES", False), ("EPERM", True), ("EROFS", True)])
def test_only_a_read_only_file_can_still_be_replaced(tmp_path, monkeypatch, error, refused):
    (tmp_path / "out").write_bytes(b"old")

    def fail(*_args):
        raise OSError(getattr(errno, error), "refused")

    monkeypatch.setattr(os, "open", fail)
    try:
        checkseal.files.check_outputs({"--out": str(tmp_path / "out")}, {})
    except OSError as exc:
        assert refused and exc.errno == getattr(errno, error)
    else:
        assert not refused


def _pair(tmp_path, who: str, folder: str = "one") -> dict[str, bytes]:
    # The second run names the same files the other way round, and one of them through a link.
    if who == "A":
        for name in ("one", "two"):
            (tmp_path / name).mkdir()
        (tmp_path / "link").symlink_to(tmp_path / "one")
        for path in ("one/manifest", f"{folder}/seal"):
            (tmp_path / path).write_bytes(b"old")
        return {f"{tmp_path}/one/manifest": b"A", f"{tmp_path}/{folder}/seal": b"A"}
    return {f"{tmp_path}/{folder}/seal": b"B", f"{tmp_path}/link/manifest": b"B"}


def _run(files: dict[str, bytes]) -> None:
    with written_together(files):
        pass


def _held(tmp_path) -> list[tuple[str, bytes]]:
    return sorted((p.name, p.read_bytes()) for name in ("one", "two") for p in (tmp_path / name).iterdir())


def _after_replace(monkeypatch, left: int, action, *, fails: bool) -> None:
    """Run `action` right after so many replacements; perhaps let the next one fail."""
    real = os.replace

    def replace(*args):
        nonlocal left
        left -= 1
        if left <= 0:
            monkeypatch.setattr(os, "replace", real)
        real(*args) if left >= 0 else _fail()
        if left == 0:
            action()
            monkeypatch.setattr(os, "replace", replace if fails else real)

    monkeypatch.setattr(os, "replace", replace)


@pytest.mark.skipif(checkseal.files.fcntl is None, reason="needs file locks")
@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("folder", ["one", "two"])
def test_a_second_run_for_the_same_outputs_waits_for_the_first(tmp_path, monkeypatch, folder, fails):
    first, second, store = _pair(tmp_path, "A", folder), _pair(tmp_path, "B", folder), tmp_path / "one/store"
    folders = {(tmp_path / name).stat().st_ino for name in ("one", folder)}
    moved_on, real, taken = threading.Event(), checkseal.files.fcntl.flock, {}

    def flock(fh, how):
        if (place := os.fstat(fh if isinstance(fh, int) else fh.fileno()).st_ino) in folders:
            taken.setdefault(threading.current_thread(), {})[place] = True
        try:
            real(fh, how)
        except OSError:
            moved_on.set()  # the second run has met the lock
            raise

    def run(files, line):
        with written_together(files):
            append_whole(str(store), lambda _before: line)
        moved_on.set()  # or nothing has stopped the second run

    other = threading.Thread(target=run, args=(second, b"B\n"))
    monkeypatch.setattr(checkseal.files.fcntl, "flock", flock)
    _after_replace(monkeypatch, 1, lambda: (other.start(), moved_on.wait(20)), fails=fails)
    with pytest.raises(OSError, match="no space") if fails else nullcontext():
        run(first, b"A\n")
    other.join(20)
    assert _held(tmp_path) == [("manifest", b"B"), ("seal", b"B"), ("store", b"A\nB\n")]
    # Both take the folders in one order, or they could wait for each other for ever.
    assert [list(places) for places in taken.values()] == [sorted(folders)] * 2


@pytest.mark.parametrize(("after", "fails"), [(1, False), (2, False), (1, True)])
def test_without_folder_locks_the_newer_files_stay_and_a_mixture_fails(tmp_path, monkeypatch, after, fails):
    first, second = _pair(tmp_path, "A"), _pair(tmp_path, "B")
    monkeypatch.setattr(checkseal.files, "fcntl", None)
    _after_replace(monkeypatch, after, lambda: _run(second), fails=fails)
    with pytest.raises(OSError, match="no space" if fails else "another program"):
        _run(first)
    assert _held(tmp_path) == [("manifest", b"B"), ("seal", b"B")]


@pytest.mark.skipif(checkseal.files.fcntl is None, reason="needs file locks")
@pytest.mark.parametrize("number", ["EBADF", "ENOTSUP", "ENOLCK", "EIO"])
def test_a_folder_lock_that_fails_stops_before_anything_is_stored(tmp_path, monkeypatch, number):
    def flock(_fh, _how):
        raise OSError(getattr(errno, number), "")

    monkeypatch.setattr(checkseal.files.fcntl, "flock", flock)
    entered, no_locks_here = [], number in ("EBADF", "ENOTSUP")
    with nullcontext() if no_locks_here else pytest.raises(OSError), written_together(_pair(tmp_path, "A")):
        entered.append(True)
    assert bool(entered) is no_locks_here
    assert {content for _name, content in _held(tmp_path)} == {b"A" if no_locks_here else b"old"}


@pytest.mark.skipif(checkseal.files.fcntl is None, reason="needs file locks")
def test_a_folder_lock_ends_with_its_run_even_if_another_process_has_the_descriptor(tmp_path, monkeypatch):
    real, copies = checkseal.files._lock, []  # noqa: SLF001
    monkeypatch.setattr(
        checkseal.files, "_lock", lambda fd, *a, **k: copies.append(os.dup(fd)) or real(fd, *a, **k)
    )
    monkeypatch.setattr(checkseal.files, "_WAIT", 0)
    for _run_number in range(2):  # a copy is what a fork in another thread leaves
        with checkseal.files._folders_locked([str(tmp_path)]) as locked:  # noqa: SLF001
            assert locked
    _ = [os.close(fd) for fd in copies]


def test_a_first_output_that_never_took_its_name_is_not_called_changed(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(os, "replace", _fail)
    with pytest.raises(OSError):
        checkseal.files.write_atomic(str(tmp_path / "out"), b"new")
    assert list(tmp_path.iterdir()) == []
    assert "may not be as it was" not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("locks", "at_place", "restored"),
    [(True, "ours", True), (False, "ours", False), (True, "unreadable", False), (True, "gone", False)],
)
def test_the_old_file_is_put_back_or_kept_and_named(tmp_path, monkeypatch, capsys, locks, at_place, restored):
    """On a disk whose file numbers change, so that only the content can tell whose file it is."""
    new, manifest = _pair(tmp_path, "A"), tmp_path / "one/manifest"
    if not locks:
        monkeypatch.setattr(checkseal.files, "fcntl", None)
    monkeypatch.setattr(
        os.path, "samestat", lambda one, two: stat.S_ISDIR(one.st_mode) and one.st_ino == two.st_ino
    )
    if at_place == "unreadable":
        monkeypatch.setattr(
            checkseal.files, "_content", lambda path: b"" if Path(path).name.startswith(".") else None
        )
    _after_replace(monkeypatch, 1, manifest.unlink if at_place == "gone" else lambda: None, fails=True)
    with pytest.raises(OSError, match="no space"):
        _run(new)
    monkeypatch.undo()
    held, said = dict(_held(tmp_path)), capsys.readouterr().err
    assert held.pop("seal") == b"old"
    if restored:
        assert held == {"manifest": b"old"} and not said
    else:
        held.pop("manifest", None)
        [(kept, content)] = held.items()
        assert content == b"old" and kept in said


@pytest.mark.parametrize("links", [True, False])
@pytest.mark.parametrize("old_is_link", [False, True, None])
def test_a_taken_backup_name_is_left_alone(tmp_path, monkeypatch, links, old_is_link):
    new, real, taken = _pair(tmp_path, "A"), checkseal.files._temporary_beside, []  # noqa: SLF001
    victim = tmp_path / "victim"
    victim.write_bytes(b"not ours")
    if old_is_link:
        (tmp_path / "target").write_bytes(b"old")
        _ = [(os.unlink(path), os.symlink(tmp_path / "target", path)) for path in new]

    if old_is_link is None:  # it cannot be read, but linked
        monkeypatch.setattr("builtins.open", lambda *_a, **_k: 1 / 0) if links else pytest.skip(
            "cannot be kept"
        )

    def beside(path):
        fd, name = real(path)
        taken.append(occupied := Path(f"{name}.old"))
        occupied.symlink_to(victim) if len(taken) == 1 else occupied.write_bytes(b"not ours")
        return fd, name

    monkeypatch.setattr(checkseal.files, "_temporary_beside", beside)
    if not links:
        monkeypatch.setattr(os, "link", _fail)
    _after_replace(monkeypatch, 1, lambda: None, fails=True)
    with pytest.raises(OSError, match="no space"):
        _run(new)
    assert [(p.is_symlink(), p.read_bytes()) for p in taken] == [(True, b"not ours"), (False, b"not ours")]
    assert [(Path(p).is_symlink(), Path(p).read_bytes()) for p in new] == [(bool(old_is_link), b"old")] * 2


@pytest.mark.parametrize(
    ("command", "during"), [(c, "check_outputs") for c in WRITES] + [("seal-keyless", "")]
)
def test_what_is_written_is_what_was_checked(tmp_path, signed, monkeypatch, command, during):
    files, checked, other = _files(tmp_path, command), tmp_path / "checked", tmp_path / "other"
    _ = checked.mkdir(), other.mkdir(), (tmp_path / "way").symlink_to(checked)
    files |= {name: tmp_path / "way" / name for name in WRITES[command]}
    place, name = (checkseal.__main__, during) if during else (checkseal.seal, "sign_keyless")
    real = getattr(place, name)

    def then_turn_the_link(*args, **kwargs):
        done = real(*args, **kwargs)
        _ = (tmp_path / "way").unlink(), (tmp_path / "way").symlink_to(other)
        return done

    monkeypatch.setattr(place, name, then_turn_the_link)
    assert main(_command(command, files)) == 0
    assert {p.name for p in checked.iterdir()} == {*WRITES[command]} and not list(other.iterdir())


@pytest.mark.skipif(checkseal.files.fcntl is None, reason="needs file locks")
@pytest.mark.parametrize("by_link", [True, False])
@pytest.mark.parametrize("job", [_run, lambda new: checkseal.files.write_after(*new, lambda: pytest.fail())])
def test_a_folder_replaced_during_the_wait_is_noticed(tmp_path, monkeypatch, job, by_link):
    checked, other, real = tmp_path / "checked", tmp_path / "other", checkseal.files.fcntl.flock
    _ = checked.mkdir(), other.mkdir()

    def flock(fd, how):
        monkeypatch.undo()
        checked.rename(tmp_path / "moved")
        checked.symlink_to(other) if by_link else other.rename(checked)
        return real(fd, how)

    monkeypatch.setattr(checkseal.files.fcntl, "flock", flock)
    with pytest.raises(OSError, match="replaced"):
        job({str(checked / "x"): b"new"})
    assert not list(checked.iterdir())


@pytest.mark.parametrize("turned", ["way", "store"])
def test_a_store_is_the_file_that_was_checked(tmp_path, turned):
    (tmp_path / "way").symlink_to(tmp_path / "store")
    place = checkseal.files.check_outputs({"--x": str(tmp_path / "way")}, {}, grows=["--x"])["--x"]
    (tmp_path / turned).unlink(missing_ok=True)
    (tmp_path / turned).symlink_to(new := tmp_path / "in a bundle")
    with nullcontext() if turned == "way" else pytest.raises(OSError):
        append_whole(place, lambda _: ROW)
    assert not new.exists()


@pytest.mark.parametrize("other", [lambda p: p.symlink_to("nowhere"), lambda p: p.write_bytes(b"other")])
def test_a_seal_is_only_said_to_be_where_it_is(tmp_path, monkeypatch, capsys, other):
    def replace(temporary, _path):
        _ = os.unlink(temporary), other(Path(temporary)), _fail()

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(OSError, match="no space"):
        checkseal.files.write_after(str(tmp_path / "out"), lambda: b"seal")
    assert "\nseal\n-----END" in capsys.readouterr().err and len(list(tmp_path.iterdir())) == 1
