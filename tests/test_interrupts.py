"""A signal at every single step of writing. Whatever the step, no work is half done or lost."""

import itertools
import os
import shutil
import signal
import sys

import pytest

import checkseal.__main__ as command
import checkseal.files as files
from checkseal.files import _folders_locked
from checkseal.sign import local
from test_files import _command, _files, _run, signed  # noqa: F401

pytestmark = pytest.mark.skipif(files.fcntl is None, reason="needs fork and file locks")
TRACED = {files.__file__, local.__file__, command._cmd_keygen.__code__}  # noqa: SLF001


def _signalled(left: int, signals: list[int], log, job) -> bool:
    """Run `job` in a process of its own that gets the signals after so many lines."""

    def trace(frame, event, _arg):
        nonlocal left
        left -= event == "line"
        if left == 0:
            try:
                os.kill(os.getpid(), signals[0])
            finally:  # the second one arrives while the first is being dealt with
                os.kill(os.getpid(), signals[-1])
        return trace if TRACED & {frame.f_code, frame.f_code.co_filename} else None

    if child := os.fork():
        return os.waitpid(child, 0)[1] != 0
    try:
        signal.signal(signal.SIGINT, signal.default_int_handler)
        sys.stderr = open(log, "w", buffering=1)  # noqa: SIM115
        sys.settrace(trace)
        job()
    finally:
        os._exit(left <= 0)


@pytest.mark.parametrize("signals", ["SIGINT", "SIGHUP", "SIGINT SIGTERM", "SIGTERM SIGINT"])
@pytest.mark.parametrize("what", ["pair", "keys", "public seal"])
def test_a_signal_at_any_step_leaves_all_or_nothing(tmp_path, what, signals):
    folder, log, seen = tmp_path / "work", tmp_path / "log", set()
    one, two = str(folder / "one"), str(folder / "two")

    def sign():  # `two` is written meanwhile: nobody has to wait for a signature
        sys.stderr.write("started\n")
        files.write_atomic(two, b"new")
        return b"new"

    job, start = {
        "pair": (lambda: _run({one: b"new", two: b"new"}), {"one": b"old", "two": b"old"}),
        "keys": (lambda: command.main(["keygen", f"--out={one}", f"--pub={two}"]), {}),
        "public seal": (lambda: files.write_after(one, sign), {}),
    }[what]
    for step in itertools.count(1):
        folder.mkdir()
        _ = [(folder / name).write_bytes(content) for name, content in start.items()]
        stopped = _signalled(step, [getattr(signal, name) for name in signals.split()], log, job)
        left = {p.name: p.read_bytes() for p in folder.iterdir()}
        seen.add(done := left != start)
        if what == "keys" and done:
            assert local.load_public_verifier(two).verify(b"", local.load_private_signer(one).sign(b""))
        elif (
            what == "public seal"
        ):  # in its place, or in a file that is named, or printed, or said to be missing
            said = log.read_text()
            assert all(
                c == b"new" and (n in ("one", "two") or f"is in {folder / n}\n" in said)
                for n, c in left.items()
            )
            assert (
                left.keys() - {"two"} or "started\n" not in said or "\nnew\n" in said or "log entry" in said
            )
        elif done:
            assert left == {"one": b"new", "two": b"new"}, step
        shutil.rmtree(folder)
        if not stopped:
            break
    assert step > 20 and seen == {True, False}


@pytest.mark.parametrize("name", ["keygen", "seal", "seal-keyless"])
def test_every_command_waits_for_its_output_folder(tmp_path, signed, monkeypatch, name):  # noqa: F811
    paths = _files(tmp_path, name)
    monkeypatch.setattr(files, "_WAIT", 0)
    with _folders_locked([str(paths["out"].parent)]):
        assert command.main(_command(name, paths)) == 2
    assert not signed and not paths["out"].exists()
