"""A --reexec command and its process group end with the check, however the check ends."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import checkseal.__main__
from checkseal.__main__ import _build_reexecutor as build
from conftest import make_entry

needs_groups = pytest.mark.skipif(not hasattr(os, "killpg"), reason="needs process groups")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _wait(condition, seconds: float = 10) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.02)
    return False


@needs_groups
@pytest.mark.parametrize("code", [0, 3])
def test_nothing_a_finished_command_left_running_survives(tmp_path, code):
    note, script = tmp_path / "pid", tmp_path / "gate.sh"
    script.write_text(f"sleep 60 >/dev/null 2>&1 &\necho $! > '{note}'\nexit {code}\n")
    confirm = build(f"sh '{script}'")
    if code == 0:
        assert confirm(make_entry()) is True
    else:
        with pytest.raises(RuntimeError, match="exit 3"):
            confirm(make_entry())
    assert _wait(lambda: not _alive(int(note.read_text())))


CALLER = """
import signal, sys
# A parent in the background may have left these ignored.
signal.signal(signal.SIGINT, signal.default_int_handler)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
signal.signal(signal.SIGHUP, signal.SIG_DFL)
sys.path.insert(0, sys.argv[2])
from checkseal.__main__ import _build_reexecutor as build
from conftest import make_entry
build(sys.argv[1])(make_entry())
"""


@needs_groups
@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP", "SIGINT"])
def test_ending_checkseal_ends_the_command_too(tmp_path, name):
    note, script = tmp_path / "pid", tmp_path / "gate.sh"
    script.write_text(f"sleep 60 &\necho $! > '{note}.new'\nmv '{note}.new' '{note}'\nwait\n")
    command = [sys.executable, "-c", CALLER, f"sh '{script}'", str(Path(__file__).parent)]
    process = subprocess.Popen(command, stderr=subprocess.DEVNULL)
    try:
        assert _wait(note.exists)
        process.send_signal(getattr(signal, name))
        assert process.wait(timeout=10) == -getattr(signal, name)
        assert _wait(lambda: not _alive(int(note.read_text())))
    finally:
        process.kill()


def test_signal_handling_is_left_as_it_was():
    old = signal.getsignal(signal.SIGTERM)
    try:
        for setting in (signal.SIG_IGN, signal.SIG_DFL):
            signal.signal(signal.SIGTERM, setting)
            assert build(f"'{sys.executable}' -c pass")(make_entry()) is True
            assert signal.getsignal(signal.SIGTERM) is setting
    finally:
        signal.signal(signal.SIGTERM, old)


@pytest.mark.parametrize("groups", [True, False])
@pytest.mark.parametrize("code", [0, 3, "too long"])
def test_a_program_that_still_holds_the_output_delays_nothing(tmp_path, monkeypatch, groups, code):
    if not groups:  # as on Windows, where the program below also outlives the check
        monkeypatch.delattr(os, "killpg", raising=False)
    monkeypatch.setattr(checkseal.__main__, "REEXEC_TIMEOUT_SECONDS", 1 if code == "too long" else 30)
    script = tmp_path / "gate.sh"
    end = "wait" if code == "too long" else f"exit {code}"
    script.write_text(
        f"sleep 6 &\ni=0; while [ $i -lt 3000 ]; do echo filler >&2; i=$((i+1)); done\n"
        f"echo the reason >&2\n{end}\n"
    )
    confirm = build(f"sh '{script}'")
    started = time.monotonic()
    if code == 0:
        assert confirm(make_entry()) is True
    else:
        kind = TimeoutError if code == "too long" else RuntimeError
        with pytest.raises(kind, match="the reason") as caught:
            confirm(make_entry())
        assert len(str(caught.value)) < 1100  # the end of the output, not all of it
    assert time.monotonic() - started < 4


@pytest.mark.parametrize("code", [0, 3])
def test_a_command_runs_without_a_writable_temporary_folder(monkeypatch, code):
    def fail(*_args, **_kwargs):
        raise FileNotFoundError("no usable temporary directory")

    monkeypatch.setattr(checkseal.__main__.tempfile, "TemporaryFile", fail)
    check = build(f"{sys.executable} -c 'raise SystemExit({code})'")
    if code == 0:
        assert check(make_entry())
    else:
        with pytest.raises(RuntimeError, match="exit 3"):
            check(make_entry())
