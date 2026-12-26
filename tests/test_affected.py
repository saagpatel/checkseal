"""Exercise selection in a child process without recursively launching a suite."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROBE = """
import runpy
import sys
import pytest

# Stop at the runner boundary. The selector prints its full file list first.
pytest.main = lambda *args, **kwargs: 77
if sys.argv.pop(1) == "bad-signature":
    import checkseal.sign.keyless as adapter
    adapter.verify_bundle_keyless = lambda: None
runpy.run_path("scripts/test-affected", run_name="__main__")
"""


def _select(*paths, mode="normal"):
    return subprocess.run(
        [sys.executable, "-c", PROBE, mode, *paths], cwd=ROOT, capture_output=True, text=True, timeout=20
    )


@pytest.mark.parametrize("prefix", ["", "./"])
def test_local_signer_selects_key_io_and_receipt_checks(prefix):
    result = _select(f"{prefix}src/checkseal/sign/local.py")
    assert result.returncode == 77, result.stderr
    assert "tests/test_key_io.py" in result.stdout
    assert "tests/test_end_to_end.py" in result.stdout


def test_dot_prefix_keeps_the_keyless_signature_guard():
    result = _select("./src/checkseal/sign/keyless.py", mode="bad-signature")
    assert result.returncode == 1
    assert "TypeError" in result.stderr


def test_parent_segments_are_still_refused():
    result = _select("./src/checkseal/sign/../sign/local.py")
    assert result.returncode == 2
    assert "repo-relative" in result.stderr
