"""Exercise selection in a child process without recursively launching a suite."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROBE = """
import json
import runpy
import sys
import pytest

# Report what pytest actually receives, independently of the selector's banner.
def capture(args, **kwargs):
    print(json.dumps(args))
    return 77

pytest.main = capture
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
    args = json.loads(result.stdout.splitlines()[-1])
    assert sorted(arg for arg in args if not arg.startswith("-")) == [
        "tests/test_end_to_end.py",
        "tests/test_honesty.py",
        "tests/test_key_io.py",
        "tests/test_propagation.py",
    ]


def test_dot_prefix_keeps_the_keyless_signature_guard():
    result = _select("./src/checkseal/sign/keyless.py", mode="bad-signature")
    assert result.returncode == 1
    assert "TypeError" in result.stderr


def test_parent_segments_are_still_refused():
    result = _select("./src/checkseal/sign/../sign/local.py")
    assert result.returncode == 2
    assert "repo-relative" in result.stderr
