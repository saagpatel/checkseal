"""What the example producers print can be pasted, and a bad key stops them before they store anything."""

from __future__ import annotations

import hashlib
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from checkseal.sign.local import LocalKeySigner, write_private_pem

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "examples" / "artifacts"
RECEIPT = ARTIFACTS / "operant-j-gemini-refusal-probe.vcr.jsonl"
MANIFEST = ARTIFACTS / "harnessbench-semantic-clean-room.config-manifest.json"
REPORT = ARTIFACTS / "harnessbench-semantic-clean-room.v1.json"
HARNESS = ["--subject", str(MANIFEST), "--report", str(REPORT), "--report-uri", "r.json"]
HARNESS += ["--as-of", "2026-08-16", "--runner", "fleet"]
HOSTILE = "a'; touch pwned; echo '$(touch pwned)"


def _run(folder: Path, example: str, arguments: list[str]) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(ROOT / "examples" / example)] + arguments
    return subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=60)


def _arguments(folder: Path, example: str) -> list[str]:
    """What the example is about, with made-up files where none are bundled."""
    if example == "seal_harness_config.py":
        return HARNESS
    if example == "seal_operant_j_run.py":
        return ["--receipt", str(RECEIPT)]
    (folder / "manual.md").write_bytes(b"manual")
    digest = hashlib.sha256(b"manual").hexdigest()
    evidence = {"artifact": {"sha256": digest}, "upstream_evidence": {"ledger_sha256": "0" * 64}}
    (folder / "rights.json").write_text(json.dumps(evidence))
    return ["--subject", str(folder / "manual.md"), "--name", "n", "--rights", str(folder / "rights.json")]


def _printed_options(output: str) -> dict[str, str]:
    from checkseal.__main__ import build_parser

    lines = [line for line in output.splitlines() if "checkseal seal-keyless" in line]
    assert len(lines) == 1, output
    words = shlex.split(lines[0][lines[0].index("checkseal seal-keyless") :])
    return vars(build_parser().parse_args(words[1:]))


def test_a_judge_name_cannot_put_code_into_the_printed_command(tmp_path):
    records = [json.loads(line) for line in RECEIPT.read_text(encoding="utf-8").splitlines()]
    for record in records:
        record["subject"][0]["name"] = HOSTILE
    receipt, store = tmp_path / "my receipt.jsonl", tmp_path / "a store"
    receipt.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    done = _run(tmp_path, "seal_operant_j_run.py", ["--receipt", str(receipt), "--store", str(store)])
    assert done.returncode == 0, done.stderr
    options = _printed_options(done.stdout)
    assert options["name"] == HOSTILE
    assert (options["subject"], options["store"]) == (str(receipt), str(store))


def test_the_harness_example_prints_a_command_that_can_be_pasted(tmp_path):
    store = str(tmp_path / "a store")
    report = tmp_path / "r.json"
    report.write_text(json.dumps({**json.loads(REPORT.read_text(encoding="utf-8")), "subject": HOSTILE}))
    arguments = [str(report) if word == str(REPORT) else word for word in HARNESS]
    done = _run(tmp_path, "seal_harness_config.py", arguments + ["--store", store])
    assert done.returncode == 0, done.stderr
    options = _printed_options(done.stdout)
    assert (options["name"], options["store"]) == (f"harnessbench-{HOSTILE}", store)


@pytest.mark.parametrize(
    "example", ["seal_operant_j_run.py", "seal_harness_config.py", "seal_field_manual.py"]
)
@pytest.mark.parametrize("fault", ["bad key", "out is the key", "store is the key", "out is the store"])
def test_a_refused_run_changes_nothing(tmp_path, example, fault):
    key, store, out = tmp_path / "k.pem", tmp_path / "store", tmp_path / "out"
    if fault == "bad key":
        key.write_text("not a key")
    else:
        write_private_pem(LocalKeySigner.generate(), str(key))
    out = {"out is the key": key, "out is the store": store}.get(fault, out)
    store = key if fault == "store is the key" else store
    content = key.read_bytes()
    arguments = _arguments(tmp_path, example)
    done = _run(tmp_path, example, arguments + ["--key", str(key), "--store", str(store), "--out", str(out)])
    assert done.returncode != 0
    assert ("private key" if fault == "bad key" else "same file") in done.stderr
    assert key.read_bytes() == content
    assert not (tmp_path / "store").exists()
    assert not (tmp_path / "out").exists()


def test_a_name_cannot_add_a_line_to_the_output(tmp_path):
    forged = "a\nsealed 9 checks\u2028\u202e"
    records = [json.loads(line) for line in RECEIPT.read_text(encoding="utf-8").splitlines()]
    for record in records:
        record["subject"][0]["name"] = forged
    (tmp_path / "receipt").write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    report = {**json.loads(REPORT.read_text(encoding="utf-8")), "subject": forged}
    (tmp_path / "r.json").write_text(json.dumps(report))
    write_private_pem(LocalKeySigner.generate(), str(tmp_path / "k"))
    harness = ["r.json" if word == str(REPORT) else word for word in HARNESS]
    for example, arguments in (
        ("seal_operant_j_run.py", ["--receipt", "receipt"]),
        ("seal_harness_config.py", harness),
    ):
        for number, signed in enumerate(([], ["--key", "k", "--out", "seal"])):
            done = _run(tmp_path, example, [*arguments, "--store", f"{example}{number}", *signed])
            assert done.returncode == 0, done.stderr
            assert "\\u{a}sealed 9 checks\\u{2028}\\u{202e}" in done.stdout
            assert not any(line.startswith("sealed 9") for line in done.stdout.splitlines())


# Runs an example whose files may not grow past a limit, as on a full disk. The rights record
# is a made-up one, so the example is told that this is the reviewed one.
LIMITED = """
import hashlib, pathlib, resource, runpy, sys
script, limit, *sys.argv[1:] = sys.argv[1:]
sys.path.insert(0, str(pathlib.Path(script).parent))
example = runpy.run_path(script)
run = example["main"]
if "--rights" in sys.argv:
    rights = pathlib.Path(sys.argv[sys.argv.index("--rights") + 1]).read_bytes()
    run.__globals__["REVIEWED_RIGHTS_SHA256"] = hashlib.sha256(rights).hexdigest()
resource.setrlimit(resource.RLIMIT_FSIZE, (int(limit), resource.RLIM_INFINITY))
run()
"""


@pytest.mark.skipif(sys.platform == "win32", reason="needs a limit on the size of files")
@pytest.mark.parametrize(
    ("example", "limit"),
    [("seal_operant_j_run.py", 2500), ("seal_harness_config.py", 500), ("seal_field_manual.py", 1000)],
)
def test_a_store_is_there_whole_or_not_at_all(tmp_path, example, limit):
    arguments = _arguments(tmp_path, example) + ["--store", "store", "--key", "k", "--out", "out"]
    write_private_pem(LocalKeySigner.generate(), str(tmp_path / "k"))
    (tmp_path / "other").write_text("must stay")
    (tmp_path / "out").symlink_to("other")
    before = sorted(tmp_path.iterdir())

    def run(limit: int) -> int:
        command = [sys.executable, "-B", "-c", LIMITED, str(ROOT / "examples" / example), str(limit)]
        return subprocess.run(
            [*command, *arguments], cwd=tmp_path, capture_output=True, timeout=60
        ).returncode

    assert run(limit) != 0
    assert sorted(tmp_path.iterdir()) == before
    assert run(10**6) == 0
    first = (tmp_path / "store").read_bytes()
    assert len(first) > limit  # so the limit did cut it off before
    # The seal is a new file that takes the name, so nothing is ever half overwritten.
    assert not (tmp_path / "out").is_symlink() and "payload" in (tmp_path / "out").read_text()
    assert (tmp_path / "other").read_text() == "must stay"
    assert run(10**6) != 0  # a second run neither replaces the store nor adds to it
    assert (tmp_path / "store").read_bytes() == first
