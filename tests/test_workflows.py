"""The seal workflows check a seal before they upload it. A genuine one must get through."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import textwrap
from dataclasses import replace
from pathlib import Path

import pytest

from checkseal.__main__ import main
from checkseal.model import CheckKind, Enforced, Grade, Predicate, Result
from checkseal.operantj import ingest_operant_j_receipt
from checkseal.profile_agent_tooling import BUNDLE_MANIFEST_MEDIA_TYPE, MCPB_MEDIA_TYPE
from checkseal.sign.base import Identity, SigningTier
from checkseal.statement import statement_bytes
from checkseal.store import CheckResult, JsonlSealStore
from conftest import make_entry, make_subject, write_hb_report

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
EXAMPLES = WORKFLOWS.parents[1] / "examples"
BODY = b"the artifact"
ALL = ["seal.yml", "seal-harness-config.yml", "seal-operant-j.yml", "seal-skillscan.yml"]

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _script(workflow: str, command: str) -> str:
    """The `run:` block that contains `command`, without its indentation."""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    blocks = re.findall(r"^( +)run: \|\n((?:\1 .*\n|\n)+)", text, flags=re.MULTILINE)
    found = [body for _, body in blocks if command in body]
    assert len(found) == 1, (workflow, command)
    lines = found[0].splitlines()
    indent = len(lines[0]) - len(lines[0].lstrip())
    return "\n".join(line[indent:] for line in lines)


def _run(script: str, repo: Path, **env: str) -> tuple[int, list[str] | None, str]:
    """Run a step as GitHub does. `python` only notes its arguments, but the name is really looked up."""
    bin_dir = repo.parent / "bin"
    bin_dir.mkdir(exist_ok=True)
    seen = repo.parent / "seen"
    seen.unlink(missing_ok=True)
    fake = bin_dir / "python"
    fake.write_text(
        f'#!/bin/sh\n[ "$2" = .github/stored_name.py ] && exec {shlex.quote(sys.executable)} "$@"\n'
        f"printf '%s\\0' \"$@\" > {shlex.quote(str(seen))}\n"
    )
    fake.chmod(0o755)
    full = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "GITHUB_WORKSPACE": str(repo), **env}
    full |= {"GITHUB_OUTPUT": str(repo.parent / "outputs"), "FOLDER": "signed"}
    shutil.rmtree(repo / "signed", ignore_errors=True)
    if "verify-keyless" in script:
        (repo / "signed").mkdir()  # what the signing step leaves
        (repo / "signed" / "seal.unverified.sigstore.json").touch()
    done = subprocess.run(
        ["bash", "-e", "-c", script], cwd=repo, env=full, capture_output=True, text=True, timeout=60
    )
    arguments = seen.read_text().split("\0")[:-1] if seen.exists() else None
    return done.returncode, arguments, done.stdout + done.stderr


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "reports").mkdir(parents=True)
    (root / "artifact").write_bytes(BODY)
    _copy_name_script(root)
    return root


def _copy_name_script(root: Path) -> None:
    (root / ".github").mkdir(parents=True)
    shutil.copy(WORKFLOWS.parent / "stored_name.py", root / ".github")


def _reaches_signing(repo: Path, inputs: dict[str, str]) -> tuple[bool, list[list[str]], str]:
    """Run every script of seal.yml before the public signature, with the real command line.

    Returns whether the signing step is reached, the arguments of each command, and the output.
    """
    before = (WORKFLOWS / "seal.yml").read_text(encoding="utf-8").split("checkseal seal-keyless")[0]
    steps = re.split(r"^      - ", before, flags=re.MULTILINE)[1:-1]
    bin_dir, temp, log = (repo.parent / name for name in ("bin", "runner-temp", "log"))
    for folder in (bin_dir, temp):
        folder.mkdir(exist_ok=True)
    log.unlink(missing_ok=True)
    fake = bin_dir / "python"
    fake.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\0' \"$@\" >> {shlex.quote(str(log))}\necho >> {shlex.quote(str(log))}\n"
        f'exec {shlex.quote(sys.executable)} "$@"\n'
    )
    fake.chmod(0o755)
    reached, output = True, ""
    for step in steps:
        script = re.search(r"^( +)run: \|\n((?:\1 .*\n|\n)+)", step, flags=re.MULTILINE)
        if script is None:
            continue
        given = re.findall(r"^ +(\w+): \$\{\{ inputs\.(\w+) \}\}$", step, flags=re.MULTILINE)
        env = {name: inputs.get(field, "") for name, field in given}
        env |= {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(temp)}
        done = subprocess.run(
            ["bash", "-e", "-c", textwrap.dedent(script[2])],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        output += done.stdout + done.stderr
        if done.returncode != 0:
            reached = False
            break
    assert list(temp.iterdir()) == []  # the throwaway key is gone, also after a failure
    calls = log.read_text().split("\0\n")[:-1] if log.exists() else []
    return reached, [call.split("\0") for call in calls], output


def _verify(repo: Path, monkeypatch, entry, *, proof_root: str = "", signed_body: bytes = BODY) -> int:
    """The exit code of seal.yml's own check for a seal over `entry`. Only Sigstore is stubbed."""
    payload = statement_bytes(Predicate(subject=make_subject(signed_body), checks=[entry]))
    identity = Identity(tier=SigningTier.T2, subject="me", issuer="i", attested_authority=True)
    monkeypatch.setattr("checkseal.sign.keyless.verify_bundle_keyless", lambda *_a, **_k: (payload, identity))
    code, arguments, output = _run(
        _script("seal.yml", "checkseal verify-keyless"),
        repo,
        CS_SUBJECT="artifact",
        CS_IDENTITY="me",
        CS_PROOF_ROOT=proof_root,
    )
    assert code == 0, output
    assert arguments is not None and arguments[:3] == ["-I", "-m", "checkseal"]
    (repo / "signed" / "seal.unverified.sigstore.json").write_text("{}")
    monkeypatch.chdir(repo)
    return main(arguments[3:])


def _enforced(repo: Path, **report):
    proof = write_hb_report(repo / "reports" / "hb.json", **report)
    proof = type(proof)(sha256=proof.sha256, uri="hb.json")
    return make_entry(grade=Grade.B, proof=proof)


def test_an_authentic_seal_with_a_failed_check_reaches_the_upload(repo, monkeypatch):
    entry = make_entry(enforced=Enforced.OBSERVED, result=Result.FAIL)
    assert _verify(repo, monkeypatch, entry) == 0


def test_an_enforced_seal_reaches_the_upload_only_with_its_proof(repo, monkeypatch):
    entry = _enforced(repo)
    assert _verify(repo, monkeypatch, entry, proof_root="reports") == 0
    assert _verify(repo, monkeypatch, entry) == 1  # nobody named a place to look
    assert (
        _verify(repo, monkeypatch, _enforced(repo, enforced=5, absent=45, ees=0.1), proof_root="reports") == 1
    )


def test_a_seal_over_other_bytes_never_reaches_the_upload(repo, monkeypatch):
    entry = make_entry(enforced=Enforced.OBSERVED)
    assert _verify(repo, monkeypatch, entry, signed_body=b"other bytes") == 1


@pytest.fixture
def example(tmp_path):
    """The repository's own enforced example, stored as the seal-harness-config workflow does it."""
    root = tmp_path / "repo"
    shutil.copytree(EXAMPLES, root / "examples")
    _copy_name_script(root)
    folder = "examples/artifacts"
    subject = f"{folder}/harnessbench-semantic-clean-room.config-manifest.json"
    report = f"{folder}/harnessbench-semantic-clean-room.v1.json"
    command = [sys.executable, "examples/seal_harness_config.py", "--store", "checks.jsonl"]
    command += [
        "--subject",
        subject,
        "--report",
        report,
        "--report-uri",
        report,
        "--as-of",
        "2026-08-16",
        "--runner",
        "fleet",
    ]
    subprocess.run(command, cwd=root, check=True, capture_output=True, timeout=60)
    inputs = {"store": "checks.jsonl", "subject": subject, "name": "", "kind": "harness_config"}
    return root, inputs


@pytest.mark.parametrize(
    ("proof_root", "reached"),
    [(".", True), ("", False), ("examples/artifacts", False), ("examples", False)],
)
def test_a_proof_that_cannot_be_found_stops_before_the_public_signature(example, proof_root, reached):
    repo, inputs = example
    files = sorted(repo.rglob("*"))
    result, calls, output = _reaches_signing(repo, {**inputs, "proof_root": proof_root})
    assert result is reached, output
    assert ("VERDICT: PASS" in output) is reached
    assert sorted(repo.rglob("*")) == files  # no key and no trial seal in the workspace
    keygen = next(call for call in calls if "keygen" in call)
    assert Path(keygen[keygen.index("--out") + 1]).is_relative_to(repo.parent / "runner-temp")


def test_the_trial_seal_is_the_one_that_gets_signed_and_checked(repo):
    store, subject = (
        JsonlSealStore(str(repo / "store.jsonl")),
        replace(make_subject(BODY), media_type="a/b", name="n $(x)"),
    )
    store.append(CheckResult(subject, make_entry(enforced=Enforced.OBSERVED, result=Result.FAIL)))
    inputs = {"store": "store.jsonl", "subject": "artifact", "name": "n $(x)", "kind": "artifact"}
    reached, calls, output = _reaches_signing(repo, {**inputs, "media_type": "a/b", "proof_root": "reports"})
    assert reached, output  # a recorded failure is a result to publish
    trial = next(call for call in calls if "seal" in call)
    _, signed, _ = _run(
        _script("seal.yml", "checkseal seal-keyless"),
        repo,
        CS_STORE="store.jsonl",
        CS_SUBJECT="artifact",
        CS_NAME="n $(x)",
        CS_KIND="artifact",
        CS_MEDIA_TYPE="a/b",
    )
    assert signed is not None
    assert (
        trial[trial.index("--store") : trial.index("--key")]
        == signed[signed.index("--store") : signed.index("--out")]
    )
    check = next(call for call in calls if "verify" in call)
    _, final, _ = _run(
        _script("seal.yml", "checkseal verify-keyless"),
        repo,
        CS_SUBJECT="artifact",
        CS_IDENTITY="me",
        CS_PROOF_ROOT="reports",
    )
    assert final is not None
    assert "--authentic-only" in check and "--authentic-only" in final
    for option in ("--subject", "--proof-root"):
        assert check[check.index(option) + 1] == final[final.index(option) + 1]


@pytest.mark.parametrize("where", ["..", "/", "../outside", "link", "missing", "artifact"])
def test_a_proof_root_outside_the_repository_stops_before_signing(repo, where):
    (repo.parent / "outside").mkdir()
    (repo.parent / "repo-two").mkdir()
    (repo / "link").symlink_to(repo.parent / "repo-two", target_is_directory=True)
    inputs = {"store": "s", "subject": "artifact", "name": "n", "kind": "artifact"}
    reached, calls, _ = _reaches_signing(repo, {**inputs, "proof_root": where})
    assert not reached
    assert calls == []
    code, arguments, _ = _run(
        _script("seal.yml", "checkseal verify-keyless"),
        repo,
        CS_SUBJECT="artifact",
        CS_IDENTITY="me",
        CS_PROOF_ROOT=where,
    )
    assert code != 0
    assert arguments is None


def test_the_proof_root_is_passed_as_data(repo):
    odd = repo / "--reexec $(touch pwned)"
    odd.mkdir()
    code, arguments, output = _run(
        _script("seal.yml", "checkseal verify-keyless"),
        repo,
        CS_SUBJECT="artifact",
        CS_IDENTITY="me",
        CS_PROOF_ROOT=odd.name,
    )
    assert code == 0, output
    assert arguments is not None
    assert arguments[arguments.index("--proof-root") + 1] == str(odd.resolve())
    assert not (repo / "pwned").exists()


def _sign_arguments(repo: Path, kind: str, media_type: str) -> list[str]:
    code, arguments, output = _run(
        _script("seal.yml", "checkseal seal-keyless"),
        repo,
        CS_STORE="store.jsonl",
        CS_SUBJECT="artifact",
        CS_NAME="n",
        CS_KIND=kind,
        CS_MEDIA_TYPE=media_type,
        CS_PROOF_ROOT="",
    )
    assert code == 0, output
    assert arguments is not None
    return arguments[3:]


@pytest.mark.parametrize(
    ("kind", "media_type"),
    [("skill_bundle", BUNDLE_MANIFEST_MEDIA_TYPE), ("mcp_server", MCPB_MEDIA_TYPE), ("artifact", "")],
)
def test_the_seal_workflow_signs_every_kind_of_subject(repo, monkeypatch, kind, media_type):
    subject = replace(make_subject(BODY), name="n", kind=kind, media_type=media_type or None)
    entry = make_entry(check_id="scan/test", kind=CheckKind.REVIEW, enforced=Enforced.OBSERVED)
    JsonlSealStore(str(repo / "store.jsonl")).append(CheckResult(subject, entry))
    signed: list[bytes] = []

    def sign(statement: bytes, **_kwargs: object) -> str:
        signed.append(statement)
        return "{}"

    monkeypatch.setattr("checkseal.sign.keyless.sign_statement_keyless", sign)
    monkeypatch.chdir(repo)
    assert main(_sign_arguments(repo, kind, media_type)) == 0
    assert json.loads(signed[0])["predicate"]["subject"] == subject.to_jsonable()


def test_the_media_type_is_passed_as_data(repo):
    odd = "--name x $(touch pwned) `touch pwned`; touch pwned"
    subject = replace(make_subject(BODY), name="n")
    JsonlSealStore(str(repo / "store.jsonl")).append(CheckResult(subject, make_entry()))
    arguments = _sign_arguments(repo, "artifact", odd)
    assert f"--media-type={odd}" in arguments
    assert "--name=n" in arguments
    assert not (repo / "pwned").exists()


RECEIPTS = sorted((EXAMPLES / "artifacts").glob("operant-j-*.vcr.jsonl"))


def _judge(receipt: Path) -> str:
    return json.loads(receipt.read_text(encoding="utf-8").splitlines()[0])["subject"][0]["name"]


@pytest.mark.parametrize("receipt", RECEIPTS, ids=lambda p: p.name)
def test_a_judge_is_sealed_under_its_own_name_only(repo, receipt):
    judge, foreign = _judge(receipt), _judge(RECEIPTS[RECEIPTS.index(receipt) - 1])
    command = [sys.executable, str(EXAMPLES / "seal_operant_j_run.py"), "--receipt", str(receipt), "--store"]
    for store, name in (("x", foreign), ("y", judge), ("oj.jsonl", None)):
        options = ["--name", name] if name else []
        done = subprocess.run([*command, store, *options], cwd=repo, capture_output=True, timeout=60)
        assert (done.returncode == 0) is (repo / store).exists() is (name != foreign)
    script = _script("seal-operant-j.yml", "checkseal seal-keyless")
    for given in ("", judge):
        code, signed, output = _run(script, repo, RECEIPT=str(receipt), NAME=given)
        assert code == 0 and signed is not None and f"--name={judge}" in signed, output
    code, signed, output = _run(script, repo, RECEIPT=str(receipt), NAME=foreign)
    assert code != 0 and signed is None and "not the name" in output


@pytest.mark.parametrize(
    ("workflow", "store", "file"),
    [
        ("seal.yml", "s.jsonl", "artifact"),
        ("seal-harness-config.yml", "hc.jsonl", "artifact"),
        ("seal-operant-j.yml", "oj.jsonl", "artifact"),
        ("seal-skillscan.yml", "t0.jsonl", "subject.manifest.json"),
    ],
)
def test_the_public_name_is_the_stored_one(repo, workflow, store, file):
    (repo / file).write_bytes(BODY)
    script = _script(workflow, "checkseal seal-keyless")
    env = {"CS_STORE": store, "CS_SUBJECT": file, "CS_KIND": "k", "SUBJECT": file, "RECEIPT": file}

    def store_as(*names: str) -> None:
        (repo / store).unlink(missing_ok=True)
        for name in names:
            subject = replace(make_subject(BODY), name=name)
            JsonlSealStore(str(repo / store)).append(CheckResult(subject, make_entry()))

    odd = '--key x; $(touch pwned) `touch pwned` "é'
    store_as(odd)
    code, signed, output = _run(script, repo, **env)
    assert code == 0 and signed is not None, output
    assert f"--name={odd}" in signed
    assert not (repo / "pwned").exists()
    # A seal that came with the checkout is never this run's: nothing is signed, nothing uploaded.
    (repo.parent / "outputs").unlink()
    plain = {"seal.yml": "seal"}.get(workflow, workflow[5:-4]) + ".sigstore.json"
    for came in (lambda: (repo / plain).write_text("old"), lambda: (repo / plain).symlink_to("nowhere")):
        came()
        code, signed, _ = _run(script, repo, **env)
        assert (code != 0, signed, (repo.parent / "outputs").exists()) == (True, None, False)
        (repo / plain).unlink()
    assert _uploads(workflow, "skipped", {plain, "signed/old"}, folder="") == {}
    for names in (["a", "b"], ["two\nlines"], [""]):
        store_as(*names)
        code, signed, _ = _run(script, repo, **env)
        assert (code != 0, signed) == (True, None), names


def test_a_foreign_name_stops_before_the_trial_seal(repo):
    subject = replace(make_subject(BODY), name="n")
    JsonlSealStore(str(repo / "s")).append(CheckResult(subject, make_entry(enforced=Enforced.OBSERVED)))
    inputs = {"store": "s", "subject": "artifact", "kind": "artifact"}
    assert all(_reaches_signing(repo, {**inputs, "name": name})[0] for name in ("", "n"))
    reached, calls, output = _reaches_signing(repo, {**inputs, "name": "someone else"})
    assert not reached and "not the name" in output
    assert not any("seal" in call for call in calls)


def test_a_malformed_result_about_another_file_does_not_stop_the_run(repo):
    store = JsonlSealStore(str(repo / "store.jsonl"))
    store.append(CheckResult(make_subject(BODY), make_entry(enforced=Enforced.OBSERVED)))
    store.append(CheckResult(make_subject(b"other"), make_entry(enforced=Enforced.OBSERVED)))
    text = (repo / "store.jsonl").read_text(encoding="utf-8")
    first, other = text.splitlines()
    (repo / "store.jsonl").write_text(f"{first}\n{other.replace('observed', 'nonsense')}\n", encoding="utf-8")
    script = [sys.executable, "-I", ".github/stored_name.py", "store.jsonl", "artifact", ""]
    done = subprocess.run(script, cwd=repo, capture_output=True, text=True, timeout=60)
    assert (done.returncode, done.stdout) == (0, make_subject(BODY).name), done.stderr


def test_no_workflow_brings_a_name_of_its_own():
    for workflow in ALL:
        text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
        names = re.findall(r"^ +(?:CS_)?NAME: (.+)$", text, flags=re.MULTILINE)
        assert set(names) <= {"${{ inputs.name }}"}, workflow
        assert re.findall(r"^      name:\n.+\n +default: (.+)$", text, flags=re.MULTILINE) in ([], ['""'])


def test_no_seal_says_that_ci_ran_a_check_that_ran_elsewhere(repo):
    """The scan, the benchmark run and the judge sittings were made before, on other machines."""
    script = _script("seal-skillscan.yml", "checkseal seal-skillscan")
    _, scan, _ = _run(script, repo, REPORT="r", SKILL_PATH="p")
    assert scan is not None and scan[scan.index("--runner") + 1] == "fleet"
    (repo / "t0.jsonl").touch()  # results that came with the checkout would be sealed as well
    assert _run(script, repo, REPORT="r", SKILL_PATH="p")[1] is None
    _, harness, _ = _run(_script("seal-harness-config.yml", "seal_harness_config.py"), repo, REPORT="r")
    assert harness is not None and harness[harness.index("--runner") + 1] == "fleet"
    subject = ingest_operant_j_receipt(RECEIPTS[0])
    assert {entry.runtime.runner.value for entry in subject[1]} == {"fleet"}


@pytest.mark.parametrize("workflow", ALL)
def test_the_job_that_can_sign_installs_only_locked_packages(workflow):
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    assert text.count("id-token: write") == 1
    assert text.count("run: bash .github/install_locked.sh\n") == 1
    assert text.index("setup-uv@") < text.index("install_locked.sh") < text.index("python ")
    assert not re.search(r"pip3? install|uvx|uv (run|pip|tool|add)|setup-python@|npm|npx", text)


def test_the_locked_install_takes_versions_and_hashes_from_the_lock_file(tmp_path):
    log, path_file = tmp_path / "log", tmp_path / "path"
    fake = tmp_path / "uv"
    fake.write_text(
        f'#!/bin/sh\necho "$@" >> {shlex.quote(str(log))}\n'
        '[ "$1" = "$FAIL" ] && exit 3\n'
        '[ "$1" != build ] || { mkdir -p "$RUNNER_TEMP/dist"; touch "$RUNNER_TEMP/dist/c.whl"; }\n'
    )
    fake.chmod(0o755)

    def run(fail: str) -> tuple[int, list[str]]:
        for file in (log, path_file):
            file.write_text("")
        env = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "FAIL": fail}
        env |= {"RUNNER_TEMP": str(tmp_path), "GITHUB_PATH": str(path_file)}
        script = ["bash", str(WORKFLOWS.parent / "install_locked.sh")]
        done = subprocess.run(script, cwd=tmp_path, env=env, capture_output=True, timeout=60)
        return done.returncode, log.read_text().splitlines()

    code, calls = run("nothing")
    assert code == 0
    assert path_file.read_text() == f"{tmp_path}/venv/bin\n"
    exports = [call for call in calls if call.startswith("export ")]
    assert len(exports) == 2 and all("--locked" in call for call in exports)
    assert not any("--extra dev" in call and "keyless" in call for call in exports)
    (build,) = [call for call in calls if call.startswith("build ")]
    assert "--build-constraints" in build and "--require-hashes" in build
    packages, project = [call for call in calls if call.startswith("pip install ")]
    assert all(option in packages for option in ("--require-hashes", "--no-build", "--no-config"))
    assert "--no-deps" in project and project.endswith("/dist/c.whl")
    for fail in ("export", "build", "venv", "pip"):
        code, _ = run(fail)
        assert code != 0 and path_file.read_text() == "", fail


def test_no_input_is_written_into_a_script():
    for path in WORKFLOWS.glob("seal*.yml"):
        text = path.read_text(encoding="utf-8")
        blocks = re.findall(r"^( +)run: \|\n((?:\1 .*\n|\n)+)", text, flags=re.MULTILINE)
        assert blocks, path.name
        assert not any("${{" in body for _, body in blocks), path.name


@pytest.mark.parametrize("workflow", ["seal.yml", "seal-operant-j.yml", "seal-skillscan.yml"])
def test_workflows_that_seal_recorded_results_gate_on_authenticity_only(workflow):
    text = _script(workflow, "checkseal verify-keyless")
    assert "--authentic-only" in text


def _steps(workflow: str) -> list[str]:
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    return re.split(r"^      - ", text, flags=re.MULTILINE)[1:]


def _uploads(
    workflow: str, verify: str, present: set[str], upload: str = "success", folder: str = "signed.x"
) -> dict[str, list[str]]:
    """What the upload steps send of the files in `present`, as {artifact name: files}.

    `verify` and `upload` are the outcomes of the check after signing and of the normal upload,
    `folder` is the output of the signing step: empty when it made none.
    """
    normal, again = (step for step in _steps(workflow) if "actions/upload-artifact@" in step)
    assert "        id: upload\n" in normal and "        if: " not in normal
    upload = upload if verify == "success" else "skipped"  # GitHub's default for a step without `if`
    condition = r"always\(\) && steps\.upload\.outcome != 'success' && steps\.sign\.outputs\.folder != '' && "
    condition += r"hashFiles\(format\('\{0\}/\*\*', steps\.sign\.outputs\.folder\), '(\S+)'\) != ''"
    name = r"steps\.verify\.outcome == 'success' && '(\S+)' \|\| '(\S+)'"
    pattern = rf"        if: \$\{{\{{ {condition} \}}\}}\n(?:.*\n)+?          name: \$\{{\{{ {name} \}}\}}\n"
    found = re.search(pattern, again)
    assert found is not None, again

    def files(step: str) -> list[str]:
        step = step.replace("${{ steps.sign.outputs.folder }}", folder)
        paths = step.split("          path:")[1].split("      #")[0].replace("|", "").split()
        hidden = "          include-hidden-files: true " in step
        sent = [f for f in present if f in paths or f"{f.split('/')[0]}/" in paths]
        return sorted(f for f in sent if hidden or not Path(f).name.startswith("."))

    if upload == "success":
        return {normal.split("          name: ")[1].split("\n")[0]: files(normal)}
    if folder and any(file == found[1] or file.startswith(f"{folder}/") for file in present):
        return {found[2] if verify == "success" else found[3]: files(again)}
    return {}


# Signs, but the last step, giving the file its name, fails.
NO_RENAME = """import os, sys
from checkseal.files import write_after
del os.replace, os.rename
write_after(sys.argv[-1], lambda: b"signed")"""


@pytest.mark.parametrize("workflow", ALL)
@pytest.mark.parametrize("code", [0, 1, 2, "no name"])
def test_a_signed_seal_is_always_uploaded_but_unverified_only_under_that_name(tmp_path, workflow, code):
    """The public log entry exists once the seal is signed, so the file must not get lost."""
    steps = _steps(workflow)
    signing = next(s for s in steps if "checkseal seal-keyless" in s)
    checking = next(s for s in steps if "checkseal verify-keyless" in s)
    assert "        id: verify\n" in checking and "id: verify" not in signing
    no_name = shlex.join([sys.executable, "-c", NO_RENAME]) + ' "$last"'
    sign = no_name if code == "no name" else 'echo signed > "$last"'
    fake = tmp_path / "python"
    fake.write_text(
        '#!/bin/sh\ncase " $* " in\n'
        f'*" seal-keyless "*) for last; do :; done; {sign} ;;\n'
        f'*" verify-keyless "*) test -f "$5" || exit 9; exit {code} ;;\nesac\n'
    )
    fake.chmod(0o755)
    env = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "SUBJECT": "s", "RECEIPT": "s", "NAME": "n"}
    job = tmp_path / "job"
    (job / "signed").mkdir(parents=True)
    (job / "signed" / "old").write_text("came with the checkout")
    outputs = tmp_path / "outputs"
    env["GITHUB_OUTPUT"] = str(outputs)
    passed = []
    for command in ("checkseal seal-keyless", "checkseal verify-keyless"):
        script = ["bash", "-e", "-c", _script(workflow, command)]
        passed.append(
            subprocess.run(script, cwd=job, env=env, capture_output=True, timeout=60).returncode == 0
        )
        if not passed[-1]:
            break
        env["FOLDER"] = outputs.read_text().strip().removeprefix("folder=")
    assert passed == {0: [True, True], "no name": [False]}.get(code, [True, False])
    folder = outputs.read_text().strip().removeprefix("folder=")
    (file,) = [p for p in job.rglob("*") if p.is_file() and p.name != "old"]
    assert file.read_text().strip() == "signed"
    present = str(file.relative_to(job))
    ((name, sent),) = _uploads(
        workflow, "success" if code == 0 else "failure", {present, "signed/old"}, folder=folder
    ).items()
    assert sent == [present]
    assert ("unverified" in name) is (code != 0)
    assert present.startswith(f"{folder}/") is (code != 0)  # only a checked seal leaves that folder


@pytest.mark.parametrize("workflow", ALL)
def test_what_is_uploaded_after_other_endings(workflow):
    prefix = {"seal.yml": "seal"}.get(workflow, workflow.removeprefix("seal-").removesuffix(".yml"))
    unverified, plain = f"signed.x/{prefix}.unverified.sigstore.json", f"{prefix}.sigstore.json"
    ((good, sent),) = _uploads(workflow, "success", {plain}).items()
    assert sent == [plain]
    for verify in ("failure", "cancelled", "skipped"):
        assert _uploads(workflow, verify, {unverified}) == {f"{good}-unverified": [unverified]}
        assert _uploads(workflow, verify, set()) == {}  # nothing was signed
    for upload in ("failure", "cancelled", "skipped"):  # the check passed, but the file did not get out
        assert _uploads(workflow, "success", {plain}, upload) == {f"{good}-second-upload": [plain]}
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    assert "continue-on-error" not in text  # a check that did not pass keeps the job red


def test_every_seal_workflow_verifies_before_it_uploads():
    workflows = sorted(WORKFLOWS.glob("seal*.yml"))
    assert {path.name for path in workflows} == set(ALL)
    for path in workflows:
        text = path.read_text(encoding="utf-8")
        sign, check, upload = (
            text.index(w) for w in ("seal-keyless \\", "verify-keyless", "upload-artifact@")
        )
        assert sign < check < upload, path.name


def test_only_a_pushed_tag_reaches_pypi():
    text = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    jobs = dict(re.findall(r"^  (\w+):\n((?:    .*\n|\n)+)", text.split("\njobs:\n")[1], flags=re.MULTILINE))
    guard = "    if: github.event_name == 'push' && github.ref_type == 'tag'\n"
    assert "\n  workflow_dispatch:\n" in text.split("\npermissions:")[0]
    assert {name for name, job in jobs.items() if guard in job} == {"publish", "confirm"}
    assert [name for name, job in jobs.items() if "id-token" in job or "environment:" in job] == ["publish"]


@pytest.mark.parametrize(
    ("event", "tag", "module", "fine"),
    [
        ("push", "v1.0", "1.0", True),
        ("push", "v1.1", "1.0", False),
        ("push", "v1.0", "1.1", False),
        ("workflow_dispatch", "main", "1.0", True),
        ("workflow_dispatch", "main", "1.1", False),
    ],
)
def test_the_versions_must_agree_before_a_release_is_built(tmp_path, event, tag, module, fine):
    (tmp_path / "src/checkseal").mkdir(parents=True)
    (tmp_path / "src/checkseal/__init__.py").write_text(f'    __version__ = "{module}"\n')
    (tmp_path / "uv").write_text("#!/bin/sh\necho 1.0\n")
    (tmp_path / "uv").chmod(0o755)
    env = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "TAG": tag, "EVENT": event}
    script = ["bash", "-eo", "pipefail", "-c", _script("publish.yml", "uv version --short")]
    done = subprocess.run(script, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert (done.returncode == 0) is fine, done.stdout + done.stderr


@pytest.mark.skipif(shutil.which("jq") is None, reason="needs jq")
@pytest.mark.parametrize("listed", ["both", "wrong hash", "one missing", "one too many", "none", "no answer"])
def test_a_release_is_confirmed_only_with_the_two_recorded_files(tmp_path, listed):
    files = {"checkseal-1.0-py3-none-any.whl": "a" * 64, "checkseal-1.0.tar.gz": "b" * 64}
    sums = "\n".join(f"{digest}  {name}" for name, digest in files.items())
    if listed == "wrong hash":
        files["checkseal-1.0.tar.gz"] = "c" * 64
    elif listed == "one missing":
        del files["checkseal-1.0.tar.gz"]
    elif listed == "one too many":
        files["checkseal-1.0-cp312-none-any.whl"] = "d" * 64
    elif listed == "none":
        files = {}
    urls = [{"filename": name, "digests": {"sha256": digest}} for name, digest in reversed(files.items())]
    (tmp_path / "answer").write_text(json.dumps({"urls": urls}))
    # `curl` hands over the prepared answer when it is asked for this very version.
    curl = (
        '#!/bin/sh\nfor last; do :; done\n[ "$last" = https://pypi.org/pypi/checkseal/1.0/json ] || exit 2\n'
    )
    curl += "exit 22\n" if listed == "no answer" else "cp answer listed.json\n"
    for name, text in (("curl", curl), ("sleep", "#!/bin/sh\n")):
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    env = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path)}
    script = ["bash", "-eo", "pipefail", "-c", _script("publish.yml", "pypi.org/pypi/")]
    done = subprocess.run(script, env={**env, "TAG": "v1.0", "SUMS": sums}, capture_output=True, timeout=60)
    assert (done.returncode == 0) is (listed == "both"), done.stdout + done.stderr
