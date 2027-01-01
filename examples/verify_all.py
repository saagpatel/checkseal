"""Check every signed example in this repo, then prove the check can say no.

    python examples/verify_all.py          # or: make verify-examples

For each entry of examples/verify-list.json this runs `checkseal verify-keyless`
and expects a pass. It then tampers with a copy three ways and expects a refusal
each time: one changed letter in the receipt, one changed bit in the bundle's
signature, and a signer that is not the real one. A check that cannot refuse
proves nothing, so a missing refusal is a failure too.

Trust: the signer is NOT read from the list. It is built here from the constants
below plus a workflow file name, so editing the list cannot widen it. Compare
REPO with the repository you cloned. Needs the internet (Sigstore's trust root).
Exit 0 all good, 1 a check failed, 2 the run could not be made.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = "saagpatel/checkseal"
BRANCH = "refs/heads/main"  # the signer's name includes the branch
ISSUER = "https://token.actions.githubusercontent.com"
ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
WORKFLOW = re.compile(r"^seal[a-z0-9-]*\.yml$")


def identity(workflow: str, repo: str = REPO) -> str:
    return f"https://github.com/{repo}/.github/workflows/{workflow}@{BRANCH}"


def load_entries(path: Path) -> list[dict[str, object]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != 1 or not isinstance(data.get("entries"), list) or not data["entries"]:
        raise ValueError("verify-list.json: need schema 1 and a non-empty entries list")
    for e in data["entries"]:
        if not WORKFLOW.match(str(e.get("workflow", ""))):
            raise ValueError(f"{e.get('name')}: workflow must be a seal*.yml file name, not a path or signer")
        for key in ("bundle", "subject"):
            p = (EXAMPLES / str(e.get(key, ""))).resolve()
            if not p.is_relative_to(EXAMPLES.resolve()):
                raise ValueError(f"{e.get('name')}: {key} leaves examples/")
    return data["entries"]


def run_verify(bundle: Path, subject: Path, workflow: str, *, repo: str = REPO, proof_root: bool,
               authentic_only: bool) -> tuple[int, str]:
    cmd = [sys.executable, "-I", "-m", "checkseal", "verify-keyless", str(bundle), "--subject", str(subject),
           "--identity", identity(workflow, repo), "--issuer", ISSUER]
    if proof_root:
        cmd += ["--proof-root", str(ROOT)]
    if authentic_only:
        cmd.append("--authentic-only")
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, cwd=ROOT, check=False)
    return p.returncode, p.stdout + p.stderr


def change_one_letter(src: Path, dst: Path) -> None:
    data = bytearray(src.read_bytes())
    for i, b in enumerate(data):
        if chr(b).isalpha():
            data[i] = ord("b") if chr(b) != "b" else ord("c")
            dst.write_bytes(bytes(data))
            return
    raise ValueError(f"{src.name} has no letter to change")


def change_bundle(src: Path, dst: Path) -> None:
    d = json.loads(src.read_text(encoding="utf-8"))
    sig = bytearray(base64.b64decode(d["dsseEnvelope"]["signatures"][0]["sig"]))
    sig[len(sig) // 2] ^= 1
    d["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
    dst.write_text(json.dumps(d), encoding="utf-8")


def main() -> int:
    try:
        entries = load_entries(EXAMPLES / "verify-list.json")
    except (OSError, ValueError) as exc:
        print(f"cannot read the list: {exc}", file=sys.stderr)
        return 2
    print(f"expected signer: {identity('<workflow>')}\nexpected issuer: {ISSUER}\n")
    failed = 0
    for e in entries:
        name, wf = str(e["name"]), str(e["workflow"])
        bundle, subject = EXAMPLES / str(e["bundle"]), EXAMPLES / str(e["subject"])
        kw = {"proof_root": bool(e.get("proof_root")), "authentic_only": bool(e.get("authentic_only"))}
        if not bundle.is_file() or not subject.is_file():
            print(f"FAIL  {name}\n      missing file: {bundle.name if not bundle.is_file() else subject.name}"
                  f"{' (' + str(e['status']) + ')' if e.get('status') else ''}")
            failed += 1
            continue
        code, out = run_verify(bundle, subject, wf, **kw)
        if code != 0:
            print(f"FAIL  {name}\n      expected a pass, got exit {code}:\n      " + "\n      ".join(out.strip().splitlines()[-4:]))
            failed += 1
            continue
        print(f"PASS  {name}")
        with tempfile.TemporaryDirectory() as tmp_:
            tmp = Path(tmp_)
            bad_subject, bad_bundle = tmp / subject.name, tmp / bundle.name
            change_one_letter(subject, bad_subject)
            other = "seal.yml" if wf != "seal.yml" else "seal-operant-j.yml"
            cases = [
                ("changed receipt (one letter)", bundle, bad_subject, wf, REPO, "subject digest: MISMATCH"),
                ("changed bundle (one bit of the signature)", bad_bundle, subject, wf, REPO, "invalid signature"),
                (f"wrong signer (workflow {other})", bundle, subject, other, REPO, "SANs do not match"),
                ("wrong signer (another repository)", bundle, subject, wf, "someone-else/checkseal", "SANs do not match"),
            ]
            change_bundle(bundle, bad_bundle)
            for label, b, s, w, r, reason in cases:
                code, out = run_verify(b, s, w, repo=r, **kw)
                if code == 1 and reason in out:  # 1 is a refusal, and it must be for the right reason
                    print(f"      refused as it must: {label}")
                else:
                    print(f"FAIL        {label}: expected refusal ({reason!r}), got exit {code}")
                    failed += 1
    print(f"\n{'ALL GOOD' if not failed else str(failed) + ' FAILED'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
