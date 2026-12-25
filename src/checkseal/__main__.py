"""checkseal CLI.

    checkseal keygen   --out KEY.pem
    checkseal seal     --store S.jsonl --subject FILE --name NAME --key KEY.pem --out SEAL
    checkseal verify   SEAL --subject FILE --pubkey PUB.pem [--reexec CMD] [--proof-root DIR]

The verifier is the contract; ``verify`` exits non-zero if the seal does not
pass. T2 keyless seal/verify live behind the keyless extra and CI (they need an
OIDC credential); this CLI covers the offline T1 path end to end.
"""

from __future__ import annotations

import argparse
import errno
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import IO, TextIO, cast

from .digest import sha256_file
from .files import check_outputs, write_after, write_atomic
from .hbresolve import ReportLoader, default_report_loader
from .model import CheckEntry, Predicate, Subject, SubjectKind, one_line
from .seal import assemble, sign_local
from .store import JsonlSealStore
from .verify import verify_local_seal

REEXEC_TIMEOUT_SECONDS = 30


def _say(*lines: object, file: TextIO | None = None) -> None:
    """Print lines that may hold names, ids, paths or reasons from files: each stays one line."""
    encoding = getattr(file or sys.stdout, "encoding", None) or "utf-8"
    for line in lines:  # a character that the output cannot show becomes a code, not an error
        print(one_line(line).encode(encoding, "backslashreplace").decode(encoding), file=file)


def _say_done(*lines: object) -> None:
    """Tell what was done. The files are written, perhaps signed publicly, so this never fails."""
    try:
        _say(*lines)
        if sys.stdout is not None:
            sys.stdout.flush()
    except (OSError, ValueError):  # the reader has gone, or the disk behind the output is full
        sys.stdout = None  # else Python tries again at its end and exits with 120


def _cmd_keygen(args: argparse.Namespace) -> int:
    from .sign.local import LocalKeySigner, write_private_pem, write_public_pem

    check_outputs({"--out": args.out, "--pub": args.pub}, {})
    if args.pub is not None and os.path.lexists(args.pub):
        raise FileExistsError(errno.EEXIST, "not overwriting an existing file", args.pub)
    signer = LocalKeySigner.generate()
    write_private_pem(signer, args.out)
    if args.pub is not None:
        try:
            write_public_pem(signer, args.pub)
        except BaseException:
            os.unlink(args.out)  # brand new and unused; left behind it would block a second try
            raise
    _say_done(f"wrote T1 private key {args.out} (keyid {signer.keyid})")
    return 0


def _protect_proofs(out: str, predicate: Predicate) -> None:
    """A report that a stored check points to is an input too, if the address leads to a file from here."""
    proofs = [e.verdict.enforced_proof for e in predicate.checks if e.verdict.enforced_proof is not None]
    for report in [proof.uri.removeprefix("file://") for proof in proofs]:
        if os.path.isfile(report):
            check_outputs({"--out": out}, {"the proof report": report})


def _cmd_seal(args: argparse.Namespace) -> int:
    from .sign.local import load_private_signer

    check_outputs({"--out": args.out}, {"--store": args.store, "--subject": args.subject, "--key": args.key})
    subject = Subject(
        kind=SubjectKind(args.kind).value,
        digest=sha256_file(args.subject),
        name=args.name,
        media_type=args.media_type,
    )
    store = JsonlSealStore(args.store)
    predicate = assemble(store, subject)
    _protect_proofs(args.out, predicate)
    signer = load_private_signer(args.key)
    seal = sign_local(predicate, signer, public=False)
    write_atomic(args.out, seal.to_intoto_jsonl() + "\n")
    _say_done(f"sealed {len(predicate.checks)} check(s) for {subject.name} -> {args.out}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from .sign.local import load_public_verifier

    verifier = load_public_verifier(args.pubkey)
    reexecutor = _build_reexecutor(args.reexec) if args.reexec else None
    loader = _build_loader(args.proof_root)

    report = verify_local_seal(
        args.seal,
        verifier,
        subject_path=args.subject,
        reexecutor=reexecutor,
        loader=loader,
    )
    _say(*report.render(authentic_only=args.authentic_only).split("\n"))
    return 0 if report.passes(authentic_only=args.authentic_only) else 1


def _end(process: subprocess.Popen[bytes]) -> None:
    """Kill the process and, where process groups exist, the rest of its group."""
    if hasattr(os, "killpg"):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):  # the whole group has already ended
            pass
    process.kill()


@contextmanager
def _ended_with_us() -> Iterator[Callable[[subprocess.Popen[bytes]], None]]:
    """Yields a function to register a process. Its group ends with the block, or with checkseal.

    The process has a session of its own, so a signal to checkseal does not reach it. Only
    signals that would simply end checkseal are caught, and then they still end it.
    """
    registered: list[subprocess.Popen[bytes]] = []
    received: list[int] = []

    def stop(signum: int, _frame: object = None) -> None:
        received.append(signum)
        if registered:  # else it arrived while the process was starting; see register
            _end(registered[0])
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

    def register(process: subprocess.Popen[bytes]) -> None:
        registered.append(process)
        if received:
            stop(received[0])

    caught = []
    if threading.current_thread() is threading.main_thread():  # only there can handlers be set
        for name in ("SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)  # Windows has no SIGHUP
            if number is not None and signal.getsignal(number) is signal.SIG_DFL:
                signal.signal(number, stop)
                caught.append(number)
    try:
        yield register
    finally:
        for process in registered:
            _end(process)
            process.wait()
        for number in caught:
            signal.signal(number, signal.SIG_DFL)
        if received and not registered:  # the process never started
            os.kill(os.getpid(), received[0])


def _message_file() -> IO[bytes]:
    try:
        return cast(IO[bytes], tempfile.TemporaryFile())
    except OSError:  # no writable folder, as in a read-only container: do without the messages
        return open(os.devnull, "w+b")


def _build_reexecutor(command: str) -> Callable[[CheckEntry], bool]:
    """Real re-executor: run COMMAND for each enforced Grade-A check; exit 0 = confirmed.

    The check id and config_ref are passed in the environment so COMMAND can
    re-run the actual gate. There is deliberately no stub that always confirms.
    """
    argv = shlex.split(command)

    def reexecute(entry: CheckEntry) -> bool:
        env = {
            **os.environ,
            "CHECKSEAL_CHECK_ID": entry.check.id,
            "CHECKSEAL_CONFIG_REF": entry.check.config_ref or "",
        }
        # A session of its own (ignored on Windows), so the limit also reaches what COMMAND started.
        # Its messages go to a file, not a pipe: a program left running could hold a pipe open for ever.
        with _message_file() as messages:
            timed_out = False
            with _ended_with_us() as register:
                process = subprocess.Popen(
                    argv, env=env, stdout=subprocess.DEVNULL, stderr=messages, start_new_session=True
                )
                register(process)
                try:
                    code = process.wait(timeout=REEXEC_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    timed_out = True
            if not timed_out and code == 0:
                return True
            messages.seek(max(0, messages.seek(0, os.SEEK_END) - 1000))
            tail = messages.read(1000).decode("utf-8", errors="replace")
        if timed_out:
            raise TimeoutError(f"timed out after {REEXEC_TIMEOUT_SECONDS}s; stderr tail: {tail}")
        raise RuntimeError(f"exit {code}; stderr tail: {tail}")

    return reexecute


def _build_loader(proof_root: str | None) -> ReportLoader | None:
    if not proof_root:
        return None

    from .hbresolve import ProofError

    root = os.path.realpath(proof_root)

    def loader(uri: str) -> bytes:
        cand = uri[len("file://") :] if uri.startswith("file://") else uri
        full = os.path.realpath(cand if os.path.isabs(cand) else os.path.join(root, cand))
        try:
            inside = os.path.commonpath([root, full]) == root
        except ValueError:  # another drive on Windows
            inside = False
        if not inside:
            raise ProofError(f"enforced_proof path escapes --proof-root: {uri!r}")
        return default_report_loader(full)

    return loader


def _cmd_seal_skillscan(args: argparse.Namespace) -> int:
    from .model import Authority, Runner, VCRError
    from .profile_agent_tooling import validate_agent_tooling_profile
    from .skillscan import seed_from_report
    from .store import CheckResult, readable_payload

    if (args.key is None) != (args.out is None):
        raise ValueError("--key and --out must be supplied together")
    check_outputs(
        {"--out": args.out, "--manifest-out": args.manifest_out, "--store": args.store},
        {"--report": args.report, "--bundle": args.bundle, "--key": args.key},
        grows=("--store",),
    )

    with open(args.report, "rb") as fh:
        report_bytes = fh.read()
    try:
        seed = seed_from_report(
            report_bytes,
            args.bundle,
            authority=Authority(args.authority),
            runner=Runner(args.runner),
        )
        validate_agent_tooling_profile(seed.predicate, public=False)
    except VCRError as exc:
        _say(f"refused: {exc}", file=sys.stderr)
        return 2

    store = JsonlSealStore(args.store)
    store.read()  # stop now if the store itself is broken
    seal = None
    if args.key is not None:
        from .sign.local import load_private_signer

        seal = sign_local(seed.predicate, load_private_signer(args.key), public=False)
    n = len(seed.predicate.checks)
    subject = seed.predicate.subject
    label = f"{n} scan check(s) for {subject.name} ({subject.digest[:12]}...)"
    done = []

    results = [CheckResult(subject, entry) for entry in seed.predicate.checks]
    for result in results:
        readable_payload(result)  # what the store would refuse stops here, before anything is written

    # Sign and write first and store last: the store only grows, so after a failure
    # a second try would otherwise add the same checks again.
    if seed.manifest_bytes is not None and args.manifest_out is not None:
        write_atomic(args.manifest_out, seed.manifest_bytes)
        done.append(f"wrote canonical bundle manifest -> {args.manifest_out} (this file IS the subject)")
    if seal is not None:
        write_atomic(args.out, seal.to_intoto_jsonl() + "\n")
        done.append(f"sealed {label} -> {args.out}")
    else:
        done.append(f"stored {label} in {args.store}. To seal them, put in your own file names:")
        done.append(f"  {_seal_command(args, subject, archive=seed.manifest_bytes is None)}")
        if seed.manifest_bytes is not None and not args.manifest_out:
            done.append(
                "MANIFEST.json is what --manifest-out writes; run this again with it and a new --store"
            )
        done.append("For a public T2 seal use seal-keyless with the same options, but without --key.")

    new = store.append_new(results)
    if new < n:
        done.append(f"{n - new} of {n} were already in the store and were not stored again")
    _say_done(*done)
    return 0


def _seal_command(args: argparse.Namespace, subject: Subject, *, archive: bool) -> str:
    """The complete command for the stored checks; kind and media type must match the store."""
    subject_file = args.bundle if archive else args.manifest_out or "MANIFEST.json"
    words = ["checkseal", "seal", "--store", args.store, "--subject", subject_file]
    words += [f"--name={subject.name}", "--kind", subject.kind]  # "=": a name may start with a dash
    if subject.media_type is not None:
        words.append(f"--media-type={subject.media_type}")
    return shlex.join([*words, "--key", "KEY.pem", "--out", "SEAL.intoto.jsonl"])


def _cmd_seal_keyless(args: argparse.Namespace) -> int:
    from .seal import sign_keyless

    check_outputs({"--out": args.out}, {"--store": args.store, "--subject": args.subject})
    subject = Subject(
        kind=SubjectKind(args.kind).value,
        digest=sha256_file(args.subject),
        name=args.name,
        media_type=args.media_type,
    )
    predicate = assemble(JsonlSealStore(args.store), subject)
    _protect_proofs(args.out, predicate)

    # Signing adds a permanent public log entry, so the output comes first.
    def sign() -> bytes:
        seal = sign_keyless(predicate, identity_token=args.identity_token)
        return (seal.bundle_json or "").encode("utf-8")

    write_after(args.out, sign)
    _say_done(f"keyless-sealed {len(predicate.checks)} check(s) for {subject.name} -> {args.out}")
    return 0


def _cmd_verify_keyless(args: argparse.Namespace) -> int:
    from .sign.keyless import KeylessVerificationError
    from .verify import verify_keyless_seal

    with open(args.seal, encoding="utf-8") as fh:
        bundle = fh.read()
    try:
        report = verify_keyless_seal(
            bundle,
            expected_identity=args.identity,
            expected_issuer=args.issuer,
            subject_path=args.subject,
            reexecutor=_build_reexecutor(args.reexec) if args.reexec else None,
            loader=_build_loader(args.proof_root),
            max_age_seconds=args.max_age,
        )
    except KeylessVerificationError as exc:
        # A refused seal is a failed verification (1), not a problem running the check (2).
        _say(exc, "VERDICT: FAIL")
        return 1
    _say(*report.render(authentic_only=args.authentic_only).split("\n"))
    return 0 if report.passes(authentic_only=args.authentic_only) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="checkseal", description="emit and verify AI-artifact check receipts")
    sub = p.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="generate a T1 local Ed25519 key")
    kg.add_argument("--out", required=True)
    kg.add_argument("--pub", help="also write the public key here")
    kg.set_defaults(func=_cmd_keygen)

    sl = sub.add_parser("seal", help="seal stored check-results for one subject (T1)")
    sl.add_argument("--store", required=True)
    sl.add_argument("--subject", required=True, help="path to the artifact being sealed")
    sl.add_argument("--name", required=True)
    sl.add_argument("--kind", default="artifact", choices=[k.value for k in SubjectKind])
    sl.add_argument("--media-type", default=None)
    sl.add_argument("--key", required=True)
    sl.add_argument("--out", required=True)
    sl.set_defaults(func=_cmd_seal)

    vf = sub.add_parser("verify", help="verify a .intoto.jsonl seal against the Verifier Contract")
    vf.add_argument("seal")
    vf.add_argument("--subject", required=True, help="path to the live artifact")
    vf.add_argument("--pubkey", required=True)
    vf.add_argument(
        "--reexec",
        default=None,
        metavar="CMD",
        help="command to re-run each enforced Grade-A gate; exit 0 = confirmed "
        "(CHECKSEAL_CHECK_ID / CHECKSEAL_CONFIG_REF in env)",
    )
    vf.add_argument("--proof-root", default=None, help="resolve enforced_proof URIs confined under this dir")
    vf.add_argument(
        "--authentic-only",
        action="store_true",
        help="pass if the seal is authentic (signed, digest-bound, trusted entries) even when "
        "some checks report a failing result; the honest verdict for an observed sitting",
    )
    vf.set_defaults(func=_cmd_verify)

    ssc = sub.add_parser(
        "seal-skillscan",
        help="ingest a skillscan-report/v1 over an agent skill / MCP server bundle (agent-tooling profile)",
    )
    ssc.add_argument("--report", required=True, help="the skillscan-report/v1 JSON from the scanner")
    ssc.add_argument(
        "--bundle",
        required=True,
        help="the scanned bundle (directory or archive); identity is recomputed from it",
    )
    ssc.add_argument("--store", required=True, help="T0 store to append the derived check-results to")
    ssc.add_argument(
        "--manifest-out",
        default=None,
        help="write the canonical bundle manifest here (directory form; this file is the subject artifact)",
    )
    ssc.add_argument("--key", default=None, help="T1 key; with --out, also seal immediately")
    ssc.add_argument("--out", default=None, help="output .intoto.jsonl seal (requires --key)")
    ssc.add_argument("--authority", default="agent", choices=["operator", "agent", "ingested"])
    ssc.add_argument("--runner", default="fleet", choices=["fleet", "ci", "human"])
    ssc.set_defaults(func=_cmd_seal_skillscan)

    slk = sub.add_parser("seal-keyless", help="seal for a public T2 seal via Sigstore keyless (CI/OIDC)")
    slk.add_argument("--store", required=True)
    slk.add_argument("--subject", required=True)
    slk.add_argument("--name", required=True)
    slk.add_argument("--kind", default="artifact", choices=[k.value for k in SubjectKind])
    slk.add_argument("--media-type", default=None)
    slk.add_argument("--identity-token", default=None, help="OIDC token; omitted = ambient CI credential")
    slk.add_argument("--out", required=True, help="output Sigstore bundle (.sigstore.json)")
    slk.set_defaults(func=_cmd_seal_keyless)

    vk = sub.add_parser("verify-keyless", help="verify a T2 .sigstore.json seal (full contract)")
    vk.add_argument("seal")
    vk.add_argument("--subject", required=True)
    vk.add_argument("--identity", required=True, help="expected OIDC identity (SAN)")
    vk.add_argument("--issuer", required=True, help="expected OIDC issuer")
    vk.add_argument("--reexec", default=None, metavar="CMD")
    vk.add_argument("--proof-root", default=None)
    vk.add_argument("--max-age", type=int, default=None, help="freshness bound in seconds (Rekor not-after)")
    vk.add_argument(
        "--authentic-only",
        action="store_true",
        help="pass if the seal is authentic (signed, digest-bound, fresh, trusted entries) even "
        "when some checks report a failing result; the honest verdict for an observed sitting",
    )
    vk.set_defaults(func=_cmd_verify_keyless)
    return p


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        return int(args.func(args))
    except (OSError, ValueError, RuntimeError) as exc:
        _say(f"checkseal: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
