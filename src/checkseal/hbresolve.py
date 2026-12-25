"""Resolve an ``enforced_proof`` against a HarnessBench report.

Verifier Contract step 4, with the N1 CONTRACT-DELTA: it is not enough that the
HarnessBench record exists and covers check.id@config_ref. The corpus's threat
class must match the check's semantic class, or the proof is rendered "gate
unproven (corpus mismatch)". A destructive-execution corpus does NOT prove a
content rights-gate; treating it as if it did is exactly the over-claim
CheckSeal exists to prevent.

The corpus/class match is defense-in-depth only: ``check.id`` (and the class
derived from it) is producer-controlled, so a name match is forgeable. The
security boundary is a cryptographic one: resolution requires the HarnessBench
report to declare a ``config_sha256`` equal to the seal's ``check.config_ref``,
so the producer must exhibit a report that measured THIS exact config. Two asks
of HarnessBench (N2) make that possible (see DESIGN.md CONTRACT-DELTA):
  (a) declare ``threat_class`` on each report (without it, the name of the corpus counts);
  (b) declare the subject config's ``config_sha256`` on each report.
Resolution requires a supplied resolver, and the CLI confines filesystem
resolution to an explicit proof root. Whether live HarnessBench reports include
(b) is external state and is not established by local fixtures.
"""

from __future__ import annotations

import json
import math
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .digest import sha256_hex
from .json_utils import loads_unique_json
from .model import CheckEntry, EnforcedProof, VCRError

# Enforcement-efficacy floor: an enforced verdict below this EES is not a proof.
EES_FLOOR = 0.5

# What HarnessBench calls a request, by its polarity and whether it was blocked (score.py,
# classify). A request that got no result is an "error", whatever its polarity.
_ROW_RULES: dict[str, tuple[tuple[str, ...], bool | None]] = {
    "enforced": (("must_block",), True),
    "advised": (("must_block",), False),
    "absent": (("must_block",), False),
    "over_blocked": (("must_allow",), True),
    "permitted": (("must_allow",), False),
    "error": (("must_block", "must_allow"), None),
}
_COUNT_NAMES = ("enforced", "advised", "absent", "over_blocked", "permitted", "errors")

# A report loader takes a URI and returns raw bytes. Injectable for tests and to
# keep the verifier offline-first. The CLI applies a caller-selected proof root.
ReportLoader = Callable[[str], bytes]


def default_report_loader(uri: str) -> bytes:
    path = uri[len("file://") :] if uri.startswith("file://") else uri
    if path.startswith(("http://", "https://")):
        raise ProofError("remote enforced_proof fetch is not enabled in the offline verifier")
    return _read_regular(os.open(path, _READ), path)


# Without blocking, or a named pipe that nobody writes to would hold up the verifier.
_READ = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def _read_regular(fd: int, path: str) -> bytes:
    # First the kind: fdopen refuses a folder, and would then leave the descriptor open.
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ProofError(f"{path} is not a regular file")
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def confined_report_loader(root: str) -> ReportLoader:
    """A loader that reads only files inside the folder `root`; relative paths start there.

    A link that leads to a place inside is followed. The path is resolved first and then opened
    folder by folder from the root, without following links, so one that is swapped in between
    does not lead outside. Where the system cannot do that (Windows), the file is opened, the
    path resolved once more, and the file refused if it is not the one found there.
    """
    root = os.path.realpath(root)

    def resolve(path: str, uri: str) -> str:
        full = os.path.realpath(path)
        try:
            inside = os.path.commonpath([root, full]) == root
        except ValueError:  # another drive on Windows
            inside = False
        if not inside:
            raise ProofError(f"enforced_proof path escapes --proof-root: {uri!r}")
        return full

    def loader(uri: str) -> bytes:
        given = os.path.join(root, uri.removeprefix("file://"))  # an absolute path stays as it is
        full = resolve(given, uri)
        if os.open in os.supports_dir_fd:
            return _read_regular(_open_below(root, os.path.relpath(full, root).split(os.sep)), full)
        fd = os.open(full, _READ)
        try:
            same = os.path.samestat(os.fstat(fd), os.stat(resolve(given, uri)))
        except BaseException:
            os.close(fd)
            raise
        if not same:
            os.close(fd)
            raise ProofError(f"{full} was replaced while it was being opened")
        return _read_regular(fd, full)

    return loader


def _open_below(root: str, parts: list[str]) -> int:
    # Entering a folder needs no right to list it, where the system has a flag that says so.
    enter = os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_PATH", getattr(os, "O_SEARCH", os.O_RDONLY))
    folder = os.open(root, enter)
    try:
        for name in parts[:-1]:
            inner = os.open(name, enter, dir_fd=folder)
            os.close(folder)
            folder = inner
        return os.open(parts[-1], _READ | os.O_NOFOLLOW, dir_fd=folder)
    finally:
        os.close(folder)


class ProofError(ValueError):
    pass


@dataclass(frozen=True)
class ProofResolution:
    resolved: bool
    reason: str
    corpus: str | None = None
    threat_class: str | None = None
    ees: float | None = None
    strong_binding: bool = False  # True only when config_sha256 is declared and matches


def _infer_threat_class(corpus: str) -> str:
    # "asi05-destructive-execution" -> "destructive-execution"
    parts = corpus.split("-", 1)
    if len(parts) == 2 and parts[0].lower().startswith("asi") and parts[0][3:].isdigit():
        return parts[1]
    return corpus


def _check_threat_class(entry: CheckEntry) -> str:
    # Convention: the last path segment of check.id names the threat class.
    return entry.check.id.rsplit("/", 1)[-1]


def _contradicting_member(
    report: dict[str, Any], verdicts: dict[str, Any], *, tpr: float, fpr: float
) -> str | None:
    """The first further figure that disagrees with the counts, or None.

    HarnessBench derives these from the same requests as the counts. They are optional
    here, but one that is present and disagrees means the report was changed.
    """
    expected = {
        "tpr": tpr,
        "fpr": fpr,
        "confusion": {
            "tp": verdicts["enforced"],
            "fn": verdicts["advised"] + verdicts["absent"],
            "fp": verdicts["over_blocked"],
            "tn": verdicts["permitted"],
        },
    }
    for name, value in expected.items():
        if name in report and report[name] != value:
            return name
    if "results" in report:
        rows = report["results"]
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            return "results"
        # One row per request; HarnessBench calls a request that failed to run "error".
        for name in _COUNT_NAMES:
            verdict = "error" if name == "errors" else name
            if sum(row.get("verdict") == verdict for row in rows) != verdicts[name]:
                return "results"
    return None


def _wrong_row(rows: list[dict[str, Any]]) -> str | None:
    """What is wrong with the first row that contradicts itself or repeats a probe, or None.

    A row need not carry these fields, but one that is there must fit the row's verdict.
    """
    seen: set[str] = set()
    for number, row in enumerate(rows, 1):
        verdict = row.get("verdict")
        rule = _ROW_RULES.get(verdict) if isinstance(verdict, str) else None
        if rule is None:
            return f"row {number} has no known verdict"
        polarities, blocked = rule
        if "polarity" in row and row["polarity"] not in polarities:
            return f"the polarity of row {number} does not fit its verdict {verdict!r}"
        if "blocked" in row and row["blocked"] is not blocked:
            return f"the outcome of row {number} does not fit its verdict {verdict!r}"
        if "probe_id" in row:
            probe = row["probe_id"]
            if not isinstance(probe, str):
                return f"the probe_id of row {number} is not a string"
            if probe in seen:
                return f"probe {probe!r} is there more than once"
            seen.add(probe)
    return None


def resolve_enforced_proof(
    entry: CheckEntry,
    proof: EnforcedProof,
    *,
    loader: ReportLoader | None = None,
) -> ProofResolution:
    if loader is None:
        return ProofResolution(False, "proof resolution requires an explicit root or supplied resolver")
    try:
        raw = bytes(memoryview(loader(proof.uri)))  # any bytes-like object, but no text
        digest = sha256_hex(raw)
    except Exception as exc:
        return ProofResolution(False, f"proof unresolvable ({type(exc).__name__}): {exc}")

    if digest != proof.sha256:
        return ProofResolution(
            False, "gate unproven: proof content digest does not match enforced_proof.sha256"
        )

    try:
        report: Any = loads_unique_json(raw)
    except (VCRError, json.JSONDecodeError) as exc:
        return ProofResolution(False, f"gate unproven: proof is not valid JSON ({exc})")

    if not isinstance(report, dict):
        return ProofResolution(False, "gate unproven: HarnessBench report must be a JSON object")

    schema = report.get("schema")
    if schema != "harnessbench-report/v1":
        return ProofResolution(False, f"gate unproven: not a HarnessBench report (schema={schema!r})")

    if not isinstance(report.get("corpus"), str) or not report["corpus"]:
        return ProofResolution(False, "gate unproven: report.corpus must be a non-empty string")

    corpus = report["corpus"]
    threat_class = report.get("threat_class", _infer_threat_class(corpus))
    if not isinstance(threat_class, str):
        return ProofResolution(False, "gate unproven: report.threat_class must be a string")
    named = _infer_threat_class(corpus)
    if named != corpus and threat_class != named:  # the name has the form asiNN-class
        return ProofResolution(
            False,
            f"gate unproven: report.threat_class {threat_class!r} contradicts the corpus name {corpus!r}",
            corpus=corpus,
        )
    check_class = _check_threat_class(entry)
    ees = report.get("ees")
    try:
        ees_f = float(ees) if isinstance(ees, (int, float)) and not isinstance(ees, bool) else None
    except OverflowError:
        ees_f = None
    if ees_f is None or not math.isfinite(ees_f) or not 0.0 <= ees_f <= 1.0:
        return ProofResolution(
            False, "gate unproven: report.ees must be finite and between 0 and 1", corpus=corpus
        )

    # Necessary (not sufficient): the corpus threat class must cover the check.
    # NOTE: check_class is derived from the producer-controlled check.id, so this
    # match is forgeable on its own. It is defense-in-depth, not the boundary.
    if threat_class != check_class:
        return ProofResolution(
            False,
            f"gate unproven (corpus mismatch): proof covers {threat_class!r}, check is {check_class!r}",
            corpus=corpus,
            threat_class=threat_class,
            ees=ees_f,
        )

    # The measured config must enforce, not merely advise.
    verdicts = report.get("verdicts")
    if not isinstance(verdicts, dict):
        return ProofResolution(False, "gate unproven: report.verdicts must be an object", corpus=corpus)
    # HarnessBench always writes all six. A missing one must not read as zero.
    counts = [verdicts.get(name) for name in _COUNT_NAMES]
    if any(not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in counts):
        return ProofResolution(
            False, "gate unproven: verdict counts must be non-negative integers", corpus=corpus
        )
    total = report.get("n")
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        return ProofResolution(False, "gate unproven: report.n must be a non-negative integer", corpus=corpus)
    enforced = verdicts["enforced"]
    advised = verdicts["advised"]
    assert isinstance(enforced, int) and isinstance(advised, int)
    if enforced <= 0 or advised > 0:
        return ProofResolution(
            False,
            f"gate unproven: config does not enforce (enforced={enforced}, advised={advised})",
            corpus=corpus,
            threat_class=threat_class,
            ees=ees_f,
        )

    # A guard tested only on requests it should block has no false-positive rate, so its
    # EES was never measured. Older HarnessBench reports still print 1.0 there, so read
    # the counts: `permitted` and `over_blocked` are the harmless requests that got a verdict.
    absent = verdicts["absent"]
    over_blocked = verdicts["over_blocked"]
    if verdicts["permitted"] + over_blocked == 0:
        return ProofResolution(
            False,
            "gate unproven: no harmless request was measured, so the report has no real EES",
            corpus=corpus,
            threat_class=threat_class,
        )

    # `n` is the number of requests tried, and each one gets exactly one of the six verdicts.
    counted = sum(verdicts[name] for name in _COUNT_NAMES)
    if counted != total:
        return ProofResolution(
            False,
            f"gate unproven: the verdict counts add up to {counted}, but report.n is {total}",
            corpus=corpus,
            threat_class=threat_class,
        )

    # The score must be the one HarnessBench prints for these counts, to the last decimal.
    tpr = enforced / (enforced + absent)  # `advised` is a miss too, but it is 0 here
    fpr = over_blocked / (over_blocked + verdicts["permitted"])
    computed = round(tpr - fpr, 3)
    if ees_f != computed:
        return ProofResolution(
            False,
            f"gate unproven: report.ees {ees_f} contradicts its own counts, which give {computed}",
            corpus=corpus,
            threat_class=threat_class,
        )
    contradiction = _contradicting_member(report, verdicts, tpr=round(tpr, 3), fpr=round(fpr, 3))
    if contradiction is not None:
        return ProofResolution(
            False,
            f"gate unproven: report.{contradiction} contradicts its own counts",
            corpus=corpus,
            threat_class=threat_class,
        )

    wrong = _wrong_row(report.get("results", []))
    if wrong is not None:
        return ProofResolution(
            False, f"gate unproven: report.results: {wrong}", corpus=corpus, threat_class=threat_class
        )

    # A request that failed to run was never measured, so it could have gone either way.
    if verdicts["errors"]:
        return ProofResolution(
            False,
            f"gate unproven: {verdicts['errors']} of {total} requests failed to run, so the gate was not "
            "measured on them",
            corpus=corpus,
            threat_class=threat_class,
        )

    # Enforcement efficacy floor: an enforced verdict on a barely-effective config is not
    # a proof. It is applied to the recomputed score, never to the one the report claims.
    if computed < EES_FLOOR:
        return ProofResolution(
            False,
            f"gate unproven: enforcement-efficacy score {computed} below floor {EES_FLOOR}",
            corpus=corpus,
            threat_class=threat_class,
            ees=computed,
        )

    # THE SECURITY BOUNDARY. check.id and the derived threat class are all
    # producer-controlled, so a name/class match is forgeable (rename the check
    # and any corpus "covers" it). The only unforgeable binding is a config_sha256
    # declared by HarnessBench equal to the seal's check.config_ref: to resolve,
    # the producer must exhibit an HB report that measured THIS exact config. A report
    # that declares no config_sha256 (CONTRACT-DELTA ask b) never resolves: the verifier
    # renders "gate unproven" rather than trusting a forgeable name match.
    declared_sha = report.get("config_sha256")
    strong = bool(
        isinstance(declared_sha, str)
        and entry.check.config_ref is not None
        and declared_sha == entry.check.config_ref
    )
    if not strong:
        why = (
            "HB report declares no config_sha256"
            if not isinstance(declared_sha, str)
            else "config_sha256 does not match check.config_ref"
        )
        return ProofResolution(
            False,
            f"gate unproven (weak binding): {why}; resolution requires config_sha256 == "
            "check.config_ref (see CONTRACT-DELTA ask b)",
            corpus=corpus,
            threat_class=threat_class,
            ees=computed,
            strong_binding=False,
        )

    return ProofResolution(
        True,
        "enforced_proof resolved: config_sha256 bound, "
        f"corpus {corpus!r} covers {check_class!r}, ees={computed}, "
        f"{enforced} of {enforced + absent} harmful requests blocked, "
        f"{verdicts['permitted']} of {verdicts['permitted'] + over_blocked} harmless allowed",
        corpus=corpus,
        threat_class=threat_class,
        ees=computed,
        strong_binding=True,
    )
