"""The T0 store: durable, append-only check-results before they are sealed.

Architecture decision (see DESIGN.md): CheckSeal does NOT weld to Verification
Ledger. VL stores *coordination* records (payload/trust/actionable); a check
result is an *attestation fragment*. But the two align at the provenance-typing
layer, so this interface is deliberately shaped to be satisfiable by a VL
``LedgerAdapter``: a T0 record maps to a VL record with

    payload       = canonical JSON of one check result (subject + check entry)
    source_trust  = provenance.authority (operator | agent | ingested)
    durable       = keep past retention pruning

In a ledger the ``source_trust`` and the payload's own claim can differ, because it may lower
the trust of what is written to it. Then the lower of the two goes into a seal. The JSONL
store never lowers anything, so there a difference is refused.

A JSONL store ships here; a VL-backed store is an optional extra post-skeleton,
where VL's retention (VL-4) and provenance typing (VL-1) earn their place for a
real fleet. Both satisfy ``SealStore``.
"""

from __future__ import annotations

import io
import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Any, Protocol, runtime_checkable

from .digest import StrPath, canonical_bytes
from .files import append_whole, read_whole
from .json_utils import loads_unique_json
from .model import Authority, CheckEntry, Predicate, Subject, VCRError, _require, plain_text
from .profile import check_sealable


@dataclass(frozen=True)
class CheckResult:
    """One check applied to one subject: the unit the store persists."""

    subject: Subject
    entry: CheckEntry

    def to_jsonable(self) -> dict[str, Any]:
        return {"subject": self.subject.to_jsonable(), "check_entry": self.entry.to_jsonable()}

    @staticmethod
    def from_jsonable(d: Any) -> CheckResult:
        _require(isinstance(d, dict), "check result: must be an object")
        return CheckResult(
            subject=Subject.from_jsonable(d.get("subject")),
            entry=CheckEntry.from_jsonable(d.get("check_entry")),
        )


@dataclass(frozen=True)
class T0Record:
    id: int
    payload: str  # canonical JSON of a CheckResult
    source_trust: Authority
    durable: bool
    created_at: str

    def result(self) -> CheckResult:
        """The result exactly as it was stored, with the authority the payload claims."""
        return CheckResult.from_jsonable(loads_unique_json(self.payload))


# Most trusted last.
_TRUST_ORDER = (Authority.INGESTED, Authority.AGENT, Authority.OPERATOR)


def effective_entry(entry: CheckEntry, source_trust: Authority) -> CheckEntry:
    """The entry to seal: its authority is the lower of what it claims and what the store recorded.

    A payload is written by whoever ran the check, so it cannot raise its own trust. The
    stored payload stays as it is.
    """
    authority = min(entry.provenance.authority, source_trust, key=_TRUST_ORDER.index)
    return replace(entry, provenance=replace(entry.provenance, authority=authority))


def results_in(rows: Iterable[T0Record], subject_digest: str) -> list[CheckResult]:
    """The results to seal for one subject, out of one reading of any store."""
    found = [row for row in rows if claimed_subject(row.payload) in (subject_digest, None)]
    results = [(row.result(), row.source_trust) for row in found]
    return [CheckResult(r.subject, effective_entry(r.entry, trust)) for r, trust in results]


def reads_its_own_way(store: SealStore, base: type) -> bool:
    """Whether a subclass, or the object itself, has replaced the ``read`` of `base`."""
    read = store.read
    return getattr(read, "__func__", None) is not vars(base)["read"] or read.__self__ is not store  # type: ignore[attr-defined]


def readable_payload(result: CheckResult) -> str:
    """The canonical JSON to store. Raises VCRError for a result that reading or sealing would
    refuse: one such row in an append-only store would block every later seal from it. What only
    a public seal needs is left to the sealer."""
    payload = canonical_bytes(result.to_jsonable()).decode("utf-8")
    written = CheckResult.from_jsonable(loads_unique_json(payload))
    check_sealable(Predicate(subject=written.subject, checks=[written.entry]), public=False)
    return payload


def claimed_subject(payload: str) -> str | None:
    """The subject digest a stored result names, or None when that cannot be read."""
    try:
        node = loads_unique_json(payload)
    except (ValueError, RecursionError):
        return None
    for name in ("subject", "digest", "sha256"):
        node = node.get(name) if isinstance(node, dict) else None
    # Tolerant on purpose: a digest in capitals must reach the strict parser, not be skipped.
    value = node.strip().lower() if isinstance(node, str) else ""
    return value if re.fullmatch(r"[0-9a-f]{64}", value) else None


@runtime_checkable
class SealStore(Protocol):
    def append(self, result: CheckResult, *, durable: bool = True) -> int: ...
    def read(self) -> list[T0Record]: ...
    def read_for_subject(self, subject_digest: str) -> list[CheckEntry]:
        """The entries to seal. None may claim more trust than the store recorded for it:
        lower it with ``effective_entry``, or refuse.

        A store may also have ``results_for_subject``, which returns them as ``CheckResult``
        with the stored subjects. ``assemble`` prefers it, unless a subclass has a newer version
        of this method or of ``read``. Then, or without it, it calls these two and refuses when
        they show different checks."""
        ...


def _read_row(line: str, where: str) -> T0Record:
    try:
        d = loads_unique_json(line)
        _require(isinstance(d, dict), "must be an object")
        return T0Record(
            id=int(d["id"]),
            payload=str(d["payload"]),
            source_trust=Authority(str(d["source_trust"])),
            durable=bool(d["durable"]),
            created_at=str(d["created_at"]),
        )
    except KeyError as exc:
        raise VCRError(f"{where} is not a store record: missing member {exc}") from exc
    except (ValueError, TypeError) as exc:
        raise VCRError(f"{where} is not a store record: {exc}") from exc


def _line(rid: int, result: CheckResult, payload: str, *, durable: bool) -> bytes:
    row = {
        "id": rid,
        "payload": payload,
        "source_trust": plain_text(result.entry.provenance.authority),
        "durable": durable,
        "created_at": result.entry.runtime.ran_at,
    }
    return json.dumps(row, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


class JsonlSealStore(SealStore):
    """A single-file append-only JSONL store. stdlib only."""

    def __init__(self, path: StrPath | bytes) -> None:
        self._path = os.fsdecode(path)

    def append(self, result: CheckResult, *, durable: bool = True) -> int:
        return self._add([result], durable=durable, only_new=False)[0]

    def append_new(self, results: Iterable[CheckResult]) -> int:
        """Store the results that are not there yet, all in one write. Returns how many were new.

        For a command that may be run again: the store only grows, and a check stored twice
        would be sealed twice.
        """
        return len(self._add(list(results), durable=True, only_new=True))

    def _add(self, results: list[CheckResult], *, durable: bool, only_new: bool) -> list[int]:
        """Returns the ids of the added rows."""
        payloads = [readable_payload(result) for result in results]  # before the file is touched
        ids: list[int] = []

        def lines(content: bytes) -> bytes:
            rows = [row for _where, row in self._parsed(content)]
            known = {row.payload for row in rows} if only_new else set()
            next_id = rows[-1].id + 1 if rows else 1
            out = b""
            for result, payload in zip(results, payloads, strict=True):
                if payload not in known:
                    out += _line(next_id + len(ids), result, payload, durable=durable)
                    ids.append(next_id + len(ids))
                    if only_new:
                        known.add(payload)
            return out

        append_whole(self._path, lines)
        return ids

    def _numbered(self) -> list[tuple[str, T0Record]]:
        try:
            return self._parsed(read_whole(self._path))
        except FileNotFoundError:
            return []

    def _parsed(self, content: bytes) -> list[tuple[str, T0Record]]:
        """Every row, with the place to name in an error."""
        rows: list[tuple[str, T0Record]] = []
        for number, line in enumerate(io.TextIOWrapper(io.BytesIO(content), encoding="utf-8"), 1):
            if line.strip():
                where = f"{self._path} line {number}"
                rows.append((where, _read_row(line, where)))
        return rows

    def read(self) -> list[T0Record]:
        return [row for _where, row in self._numbered()]

    def read_for_subject(self, subject_digest: str) -> list[CheckEntry]:
        """Every check entry whose subject digest matches (many checks / one subject)."""
        return [result.entry for result in self.results_for_subject(subject_digest)]

    def results_for_subject(self, subject_digest: str) -> list[CheckResult]:
        """The same with the stored subjects, from one read of the file.

        A malformed result about another subject does not stand in the way. One whose subject
        cannot be read could be about this one, so it raises. A subclass with a ``read`` of its
        own decides there what is stored, and with how much trust.
        """
        if reads_its_own_way(self, JsonlSealStore):
            return results_in(self.read(), subject_digest)
        out: list[CheckResult] = []
        for where, row in self._numbered():
            if claimed_subject(row.payload) not in (subject_digest, None):
                continue
            try:
                result = row.result()
            except ValueError as exc:
                raise VCRError(f"{where} holds a malformed check result: {exc}") from exc
            # This store writes both from the same value, so a difference means an edited file.
            claimed = result.entry.provenance.authority
            if row.source_trust is not claimed:
                raise VCRError(
                    f"{where} is marked {row.source_trust.value!r}, but its result claims {claimed.value!r}"
                )
            out.append(result)
        return out
