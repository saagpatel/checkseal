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

import json
import os
from dataclasses import dataclass, replace
from typing import Any, Protocol, runtime_checkable

from .digest import canonical_bytes
from .json_utils import loads_unique_json
from .model import Authority, CheckEntry, Subject, VCRError, _require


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


def readable_payload(result: CheckResult) -> str:
    """The canonical JSON to store. Raises VCRError for a result that reading would refuse:
    one such row in an append-only store would block every later seal from it."""
    payload = canonical_bytes(result.to_jsonable()).decode("utf-8")
    CheckResult.from_jsonable(loads_unique_json(payload))
    return payload


@runtime_checkable
class SealStore(Protocol):
    def append(self, result: CheckResult, *, durable: bool = True) -> int: ...
    def read(self) -> list[T0Record]: ...
    def read_for_subject(self, subject_digest: str) -> list[CheckEntry]:
        """The entries to seal. None may claim more trust than the store recorded for it:
        lower it with ``effective_entry``, or refuse."""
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


class JsonlSealStore(SealStore):
    """A single-file append-only JSONL store. stdlib only."""

    def __init__(self, path: str) -> None:
        self._path = path

    def append(self, result: CheckResult, *, durable: bool = True) -> int:
        payload = readable_payload(result)
        rid = self._next_id()
        row = {
            "id": rid,
            "payload": payload,
            "source_trust": result.entry.provenance.authority.value,
            "durable": durable,
            "created_at": result.entry.runtime.ran_at,
        }
        line = json.dumps(row, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
        with open(self._path, "ab+") as fh:
            # An editor may have dropped the last line end; two records on one line are unreadable.
            if fh.seek(0, os.SEEK_END) > 0:
                fh.seek(-1, os.SEEK_END)
                if fh.read(1) != b"\n":
                    line = b"\n" + line
            fh.write(line)
        return rid

    def read(self) -> list[T0Record]:
        rows: list[T0Record] = []
        try:
            with open(self._path, encoding="utf-8") as fh:
                for number, line in enumerate(fh, 1):
                    if line.strip():
                        rows.append(_read_row(line, f"{self._path} line {number}"))
        except FileNotFoundError:
            return []
        return rows

    def read_for_subject(self, subject_digest: str) -> list[CheckEntry]:
        """Every check entry whose subject digest matches (many checks / one subject)."""
        out: list[CheckEntry] = []
        for row in self.read():
            res = row.result()  # parse each row once
            if res.subject.digest != subject_digest:
                continue
            # This store writes both from the same value, so a difference means an edited file.
            claimed = res.entry.provenance.authority
            if row.source_trust is not claimed:
                raise VCRError(
                    f"store record {row.id} is marked {row.source_trust.value!r}, "
                    f"but its result claims {claimed.value!r}"
                )
            out.append(res.entry)
        return out

    def _next_id(self) -> int:
        rows = self.read()
        return (rows[-1].id + 1) if rows else 1
