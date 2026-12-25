"""VL-backed ``SealStore`` (optional extra: ``pip install 'checkseal[vl]'``).

Stores CheckSeal T0 check-results in a Verification Ledger so a real fleet gets the
ledger's retention (VL-4) and provenance typing (VL-1). One check result maps to one
ledger record: a canonical-JSON payload with ``source_trust`` set from the check's
provenance authority. The ledger may record less trust than that: it lowers every in-band
``operator`` write to ``agent``. The payload keeps the claim for audit, but a seal gets the
lower of the two, so operator-only evidence (grade C) needs an operator who promotes the
record with ``verification-ledger promote``.

This is the seam documented in ``store.py``; CheckSeal core never imports it, so the
``verification-ledger`` dependency stays optional. The import is
resolved lazily inside methods, so ``import checkseal.vlstore`` succeeds without the
extra and only *using* the store raises a helpful error.
"""

from __future__ import annotations

import importlib
import json
import re
from typing import Any

from .json_utils import loads_unique_json
from .model import Authority, CheckEntry, VCRError
from .store import CheckResult, SealStore, T0Record, effective_entry, readable_payload


def _load_vl() -> tuple[Any, Any]:
    # importlib keeps the optional dependency invisible to static analysis: the module
    # type-checks and imports without the extra; only *using* the store needs VL.
    try:
        ledger_mod = importlib.import_module("verification_ledger.ledger")
        model_mod = importlib.import_module("verification_ledger.model")
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError(
            "VerificationLedgerSealStore requires the 'vl' extra: pip install 'checkseal[vl]'"
        ) from exc
    return ledger_mod.Ledger, model_mod.Trust


class VerificationLedgerSealStore(SealStore):
    """A ``SealStore`` backed by a Verification Ledger database file."""

    def __init__(self, db_path: str) -> None:
        self._db = db_path

    def append(self, result: CheckResult, *, durable: bool = True) -> int:
        ledger_cls, trust_cls = _load_vl()
        payload = readable_payload(result)
        with ledger_cls(self._db) as ledger:
            written = ledger.write(
                payload,
                source_trust=trust_cls(result.entry.provenance.authority.value),
                durable=durable,
            )
            return int(written.record_id)

    def _rows(self) -> list[Any]:
        """Every ledger record, ordered by id: check order is part of the signed bytes."""
        ledger_cls, _trust_cls = _load_vl()
        with ledger_cls(self._db) as ledger:
            return sorted((e.record for e in ledger.read_all()), key=lambda record: int(record.id))

    def read(self) -> list[T0Record]:
        """Every well-formed check result, with its payload as stored and the ledger's trust.

        A shared fleet ledger may also hold records written by other producers; those are
        left out. ``created_at`` is the check's own ``ran_at`` (as in ``JsonlSealStore``),
        not the ledger's write time, so a result reads back identically from either store.
        """
        out: list[T0Record] = []
        for record in self._rows():
            try:
                result = CheckResult.from_jsonable(loads_unique_json(record.payload))
            except (ValueError, VCRError):
                continue
            out.append(
                T0Record(
                    id=int(record.id),
                    payload=str(record.payload),
                    source_trust=Authority(record.source_trust.value),
                    durable=bool(record.durable),
                    created_at=result.entry.runtime.ran_at,
                )
            )
        return out

    def read_for_subject(self, subject_digest: str) -> list[CheckEntry]:
        """The entries to seal for one subject (many checks / one subject).

        The ledger's trust limits what a payload claims about itself (``effective_entry``).
        A malformed check result about this subject raises: leaving it out could hide a
        failed check. One that is clearly about another subject does not stand in the way.
        """
        out: list[CheckEntry] = []
        for record in self._rows():
            if _claimed_subject(record.payload) not in (subject_digest, ""):
                continue
            try:
                result = CheckResult.from_jsonable(loads_unique_json(record.payload))
            except (ValueError, VCRError) as exc:
                raise VCRError(f"ledger record {record.id} is a malformed check result: {exc}") from exc
            out.append(effective_entry(result.entry, Authority(record.source_trust.value)))
        return out


def _claimed_subject(payload: str) -> str | None:
    """The subject digest a CheckSeal check result names; None for any other record.

    "" stands for a check result whose digest cannot be read, so it could be about any subject.
    """
    try:
        row = json.loads(payload)
    except (ValueError, RecursionError):
        return None
    if not isinstance(row, dict) or "check_entry" not in row:
        return None
    subject = row.get("subject")
    digest = subject.get("digest") if isinstance(subject, dict) else None
    value = digest.get("sha256") if isinstance(digest, dict) else None
    # Tolerant on purpose: a misspelled digest must reach the strict parser, not be skipped.
    value = value.strip().lower() if isinstance(value, str) else ""
    return value if re.fullmatch(r"[0-9a-f]{64}", value) else ""
