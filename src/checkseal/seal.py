"""The sealer: group T0 check-results into a predicate, validate, sign, emit.

Per-bundle signing (one signature over one subject's checks), per the frozen N1
profile. Because each check carries its own evidence digest, a stale digest
fails only that check at verify time; it never invalidates the signature or the
other checks. The signature attests the claim as made; the verifier computes
current truth per check.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from .digest import canonical_bytes
from .dsse import PAYLOAD_TYPE, Envelope
from .json_utils import loads_unique_json
from .model import NotSigned, Predicate, Subject, VCRError, check_ran_at, plain_text
from .profile import validate_n1_profile
from .sign.base import Signer, SigningTier
from .statement import parse_statement, statement_bytes
from .store import CheckResult, SealStore, effective_entry, results_in


def assemble(store: SealStore, subject: Subject) -> Predicate:
    """Collect every stored check for a subject into one predicate.

    Kind and media type must be the stored ones: they select the rules that apply, so a
    skill bundle sealed as a plain artifact would escape the agent-tooling profile. The
    name is only a label and may differ.
    """
    # One read for everything: between two, the store could change and skip the check below.
    find = getattr(store, "results_for_subject", None)
    if find is not None and _age(store, "results_for_subject") <= min(
        _age(store, "read_for_subject"), _age(store, "read")
    ):
        found = find(subject.digest)
    else:  # an inherited one knows nothing of what a newer method lowers or refuses
        found = _from_two_reads(store, subject.digest)
    results = _checked(found, subject.digest)
    if not results:
        raise VCRError(f"no stored check-results for subject digest {subject.digest[:12]}...")
    stored = sorted({_kind_and_type(result.subject) for result in results})
    if len(stored) > 1:
        raise VCRError(
            f"the store holds checks for this file under more than one kind or media type "
            f"({'; '.join(stored)}), and one seal carries one; put the checks to seal in a new store, "
            "all with the same kind and media type"
        )
    if stored != [_kind_and_type(subject)]:
        raise VCRError(
            f"the checks were stored for {stored[0]}, but the seal is asked for {_kind_and_type(subject)}"
        )
    return Predicate(subject=subject, checks=[result.entry for result in results])


def _checked(found: Any, digest: str) -> list[CheckResult]:
    """Read what any make of store handed over as if from a file. All must be about this digest."""
    try:
        texts = [canonical_bytes(result.to_jsonable()) for result in found]
        results = [CheckResult.from_jsonable(loads_unique_json(text)) for text in texts]
    except (AttributeError, TypeError, ValueError) as exc:
        raise VCRError(f"the store handed over something that is not a check result: {exc}") from exc
    for result in results:
        if result.subject.digest != digest:
            what = f"check {result.entry.check.id!r} for the digest {result.subject.digest}"
            raise VCRError(f"the store handed over {what}, but the seal is for {digest}")
    return results


def _age(store: SealStore, name: str) -> int:
    """How far back a method was defined: on the object itself, in its class, in an older one.
    Oldest of all is one that no class has, such as a method passed on by ``__getattr__``."""
    places = [getattr(store, "__dict__", {}), *(vars(cls) for cls in type(store).__mro__)]
    return next((age for age, names in enumerate(places) if name in names), len(places))


def _from_two_reads(store: SealStore, digest: str) -> list[CheckResult]:
    """For a store without a ``results_for_subject`` of its own: its choice of entries, which may also be
    to refuse, with the subjects from ``read``. Both must show the same checks."""
    for name in ("read_for_subject", "read"):
        method = getattr(store, name, None)  # SealStore itself has only empty ones to inherit
        if method is None or getattr(method, "__func__", None) is getattr(SealStore, name):
            raise VCRError(
                f"the store has no `{name}` of its own; sealing needs `read_for_subject` and `read`"
            )
    own = list(store.read_for_subject(digest))
    results = results_in(store.read(), digest)
    same = len(own) == len(results)
    for entry, result in zip(own, results, strict=False):
        claimed = replace(result.entry.provenance, authority=entry.provenance.authority)
        same = same and entry == replace(result.entry, provenance=claimed)
    if not same:
        raise VCRError("the store gives other checks to seal than it holds, or it changed meanwhile")
    # The lower trust of the two counts.
    return [
        CheckResult(result.subject, effective_entry(result.entry, entry.provenance.authority))
        for entry, result in zip(own, results, strict=True)
    ]


def _kind_and_type(subject: Subject) -> str:
    media_type = (
        "no media type" if subject.media_type is None else f"media type {plain_text(subject.media_type)!r}"
    )
    return f"kind {plain_text(subject.kind)!r} with {media_type}"


@dataclass(frozen=True)
class Seal:
    """A signed seal, in one of two on-disk forms."""

    tier: SigningTier
    statement: dict[str, Any]
    envelope: Envelope | None = None  # T0/T1 -> .intoto.jsonl
    bundle_json: str | None = None  # T2 -> .sigstore.json

    def to_intoto_jsonl(self) -> str:
        if self.envelope is None:
            raise VCRError("this seal has no DSSE envelope (T2 seals are Sigstore bundles)")
        import json

        return json.dumps(self.envelope.to_jsonable(), sort_keys=True, separators=(",", ":"))


def sign_local(predicate: Predicate, signer: Signer, *, public: bool = False) -> Seal:
    """Sign with a local (T1) or unsigned-marker signer. Not valid for public N1."""
    payload, statement = _prepared(predicate, public=public)
    if public and signer.tier != SigningTier.T2:
        raise VCRError(
            f"public N1 seals must be T2 keyless; refusing to sign public seal at tier {signer.tier!s}"
        )
    envelope = Envelope(
        payload=payload,
        payload_type=PAYLOAD_TYPE,
        signatures=[signer.sign(_pae(payload))],
    )
    return Seal(tier=signer.tier, statement=statement, envelope=envelope)


def sign_keyless(predicate: Predicate, *, identity_token: str | None = None) -> Seal:
    """Sign a public seal with T2 Sigstore keyless. Requires the keyless extra."""
    from .sign.keyless import sign_statement_keyless

    try:
        payload, statement = _prepared(predicate, public=True)
    except VCRError as exc:
        raise NotSigned(str(exc)) from exc
    bundle_json = sign_statement_keyless(payload, identity_token=identity_token)
    return Seal(tier=SigningTier.T2, statement=statement, bundle_json=bundle_json)


def _prepared(predicate: Predicate, *, public: bool) -> tuple[bytes, dict[str, Any]]:
    """The bytes to sign and the Statement they hold. The predicate is written out once, and all
    rules look at what these bytes say, so what is checked, signed and returned is the same.

    Raises VCRError when the verifier would refuse to read them or a rule for sealing is broken.
    """
    from .profile_agent_tooling import is_agent_tooling_subject, validate_agent_tooling_profile

    payload = statement_bytes(predicate)
    statement: dict[str, Any] = loads_unique_json(payload)
    written = parse_statement(statement)
    validate_n1_profile(written, public=public)
    if is_agent_tooling_subject(written.subject.kind, written.subject.media_type):
        validate_agent_tooling_profile(written, public=public)
    for entry in written.checks:
        check_ran_at(entry)
    return payload, statement


def _pae(payload: bytes) -> bytes:
    from .dsse import pae

    return pae(PAYLOAD_TYPE, payload)
