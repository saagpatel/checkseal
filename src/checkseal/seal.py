"""The sealer: group T0 check-results into a predicate, validate, sign, emit.

Per-bundle signing (one signature over one subject's checks), per the frozen N1
profile. Because each check carries its own evidence digest, a stale digest
fails only that check at verify time; it never invalidates the signature or the
other checks. The signature attests the claim as made; the verifier computes
current truth per check.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .dsse import PAYLOAD_TYPE, Envelope
from .json_utils import loads_unique_json
from .model import Predicate, Subject, VCRError, check_ran_at
from .profile import validate_n1_profile
from .sign.base import Signer, SigningTier
from .statement import build_statement, parse_statement, statement_bytes
from .store import CheckResult, SealStore, results_in


def assemble(store: SealStore, subject: Subject) -> Predicate:
    """Collect every stored check for a subject into one predicate.

    Kind and media type must be the stored ones: they select the rules that apply, so a
    skill bundle sealed as a plain artifact would escape the agent-tooling profile. The
    name is only a label and may differ.
    """
    # One read for everything: between two, the store could change and skip the check below.
    find = getattr(store, "results_for_subject", None)
    results: list[CheckResult] = find(subject.digest) if find else results_in(store.read(), subject.digest)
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


def _kind_and_type(subject: Subject) -> str:
    media_type = "no media type" if subject.media_type is None else f"media type {subject.media_type!r}"
    return f"kind {subject.kind!r} with {media_type}"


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
    validate_n1_profile(predicate, public=public)
    from .profile_agent_tooling import is_agent_tooling_subject, validate_agent_tooling_profile

    if is_agent_tooling_subject(predicate.subject.kind, predicate.subject.media_type):
        validate_agent_tooling_profile(predicate, public=public)
    if public and signer.tier is not SigningTier.T2:
        raise VCRError(
            f"public N1 seals must be T2 keyless; refusing to sign public seal at tier {signer.tier.value}"
        )
    payload = _readable_statement(predicate)
    envelope = Envelope(
        payload=payload,
        payload_type=PAYLOAD_TYPE,
        signatures=[signer.sign(_pae(payload))],
    )
    return Seal(tier=signer.tier, statement=build_statement(predicate), envelope=envelope)


def sign_keyless(predicate: Predicate, *, identity_token: str | None = None) -> Seal:
    """Sign a public seal with T2 Sigstore keyless. Requires the keyless extra."""
    validate_n1_profile(predicate, public=True)
    from .profile_agent_tooling import is_agent_tooling_subject, validate_agent_tooling_profile

    if is_agent_tooling_subject(predicate.subject.kind, predicate.subject.media_type):
        validate_agent_tooling_profile(predicate, public=True)
    from .sign.keyless import sign_statement_keyless

    _readable_statement(predicate)
    statement = build_statement(predicate)
    bundle_json = sign_statement_keyless(statement, identity_token=identity_token)
    return Seal(tier=SigningTier.T2, statement=statement, bundle_json=bundle_json)


def _readable_statement(predicate: Predicate) -> bytes:
    """The Statement bytes to sign. Raises VCRError when the verifier would refuse to read them,
    or when a check does not say when it ran."""
    for entry in predicate.checks:
        check_ran_at(entry)
    payload = statement_bytes(predicate)
    parse_statement(loads_unique_json(payload))
    return payload


def _pae(payload: bytes) -> bytes:
    from .dsse import pae

    return pae(PAYLOAD_TYPE, payload)
