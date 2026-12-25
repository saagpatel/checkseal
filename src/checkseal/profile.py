"""The N1 profile contract: extra rules a CheckSeal must satisfy.

VCR is the base schema; the N1 profile tightens it for public seals of one's own
artifacts. These run producer-side before signing, so a seal cannot be minted
that over-claims. The verifier re-checks the tier-dependent ones (see verifier).
"""

from __future__ import annotations

from .model import (
    Authority,
    CheckEntry,
    Enforced,
    Grade,
    Predicate,
    Subject,
    SubjectKind,
    VCRError,
    check_ran_at,
)
from .trust import check_invariant_e1, check_reviewer_grade


def check_sealable(predicate: Predicate, *, public: bool) -> None:
    """Every rule for a seal over this subject. The sealer asks for all checks together, a store
    for each one before it is kept. Raises VCRError.
    """
    from .profile_agent_tooling import is_agent_tooling_subject, validate_agent_tooling_profile

    validate_n1_profile(predicate, public=public)
    if is_agent_tooling_subject(predicate.subject.kind, predicate.subject.media_type):
        validate_agent_tooling_profile(predicate, public=public)
    for entry in predicate.checks:
        check_ran_at(entry)


def check_config_is_subject(subject: Subject, entry: CheckEntry) -> None:
    """An enforced check on a harness config is about that very config. Raises VCRError.

    The proof is tied to ``config_ref``. If that were another config, the proof of one
    file would pass as the proof of any other.
    """
    if (
        subject.kind == SubjectKind.HARNESS_CONFIG
        and entry.verdict.enforced == Enforced.ENFORCED
        and entry.check.config_ref != subject.digest
    ):
        raise VCRError(
            f"check {entry.check.id!r} is enforced for a harness config, but its config_ref "
            f"({entry.check.config_ref}) is not the subject's digest ({subject.digest})"
        )


def validate_n1_profile(predicate: Predicate, *, public: bool) -> None:
    """Raise VCRError if the predicate violates the N1 profile.

    Rules:
      * E1 per check (enforced needs reproducible evidence).
      * evidence.grade in {A, B}; C only when the asserting authority is operator.
      * evidence of kind ``reviewer-id`` is always grade C.
      * an ``enforced`` check of a harness config names that config (config_ref == subject).
      * a public seal may not carry an ``enforced`` verdict without an
        ``enforced_proof`` pointer (do not publicly claim a gate you cannot point
        at). Advisory/observed need no proof.
      * at least one check; a single subject (guaranteed by the Predicate shape).
    """
    if not predicate.checks:
        raise VCRError("N1: a seal must carry at least one check")

    for entry in predicate.checks:
        cid = entry.check.id
        check_invariant_e1(entry)
        check_reviewer_grade(entry)
        check_config_is_subject(predicate.subject, entry)

        if entry.evidence.grade == Grade.C and entry.provenance.authority != Authority.OPERATOR:
            raise VCRError(
                f"N1: check {cid!r} has grade C evidence but authority "
                f"{str(entry.provenance.authority)!r}; grade C requires operator attestation"
            )

        if public and entry.verdict.enforced == Enforced.ENFORCED and entry.verdict.enforced_proof is None:
            raise VCRError(
                f"N1: public seal claims check {cid!r} is enforced but carries no "
                "enforced_proof. Emit it as advisory, or attach a HarnessBench proof."
            )
