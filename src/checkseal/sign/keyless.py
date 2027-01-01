"""T2 keyless signing: Sigstore (Fulcio short-lived cert + Rekor log).

This is the ONLY tier valid for a public N1 seal. It binds a signature to an
OIDC identity via a ~10-minute Fulcio certificate and records the signature in
the Rekor transparency log; the Rekor inclusion timestamp is what proves the
seal was signed while the cert was valid (a not-after bound). Rekor does NOT
prove not-before; that honest limit is documented in the Verifier Contract.

Requires the ``keyless`` extra (``sigstore``). Keyless signing needs an OIDC
credential and network, so it is exercised in CI, not on a dev box without an
ambient token. Implemented against sigstore-python; the pin lives in
pyproject.toml. Structurally parallel to HarnessBench's live tier: built and
reviewed, exercised only where its preconditions hold.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..digest import canonical_bytes
from ..json_utils import loads_unique_json
from ..model import NotSigned, VCRError
from .base import Identity, SigningTier

_SIGSTORE_HINT = "T2 keyless signing needs 'sigstore' (install checkseal[keyless])"


class KeylessVerificationError(VCRError):
    """Sigstore read the bundle and refused it: signature, certificate, identity or log entry."""


def _one_line(exc: Exception) -> str:
    # sigstore's own errors do not derive from ValueError, and some messages span many lines.
    return f"{type(exc).__name__}: {' '.join(str(exc).split())}"


def _import_sigstore() -> Any:
    try:
        import sigstore  # noqa: F401

        return sigstore
    except ModuleNotFoundError as exc:  # pragma: no cover - env without the extra
        raise VCRError(_SIGSTORE_HINT) from exc


def _require_text(what: str, value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise VCRError(f"the {what} must be a text that is not empty")


def sign_statement_keyless(statement: dict[str, Any] | bytes, *, identity_token: str | None = None) -> str:
    """Sign an in-toto Statement keyless and return a Sigstore bundle (JSON str).

    Bytes are signed as they are. Without a token, the one of the surrounding job is used.

    The bundle's enclosed DSSE payload is the in-toto Statement, so a T2 seal
    covers the same bytes a T1 ``.intoto.jsonl`` would. The bundle also carries
    the Fulcio cert and the Rekor inclusion proof as verification material.
    """
    try:
        if isinstance(identity_token, str):
            _require_text("identity token", identity_token)
        _import_sigstore()
    except VCRError as exc:
        raise NotSigned(str(exc)) from exc
    from sigstore.dsse import Statement
    from sigstore.errors import Error as SigstoreError
    from sigstore.oidc import IdentityToken, detect_credential
    from sigstore.sign import ClientTrustConfig, SigningContext  # type: ignore[attr-defined]

    try:
        raw_token = detect_credential() if identity_token is None else identity_token
        if raw_token is None:  # pragma: no cover - CI/OIDC only
            raise NotSigned("no ambient OIDC credential; pass identity_token or run in an OIDC context")
        token = raw_token if isinstance(raw_token, IdentityToken) else IdentityToken(raw_token)

        # sigstore 4.x: SigningContext.production() was removed in favour of an
        # explicit trust config; production() carries the current TUF root.
        ctx = SigningContext.from_trust_config(ClientTrustConfig.production())

        # sigstore signs the bytes it is given, so give it the ones a T1 seal would cover.
        stmt = Statement(statement if isinstance(statement, bytes) else canonical_bytes(statement))
        with ctx.signer(token) as signer:
            bundle = signer.sign_dsse(stmt)
    except SigstoreError as exc:
        raise VCRError(f"keyless signing failed ({_one_line(exc)})") from exc
    return bundle.to_json()


def as_sigstore_reads(bundle_json: str) -> str:
    """The bundle written out again from sigstore's own reading of it.

    Whatever is read from the bundle after verification must be what sigstore verified.
    """
    from sigstore.models import Bundle

    return Bundle.from_json(bundle_json).to_json()


def _refuse_repeated_fields(bundle_json: str) -> None:
    """A keyless seal is read as strictly as a local one, before sigstore reads it.

    sigstore keeps the last of two members with one name, and also takes a field in two spellings
    (``payloadType`` and ``payload_type``), so a reader of the file could see another seal than the
    one that was verified. Raises VCRError.
    """

    def check(value: Any) -> None:
        if isinstance(value, dict):
            names = {re.sub("_(.)", lambda m: m.group(1).upper(), name) for name in value}
            if len(names) != len(value):
                raise VCRError("duplicate JSON object member (one field in two spellings)")
            value = list(value.values())
        if isinstance(value, list):
            for item in value:
                check(item)

    try:
        check(loads_unique_json(bundle_json))
    except json.JSONDecodeError as exc:
        raise VCRError(f"InvalidBundle: not valid JSON ({exc})") from exc


def verify_bundle_keyless(
    bundle_json: str,
    *,
    expected_identity: str,
    expected_issuer: str,
) -> tuple[bytes, Identity]:
    """Verify a Sigstore bundle and return (statement_bytes, Identity).

    Confirms the signature, the Fulcio cert chains to the Sigstore trust root,
    the Rekor inclusion proof, and that the OIDC identity/issuer match policy.
    T2 is the only tier permitted to report ``attested_authority``.

    Raises KeylessVerificationError when sigstore refuses the seal, and a plain
    VCRError when it could not decide (malformed bundle, no trust root).
    """
    _require_text("identity", expected_identity)
    _require_text("issuer", expected_issuer)
    _refuse_repeated_fields(bundle_json)
    _import_sigstore()
    from sigstore.errors import Error as SigstoreError
    from sigstore.errors import VerificationError
    from sigstore.models import Bundle
    from sigstore.verify import Verifier
    from sigstore.verify.policy import Identity as IdentityPolicy

    try:
        bundle = Bundle.from_json(bundle_json)
        verifier = Verifier.production()
        policy = IdentityPolicy(identity=expected_identity, issuer=expected_issuer)
        payload_type, payload = verifier.verify_dsse(bundle, policy)
    except VerificationError as exc:
        raise KeylessVerificationError(f"Sigstore refused the seal ({_one_line(exc)})") from exc
    except SigstoreError as exc:
        raise VCRError(f"Sigstore could not check the seal ({_one_line(exc)})") from exc
    if payload_type != "application/vnd.in-toto+json":
        raise VCRError(f"unexpected DSSE payloadType from bundle: {payload_type!r}")
    identity = Identity(
        tier=SigningTier.T2,
        subject=expected_identity,
        issuer=expected_issuer,
        attested_authority=True,
    )
    return payload, identity
