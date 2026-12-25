"""`--max-age` may only use a log time that the log signed.

A made-up seal goes through sigstore's real `verify_dsse` offline: own certificate
authority, own log key, a real inclusion proof, checkpoint and signed promise. Replaced
are only the parts that need a live service: the certificate-transparency check and the
separate timestamp, which counts as valid at the time of signing.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("sigstore")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from checkseal.digest import sha256_hex
from checkseal.dsse import PAYLOAD_TYPE, pae
from checkseal.model import Enforced, Predicate, Subject
from checkseal.sign.keyless import KeylessVerificationError
from checkseal.statement import statement_bytes
from checkseal.verify import VerificationReport, verify_keyless_seal
from conftest import make_entry

SIGNED_AT = 1_700_000_000
NOW = SIGNED_AT + 400 * 86_400
DAY = 86_400
WHO = "someone@example.test"
ISSUER = "https://issuer.example.test"
ARTIFACT = b"sealed bytes"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _sign(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def _der(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _certificates(leaf_key: ec.EllipticCurvePrivateKey) -> tuple[x509.Certificate, x509.Certificate]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test authority")])
    start = datetime.datetime.fromtimestamp(SIGNED_AT - 60, tz=datetime.UTC)

    def usage(ca: bool) -> x509.KeyUsage:
        return x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False)

    ca_id = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(start - datetime.timedelta(days=1))
        .not_valid_after(start + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage(ca=True), critical=True)
        .add_extension(ca_id, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    issuer_oid = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(2)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(minutes=10))
        .add_extension(usage(ca=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(WHO)]), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_id), critical=False)
        .add_extension(x509.UnrecognizedExtension(issuer_oid, ISSUER.encode()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return ca, leaf


def _seal(leaf_key: ec.EllipticCurvePrivateKey, leaf: x509.Certificate, log_key: ec.EllipticCurvePrivateKey):
    subject = Subject(kind="artifact", digest=sha256_hex(ARTIFACT), name="n")
    payload = statement_bytes(Predicate(subject=subject, checks=[make_entry(enforced=Enforced.ADVISORY)]))
    signature = _b64(_sign(leaf_key, pae(PAYLOAD_TYPE, payload)))
    pem = _b64(leaf.public_bytes(serialization.Encoding.PEM))
    body = json.dumps(
        {
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "envelopeHash": {"algorithm": "sha256", "value": "0" * 64},
                "payloadHash": {"algorithm": "sha256", "value": sha256_hex(payload)},
                "signatures": [{"signature": signature, "verifier": pem}],
            },
        }
    ).encode()
    log_id = hashlib.sha256(_der(log_key)).digest()
    # A log with one entry: its root is the entry's own leaf hash.
    root = hashlib.sha256(b"\x00" + body).digest()
    note = f"log.example.test\n1\n{_b64(root)}\n"
    checkpoint = f"{note}\n\u2014 log.example.test {_b64(log_id[:4] + _sign(log_key, note.encode()))}\n"
    promised = {"body": _b64(body), "integratedTime": SIGNED_AT, "logID": log_id.hex(), "logIndex": 0}
    promise = _sign(log_key, json.dumps(promised, sort_keys=True, separators=(",", ":")).encode())
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {"rawBytes": _b64(leaf.public_bytes(serialization.Encoding.DER))},
            "tlogEntries": [
                {
                    "logIndex": "0",
                    "logId": {"keyId": _b64(log_id)},
                    "kindVersion": {"kind": "dsse", "version": "0.0.1"},
                    "integratedTime": str(SIGNED_AT),
                    "inclusionPromise": {"signedEntryTimestamp": _b64(promise)},
                    "inclusionProof": {
                        "logIndex": "0",
                        "rootHash": _b64(root),
                        "treeSize": "1",
                        "hashes": [],
                        "checkpoint": {"envelope": checkpoint},
                    },
                    "canonicalizedBody": _b64(body),
                }
            ],
            "timestampVerificationData": {"rfc3161Timestamps": [{"signedTimestamp": _b64(b"replaced")}]},
        },
        "dsseEnvelope": {
            "payload": _b64(payload),
            "payloadType": PAYLOAD_TYPE,
            "signatures": [{"sig": signature}],
        },
    }


@pytest.fixture
def seal(monkeypatch) -> dict[str, Any]:
    from sigstore import models
    from sigstore._internal.timestamp import TimestampSource, TimestampVerificationResult
    from sigstore._internal.trust import Keyring
    from sigstore.verify import Verifier, verifier
    from sigstore_models.common.v1 import PublicKey, PublicKeyDetails

    leaf_key, log_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    ca, leaf = _certificates(leaf_key)
    log_keys = Keyring(
        [PublicKey(raw_bytes=_b64(_der(log_key)), key_details=PublicKeyDetails.PKIX_ECDSA_P256_SHA_256)]
    )
    root = SimpleNamespace(
        _inner=SimpleNamespace(tlogs=[SimpleNamespace(base_url="https://log.example.test")]),
        get_fulcio_certs=lambda: [ca],
        get_timestamp_authorities=lambda: [object()],
        ct_keyring=lambda _purpose: None,
        rekor_keyring=lambda _purpose: log_keys,
    )
    timestamp = TimestampVerificationResult(
        source=TimestampSource.TIMESTAMP_AUTHORITY,
        time=datetime.datetime.fromtimestamp(SIGNED_AT, tz=datetime.UTC),
    )
    monkeypatch.setattr(verifier, "verify_sct", lambda *_args: None)
    monkeypatch.setattr(models.TimestampVerificationData, "_verify", lambda _self: None)
    monkeypatch.setattr(Verifier, "_verify_timestamp_authority", lambda _self, _bundle: [timestamp])
    monkeypatch.setattr(Verifier, "production", lambda: Verifier(trusted_root=root))
    return _seal(leaf_key, leaf, log_key)


def _log_entry(bundle: dict[str, Any]) -> dict[str, Any]:
    return bundle["verificationMaterial"]["tlogEntries"][0]


def _verify(bundle: dict[str, Any], *, max_age: int | None, now: float = NOW) -> VerificationReport:
    return verify_keyless_seal(
        json.dumps(bundle),
        expected_identity=WHO,
        expected_issuer=ISSUER,
        subject_bytes=ARTIFACT,
        max_age_seconds=max_age,
        now=float(now),
    )


def test_a_signed_log_time_decides(seal):
    assert _verify(seal, max_age=None).ok
    assert _verify(seal, max_age=DAY, now=SIGNED_AT + 60).ok
    stale = _verify(seal, max_age=DAY)
    assert not stale.ok
    assert "STALE" in stale.freshness_reason


def test_a_log_time_ahead_of_this_clock_is_not_fresh(seal):
    # Clocks differ a little, so up to five minutes is fine.
    for ahead in (1, 300):
        report = _verify(seal, max_age=DAY, now=SIGNED_AT - ahead)
        assert report.ok, report.freshness_reason
        assert "signed 0s ago" in report.freshness_reason
    for ahead in (301, 400 * DAY):
        report = _verify(seal, max_age=DAY, now=SIGNED_AT - ahead)
        assert not report.freshness_ok
        assert not report.ok
        assert "check this computer's clock" in report.freshness_reason
        assert "\n" not in report.freshness_reason
        # Without the bound the clock plays no part.
        assert _verify(seal, max_age=None, now=SIGNED_AT - ahead).ok


def test_the_reported_seconds_never_look_as_if_they_were_within_the_bound(seal):
    ahead = _verify(seal, max_age=DAY, now=SIGNED_AT - 300.4)
    assert not ahead.ok
    assert "301s ahead" in ahead.freshness_reason
    stale = _verify(seal, max_age=DAY, now=SIGNED_AT + DAY + 0.4)
    assert not stale.ok
    assert f"signed {DAY + 1}s ago, exceeds {DAY}s" in stale.freshness_reason


def test_sigstore_refuses_a_time_the_log_did_not_sign(seal):
    _log_entry(seal)["integratedTime"] = str(NOW)
    for max_age in (None, DAY):
        with pytest.raises(KeylessVerificationError):
            _verify(seal, max_age=max_age)


@pytest.mark.parametrize("time", [SIGNED_AT, NOW - 60])
def test_a_time_without_the_logs_signature_is_never_used(seal, time):
    entry = _log_entry(seal)
    del entry["inclusionPromise"]
    entry["integratedTime"] = str(time)
    report = _verify(seal, max_age=DAY, now=NOW if time != SIGNED_AT else SIGNED_AT + 60)
    assert not report.freshness_ok
    assert not report.ok
    assert "not covered by the log's signature" in report.freshness_reason
    assert "\n" not in report.freshness_reason
    # Without the bound nothing changes: the seal itself is genuine.
    assert _verify(seal, max_age=None).ok


def test_the_time_is_read_the_way_sigstore_reads_it(seal):
    entry = _log_entry(seal)
    entry["integrated_time"] = entry.pop("integratedTime")
    assert _verify(seal, max_age=DAY, now=SIGNED_AT + 60).ok
    assert not _verify(seal, max_age=DAY).ok


def test_no_log_time_at_all_is_refused(seal):
    entry = _log_entry(seal)
    del entry["inclusionPromise"], entry["integratedTime"]
    report = _verify(seal, max_age=DAY)
    assert not report.ok
    assert "absent" in report.freshness_reason
    assert _verify(seal, max_age=None).ok
