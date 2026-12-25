"""Guard the sigstore API surface the T2 keyless path depends on.

The keyless seal is exercised only in CI (it needs an OIDC credential), so a
sigstore API rename slips past the unit suite and fails at a live seal run -
which is exactly how `_StatementBuilder` -> `StatementBuilder` (sigstore 3.x)
broke the first public-seal workflow. This test pins every sigstore symbol
`checkseal.sign.keyless` imports, plus the `Statement(bytes)` constructor it
relies on, so the next drift fails here instead. Skips cleanly without the
`keyless` extra installed.
"""

from __future__ import annotations

import json

import pytest

from checkseal.__main__ import main
from checkseal.model import VCRError
from checkseal.sign.keyless import sign_statement_keyless

pytest.importorskip("sigstore")


def test_sign_path_symbols_exist():
    # The exact imports at the top of sign_statement_keyless (sigstore 4.x).
    from sigstore.dsse import Statement  # noqa: F401
    from sigstore.oidc import IdentityToken, detect_credential  # noqa: F401
    from sigstore.sign import ClientTrustConfig, SigningContext

    # 4.x replaced SigningContext.production() with an explicit trust config;
    # pin the exact construction the keyless path uses so a further rename fails
    # here, not at a live seal run.
    assert hasattr(SigningContext, "from_trust_config")
    assert hasattr(ClientTrustConfig, "production")


def test_verify_path_symbols_exist():
    # The exact imports at the top of verify_bundle_keyless.
    from sigstore.models import Bundle  # noqa: F401
    from sigstore.verify import Verifier  # noqa: F401
    from sigstore.verify.policy import Identity  # noqa: F401


def test_statement_accepts_raw_intoto_bytes():
    # sign_statement_keyless hands sigstore a canonical in-toto Statement as raw
    # bytes; if that constructor contract changes, keyless signing breaks.
    from sigstore.dsse import Statement

    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "x", "digest": {"sha256": "a" * 64}}],
        "predicateType": "https://saagarpatel.dev/vcr/v0.2",
        "predicate": {"vcr_version": "0.2"},
    }
    raw = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert Statement(raw) is not None


def _verify_keyless(tmp_path, bundle: str) -> int:
    (tmp_path / "seal").write_text(bundle, encoding="utf-8")
    (tmp_path / "a").write_text("x", encoding="utf-8")
    command = ["verify-keyless", str(tmp_path / "seal"), "--subject", str(tmp_path / "a")]
    return main([*command, "--identity", "someone@example.test", "--issuer", "https://example.test"])


@pytest.fixture
def no_network(monkeypatch):
    from sigstore.verify import Verifier

    def refuse(*_args, **_kwargs):
        raise AssertionError("a malformed bundle must be refused before anything is fetched")

    monkeypatch.setattr(Verifier, "production", refuse)


@pytest.mark.parametrize("bundle", ["not json", "{}", "[]", "1", '{"mediaType": "x"}'])
def test_a_malformed_bundle_prints_one_line_and_exits_2(tmp_path, capsys, no_network, bundle):
    assert _verify_keyless(tmp_path, bundle) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.count("\n") == 1
    assert "InvalidBundle" in captured.err


@pytest.mark.parametrize(
    ("raised", "code"),
    [("VerificationError", 1), ("CertValidationError", 1), ("RootError", 2), ("TUFError", 2)],
)
def test_a_refused_seal_exits_1_and_an_undecided_one_exits_2(tmp_path, capsys, monkeypatch, raised, code):
    from sigstore import errors
    from sigstore.models import Bundle
    from sigstore.verify import Verifier

    class Stub:
        def verify_dsse(self, *_args):
            raise getattr(errors, raised)("signature\nis invalid")

    monkeypatch.setattr(Bundle, "from_json", lambda _raw: object())
    monkeypatch.setattr(Verifier, "production", Stub)
    assert _verify_keyless(tmp_path, "{}") == code
    captured = capsys.readouterr()
    assert f"{raised}: signature is invalid" in captured.out + captured.err
    assert "PASS" not in captured.out
    assert ("VERDICT: FAIL" in captured.out) is (code == 1)


def test_only_sigstores_own_errors_are_translated(tmp_path, monkeypatch):
    from sigstore.models import Bundle

    def bug(_raw):
        raise KeyError("a bug")

    monkeypatch.setattr(Bundle, "from_json", bug)
    with pytest.raises(KeyError):
        _verify_keyless(tmp_path, "{}")


def test_a_bad_identity_token_is_a_checkseal_error():
    with pytest.raises(VCRError, match="keyless signing failed .IdentityError"):
        sign_statement_keyless({}, identity_token="junk")


def test_a_keyless_seal_covers_the_same_bytes_as_a_local_one(monkeypatch):
    from contextlib import nullcontext
    from dataclasses import replace
    from types import SimpleNamespace

    from sigstore import sign

    from checkseal.model import Enforced, Predicate
    from checkseal.statement import build_statement, statement_bytes
    from conftest import make_entry, make_subject

    signed: list[bytes] = []

    def sign_dsse(statement):
        signed.append(statement._contents)  # noqa: SLF001
        return SimpleNamespace(to_json=lambda: "{}")

    context = SimpleNamespace(signer=lambda _token: nullcontext(SimpleNamespace(sign_dsse=sign_dsse)))
    monkeypatch.setattr(sign.ClientTrustConfig, "production", lambda: None)
    monkeypatch.setattr(sign.SigningContext, "from_trust_config", lambda _config: context)
    subject = replace(make_subject(), name="caf\u00e9 \U0001f600")
    predicate = Predicate(subject=subject, checks=[make_entry(enforced=Enforced.OBSERVED)])
    monkeypatch.setattr("sigstore.oidc.IdentityToken", _Token)
    sign_statement_keyless(build_statement(predicate), identity_token="junk")
    assert signed == [statement_bytes(predicate)]


class _Token:
    def __init__(self, raw: object) -> None:
        self.raw = raw
