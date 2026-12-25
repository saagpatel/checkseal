from __future__ import annotations

import base64
import os

import pytest

from checkseal.__main__ import main
from checkseal.sign.local import LocalKeySigner, load_private_signer, write_private_pem, write_public_pem
from checkseal.store import CheckResult, JsonlSealStore
from conftest import make_entry, make_subject


def test_private_key_is_created_mode_0600(tmp_path):
    path = tmp_path / "private.pem"
    write_private_pem(LocalKeySigner.generate(), str(path))
    assert os.stat(path).st_mode & 0o777 == 0o600


@pytest.mark.skipif(os.name != "posix", reason="file modes")
@pytest.mark.parametrize("umask", [0o000, 0o002, 0o022, 0o077, 0o277, 0o777])
def test_a_new_private_key_is_600_whatever_the_umask_is(tmp_path, umask):
    key = tmp_path / "k.pem"
    old = os.umask(umask)
    try:
        assert main(["keygen", "--out", str(key)]) == 0
    finally:
        os.umask(old)
    assert os.stat(key).st_mode & 0o7777 == 0o600
    assert load_private_signer(str(key))


def test_private_key_refuses_existing_file(tmp_path):
    path = tmp_path / "private.pem"
    path.write_text("keep")
    with pytest.raises(FileExistsError):
        write_private_pem(LocalKeySigner.generate(), str(path))
    assert path.read_text() == "keep"


def test_private_key_refuses_symlink(tmp_path):
    target = tmp_path / "target.pem"
    target.write_text("keep")
    link = tmp_path / "private.pem"
    link.symlink_to(target)
    with pytest.raises(FileExistsError):
        write_private_pem(LocalKeySigner.generate(), str(link))
    assert target.read_text() == "keep"


def test_private_key_is_written_where_fchmod_is_missing(tmp_path, monkeypatch):
    # Windows has no os.fchmod before Python 3.13.
    monkeypatch.delattr(os, "fchmod")
    path = tmp_path / "private.pem"
    signer = LocalKeySigner.generate()
    assert write_private_pem(signer, str(path)) is None
    assert load_private_signer(str(path)).keyid == signer.keyid
    if os.name == "posix":
        assert os.stat(path).st_mode & 0o777 == 0o600


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_private_key_is_never_readable_by_others_even_for_a_moment(tmp_path, monkeypatch):
    modes = []
    real_open = os.open

    def recording_open(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        modes.append(os.fstat(fd).st_mode & 0o777)
        return fd

    old = os.umask(0)
    try:
        monkeypatch.setattr(os, "open", recording_open)
        write_private_pem(LocalKeySigner.generate(), str(tmp_path / "private.pem"))
    finally:
        os.umask(old)
    assert modes == [0o600]


@pytest.mark.parametrize("call", ["fchmod", "fdopen"])
def test_a_failed_write_leaves_no_file_and_can_be_retried(tmp_path, monkeypatch, call):
    path = tmp_path / "private.pem"

    def fail(*_args, **_kwargs):
        raise OSError("no space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(os, call, fail)
        with pytest.raises(OSError, match="no space"):
            write_private_pem(LocalKeySigner.generate(), str(path))
    assert not path.exists()
    write_private_pem(LocalKeySigner.generate(), str(path))
    assert load_private_signer(str(path))


def test_keygen_leaves_no_private_key_when_the_public_one_fails(tmp_path):
    key, pub_dir = tmp_path / "k.pem", tmp_path / "keys"
    command = ["keygen", "--out", str(key), "--pub", str(pub_dir / "k.pub.pem")]
    assert main(command) == 2
    assert not key.exists()
    pub_dir.mkdir()
    assert main(command) == 0


def test_keygen_cleans_up_where_an_empty_file_has_no_number_yet(tmp_path, monkeypatch):
    # As on FAT and exFAT: the number of a file changes with its first bytes.
    real = os.fstat

    def fstat(fd):
        found = real(fd)
        return found if found.st_size else os.stat_result([found[0], found[1] + 1, *found[2:]])

    def fail(*_args):
        raise OSError("no space left on device")

    key = tmp_path / "k.pem"
    monkeypatch.setattr(os, "fstat", fstat)
    monkeypatch.setattr("checkseal.sign.local.write_public_pem", fail)
    assert main(["keygen", "--out", str(key), "--pub", str(tmp_path / "k.pub.pem")]) == 2
    assert not key.exists()


@pytest.mark.parametrize("numbers", [True, False])  # used again, or different at every look
def test_only_our_own_key_is_cleaned_up(tmp_path, monkeypatch, capsys, numbers):
    key = tmp_path / "k.pem"

    def fail(*_args):
        key.write_bytes(b"someone else's")
        monkeypatch.setattr(os.path, "samestat", lambda *_stats: numbers)
        raise OSError("no space left on device")

    monkeypatch.setattr("checkseal.sign.local.write_public_pem", fail)
    assert main(["keygen", "--out", str(key), "--pub", str(tmp_path / "p.pem")]) == 2
    assert key.read_bytes() == b"someone else's" and str(key) in capsys.readouterr().err


def test_keygen_refuses_one_path_for_both_keys(tmp_path):
    key = tmp_path / "k.pem"
    assert main(["keygen", "--out", str(key), "--pub", str(key)]) == 2
    assert not key.exists()


@pytest.mark.parametrize("private_exists", [True, False])
def test_keygen_never_overwrites_the_file_given_with_pub(tmp_path, private_exists):
    other = tmp_path / "other-private.pem"
    write_private_pem(LocalKeySigner.generate(), str(other))
    before = other.read_bytes()
    key = tmp_path / "k.pem"
    assert main(["keygen", "--out", str(key), "--pub", str(other)]) == 2
    assert other.read_bytes() == before
    assert not key.exists()  # looked before writing the first file
    with pytest.raises(FileExistsError):
        write_public_pem(LocalKeySigner.generate(), str(other))


def _pem(key, *, password=None):
    from cryptography.hazmat.primitives import serialization as s

    lock = s.BestAvailableEncryption(password) if password else s.NoEncryption()
    return key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, lock)


def test_an_unusable_key_file_prints_one_line_and_exits_2(tmp_path, capsys):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    artifact, seal = tmp_path / "a", tmp_path / "s"
    artifact.write_bytes(b"body")
    store = tmp_path / "t0.jsonl"
    JsonlSealStore(str(store)).append(CheckResult(make_subject(b"body"), make_entry()))
    # A well-formed public key of a type that cryptography does not know (algorithm 1.2.3.4).
    unknown = base64.b64encode(bytes.fromhex("300b300506032a030403020001")).decode()
    contents = {
        "encrypted": _pem(Ed25519PrivateKey.generate(), password=b"secret"),
        "unknown": f"-----BEGIN PUBLIC KEY-----\n{unknown}\n-----END PUBLIC KEY-----\n".encode(),
        "garbage": b"not a key",
    }
    for name, content in contents.items():
        path = tmp_path / name
        path.write_bytes(content)
        sign = ["seal", "--store", str(store), "--subject", str(artifact), "--name", "n", "--key", str(path)]
        for command in (
            [*sign, "--out", str(seal)],
            ["verify", "missing", "--subject", str(artifact), "--pubkey", str(path)],
        ):
            assert main(command) == 2, name
            error = capsys.readouterr().err
            assert error.count("\n") == 1 and "key" in error, error
    assert not seal.exists()
