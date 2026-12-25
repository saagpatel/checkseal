from __future__ import annotations

import os

import pytest

from checkseal.__main__ import main
from checkseal.sign.local import LocalKeySigner, load_private_signer, write_private_pem


def test_private_key_is_created_mode_0600(tmp_path):
    path = tmp_path / "private.pem"
    write_private_pem(LocalKeySigner.generate(), str(path))
    assert os.stat(path).st_mode & 0o777 == 0o600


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
    write_private_pem(signer, str(path))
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


def test_keygen_refuses_one_path_for_both_keys(tmp_path):
    key = tmp_path / "k.pem"
    assert main(["keygen", "--out", str(key), "--pub", str(key)]) == 2
    assert not key.exists()
