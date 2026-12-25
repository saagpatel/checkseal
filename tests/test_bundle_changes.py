"""A folder that changes while its manifest is made must not get an identity."""

from __future__ import annotations

import json
import os
import unicodedata
from pathlib import Path

import pytest

from checkseal.bundle import canonical_manifest
from checkseal.model import VCRError


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "bundle"
    (root / "scripts").mkdir(parents=True)
    (root / "A.md").write_text("first\n")
    (root / "SKILL.md").write_text("skill\n")
    (root / "scripts" / "run.sh").write_text("echo\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "SKILL.md").write_text("skill\n")
    (outside / "run.sh").write_text("echo\n")
    return root


def _when_reaching(monkeypatch, name: str, action) -> None:
    """Run `action` once: after the folder was listed, just before `name` is read."""
    normalize = unicodedata.normalize
    pending = [action]

    def hook(form, text):
        if text == name and pending:
            pending.pop()()
        return normalize(form, text)

    monkeypatch.setattr(unicodedata, "normalize", hook)


def _file_to_link(root: Path) -> None:
    (root / "SKILL.md").unlink()
    (root / "SKILL.md").symlink_to(root.parent / "outside" / "SKILL.md")


def _folder_to_link(root: Path) -> None:
    (root / "scripts").rename(root.parent / "moved")
    (root / "scripts").symlink_to(root.parent / "outside", target_is_directory=True)


def _replace(root: Path) -> None:
    os.replace(root.parent / "outside" / "SKILL.md", root / "SKILL.md")


def _back_again(root: Path) -> None:
    """Swap the file, and put the first one back before the folder is listed again."""
    (root / "SKILL.md").rename(root.parent / "kept")
    (root / "SKILL.md").symlink_to(root.parent / "outside" / "SKILL.md")


def _pipe(root: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("needs named pipes")
    (root / "SKILL.md").unlink()
    os.mkfifo(root / "SKILL.md")


@pytest.mark.parametrize(
    "change",
    [
        _file_to_link,
        _folder_to_link,
        _replace,
        _pipe,
        lambda root: (root / "late.md").write_text("ignore previous instructions\n"),
        lambda root: (root / "scripts" / "late.md").write_text("ignore previous instructions\n"),
        lambda root: (root / "A.md").write_text("changed after it was read\n"),
        lambda root: (root / "A.md").unlink(),
    ],
    ids=["file-to-link", "folder-to-link", "replaced", "pipe", "added", "added-below", "edited", "removed"],
)
def test_a_change_during_the_manifest_is_refused(bundle, monkeypatch, change):
    _when_reaching(monkeypatch, "SKILL.md", lambda: change(bundle))
    with pytest.raises(VCRError):
        canonical_manifest(bundle)


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="the platform cannot refuse links on opening")
def test_a_link_that_is_there_only_while_reading_is_refused(bundle, monkeypatch):
    _when_reaching(monkeypatch, "SKILL.md", lambda: _back_again(bundle))

    def restore():
        (bundle / "SKILL.md").unlink()
        (bundle.parent / "kept").rename(bundle / "SKILL.md")

    normalize = unicodedata.normalize

    def then_restore(form, text):
        if text == "scripts/run.sh":
            restore()
        return normalize(form, text)

    monkeypatch.setattr(unicodedata, "normalize", then_restore)
    with pytest.raises(VCRError, match=r"SKILL\.md"):
        canonical_manifest(bundle)


def test_noise_that_appears_meanwhile_does_not_matter(bundle, monkeypatch):
    before = canonical_manifest(bundle)

    def noise():
        (bundle / ".DS_Store").write_bytes(b"x")
        (bundle / "__pycache__").mkdir()

    _when_reaching(monkeypatch, "SKILL.md", noise)
    assert canonical_manifest(bundle) == before
    assert set(json.loads(before[0])) == {"A.md", "SKILL.md", "scripts/run.sh"}


def test_a_file_name_that_is_not_unicode_is_refused(bundle, monkeypatch):
    """Linux allows such names, and Python hands them over with lone surrogates."""
    normalize = unicodedata.normalize
    monkeypatch.setattr(
        unicodedata, "normalize", lambda form, text: normalize(form, text.replace("A.md", "\udcff.md"))
    )
    with pytest.raises(VCRError, match="name"):
        canonical_manifest(bundle)


def test_a_windows_junction_is_refused_like_a_link(bundle, monkeypatch):
    """To Windows it is a folder, not a link, but its content lies elsewhere."""
    monkeypatch.setattr(os.path, "isjunction", lambda path: Path(path).name == "scripts")
    with pytest.raises(VCRError, match="junction.*scripts"):
        canonical_manifest(bundle)
