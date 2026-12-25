"""README.md is also the project page on PyPI, where a relative link leads nowhere."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = "https://github.com/saagpatel/checkseal/blob/main/"


def test_readme_links_are_complete_and_lead_to_files_that_exist():
    targets = re.findall(r"\]\(([^)\s]+)\)", (ROOT / "README.md").read_text(encoding="utf-8"))
    assert targets
    for target in targets:
        assert target.startswith("https://"), target
        if target.startswith(MAIN):
            assert (ROOT / target.removeprefix(MAIN)).is_file(), target
