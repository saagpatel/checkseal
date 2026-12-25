"""README.md is also the project page on PyPI, where a relative link leads nowhere."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAIN = "https://github.com/saagpatel/checkseal/blob/main/"


def test_readme_links_are_complete_and_lead_to_files_that_exist():
    targets = re.findall(r"\]\(([^)\s]+)\)", (ROOT / "README.md").read_text(encoding="utf-8"))
    assert targets
    for target in targets:
        assert target.startswith("https://"), target
        if target.startswith(MAIN):
            assert (ROOT / target.removeprefix(MAIN)).is_file(), target


@pytest.mark.skipif(shutil.which("sh") is None, reason="the documented commands need a shell")
@pytest.mark.parametrize(("body", "code"), [(b"some text\n", 0), (b"\xff\xfe", 1)])
def test_the_quickstart_works_as_written(tmp_path, body, code):
    quickstart = (ROOT / "README.md").read_text(encoding="utf-8").split("## Quickstart")[1].split("\n## ")[0]
    (example,) = re.findall(r"```python\n(.*?)```", quickstart, flags=re.DOTALL)
    (commands,) = re.findall(r"```bash\n(.*?)```", quickstart, flags=re.DOTALL)
    (tmp_path / "artifact").write_bytes(body)
    (tmp_path / "make_checks.py").write_text(example, encoding="utf-8")
    path = os.pathsep.join([str(Path(sys.executable).parent), os.environ["PATH"]])
    script = "set -e\n" + commands.replace("checkseal ", "python -m checkseal ")
    done = subprocess.run(
        ["sh", "-c", script],
        cwd=tmp_path,
        env={**os.environ, "PATH": path},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == code, done.stdout + done.stderr
    assert f"VERDICT: {'FAIL' if code else 'PASS'}" in done.stdout
    assert "authentic: yes" in done.stdout
