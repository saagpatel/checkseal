import re
from pathlib import Path


def test_the_article_12_note_names_no_application_date():
    """Such dates change, so the note sends the reader to the current text."""
    note = (Path(__file__).parent.parent / "docs" / "article-12-mapping.md").read_text(encoding="utf-8")
    assert not re.search(r"\b20\d\d-\d\d-\d\d\b|in force", note)
    assert "check the current text" in note
