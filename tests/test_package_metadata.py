"""The published package metadata names the business, never an individual."""

import tomllib
from pathlib import Path

import pytest

PYPROJECT: Path = Path(__file__).resolve().parents[1] / "pyproject.toml"


@pytest.mark.parametrize("personal", ["tyler", "tyler@"])
def test_authors_name_no_individual(personal: str) -> None:
    """No author name or email carries a personal name or address."""
    authors: list[dict[str, str]] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["authors"]
    values = [value.lower() for author in authors for value in author.values()]
    assert values
    assert not [value for value in values if personal in value]


def test_author_is_webbpulse() -> None:
    """WebbPulse and its support address are the only listed author."""
    authors: list[dict[str, str]] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["authors"]
    assert authors == [{"name": "WebbPulse", "email": "support@webbpulse.com"}]
