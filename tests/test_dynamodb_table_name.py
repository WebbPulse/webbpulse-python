"""Tests for `webbpulse.dynamodb.table_name` and the prefix a `Repository` resolves."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from webbpulse.dynamodb import TABLE_PREFIX_ENV, Repository, table_name

if TYPE_CHECKING:
    import pytest

LOGGER: str = "webbpulse.dynamodb"


def _prefix_warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """The package's warnings about an already prefixed table name.

    Args:
        caplog: The pytest log capture.

    Returns:
        The matching warning records.
    """
    return [
        record
        for record in caplog.records
        if record.name == LOGGER and record.levelno == logging.WARNING and "already starts with" in record.getMessage()
    ]


def test_logical_name_takes_prefix_without_warning(caplog: pytest.LogCaptureFixture) -> None:
    """A plain logical name is prefixed and nothing is logged."""
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert table_name("directory", "acme-staging") == "acme-staging-directory"
    assert _prefix_warnings(caplog) == []


def test_empty_prefix_leaves_physical_name_without_warning(caplog: pytest.LogCaptureFixture) -> None:
    """An explicit empty prefix passes a physical name through untouched."""
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert table_name("acme-staging-directory", "") == "acme-staging-directory"
    assert _prefix_warnings(caplog) == []


def test_already_prefixed_name_still_resolves_and_warns(caplog: pytest.LogCaptureFixture) -> None:
    """A name that starts with the prefix keeps the `<prefix>-<logical>` rule and warns."""
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert table_name("acme-staging-flags", "acme-staging") == "acme-staging-acme-staging-flags"
    warnings = _prefix_warnings(caplog)
    assert len(warnings) == 1
    assert "acme-staging-acme-staging-flags" in warnings[0].getMessage()
    assert 'prefix=""' in warnings[0].getMessage()


def test_already_prefixed_name_warns_once_per_pair(caplog: pytest.LogCaptureFixture) -> None:
    """Resolving the same doubled name repeatedly logs one warning, not one per call."""
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        for _ in range(3):
            table_name("once-staging-keys", "once-staging")
    assert len(_prefix_warnings(caplog)) == 1


def test_name_sharing_only_the_prefix_text_does_not_warn(caplog: pytest.LogCaptureFixture) -> None:
    """A logical name that begins with the prefix text but not `<prefix>-` is not flagged."""
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert table_name("acmeflags", "acme") == "acme-acmeflags"
    assert _prefix_warnings(caplog) == []


def test_repository_with_physical_name_under_env_prefix_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A `Repository` given a physical name while `DYNAMODB_TABLE_PREFIX` is set warns."""
    monkeypatch.setenv(TABLE_PREFIX_ENV, "repo-staging")
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        repository = Repository("repo-staging-directory")
    assert repository.table_name == "repo-staging-repo-staging-directory"
    assert len(_prefix_warnings(caplog)) == 1
