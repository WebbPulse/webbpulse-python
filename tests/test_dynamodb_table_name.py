"""Tests for `webbpulse.dynamodb.table_name` and the prefix a `Repository` resolves."""

from __future__ import annotations

import warnings

import pytest

from webbpulse.dynamodb import TABLE_PREFIX_ENV, PrefixedTableNameWarning, Repository, table_name


def test_logical_name_takes_prefix_without_warning() -> None:
    """A plain logical name is prefixed and nothing is warned."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", PrefixedTableNameWarning)
        assert table_name("directory", "acme-staging") == "acme-staging-directory"


def test_empty_prefix_leaves_physical_name_without_warning() -> None:
    """An explicit empty prefix passes a physical name through untouched."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", PrefixedTableNameWarning)
        assert table_name("acme-staging-directory", "") == "acme-staging-directory"


def test_already_prefixed_name_still_resolves_and_warns() -> None:
    """A name that starts with the prefix keeps the `<prefix>-<logical>` rule and warns."""
    with pytest.warns(PrefixedTableNameWarning) as record:
        assert table_name("acme-staging-flags", "acme-staging") == "acme-staging-acme-staging-flags"
    assert len(record) == 1
    message = str(record[0].message)
    assert "'acme-staging-acme-staging-flags'" in message
    assert 'prefix=""' in message


def test_already_prefixed_name_warns_once_per_pair() -> None:
    """Resolving the same doubled name repeatedly warns once, not once per call."""
    with pytest.warns(PrefixedTableNameWarning) as record:
        for _ in range(3):
            table_name("once-staging-keys", "once-staging")
    assert len(record) == 1


def test_name_sharing_only_the_prefix_text_does_not_warn() -> None:
    """A logical name that begins with the prefix text but not `<prefix>-` is not flagged."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", PrefixedTableNameWarning)
        assert table_name("acmeflags", "acme") == "acme-acmeflags"


def test_repository_with_physical_name_under_env_prefix_warns(monkeypatch: pytest.MonkeyPatch) -> None:
    """A `Repository` given a physical name while `DYNAMODB_TABLE_PREFIX` is set warns."""
    monkeypatch.setenv(TABLE_PREFIX_ENV, "repo-staging")
    with pytest.warns(PrefixedTableNameWarning):
        repository = Repository("repo-staging-directory")
    assert repository.table_name == "repo-staging-repo-staging-directory"
