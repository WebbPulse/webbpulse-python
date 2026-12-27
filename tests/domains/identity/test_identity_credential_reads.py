"""Tests for how the credential store reads the row a login checks."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from webbpulse.dynamodb import Repository
from webbpulse.identity.storage import CredentialRecord, DynamoCredentialStore


class LaggingRepository:
    """A repository whose eventually consistent reads have not seen the latest write."""

    def __init__(self) -> None:
        """Start with an empty table and an empty lagging replica."""
        self.leader: dict[tuple[str, str], dict[str, Any]] = {}
        self.replica: dict[tuple[str, str], dict[str, Any]] = {}

    def put(self, item: Mapping[str, Any]) -> None:
        """Write to the leader, leaving the replica one write behind."""
        self.replica = dict(self.leader)
        self.leader[(item["user_id"], item["credential_type"])] = dict(item)

    def get(self, key: Mapping[str, str], *, consistent: bool = False) -> dict[str, Any] | None:
        """Read the leader when asked to be consistent, and the replica otherwise."""
        rows = self.leader if consistent else self.replica
        return rows.get((key["user_id"], key["credential_type"]))


def credential(secret: str) -> CredentialRecord:
    """A password credential holding `secret`."""
    return CredentialRecord(user_id="u1", credential_type="password", secret=secret)


def test_a_credential_is_found_straight_after_it_is_written() -> None:
    """A login right after registration sees the new credential."""
    store = DynamoCredentialStore(cast("Repository", LaggingRepository()))
    store.put(credential("hash-1"))
    found = store.get("u1", "password")
    assert found is not None
    assert found.secret == "hash-1"


def test_a_changed_credential_replaces_the_old_one_at_once() -> None:
    """A login right after a password change is not checked against the old hash."""
    store = DynamoCredentialStore(cast("Repository", LaggingRepository()))
    store.put(credential("hash-1"))
    store.put(credential("hash-2"))
    found = store.get("u1", "password")
    assert found is not None
    assert found.secret == "hash-2"
