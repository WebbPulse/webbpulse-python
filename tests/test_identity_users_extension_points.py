"""The extension points a product adopting the shared users types overrides.

`allow_unverified` on `DynamoUsersHooks` and `sparse_attributes` on
`DynamoUsersRepository`. Each one leaves the default behaviour untouched, which these tests
hold alongside the overridden behaviour.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar

import pytest
from pydantic import Field

from webbpulse.identity import (
    ACCOUNT_DISABLED,
    EMAIL_NOT_VERIFIED,
    AuthenticationRefused,
    DynamoUsersHooks,
    DynamoUsersRepository,
    User,
)

MARKED_AT = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)


class LifecycleUser(User):
    """A product user row with optional fields whose absence is meaningful."""

    purge_after: datetime | None = None
    workspace_ids: list[str] = Field(default_factory=list)
    nickname: str | None = None


class SparseUsers(DynamoUsersRepository[LifecycleUser]):
    """A product repository leaving its lifecycle fields off the row while they are empty."""

    sparse_attributes: ClassVar[frozenset[str]] = frozenset({"purge_after", "workspace_ids"})


class UnverifiedSessionHooks(DynamoUsersHooks[User]):
    """A product's hooks that issue sessions to an unconfirmed address."""

    allow_unverified: ClassVar[bool] = True


@pytest.fixture
def plain(identity_tables: Any) -> DynamoUsersRepository[LifecycleUser]:
    """The repository with no sparse attributes, against the moto-backed `users` table."""
    del identity_tables
    return DynamoUsersRepository(prefix="", model=LifecycleUser)


@pytest.fixture
def sparse(identity_tables: Any) -> SparseUsers:
    """The sparse subclass, against the moto-backed `users` table."""
    del identity_tables
    return SparseUsers(prefix="", model=LifecycleUser)


def _stored(repository: DynamoUsersRepository[LifecycleUser], user_id: str = "user-1") -> dict[str, Any]:
    """The raw item stored under `user_id`, failing the test when it is missing."""
    item = repository.repository.get({"id": user_id})
    assert item is not None
    return dict(item)


def test_unverified_accounts_are_refused_by_default(identity_tables: Any) -> None:
    """The default stays verified-only, so an adopter that sets nothing changes nothing."""
    del identity_tables
    assert DynamoUsersHooks.allow_unverified is False
    with pytest.raises(AuthenticationRefused) as refused:
        DynamoUsersHooks(prefix="").may_authenticate({"email_verified": False})
    assert refused.value.error_code == EMAIL_NOT_VERIFIED


def test_allow_unverified_permits_an_unconfirmed_address(identity_tables: Any) -> None:
    """A product issuing unverified sessions lets the unconfirmed address through."""
    del identity_tables
    UnverifiedSessionHooks(prefix="").may_authenticate({"disabled": False, "email_verified": False})


def test_allow_unverified_still_refuses_a_disabled_account(identity_tables: Any) -> None:
    """Allowing unverified addresses drops one refusal only, never the disabled one."""
    del identity_tables
    with pytest.raises(AuthenticationRefused) as refused:
        UnverifiedSessionHooks(prefix="").may_authenticate({"disabled": True, "email_verified": False})
    assert refused.value.error_code == ACCOUNT_DISABLED


def test_every_field_is_written_by_default(plain: DynamoUsersRepository[LifecycleUser]) -> None:
    """With no sparse attributes, an empty optional field is stored as it always was."""
    plain.create(LifecycleUser(id="user-1", email="a@example.com"))
    item = _stored(plain)
    assert "purge_after" in item
    assert item["purge_after"] is None
    assert item["workspace_ids"] == []


def test_empty_sparse_attributes_are_left_off_the_row(sparse: SparseUsers) -> None:
    """A `None` or empty sparse field is absent, so `attribute_exists` reads it as unset."""
    sparse.create(LifecycleUser(id="user-1", email="a@example.com"))
    item = _stored(sparse)
    assert "purge_after" not in item
    assert "workspace_ids" not in item
    assert "nickname" in item
    assert item["email_lower"] == "a@example.com"


def test_filled_sparse_attributes_are_written(sparse: SparseUsers) -> None:
    """Sparse means only empty values are left off; a value is stored as usual."""
    sparse.create(
        LifecycleUser(id="user-1", email="a@example.com", purge_after=MARKED_AT, workspace_ids=["w-1"]),
    )
    item = _stored(sparse)
    assert item["workspace_ids"] == ["w-1"]
    stored = sparse.get("user-1")
    assert stored is not None
    assert stored.purge_after == MARKED_AT


def test_an_absent_sparse_attribute_reads_back_as_its_default(sparse: SparseUsers) -> None:
    """Leaving a field off the row loses nothing: the model's default comes back."""
    sparse.create(LifecycleUser(id="user-1", email="a@example.com"))
    stored = sparse.get("user-1")
    assert stored is not None
    assert stored.purge_after is None
    assert stored.workspace_ids == []


def test_updating_a_sparse_attribute_to_empty_removes_it(sparse: SparseUsers) -> None:
    """An update clearing a sparse field removes it rather than storing a null."""
    sparse.create(LifecycleUser(id="user-1", email="a@example.com", purge_after=MARKED_AT, workspace_ids=["w-1"]))
    updated = sparse.update("user-1", purge_after=None, workspace_ids=[])
    item = _stored(sparse)
    assert "purge_after" not in item
    assert "workspace_ids" not in item
    assert updated.purge_after is None


def test_an_update_can_set_and_remove_together(sparse: SparseUsers) -> None:
    """One update both sets ordinary attributes and removes cleared sparse ones."""
    sparse.create(LifecycleUser(id="user-1", email="a@example.com", purge_after=MARKED_AT))
    updated = sparse.update("user-1", purge_after=None, display_name="Renamed", nickname=None)
    item = _stored(sparse)
    assert "purge_after" not in item
    assert item["display_name"] == "Renamed"
    assert "nickname" in item
    assert item["nickname"] is None
    assert updated.display_name == "Renamed"


def test_updating_a_sparse_attribute_to_a_value_sets_it(sparse: SparseUsers) -> None:
    """Only an empty value is removed; a real one is set as any other attribute is."""
    sparse.create(LifecycleUser(id="user-1", email="a@example.com"))
    sparse.update("user-1", workspace_ids=["w-2"])
    assert _stored(sparse)["workspace_ids"] == ["w-2"]


def test_updating_to_none_stores_a_null_by_default(plain: DynamoUsersRepository[LifecycleUser]) -> None:
    """With no sparse attributes, an update writes `None` as it always did."""
    plain.create(LifecycleUser(id="user-1", email="a@example.com", purge_after=MARKED_AT))
    plain.update("user-1", purge_after=None)
    item = _stored(plain)
    assert "purge_after" in item
    assert item["purge_after"] is None
