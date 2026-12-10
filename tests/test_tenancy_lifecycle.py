"""Tests for `DynamoKekStore` and `webbpulse.tenancy.lifecycle` against moto DynamoDB and KMS."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import boto3
import pytest
from boto3.dynamodb.conditions import Key

from webbpulse.dynamodb import TRANSACTION_RETRY_ATTEMPTS, Repository, TransactionCanceled, create_tables
from webbpulse.tenancy.core import OrgId, OrgNotFound, OrgShredded, WrappedKek
from webbpulse.tenancy.crypto import PooledKeyProvider, TenantKeyring
from webbpulse.tenancy.lifecycle import ORG_DELETED_ACTION, delete_org, provision_org_key
from webbpulse.tenancy.sealed import EnvelopeOpenFailed
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    KEK_STORE_TABLE_NAME,
    DynamoKekStore,
    DynamoOrgDirectory,
    directory_table_spec,
    kek_store_table_spec,
    org_scoped_table_spec,
)

if TYPE_CHECKING:
    from collections.abc import Coroutine

    from mypy_boto3_kms import KMSClient

ORG = OrgId("01M9CSTD79807C31CYYGK897N9")
MEMBERS_TABLE = "org-members"
PRODUCT = "watchlamp"
CREATED = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def run[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run one coroutine to completion."""
    return asyncio.run(coroutine)


@dataclass
class AuditEvent:
    """One recorded audit event."""

    org_id: str
    actor: str
    action: str
    target: str
    detail: Mapping[str, str]


@dataclass
class RecordingAudit:
    """An `AuditSink` that keeps what it is given."""

    events: list[AuditEvent] = field(default_factory=list)

    async def emit(self, org_id: OrgId, *, actor: str, action: str, target: str, detail: Mapping[str, str]) -> None:
        """Record one event."""
        self.events.append(AuditEvent(org_id, actor, action, target, detail))


@dataclass
class World:
    """The directory, key store and keyring of one product, all on moto."""

    directory: DynamoOrgDirectory
    kek_repo: Repository
    store: DynamoKekStore
    kms: KMSClient
    keyring: TenantKeyring


@pytest.fixture
def world(dynamodb_resource: Any) -> World:
    """Every table created from its spec, and a keyring on a moto shared CMK."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE), kek_store_table_spec()],
        "",
        wait=False,
        allow_aws=True,
    )
    kms = boto3.client("kms", region_name="us-east-1")
    cmk = kms.create_key()["KeyMetadata"]["KeyId"]
    kek_repo = Repository(KEK_STORE_TABLE_NAME, prefix="")
    store = DynamoKekStore(kek_repo)
    provider = PooledKeyProvider(kms, store, product=PRODUCT, cmk_arn=cmk)
    directory = DynamoOrgDirectory(Repository(DIRECTORY_TABLE_NAME, prefix=""), Repository(MEMBERS_TABLE, prefix=""))
    return World(directory, kek_repo, store, kms, TenantKeyring(provider, product=PRODUCT, s3_cmk_arn=cmk))


def kek(version: int, wrapped: bytes = b"wrapped") -> WrappedKek:
    """A stored KEK for `ORG`."""
    return WrappedKek(org_id=ORG, version=version, wrapped=wrapped, cmk_arn="arn:cmk", created_at=CREATED)


def test_the_kek_store_keys_versions_under_the_org(world: World) -> None:
    """Items are `<org_id>#KEK` / zero-padded version, holding only the wrapped KEK."""
    assert run(world.store.put_new(kek(1, b"one")))
    assert run(world.store.put_new(kek(2, b"two")))
    items = list(world.kek_repo.iter_query(Key("pk").eq(f"{ORG}#KEK"), consistent=True))
    assert [item["sk"] for item in items] == ["0001", "0002"]
    assert set(items[0]) == {"pk", "sk", "wrapped", "cmk_arn", "created_at"}


def test_the_kek_store_reads_latest_and_by_version(world: World) -> None:
    """`get` returns the latest version, or the one asked for, as written."""
    assert run(world.store.get(ORG)) is None
    run(world.store.put_new(kek(1, b"one")))
    run(world.store.put_new(kek(2, b"two")))
    assert run(world.store.get(ORG)) == kek(2, b"two")
    assert run(world.store.get(ORG, 1)) == kek(1, b"one")
    assert run(world.store.get(ORG, 3)) is None


def test_the_kek_store_never_overwrites_a_version(world: World) -> None:
    """A second write of one version is refused and the first is kept."""
    assert run(world.store.put_new(kek(1, b"first")))
    assert not run(world.store.put_new(kek(1, b"second")))
    stored = run(world.store.get(ORG, 1))
    assert stored is not None
    assert stored.wrapped == b"first"


def test_the_kek_store_deletes_every_version(world: World) -> None:
    """`delete_all` removes each version and reports how many."""
    for version in (1, 2, 3):
        run(world.store.put_new(kek(version)))
    assert run(world.store.delete_all(ORG)) == 3
    assert run(world.store.get(ORG, 1)) is None
    assert run(world.store.delete_all(ORG)) == 0
    items = list(world.kek_repo.iter_query(Key("pk").eq(f"{ORG}#KEK"), consistent=True))
    assert [item["sk"] for item in items] == ["SHREDDED"]


def test_the_kek_store_never_writes_a_version_after_a_shred(world: World) -> None:
    """The shred tombstone refuses every later write and makes the latest read raise."""
    run(world.store.put_new(kek(1)))
    run(world.store.delete_all(ORG))
    for version in (1, 2):
        with pytest.raises(OrgShredded):
            run(world.store.put_new(kek(version)))
    with pytest.raises(OrgShredded):
        run(world.store.get(ORG))
    assert run(world.store.get(ORG, 1)) is None


def test_a_deleted_org_never_gets_a_kek_again(world: World) -> None:
    """After `delete_org`, sealing, ensuring and rotating are refused and no KEK item reappears."""
    org = run(world.directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner-1"))
    run(world.keyring.encrypt(org.org_id, b"token", purpose="vcs_token"))

    async def purge(org_id: OrgId) -> None:
        """Hard-delete nothing."""
        del org_id

    run(delete_org(org.org_id, directory=world.directory, keyring=world.keyring, purge=purge, audit=RecordingAudit()))
    with pytest.raises(OrgShredded):
        run(world.keyring.encrypt(org.org_id, b"after", purpose="vcs_token"))
    with pytest.raises(OrgShredded):
        run(world.keyring.ensure_org_key(org.org_id))
    with pytest.raises(OrgShredded):
        run(world.keyring.rotate_now(org.org_id))
    assert kek_items_gone(world, org.org_id)


def test_the_kek_store_refuses_out_of_range_versions(world: World) -> None:
    """Versions are 1 to 9999, so the padded sort key orders them."""
    with pytest.raises(ValueError, match="version"):
        run(world.store.get(ORG, 10000))


def test_provision_records_the_kek_version(world: World) -> None:
    """Provisioning at org creation writes KEK 1 and records it on the org."""
    org = run(world.directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner-1"))
    ref = run(provision_org_key(org.org_id, directory=world.directory, keyring=world.keyring))
    assert ref.version == 1
    stored = run(world.directory.get_org(org.org_id))
    assert stored is not None
    assert stored.kek_version == 1
    assert run(provision_org_key(org.org_id, directory=world.directory, keyring=world.keyring)) == ref


def test_delete_org_closes_shreds_marks_deleted_and_purges(world: World) -> None:
    """The sequence is deleting, shred, deleted, audit, then the hard delete."""
    org = run(world.directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner-1"))
    sealed = run(world.keyring.encrypt(org.org_id, b"token", purpose="vcs_token"))
    run(world.keyring.rotate_now(org.org_id))
    audit = RecordingAudit()
    seen: list[tuple[str, bool, str]] = []

    async def purge(org_id: OrgId) -> None:
        """Observe the org's state at hard-delete time."""
        org_now = await world.directory.get_org(org_id)
        seen.append((org_id, kek_items_gone(world, org_id), org_now.status if org_now else "absent"))

    receipt = run(
        delete_org(
            org.org_id, directory=world.directory, keyring=world.keyring, purge=purge, audit=audit, actor="owner-1"
        )
    )
    assert seen == [(org.org_id, True, "deleted")]
    assert receipt.versions_deleted == 2
    assert receipt.unrecoverable_by - receipt.shredded_at == timedelta(days=7)
    deleted = run(world.directory.get_org(org.org_id))
    assert deleted is not None
    assert deleted.status == "deleted"
    with pytest.raises(OrgShredded):
        run(world.store.get(org.org_id))
    with pytest.raises(EnvelopeOpenFailed):
        run(world.keyring.decrypt(org.org_id, sealed, purpose="vcs_token"))
    [event] = audit.events
    assert (event.org_id, event.actor, event.action, event.target) == (
        org.org_id,
        "owner-1",
        ORG_DELETED_ACTION,
        org.org_id,
    )
    assert event.detail["versions_deleted"] == "2"


def kek_items_gone(world: World, org_id: OrgId) -> bool:
    """Whether only the org's shred tombstone is left of its KEK when the purge runs."""
    items = list(world.kek_repo.iter_query(Key("pk").eq(f"{org_id}#KEK"), consistent=True))
    return [item["sk"] for item in items] == ["SHREDDED"]


def test_a_failed_purge_is_logged_not_raised(world: World, caplog: pytest.LogCaptureFixture) -> None:
    """The shred already made the data unreadable, so a failed hard delete only warns."""
    org = run(world.directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner-1"))
    run(world.keyring.ensure_org_key(org.org_id))

    async def purge(org_id: OrgId) -> None:
        """Fail as a throttled batch delete would."""
        msg = "secret-looking detail"
        raise RuntimeError(msg)

    caplog.set_level(logging.WARNING)
    receipt = run(
        delete_org(org.org_id, directory=world.directory, keyring=world.keyring, purge=purge, audit=RecordingAudit())
    )
    assert receipt.versions_deleted == 1
    assert "RuntimeError" in caplog.text
    assert "secret-looking detail" not in caplog.text


def test_deleting_a_deleted_org_is_refused(world: World) -> None:
    """`deleted` is terminal, so a second delete raises before anything is shredded."""
    org = run(world.directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner-1"))

    async def purge(org_id: OrgId) -> None:
        """Do nothing."""

    run(delete_org(org.org_id, directory=world.directory, keyring=world.keyring, purge=purge, audit=RecordingAudit()))
    with pytest.raises(OrgNotFound):
        run(
            delete_org(
                org.org_id, directory=world.directory, keyring=world.keyring, purge=purge, audit=RecordingAudit()
            )
        )


def test_a_delete_left_deleting_can_be_resumed(world: World) -> None:
    """An org stuck in `deleting` after a crash deletes on retry."""
    org = run(world.directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner-1"))
    run(world.keyring.ensure_org_key(org.org_id))
    run(world.directory.set_status(org.org_id, "deleting"))

    async def purge(org_id: OrgId) -> None:
        """Do nothing."""

    receipt = run(
        delete_org(org.org_id, directory=world.directory, keyring=world.keyring, purge=purge, audit=RecordingAudit())
    )
    assert receipt.versions_deleted == 1


def _conflict_next(repository: Repository, monkeypatch: pytest.MonkeyPatch, conflicts: int) -> list[int]:
    """Cancel `repository`'s next `conflicts` transactions with `TransactionConflict`, then write for real.

    Returns the list the stub appends to on every send, so a test can count them.
    """
    real = repository.transact_write
    sends: list[int] = []
    monkeypatch.setattr("time.sleep", lambda _seconds: None)

    def flaky(actions: Any, **kwargs: Any) -> None:
        """Lose to a concurrent writer while conflicts remain."""
        sends.append(1)
        if len(sends) <= conflicts:
            raise TransactionCanceled([{"Code": "TransactionConflict"}, {"Code": "None"}])
        real(actions, **kwargs)

    monkeypatch.setattr(repository, "transact_write", flaky)
    return sends


def test_the_kek_store_retries_a_conflicted_write(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """A version write cancelled by a concurrent shred check is retried and lands."""
    sends = _conflict_next(world.kek_repo, monkeypatch, conflicts=1)

    assert run(world.store.put_new(kek(1, b"one")))
    assert run(world.store.get(ORG, 1)) == kek(1, b"one")
    assert len(sends) == 2


def test_the_kek_store_bounds_its_retries(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """Contention that outlasts the retries is raised as retryable, after a bounded number of sends."""
    sends = _conflict_next(world.kek_repo, monkeypatch, conflicts=100)

    with pytest.raises(TransactionCanceled) as caught:
        run(world.store.put_new(kek(1)))

    assert caught.value.retryable
    assert len(sends) == TRANSACTION_RETRY_ATTEMPTS
