"""Tests for the org-keyed DynamoDB stores in `webbpulse.tenancy.store`, under moto."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from webbpulse.dynamodb import InvalidStartKey, Repository, create_tables
from webbpulse.tenancy.core import (
    ExternalIdConflict,
    LastOwnerError,
    Org,
    OrgContext,
    OrgId,
    OrgNotFound,
    OrgRole,
    SlugUnavailable,
    new_org_id,
)
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    DynamoWebhookEventStore,
    IndexKeys,
    OrgScopedRepository,
    directory_table_spec,
    index_keys,
    org_scoped_table_spec,
)

if TYPE_CHECKING:
    from collections.abc import Coroutine

DATA_TABLE = "org-data"
MEMBERS_TABLE = "org-members"
NOW = datetime(2026, 12, 9, tzinfo=UTC)


def run[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run one coroutine to completion."""
    return asyncio.run(coroutine)


@dataclass
class Stores:
    """The directory, the scoped data store and the raw repositories behind them."""

    directory: DynamoOrgDirectory
    data: OrgScopedRepository
    directory_repo: Repository
    members_repo: Repository
    data_repo: Repository


@pytest.fixture
def stores(dynamodb_resource: Any) -> Stores:
    """Every tenancy table created from its spec inside the moto mock."""
    data_spec = org_scoped_table_spec(DATA_TABLE, gsi_count=1)
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE), data_spec],
        "",
        wait=False,
        allow_aws=True,
    )
    directory_repo = Repository(DIRECTORY_TABLE_NAME, prefix="")
    members_repo = Repository(MEMBERS_TABLE, prefix="")
    data_repo = Repository(DATA_TABLE, prefix="")
    return Stores(
        directory=DynamoOrgDirectory(directory_repo, members_repo),
        data=OrgScopedRepository.from_spec(data_repo, data_spec),
        directory_repo=directory_repo,
        members_repo=members_repo,
        data_repo=data_repo,
    )


def context(org: Org, user_id: str = "owner-1", role: OrgRole = "owner") -> OrgContext:
    """The context a request in `org` would carry."""
    return OrgContext(org=org, user_id=user_id, role=role)


def make_org(stores: Stores, slug: str, owner: str = "owner-1") -> Org:
    """Create an org through the directory."""
    return run(stores.directory.create_org(slug=slug, name=slug.title(), owner_user_id=owner))


def test_specs_declare_pk_sk_indexes_and_the_directory_ttl() -> None:
    """Org-scoped tables key on pk/sk with gsiN indexes; the directory expires webhook claims."""
    spec = org_scoped_table_spec("t", gsi_count=2)
    assert spec.key_attribute_names == ("pk", "sk")
    assert [index.name for index in spec.gsis] == ["gsi1", "gsi2"]
    assert index_keys(spec) == {"gsi1": IndexKeys("gsi1pk", "gsi1sk"), "gsi2": IndexKeys("gsi2pk", "gsi2sk")}
    assert directory_table_spec().ttl_attribute == "expires_at"
    with pytest.raises(ValueError):
        org_scoped_table_spec("t", gsi_count=21)


def test_from_spec_refuses_a_hash_only_table(dynamodb_resource: Any) -> None:
    """An org-scoped repository needs a sort key."""
    from webbpulse.dynamodb import TableSpec

    with pytest.raises(ValueError):
        OrgScopedRepository.from_spec(Repository("x", prefix=""), TableSpec(logical_name="x"))


def test_scoped_reads_and_writes_never_cross_orgs(stores: Stores) -> None:
    """Org B cannot get, query, index-query or delete what org A wrote under the same names."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    ctx_a, ctx_b = context(org_a), context(org_b)
    run(stores.data.put(ctx_a, "WIDGET", "w1", {"name": "a", "gsi1pk": f"{org_a.org_id}#BY_NAME", "gsi1sk": "a"}))
    run(stores.data.put(ctx_b, "WIDGET", "w2", {"name": "b"}))

    assert run(stores.data.get(ctx_a, "WIDGET", "w1")) is not None
    assert run(stores.data.get(ctx_b, "WIDGET", "w1")) is None
    assert [item["name"] for item in run(stores.data.query(ctx_b, "WIDGET")).items] == ["b"]
    assert run(stores.data.query(ctx_b, "BY_NAME", index="gsi1")).items == ()
    assert [i["name"] for i in run(stores.data.query(ctx_a, "BY_NAME", index="gsi1", sk_prefix="a")).items] == ["a"]

    run(stores.data.delete(ctx_b, "WIDGET", "w1"))
    assert run(stores.data.get(ctx_a, "WIDGET", "w1")) is not None
    run(stores.data.delete(ctx_a, "WIDGET", "w1"))
    assert run(stores.data.get(ctx_a, "WIDGET", "w1")) is None


def test_reads_drop_items_keyed_outside_the_org(stores: Stores) -> None:
    """An index entry written by other code under another org's prefix never reaches this org."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    stores.data_repo.put(
        {"pk": f"{org_b.org_id}#WIDGET", "sk": "x", "gsi1pk": f"{org_a.org_id}#BY_NAME", "gsi1sk": "x"}
    )
    assert run(stores.data.query(context(org_a), "BY_NAME", index="gsi1")).items == ()


def test_put_refuses_key_attributes_and_foreign_index_partitions(stores: Stores) -> None:
    """An item may not set pk/sk, and an index partition must lead with the caller's org."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    ctx = context(org_a)
    with pytest.raises(ValueError):
        run(stores.data.put(ctx, "WIDGET", "w", {"pk": "x"}))
    with pytest.raises(ValueError):
        run(stores.data.put(ctx, "WIDGET", "w", {"gsi1pk": f"{org_b.org_id}#BY_NAME"}))
    with pytest.raises(ValueError):
        run(stores.data.put(ctx, "WIDGET", "w", {"gsi1pk": 7}))


def test_query_validates_index_and_limit(stores: Stores) -> None:
    """Unknown indexes and out-of-range limits are refused."""
    ctx = context(make_org(stores, "alpha"))
    with pytest.raises(ValueError):
        run(stores.data.query(ctx, "WIDGET", index="nope"))
    with pytest.raises(ValueError):
        run(stores.data.query(ctx, "WIDGET", limit=0))
    with pytest.raises(ValueError):
        run(stores.data.query(ctx, "WIDGET", limit=1001))


def test_cursor_pages_within_an_org_and_is_refused_in_another(stores: Stores) -> None:
    """A cursor continues its own query and cannot be replayed against another org or entity."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    ctx_a = context(org_a)
    for index in range(3):
        run(stores.data.put(ctx_a, "WIDGET", f"w{index}", {"n": index}))
    first = run(stores.data.query(ctx_a, "WIDGET", limit=2))
    assert first.cursor is not None
    second = run(stores.data.query(ctx_a, "WIDGET", limit=2, cursor=first.cursor))
    assert [item["sk"] for item in (*first.items, *second.items)] == ["w0", "w1", "w2"]
    with pytest.raises(InvalidStartKey):
        run(stores.data.query(context(org_b), "WIDGET", limit=2, cursor=first.cursor))
    with pytest.raises(InvalidStartKey):
        run(stores.data.query(ctx_a, "GADGET", limit=2, cursor=first.cursor))


def test_create_org_writes_org_slug_membership_and_mirror(stores: Stores) -> None:
    """A new org is pending, findable by slug, and its owner is a member in both places."""
    org = make_org(stores, "alpha")
    assert org.status == "pending"
    assert run(stores.directory.get_org(org.org_id)) == org
    assert run(stores.directory.org_by_slug("alpha")) == org
    membership = run(stores.directory.get_membership(org.org_id, "owner-1"))
    assert membership is not None
    assert membership.role == "owner"
    assert [m.org_id for m in run(stores.directory.orgs_for_user("owner-1"))] == [org.org_id]
    assert run(stores.directory.org_by_slug("nobody")) is None
    assert run(stores.directory.get_org(new_org_id())) is None


def test_create_org_validates_its_input(stores: Stores) -> None:
    """A bad slug, an empty name and a missing owner are refused."""
    with pytest.raises(ValueError):
        run(stores.directory.create_org(slug="A", name="x", owner_user_id="u"))
    with pytest.raises(ValueError):
        run(stores.directory.create_org(slug="alpha", name=" ", owner_user_id="u"))
    with pytest.raises(ValueError):
        run(stores.directory.create_org(slug="alpha", name="Alpha", owner_user_id=""))


def test_a_slug_is_never_reused_even_after_deletion(stores: Stores) -> None:
    """A taken slug is refused, and stays refused after its org is deleted."""
    org = make_org(stores, "alpha")
    with pytest.raises(SlugUnavailable):
        make_org(stores, "alpha", owner="someone-else")
    run(stores.directory.set_status(org.org_id, "deleted"))
    with pytest.raises(SlugUnavailable):
        make_org(stores, "alpha", owner="someone-else")


def test_set_status_moves_the_lifecycle_and_deleted_is_terminal(stores: Stores) -> None:
    """Statuses change until `deleted`, after which the org cannot change and is not found."""
    org = make_org(stores, "alpha")
    assert run(stores.directory.set_status(org.org_id, "active")).status == "active"
    assert run(stores.directory.set_status(org.org_id, "deleted")).status == "deleted"
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_status(org.org_id, "active"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_status(new_org_id(), "active"))


def test_link_external_is_idempotent_exclusive_and_sets_the_stripe_customer(stores: Stores) -> None:
    """An external id links to one org, relinking is a no-op, and a Stripe link lands on the org."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    run(stores.directory.link_external(org_a.org_id, "github_installation", "123"))
    run(stores.directory.link_external(org_a.org_id, "github_installation", "123"))
    with pytest.raises(ExternalIdConflict):
        run(stores.directory.link_external(org_b.org_id, "github_installation", "123"))
    assert run(stores.directory.org_by_external("github_installation", "123")) == org_a
    assert run(stores.directory.org_by_external("github_installation", "999")) is None

    run(stores.directory.link_external(org_a.org_id, "stripe_customer", "cus_1"))
    linked = run(stores.directory.get_org(org_a.org_id))
    assert linked is not None
    assert linked.stripe_customer_id == "cus_1"
    with pytest.raises(ExternalIdConflict):
        run(stores.directory.link_external(org_b.org_id, "stripe_customer", "cus_1"))


def test_link_external_refuses_a_missing_or_deleted_org(stores: Stores) -> None:
    """Nothing links to an org that does not exist or was deleted."""
    with pytest.raises(OrgNotFound):
        run(stores.directory.link_external(new_org_id(), "github_installation", "1"))
    org = make_org(stores, "alpha")
    run(stores.directory.set_status(org.org_id, "deleted"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.link_external(org.org_id, "stripe_customer", "cus_1"))


def test_membership_changes_write_both_items_and_guard_the_last_owner(stores: Stores) -> None:
    """Adding, changing and removing a member update the scoped item and the user mirror together."""
    org = make_org(stores, "alpha")
    added = run(stores.directory.set_role(org.org_id, "u2", "member"))
    assert added.role == "member"
    assert [m.org_id for m in run(stores.directory.orgs_for_user("u2"))] == [org.org_id]
    assert {m.user_id for m in run(stores.directory.list_members(org.org_id))} == {"owner-1", "u2"}

    with pytest.raises(LastOwnerError):
        run(stores.directory.set_role(org.org_id, "owner-1", "admin"))
    with pytest.raises(LastOwnerError):
        run(stores.directory.remove_member(org.org_id, "owner-1"))

    run(stores.directory.set_role(org.org_id, "u2", "owner"))
    run(stores.directory.remove_member(org.org_id, "owner-1"))
    assert run(stores.directory.get_membership(org.org_id, "owner-1")) is None
    assert run(stores.directory.orgs_for_user("owner-1")) == ()
    run(stores.directory.remove_member(org.org_id, "not-a-member"))


def test_membership_changes_refuse_a_deleted_org(stores: Stores) -> None:
    """A deleted org's membership is frozen."""
    org = make_org(stores, "alpha")
    run(stores.directory.set_status(org.org_id, "deleted"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_role(org.org_id, "u2", "member"))


def test_put_billing_keeps_the_newest_event(stores: Stores) -> None:
    """Billing state is written by event time; an older or equal event is reported stale."""
    org = make_org(stores, "alpha")
    assert run(stores.directory.get_billing(org.org_id)) is None
    assert run(stores.directory.put_billing(org.org_id, {"plan": "pro"}, event_created=NOW)) is True
    stale = NOW - timedelta(minutes=1)
    assert run(stores.directory.put_billing(org.org_id, {"plan": "free"}, event_created=stale)) is False
    assert run(stores.directory.put_billing(org.org_id, {"plan": "free"}, event_created=NOW)) is False
    assert run(stores.directory.get_billing(org.org_id)) == {"plan": "pro"}
    later = NOW + timedelta(minutes=1)
    assert run(stores.directory.put_billing(org.org_id, {"plan": "team"}, event_created=later)) is True
    assert run(stores.directory.get_billing(org.org_id)) == {"plan": "team"}


def test_billing_refuses_a_missing_or_deleted_org(stores: Stores) -> None:
    """Billing for an unknown org raises, and a deleted org takes no new billing state."""
    missing = OrgId(new_org_id())
    with pytest.raises(OrgNotFound):
        run(stores.directory.get_billing(missing))
    with pytest.raises(OrgNotFound):
        run(stores.directory.put_billing(missing, {}, event_created=NOW))
    org = make_org(stores, "alpha")
    run(stores.directory.set_status(org.org_id, "deleted"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.put_billing(org.org_id, {}, event_created=NOW))


def test_webhook_claims_succeed_once_and_expire(stores: Stores) -> None:
    """The first claim of an event wins, a replay loses, and the record carries a TTL."""
    events = DynamoWebhookEventStore(stores.directory_repo)
    assert run(events.claim("stripe", "evt_1")) is True
    assert run(events.claim("stripe", "evt_1")) is False
    assert run(events.claim("github", "evt_1")) is True
    record = stores.directory_repo.get({"pk": "STRIPE_EVENT#evt_1", "sk": "EVENT"})
    assert record is not None
    assert int(record["expires_at"]) > int(NOW.timestamp())
    with pytest.raises(ValueError):
        run(events.claim("", "evt"))
    with pytest.raises(ValueError):
        DynamoWebhookEventStore(stores.directory_repo, ttl_seconds=0)
