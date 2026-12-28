"""Tests for the org-keyed DynamoDB stores in `webbpulse.tenancy.store`, under moto."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from boto3.dynamodb.conditions import Attr

from webbpulse.dynamodb import (
    TRANSACTION_RETRY_ATTEMPTS,
    ConditionFailed,
    IndexSpec,
    InvalidStartKey,
    KeyAttribute,
    Repository,
    TableSpec,
    TransactionCanceled,
    create_tables,
)
from webbpulse.tenancy.core import (
    EXTERNAL_KINDS,
    ExternalIdConflict,
    LastOwnerError,
    MembershipConflict,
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
    USAGE_REPORT_TTL_SECONDS,
    WEBHOOK_EVENT_TTL_SECONDS,
    DynamoOrgDirectory,
    DynamoWebhookEventStore,
    IndexKeys,
    OrgScopedRepository,
    directory_table_spec,
    index_keys,
    org_scoped_table_spec,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine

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
    data_spec = org_scoped_table_spec(DATA_TABLE, gsi_count=1, include={"gsi1": ("name",)})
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


def test_index_projections_are_keys_only_or_include() -> None:
    """Indexes project KEYS_ONLY unless attributes are named, and never ALL."""
    spec = org_scoped_table_spec("t", gsi_count=2, include={"gsi2": ("name", "status")})
    assert [(i.projection, i.non_key_attributes) for i in spec.gsis] == [
        ("KEYS_ONLY", ()),
        ("INCLUDE", ("name", "status")),
    ]
    with pytest.raises(ValueError):
        org_scoped_table_spec("t", gsi_count=1, include={"gsi2": ("name",)})
    with pytest.raises(ValueError):
        org_scoped_table_spec("t", gsi_count=1, include={"gsi1": ()})


def test_from_spec_refuses_an_all_projection() -> None:
    """A table whose index copies every attribute cannot back an org-scoped repository."""
    spec = TableSpec(
        logical_name="x",
        partition_key=KeyAttribute("pk"),
        sort_key=KeyAttribute("sk"),
        gsis=(IndexSpec(name="gsi1", hash_key=KeyAttribute("gsi1pk"), range_key=KeyAttribute("gsi1sk")),),
    )
    with pytest.raises(ValueError):
        OrgScopedRepository.from_spec(Repository("x", prefix=""), spec)


def test_from_spec_refuses_a_hash_only_table(dynamodb_resource: Any) -> None:
    """An org-scoped repository needs a sort key."""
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


def test_put_with_a_typed_condition_writes_only_the_version_read(stores: Stores) -> None:
    """A versioned write lands when the stored version matches and raises on a stale one."""
    ctx = context(make_org(stores, "alpha"))
    run(stores.data.put(ctx, "FLAG", "f1", {"version": 1}, condition=Attr("pk").not_exists()))
    run(stores.data.put(ctx, "FLAG", "f1", {"version": 2}, condition=Attr("version").eq(1)))
    with pytest.raises(ConditionFailed):
        run(stores.data.put(ctx, "FLAG", "f1", {"version": 3}, condition=Attr("version").eq(1)))
    item = run(stores.data.get(ctx, "FLAG", "f1"))
    assert item is not None
    assert item["version"] == 2


def test_put_with_a_typed_condition_never_matches_another_orgs_item(stores: Stores) -> None:
    """A condition tests only the item at the caller's own key, never one under another org."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    run(stores.data.put(context(org_a), "FLAG", "f1", {"version": 1}))
    with pytest.raises(ConditionFailed):
        run(stores.data.put(context(org_b), "FLAG", "f1", {"version": 2}, condition=Attr("version").eq(1)))
    item = run(stores.data.get(context(org_a), "FLAG", "f1"))
    assert item is not None
    assert item["version"] == 1
    assert run(stores.data.get(context(org_b), "FLAG", "f1")) is None


def test_put_still_accepts_a_string_condition(stores: Stores) -> None:
    """A placeholder-free expression string keeps working as a create guard."""
    ctx = context(make_org(stores, "alpha"))
    run(stores.data.put(ctx, "FLAG", "f1", {"version": 1}, condition="attribute_not_exists(pk)"))
    with pytest.raises(ConditionFailed):
        run(stores.data.put(ctx, "FLAG", "f1", {"version": 2}, condition="attribute_not_exists(pk)"))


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
    assert (org.key_mode, org.kek_version) == ("pooled", None)
    assert run(stores.directory.get_org(org.org_id)) == org
    scoped = stores.members_repo.get({"pk": f"{org.org_id}#MEMBER", "sk": "owner-1"})
    mirror = stores.directory_repo.get({"pk": "USER#owner-1", "sk": f"ORG#{org.org_id}"})
    assert scoped is not None
    assert mirror is not None
    assert (scoped["role"], mirror["role"]) == ("owner", "owner")
    assert run(stores.directory.org_by_slug("alpha")) == org
    membership = run(stores.directory.get_membership(org.org_id, "owner-1"))
    assert membership is not None
    assert membership.role == "owner"
    assert [m.org_id for m in run(stores.directory.orgs_for_user("owner-1"))] == [org.org_id]
    assert run(stores.directory.org_by_slug("nobody")) is None
    assert run(stores.directory.get_org(new_org_id())) is None


def test_get_membership_reads_consistently(stores: Stores) -> None:
    """The read that decides access asks DynamoDB for a strongly consistent answer."""
    org = make_org(stores, "alpha")
    requests: list[dict[str, Any]] = []

    def record(params: dict[str, Any], **_: Any) -> None:
        """Keep the parameters of one GetItem call."""
        requests.append(dict(params))

    stores.members_repo.table.meta.client.meta.events.register("provide-client-params.dynamodb.GetItem", record)

    assert run(stores.directory.get_membership(org.org_id, "owner-1")) is not None

    member_reads = [request for request in requests if request["TableName"] == MEMBERS_TABLE]
    assert [request["ConsistentRead"] for request in member_reads] == [True]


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


def test_a_deleted_orgs_slug_stays_a_tombstone_that_cannot_be_claimed(stores: Stores) -> None:
    """After deletion the slug still resolves to the deleted org, and no new org can claim it."""
    org = make_org(stores, "alpha")
    run(stores.directory.set_status(org.org_id, "deleted"))
    tombstone = run(stores.directory.org_by_slug("alpha"))
    assert tombstone is not None
    assert (tombstone.org_id, tombstone.status) == (org.org_id, "deleted")
    with pytest.raises(SlugUnavailable):
        make_org(stores, "alpha", owner="owner-1")
    assert stores.directory_repo.get({"pk": "SLUG#alpha", "sk": "SLUG"}) is not None
    assert [m.org_id for m in run(stores.directory.orgs_for_user("owner-1"))] == [org.org_id]


def test_set_status_moves_the_lifecycle_and_deleted_is_terminal(stores: Stores) -> None:
    """Statuses change until `deleted`, after which the org cannot change and is not found."""
    org = make_org(stores, "alpha")
    assert run(stores.directory.set_status(org.org_id, "active")).status == "active"
    assert run(stores.directory.set_status(org.org_id, "deleted")).status == "deleted"
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_status(org.org_id, "active"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_status(new_org_id(), "active"))


def test_set_status_with_expected_writes_only_from_that_status(stores: Stores) -> None:
    """An `expected` status guards the write, so a concurrent change is never overwritten."""
    org = make_org(stores, "alpha")
    run(stores.directory.set_status(org.org_id, "deleting"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_status(org.org_id, "suspended", expected="active"))
    assert run(stores.directory.get_org(org.org_id)) is not None
    assert run(stores.directory.set_status(org.org_id, "deleted", expected="deleting")).status == "deleted"


def test_set_status_records_and_clears_the_suspension_cause_with_the_status(stores: Stores) -> None:
    """A suspension's cause lands with the status, a bare suspend keeps it, and leaving `suspended` clears it."""
    org = make_org(stores, "alpha")
    with pytest.raises(ValueError, match="only when suspending"):
        run(stores.directory.set_status(org.org_id, "active", cause="abuse"))
    assert run(stores.directory.set_status(org.org_id, "suspended", cause="abuse")).suspension_cause == "abuse"
    assert run(stores.directory.set_status(org.org_id, "suspended")).suspension_cause == "abuse"
    item = stores.directory_repo.get({"pk": f"ORG#{org.org_id}", "sk": "ORG"})
    assert item is not None
    assert item["suspension_cause"] == "abuse"
    assert run(stores.directory.set_status(org.org_id, "active")).suspension_cause is None
    item = stores.directory_repo.get({"pk": f"ORG#{org.org_id}", "sk": "ORG"})
    assert item is not None
    assert "suspension_cause" not in item


def test_set_status_with_releasable_causes_lifts_only_those_or_no_cause(stores: Stores) -> None:
    """A guarded lift refuses an org held by another cause and passes one with no cause recorded."""
    held, legacy = make_org(stores, "alpha"), make_org(stores, "bravo")
    run(stores.directory.set_status(held.org_id, "suspended", cause="abuse"))
    run(stores.directory.set_status(legacy.org_id, "suspended"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_status(held.org_id, "active", expected="suspended", releasable_causes={"billing"}))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_status(held.org_id, "active", releasable_causes=()))
    assert run(stores.directory.get_org(held.org_id)) == held.model_copy(
        update={"status": "suspended", "suspension_cause": "abuse"}
    )
    assert run(stores.directory.set_status(legacy.org_id, "active", releasable_causes={"billing"})).status == "active"
    run(stores.directory.set_status(held.org_id, "suspended", cause="billing"))
    lifted = run(stores.directory.set_status(held.org_id, "active", releasable_causes={"billing"}))
    assert (lifted.status, lifted.suspension_cause) == ("active", None)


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


def test_link_external_refuses_an_id_linked_to_another_org(stores: Stores) -> None:
    """Every external kind maps one id to one org; the second org is refused and the link stays."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    for kind in EXTERNAL_KINDS:
        run(stores.directory.link_external(org_a.org_id, kind, "ext-1"))
        with pytest.raises(ExternalIdConflict):
            run(stores.directory.link_external(org_b.org_id, kind, "ext-1"))
        linked = run(stores.directory.org_by_external(kind, "ext-1"))
        assert linked is not None
        assert linked.org_id == org_a.org_id
    unlinked = run(stores.directory.get_org(org_b.org_id))
    assert unlinked is not None
    assert unlinked.stripe_customer_id is None


def test_set_kek_version_records_the_callers_kek_and_never_regresses(stores: Stores) -> None:
    """The KEK version the caller provisions lands on the org; an older one is ignored."""
    org = make_org(stores, "alpha")
    assert run(stores.directory.set_kek_version(org.org_id, 1)).kek_version == 1
    assert run(stores.directory.set_kek_version(org.org_id, 1)).kek_version == 1
    assert run(stores.directory.set_kek_version(org.org_id, 3)).kek_version == 3
    assert run(stores.directory.set_kek_version(org.org_id, 2)).kek_version == 3
    stored = run(stores.directory.get_org(org.org_id))
    assert stored is not None
    assert (stored.key_mode, stored.kek_version) == ("pooled", 3)
    with pytest.raises(ValueError):
        run(stores.directory.set_kek_version(org.org_id, 0))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_kek_version(new_org_id(), 1))
    run(stores.directory.set_status(org.org_id, "deleted"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_kek_version(org.org_id, 4))


def test_metered_list_holds_only_orgs_added_to_it(stores: Stores) -> None:
    """Orgs are added to and removed from `METERED`; a missing or deleted org cannot be added."""
    org_a, org_b = make_org(stores, "alpha"), make_org(stores, "bravo")
    assert run(stores.directory.metered_org_ids()) == ()
    run(stores.directory.set_metered(org_a.org_id, metered=True))
    run(stores.directory.set_metered(org_b.org_id, metered=True))
    assert set(run(stores.directory.metered_org_ids())) == {org_a.org_id, org_b.org_id}
    run(stores.directory.set_metered(org_a.org_id, metered=False))
    run(stores.directory.set_metered(org_a.org_id, metered=False))
    assert run(stores.directory.metered_org_ids()) == (org_b.org_id,)
    assert stores.directory_repo.get({"pk": "METERED", "sk": org_b.org_id}) is not None
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_metered(new_org_id(), metered=True))
    run(stores.directory.set_status(org_a.org_id, "deleted"))
    with pytest.raises(OrgNotFound):
        run(stores.directory.set_metered(org_a.org_id, metered=True))


def test_usage_reports_round_trip_and_expire_after_400_days(stores: Stores) -> None:
    """A usage-report window is stored under `USAGE_REPORT#<meter>` with a 400-day TTL."""
    window = datetime(2026, 12, 9, 10, tzinfo=UTC)
    assert run(stores.directory.get_usage_report("tf.run_minutes", window)) is None
    run(stores.directory.put_usage_report("tf.run_minutes", window, {"orgs_sent": 2, "identifier": "x"}))
    assert run(stores.directory.get_usage_report("tf.run_minutes", window)) == {"orgs_sent": 2, "identifier": "x"}
    record = stores.directory_repo.get(
        {"pk": "USAGE_REPORT#tf.run_minutes", "sk": window.isoformat(timespec="microseconds")}
    )
    assert record is not None
    lifetime = int(record["expires_at"]) - int(datetime.now(UTC).timestamp())
    assert abs(lifetime - USAGE_REPORT_TTL_SECONDS) < 60
    with pytest.raises(ValueError):
        run(stores.directory.put_usage_report("tf.run_minutes", window, {"expires_at": 1}))
    with pytest.raises(ValueError):
        run(stores.directory.put_usage_report("", window, {}))
    with pytest.raises(ValueError):
        run(stores.directory.put_usage_report("m", datetime(2026, 12, 9), {}))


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
    lifetime = int(record["expires_at"]) - int(datetime.now(UTC).timestamp())
    assert abs(lifetime - WEBHOOK_EVENT_TTL_SECONDS) < 60
    assert WEBHOOK_EVENT_TTL_SECONDS == 30 * 24 * 60 * 60
    with pytest.raises(ValueError):
        run(events.claim("", "evt"))
    with pytest.raises(ValueError):
        DynamoWebhookEventStore(stores.directory_repo, ttl_seconds=0)


def conflict_next(repository: Repository, monkeypatch: pytest.MonkeyPatch, conflicts: int) -> list[int]:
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
            raise TransactionCanceled([{"Code": "None"}, {"Code": "TransactionConflict"}])
        real(actions, **kwargs)

    monkeypatch.setattr(repository, "transact_write", flaky)
    return sends


def _create(stores: Stores, org: Org) -> None:
    """Create a second org, the transaction under test."""
    created = make_org(stores, "bravo")
    assert created.org_id != org.org_id
    assert run(stores.directory.get_org(created.org_id)) == created


def _link(stores: Stores, org: Org) -> None:
    """Link an external id, the transaction under test."""
    run(stores.directory.link_external(org.org_id, "stripe_customer", "cus_1"))
    linked = run(stores.directory.org_by_external("stripe_customer", "cus_1"))
    assert linked is not None
    assert linked.stripe_customer_id == "cus_1"


def _add_member(stores: Stores, org: Org) -> None:
    """Add a member, the transaction under test."""
    run(stores.directory.set_role(org.org_id, "u2", "member"))
    assert run(stores.directory.get_membership(org.org_id, "u2")) is not None


def _meter(stores: Stores, org: Org) -> None:
    """Put the org on the metered list, the transaction under test."""
    run(stores.directory.set_metered(org.org_id, metered=True))
    assert run(stores.directory.metered_org_ids()) == (org.org_id,)


@pytest.mark.parametrize("write", [_create, _link, _add_member, _meter], ids=["create", "link", "member", "metered"])
def test_directory_transactions_retry_contention(
    stores: Stores, monkeypatch: pytest.MonkeyPatch, write: Callable[[Stores, Org], None]
) -> None:
    """A transaction cancelled by a concurrent writer is retried and lands, rather than raising."""
    org = make_org(stores, "alpha")
    sends = conflict_next(stores.directory_repo, monkeypatch, conflicts=2)

    write(stores, org)

    assert len(sends) == 3


def test_directory_contention_that_outlasts_the_retries_is_raised(
    stores: Stores, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The retries are bounded, and what they could not clear still reaches the caller as retryable."""
    org = make_org(stores, "alpha")
    sends = conflict_next(stores.directory_repo, monkeypatch, conflicts=100)

    with pytest.raises(TransactionCanceled) as caught:
        run(stores.directory.set_metered(org.org_id, metered=True))

    assert caught.value.retryable
    assert len(sends) == TRANSACTION_RETRY_ATTEMPTS


def test_membership_contention_that_outlasts_the_retries_is_a_membership_conflict(
    stores: Stores, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A conflict that will not clear is a concurrent change, so it reads as one, never a fault."""
    org = make_org(stores, "alpha")
    sends = conflict_next(stores.directory_repo, monkeypatch, conflicts=100)

    with pytest.raises(MembershipConflict, match="changed concurrently; retry"):
        run(stores.directory.set_role(org.org_id, "u2", "member"))

    assert len(sends) == TRANSACTION_RETRY_ATTEMPTS


def test_webhook_release_removes_the_claim(stores: Stores) -> None:
    """A released event has no claim item left, so the next delivery claims it again."""
    events = DynamoWebhookEventStore(stores.directory_repo)
    assert run(events.claim("stripe", "evt_1")) is True
    assert run(events.claim("stripe", "evt_2")) is True
    run(events.release("stripe", "evt_1"))
    assert stores.directory_repo.get({"pk": "STRIPE_EVENT#evt_1", "sk": "EVENT"}) is None
    assert stores.directory_repo.get({"pk": "STRIPE_EVENT#evt_2", "sk": "EVENT"}) is not None
    assert run(events.claim("stripe", "evt_1")) is True
    run(events.release("stripe", "evt_never_claimed"))
    with pytest.raises(ValueError):
        run(events.release("stripe", ""))
