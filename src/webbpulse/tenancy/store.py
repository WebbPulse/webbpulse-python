"""DynamoDB adapters for the tenancy layer: org-scoped tables and the org directory.

`OrgScopedRepository` wraps a `webbpulse.dynamodb.Repository` over an org-scoped table and
builds every partition key, table and index, with `partition_key()`, so no caller can name a
key outside its own org. `DynamoOrgDirectory` is the unscoped directory the service role
reads and writes: orgs, slug claims, the user-to-org mirror, external id links, billing
state, the metered-org list and usage-report progress. `DynamoWebhookEventStore` claims
webhook event ids in the same directory table. `DynamoKekStore` keeps each org's KMS-wrapped
KEK versions in the key-store table. Nothing here creates or manages a KMS key.

The `OrgScopedTable` and `OrgDirectory` Protocols live in `webbpulse.tenancy.core`, so a
product that vendors the core implements them without this module, and are re-exported here.
"""

from __future__ import annotations

import asyncio
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final

from webbpulse.dynamodb import (
    ConditionFailed,
    IndexSpec,
    KeyAttribute,
    TableSpec,
    TransactionCanceled,
    decode_start_key,
    encode_start_key,
    retry_transaction,
    ttl_in,
)
from webbpulse.pagination import iter_all
from webbpulse.tenancy.core import (
    ExternalIdConflict,
    ExternalKind,
    KekStore,
    Membership,
    MembershipConflict,
    Org,
    OrgContext,
    OrgDirectory,
    OrgId,
    OrgItem,
    OrgNotFound,
    OrgPage,
    OrgRole,
    OrgScopedTable,
    OrgShredded,
    OrgStatus,
    SlugUnavailable,
    SuspensionCause,
    WrappedKek,
    WriteCondition,
    assert_not_last_owner,
    new_org_id,
    org_key_prefix,
    parse_org_id,
    partition_key,
    validate_slug,
)

if TYPE_CHECKING:  # pragma: no cover
    from webbpulse.dynamodb import Repository

__all__ = [
    "DIRECTORY_TABLE_NAME",
    "KEK_ENTITY",
    "KEK_STORE_TABLE_NAME",
    "MAX_QUERY_LIMIT",
    "MEMBER_ENTITY",
    "USAGE_REPORT_TTL_SECONDS",
    "WEBHOOK_EVENT_TTL_SECONDS",
    "DynamoKekStore",
    "DynamoOrgDirectory",
    "DynamoWebhookEventStore",
    "IndexKeys",
    "OrgDirectory",
    "OrgScopedRepository",
    "OrgScopedTable",
    "directory_table_spec",
    "index_keys",
    "kek_store_table_spec",
    "org_scoped_table_spec",
]

MEMBER_ENTITY: Final = "MEMBER"
"""The entity org-scoped membership items live under: `<org_id>#MEMBER`, sort key `<user_id>`."""

MAX_QUERY_LIMIT: Final = 1000
"""The largest page an org-scoped query reads."""

WEBHOOK_EVENT_TTL_SECONDS: Final = 30 * 24 * 60 * 60
"""How long a claimed webhook event id is remembered: thirty days."""

USAGE_REPORT_TTL_SECONDS: Final = 400 * 24 * 60 * 60
"""How long a usage-report progress item is kept: four hundred days."""

DIRECTORY_TABLE_NAME: Final = "org-directory"
"""The default logical name of the org directory table."""

KEK_STORE_TABLE_NAME: Final = "kek-store"
"""The default logical name of the key-store table."""

KEK_ENTITY: Final = "KEK"
"""The entity an org's KEK versions live under: `<org_id>#KEK`, sort key the padded version."""

_TTL_ATTRIBUTE: Final = "expires_at"

_PK: Final = "pk"
_SK: Final = "sk"
_ORG_SK: Final = "ORG"
_SLUG_SK: Final = "SLUG"
_EXTERNAL_SK: Final = "EXTERNAL"
_EVENT_SK: Final = "EVENT"
_METERED_PK: Final = "METERED"
_MAX_KEK_VERSION: Final = 9999
_SHREDDED_SK: Final = "SHREDDED"
_KEK_VERSION: Final = "kek_version"
_SUSPENSION_CAUSE: Final = "suspension_cause"
_SUSPENDED: Final[OrgStatus] = "suspended"
_MEMBER_VERSION: Final = "member_version"
_BILLING: Final = "billing"
_BILLING_EVENT_CREATED: Final = "billing_event_created"
_DELETED: Final[OrgStatus] = "deleted"
_ORG_FIELDS: Final = frozenset(Org.model_fields)
_MEMBERSHIP_FIELDS: Final = frozenset(Membership.model_fields)


@dataclass(frozen=True, slots=True)
class IndexKeys:
    """The key attributes of one global secondary index on an org-scoped table.

    Attributes:
        partition: The index partition key attribute, such as `gsi1pk`. Its value must lead
            with `<org_id>#`.
        sort: The index sort key attribute, such as `gsi1sk`, or `None` for a hash-only index.
    """

    partition: str
    sort: str | None = None


def org_scoped_table_spec(
    logical_name: str,
    *,
    gsi_count: int = 0,
    include: Mapping[str, Sequence[str]] | None = None,
) -> TableSpec:
    """Declare an org-scoped table: `pk` and `sk`, plus `gsi1` to `gsiN` keyed `gsiNpk`/`gsiNsk`.

    Every index projects `KEYS_ONLY` unless `include` names attributes for it, which makes
    it an `INCLUDE` projection. No index projects `ALL`, because each index adds a write unit
    per item write and an `ALL` copy multiplies the storage it holds.

    Args:
        logical_name: The table name without the environment prefix.
        gsi_count: How many global secondary indexes to declare, from 0 to 20.
        include: Index names, such as `gsi1`, mapped to the non-key attributes they copy.

    Returns:
        The table spec.

    Raises:
        ValueError: When `gsi_count` is out of range, or `include` names an undeclared
            index or no attributes.
    """
    if not 0 <= gsi_count <= 20:
        msg = f"gsi_count must be between 0 and 20, got {gsi_count}."
        raise ValueError(msg)
    names = [f"gsi{number}" for number in range(1, gsi_count + 1)]
    included = {name: tuple(attributes) for name, attributes in (include or {}).items()}
    unknown = set(included) - set(names)
    if unknown:
        msg = f"include names undeclared indexes: {sorted(unknown)}."
        raise ValueError(msg)
    if any(not attributes for attributes in included.values()):
        msg = "An INCLUDE projection must name at least one attribute."
        raise ValueError(msg)
    gsis = tuple(
        IndexSpec(
            name=name,
            hash_key=KeyAttribute(f"{name}pk"),
            range_key=KeyAttribute(f"{name}sk"),
            projection="INCLUDE" if name in included else "KEYS_ONLY",
            non_key_attributes=included.get(name, ()),
        )
        for name in names
    )
    return TableSpec(
        logical_name=logical_name,
        partition_key=KeyAttribute(_PK),
        sort_key=KeyAttribute(_SK),
        gsis=gsis,
    )


def directory_table_spec(logical_name: str = DIRECTORY_TABLE_NAME) -> TableSpec:
    """Declare the org directory table: `pk` and `sk`, with a TTL on `expires_at`.

    `STRIPE_EVENT#` webhook claims expire after thirty days and `USAGE_REPORT#` progress
    after four hundred; every other directory item has no TTL.

    Args:
        logical_name: The table name without the environment prefix.

    Returns:
        The table spec.
    """
    return TableSpec(
        logical_name=logical_name,
        partition_key=KeyAttribute(_PK),
        sort_key=KeyAttribute(_SK),
        ttl_attribute=_TTL_ATTRIBUTE,
    )


def index_keys(spec: TableSpec) -> dict[str, IndexKeys]:
    """The `OrgScopedRepository` index registration for every index a table spec declares.

    Args:
        spec: The org-scoped table's spec.

    Returns:
        Each index name mapped to its key attribute names.
    """
    return {
        index.name: IndexKeys(
            partition=index.hash_key.name,
            sort=index.range_key.name if index.range_key is not None else None,
        )
        for index in spec.gsis
    }


def _iso(moment: datetime) -> str:
    """Render an aware datetime as a fixed-width UTC ISO string, which sorts as time does."""
    if moment.tzinfo is None:
        msg = "A naive datetime is ambiguous; pass an aware one."
        raise ValueError(msg)
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _now() -> datetime:
    """The current UTC time."""
    return datetime.now(UTC)


class OrgScopedRepository(OrgScopedTable):
    """An `OrgScopedTable` over one `webbpulse.dynamodb.Repository`.

    Items carry generic `pk` and `sk` attributes. The repository writes both, so an item
    passed to `put` may not carry them, and every registered index partition attribute an
    item carries must lead with the caller's `<org_id>#`. Reads double check the prefix, so
    even a mis-keyed item written by other code never crosses into another org's results.
    Blocking DynamoDB calls run in a worker thread.
    """

    def __init__(
        self,
        repository: Repository,
        *,
        indexes: Mapping[str, IndexKeys] | None = None,
        partition_attribute: str = _PK,
        sort_attribute: str = _SK,
    ) -> None:
        """Wrap `repository`, naming the table's key attributes and its indexes.

        Args:
            repository: The repository over the org-scoped table.
            indexes: Each global secondary index by name, with its key attributes.
            partition_attribute: The table's partition key attribute.
            sort_attribute: The table's sort key attribute.
        """
        self.repository = repository
        self.indexes: Mapping[str, IndexKeys] = dict(indexes or {})
        self.partition_attribute = partition_attribute
        self.sort_attribute = sort_attribute

    @classmethod
    def from_spec(cls, repository: Repository, spec: TableSpec) -> OrgScopedRepository:
        """Wrap `repository`, taking the key attributes and indexes from the table's spec.

        Args:
            repository: The repository over the org-scoped table.
            spec: The table's spec, normally from `org_scoped_table_spec`.

        Returns:
            The org-scoped repository.

        Raises:
            ValueError: When the spec has no sort key, or an index projects `ALL`.
        """
        if spec.sort_key is None:
            msg = f"{spec.logical_name}: an org-scoped table needs a sort key."
            raise ValueError(msg)
        copied = sorted(index.name for index in spec.gsis if index.projection == "ALL")
        if copied:
            msg = f"{spec.logical_name}: indexes must project KEYS_ONLY or INCLUDE, not ALL: {copied}."
            raise ValueError(msg)
        return cls(
            repository,
            indexes=index_keys(spec),
            partition_attribute=spec.partition_key.name,
            sort_attribute=spec.sort_key.name,
        )

    def _key(self, ctx: OrgContext, entity: str, sk: str, parts: Sequence[str]) -> dict[str, str]:
        """The full primary key of one item in the caller's org."""
        if not sk:
            msg = "A sort key must be non-empty."
            raise ValueError(msg)
        return {self.partition_attribute: partition_key(ctx.org_id, entity, *parts), self.sort_attribute: sk}

    def _owned(self, ctx: OrgContext, item: OrgItem) -> bool:
        """Whether an item read back belongs to the caller's org."""
        return str(item.get(self.partition_attribute, "")).startswith(org_key_prefix(ctx.org_id))

    async def get(self, ctx: OrgContext, entity: str, sk: str, *parts: str) -> OrgItem | None:
        """Read one item in the caller's org.

        Args:
            ctx: The request's org context.
            entity: The entity name, such as `WORKSPACE`.
            sk: The item's sort key.
            parts: Parent identifiers in the partition key.

        Returns:
            The item, or `None` when absent.
        """
        key = self._key(ctx, entity, sk, parts)
        item = await asyncio.to_thread(self.repository.get, key)
        if item is None or not self._owned(ctx, item):
            return None
        return item

    async def query(
        self,
        ctx: OrgContext,
        entity: str,
        *,
        parts: Sequence[str] = (),
        sk_prefix: str | None = None,
        index: str | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> OrgPage[OrgItem]:
        """Read one page of an entity's partition, or an index partition, in the caller's org.

        On an index, the index partition value is `partition_key(org_id, entity, *parts)`,
        so an index query is fenced to the caller's org exactly as a table query is. The
        cursor is bound to the partition and index it came from, so it cannot be replayed
        against another org.

        Args:
            ctx: The request's org context.
            entity: The entity name.
            parts: Parent identifiers in the partition key.
            sk_prefix: Restrict to sort keys starting with this value.
            index: A registered index name, or `None` for the table.
            cursor: The cursor a previous page returned.
            limit: The most items to read, from 1 to `MAX_QUERY_LIMIT`.

        Returns:
            The page and the cursor for the next one.

        Raises:
            ValueError: When `index` is not registered, `limit` is out of range, or the index
                has no sort key and `sk_prefix` was given.
            webbpulse.dynamodb.InvalidStartKey: When `cursor` was not minted for this query.
        """
        from boto3.dynamodb.conditions import ConditionBase, Key  # noqa: PLC0415

        if not 0 < limit <= MAX_QUERY_LIMIT:
            msg = f"limit must be between 1 and {MAX_QUERY_LIMIT}, got {limit}."
            raise ValueError(msg)
        pk = partition_key(ctx.org_id, entity, *parts)
        partition_name = self.partition_attribute
        sort_name: str | None = self.sort_attribute
        if index is not None:
            keys = self.indexes.get(index)
            if keys is None:
                msg = f"Index {index!r} is not registered on this repository."
                raise ValueError(msg)
            partition_name, sort_name = keys.partition, keys.sort
        condition: ConditionBase = Key(partition_name).eq(pk)
        if sk_prefix is not None:
            if sort_name is None:
                msg = f"Index {index!r} has no sort key to match a prefix against."
                raise ValueError(msg)
            condition = condition & Key(sort_name).begins_with(sk_prefix)
        scope = f"{index or ''}|{pk}"
        start_key = decode_start_key(cursor, scope=scope)
        page = await asyncio.to_thread(
            self.repository.query,
            condition,
            index_name=index,
            limit=limit,
            start_key=start_key,
        )
        items = tuple(item for item in page.items if self._owned(ctx, item))
        return OrgPage(items=items, cursor=encode_start_key(page.last_evaluated_key, scope=scope))

    async def put(
        self,
        ctx: OrgContext,
        entity: str,
        sk: str,
        item: Mapping[str, object],
        *parts: str,
        condition: WriteCondition | str | None = None,
    ) -> None:
        """Write one item in the caller's org, only when `condition` holds if one is given.

        The primary key is always built from the caller's org, so a condition can only ever
        test attributes of the item at that key and cannot reach another org's items.

        Args:
            ctx: The request's org context.
            entity: The entity name.
            sk: The item's sort key.
            item: The item's attributes, without its primary key.
            parts: Parent identifiers in the partition key.
            condition: A boto3 condition, such as `Attr("version").eq(3)` for an optimistic
                write, or a `ConditionExpression` string without placeholders, such as
                `attribute_not_exists(pk)`.

        Raises:
            ValueError: When `item` carries a primary key attribute, or an index partition
                attribute outside the caller's org.
            webbpulse.dynamodb.ConditionFailed: When `condition` did not hold.
        """
        reserved = {self.partition_attribute, self.sort_attribute} & set(item)
        if reserved:
            msg = f"An org-scoped item may not set its own key attributes: {sorted(reserved)}."
            raise ValueError(msg)
        prefix = org_key_prefix(ctx.org_id)
        for keys in self.indexes.values():
            value = item.get(keys.partition)
            if value is not None and not (isinstance(value, str) and value.startswith(prefix)):
                msg = f"Index attribute {keys.partition!r} must lead with the caller's org id."
                raise ValueError(msg)
        record: OrgItem = {**item, **self._key(ctx, entity, sk, parts)}
        await asyncio.to_thread(self.repository.put, record, condition=condition)

    async def delete(self, ctx: OrgContext, entity: str, sk: str, *parts: str) -> None:
        """Delete one item in the caller's org. Deleting an absent item is not an error.

        Args:
            ctx: The request's org context.
            entity: The entity name.
            sk: The item's sort key.
            parts: Parent identifiers in the partition key.
        """
        await asyncio.to_thread(self.repository.delete, self._key(ctx, entity, sk, parts))


class DynamoOrgDirectory(OrgDirectory):
    """The org directory over a DynamoDB directory table, for the service role only.

    Directory items, keyed `pk` and `sk`:

    - `ORG#<org_id>` / `ORG`: the org, its membership version and its billing state.
    - `SLUG#<slug>` / `SLUG`: the slug claim. Never deleted, so a slug is never reused.
    - `USER#<user_id>` / `ORG#<org_id>`: the membership mirror behind `orgs_for_user`.
    - `EXTERNAL#<kind>#<external_id>` / `EXTERNAL`: an external id routed to its org. One org
      per id: linking an id another org holds is refused.
    - `STRIPE_EVENT#<event_id>` / `EVENT`: webhook idempotency, written by
      `DynamoWebhookEventStore`, expiring after thirty days.
    - `METERED` / `<org_id>`: the orgs with a metered subscription item, which the usage
      reporter walks.
    - `USAGE_REPORT#<meter>` / `<window_start>`: the reporter's progress for one window,
      expiring after four hundred days.

    `create_org` creates no key. The caller provisions the org's KEK (PLAT-243's
    `TenantKeyring.ensure_org_key`) and records its version with `set_kek_version`.

    Memberships are also written to the org-scoped `<org_id>#MEMBER` / `<user_id>` item in
    `members`, in the same transaction as the mirror. Every membership change bumps a version
    on the org item under a condition, so two concurrent changes cannot both pass the
    last-owner check.
    """

    def __init__(self, directory: Repository, members: Repository) -> None:
        """Wrap the directory table and the org-scoped table memberships live in.

        Args:
            directory: The repository over the directory table.
            members: The repository over the org-scoped table holding `<org_id>#MEMBER` items.
        """
        self.directory = directory
        self.members = members

    @staticmethod
    def _org_key(org_id: OrgId) -> dict[str, str]:
        """The directory key of an org item."""
        return {_PK: f"ORG#{org_id}", _SK: _ORG_SK}

    @staticmethod
    def _slug_key(slug: str) -> dict[str, str]:
        """The directory key of a slug claim."""
        return {_PK: f"SLUG#{slug}", _SK: _SLUG_SK}

    @staticmethod
    def _mirror_key(user_id: str, org_id: OrgId) -> dict[str, str]:
        """The directory key of a user's membership mirror item."""
        return {_PK: f"USER#{user_id}", _SK: f"ORG#{org_id}"}

    @staticmethod
    def _external_key(kind: ExternalKind, external_id: str) -> dict[str, str]:
        """The directory key of an external id link."""
        if not external_id:
            msg = "An external id must be non-empty."
            raise ValueError(msg)
        return {_PK: f"EXTERNAL#{kind}#{external_id}", _SK: _EXTERNAL_SK}

    @staticmethod
    def _member_key(org_id: OrgId, user_id: str) -> dict[str, str]:
        """The org-scoped key of a membership item."""
        if not user_id:
            msg = "A user id must be non-empty."
            raise ValueError(msg)
        return {_PK: partition_key(org_id, MEMBER_ENTITY), _SK: user_id}

    @staticmethod
    def _org_from_item(item: Mapping[str, Any]) -> Org:
        """Build an `Org` from its directory item."""
        return Org.model_validate({name: item[name] for name in _ORG_FIELDS if item.get(name) is not None})

    @staticmethod
    def _membership_from_item(item: Mapping[str, Any]) -> Membership:
        """Build a `Membership` from a scoped or mirror item."""
        return Membership.model_validate({name: item[name] for name in _MEMBERSHIP_FIELDS})

    @staticmethod
    def _membership_item(membership: Membership) -> dict[str, str]:
        """The attributes a membership item stores."""
        return {
            "org_id": membership.org_id,
            "user_id": membership.user_id,
            "role": membership.role,
            "created_at": _iso(membership.created_at),
        }

    async def _org_item(self, org_id: OrgId) -> OrgItem | None:
        """Read an org's raw directory item."""
        return await asyncio.to_thread(self.directory.get, self._org_key(parse_org_id(org_id)), consistent=True)

    async def _live_org_item(self, org_id: OrgId) -> OrgItem:
        """Read an org's raw directory item, refusing an absent or deleted org."""
        item = await self._org_item(org_id)
        if item is None or item.get("status") == _DELETED:
            msg = f"No live org {org_id}."
            raise OrgNotFound(msg)
        return item

    async def create_org(self, *, slug: str, name: str, owner_user_id: str) -> Org:
        """Create a `pending` pooled org, claim its slug and make `owner_user_id` its owner.

        The org, the slug claim, the scoped membership and the `USER#` mirror are written in
        one transaction. No key is created; `kek_version` stays `None` until the caller
        records it with `set_kek_version`.

        Args:
            slug: The org's immutable slug.
            name: The display name.
            owner_user_id: The creating user, who becomes the only owner.

        Returns:
            The new org.

        Raises:
            webbpulse.tenancy.core.InvalidSlug: When the slug is malformed.
            SlugUnavailable: When any org, live or deleted, has ever held the slug.
            ValueError: When `name` or `owner_user_id` is empty.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        validate_slug(slug)
        if not name.strip():
            msg = "An org needs a display name."
            raise ValueError(msg)
        if not owner_user_id:
            msg = "An org needs an owner."
            raise ValueError(msg)
        created = _now()
        org = Org(org_id=new_org_id(created), slug=slug, name=name, status="pending", created_at=created)
        owner = Membership(org_id=org.org_id, user_id=owner_user_id, role="owner", created_at=created)
        org_item: OrgItem = {
            **self._org_key(org.org_id),
            "org_id": org.org_id,
            "slug": slug,
            "name": name,
            "status": org.status,
            "created_at": _iso(created),
            "key_mode": org.key_mode,
            _MEMBER_VERSION: 1,
        }
        actions = [
            self.directory.put_action(
                {**self._slug_key(slug), "org_id": org.org_id, "created_at": _iso(created)},
                condition=Attr(_PK).not_exists(),
            ),
            self.directory.put_action(org_item, condition=Attr(_PK).not_exists()),
            self.members.put_action({**self._member_key(org.org_id, owner_user_id), **self._membership_item(owner)}),
            self.directory.put_action(
                {**self._mirror_key(owner_user_id, org.org_id), **self._membership_item(owner), "org_name": name}
            ),
        ]
        try:
            await asyncio.to_thread(retry_transaction, lambda: self.directory.transact_write(actions))
        except TransactionCanceled as exc:
            if exc.conditional_check_failed:
                msg = f"The slug {slug!r} is taken and can never be reused."
                raise SlugUnavailable(msg) from exc
            raise
        return org

    async def get_org(self, org_id: OrgId) -> Org | None:
        """Read an org, deleted ones included.

        Args:
            org_id: The org.

        Returns:
            The org, or `None` when it never existed.
        """
        item = await self._org_item(org_id)
        return self._org_from_item(item) if item is not None else None

    async def org_by_slug(self, slug: str) -> Org | None:
        """Resolve a slug to its org. A deleted org's slug still resolves, to the deleted org.

        Args:
            slug: The slug.

        Returns:
            The org, or `None` when the slug was never claimed.
        """
        claim = await asyncio.to_thread(self.directory.get, self._slug_key(slug))
        if claim is None:
            return None
        return await self.get_org(OrgId(str(claim["org_id"])))

    async def link_external(self, org_id: OrgId, kind: ExternalKind, external_id: str) -> None:
        """Route an external id to the org. Linking the same id to the same org again is a no-op.

        A `stripe_customer` link also records the customer on the org.

        Args:
            org_id: The org.
            kind: The kind of external id.
            external_id: The external id.

        Raises:
            OrgNotFound: When the org is absent or deleted.
            ExternalIdConflict: When the id is already linked to another org.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        org_id = parse_org_id(org_id)
        org_key = self._org_key(org_id)
        actions = [
            self.directory.condition_check(org_key, condition=Attr(_PK).exists() & Attr("status").ne(_DELETED)),
            self.directory.put_action(
                {**self._external_key(kind, external_id), "org_id": org_id, "kind": kind, "external_id": external_id},
                condition=Attr(_PK).not_exists() | Attr("org_id").eq(org_id),
            ),
        ]
        if kind == "stripe_customer":
            actions[0] = self.directory.update_action(
                org_key,
                update_expression="SET #customer = :customer",
                expression_names={"#customer": "stripe_customer_id"},
                expression_values={":customer": external_id},
                condition=Attr(_PK).exists() & Attr("status").ne(_DELETED),
            )
        try:
            await asyncio.to_thread(retry_transaction, lambda: self.directory.transact_write(actions))
        except TransactionCanceled as exc:
            codes = [str(reason.get("Code", "")) for reason in exc.reasons]
            if codes and codes[0] == "ConditionalCheckFailed":
                msg = f"No live org {org_id}."
                raise OrgNotFound(msg) from exc
            if len(codes) > 1 and codes[1] == "ConditionalCheckFailed":
                msg = f"That {kind} is already linked to another org."
                raise ExternalIdConflict(msg) from exc
            raise

    async def org_by_external(self, kind: ExternalKind, external_id: str) -> Org | None:
        """Resolve an external id to its org.

        Args:
            kind: The kind of external id.
            external_id: The external id.

        Returns:
            The org, or `None` when the id is unlinked.
        """
        link = await asyncio.to_thread(self.directory.get, self._external_key(kind, external_id))
        if link is None:
            return None
        return await self.get_org(OrgId(str(link["org_id"])))

    async def orgs_for_user(self, user_id: str) -> Sequence[Membership]:
        """Every org membership the user holds, from the `USER#` mirror.

        Args:
            user_id: The user.

        Returns:
            The memberships, ordered by org id.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        condition = Key(_PK).eq(f"USER#{user_id}") & Key(_SK).begins_with("ORG#")
        items = await asyncio.to_thread(
            lambda: list(iter_all(self.directory.query_pages(condition), reason="operator-listing"))
        )
        return tuple(self._membership_from_item(item) for item in items)

    async def get_membership(self, org_id: OrgId, user_id: str) -> Membership | None:
        """The user's membership in the org, from the org-scoped item.

        The read is always strongly consistent, because it decides access: a member removed or
        demoted a moment ago is seen as such by the next call. It costs twice an eventually
        consistent read.

        Args:
            org_id: The org.
            user_id: The user.

        Returns:
            The membership, or `None` when the user is not a member.
        """
        key = self._member_key(parse_org_id(org_id), user_id)
        item = await asyncio.to_thread(self.members.get, key, consistent=True)
        return self._membership_from_item(item) if item is not None else None

    async def list_members(self, org_id: OrgId) -> Sequence[Membership]:
        """Every membership in the org, from the org-scoped items.

        Args:
            org_id: The org.

        Returns:
            The memberships, ordered by user id.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        condition = Key(_PK).eq(partition_key(parse_org_id(org_id), MEMBER_ENTITY))
        items = await asyncio.to_thread(
            lambda: list(iter_all(self.members.query_pages(condition, consistent=True), reason="completeness-check"))
        )
        return tuple(self._membership_from_item(item) for item in items)

    async def set_status(
        self,
        org_id: OrgId,
        status: OrgStatus,
        *,
        expected: OrgStatus | None = None,
        cause: SuspensionCause | None = None,
        releasable_causes: Collection[SuspensionCause] | None = None,
    ) -> Org:
        """Move the org to `status`, and its suspension cause with it, in one write. `deleted` is terminal.

        Moving to any status but `suspended` clears the suspension cause. Moving to
        `suspended` records `cause` when given and keeps the recorded cause otherwise.

        Args:
            org_id: The org.
            status: The new status.
            expected: When given, the write lands only while the org is still in this status,
                so a caller that read the status first cannot overwrite a concurrent change.
            cause: Why the org is being suspended. Only with `status` `suspended`.
            releasable_causes: When given, the write lands only while the org has no
                suspension cause or one of these, so billing cannot lift an abuse suspension
                that landed after it read the org.

        Returns:
            The updated org.

        Raises:
            ValueError: When `cause` is given for a status other than `suspended`.
            OrgNotFound: When the org is absent, already deleted, not in `expected`, or held
                by a suspension cause outside `releasable_causes`.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        if cause is not None and status != _SUSPENDED:
            msg = "A suspension cause is recorded only when suspending."
            raise ValueError(msg)
        condition = Attr(_PK).exists() & Attr("status").ne(_DELETED)
        if expected is not None:
            condition = condition & Attr("status").eq(expected)
        if releasable_causes is not None:
            uncaused = Attr(_SUSPENSION_CAUSE).not_exists()
            releasable = sorted(releasable_causes)
            condition = condition & (uncaused | Attr(_SUSPENSION_CAUSE).is_in(releasable) if releasable else uncaused)
        names = {"#status": "status", "#cause": _SUSPENSION_CAUSE}
        values: dict[str, str] = {":status": status}
        if status != _SUSPENDED:
            expression = "SET #status = :status REMOVE #cause"
        elif cause is not None:
            expression = "SET #status = :status, #cause = :cause"
            values[":cause"] = cause
        else:
            expression = "SET #status = :status"
            del names["#cause"]
        try:
            item = await asyncio.to_thread(
                self.directory.update,
                self._org_key(parse_org_id(org_id)),
                update_expression=expression,
                expression_values=values,
                expression_names=names,
                condition=condition,
                return_values="ALL_NEW",
            )
        except ConditionFailed as exc:
            msg = f"No live org {org_id}."
            raise OrgNotFound(msg) from exc
        if item is None:
            msg = f"No live org {org_id}."
            raise OrgNotFound(msg)
        return self._org_from_item(item)

    async def set_kek_version(self, org_id: OrgId, version: int) -> Org:
        """Record the org's current KEK version. Recording an older or equal version is a no-op.

        Args:
            org_id: The org.
            version: The KEK version the caller's keyring provisioned or rotated to.

        Returns:
            The org as stored after the call.

        Raises:
            ValueError: When `version` is below 1.
            OrgNotFound: When the org is absent or deleted.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        if version < 1:
            msg = "A KEK version starts at 1."
            raise ValueError(msg)
        org_id = parse_org_id(org_id)
        try:
            item = await asyncio.to_thread(
                self.directory.set_attributes,
                self._org_key(org_id),
                {_KEK_VERSION: version},
                condition=Attr(_PK).exists()
                & Attr("status").ne(_DELETED)
                & (Attr(_KEK_VERSION).not_exists() | Attr(_KEK_VERSION).lt(version)),
            )
        except ConditionFailed:
            return self._org_from_item(await self._live_org_item(org_id))
        if item is None:
            msg = f"No live org {org_id}."
            raise OrgNotFound(msg)
        return self._org_from_item(item)

    def _version_action(self, org_id: OrgId, org_item: Mapping[str, Any]) -> dict[str, Any]:
        """The transaction action bumping the org's membership version, conditioned on the one read."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        seen = int(org_item.get(_MEMBER_VERSION, 0))
        guard = Attr(_MEMBER_VERSION).eq(seen) if seen else Attr(_MEMBER_VERSION).not_exists()
        return self.directory.update_action(
            self._org_key(org_id),
            update_expression="SET #version = :next",
            expression_names={"#version": _MEMBER_VERSION},
            expression_values={":next": seen + 1},
            condition=guard & Attr("status").ne(_DELETED),
        )

    async def _commit_membership(self, actions: Sequence[Mapping[str, Any]]) -> None:
        """Run a membership transaction, turning a lost version race into `MembershipConflict`.

        Contention is retried with bounded backoff first; a `TransactionConflict` that outlasts
        it is a concurrent change too, and raises the same `MembershipConflict`.
        """
        try:
            await asyncio.to_thread(retry_transaction, lambda: self.directory.transact_write(actions))
        except TransactionCanceled as exc:
            if exc.conditional_check_failed or exc.transaction_conflict:
                msg = "The org's membership changed concurrently; retry."
                raise MembershipConflict(msg) from exc
            raise

    async def set_role(self, org_id: OrgId, user_id: str, role: OrgRole) -> Membership:
        """Add a member or change their role, in the scoped item and the mirror at once.

        Args:
            org_id: The org.
            user_id: The user.
            role: The new role.

        Returns:
            The membership as written.

        Raises:
            OrgNotFound: When the org is absent or deleted.
            webbpulse.tenancy.core.LastOwnerError: When the change would leave no owner.
            MembershipConflict: When another membership change landed first.
        """
        org_id = parse_org_id(org_id)
        org_item = await self._live_org_item(org_id)
        members = await self.list_members(org_id)
        existing = next((member for member in members if member.user_id == user_id), None)
        membership = Membership(
            org_id=org_id,
            user_id=user_id,
            role=role,
            created_at=existing.created_at if existing is not None else _now(),
        )
        assert_not_last_owner(members, membership)
        attributes = self._membership_item(membership)
        await self._commit_membership(
            [
                self._version_action(org_id, org_item),
                self.members.put_action({**self._member_key(org_id, user_id), **attributes}),
                self.directory.put_action(
                    {**self._mirror_key(user_id, org_id), **attributes, "org_name": str(org_item.get("name", ""))}
                ),
            ]
        )
        return membership

    async def remove_member(self, org_id: OrgId, user_id: str) -> None:
        """Remove a member from the scoped item and the mirror at once. Removing a non-member is a no-op.

        Args:
            org_id: The org.
            user_id: The user.

        Raises:
            OrgNotFound: When the org is absent or deleted.
            webbpulse.tenancy.core.LastOwnerError: When the user is the last owner.
            MembershipConflict: When another membership change landed first.
        """
        org_id = parse_org_id(org_id)
        org_item = await self._live_org_item(org_id)
        members = await self.list_members(org_id)
        existing = next((member for member in members if member.user_id == user_id), None)
        if existing is None:
            return
        assert_not_last_owner(members, existing, remove=True)
        await self._commit_membership(
            [
                self._version_action(org_id, org_item),
                self.members.delete_action(self._member_key(org_id, user_id)),
                self.directory.delete_action(self._mirror_key(user_id, org_id)),
            ]
        )

    async def get_billing(self, org_id: OrgId) -> Mapping[str, object] | None:
        """The org's stored billing state.

        Args:
            org_id: The org.

        Returns:
            The billing state as written by `put_billing`, or `None` before any was written.

        Raises:
            OrgNotFound: When the org never existed.
        """
        item = await self._org_item(org_id)
        if item is None:
            msg = f"No org {org_id}."
            raise OrgNotFound(msg)
        billing = item.get(_BILLING)
        return dict(billing) if isinstance(billing, Mapping) else None

    async def put_billing(self, org_id: OrgId, state: Mapping[str, object], *, event_created: datetime) -> bool:
        """Store billing state unless an event at least as new already wrote it.

        The billing webhook re-fetches the subscription and writes its latest state, so an
        older event delivered late must not regress it.

        Args:
            org_id: The org.
            state: The billing state, as DynamoDB-serialisable attributes.
            event_created: When the event that produced this state was created.

        Returns:
            True when written, False when a newer or equal event had already written.

        Raises:
            OrgNotFound: When the org is absent or deleted.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        org_id = parse_org_id(org_id)
        created = _iso(event_created)
        try:
            await asyncio.to_thread(
                self.directory.set_attributes,
                self._org_key(org_id),
                {_BILLING: dict(state), _BILLING_EVENT_CREATED: created},
                condition=Attr(_PK).exists()
                & Attr("status").ne(_DELETED)
                & (Attr(_BILLING_EVENT_CREATED).not_exists() | Attr(_BILLING_EVENT_CREATED).lt(created)),
                return_values="NONE",
            )
        except ConditionFailed:
            await self._live_org_item(org_id)
            return False
        return True

    @staticmethod
    def _metered_key(org_id: OrgId) -> dict[str, str]:
        """The directory key of an org's metered-list item."""
        return {_PK: _METERED_PK, _SK: org_id}

    @staticmethod
    def _usage_report_key(meter: str, window_start: datetime) -> dict[str, str]:
        """The directory key of one usage-report window."""
        if not meter:
            msg = "A meter must be non-empty."
            raise ValueError(msg)
        return {_PK: f"USAGE_REPORT#{meter}", _SK: _iso(window_start)}

    async def set_metered(self, org_id: OrgId, *, metered: bool) -> None:
        """Add the org to, or remove it from, the `METERED` list the usage reporter walks.

        Adding requires a live org. Removing an org that is not listed is not an error.

        Args:
            org_id: The org.
            metered: Whether the org has a metered subscription item.

        Raises:
            OrgNotFound: When adding an org that is absent or deleted.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        org_id = parse_org_id(org_id)
        if not metered:
            await asyncio.to_thread(self.directory.delete, self._metered_key(org_id))
            return
        actions = [
            self.directory.condition_check(
                self._org_key(org_id), condition=Attr(_PK).exists() & Attr("status").ne(_DELETED)
            ),
            self.directory.put_action({**self._metered_key(org_id), "org_id": org_id}),
        ]
        try:
            await asyncio.to_thread(retry_transaction, lambda: self.directory.transact_write(actions))
        except TransactionCanceled as exc:
            if exc.conditional_check_failed:
                msg = f"No live org {org_id}."
                raise OrgNotFound(msg) from exc
            raise

    async def metered_org_ids(self) -> tuple[OrgId, ...]:
        """Every org on the `METERED` list.

        Returns:
            The org ids, in order.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        items = await asyncio.to_thread(
            lambda: list(iter_all(self.directory.query_pages(Key(_PK).eq(_METERED_PK)), reason="completeness-check"))
        )
        return tuple(parse_org_id(item[_SK]) for item in items)

    async def put_usage_report(self, meter: str, window_start: datetime, report: Mapping[str, object]) -> None:
        """Record the reporter's progress for one meter window, kept for four hundred days.

        Args:
            meter: The meter, such as `tf.run_minutes`.
            window_start: The aware start of the reported window.
            report: The progress and Stripe identifiers sent, as DynamoDB-serialisable attributes.

        Raises:
            ValueError: When `meter` is empty, `window_start` is naive, or `report` sets a
                reserved attribute.
        """
        key = self._usage_report_key(meter, window_start)
        reserved = {_PK, _SK, _TTL_ATTRIBUTE} & set(report)
        if reserved:
            msg = f"A usage report may not set {sorted(reserved)}."
            raise ValueError(msg)
        item: OrgItem = {**report, **key, _TTL_ATTRIBUTE: ttl_in(USAGE_REPORT_TTL_SECONDS)}
        await asyncio.to_thread(self.directory.put, item)

    async def get_usage_report(self, meter: str, window_start: datetime) -> Mapping[str, object] | None:
        """The reporter's progress for one meter window.

        Args:
            meter: The meter.
            window_start: The aware start of the window.

        Returns:
            The report as written, without its key and TTL, or `None` when none was recorded.

        Raises:
            ValueError: When `meter` is empty or `window_start` is naive.
        """
        item = await asyncio.to_thread(self.directory.get, self._usage_report_key(meter, window_start))
        if item is None:
            return None
        return {name: value for name, value in item.items() if name not in {_PK, _SK, _TTL_ATTRIBUTE}}


class DynamoWebhookEventStore:
    """A `WebhookEventStore` over the directory table: `<PROVIDER>_EVENT#<event_id>` / `EVENT`.

    A claim is a conditional put that expires after `ttl_seconds`, thirty days by default,
    so the table forgets an event id once its provider can no longer redeliver it.
    """

    def __init__(self, directory: Repository, *, ttl_seconds: int = WEBHOOK_EVENT_TTL_SECONDS) -> None:
        """Wrap the directory table.

        Args:
            directory: The repository over the directory table.
            ttl_seconds: How long a claim is remembered.

        Raises:
            ValueError: When `ttl_seconds` is not positive.
        """
        if ttl_seconds <= 0:
            msg = "ttl_seconds must be positive."
            raise ValueError(msg)
        self.directory = directory
        self.ttl_seconds = ttl_seconds

    async def claim(self, provider: str, event_id: str) -> bool:
        """Claim one webhook event.

        Args:
            provider: The provider, such as `stripe`.
            event_id: The provider's event id.

        Returns:
            True when this caller claimed it, False when it was already claimed.

        Raises:
            ValueError: When `provider` or `event_id` is empty.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        if not provider or not event_id:
            msg = "A webhook claim needs a provider and an event id."
            raise ValueError(msg)
        item: OrgItem = {
            _PK: f"{provider.upper()}_EVENT#{event_id}",
            _SK: _EVENT_SK,
            _TTL_ATTRIBUTE: ttl_in(self.ttl_seconds),
            "claimed_at": _iso(_now()),
        }
        try:
            await asyncio.to_thread(self.directory.put, item, condition=Attr(_PK).not_exists())
        except ConditionFailed:
            return False
        return True

    async def release(self, provider: str, event_id: str) -> None:
        """Delete the claim on one webhook event, so its next delivery can claim it again.

        Releasing an event that was never claimed is not an error.

        Args:
            provider: The provider, such as `stripe`.
            event_id: The provider's event id.

        Raises:
            ValueError: When `provider` or `event_id` is empty.
        """
        if not provider or not event_id:
            msg = "A webhook release needs a provider and an event id."
            raise ValueError(msg)
        key = {_PK: f"{provider.upper()}_EVENT#{event_id}", _SK: _EVENT_SK}
        await asyncio.to_thread(self.directory.delete, key)


def kek_store_table_spec(logical_name: str = KEK_STORE_TABLE_NAME) -> TableSpec:
    """Declare the key-store table: `pk` `<org_id>#KEK` and `sk` the zero-padded version.

    The table itself is created by the PLAT-244 Terraform module, with a seven-day
    point-in-time recovery window and no backups; this spec serves tests and local stacks.

    Args:
        logical_name: The table name without the environment prefix.

    Returns:
        The table spec.
    """
    return TableSpec(logical_name=logical_name, partition_key=KeyAttribute(_PK), sort_key=KeyAttribute(_SK))


class DynamoKekStore(KekStore):
    """A `KekStore` over the key-store table: `<org_id>#KEK` / `0001`, `0002`, and so on.

    Each item holds only the KMS-wrapped KEK, the CMK that wrapped it and when it was
    written. Reads are strongly consistent, so a KEK written a moment ago is found. A shred
    leaves one `<org_id>#KEK` / `SHREDDED` tombstone, which sorts after every version, and
    every later write of a version is conditioned on it being absent, so no KEK ever comes
    back for a shredded org.
    """

    def __init__(self, repository: Repository) -> None:
        """Wrap the key-store table.

        Args:
            repository: The repository over the key-store table.
        """
        self.repository = repository

    async def get(self, org_id: OrgId, version: int | None = None) -> WrappedKek | None:
        """Read one KEK version of the org, or its latest.

        Args:
            org_id: The org.
            version: The version, or `None` for the latest.

        Returns:
            The wrapped KEK, or `None` when the org has no such version.

        Raises:
            InvalidOrgId: When `org_id` is not a canonical ULID.
            OrgShredded: When `version` is `None` and the org has been shredded.
            ValueError: When `version` is out of range.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        pk = self._pk(org_id)
        if version is not None:
            item = await asyncio.to_thread(self.repository.get, {_PK: pk, _SK: _kek_sk(version)}, consistent=True)
        else:
            page = await asyncio.to_thread(
                self.repository.query, Key(_PK).eq(pk), limit=1, ascending=False, consistent=True
            )
            item = page.items[0] if page.items else None
            if item is not None and item[_SK] == _SHREDDED_SK:
                msg = f"Org {parse_org_id(org_id)} has been shredded."
                raise OrgShredded(msg)
        return None if item is None else _kek_from_item(item)

    async def put_new(self, kek: WrappedKek) -> bool:
        """Write a KEK version unless it already exists or the org has been shredded.

        One transaction checks the org's shred tombstone and writes the version, so a write
        racing a shred either lands before the tombstone, and the shred deletes it, or fails.

        Args:
            kek: The wrapped KEK.

        Returns:
            True when written, False when the version already existed.

        Raises:
            OrgShredded: When the org has been shredded.
            ValueError: When the version is out of range.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        pk = self._pk(kek.org_id)
        item: OrgItem = {
            _PK: pk,
            _SK: _kek_sk(kek.version),
            "wrapped": kek.wrapped,
            "cmk_arn": kek.cmk_arn,
            "created_at": _iso(kek.created_at),
        }
        actions = [
            self.repository.condition_check({_PK: pk, _SK: _SHREDDED_SK}, condition=Attr(_PK).not_exists()),
            self.repository.put_action(item, condition=Attr(_PK).not_exists()),
        ]
        try:
            await asyncio.to_thread(retry_transaction, lambda: self.repository.transact_write(actions))
        except TransactionCanceled as exc:
            tombstone, version = (_cancelled_by_condition(exc, index) for index in (0, 1))
            if tombstone:
                msg = f"Org {kek.org_id} has been shredded."
                raise OrgShredded(msg) from exc
            if version:
                return False
            raise
        return True

    async def delete_all(self, org_id: OrgId) -> int:
        """Tombstone the org, then delete every KEK version of it: the crypto-shred.

        The tombstone is written first and stays, so a version written concurrently either
        committed before it, and is found and deleted here, or is refused by `put_new`.

        Args:
            org_id: The org.

        Returns:
            How many versions were deleted.

        Raises:
            InvalidOrgId: When `org_id` is not a canonical ULID.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        pk = self._pk(org_id)
        tombstone: OrgItem = {_PK: pk, _SK: _SHREDDED_SK, "shredded_at": _iso(datetime.now(UTC))}

        def keys() -> list[Mapping[str, Any]]:
            """Every KEK version item key of the org, the tombstone excluded."""
            items = iter_all(
                self.repository.query_pages(Key(_PK).eq(pk), consistent=True, projection=f"{_PK}, {_SK}"),
                reason="cleanup-sweep",
            )
            return [{_PK: item[_PK], _SK: item[_SK]} for item in items if item[_SK] != _SHREDDED_SK]

        await asyncio.to_thread(self.repository.put, tombstone)
        found = await asyncio.to_thread(keys)
        return await asyncio.to_thread(self.repository.delete_many, found)

    @staticmethod
    def _pk(org_id: OrgId) -> str:
        """The partition key of an org's KEK items.

        Args:
            org_id: The org.

        Returns:
            `<org_id>#KEK`.
        """
        return partition_key(parse_org_id(org_id), KEK_ENTITY)


def _kek_sk(version: int) -> str:
    """The sort key of one KEK version.

    Args:
        version: The version.

    Returns:
        The version zero-padded to four digits.

    Raises:
        ValueError: When `version` is not between 1 and 9999.
    """
    if not 1 <= version <= _MAX_KEK_VERSION:
        msg = f"A KEK version is between 1 and {_MAX_KEK_VERSION}, got {version}."
        raise ValueError(msg)
    return f"{version:04d}"


def _cancelled_by_condition(exc: TransactionCanceled, index: int) -> bool:
    """Whether one action of a cancelled transaction failed its condition.

    Args:
        exc: The cancellation.
        index: The action's position in the transaction.

    Returns:
        True when DynamoDB reports `ConditionalCheckFailed` for that action.
    """
    return index < len(exc.reasons) and exc.reasons[index].get("Code") == "ConditionalCheckFailed"


def _kek_from_item(item: Mapping[str, Any]) -> WrappedKek:
    """Read a stored KEK item.

    Args:
        item: The item.

    Returns:
        The wrapped KEK.
    """
    org_id, _ = str(item[_PK]).split("#", 1)
    wrapped = item["wrapped"]
    raw = wrapped if isinstance(wrapped, bytes) else bytes(wrapped.value)
    return WrappedKek(
        org_id=OrgId(org_id),
        version=int(item[_SK]),
        wrapped=raw,
        cmk_arn=str(item["cmk_arn"]),
        created_at=datetime.fromisoformat(str(item["created_at"])),
    )
