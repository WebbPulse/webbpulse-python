"""The pure core of multi-tenancy: orgs, memberships, roles, permissions and key builders.

The tenant is the org. Every identifier minted here is an `org_id`, a 26-character ULID, and
every org-scoped storage key leads with it, so an IAM `dynamodb:LeadingKeys` condition on the
session tag `org_id` fences a request inside its own org.

This module imports only the standard library and pydantic, and nothing from `webbpulse`, so a
product that may not depend on the shared package (Omnissiah) copies the file verbatim. Every
seam it needs, storage, KMS, the KEK store, the org key provider, audit and webhook
idempotency, is a `Protocol` here, and the adapters live in `webbpulse.tenancy.store`,
`webbpulse.tenancy.crypto` and `webbpulse.tenancy.fastapi`.

The interface is settled in the Standupless document "Shared multi-tenant interface (PLAT-241)".
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Final, Literal, NewType, Protocol, get_args

from pydantic import BaseModel, ConfigDict, field_validator

__all__ = [
    "ENTITY_PATTERN",
    "EXTERNAL_KINDS",
    "KEY_MODES",
    "ORG_ID_LENGTH",
    "ORG_PERMISSIONS",
    "ORG_ROLES",
    "ORG_STATUSES",
    "ROLE_PERMISSIONS",
    "SLUG_PATTERN",
    "SUSPENDED_ORG_PERMISSIONS",
    "SUSPENSION_CAUSES",
    "AuditSink",
    "ExternalIdConflict",
    "ExternalKind",
    "Forbidden",
    "InvalidOrgId",
    "InvalidSlug",
    "KekRef",
    "KekStore",
    "KeyMode",
    "KmsClient",
    "LastOwnerError",
    "Membership",
    "MembershipConflict",
    "Org",
    "OrgContext",
    "OrgDirectory",
    "OrgId",
    "OrgItem",
    "OrgKeyMissing",
    "OrgKeyProvider",
    "OrgNotFound",
    "OrgPage",
    "OrgPermission",
    "OrgRole",
    "OrgScopedTable",
    "OrgShredded",
    "OrgStatus",
    "ShredReceipt",
    "SlugUnavailable",
    "SuspensionCause",
    "TenancyError",
    "WebhookEventStore",
    "WrappedKek",
    "WriteCondition",
    "assert_not_last_owner",
    "can_in_org",
    "new_org_id",
    "org_key_prefix",
    "org_s3_prefix",
    "parse_org_id",
    "partition_key",
    "require_permission",
    "validate_slug",
]

OrgId = NewType("OrgId", str)

OrgRole = Literal["owner", "admin", "billing", "member", "viewer"]

OrgStatus = Literal["pending", "active", "suspended", "deleting", "deleted"]

SuspensionCause = Literal["abuse", "operator", "billing"]

OrgPermission = Literal[
    "org:read",
    "org:manage",
    "org:delete",
    "members:read",
    "members:manage",
    "billing:read",
    "billing:manage",
    "data:read",
    "data:write",
]

KeyMode = Literal["pooled", "dedicated"]

ExternalKind = Literal[
    "stripe_customer",
    "github_installation",
    "linear_organization",
    "standupless_workspace",
    "gitlab_group",
    "bitbucket_workspace",
]

type OrgItem = dict[str, Any]

ORG_ROLES: Final[tuple[OrgRole, ...]] = get_args(OrgRole)
"""Every role, most privileged first."""

ORG_STATUSES: Final[tuple[OrgStatus, ...]] = get_args(OrgStatus)
"""Every org status, in lifecycle order."""

SUSPENSION_CAUSES: Final[tuple[SuspensionCause, ...]] = get_args(SuspensionCause)
"""Why an org is suspended. Only billing may lift a `billing` suspension; only an operator lifts the rest."""

ORG_PERMISSIONS: Final[tuple[OrgPermission, ...]] = get_args(OrgPermission)
"""Every shared permission. Products narrow within these; they never widen a role."""

KEY_MODES: Final[tuple[KeyMode, ...]] = get_args(KeyMode)
"""Every key mode. `pooled`, a per-org KEK under the product's shared CMK, is the default and the only one built."""

EXTERNAL_KINDS: Final[tuple[ExternalKind, ...]] = get_args(ExternalKind)
"""Every kind of external identifier an org can be linked to for webhook routing."""

ORG_ID_LENGTH: Final = 26
"""How many characters an `org_id` renders as: a ULID in Crockford base32."""

SLUG_PATTERN: Final = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")
"""An org slug: 3 to 40 lowercase letters, digits and inner hyphens.

A slug is immutable once created and never reused, even after its org is deleted, because
WebbPulse Terraform puts it in the OIDC `sub` claim every customer cloud trust policy matches.
"""

ENTITY_PATTERN: Final = re.compile(r"^[A-Z][A-Z0-9_]*$")
"""An entity name inside a partition key, such as `WORKSPACE` or `RUN`."""

_ORG_ID_PATTERN: Final = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")

_CROCKFORD_BASE32: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

_ULID_RANDOM_BITS: Final = 80

_KEY_DELIMITER: Final = "#"

_ALL_PERMISSIONS: Final[frozenset[OrgPermission]] = frozenset(ORG_PERMISSIONS)

ROLE_PERMISSIONS: Final[Mapping[OrgRole, frozenset[OrgPermission]]] = MappingProxyType(
    {
        "owner": _ALL_PERMISSIONS,
        "admin": _ALL_PERMISSIONS - {"org:delete", "billing:manage"},
        "billing": frozenset({"org:read", "members:read", "billing:read", "billing:manage"}),
        "member": frozenset({"org:read", "members:read", "billing:read", "data:read", "data:write"}),
        "viewer": frozenset({"org:read", "members:read", "data:read"}),
    }
)
"""The shared role matrix. It is the floor products build on, not the ceiling."""

SUSPENDED_ORG_PERMISSIONS: Final[frozenset[OrgPermission]] = frozenset(
    {"org:read", "members:read", "billing:read", "billing:manage", "data:read"}
)
"""The permissions a member keeps while their org is suspended.

The reads, plus `billing:manage` so an owner or billing member can pay to lift the suspension.
It matches `SUSPENDED_ORG_PERMISSIONS` in `@webbpulse/tenancy`.
"""


class TenancyError(Exception):
    """Base class for every error the tenancy layer raises."""


class InvalidOrgId(TenancyError, ValueError):
    """A value is not a well-formed `org_id`."""


class InvalidSlug(TenancyError, ValueError):
    """A value is not a well-formed org slug."""


class Forbidden(TenancyError):
    """The caller's role in the org does not grant a permission.

    Attributes:
        permission: The permission that was refused.
    """

    def __init__(self, permission: OrgPermission) -> None:
        """Record the refused permission.

        Args:
            permission: The permission the caller lacks.
        """
        self.permission: OrgPermission = permission
        super().__init__(f"The caller's role does not grant {permission}.")


class LastOwnerError(TenancyError):
    """A membership change would leave the org without an owner."""


class OrgNotFound(TenancyError):
    """The org does not exist, or has been deleted."""


class SlugUnavailable(TenancyError):
    """The slug is held by an org, live or deleted, and can never be claimed again."""


class ExternalIdConflict(TenancyError):
    """The external identifier is already linked to a different org."""


class MembershipConflict(TenancyError):
    """The org's membership changed concurrently; re-read it and retry."""


class OrgKeyMissing(TenancyError):
    """The org has no KEK: it was never provisioned, or it has been shredded."""


class OrgShredded(OrgKeyMissing):
    """The org's KEK was shredded, and the key store refuses to give it another."""


def new_org_id(moment: datetime | None = None) -> OrgId:
    """Mint a new `org_id`: a ULID, so ids sort by creation time.

    Args:
        moment: The aware datetime the id records, defaulting to now.

    Returns:
        A 26-character Crockford base32 `org_id`.

    Raises:
        ValueError: When `moment` is naive.
    """
    if moment is None:
        milliseconds = time.time_ns() // 1_000_000
    else:
        if moment.tzinfo is None:
            msg = "new_org_id requires an aware datetime; a naive one is ambiguous."
            raise ValueError(msg)
        milliseconds = int(moment.timestamp() * 1000)
    value = (milliseconds << _ULID_RANDOM_BITS) | int.from_bytes(os.urandom(_ULID_RANDOM_BITS // 8), "big")
    digits = [_CROCKFORD_BASE32[(value >> shift) & 0x1F] for shift in range((ORG_ID_LENGTH - 1) * 5, -1, -5)]
    return OrgId("".join(digits))


def parse_org_id(value: object) -> OrgId:
    """Validate an untrusted value as an `org_id`.

    Only the canonical uppercase form is accepted, so the same org can never be addressed by
    two spellings and a key prefix match stays exact.

    Args:
        value: The candidate, typically a path parameter.

    Returns:
        The value as an `OrgId`.

    Raises:
        InvalidOrgId: When the value is not a canonical 26-character ULID.
    """
    if not isinstance(value, str) or not _ORG_ID_PATTERN.fullmatch(value):
        msg = "An org_id is a 26-character uppercase ULID."
        raise InvalidOrgId(msg)
    return OrgId(value)


def validate_slug(value: object) -> str:
    """Validate an untrusted value as an org slug.

    Args:
        value: The candidate slug.

    Returns:
        The slug, unchanged.

    Raises:
        InvalidSlug: When the value does not match `SLUG_PATTERN`.
    """
    if not isinstance(value, str) or not SLUG_PATTERN.fullmatch(value):
        msg = "A slug is 3 to 40 lowercase letters, digits and inner hyphens."
        raise InvalidSlug(msg)
    return value


def partition_key(org_id: OrgId, entity: str, *parts: str) -> str:
    """Build an org-scoped partition key: `<org_id>#<ENTITY>[#<part>...]`.

    This is the only place an org-scoped key is built. The org id is validated, the entity
    must match `ENTITY_PATTERN`, and no part may be empty or contain the `#` delimiter, so a
    caller-supplied value can never forge a key in another org's prefix.

    Args:
        org_id: The org the key belongs to.
        entity: The entity name, such as `WORKSPACE`.
        parts: Parent identifiers, such as a workspace id under `RUN`.

    Returns:
        The partition key.

    Raises:
        InvalidOrgId: When `org_id` is not a canonical ULID.
        ValueError: When `entity` or a part is malformed.
    """
    parse_org_id(org_id)
    if not ENTITY_PATTERN.fullmatch(entity):
        msg = f"An entity is uppercase letters, digits and underscores, got {entity!r}."
        raise ValueError(msg)
    for part in parts:
        if not part or _KEY_DELIMITER in part:
            msg = "A partition key part must be non-empty and must not contain '#'."
            raise ValueError(msg)
    return _KEY_DELIMITER.join((org_id, entity, *parts))


def org_key_prefix(org_id: OrgId) -> str:
    """The prefix every org-scoped partition key, table or index, starts with.

    Args:
        org_id: The org.

    Returns:
        `<org_id>#`.

    Raises:
        InvalidOrgId: When `org_id` is not a canonical ULID.
    """
    return f"{parse_org_id(org_id)}{_KEY_DELIMITER}"


def org_s3_prefix(org_id: OrgId) -> str:
    """The S3 key prefix an org's objects live under: `orgs/<org_id>/`.

    Args:
        org_id: The org.

    Returns:
        The prefix, with its trailing slash.

    Raises:
        InvalidOrgId: When `org_id` is not a canonical ULID.
    """
    return f"orgs/{parse_org_id(org_id)}/"


class Org(BaseModel):
    """One org: the tenant every product scopes its data by.

    Attributes:
        org_id: The immutable ULID identifier.
        slug: The immutable, never-reused URL name.
        name: The mutable display name.
        status: Where the org is in its lifecycle.
        created_at: When the org was created.
        key_mode: How the org's data keys are protected. `pooled`, the default, wraps them
            under a per-org KEK that the product's one shared CMK wraps in turn.
        kek_version: The org's current KEK version, recorded once the caller's keyring has
            provisioned it. `None` only before provisioning.
        stripe_customer_id: The Stripe customer, set when one is linked.
        suspension_cause: Why a suspended org was suspended: `abuse` or `operator` by
            `webbpulse.abuse.SuspensionService`, `billing` by a lapsed subscription. `None` for
            an org that is not suspended, and for one suspended before causes were recorded.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    slug: str
    name: str
    status: OrgStatus
    created_at: datetime
    key_mode: KeyMode = "pooled"
    kek_version: int | None = None
    stripe_customer_id: str | None = None
    suspension_cause: SuspensionCause | None = None

    @field_validator("org_id")
    @classmethod
    def _check_org_id(cls, value: str) -> str:
        """Hold `org_id` to the canonical ULID form."""
        return parse_org_id(value)

    @field_validator("slug")
    @classmethod
    def _check_slug(cls, value: str) -> str:
        """Hold `slug` to `SLUG_PATTERN`."""
        return validate_slug(value)

    @field_validator("kek_version")
    @classmethod
    def _check_kek_version(cls, value: int | None) -> int | None:
        """Hold `kek_version` to a positive version number."""
        if value is not None and value < 1:
            msg = "A KEK version starts at 1."
            raise ValueError(msg)
        return value


class Membership(BaseModel):
    """One user's role in one org.

    Attributes:
        org_id: The org.
        user_id: The identity provider's subject.
        role: The user's role in the org.
        created_at: When the user joined the org.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    user_id: str
    role: OrgRole
    created_at: datetime

    @field_validator("org_id")
    @classmethod
    def _check_org_id(cls, value: str) -> str:
        """Hold `org_id` to the canonical ULID form."""
        return parse_org_id(value)


class OrgContext(BaseModel):
    """The org a request acts in and the caller's role there, resolved once per request.

    Passed explicitly to every org-scoped read and write, so no storage call can pick its
    org up from ambient state.

    Attributes:
        org: The org.
        user_id: The caller.
        role: The caller's role in the org.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org: Org
    user_id: str
    role: OrgRole

    @property
    def org_id(self) -> OrgId:
        """The org's id."""
        return self.org.org_id

    def can(self, permission: OrgPermission) -> bool:
        """Whether the caller's role grants `permission`.

        Args:
            permission: The permission to check.

        Returns:
            True when the role grants it.
        """
        return permission in ROLE_PERMISSIONS[self.role]


def require_permission(ctx: OrgContext, permission: OrgPermission) -> None:
    """Refuse unless the caller's role grants `permission`.

    Args:
        ctx: The request's org context.
        permission: The permission the action needs.

    Raises:
        Forbidden: When the role does not grant it.
    """
    if not ctx.can(permission):
        raise Forbidden(permission)


def can_in_org(role: OrgRole, status: OrgStatus, permission: OrgPermission) -> bool:
    """Whether a member may use `permission` in an org right now.

    The role must grant it, a suspended org narrows it to `SUSPENDED_ORG_PERMISSIONS`, and an
    org being deleted allows nothing. It matches `canInOrg` in `@webbpulse/tenancy`.

    Args:
        role: The member's role in the org.
        status: The org's status.
        permission: The permission to check.

    Returns:
        True when the API would accept a call that needs `permission`.
    """
    if permission not in ROLE_PERMISSIONS[role]:
        return False
    if status == "suspended":
        return permission in SUSPENDED_ORG_PERMISSIONS
    return status in {"pending", "active"}


def assert_not_last_owner(members: Sequence[Membership], change: Membership, *, remove: bool = False) -> None:
    """Refuse a membership change that would leave the org without an owner.

    Args:
        members: The org's current memberships.
        change: The membership as it would be after the change: the user and their new role.
            With `remove`, the membership being removed.
        remove: Whether the change removes the member rather than setting their role.

    Raises:
        LastOwnerError: When no owner would remain.
    """
    owners = {member.user_id for member in members if member.org_id == change.org_id and member.role == "owner"}
    if remove or change.role != "owner":
        owners.discard(change.user_id)
    else:
        owners.add(change.user_id)
    if not owners:
        msg = "An org must keep at least one owner; transfer ownership first."
        raise LastOwnerError(msg)


@dataclass(frozen=True, slots=True)
class OrgPage[T]:
    """One page of org-scoped results and the opaque cursor for the next one.

    Attributes:
        items: The page's items.
        cursor: The cursor to pass back for the next page, or `None` when exhausted.
    """

    items: tuple[T, ...]
    cursor: str | None


class WriteCondition(Protocol):
    """A typed DynamoDB write condition, such as boto3's `Attr("version").eq(3)`.

    Any boto3 `ConditionBase` satisfies it, so the core names the shape without importing boto3.
    """

    def get_expression(self) -> Mapping[str, object]:
        """The condition's format, operator and values, as boto3 renders it into an expression."""
        ...


class OrgScopedTable(Protocol):
    """Org-scoped storage. Every call takes the `OrgContext`; keys come from `partition_key()`."""

    async def get(self, ctx: OrgContext, entity: str, sk: str, *parts: str) -> OrgItem | None:
        """Read one item in the caller's org, or `None` when absent."""
        ...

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
        """Read one page of an entity's partition, or of an index partition, in the caller's org."""
        ...

    async def put(
        self,
        ctx: OrgContext,
        entity: str,
        sk: str,
        item: Mapping[str, object],
        *parts: str,
        condition: WriteCondition | str | None = None,
    ) -> None:
        """Write one item in the caller's org, only when `condition` holds if one is given."""
        ...

    async def delete(self, ctx: OrgContext, entity: str, sk: str, *parts: str) -> None:
        """Delete one item in the caller's org. Deleting an absent item is not an error."""
        ...


class OrgDirectory(Protocol):
    """The unscoped org directory, reachable by the service role only."""

    async def create_org(self, *, slug: str, name: str, owner_user_id: str) -> Org:
        """Create a `pending` pooled org owned by `owner_user_id`; raises `SlugUnavailable`.

        No key is created here: the caller provisions the org's KEK and records its version
        with `set_kek_version`.
        """
        ...

    async def get_org(self, org_id: OrgId) -> Org | None:
        """Read an org, deleted ones included, or `None` when it never existed."""
        ...

    async def org_by_slug(self, slug: str) -> Org | None:
        """Resolve a slug to its org, or `None` when the slug was never claimed."""
        ...

    async def link_external(self, org_id: OrgId, kind: ExternalKind, external_id: str) -> None:
        """Link an external id to the org; raises `ExternalIdConflict` when another org holds it."""
        ...

    async def org_by_external(self, kind: ExternalKind, external_id: str) -> Org | None:
        """Resolve an external id to its org, or `None` when unlinked."""
        ...

    async def orgs_for_user(self, user_id: str) -> Sequence[Membership]:
        """Every org membership the user holds."""
        ...

    async def get_membership(self, org_id: OrgId, user_id: str) -> Membership | None:
        """The user's membership in the org, or `None` when they are not a member."""
        ...

    async def list_members(self, org_id: OrgId) -> Sequence[Membership]:
        """Every membership in the org."""
        ...

    async def set_status(self, org_id: OrgId, status: OrgStatus) -> Org:
        """Move the org to `status`; raises `OrgNotFound` for an absent or deleted org."""
        ...

    async def set_kek_version(self, org_id: OrgId, version: int) -> Org:
        """Record the org's current KEK version; an older or equal version is a no-op."""
        ...

    async def set_role(self, org_id: OrgId, user_id: str, role: OrgRole) -> Membership:
        """Add a member or change their role; raises `LastOwnerError` and `MembershipConflict`."""
        ...

    async def remove_member(self, org_id: OrgId, user_id: str) -> None:
        """Remove a member; raises `LastOwnerError` and `MembershipConflict`."""
        ...

    async def get_billing(self, org_id: OrgId) -> Mapping[str, object] | None:
        """The org's stored billing state, or `None` before any was written."""
        ...

    async def put_billing(self, org_id: OrgId, state: Mapping[str, object], *, event_created: datetime) -> bool:
        """Store billing state unless a newer event already wrote it; False when stale."""
        ...


class KmsClient(Protocol):
    """The three KMS calls the pooled key provider makes on the product's one shared CMK.

    Signatures are boto3's, PascalCase keywords included, and each keyword is one boto3 and
    the `mypy_boto3_kms` stubs accept, so a stub-typed boto3 KMS client satisfies the
    protocol with no adapter and a test can pass a three-method fake. Without the stubs a
    bare `boto3.client("kms")` is untyped and pyright refuses it here; build the client with
    `webbpulse.tenancy.boto3_kms_client` instead, which is typed at the source. Key creation,
    aliases and key deletion are deliberately absent: no tenancy code path may call them.
    """

    def generate_data_key_without_plaintext(
        self,
        *,
        KeyId: str,
        KeySpec: Literal["AES_256"],
        EncryptionContext: Mapping[str, str],
    ) -> Mapping[str, object]:
        """Generate a 256-bit key returned only as a `CiphertextBlob` under `KeyId`."""
        ...

    def decrypt(
        self,
        *,
        CiphertextBlob: bytes,
        EncryptionContext: Mapping[str, str],
        KeyId: str,
    ) -> Mapping[str, object]:
        """Decrypt a ciphertext blob, pinned to `KeyId` and the encryption context."""
        ...

    def rotate_key_on_demand(self, *, KeyId: str) -> Mapping[str, object]:
        """Rotate the shared CMK's key material now; never scheduled."""
        ...


class KekRef(BaseModel):
    """Which KEK version of an org a value is, or will be, sealed under.

    Attributes:
        org_id: The org the KEK belongs to.
        mode: How the KEK is protected; `pooled` for every org today.
        version: The KEK version, from 1.
        kid: The SealedSecret v1 key id, `kek/<org_id>/<version>`.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    mode: KeyMode
    version: int
    kid: str

    @field_validator("org_id")
    @classmethod
    def _check_org_id(cls, value: str) -> str:
        """Hold `org_id` to the canonical ULID form."""
        return parse_org_id(value)

    @field_validator("version")
    @classmethod
    def _check_version(cls, value: int) -> int:
        """Hold `version` to a positive version number."""
        if value < 1:
            msg = "A KEK version starts at 1."
            raise ValueError(msg)
        return value


class WrappedKek(BaseModel):
    """One key-store item: an org's KEK, wrapped by the product's shared CMK.

    Attributes:
        org_id: The org the KEK belongs to.
        version: The KEK version, from 1.
        wrapped: The KMS `CiphertextBlob` of the 32-byte KEK, made under the encryption
            context `{org_id, product, purpose="kek"}`. Never the plaintext.
        cmk_arn: The shared CMK that wrapped it.
        created_at: When the version was written.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    version: int
    wrapped: bytes
    cmk_arn: str
    created_at: datetime

    @field_validator("org_id")
    @classmethod
    def _check_org_id(cls, value: str) -> str:
        """Hold `org_id` to the canonical ULID form."""
        return parse_org_id(value)

    @field_validator("version")
    @classmethod
    def _check_version(cls, value: int) -> int:
        """Hold `version` to a positive version number."""
        if value < 1:
            msg = "A KEK version starts at 1."
            raise ValueError(msg)
        return value


class ShredReceipt(BaseModel):
    """What a crypto-shred removed and when its data becomes unrecoverable.

    Attributes:
        org_id: The shredded org.
        mode: The org's key mode.
        versions_deleted: How many KEK versions were deleted.
        shredded_at: When the KEK items were deleted.
        unrecoverable_by: `shredded_at` plus the key store's point-in-time recovery window,
            after which no copy of any KEK version exists.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    mode: KeyMode
    versions_deleted: int
    shredded_at: datetime
    unrecoverable_by: datetime


class KekStore(Protocol):
    """The key-store table: one `<org_id>#KEK` item per KEK version, written by the service role."""

    async def get(self, org_id: OrgId, version: int | None = None) -> WrappedKek | None:
        """One KEK version, or `None` when absent; the latest, or `OrgShredded`, when `version` is `None`."""
        ...

    async def put_new(self, kek: WrappedKek) -> bool:
        """Write a KEK version unless it exists; False when it does, `OrgShredded` once shredded."""
        ...

    async def delete_all(self, org_id: OrgId) -> int:
        """Tombstone the org, then delete every KEK version, the crypto-shred; returns how many."""
        ...


class OrgKeyProvider(Protocol):
    """Where an org's KEK comes from: the `KeyMode` seam. Only the pooled provider is built."""

    @property
    def mode(self) -> KeyMode:
        """The key mode this provider serves."""
        ...

    async def ensure_org_key(self, org_id: OrgId) -> KekRef:
        """Provision the org's first KEK, or return its latest one when it already exists."""
        ...

    async def current(self, org_id: OrgId) -> tuple[KekRef, bytes]:
        """The org's latest KEK and its plaintext, for sealing; raises `OrgKeyMissing`."""
        ...

    async def resolve(self, org_id: OrgId, kid: str) -> bytes:
        """The plaintext of any live KEK version of the org named by `kid`, for opening."""
        ...

    async def rotate(self, org_id: OrgId) -> KekRef:
        """Write the next KEK version; older versions keep opening. On demand only."""
        ...

    async def shred(self, org_id: OrgId) -> ShredReceipt:
        """Delete every KEK version of the org, making its sealed data unrecoverable."""
        ...


class AuditSink(Protocol):
    """Where org-scoped audit events go: `webbpulse.audit` in TF, the Audit Log API in Omnissiah."""

    async def emit(
        self,
        org_id: OrgId,
        *,
        actor: str,
        action: str,
        target: str,
        detail: Mapping[str, str],
    ) -> None:
        """Record one audit event in the org's log."""
        ...


class WebhookEventStore(Protocol):
    """One-shot claims on webhook event ids, so a redelivered event is processed once."""

    async def claim(self, provider: str, event_id: str) -> bool:
        """Claim the event; False when it was already claimed."""
        ...

    async def release(self, provider: str, event_id: str) -> None:
        """Forget a claim, so a redelivery of an event whose processing failed is processed."""
        ...
