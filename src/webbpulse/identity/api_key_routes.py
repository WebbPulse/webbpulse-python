"""A mountable FastAPI router for tenant API-key management: create, list, rotate and revoke.

Built on `webbpulse.identity.api_keys`, so the plaintext is minted there, returned exactly once
in the create or rotate response, and stored only as its hash. Every lookup is by the tenant
the injected principal resolved, and by the owner the path names when the router is bound to
one, so a key id from another tenant or another owner answers 404, exactly as an unknown id
does.

Mounting it for keys bound to a project, with the scopes a caller may grant derived from its
role rather than handed the whole vocabulary, so a member cannot mint an admin's key::

    from webbpulse.identity.api_key_routes import principal_from_org_context, router as api_key_router

    ROLE_SCOPES = {"owner": INGEST_SCOPES, "admin": INGEST_SCOPES, "member": {"ingest:read"}}

    async def principal(ctx: OrgContext = Depends(org_context)) -> ApiKeyPrincipal:
        return principal_from_org_context(ctx, scopes_by_role=ROLE_SCOPES)

    app.include_router(
        api_key_router(
            store=key_store, principal=principal, scopes=INGEST_SCOPES,
            owner_param="project_id", owner_check=project_in_org,
        ),
        prefix="/orgs/{org_id}/projects/{project_id}",
    )

That serves `POST`, `GET` and `DELETE` under `/orgs/{org_id}/projects/{project_id}/api-keys`,
plus `POST .../api-keys/{key_id}/rotate`. The `GET` answers one page, `{"items": [...],
"next_cursor": ...}`, and takes `limit` and `cursor` query parameters for the next.
"""

import logging
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import TYPE_CHECKING, Final, Literal, Protocol, Self

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from webbpulse.dynamodb import MAX_START_KEY_LENGTH, InvalidStartKey
from webbpulse.http import CursorPage
from webbpulse.identity.api_keys import (
    KIND_USER,
    MAX_TENANT_PAGE_SIZE,
    TENANT_PAGE_SIZE,
    ApiKeyRecord,
    ApiKeyStore,
    KeyFormat,
    MintedApiKey,
    mint,
)
from webbpulse.messages import forbidden, not_found

if TYPE_CHECKING:  # pragma: no cover
    from webbpulse.tenancy.core import OrgContext

__all__ = [
    "API_KEYS_PATH",
    "DEFAULT_MANAGE_PERMISSION",
    "DEFAULT_MAX_GRACE_SECONDS",
    "ApiKeyAction",
    "ApiKeyChange",
    "ApiKeyCreateRequest",
    "ApiKeyCreatedResponse",
    "ApiKeyEvent",
    "ApiKeyHook",
    "ApiKeyOwnerCheck",
    "ApiKeyPage",
    "ApiKeyPermissionCheck",
    "ApiKeyPrincipal",
    "ApiKeyRotateRequest",
    "ApiKeyView",
    "principal_from_org_context",
    "require_permission",
    "router",
]

_log = logging.getLogger(__name__)

API_KEYS_PATH: Final = "/api-keys"
"""The collection path the router serves, relative to the prefix it is mounted under."""

DEFAULT_MANAGE_PERMISSION: Final = "org:manage"
"""The shared tenancy permission the default check requires: owners and admins hold it."""

DEFAULT_MAX_GRACE_SECONDS: Final = 7 * 24 * 60 * 60
"""The longest rotation grace period a request may ask for, unless the router is told otherwise."""

NAME_MAX_LENGTH: Final = 200
"""The longest key name a create request may carry."""

FORBIDDEN_ERROR_CODE: Final = "FORBIDDEN"
NOT_FOUND_ERROR_CODE: Final = "NOT_FOUND"
CONFLICT_ERROR_CODE: Final = "CONFLICT"
VALIDATION_ERROR_CODE: Final = "VALIDATION_ERROR"

ApiKeyAction = Literal["create", "list", "revoke", "rotate", "rotate_others"]
"""What a caller is asking the router to do, as the permission check sees it.

`rotate_others` is asked in addition to `rotate` when the key acts as a different user than
the caller, because its replacement keeps acting as that user.
"""

ApiKeyChange = Literal["created", "revoked", "rotated"]
"""What a hook is being told happened, or is about to."""


@dataclass(frozen=True, slots=True)
class ApiKeyPrincipal:
    """Who is managing keys, and inside which tenant, as the product's resolver decides.

    Attributes:
        tenant_id: The tenant every lookup and every new key is bound to.
        user_id: The subject a key created by this principal acts as. A product minting
            service keys sets this to its own service subject.
        permissions: What the principal may do in the tenant, checked by the default
            `require_permission`.
        scopes: The scopes the principal holds. With the escalation guard on, a new key may
            carry only these.
        kind: The `kind` a key created by this principal is stored with.
        created_by: Who is recorded as the creator when that differs from `user_id`.
    """

    tenant_id: str
    user_id: str
    permissions: frozenset[str] = frozenset()
    scopes: frozenset[str] = frozenset()
    kind: str = KIND_USER
    created_by: str | None = None


@dataclass(frozen=True, slots=True)
class ApiKeyEvent:
    """A key change, handed to the product's hooks so it can record its own audit event.

    Never carries a plaintext.

    Attributes:
        change: What happened, or is about to.
        principal: Who made the change.
        record: The key created, revoked or, for a rotation, the replacement.
        previous: For a rotation, the key being replaced. `None` otherwise.
        grace_seconds: For a rotation, how long the replaced key keeps working. Zero otherwise.
    """

    change: ApiKeyChange
    principal: ApiKeyPrincipal
    record: ApiKeyRecord
    previous: ApiKeyRecord | None = None
    grace_seconds: int = 0

    @property
    def tenant_id(self) -> str:
        """The tenant the key belongs to."""
        return self.record.tenant_id

    @property
    def owner_id(self) -> str:
        """The owner below the tenant the key is bound to, or empty."""
        return self.record.owner_id

    @property
    def key_id(self) -> str:
        """The key's id."""
        return self.record.revoke_handle


class ApiKeyPermissionCheck(Protocol):
    """Decides whether a principal may take an action on its tenant's keys."""

    def __call__(self, principal: ApiKeyPrincipal, action: ApiKeyAction, /) -> bool | Awaitable[bool]:
        """Whether `principal` may take `action`.

        Args:
            principal: The resolved principal.
            action: The action requested.

        Returns:
            True to allow, or an awaitable resolving to it.
        """
        ...


class ApiKeyOwnerCheck(Protocol):
    """Decides whether an owner id from the path exists inside the principal's tenant."""

    def __call__(self, principal: ApiKeyPrincipal, owner_id: str, /) -> bool | Awaitable[bool]:
        """Whether `owner_id` belongs to `principal.tenant_id`.

        Args:
            principal: The resolved principal.
            owner_id: The owner the path names.

        Returns:
            True when it does, or an awaitable resolving to it. False answers 404.
        """
        ...


class ApiKeyHook(Protocol):
    """An async callback told about a key change."""

    def __call__(self, event: ApiKeyEvent, /) -> Awaitable[None]:
        """Handle one key change.

        Args:
            event: The change.

        Returns:
            An awaitable completing when the hook is done.
        """
        ...


class ApiKeyCreateRequest(BaseModel):
    """The body of a create request.

    Attributes:
        name: A label to recognise the key by in a list.
        scopes: The scopes the key carries, each from the router's vocabulary.
        expires_at: When the key stops working. `None` never expires; a past time is refused.
        key_format: The plaintext's shape. `None` uses the router's default.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(default="", max_length=NAME_MAX_LENGTH)
    scopes: list[str] = Field(min_length=1)
    expires_at: datetime | None = None
    key_format: KeyFormat | None = None


class ApiKeyRotateRequest(BaseModel):
    """The body of a rotate request.

    Attributes:
        grace_seconds: How long the replaced key keeps working. Zero revokes it at once.
    """

    model_config = ConfigDict(extra="forbid")

    grace_seconds: int = Field(default=0, ge=0)


class ApiKeyView(BaseModel):
    """One key as a listing shows it: never the secret, never its hash.

    Attributes:
        key_id: The id to revoke or rotate the key by.
        name: The key's label.
        prefix: The clear-text fragment that tells two keys apart.
        key_format: The plaintext's shape.
        scopes: The scopes the key was minted with.
        owner_id: The owner below the tenant the key is bound to, or empty.
        kind: The product's label for the key.
        created_at: When it was minted.
        expires_at: When it stops working, or `None`.
        last_used_at: When it last authenticated, or empty.
        revoked_at: When it was revoked, or empty.
        created_by: Who minted it: the recorded creator, or the user the key acts as when none
            was recorded apart from them. After a rotation, whoever asked for the rotation.
    """

    key_id: str
    name: str
    prefix: str
    key_format: KeyFormat
    scopes: list[str]
    owner_id: str
    kind: str
    created_at: str
    expires_at: datetime | None
    last_used_at: str
    revoked_at: str
    created_by: str | None = None

    @classmethod
    def from_record(cls, record: ApiKeyRecord) -> Self:
        """Build the view of a stored record.

        Args:
            record: The stored key.

        Returns:
            The view.
        """
        return cls(
            key_id=record.revoke_handle,
            name=record.name,
            prefix=record.prefix,
            key_format=record.key_format,
            scopes=list(record.scopes),
            owner_id=record.owner_id,
            kind=record.kind,
            created_at=record.created_at,
            expires_at=datetime.fromtimestamp(record.expires_at, UTC) if record.expires_at else None,
            last_used_at=record.last_used_at,
            revoked_at=record.revoked_at,
            created_by=record.created_by or record.user_id or None,
        )


class ApiKeyPage(CursorPage[ApiKeyView]):
    """One page of a listing and the cursor for the next, the `GET /api-keys` body.

    Attributes:
        items: The page's keys, oldest first.
        next_cursor: The `cursor` that fetches the next page, or `None` at the end.
    """


class ApiKeyCreatedResponse(ApiKeyView):
    """A key at the one moment its plaintext is shown.

    Attributes:
        secret: The plaintext key. Returned in this response and never again.
    """

    secret: str

    @classmethod
    def from_minted(cls, minted: MintedApiKey) -> Self:
        """Build the response for a freshly minted key.

        Args:
            minted: The minted key and its record.

        Returns:
            The view plus the plaintext.
        """
        return cls(**ApiKeyView.from_record(minted.record).model_dump(), secret=minted.plaintext)


def require_permission(permission: str = DEFAULT_MANAGE_PERMISSION) -> ApiKeyPermissionCheck:
    """A permission check allowing every action to a principal holding `permission`.

    Args:
        permission: The permission required, defaulting to the shared tenancy model's
            `org:manage`, which owners and admins hold.

    Returns:
        The check.
    """

    def check(principal: ApiKeyPrincipal, action: ApiKeyAction, /) -> bool:
        """Whether the principal holds the permission, whatever the action.

        Args:
            principal: The resolved principal.
            action: The action requested, ignored: one permission gates them all.

        Returns:
            True when the principal holds `permission`.
        """
        del action
        return permission in principal.permissions

    return check


def principal_from_org_context(
    ctx: "OrgContext",
    *,
    scopes_by_role: Mapping[str, Iterable[str]],
    kind: str = KIND_USER,
) -> ApiKeyPrincipal:
    """Build a principal from the shared tenancy model's `OrgContext`.

    The scopes the principal holds come from its role, never from the router's whole
    vocabulary: they are the escalation guard's ceiling, so handing every caller the full set
    would let a member mint, or rotate into, a key carrying scopes only an admin should grant.

    Args:
        ctx: The caller's org membership.
        scopes_by_role: The scopes each role may grant. A role missing from it holds none.
        kind: The `kind` new keys are stored with.

    Returns:
        A principal in the context's org, acting as its user, holding its role's permissions
        and its role's scopes.
    """
    from webbpulse.tenancy.core import ROLE_PERMISSIONS  # noqa: PLC0415

    return ApiKeyPrincipal(
        tenant_id=str(ctx.org_id),
        user_id=ctx.user_id,
        permissions=frozenset(ROLE_PERMISSIONS[ctx.role]),
        scopes=frozenset(scopes_by_role.get(ctx.role, ())),
        kind=kind,
    )


def _refusal(status_code: int, message: str, error_code: str) -> HTTPException:
    """An `HTTPException` with the package's `message` and `error_code` body."""
    return HTTPException(status_code=status_code, detail={"message": message, "error_code": error_code})


def _not_found() -> HTTPException:
    """The one 404 for an unknown, foreign, revoked or expired key."""
    return _refusal(404, not_found("API key"), NOT_FOUND_ERROR_CODE)


def _conflict() -> HTTPException:
    """The 409 for a key that rotation has already replaced."""
    return _refusal(409, "This API key has already been rotated.", CONFLICT_ERROR_CODE)


def _forbidden_scopes() -> HTTPException:
    """The 403 for a key carrying scopes the caller does not hold."""
    return _refusal(403, forbidden("grant", "scopes you do not hold"), FORBIDDEN_ERROR_CODE)


def _invalid(message: str) -> HTTPException:
    """A 422 for a request that is well-formed but not acceptable."""
    return _refusal(422, message, VALIDATION_ERROR_CODE)


async def _maybe_await(value: bool | Awaitable[bool]) -> bool:
    """Resolve a check's answer whether it returned a value or an awaitable."""
    if isinstance(value, bool):
        return value
    return await value


@dataclass(frozen=True, slots=True)
class _Config:
    """Everything `router` was configured with, shared by its handlers."""

    store: ApiKeyStore
    scopes: frozenset[str]
    permission_check: ApiKeyPermissionCheck
    owner_param: str | None
    owner_check: ApiKeyOwnerCheck | None
    before_change: ApiKeyHook | None
    on_change: ApiKeyHook | None
    default_format: KeyFormat
    allowed_formats: frozenset[KeyFormat]
    enforce_held_scopes: bool
    max_grace_seconds: int
    clock: Callable[[], datetime]

    async def authorize(self, request: Request, principal: ApiKeyPrincipal, action: ApiKeyAction) -> str:
        """Refuse a principal that may not act, and resolve the owner the path names.

        Args:
            request: The request, for the owner path parameter.
            principal: The resolved principal.
            action: The action requested.

        Returns:
            The owner id, or empty when the router is not bound to an owner.

        Raises:
            HTTPException: 404 for a principal with no tenant or an owner outside it, 403 for
                a principal the permission check refuses. The permission check runs first, so
                a caller who may not manage keys learns nothing about which owners exist.
        """
        if not principal.tenant_id:
            raise _not_found()
        await self.permit(principal, action)
        owner_id = ""
        if self.owner_param is not None:
            owner_id = str(request.path_params.get(self.owner_param, "") or "")
            if not owner_id:
                raise _not_found()
            if self.owner_check is not None and not await _maybe_await(self.owner_check(principal, owner_id)):
                raise _not_found()
        return owner_id

    async def permit(self, principal: ApiKeyPrincipal, action: ApiKeyAction) -> None:
        """Refuse a principal the permission check refuses for `action`.

        Args:
            principal: The resolved principal.
            action: The action requested.

        Raises:
            HTTPException: 403 when the check refuses.
        """
        if not await _maybe_await(self.permission_check(principal, action)):
            raise _refusal(403, forbidden("manage", "API keys"), FORBIDDEN_ERROR_CODE)

    async def live_key(self, principal: ApiKeyPrincipal, owner_id: str, key_id: str) -> ApiKeyRecord:
        """The usable key `key_id` names inside the principal's tenant and owner.

        Args:
            principal: The resolved principal.
            owner_id: The owner the path names, or empty.
            key_id: The key id from the path.

        Returns:
            The record, read consistently by its hash after the id lookup, so a key revoked a
            moment ago is not acted on through a stale index entry.

        Raises:
            HTTPException: 404 for an unknown, foreign, revoked or expired key alike.
        """
        indexed = await run_in_threadpool(self.store.get_by_id, principal.tenant_id, key_id)
        if indexed is None:
            raise _not_found()
        record = await run_in_threadpool(self.store.get, indexed.key_hash)
        if (
            record is None
            or record.tenant_id != principal.tenant_id
            or record.owner_id != owner_id
            or not record.is_usable(now=self.clock())
        ):
            raise _not_found()
        return record

    async def before(self, event: ApiKeyEvent) -> None:
        """Run the pre-change hook, letting its exception abort the change."""
        if self.before_change is not None:
            await self.before_change(event)

    async def after(self, event: ApiKeyEvent) -> None:
        """Run the post-change hook, logging rather than raising its failure.

        The change has already happened, and for a create the response carries the only copy
        of the plaintext, so a hook failure must not turn it into an error.
        """
        if self.on_change is None:
            return
        try:
            await self.on_change(event)
        except Exception:
            _log.exception("An API key on_change hook failed after the %s of key %s.", event.change, event.key_id)


def router(
    *,
    store: ApiKeyStore,
    principal: Callable[..., ApiKeyPrincipal | Awaitable[ApiKeyPrincipal]],
    scopes: frozenset[str],
    permission_check: ApiKeyPermissionCheck | None = None,
    owner_param: str | None = None,
    owner_check: ApiKeyOwnerCheck | None = None,
    before_change: ApiKeyHook | None = None,
    on_change: ApiKeyHook | None = None,
    default_format: KeyFormat = KeyFormat.PREFIXED,
    allowed_formats: frozenset[KeyFormat] | None = None,
    enforce_held_scopes: bool = True,
    max_grace_seconds: int = DEFAULT_MAX_GRACE_SECONDS,
    clock: Callable[[], datetime] | None = None,
) -> APIRouter:
    """Build the API-key management router.

    Routes, relative to the prefix it is mounted under:

    - `POST /api-keys`: create. 201 with the plaintext in `secret`, shown this once.
    - `GET /api-keys`: one page of the tenant's (and owner's) keys, oldest first, revoked ones
      included, no secrets, as an `ApiKeyPage`. `limit` (1 to `MAX_TENANT_PAGE_SIZE`, default
      `TENANT_PAGE_SIZE`) bounds the page and `cursor`, a previous page's `next_cursor`,
      continues the listing. A page can hold fewer keys than `limit` and still carry a cursor;
      only a `null` cursor ends it.
    - `POST /api-keys/{key_id}/rotate`: mint a replacement with the same owner, scopes and
      format, and revoke the old key now or after `grace_seconds`. 201 with the new secret.
    - `DELETE /api-keys/{key_id}`: revoke, effective on the very next verify. 204.

    Rotation keeps the old key's subject: the replacement acts as the same `user_id`, with the
    caller recorded as `created_by`. Rotating a key that acts as someone else also asks the
    permission check for `rotate_others`, and the escalation guard applies to the old key's
    scopes exactly as it does to a create. The old key is marked superseded in one conditional
    write, so a second rotation of it answers 409 rather than minting another live key.

    Refusals: 403 when the permission check refuses or a key's scopes exceed what the
    principal holds; 404 for an unknown, foreign-tenant, foreign-owner, revoked or expired key
    id alike; 409 for a key already rotated; 422 for an unknown scope, a disallowed format, a
    past expiry, a grace period longer than `max_grace_seconds`, or a listing `cursor` that is
    malformed or was minted for another tenant or owner.

    Args:
        store: The key store, normally a `DynamoApiKeyStore` over the `api-keys` table.
        principal: A FastAPI dependency resolving the caller. It decides the tenant, so it is
            where authentication and tenant membership are enforced.
        scopes: The scope vocabulary a key may carry.
        permission_check: Gates every action. Defaults to `require_permission()`, which needs
            the shared tenancy model's `org:manage`.
        owner_param: A path parameter naming the owner keys are bound to, such as
            `project_id`. `None` manages the tenant's own keys, the ones with no owner.
        owner_check: Confirms the path's owner belongs to the principal's tenant. Required
            with `owner_param`, because an owner id taken from the path is otherwise trusted as
            given. A product whose `principal` dependency already checks the owner passes a
            check that returns True.
        before_change: Awaited before a key is written or revoked. Its exception aborts the
            change and propagates, so an `HTTPException` it raises is the response.
        on_change: Awaited after a change. Its exception is logged and swallowed.
        default_format: The `KeyFormat` a create request that names none gets.
        allowed_formats: The formats a create request may name. Defaults to `default_format`
            alone.
        enforce_held_scopes: Refuse a key carrying a scope the principal does not hold.
        max_grace_seconds: The longest rotation grace period a request may ask for.
        clock: The current time, as a seam for tests. Defaults to UTC now.

    Returns:
        The router.

    Raises:
        ValueError: When `owner_param` is set without an `owner_check`.
    """
    if owner_param is not None and owner_check is None:
        msg = "A router bound to owner_param needs an owner_check to confirm the owner is the tenant's."
        raise ValueError(msg)
    config = _Config(
        store=store,
        scopes=frozenset(scopes),
        permission_check=permission_check if permission_check is not None else require_permission(),
        owner_param=owner_param,
        owner_check=owner_check,
        before_change=before_change,
        on_change=on_change,
        default_format=default_format,
        allowed_formats=allowed_formats if allowed_formats is not None else frozenset({default_format}),
        enforce_held_scopes=enforce_held_scopes,
        max_grace_seconds=max_grace_seconds,
        clock=clock if clock is not None else partial(datetime.now, UTC),
    )
    api_router = APIRouter()

    async def create_key(
        request: Request,
        body: ApiKeyCreateRequest,
        caller: ApiKeyPrincipal = Depends(principal),
    ) -> ApiKeyCreatedResponse:
        """Mint a key and return its plaintext, once."""
        owner_id = await config.authorize(request, caller, "create")
        requested = frozenset(scope.strip() for scope in body.scopes)
        unknown = sorted(requested - config.scopes)
        if unknown:
            msg = f"Unknown scopes: {', '.join(unknown)}."
            raise _invalid(msg)
        if config.enforce_held_scopes and not requested <= caller.scopes:
            raise _forbidden_scopes()
        key_format = body.key_format if body.key_format is not None else config.default_format
        if key_format not in config.allowed_formats:
            msg = f"Key format {key_format.value} is not allowed here."
            raise _invalid(msg)
        expires_at = body.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            if expires_at <= config.clock():
                msg = "expires_at must be in the future."
                raise _invalid(msg)
        minted = mint(
            user_id=caller.user_id,
            tenant_id=caller.tenant_id,
            scopes=requested,
            name=body.name,
            expires_at=expires_at,
            kind=caller.kind,
            created_by=caller.created_by,
            key_format=key_format,
            owner_id=owner_id,
        )
        event = ApiKeyEvent(change="created", principal=caller, record=minted.record)
        await config.before(event)
        await run_in_threadpool(config.store.put, minted.record)
        await config.after(event)
        return ApiKeyCreatedResponse.from_minted(minted)

    async def list_keys(
        request: Request,
        caller: ApiKeyPrincipal = Depends(principal),
        limit: int = Query(TENANT_PAGE_SIZE, ge=1, le=MAX_TENANT_PAGE_SIZE),
        cursor: str | None = Query(None, max_length=MAX_START_KEY_LENGTH),
    ) -> ApiKeyPage:
        """List one page of the tenant's keys for this owner, without secrets."""
        owner_id = await config.authorize(request, caller, "list")
        try:
            page = await run_in_threadpool(
                partial(
                    config.store.list_page_for_tenant,
                    caller.tenant_id,
                    cursor=cursor or None,
                    limit=limit,
                    owner_id=owner_id,
                )
            )
        except InvalidStartKey:
            msg = "The cursor does not belong to this listing."
            raise _invalid(msg) from None
        return ApiKeyPage(
            items=[
                ApiKeyView.from_record(record)
                for record in page.items
                if record.tenant_id == caller.tenant_id and record.owner_id == owner_id
            ],
            next_cursor=page.next_cursor,
        )

    async def rotate_key(
        request: Request,
        key_id: str,
        body: ApiKeyRotateRequest = Body(default_factory=ApiKeyRotateRequest),
        caller: ApiKeyPrincipal = Depends(principal),
    ) -> ApiKeyCreatedResponse:
        """Replace a key, revoking the old one now or after a grace period."""
        owner_id = await config.authorize(request, caller, "rotate")
        if body.grace_seconds > config.max_grace_seconds:
            msg = f"grace_seconds may be at most {config.max_grace_seconds}."
            raise _invalid(msg)
        previous = await config.live_key(caller, owner_id, key_id)
        if previous.is_superseded:
            raise _conflict()
        if previous.user_id != caller.user_id:
            await config.permit(caller, "rotate_others")
        if config.enforce_held_scopes and not frozenset(previous.scopes) <= caller.scopes:
            raise _forbidden_scopes()
        minted = mint(
            user_id=previous.user_id,
            tenant_id=previous.tenant_id,
            scopes=previous.scopes,
            name=previous.name,
            expires_at=previous.expires_at or None,
            kind=previous.kind,
            created_by=caller.created_by or caller.user_id,
            metadata=previous.metadata,
            key_format=previous.key_format,
            owner_id=previous.owner_id,
        )
        event = ApiKeyEvent(
            change="rotated",
            principal=caller,
            record=minted.record,
            previous=previous,
            grace_seconds=body.grace_seconds,
        )
        await config.before(event)
        await run_in_threadpool(config.store.put, minted.record)
        grace_end: int | None = None
        if body.grace_seconds:
            grace_end = int((config.clock() + timedelta(seconds=body.grace_seconds)).timestamp())
            if previous.expires_at:
                grace_end = min(grace_end, previous.expires_at)
        retired = await run_in_threadpool(
            partial(
                config.store.supersede,
                previous.key_hash,
                rotated_to=minted.record.revoke_handle,
                expires_at=grace_end,
            )
        )
        if retired is None:
            await run_in_threadpool(config.store.revoke, minted.record.key_hash)
            raise _conflict()
        await config.after(event)
        return ApiKeyCreatedResponse.from_minted(minted)

    async def revoke_key(
        request: Request,
        key_id: str,
        caller: ApiKeyPrincipal = Depends(principal),
    ) -> Response:
        """Revoke a key, effective on the next verify."""
        owner_id = await config.authorize(request, caller, "revoke")
        record = await config.live_key(caller, owner_id, key_id)
        event = ApiKeyEvent(change="revoked", principal=caller, record=record)
        await config.before(event)
        revoked = await run_in_threadpool(config.store.revoke, record.key_hash)
        if revoked is None:
            raise _not_found()
        current = await run_in_threadpool(config.store.get, record.key_hash)
        await config.after(ApiKeyEvent(change="revoked", principal=caller, record=current or revoked))
        return Response(status_code=204)

    api_router.add_api_route(API_KEYS_PATH, create_key, methods=["POST"], status_code=201)
    api_router.add_api_route(API_KEYS_PATH, list_keys, methods=["GET"])
    api_router.add_api_route(f"{API_KEYS_PATH}/{{key_id}}/rotate", rotate_key, methods=["POST"], status_code=201)
    api_router.add_api_route(f"{API_KEYS_PATH}/{{key_id}}", revoke_key, methods=["DELETE"], status_code=204)
    return api_router
