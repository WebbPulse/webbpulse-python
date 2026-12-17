"""A multi-tenant GitHub App install flow: bind each installation to an org, route by it.

One App serves every org. An org admin starts an install, which mints a signed, audience
pinned `state` naming the org and the admin; GitHub sends the browser back to the setup
callback with that `state`, an `installation_id` and a user authorization `code`. The
callback redeems the `state` once, refuses unless the signed-in session completing it is the
admin who started it, then proves with the `code` that the person who installed can reach
that installation on GitHub, since the `installation_id` is only a query parameter
anyone can forge. It reads the installation with the App JWT, so an id that is not this
App's is refused, and binds it to the org in an `InstallationStore`. A webhook delivery is verified with
`webbpulse.http.verify_hmac_signature`, resolved from its installation to the one org that
owns it, and handed to the product as `(org_id, event)`. A delivery for an installation no
org owns, one that was uninstalled, or one whose org is being deleted is dropped with a
logged reason and never reaches a product callback.

`InstallationStore` keeps one record per installation in an org-scoped table under
`GITHUB_INSTALLATION`, and the global installation-to-org lookup in the org directory as a
`github_installation` external link, so an installation can belong to only one org.

`github_install_router` serves the three routes. Uninstall, suspend and unsuspend events
update the record and call the product's hooks, so each product decides what to stop.

The App must have "Request user authorization (OAuth) during installation" turned on, its
Callback URL set to the setup route, and its OAuth client id and secret configured as
`GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`; `webbpulse.integrations.github.GitHubUserAccess`
reads them per callback and checks the `code`. A callback without a `code`, or whose `code`
GitHub refuses, or whose person cannot reach the installation, or that GitHub does not answer,
binds nothing.

This module needs the `github`, `fastapi` and `tenancy` extras.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import logging
import re
import secrets
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Literal, Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, JsonValue, TypeAdapter, ValidationError, field_validator

from webbpulse.http import SignatureMismatch, verify_hmac_signature
from webbpulse.http.webhook_signature import GITHUB_MAX_PAYLOAD_BYTES
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.identity.scopes import claims_or_api_key
from webbpulse.integrations.github import (
    AppInstallation,
    GitHubError,
    GitHubForbidden,
    GitHubNotFound,
    GitHubUnauthorized,
)
from webbpulse.messages import DEFAULT_MESSAGE, STATUS_MESSAGES
from webbpulse.security import ExpiredToken, InvalidToken, create_token, decode_token
from webbpulse.tenancy.core import (
    ExternalIdConflict,
    InvalidOrgId,
    Org,
    OrgContext,
    OrgDirectory,
    OrgId,
    OrgNotFound,
    OrgScopedTable,
    WebhookEventStore,
    can_in_org,
    parse_org_id,
)
from webbpulse.tenancy.fastapi import org_context_dependency, require_org_permission

__all__ = [
    "BIND_FRESHNESS_SKEW",
    "INSTALLATION_ENTITY",
    "INSTALL_PERMISSION",
    "INSTALL_STATE_AUDIENCE",
    "INSTALL_STATE_NONCE_PROVIDER",
    "INSTALL_STATE_TTL_SECONDS",
    "INVALID_DELIVERY_ERROR_CODE",
    "INVALID_SIGNATURE_ERROR_CODE",
    "OUTCOME_PARAM",
    "SERVICE_USER_ID",
    "WEBHOOK_UNAVAILABLE_ERROR_CODE",
    "BindOutcome",
    "DropReason",
    "GitHubEvent",
    "GitHubInstallHooks",
    "GitHubInstallUrls",
    "InstallState",
    "InstallStateError",
    "InstallStateSigner",
    "InstallUrl",
    "InstallationReader",
    "InstallationRecord",
    "InstallationRevoked",
    "InstallationStatus",
    "InstallationStore",
    "SetupOutcome",
    "UserInstallationAccess",
    "WebhookDisposition",
    "github_install_router",
    "service_context",
]

_log = logging.getLogger(__name__)

INSTALL_STATE_AUDIENCE: Final = "webbpulse.github-install"
"""The default audience a `state` is signed for, so no other token can be replayed as one."""

INSTALL_STATE_TTL_SECONDS: Final = 600
"""How long a `state` can be redeemed: ten minutes, an install flow rather than a session."""

INSTALL_STATE_NONCE_PROVIDER: Final = "github_install_state"
"""The provider a `state`'s nonce is claimed under in the `WebhookEventStore`."""

INSTALLATION_ENTITY: Final = "GITHUB_INSTALLATION"
"""The org-scoped entity installation records live under, sort key the installation id."""

INSTALL_PERMISSION: Final = "org:manage"
"""The org permission starting an install and redeeming its `state` both need."""

SERVICE_USER_ID: Final = "github-app"
"""The `user_id` of the context webhook handling reads and writes an org's records with."""

BIND_FRESHNESS_SKEW: Final = timedelta(minutes=2)
"""How far GitHub's clock may lag this one when dating an installation against its `state`."""

OUTCOME_PARAM: Final = "github_install"
"""The query parameter the setup callback's redirect carries its `SetupOutcome` in."""

INVALID_SIGNATURE_ERROR_CODE: Final = "invalid_signature"
"""The error code of the 401 for a webhook delivery whose signature does not verify."""

INVALID_DELIVERY_ERROR_CODE: Final = "invalid_delivery"
"""The error code of the 400 for a signed delivery with no event name or a non-object body."""

WEBHOOK_UNAVAILABLE_ERROR_CODE: Final = "webhook_unavailable"
"""The error code of the 503 while no webhook secret is configured."""

_PAYLOAD_TOO_LARGE_ERROR_CODE: Final = "payload_too_large"

_APP_SLUG: Final = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")

_INSTALLATION_ID: Final = re.compile(r"^[1-9][0-9]{0,19}$")

_PAGE_SIZE: Final = 100

_MIN_SECRET_BYTES: Final = 32

_LIFECYCLE_ACTIONS: Final = frozenset({"deleted", "suspend", "unsuspend"})

_GONE_STATUSES: Final = frozenset({"deleting", "deleted"})

_PAYLOAD: Final = TypeAdapter(dict[str, JsonValue])

InstallationStatus = Literal["active", "suspended", "deleted"]

BindOutcome = Literal["installed", "updated"]

SetupOutcome = Literal[
    "installed",
    "updated",
    "requested",
    "invalid_state",
    "forbidden",
    "not_found",
    "stale",
    "taken",
    "revoked",
    "unavailable",
]

DropReason = Literal[
    "no_installation",
    "unknown_installation",
    "org_deleted",
    "revoked",
    "suspended",
]


def _utcnow() -> datetime:
    """The current time, in UTC.

    Returns:
        The current UTC time.
    """
    return datetime.now(UTC)


def service_context(org: Org) -> OrgContext:
    """The context webhook handling acts in on behalf of the App, in one org.

    Args:
        org: The org that owns the installation.

    Returns:
        An owner-role context whose `user_id` is `SERVICE_USER_ID`.
    """
    return OrgContext(org=org, user_id=SERVICE_USER_ID, role="owner")


class InstallStateError(Exception):
    """A `state` was absent, malformed, expired, already redeemed or signed for another use.

    Every failure is this one exception with no detail, since the caller is unauthenticated
    and is not owed the difference between an expired `state` and a forged one.
    """


@dataclass(frozen=True, slots=True)
class InstallState:
    """The claims of a valid `state`.

    Attributes:
        org_id: The org the install binds to.
        user_id: The admin who started the install.
        nonce: The single-use value redemption claims.
        issued_at: When the install started.
    """

    org_id: OrgId
    user_id: str
    nonce: str
    issued_at: datetime


class InstallStateSigner:
    """Mints and redeems the signed `state` that carries an org through the install redirect.

    The callback is reached by a browser GitHub redirected, with no session, so the `state`
    is what names the org and the admin and must be unforgeable. Its nonce is claimed only
    when the callback redeems it, so an abandoned install leaves nothing behind and a
    redeemed `state` cannot be redeemed again, even from browser history inside its TTL.
    """

    def __init__(
        self,
        secret: str,
        nonces: WebhookEventStore,
        *,
        audience: str = INSTALL_STATE_AUDIENCE,
        ttl_seconds: int = INSTALL_STATE_TTL_SECONDS,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        """Sign with `secret` and claim nonces in `nonces`.

        Args:
            secret: The application secret the `state` is signed with.
            nonces: Where a redeemed nonce is claimed; its claim must outlive `ttl_seconds`.
            audience: The audience the `state` is pinned to, one per App.
            ttl_seconds: How long a `state` can be redeemed.
            clock: The current time, injectable for tests.

        Raises:
            ValueError: When `secret` is shorter than 32 bytes, `audience` is empty or
                `ttl_seconds` is not positive.
        """
        if not secret:
            msg = "An install state needs a signing secret."
            raise ValueError(msg)
        if len(secret.encode()) < _MIN_SECRET_BYTES:
            msg = f"The install state secret must be at least {_MIN_SECRET_BYTES} bytes."
            raise ValueError(msg)
        if not audience:
            msg = "An install state needs an audience."
            raise ValueError(msg)
        if ttl_seconds <= 0:
            msg = "ttl_seconds must be positive."
            raise ValueError(msg)
        self._secret = secret
        self.nonces = nonces
        self.audience = audience
        self.ttl_seconds = ttl_seconds
        self.clock = clock

    def __repr__(self) -> str:
        """A representation that leaves the signing secret out.

        Returns:
            The class name and audience.
        """
        return f"{type(self).__name__}(audience={self.audience!r})"

    def mint(self, org_id: OrgId, user_id: str) -> str:
        """Sign a `state` binding the next install to `org_id`, started by `user_id`.

        Args:
            org_id: The org the install binds to.
            user_id: The admin starting the install.

        Returns:
            The signed `state`.

        Raises:
            ValueError: When `user_id` is empty.
        """
        if not user_id:
            msg = "An install state needs the user who started it."
            raise ValueError(msg)
        return create_token(
            {"org_id": parse_org_id(org_id), "user_id": user_id, "nonce": secrets.token_urlsafe(16)},
            self._secret,
            expires_in=timedelta(seconds=self.ttl_seconds),
            audience=self.audience,
            now=self.clock(),
        )

    def read(self, state: str | None) -> InstallState:
        """The claims of a valid `state`, without redeeming it.

        Args:
            state: The `state` GitHub sent back.

        Returns:
            Its claims.

        Raises:
            InstallStateError: When `state` is absent, expired, forged or malformed.
        """
        if not state:
            msg = "missing state"
            raise InstallStateError(msg)
        try:
            claims = decode_token(
                state,
                self._secret,
                audience=self.audience,
                require=["exp", "iat", "org_id", "user_id", "nonce"],
                leeway=_clock_leeway(self.clock()),
            )
            org_id = parse_org_id(claims["org_id"])
        except (ExpiredToken, InvalidToken, InvalidOrgId) as exc:
            msg = "invalid state"
            raise InstallStateError(msg) from exc
        user_id, nonce = claims["user_id"], claims["nonce"]
        issued_at, expires_at = claims["iat"], claims["exp"]
        if not (isinstance(user_id, str) and user_id and isinstance(nonce, str) and nonce):
            msg = "invalid state"
            raise InstallStateError(msg)
        if not (isinstance(issued_at, int) and isinstance(expires_at, int)):
            msg = "invalid state"
            raise InstallStateError(msg)
        now = self.clock().timestamp()
        if expires_at <= now or issued_at > now:
            msg = "invalid state"
            raise InstallStateError(msg)
        return InstallState(
            org_id=org_id,
            user_id=user_id,
            nonce=nonce,
            issued_at=datetime.fromtimestamp(issued_at, UTC),
        )

    async def redeem(self, state: str | None) -> InstallState:
        """The claims of a valid `state` that was never redeemed, claiming it now.

        Args:
            state: The `state` GitHub sent back.

        Returns:
            Its claims.

        Raises:
            InstallStateError: When `state` is invalid or was already redeemed.
        """
        claims = self.read(state)
        if not await self.nonces.claim(INSTALL_STATE_NONCE_PROVIDER, claims.nonce):
            msg = "state already redeemed"
            raise InstallStateError(msg)
        return claims


def _clock_leeway(now: datetime) -> float:
    """The leeway that lets PyJWT accept a token judged against an injected clock.

    PyJWT checks `exp` and `iat` against the real clock, so the leeway is the distance to the
    injected one; the signer then checks both against the injected clock itself.

    Args:
        now: The signer's current time.

    Returns:
        Seconds of leeway, never negative.
    """
    return abs((_utcnow() - now).total_seconds())


class InstallationRecord(BaseModel):
    """One installation bound to one org.

    Attributes:
        installation_id: GitHub's installation id.
        org_id: The org that owns it.
        account_login: The GitHub account the App is installed on.
        account_type: `Organization` or `User`.
        repository_selection: `all` or `selected`.
        html_url: The installation's settings page on GitHub.
        installed_by: The admin who bound it.
        installed_at: When it was first bound.
        status: `active`, `suspended` while an account admin has suspended the App, or
            `deleted` once uninstalled.
        suspended_at: When it was suspended, while it is.
        deleted_at: When it was uninstalled.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    installation_id: int
    org_id: OrgId
    account_login: str
    account_type: str
    repository_selection: str
    html_url: str
    installed_by: str
    installed_at: datetime
    status: InstallationStatus = "active"
    suspended_at: datetime | None = None
    deleted_at: datetime | None = None

    @field_validator("org_id")
    @classmethod
    def _check_org_id(cls, value: str) -> str:
        """Hold `org_id` to the canonical ULID form.

        Args:
            value: The org id read.

        Returns:
            The canonical org id.
        """
        return parse_org_id(value)


class InstallationRevoked(Exception):
    """The installation was uninstalled, so it can never be bound again."""


class InstallationStore:
    """Installation records in an org-scoped table, and the global lookup in the directory.

    The record is keyed `<org_id>#GITHUB_INSTALLATION` / `<installation_id>`, so an org only
    ever reads its own. The lookup from an installation id to its org is the directory's
    `github_installation` external link, which also makes binding one installation to a
    second org fail with `ExternalIdConflict`.
    """

    def __init__(
        self,
        table: OrgScopedTable,
        directory: OrgDirectory,
        *,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        """Keep records in `table` and the lookup in `directory`.

        Args:
            table: The org-scoped table, normally an `OrgScopedRepository`.
            directory: The org directory.
            clock: The current time, injectable for tests.
        """
        self.table = table
        self.directory = directory
        self.clock = clock

    async def owner(self, installation_id: int) -> Org | None:
        """The org an installation is bound to, through the global lookup.

        Args:
            installation_id: GitHub's installation id.

        Returns:
            The org, deleted ones included, or `None` when no org ever bound it.
        """
        return await self.directory.org_by_external("github_installation", str(installation_id))

    async def get(self, ctx: OrgContext, installation_id: int) -> InstallationRecord | None:
        """Read one of the org's installation records.

        Args:
            ctx: The org's context.
            installation_id: GitHub's installation id.

        Returns:
            The record, or `None` when the org holds no such installation.
        """
        item = await self.table.get(ctx, INSTALLATION_ENTITY, str(installation_id))
        if item is None:
            return None
        return InstallationRecord.model_validate(item)

    async def list(self, ctx: OrgContext) -> tuple[InstallationRecord, ...]:
        """Every installation record the org holds, uninstalled ones included.

        Args:
            ctx: The org's context.

        Returns:
            The records.
        """
        records: list[InstallationRecord] = []
        cursor: str | None = None
        while True:
            page = await self.table.query(ctx, INSTALLATION_ENTITY, cursor=cursor, limit=_PAGE_SIZE)
            records.extend(InstallationRecord.model_validate(item) for item in page.items)
            if page.cursor is None:
                return tuple(records)
            cursor = page.cursor

    async def bind(self, ctx: OrgContext, installation: AppInstallation, *, installed_by: str) -> BindOutcome:
        """Bind an installation GitHub reported to this App to the context's org.

        The global link is written first, so a second org's bind of the same installation
        fails before it writes any record. Binding an installation the org already holds
        refreshes its record from GitHub's and keeps who first bound it and when.

        Args:
            ctx: The org's context.
            installation: The installation as GitHub reported it to this App.
            installed_by: The admin binding it.

        Returns:
            `installed` for a first bind, `updated` for a rebind.

        Raises:
            ExternalIdConflict: When another org already holds the installation.
            InstallationRevoked: When the org held it and it was uninstalled.
            OrgNotFound: When the org is absent or deleted.
        """
        existing = await self.get(ctx, installation.id)
        if existing is not None and existing.status == "deleted":
            msg = f"installation {installation.id} was uninstalled"
            raise InstallationRevoked(msg)
        await self.directory.link_external(ctx.org_id, "github_installation", str(installation.id))
        record = InstallationRecord(
            installation_id=installation.id,
            org_id=ctx.org_id,
            account_login=installation.account_login,
            account_type=installation.account_type,
            repository_selection=installation.repository_selection,
            html_url=installation.html_url,
            installed_by=existing.installed_by if existing is not None else installed_by,
            installed_at=existing.installed_at if existing is not None else self.clock(),
            status="suspended" if installation.suspended_at is not None else "active",
            suspended_at=installation.suspended_at,
        )
        await self._put(ctx, record)
        return "updated" if existing is not None else "installed"

    async def set_suspended(
        self,
        ctx: OrgContext,
        record: InstallationRecord,
        *,
        suspended: bool,
    ) -> InstallationRecord:
        """Mark an installation suspended on GitHub, or clear the mark.

        Args:
            ctx: The org's context.
            record: The installation's current record.
            suspended: Whether it is now suspended.

        Returns:
            The record as written.
        """
        updated = record.model_copy(
            update={
                "status": "suspended" if suspended else "active",
                "suspended_at": self.clock() if suspended else None,
            }
        )
        await self._put(ctx, updated)
        return updated

    async def mark_deleted(self, ctx: OrgContext, record: InstallationRecord) -> InstallationRecord:
        """Mark an installation uninstalled, so every later delivery for it is dropped.

        The global link stays, since GitHub never reuses an installation id and the link is
        what resolves a late delivery to a record that says it was revoked.

        Args:
            ctx: The org's context.
            record: The installation's current record.

        Returns:
            The record as written.
        """
        updated = record.model_copy(update={"status": "deleted", "deleted_at": self.clock()})
        await self._put(ctx, updated)
        return updated

    async def _put(self, ctx: OrgContext, record: InstallationRecord) -> None:
        """Write one record under the org's key.

        Args:
            ctx: The org's context.
            record: The record to write.
        """
        await self.table.put(ctx, INSTALLATION_ENTITY, str(record.installation_id), record.model_dump(mode="json"))


class InstallationReader(Protocol):
    """The one GitHub read the setup callback makes; `GitHubAppClient` satisfies it."""

    def get_app_installation(self, installation_id: int | str) -> AppInstallation:
        """One of this App's installations, read with the App JWT.

        Args:
            installation_id: GitHub's installation id.

        Returns:
            The installation.

        Raises:
            GitHubNotFound: When the id names no installation of this App.
        """
        ...


class UserInstallationAccess(Protocol):
    """The proof the setup callback demands; `webbpulse.integrations.github.GitHubUserAccess` satisfies it."""

    def user_can_access(self, code: str, installation_id: int) -> bool:
        """Whether the person behind a user authorization `code` can reach the installation.

        Args:
            code: The `code` GitHub put in the setup redirect.
            installation_id: The installation the redirect names.

        Returns:
            Whether GitHub lists the installation among that person's.

        Raises:
            GitHubUnauthorized: When the code or the token it buys is refused.
            GitHubError: When GitHub gives no answer either way.
        """
        ...


@dataclass(frozen=True, slots=True)
class GitHubEvent:
    """One verified webhook delivery for a bound installation.

    Attributes:
        name: The `X-GitHub-Event` header, such as `push` or `pull_request`.
        action: The payload's `action`, when it has one.
        delivery_id: The `X-GitHub-Delivery` header.
        installation_id: The installation the delivery is for.
        payload: The parsed body.
    """

    name: str
    action: str | None
    delivery_id: str
    installation_id: int
    payload: Mapping[str, JsonValue]


type EventHandler = Callable[[OrgId, GitHubEvent], Awaitable[None]]

type InstallationHook = Callable[[OrgId, InstallationRecord], Awaitable[None]]


def _session_claims(
    resolver: Callable[..., AuthorizerClaims | Awaitable[AuthorizerClaims]],
) -> Callable[..., Awaitable[AuthorizerClaims | None]]:
    """Wrap a claims dependency so a refused credential answers `None` instead of raising.

    The wrapper takes `resolver`'s own parameters, so FastAPI resolves whatever it depends
    on, and any `HTTPException` it raises, its 401 for no session included, becomes `None`.
    The setup callback then answers a browser with its usual redirect rather than an error
    page, and still refuses.

    Args:
        resolver: The product's claims dependency.

    Returns:
        An `async def` dependency answering the claims, or `None` when there are none.
    """

    @functools.wraps(resolver)
    async def dependency(*args: object, **kwargs: object) -> AuthorizerClaims | None:
        """The caller's verified claims, or `None` when the resolver refused them.

        Args:
            *args: The resolver's positional parameters.
            **kwargs: The resolver's keyword parameters.

        Returns:
            The claims, or `None`.
        """
        try:
            resolved = resolver(*args, **kwargs)
            return await resolved if inspect.isawaitable(resolved) else resolved
        except HTTPException:
            return None

    return dependency


async def _ignore(org_id: OrgId, record: InstallationRecord) -> None:
    """The default hook, which does nothing.

    Args:
        org_id: The org.
        record: The installation record.
    """


@dataclass(frozen=True, slots=True)
class GitHubInstallHooks:
    """What the product does with a routed delivery and with each lifecycle change.

    Every call is given the owning org's id, resolved from the installation, never one the
    delivery names. Lifecycle hooks run after the record is written.

    Attributes:
        on_event: Each delivery for an active installation, except the lifecycle events below.
        on_installed: After the setup callback binds or rebinds an installation.
        on_deleted: After an `installation` `deleted` event marks it uninstalled.
        on_suspended: After an `installation` `suspend` event marks it suspended.
        on_unsuspended: After an `installation` `unsuspend` event clears the suspension.
    """

    on_event: EventHandler
    on_installed: InstallationHook = _ignore
    on_deleted: InstallationHook = _ignore
    on_suspended: InstallationHook = _ignore
    on_unsuspended: InstallationHook = _ignore


def _absolute(value: str) -> str:
    """Refuse a URL that is not absolute https.

    Args:
        value: The URL.

    Returns:
        The URL.

    Raises:
        ValueError: When it is not an https URL with a host.
    """
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.netloc:
        msg = "The URL must be absolute https."
        raise ValueError(msg)
    return value


class GitHubInstallUrls(BaseModel):
    """Where the setup callback sends the browser back to.

    Attributes:
        return_url: The org's settings page, with an `{org_id}` placeholder.
        fallback_url: Where a callback that cannot name the org lands.
    """

    model_config = ConfigDict(frozen=True)

    return_url: str
    fallback_url: str

    @field_validator("return_url", "fallback_url")
    @classmethod
    def _check_https(cls, value: str) -> str:
        """Refuse a URL that is not absolute https.

        Args:
            value: The URL.

        Returns:
            The URL.
        """
        return _absolute(value)

    def for_outcome(self, org_id: OrgId | None, outcome: SetupOutcome) -> str:
        """The URL to send the browser to, carrying the outcome.

        Args:
            org_id: The org the callback resolved, or `None` when it resolved none.
            outcome: What the callback did.

        Returns:
            The URL with `OUTCOME_PARAM` added to its query.
        """
        base = self.return_url.replace("{org_id}", org_id) if org_id is not None else self.fallback_url
        parts = urlsplit(base)
        query = urlencode([*parse_qsl(parts.query, keep_blank_values=True), (OUTCOME_PARAM, outcome)])
        return urlunsplit(parts._replace(query=query))


class InstallUrl(BaseModel):
    """The GitHub page that installs the App for one org.

    Attributes:
        url: The install page, carrying the signed `state`.
    """

    url: str


class WebhookDisposition(BaseModel):
    """What became of a verified delivery.

    Attributes:
        outcome: `delivered` when a product callback or hook ran, otherwise `dropped`.
        reason: Why a dropped delivery was dropped.
    """

    outcome: Literal["delivered", "dropped"]
    reason: DropReason | None = None


def _refusal(status: int, error_code: str) -> HTTPException:
    """An `HTTPException` with the shared `{message, error_code}` detail.

    Args:
        status: The HTTP status.
        error_code: The machine-readable code.

    Returns:
        The exception to raise.
    """
    message = STATUS_MESSAGES.get(status, DEFAULT_MESSAGE)
    return HTTPException(status_code=status, detail={"message": message, "error_code": error_code})


def _installation_id(payload: Mapping[str, JsonValue]) -> int | None:
    """The installation id a delivery's body names, if it names one.

    Args:
        payload: The parsed body.

    Returns:
        The id, or `None`.
    """
    installation = payload.get("installation")
    if not isinstance(installation, dict):
        return None
    value = installation.get("id")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _dropped(reason: DropReason, event: str, delivery_id: str, installation_id: int | None) -> WebhookDisposition:
    """Log a dropped delivery and answer its disposition.

    Args:
        reason: Why it was dropped.
        event: The event name.
        delivery_id: The delivery id.
        installation_id: The installation it named, if any.

    Returns:
        The `dropped` disposition.
    """
    _log.info(
        "Dropped a GitHub delivery.",
        extra={
            "event": "github.install.dropped",
            "reason": reason,
            "github_event": event,
            "delivery": delivery_id,
            "installation_id": installation_id,
        },
    )
    return WebhookDisposition(outcome="dropped", reason=reason)


async def _read_body(request: Request, max_bytes: int) -> bytes:
    """Read the request body, refusing it once it passes `max_bytes`.

    Args:
        request: The request.
        max_bytes: The largest body accepted.

    Returns:
        The body.

    Raises:
        HTTPException: A 413 when the body is too large.
    """
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise _refusal(413, _PAYLOAD_TOO_LARGE_ERROR_CODE)
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > max_bytes:
            raise _refusal(413, _PAYLOAD_TOO_LARGE_ERROR_CODE)
        chunks.append(chunk)
    return b"".join(chunks)


@dataclass(frozen=True, slots=True)
class _Setup:
    """The setup callback's collaborators.

    Attributes:
        signer: The `state` signer.
        store: The installation store.
        github: The installation reader.
        user_access: Proves the installing user can reach the installation.
        hooks: The product's hooks.
        urls: Where the browser is sent back to.
    """

    signer: InstallStateSigner
    store: InstallationStore
    github: InstallationReader
    user_access: UserInstallationAccess
    hooks: GitHubInstallHooks
    urls: GitHubInstallUrls

    def redirect(self, org_id: OrgId | None, outcome: SetupOutcome) -> RedirectResponse:
        """Send the browser back with the outcome, logging any refusal.

        Args:
            org_id: The org resolved, if any.
            outcome: What the callback did.

        Returns:
            A 303 redirect.
        """
        if outcome not in {"installed", "updated", "requested"}:
            _log.warning(
                "Refused a GitHub install callback.",
                extra={"event": "github.install.refused", "reason": outcome, "org_id": org_id},
            )
        return RedirectResponse(self.urls.for_outcome(org_id, outcome), status_code=303)

    async def requested(self, state: str | None) -> RedirectResponse:
        """Answer an install a non-admin asked a GitHub account admin to approve.

        Args:
            state: The `state`, read only to pick the org's page.

        Returns:
            The redirect.
        """
        try:
            org_id: OrgId | None = self.signer.read(state).org_id
        except InstallStateError:
            org_id = None
        return self.redirect(org_id, "requested")

    async def allowed(self, claims: InstallState) -> Org | None:
        """The org, when the admin who started the install may still manage it.

        Args:
            claims: The redeemed `state`.

        Returns:
            The org, or `None` when it is gone or the user lost the permission.
        """
        org = await self.store.directory.get_org(claims.org_id)
        if org is None or org.status in _GONE_STATUSES:
            return None
        membership = await self.store.directory.get_membership(claims.org_id, claims.user_id)
        if membership is None or not can_in_org(membership.role, org.status, INSTALL_PERMISSION):
            return None
        return org

    async def unproven(self, code: str | None, installation_id: int) -> SetupOutcome | None:
        """Why the installing user's access to the installation is not proven, if it is not.

        Fails closed: no `code`, a refused `code`, an installation GitHub does not list for
        the user, and no answer from GitHub all refuse.

        Args:
            code: The user authorization `code` GitHub put in the redirect.
            installation_id: The installation the redirect names.

        Returns:
            `None` when GitHub lists the installation among the user's, otherwise the refusal.
        """
        if not code:
            return "forbidden"
        try:
            reachable = await asyncio.to_thread(self.user_access.user_can_access, code, installation_id)
        except (GitHubUnauthorized, GitHubForbidden):
            return "forbidden"
        except GitHubError:
            return "unavailable"
        return None if reachable else "forbidden"

    async def complete(
        self,
        installation_id: str | None,
        state: str | None,
        code: str | None,
        session_user: str,
    ) -> RedirectResponse:
        """Redeem the `state`, prove the user can reach the installation, and bind it to its org.

        Fails closed when the signed-in user is not the admin the `state` names: a `state`
        is a link anyone can forward, so without this an admin could send their own install
        link to someone who then installs the App on their own GitHub account and binds it
        to the sender's org. The `state` is spent either way, and the refusal goes to the
        fallback page so the forwarded link names no org.

        Args:
            installation_id: The id GitHub put in the redirect, which anyone can forge.
            state: The `state` GitHub sent back.
            code: The user authorization `code` GitHub sent back.
            session_user: The signed-in user completing the callback, `""` for none.

        Returns:
            The redirect carrying the outcome.
        """
        try:
            claims = await self.signer.redeem(state)
        except InstallStateError:
            return self.redirect(None, "invalid_state")
        if not session_user or session_user != claims.user_id:
            return self.redirect(None, "forbidden")
        if installation_id is None or not _INSTALLATION_ID.match(installation_id):
            return self.redirect(claims.org_id, "not_found")
        org = await self.allowed(claims)
        if org is None:
            return self.redirect(claims.org_id, "forbidden")
        refusal = await self.unproven(code, int(installation_id))
        if refusal is not None:
            return self.redirect(org.org_id, refusal)
        try:
            installation = await asyncio.to_thread(self.github.get_app_installation, installation_id)
        except GitHubNotFound:
            return self.redirect(org.org_id, "not_found")
        except GitHubError:
            return self.redirect(org.org_id, "unavailable")
        if installation.id != int(installation_id):
            return self.redirect(org.org_id, "not_found")
        owner = await self.store.owner(installation.id)
        if owner is not None and owner.org_id != org.org_id:
            return self.redirect(org.org_id, "taken")
        if owner is None:
            floor = claims.issued_at - BIND_FRESHNESS_SKEW
            if installation.created_at is None or installation.created_at < floor:
                return self.redirect(org.org_id, "stale")
        ctx = OrgContext(org=org, user_id=claims.user_id, role="owner")
        try:
            outcome = await self.store.bind(ctx, installation, installed_by=claims.user_id)
        except ExternalIdConflict:
            return self.redirect(org.org_id, "taken")
        except InstallationRevoked:
            return self.redirect(org.org_id, "revoked")
        except OrgNotFound:
            return self.redirect(org.org_id, "forbidden")
        record = await self.store.get(ctx, installation.id)
        if record is not None:
            await self.hooks.on_installed(org.org_id, record)
        return self.redirect(org.org_id, outcome)


@dataclass(frozen=True, slots=True)
class _Ingress:
    """The webhook route's collaborators.

    Attributes:
        store: The installation store.
        hooks: The product's hooks.
    """

    store: InstallationStore
    hooks: GitHubInstallHooks

    async def route(self, event: str, delivery_id: str, payload: Mapping[str, JsonValue]) -> WebhookDisposition:
        """Resolve a verified delivery to its org and hand it on, or drop it.

        Args:
            event: The event name.
            delivery_id: The delivery id.
            payload: The parsed body.

        Returns:
            The disposition.
        """
        installation_id = _installation_id(payload)
        if installation_id is None:
            return _dropped("no_installation", event, delivery_id, None)
        org = await self.store.owner(installation_id)
        if org is None:
            return _dropped("unknown_installation", event, delivery_id, installation_id)
        if org.status in _GONE_STATUSES:
            return _dropped("org_deleted", event, delivery_id, installation_id)
        ctx = service_context(org)
        record = await self.store.get(ctx, installation_id)
        if record is None:
            return _dropped("unknown_installation", event, delivery_id, installation_id)
        if record.status == "deleted":
            return _dropped("revoked", event, delivery_id, installation_id)
        action = payload.get("action")
        action = action if isinstance(action, str) else None
        if event == "installation" and action in _LIFECYCLE_ACTIONS:
            await self.lifecycle(ctx, record, action)
            return WebhookDisposition(outcome="delivered")
        if record.status == "suspended":
            return _dropped("suspended", event, delivery_id, installation_id)
        await self.hooks.on_event(
            org.org_id,
            GitHubEvent(
                name=event,
                action=action,
                delivery_id=delivery_id,
                installation_id=installation_id,
                payload=payload,
            ),
        )
        return WebhookDisposition(outcome="delivered")

    async def lifecycle(self, ctx: OrgContext, record: InstallationRecord, action: str) -> None:
        """Apply an uninstall, suspend or unsuspend, then call the product's hook.

        Args:
            ctx: The owning org's service context.
            record: The installation's current record.
            action: `deleted`, `suspend` or `unsuspend`.
        """
        if action == "deleted":
            await self.hooks.on_deleted(ctx.org_id, await self.store.mark_deleted(ctx, record))
        elif action == "suspend":
            await self.hooks.on_suspended(ctx.org_id, await self.store.set_suspended(ctx, record, suspended=True))
        else:
            await self.hooks.on_unsuspended(ctx.org_id, await self.store.set_suspended(ctx, record, suspended=False))


def github_install_router(
    *,
    app_slug: str,
    signer: InstallStateSigner,
    store: InstallationStore,
    github: InstallationReader,
    user_access: UserInstallationAccess,
    webhook_secret: Callable[[], str | None],
    hooks: GitHubInstallHooks,
    urls: GitHubInstallUrls,
    claims_dependency: Callable[..., AuthorizerClaims | Awaitable[AuthorizerClaims]] | None = None,
    max_body_bytes: int = GITHUB_MAX_PAYLOAD_BYTES,
) -> APIRouter:
    """Build the install and webhook routes for one product's GitHub App.

    - `POST /orgs/{org_id}/integrations/github/install` (`org:manage`) answers `{url}`, the
      App's install page carrying a fresh `state`.
    - `GET /integrations/github/setup` is the App's Setup URL. It resolves the caller's
      session through `claims_dependency` and redeems the `state`, refusing with `forbidden`
      unless a session is signed in as the admin who started the install. It checks the
      admin still holds `org:manage`, and proves through `user_access` with the
      redirect's `code` that the installing user can reach the installation on GitHub,
      refusing with `forbidden` when there is no `code`, GitHub refuses it or does not list
      the installation for the user, and with `unavailable` when GitHub does not answer. It
      then reads the installation with the App JWT, refuses one another org holds or one
      created before the `state` was minted (the redirect's `installation_id` is attacker
      controlled), binds it, and redirects 303 to `urls` with the `SetupOutcome` in
      `OUTCOME_PARAM`.
    - `POST /integrations/github/webhook` is the App's webhook URL. It answers 503 while no
      secret is configured, 413 over `max_body_bytes`, 401 on a bad signature and 400 on a
      signed body that is not a JSON object or has no `X-GitHub-Event`; every other delivery
      is a 200 `WebhookDisposition`, so GitHub does not retry a delivery that was dropped on
      purpose.

    Args:
        app_slug: The App's slug, as in `https://github.com/apps/<slug>`.
        signer: Mints and redeems the `state`.
        store: The installation store.
        github: Reads an installation with the App JWT, normally a `GitHubAppClient`.
        user_access: Proves the installing user can reach the installation, normally a
            `GitHubUserAccess` reading the App's OAuth client id and secret per callback.
        webhook_secret: Returns the webhook secret, or `None` while none is configured.
        hooks: What the product does with routed deliveries and lifecycle changes.
        urls: Where the setup callback sends the browser back to.
        claims_dependency: The dependency producing the verified claims, passed to
            `org_context_dependency`. The setup callback resolves the browser's session with
            it too, so it must accept the session a browser carries on a top-level redirect
            from GitHub, normally a cookie, not only a bearer header.
        max_body_bytes: The largest webhook body accepted.

    Returns:
        The router, to include in the product's app.

    Raises:
        ValueError: When `app_slug` is not a GitHub App slug or `max_body_bytes` is not
            positive.
    """
    if not _APP_SLUG.match(app_slug):
        msg = f"Not a GitHub App slug: {app_slug!r}."
        raise ValueError(msg)
    if max_body_bytes <= 0:
        msg = "max_body_bytes must be positive."
        raise ValueError(msg)
    router = APIRouter()
    org_context = org_context_dependency(store.directory, claims_dependency=claims_dependency)
    can_install = require_org_permission(INSTALL_PERMISSION, context_dependency=org_context)
    session = _session_claims(claims_dependency if claims_dependency is not None else claims_or_api_key())
    setup = _Setup(signer=signer, store=store, github=github, user_access=user_access, hooks=hooks, urls=urls)
    ingress = _Ingress(store=store, hooks=hooks)

    @router.post("/orgs/{org_id}/integrations/github/install", response_model=InstallUrl)
    async def start_install(ctx: OrgContext = Depends(can_install)) -> InstallUrl:
        """Answer the App's install page with a `state` naming the org and the caller.

        Args:
            ctx: The caller's org context.

        Returns:
            The install page URL.
        """
        state = signer.mint(ctx.org_id, ctx.user_id)
        return InstallUrl(url=f"https://github.com/apps/{app_slug}/installations/new?{urlencode({'state': state})}")

    @router.get("/integrations/github/setup")
    async def setup_callback(
        installation_id: str | None = None,
        setup_action: str | None = None,
        state: str | None = None,
        code: str | None = None,
        claims: AuthorizerClaims | None = Depends(session),
    ) -> RedirectResponse:
        """Bind the installation GitHub redirected back with to the `state`'s org.

        Args:
            installation_id: The installation GitHub names.
            setup_action: `install`, `update` or `request`.
            state: The signed `state`.
            code: The user authorization `code`, the proof the user can reach the installation.
            claims: The signed-in session's claims, or `None` without one.

        Returns:
            A redirect carrying the outcome.
        """
        if setup_action == "request" and installation_id is None:
            return await setup.requested(state)
        session_user = str(claims.get("sub", "") or "") if claims is not None else ""
        return await setup.complete(installation_id, state, code, session_user)

    @router.post("/integrations/github/webhook", response_model=WebhookDisposition)
    async def webhook(
        request: Request,
        x_github_event: str | None = Header(default=None),
        x_github_delivery: str | None = Header(default=None),
        x_hub_signature_256: str | None = Header(default=None),
    ) -> WebhookDisposition:
        """Verify one delivery, resolve its installation to an org, and hand it on.

        Args:
            request: The request, whose raw body is verified.
            x_github_event: The event name.
            x_github_delivery: The delivery id.
            x_hub_signature_256: The body's signature.

        Returns:
            What became of the delivery.

        Raises:
            HTTPException: A 503, 413, 401 or 400 as the route summary describes.
        """
        secret = webhook_secret()
        if not secret:
            raise _refusal(503, WEBHOOK_UNAVAILABLE_ERROR_CODE)
        body = await _read_body(request, max_body_bytes)
        try:
            verify_hmac_signature(body, x_hub_signature_256, secret)
        except SignatureMismatch as exc:
            raise _refusal(401, INVALID_SIGNATURE_ERROR_CODE) from exc
        if not x_github_event:
            raise _refusal(400, INVALID_DELIVERY_ERROR_CODE)
        try:
            payload = _PAYLOAD.validate_json(body)
        except ValidationError as exc:
            raise _refusal(400, INVALID_DELIVERY_ERROR_CODE) from exc
        return await ingress.route(x_github_event, (x_github_delivery or "")[:64], payload)

    return router
