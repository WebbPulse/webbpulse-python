"""FastAPI dependencies that resolve the request's org, guard its permissions and scope AWS access.

`org_context_dependency` turns the `{org_id}` path parameter and the caller's verified claims
into an `OrgContext`, answering 404 for an org the caller cannot see so that existence never
leaks. `require_org_permission` guards a route on the shared role matrix and declares the route's
permissions where `declared_org_permissions` can read them, and
`scoped_session_dependency` returns a boto3 session whose role carries the session tag `org_id`,
so IAM fences the request to the org's keys, prefix and KMS context as well.

The existing `tenant_id` names (`webbpulse.identity.scopes.require_tenant`, the API-key claim and
the `webbpulse.audit` hash key) are unchanged and carry the `org_id` value; an API key bound to
another org is refused here with the same 404.

A suspended org answers reads and refuses writes, except on a route whose every permission
declared through `require_org_permission` is one the caller's role keeps while suspended: a
read-only `POST` declaring only read permissions, such as a query or evaluate route, and a
`billing:manage` route, so its owner or billing member can still pay to lift the suspension. A
route declared with `allow_when_suspended=True`, such as revoking a leaked credential, is let
through too. A suspension whose cause is `billing` refuses with 402 `billing_lapsed` instead, the
code `webbpulse.billing.fastapi.require_writable` answers for a lapsed org that is not suspended.
`is_suspension_refusal` recognises both refusals, so a guard wrapping the dependency need not
match either code itself.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, Protocol
from weakref import WeakKeyDictionary, WeakSet

from fastapi import Depends, HTTPException, Request
from fastapi.routing import APIRoute

from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.identity.scopes import UNAUTHENTICATED_ERROR_CODE, claims_or_api_key, tenant_matches
from webbpulse.messages import STATUS_MESSAGES, forbidden, not_found
from webbpulse.tenancy.core import (
    InvalidOrgId,
    OrgContext,
    OrgDirectory,
    OrgPermission,
    OrgRole,
    SuspensionCause,
    can_in_org,
    parse_org_id,
)

if TYPE_CHECKING:  # pragma: no cover
    import boto3

__all__ = [
    "BILLING_LAPSED_ERROR_CODE",
    "BILLING_LAPSED_MESSAGE",
    "FORBIDDEN_ERROR_CODE",
    "NOT_FOUND_ERROR_CODE",
    "ORG_CONTEXT_STATE",
    "ORG_SUSPENDED_ERROR_CODE",
    "SAFE_METHODS",
    "SUSPENDED_WRITE_PERMISSION",
    "AssumeRoleClient",
    "allows_suspended_write",
    "declared_org_permissions",
    "is_suspension_refusal",
    "org_context_dependency",
    "require_org_permission",
    "scoped_session_dependency",
]

SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})
"""Methods a suspended org still answers. Every other method is a write."""

ORG_SUSPENDED_ERROR_CODE: Final = "org_suspended"
"""The `error_code` of a write refused because the org is suspended, for any cause but `billing`."""

BILLING_LAPSED_ERROR_CODE: Final = "billing_lapsed"
"""The `error_code` of a 402 write refused because the org's subscription lapsed."""

BILLING_LAPSED_MESSAGE: Final = "The org's subscription has lapsed, so it is read-only. Update billing to make changes."
"""The message a write refused with `billing_lapsed` carries."""

FORBIDDEN_ERROR_CODE: Final = "FORBIDDEN"
"""The `error_code` of a request refused because the caller's role lacks a permission."""

NOT_FOUND_ERROR_CODE: Final = "NOT_FOUND"
"""The `error_code` of an org the caller cannot see, whether or not it exists."""

ORG_CONTEXT_STATE: Final = "webbpulse_org_context"
"""The `request.state` attribute `org_context_dependency` stores the resolved context under."""

SUSPENDED_WRITE_PERMISSION: Final[OrgPermission] = "billing:manage"
"""The one write permission a suspended org keeps, so its routes still accept writes from roles holding it."""

_HIDDEN_STATUSES: Final = frozenset({"deleting", "deleted"})

_ORG_ID_TAG: Final = "org_id"

_DECLARED_PERMISSIONS: Final[WeakKeyDictionary[Callable[..., Any], frozenset[OrgPermission]]] = WeakKeyDictionary()

_ALLOWED_WHEN_SUSPENDED: Final[WeakSet[Callable[..., Any]]] = WeakSet()

_SUSPENSION_REFUSALS: Final = frozenset({(403, ORG_SUSPENDED_ERROR_CODE), (402, BILLING_LAPSED_ERROR_CODE)})


class AssumeRoleClient(Protocol):
    """The STS call `scoped_session_dependency` makes. boto3's STS client satisfies it."""

    def assume_role(self, **kwargs: Any) -> Mapping[str, Any]:
        """Assume a role and return its temporary credentials."""
        ...


def _not_found() -> HTTPException:
    """The 404 every invisible org gets."""
    return HTTPException(
        status_code=404,
        detail={"message": not_found("org"), "error_code": NOT_FOUND_ERROR_CODE},
    )


def _suspended(cause: SuspensionCause | None) -> HTTPException:
    """The refusal for a write to a suspended org: 402 `billing_lapsed` for a billing cause, else 403."""
    if cause == "billing":
        return HTTPException(
            status_code=402,
            detail={"message": BILLING_LAPSED_MESSAGE, "error_code": BILLING_LAPSED_ERROR_CODE},
        )
    return HTTPException(
        status_code=403,
        detail={"message": forbidden("change", "a suspended org"), "error_code": ORG_SUSPENDED_ERROR_CODE},
    )


def is_suspension_refusal(exc: BaseException) -> bool:
    """Whether `exc` is a write refused because the org is suspended or its subscription lapsed.

    True for the 403 `org_suspended` and the 402 `billing_lapsed` that `org_context_dependency`
    raises for a write to a suspended org, and for the 402 `billing_lapsed` of
    `webbpulse.billing.fastapi.require_writable`. Use it instead of matching `org_suspended`
    alone: since 0.155.0 a billing suspension refuses with `billing_lapsed`. To let a route write
    to a suspended org, prefer `require_org_permission(..., allow_when_suspended=True)` over
    catching the refusal.

    Args:
        exc: Any exception, such as one caught around the dependency.

    Returns:
        True only for an `HTTPException` whose status and `error_code` are one of those pairs.
    """
    if not isinstance(exc, HTTPException) or not isinstance(exc.detail, Mapping):
        return False
    error_code: object = exc.detail.get("error_code")
    return (exc.status_code, error_code) in _SUSPENSION_REFUSALS


def _unauthenticated() -> HTTPException:
    """The 401 for claims carrying no subject."""
    return HTTPException(
        status_code=401,
        detail={"message": STATUS_MESSAGES[401], "error_code": UNAUTHENTICATED_ERROR_CODE},
        headers={"WWW-Authenticate": "Bearer"},
    )


def declared_org_permissions(route: object) -> frozenset[OrgPermission]:
    """The permissions a route declares through `require_org_permission`.

    Every `require_org_permission` dependency in the route's own tree counts: its parameters,
    its `dependencies=`, those of the `APIRouter` it is declared on, and their sub-dependencies.
    Declare on the route or its router: a declaration made only on the app or in
    `include_router(dependencies=...)` is not on the route itself in every FastAPI version, so it
    may not be seen, and the suspended-org exemption then fails closed.

    Args:
        route: The route, such as `request.scope["route"]`.

    Returns:
        The union of the declared permissions, empty for anything that is not an `APIRoute`.
    """
    declared: set[OrgPermission] = set()
    for call in _route_calls(route):
        declared.update(_DECLARED_PERMISSIONS.get(call, frozenset()))
    return frozenset(declared)


def _route_calls(route: object) -> Iterator[Callable[..., Any]]:
    """Every dependency callable in the route's own tree, nothing for anything that is not an `APIRoute`."""
    if not isinstance(route, APIRoute):
        return
    pending = [route.dependant]
    while pending:
        dependant = pending.pop()
        if dependant.call is not None:
            yield dependant.call
        pending.extend(dependant.dependencies)


def allows_suspended_write(route: object, role: OrgRole) -> bool:
    """Whether a write (a method outside `SAFE_METHODS`) on `route` may reach a suspended org for `role`.

    A route qualifies when a `require_org_permission` in its tree was built with
    `allow_when_suspended=True`, or when it declares at least one permission and `role` keeps
    every permission it declares while suspended (`SUSPENDED_ORG_PERMISSIONS`). The second rule
    admits read-only `POST` routes, whose declared permissions are all reads such as
    `data:read`, and `billing:manage` routes. A route declaring nothing, or any permission a
    suspended org drops, stays refused, so an undeclared route fails closed.

    Args:
        route: The route, such as `request.scope["route"]`.
        role: The caller's role in the org.

    Returns:
        True when the write may proceed.
    """
    if any(call in _ALLOWED_WHEN_SUSPENDED for call in _route_calls(route)):
        return True
    declared = declared_org_permissions(route)
    return bool(declared) and all(can_in_org(role, "suspended", permission) for permission in declared)


def org_context_dependency(
    directory: OrgDirectory,
    *,
    path_param: str = "org_id",
    claims_dependency: Callable[..., AuthorizerClaims | Awaitable[AuthorizerClaims]] | None = None,
) -> Callable[..., Awaitable[OrgContext]]:
    """Build the dependency resolving the request's `OrgContext`.

    Refusals, in order:

    - Claims without a `sub`: 401.
    - A malformed org id, an API key bound to another org, an unknown org, an org that is
      `deleting` or `deleted`, or a caller who is not a member: 404, all with one body, so a
      caller cannot learn which orgs exist.
    - A write (any method outside `SAFE_METHODS`) to a `suspended` org: 403 `org_suspended`,
      unless `allows_suspended_write` lets the route through for the caller's role: a route
      whose declared permissions are all ones the role keeps while suspended (read-only routes,
      and `billing:manage` routes for owner and billing), or one declared with
      `allow_when_suspended=True`. When the suspension's cause is `billing` the refusal is
      402 `billing_lapsed` instead, so a product answers one code for a lapsed subscription
      whether or not the webhook has suspended the org yet.

    The resolved context is also stored on `request.state` under `ORG_CONTEXT_STATE`.

    Args:
        directory: The org directory.
        path_param: The path parameter naming the org.
        claims_dependency: The dependency producing the verified claims, defaulting to
            `claims_or_api_key()` with no key store.

    Returns:
        An `async def` dependency suitable for `Depends`.
    """
    resolver: Callable[..., AuthorizerClaims | Awaitable[AuthorizerClaims]] = (
        claims_dependency if claims_dependency is not None else claims_or_api_key()
    )

    async def dependency(request: Request, claims: AuthorizerClaims = Depends(resolver)) -> OrgContext:
        """Resolve the org and the caller's membership, or refuse."""
        user_id = str(claims.get("sub", "") or "")
        if not user_id:
            raise _unauthenticated()
        try:
            org_id = parse_org_id(str(request.path_params.get(path_param, "")))
        except InvalidOrgId as exc:
            raise _not_found() from exc
        if not tenant_matches(claims, org_id):
            raise _not_found()
        org = await directory.get_org(org_id)
        if org is None or org.status in _HIDDEN_STATUSES:
            raise _not_found()
        membership = await directory.get_membership(org_id, user_id)
        if membership is None:
            raise _not_found()
        if (
            org.status == "suspended"
            and request.method.upper() not in SAFE_METHODS
            and not allows_suspended_write(request.scope.get("route"), membership.role)
        ):
            raise _suspended(org.suspension_cause)
        ctx = OrgContext(org=org, user_id=user_id, role=membership.role)
        setattr(request.state, ORG_CONTEXT_STATE, ctx)
        return ctx

    dependency.__name__ = "org_context"
    return dependency


def _context_source(
    context_dependency: Callable[..., Awaitable[OrgContext]] | None,
) -> Callable[..., Awaitable[OrgContext]]:
    """A dependency yielding the request's `OrgContext`, from `context_dependency` or `request.state`."""
    if context_dependency is not None:
        resolved = context_dependency

        async def from_dependency(ctx: OrgContext = Depends(resolved)) -> OrgContext:
            """Return the context the given dependency resolved."""
            return ctx

        return from_dependency

    async def from_state(request: Request) -> OrgContext:
        """Return the context an earlier `org_context_dependency` stored on the request."""
        ctx = getattr(request.state, ORG_CONTEXT_STATE, None)
        if not isinstance(ctx, OrgContext):
            msg = (
                "No OrgContext on this request: declare org_context_dependency before this "
                "dependency, or pass it as context_dependency."
            )
            raise RuntimeError(msg)  # noqa: TRY004
        return ctx

    return from_state


def require_org_permission(
    *permissions: OrgPermission,
    context_dependency: Callable[..., Awaitable[OrgContext]] | None = None,
    allow_when_suspended: bool = False,
) -> Callable[..., Awaitable[OrgContext]]:
    """Build a dependency refusing a caller whose role lacks any of `permissions`, with a 403.

    The permissions are also the route's declaration, read by `declared_org_permissions` and
    `allows_suspended_write`. A route declaring only permissions a role keeps while the org is
    suspended still accepts writes from that role: a read-only `POST` declaring `data:read`, or
    a billing checkout or portal route declaring `billing:manage`.

    Args:
        permissions: Every permission the route needs.
        context_dependency: The dependency `org_context_dependency` built. Without it the
            context is read from `request.state`, so `org_context_dependency` must run first,
            as a router dependency or an earlier parameter; if it has not, the request fails
            closed with a 500.
        allow_when_suspended: Let the route's writes reach a suspended org whatever it declares,
            for a write that must never be blocked by a suspension, such as revoking a leaked
            credential. The role must still grant every one of `permissions`.

    Returns:
        An `async def` dependency returning the `OrgContext` it checked.
    """
    source = _context_source(context_dependency)

    async def dependency(ctx: OrgContext = Depends(source)) -> OrgContext:
        """Return the context when its role grants every permission, or raise a 403."""
        if not all(ctx.can(permission) for permission in permissions):
            raise HTTPException(
                status_code=403,
                detail={"message": forbidden(), "error_code": FORBIDDEN_ERROR_CODE},
            )
        return ctx

    dependency.__name__ = "require_org_permission"
    _DECLARED_PERMISSIONS[dependency] = frozenset(permissions)
    if allow_when_suspended:
        _ALLOWED_WHEN_SUSPENDED.add(dependency)
    return dependency


def scoped_session_dependency(
    role_arn: str,
    *,
    context_dependency: Callable[..., Awaitable[OrgContext]] | None = None,
    sts_client: AssumeRoleClient | None = None,
    region_name: str | None = None,
    duration_seconds: int = 3600,
    refresh_margin_seconds: int = 300,
    max_cached_orgs: int = 256,
) -> Callable[..., Awaitable[boto3.Session]]:
    """Build a dependency returning a boto3 session for the tenant-access role, tagged `org_id`.

    The role's policy conditions on `${aws:PrincipalTag/org_id}`, so the session can reach only
    the org's leading keys, S3 prefix and KMS encryption context. Credentials are cached per org
    for the life of a warm Lambda and refreshed `refresh_margin_seconds` before they expire; the
    cache holds at most `max_cached_orgs` orgs, least recently used first out.

    Args:
        role_arn: The tenant-access role to assume.
        context_dependency: The dependency `org_context_dependency` built, or `None` to read the
            context from `request.state`.
        sts_client: The STS client, created on first use when `None`.
        region_name: The region for the STS client and the returned sessions.
        duration_seconds: How long each set of credentials lasts.
        refresh_margin_seconds: How long before expiry cached credentials are replaced.
        max_cached_orgs: The most orgs whose credentials are cached at once.

    Returns:
        An `async def` dependency returning a `boto3.Session`.

    Raises:
        ValueError: When `refresh_margin_seconds` is not less than `duration_seconds`, or
            `max_cached_orgs` is not positive.
    """
    if not 0 <= refresh_margin_seconds < duration_seconds:
        msg = "refresh_margin_seconds must be non-negative and less than duration_seconds."
        raise ValueError(msg)
    if max_cached_orgs < 1:
        msg = "max_cached_orgs must be positive."
        raise ValueError(msg)
    source = _context_source(context_dependency)
    cache: OrderedDict[str, tuple[Mapping[str, Any], datetime]] = OrderedDict()
    margin = timedelta(seconds=refresh_margin_seconds)
    clients: list[AssumeRoleClient] = [sts_client] if sts_client is not None else []

    def client() -> AssumeRoleClient:
        """The STS client, created once."""
        if not clients:
            import boto3  # noqa: PLC0415

            clients.append(boto3.client("sts", region_name=region_name))
        return clients[0]

    def assume(org_id: str) -> tuple[Mapping[str, Any], datetime]:
        """Assume the role for one org and return its credentials and their expiry."""
        response = client().assume_role(
            RoleArn=role_arn,
            RoleSessionName=f"org-{org_id}",
            DurationSeconds=duration_seconds,
            Tags=[{"Key": _ORG_ID_TAG, "Value": org_id}],
        )
        credentials: Mapping[str, Any] = response["Credentials"]
        expiration = credentials["Expiration"]
        if not isinstance(expiration, datetime):
            expiration = datetime.fromisoformat(str(expiration))
        return credentials, expiration

    async def dependency(ctx: OrgContext = Depends(source)) -> boto3.Session:
        """Return a session scoped to the request's org, assuming the role only when needed."""
        import boto3  # noqa: PLC0415

        org_id = ctx.org_id
        cached = cache.get(org_id)
        if cached is None or cached[1] - margin <= datetime.now(UTC):
            cached = await asyncio.to_thread(assume, org_id)
            cache[org_id] = cached
            while len(cache) > max_cached_orgs:
                cache.popitem(last=False)
        cache.move_to_end(org_id)
        credentials = cached[0]
        return boto3.Session(
            aws_access_key_id=str(credentials["AccessKeyId"]),
            aws_secret_access_key=str(credentials["SecretAccessKey"]),
            aws_session_token=str(credentials["SessionToken"]),
            region_name=region_name,
        )

    dependency.__name__ = "scoped_session"
    return dependency
