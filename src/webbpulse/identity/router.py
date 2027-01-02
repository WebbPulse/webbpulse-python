"""The identity router a product mounts into its identity Lambda.

Mounts the discovery, JWKS and health documents unconditionally, plus the password,
session, email, MFA, passkey and OAuth flows when their collaborators are supplied.
"""

from __future__ import annotations

import dataclasses
import json
from typing import TYPE_CHECKING, Any, Final, Literal
from urllib.parse import urlsplit

from webbpulse.identity.hooks import merge_session_payload
from webbpulse.identity.storage import IdentityStores
from webbpulse.identity.tokens import DISCOVERY_PATH, JWKS_PATH

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Callable, Mapping

    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse

    from webbpulse.identity.consent_page import ConsentTheme
    from webbpulse.identity.device_grant_storage import DeviceGrantStores
    from webbpulse.identity.email import EmailSender
    from webbpulse.identity.flows import SignOutResult
    from webbpulse.identity.hooks import IdentityHooks
    from webbpulse.identity.lockout import LoginAttemptStore
    from webbpulse.identity.mfa import MfaRejected
    from webbpulse.identity.oauth_server import (
        AuthorizationSubject,
        ConsentRenderer,
        RefreshGuard,
        SessionTenantResolver,
        TenantResolver,
    )
    from webbpulse.identity.oauth_server_storage import OAuthServerStores
    from webbpulse.identity.passkeys import PasskeyRejected
    from webbpulse.identity.service import TokenService
    from webbpulse.identity.settings import IdentitySettings
    from webbpulse.identity.sso import SsoService
    from webbpulse.identity.tokens import KmsClient

__all__ = [
    "ALLOWED_FETCH_SITES",
    "DESKTOP_HANDOFF_EXCHANGE_PATH",
    "DESKTOP_HANDOFF_LIMIT",
    "DESKTOP_HANDOFF_PATH",
    "DISCOVERY_CACHE_CONTROL",
    "EMAIL_CHANGE_CONFIRM_PATH",
    "EMAIL_CHANGE_PATH",
    "HEALTH_PATH",
    "IDENTITY_ROUTE_RESPONSES",
    "JWKS_CACHE_CONTROL",
    "LOGIN_PATH",
    "LOGIN_TOTP_PATH",
    "LOGOUT_ALL_PATH",
    "LOGOUT_PATH",
    "PASSWORD_CHANGE_IP_LIMIT",
    "PASSWORD_PATH",
    "RECOVERY_CODES_PATH",
    "REFRESH_IP_LIMIT",
    "REFRESH_PATH",
    "REFRESH_SESSION_LIMIT",
    "REGISTER_PATH",
    "RESET_CONFIRM_PATH",
    "RESET_EMAIL_LIMIT",
    "RESET_IP_LIMIT",
    "RESET_REQUESTED_MESSAGE",
    "RESET_REQUEST_PATH",
    "SESSIONS_PATH",
    "SESSIONS_REVOKE_OTHERS_PATH",
    "STEP_UP_PATH",
    "TOTP_ACTIVATE_PATH",
    "TOTP_DISABLE_PATH",
    "TOTP_ENROL_IP_LIMIT",
    "TOTP_ENROL_PATH",
    "TOTP_VERIFY_LIMIT",
    "VERIFY_CONFIRM_PATH",
    "VERIFY_EMAIL_LIMIT",
    "VERIFY_IP_LIMIT",
    "VERIFY_REQUEST_PATH",
    "build_identity_router",
    "identity_prefix",
]

DISCOVERY_CACHE_CONTROL = "public, max-age=3600"

JWKS_CACHE_CONTROL = "public, max-age=300"

HEALTH_PATH = "/health"

REGISTER_PATH = "/register"
LOGIN_PATH = "/login"
PASSWORD_PATH = "/password"
REFRESH_PATH = "/refresh"
LOGOUT_PATH = "/logout"
LOGOUT_ALL_PATH = "/logout-all"

VERIFY_REQUEST_PATH = "/verify-email"
VERIFY_CONFIRM_PATH = "/verify-email/confirm"
RESET_REQUEST_PATH = "/reset"
RESET_CONFIRM_PATH = "/reset/confirm"
EMAIL_CHANGE_PATH = "/email/change"
EMAIL_CHANGE_CONFIRM_PATH = "/email/change/confirm"
SESSIONS_PATH = "/sessions"
SESSIONS_REVOKE_OTHERS_PATH = "/sessions/revoke-others"

LOGIN_TOTP_PATH = "/login/totp"
TOTP_ENROL_PATH = "/totp/enrol"
TOTP_ACTIVATE_PATH = "/totp/activate"
TOTP_DISABLE_PATH = "/totp/disable"
RECOVERY_CODES_PATH = "/recovery-codes"
STEP_UP_PATH = "/step-up"

DESKTOP_HANDOFF_PATH = "/desktop-handoff"
DESKTOP_HANDOFF_EXCHANGE_PATH = "/desktop-handoff/exchange"

RESET_REQUESTED_MESSAGE: Final = "If that address has an account, a link is on its way."

LOGIN_IP_LIMIT: Final = (20, 900)
LOGIN_EMAIL_LIMIT: Final = (10, 900)
REFRESH_IP_LIMIT: Final = (3000, 900)
REFRESH_SESSION_LIMIT: Final = (120, 900)
REGISTER_IP_LIMIT: Final = (5, 3600)
PASSWORD_CHANGE_IP_LIMIT: Final = (10, 900)

RESET_EMAIL_LIMIT: Final = (3, 3600)
RESET_IP_LIMIT: Final = (10, 3600)
VERIFY_EMAIL_LIMIT: Final = (3, 3600)
VERIFY_IP_LIMIT: Final = (10, 3600)

TOTP_VERIFY_LIMIT: Final = (10, 900)
TOTP_ENROL_IP_LIMIT: Final = (10, 3600)

DESKTOP_HANDOFF_LIMIT: Final = (30, 900)

ALLOWED_FETCH_SITES: Final = frozenset({"same-origin", "same-site", "none"})

_FastAPIRequest: Any = None

if not TYPE_CHECKING:
    JSONResponse = None
    """Bound by `_bind_fastapi_request`. A runtime global as well as a `TYPE_CHECKING`
    import because every route here is annotated `-> JSONResponse` under postponed
    annotations, and FastAPI resolves that annotation against these globals when it builds
    the OpenAPI document. Type checkers read the import instead, so the annotation keeps
    its real type."""


def _bind_fastapi_request() -> None:
    """Put `fastapi.Request` and `JSONResponse` in this module's globals.

    FastAPI resolves a route's string annotations against the defining module's globals, so
    a name visible only under `TYPE_CHECKING` leaves the return annotation unresolvable and
    `app.openapi()` raises `PydanticUserError`.
    """
    global _FastAPIRequest, JSONResponse
    if _FastAPIRequest is None:
        from fastapi import Request as _Request  # noqa: PLC0415

        _FastAPIRequest = _Request
    if JSONResponse is None:
        from fastapi.responses import JSONResponse as _Response  # noqa: PLC0415

        JSONResponse = _Response  # type: ignore[misc]


def identity_prefix(settings: IdentitySettings) -> str:
    """The path every identity route mounts under, taken from the issuer.

    Returns the issuer's path with any trailing slash removed, so `https://host/api/auth`
    gives `/api/auth` and `https://host` gives an empty string.
    """
    return urlsplit(settings.issuer).path.rstrip("/")


def build_identity_router(
    settings: IdentitySettings,
    hooks: IdentityHooks | None = None,
    stores: IdentityStores | None = None,
    *,
    tokens: TokenService | None = None,
    kms_client: KmsClient | None = None,
    service: str = "identity",
    version: str = "",
    attempts: LoginAttemptStore | None = None,
    email_sender: EmailSender | None = None,
    limiter_enabled: bool | None = None,
    oauth_client_secrets: Mapping[str, str] | None = None,
    oauth_server_stores: OAuthServerStores | None = None,
    consent_renderer: ConsentRenderer | None = None,
    consent_theme: ConsentTheme | None = None,
    tenant_resolver: TenantResolver | None = None,
    device_grant_stores: DeviceGrantStores | None = None,
    session_tenant_resolver: SessionTenantResolver | None = None,
    sso: SsoService | None = None,
    refresh_guard: RefreshGuard | None = None,
) -> APIRouter:
    """The identity router for a product, mounted with no prefix.

    The discovery, JWKS, health, OAuth provider and passkey availability routes always
    mount; the flows mount only when their hooks and stores are supplied. `limiter_enabled`
    left as `None` follows the environment convention, so staging mounts the flows with no
    per-route rate limits and every other environment keeps them. Either way a deployed
    function that mounts the flows must be able to read its `rate-limits` table, so staging
    fails to start before production can refuse every sign-in. `consent_theme` brands
    the built-in OAuth consent screen; `consent_renderer` replaces it. `device_grant_stores`
    backs the device authorization grant and is required when `device_grant_enabled` is on.
    `session_tenant_resolver` wins over `tenant_resolver` and sees the consenting session.
    `sso` mounts the single sign-on start and callback routes, and needs the flows mounted.
    `refresh_guard` is asked before each MCP refresh rotates its token.
    """
    from fastapi import APIRouter  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.config import rate_limits_apply  # noqa: PLC0415

    if limiter_enabled is None:
        limiter_enabled = rate_limits_apply(settings.environment)
        if hooks is not None:
            from webbpulse.ratelimit import require_rate_limit_table  # noqa: PLC0415

            require_rate_limit_table()

    if tokens is None:
        if kms_client is None:
            msg = (
                "build_identity_router needs either a TokenService as `tokens` or a KMS "
                "client as `kms_client` to build one from."
            )
            raise ValueError(msg)
        from webbpulse.identity.service import TokenService as _TokenService  # noqa: PLC0415

        tokens = _TokenService(settings, kms_client)

    resolved_stores = stores if stores is not None else IdentityStores()
    if settings.device_grant_enabled and (device_grant_stores is None or hooks is None):
        msg = (
            "device_grant_enabled is on but build_identity_router was given no "
            "`device_grant_stores` or no hooks. The device grant needs both to issue tokens."
        )
        raise ValueError(msg)
    device_stores = device_grant_stores if settings.device_grant_enabled else None
    if device_stores is not None and (resolved_stores.device_grants is None or resolved_stores.device_codes is None):
        resolved_stores = dataclasses.replace(
            resolved_stores,
            device_grants=resolved_stores.device_grants or device_stores.grants,
            device_codes=resolved_stores.device_codes or device_stores.codes,
        )

    if sso is not None and (hooks is None or resolved_stores.credentials is None):
        msg = (
            "build_identity_router was given `sso` but no hooks or no credential store. "
            "Single sign-on issues sessions through the flows, which need both."
        )
        raise ValueError(msg)

    prefix = identity_prefix(settings)

    router = APIRouter(tags=["identity"])

    discovery_body = tokens.discovery()
    if settings.mcp_oauth_enabled:
        from webbpulse.identity.oauth_server import extend_discovery_document  # noqa: PLC0415

        discovery_body = extend_discovery_document(discovery_body, settings)
    if settings.device_grant_enabled:
        from webbpulse.identity.device_grant import DEVICE_CODE_PATH  # noqa: PLC0415

        discovery_body = {
            **discovery_body,
            "device_authorization_endpoint": f"{settings.issuer}{DEVICE_CODE_PATH}",
        }

    @router.get(f"{prefix}{DISCOVERY_PATH}", include_in_schema=False)
    async def discovery_document() -> JSONResponse:
        """Serve the OpenID discovery document with its long cache header.

        Carries the authorization server's endpoints as well when `mcp_oauth_enabled` is
        on, so a client that finds this document first needs no second discovery step.
        """
        return JSONResponse(discovery_body, headers={"Cache-Control": DISCOVERY_CACHE_CONTROL})

    @router.get(f"{prefix}{JWKS_PATH}", include_in_schema=False)
    async def jwks_document() -> JSONResponse:
        """Serve the JWKS with its short cache header, sized for key rotation."""
        return JSONResponse(tokens.jwks(), headers={"Cache-Control": JWKS_CACHE_CONTROL})

    @router.get(f"{prefix}{HEALTH_PATH}", include_in_schema=False)
    async def health() -> dict[str, Any]:
        """Report service health, matching `webbpulse.http.health_router`'s shape."""
        return {
            "status": "healthy",
            "service": service,
            "version": version,
        }

    _mount_oauth_discovery(
        router,
        prefix=prefix,
        settings=settings,
        hooks=hooks,
        stores=resolved_stores,
        oauth_client_secrets=oauth_client_secrets,
    )

    from webbpulse.identity.passkey_routes import register_passkey_availability  # noqa: PLC0415

    register_passkey_availability(router, prefix=prefix, settings=settings)

    if hooks is not None and resolved_stores.credentials is not None:
        _mount_flows(
            router,
            prefix=prefix,
            settings=settings,
            hooks=hooks,
            stores=resolved_stores,
            tokens=tokens,
            attempts=attempts,
            email_sender=email_sender,
            limiter_enabled=limiter_enabled,
            kms_client=kms_client,
            oauth_client_secrets=oauth_client_secrets,
            device_grant_stores=device_stores,
            sso=sso,
        )

    if settings.mcp_oauth_enabled:
        _mount_oauth_server(
            router,
            prefix=prefix,
            settings=settings,
            hooks=hooks,
            stores=resolved_stores,
            oauth_server_stores=oauth_server_stores,
            tokens=tokens,
            attempts=attempts,
            email_sender=email_sender,
            limiter_enabled=limiter_enabled,
            kms_client=kms_client,
            consent_renderer=consent_renderer,
            consent_theme=consent_theme,
            tenant_resolver=tenant_resolver,
            session_tenant_resolver=session_tenant_resolver,
            refresh_guard=refresh_guard,
        )

    if device_stores is not None and hooks is not None:
        _mount_device_grant(
            router,
            prefix=prefix,
            settings=settings,
            hooks=hooks,
            stores=resolved_stores,
            device_grant_stores=device_stores,
            tokens=tokens,
            attempts=attempts,
            email_sender=email_sender,
            limiter_enabled=limiter_enabled,
            kms_client=kms_client,
            consent_theme=consent_theme,
        )

    _declare_identity_responses(router, prefix)
    return router


def _mount_oauth_server(
    router: APIRouter,
    *,
    prefix: str,
    settings: IdentitySettings,
    hooks: IdentityHooks | None,
    stores: IdentityStores,
    oauth_server_stores: OAuthServerStores | None,
    tokens: TokenService,
    attempts: LoginAttemptStore | None,
    email_sender: EmailSender | None,
    limiter_enabled: bool,
    kms_client: Any,
    consent_renderer: ConsentRenderer | None,
    consent_theme: ConsentTheme | None,
    tenant_resolver: TenantResolver | None,
    session_tenant_resolver: SessionTenantResolver | None = None,
    refresh_guard: RefreshGuard | None = None,
) -> None:
    """Mount the OAuth 2.1 authorization server, behind `mcp_oauth_enabled`.

    Refuses rather than silently mounting nothing when the flag is on and the stores are
    absent: a deployment that advertises an authorization server in its discovery document
    and then answers 404 on `/authorize` is worse than one that fails at startup.
    """
    from webbpulse.identity.oauth_server import build_oauth_server_router  # noqa: PLC0415

    if oauth_server_stores is None:
        msg = (
            "mcp_oauth_enabled is on but build_identity_router was given no "
            "`oauth_server_stores`. The authorization server needs its client, code and "
            "consent stores, and mounting the discovery documents without them would "
            "advertise endpoints that answer 404."
        )
        raise ValueError(msg)

    flows = _resolver_flows(
        settings, hooks, stores, tokens, attempts=attempts, email_sender=email_sender, kms_client=kms_client
    )

    limits = _ip_limits(limiter_enabled)

    subject_resolver = _authorization_subject_resolver(settings, hooks, flows, tokens)

    router.include_router(
        build_oauth_server_router(
            settings,
            flows,
            oauth_server_stores,
            tokens=tokens,
            prefix=prefix,
            consent_renderer=consent_renderer,
            consent_theme=consent_theme,
            tenant_resolver=tenant_resolver,
            session_tenant_resolver=session_tenant_resolver,
            limits=limits,
            authorization_subject_resolver=subject_resolver,
            refresh_guard=refresh_guard,
        )
    )


def _mount_device_grant(
    router: APIRouter,
    *,
    prefix: str,
    settings: IdentitySettings,
    hooks: IdentityHooks,
    stores: IdentityStores,
    device_grant_stores: DeviceGrantStores,
    tokens: TokenService,
    attempts: LoginAttemptStore | None,
    email_sender: EmailSender | None,
    limiter_enabled: bool,
    kms_client: Any,
    consent_theme: ConsentTheme | None,
) -> None:
    """Mount the RFC 8628 device authorization grant, behind `device_grant_enabled`."""
    from webbpulse.identity.device_grant import build_device_grant_router  # noqa: PLC0415

    flows = _resolver_flows(
        settings, hooks, stores, tokens, attempts=attempts, email_sender=email_sender, kms_client=kms_client
    )
    router.include_router(
        build_device_grant_router(
            settings,
            hooks,
            device_grant_stores,
            tokens=tokens,
            subject_resolver=_authorization_subject_resolver(settings, hooks, flows, tokens),
            prefix=prefix,
            limits=_ip_limits(limiter_enabled),
            consent_theme=consent_theme,
        )
    )


def _ip_limits(limiter_enabled: bool) -> Callable[..., list[Any]]:
    """A builder for per-IP rate limit dependencies, empty when the limiter is off."""

    def limits(*specs: tuple[str, tuple[int, int], str]) -> list[Any]:
        """The rate limit dependencies for one route.

        The third element of a spec names the key: `ip` is the source address, and
        `ip64` groups IPv6 by its /64 so a host cannot rotate through its own prefix.
        """
        if not limiter_enabled:
            return []
        from fastapi import Depends  # noqa: PLC0415

        from webbpulse.ratelimit import identity_from_ip, identity_from_ip_prefix, rate_limit  # noqa: PLC0415

        keys = {"ip": identity_from_ip, "ip64": identity_from_ip_prefix}
        return [
            Depends(
                rate_limit(keys.get(kind, identity_from_ip), limit=limit, window_seconds=window, namespace=namespace)
            )
            for namespace, (limit, window), kind in specs
        ]

    return limits


def _refresh_admission(limiter_enabled: bool) -> Callable[[Request], Callable[[str], None] | None]:
    """A builder for the count `POST /refresh` makes once it knows whose session it has.

    A usable session counts against its stored `family_id`, which no header or rotated
    cookie changes. An unknown, revoked or expired cookie is not counted here: its 401
    costs no more than a 429 would, and a client waits on a 429 rather than signing in. A
    counter that cannot be reached refuses, as on every other identity route.

    Args:
        limiter_enabled: Whether this deployment applies rate limits.

    Returns:
        A function from a request to the `admit` callback `IdentityFlows.refresh` takes, or
        to `None` when limits are off.
    """
    if not limiter_enabled:
        return lambda _request: None

    from webbpulse.ratelimit import RateLimiter, rate_limit_headers, rate_limit_refusal  # noqa: PLC0415

    name = "refresh-session"
    limiter = RateLimiter(namespace=name)
    limit, window = REFRESH_SESSION_LIMIT

    def for_request(request: Request) -> Callable[[str], None]:
        """Bind the count to one request."""

        def admit(family_id: str) -> None:
            """Count one refresh, raising the 429 when the session's limit is spent."""
            decision = limiter.check(family_id, limit=limit, window_seconds=window)
            request.state.rate_limit_headers = rate_limit_headers(decision, policy_name=name)
            if not decision.allowed:
                raise rate_limit_refusal(decision, policy_name=name)

        return admit

    return for_request


def _resolver_flows(
    settings: IdentitySettings,
    hooks: IdentityHooks | None,
    stores: IdentityStores,
    tokens: TokenService,
    *,
    attempts: LoginAttemptStore | None,
    email_sender: EmailSender | None,
    kms_client: Any,
) -> Any:
    """The `IdentityFlows` a browser subject resolver peeks sessions through, or `None` without stores."""
    if hooks is None or stores.credentials is None or stores.refresh_tokens is None:
        return None
    from webbpulse.identity.flows import IdentityFlows  # noqa: PLC0415

    return IdentityFlows(
        settings,
        hooks,
        stores,
        tokens,
        attempts=attempts,
        email_sender=email_sender,
        kms_client=kms_client,
    )


def _authorization_subject_resolver(
    settings: IdentitySettings,
    hooks: IdentityHooks | None,
    flows: Any,
    tokens: TokenService,
) -> Callable[[Request], AuthorizationSubject | None]:
    """The resolver for the signed-in person behind a browser page, shared by OAuth and the device grant."""
    from webbpulse.identity.oauth_server import AuthorizationSubject  # noqa: PLC0415

    def subject_resolver(request: Request) -> AuthorizationSubject | None:
        """The signed-in user for an authorization request.

        The shared claims path first. Without a bearer, a browser that opened `/authorize`
        from an MCP client carries only the refresh cookie, so that is read next, strictly
        read-only: `SessionService.peek` rotates nothing and trips no reuse detection, and
        the user must still load and pass `may_authenticate`, as a refresh would require.
        A request presenting a token that is not a browser session, such as a device or MCP
        access token, resolves to no one, with no fallback to the cookie.
        """
        from webbpulse.identity.claims import is_browser_session  # noqa: PLC0415
        from webbpulse.identity.hooks import AuthenticationRefused  # noqa: PLC0415
        from webbpulse.identity.mfa import AMR_PASSWORD, access_token_amr  # noqa: PLC0415

        presented = _presented_claims(request, tokens)
        if presented is not None and not is_browser_session(presented, settings.audience):
            return None
        claims = _claims_from_request(request, tokens)
        user_id = claims.get("sub", "")
        if user_id:
            email, name = str(claims.get("email", "") or ""), str(claims.get("name", "") or "")
            if not email and hooks is not None:
                email, name = _account_of(hooks.load_user_by_id(user_id))
            return AuthorizationSubject(
                user_id=user_id,
                auth_time=_int_claim(claims.get("auth_time", "")),
                session_id=claims.get("sid", ""),
                email=email,
                name=name,
                amr=_amr_claim(presented or {}),
            )
        if flows is None or hooks is None:
            return None
        presented = flows.sessions.peek(request.cookies.get(settings.cookie_name, ""))
        if presented is None:
            return None
        user = hooks.load_user_by_id(presented.user_id)
        if user is None:
            return None
        try:
            hooks.may_authenticate(user)
        except AuthenticationRefused:
            return None
        email, name = _account_of(user)
        return AuthorizationSubject(
            user_id=presented.user_id,
            auth_time=presented.auth_time,
            session_id=presented.family_id,
            email=email,
            name=name,
            amr=access_token_amr(presented.amr or (AMR_PASSWORD,)),
        )

    return subject_resolver


def _declare_identity_responses(router: APIRouter, prefix: str) -> None:
    """Declare the real statuses on every mounted route, from the three package tables.

    Applied once at the end, so a route declared in any of the three modules is covered and
    a route this deployment did not mount is simply absent.
    """
    from webbpulse.identity.ephemeral_routes import EPHEMERAL_ROUTE_RESPONSES  # noqa: PLC0415
    from webbpulse.identity.oauth_routes import OAUTH_ROUTE_RESPONSES  # noqa: PLC0415
    from webbpulse.identity.passkey_routes import PASSKEY_ROUTE_RESPONSES  # noqa: PLC0415
    from webbpulse.identity.sso_routes import SSO_ROUTE_RESPONSES  # noqa: PLC0415

    for table in (
        IDENTITY_ROUTE_RESPONSES,
        OAUTH_ROUTE_RESPONSES,
        PASSKEY_ROUTE_RESPONSES,
        EPHEMERAL_ROUTE_RESPONSES,
        SSO_ROUTE_RESPONSES,
    ):
        _declare_route_responses(router, prefix, table)


def _mount_oauth_discovery(
    router: APIRouter,
    *,
    prefix: str,
    settings: IdentitySettings,
    hooks: IdentityHooks | None,
    stores: IdentityStores,
    oauth_client_secrets: Mapping[str, str] | None,
) -> None:
    """Mount `GET <prefix>/oauth/providers`, with a service behind it where one can exist.

    The route mounts either way; without both OAuth stores and hooks it answers an empty
    provider list.
    """
    from webbpulse.identity.oauth_routes import register_oauth_provider_discovery  # noqa: PLC0415

    oauth_service = None
    if hooks is not None and stores.oauth_states is not None and stores.oauth_links is not None:
        from webbpulse.identity.oauth import OAuthService  # noqa: PLC0415

        oauth_service = OAuthService(
            settings,
            hooks,
            states=stores.oauth_states,
            links=stores.oauth_links,
            credentials=stores.credentials,
            passkeys=stores.passkeys,
            client_secrets=oauth_client_secrets,
        )

    register_oauth_provider_discovery(router, prefix=prefix, oauth=oauth_service)


def _mount_flows(
    router: APIRouter,
    *,
    prefix: str,
    settings: IdentitySettings,
    hooks: IdentityHooks,
    stores: IdentityStores,
    tokens: TokenService,
    attempts: LoginAttemptStore | None,
    email_sender: EmailSender | None,
    limiter_enabled: bool,
    kms_client: Any = None,
    oauth_client_secrets: Mapping[str, str] | None = None,
    device_grant_stores: DeviceGrantStores | None = None,
    sso: SsoService | None = None,
) -> None:
    """Add the M2 flow routes, and M3's four email routes, to an already-built router.

    Also mounts the MFA, OAuth, single sign-on and passkey routes when their collaborators
    are present.
    Every route returns an explicit `JSONResponse`.
    """
    from fastapi import Body, Depends  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.identity.flows import (  # noqa: PLC0415
        IdentityFlows,
        LoginRejected,
        MfaChallengeRequired,
        RateLimited,
    )
    from webbpulse.identity.no_store import no_store_route  # noqa: PLC0415
    from webbpulse.identity.passwords import PasswordRejected  # noqa: PLC0415

    _bind_fastapi_request()

    flows = IdentityFlows(
        settings,
        hooks,
        stores,
        tokens,
        attempts=attempts,
        email_sender=email_sender,
        kms_client=kms_client,
        oauth_client_secrets=oauth_client_secrets,
    )

    from webbpulse.identity.events import register_user_purge_events  # noqa: PLC0415

    register_user_purge_events(router, flows)

    def limits(*specs: tuple[str, tuple[int, int], str]) -> list[Any]:
        """Build the rate limit dependencies for one route, or none when disabled."""
        if not limiter_enabled:
            return []
        from webbpulse.ratelimit import identity_from_ip, identity_from_ip_prefix, rate_limit  # noqa: PLC0415

        key_fns = {"ip": identity_from_ip, "ip64": identity_from_ip_prefix}
        built: list[Any] = []
        for namespace, (limit, window), key in specs:
            key_fn = key_fns.get(key, _email_key_fn)
            built.append(
                Depends(
                    rate_limit(
                        key_fn,
                        limit=limit,
                        window_seconds=window,
                        namespace=namespace,
                    )
                )
            )
        return built

    def set_refresh_cookie(response: JSONResponse, token: str) -> JSONResponse:
        """Attach the refresh cookie with section 5.5's attributes.

        `httponly`, `secure`, `samesite=lax` and a scoped `path` are what keep the token
        out of JavaScript, off plain HTTP and off other routes.
        """
        response.set_cookie(settings.cookie_name, token, **settings.cookie_kwargs())
        return response

    def clear_refresh_cookie(response: JSONResponse) -> JSONResponse:
        """Delete the refresh cookie, with the same attributes it was set with.

        `path` and `domain` must match the `Set-Cookie` that created it, or the browser
        treats the deletion as a different cookie and leaves the original in place.
        """
        kwargs = settings.cookie_kwargs()
        domain = kwargs.get("domain")
        samesite = str(kwargs.get("samesite", "lax"))
        response.delete_cookie(
            settings.cookie_name,
            path=str(kwargs.get("path", "/")),
            domain=str(domain) if domain else None,
            secure=bool(kwargs.get("secure", True)),
            httponly=True,
            samesite=_samesite(samesite),
        )
        return response

    def rejected(request: Request, exc: LoginRejected) -> JSONResponse:
        """Render any flow refusal in the shared error envelope."""
        from webbpulse.http import error_body  # noqa: PLC0415

        headers = {}
        if isinstance(exc, RateLimited):
            headers["Retry-After"] = str(exc.retry_after)
        return JSONResponse(
            error_body(exc.status_code, exc.message, request, error_code=exc.error_code),
            status_code=exc.status_code,
            headers=headers,
        )

    def policy_rejected(request: Request, exc: PasswordRejected) -> JSONResponse:
        """Render a password policy refusal as a 422 in the shared error envelope."""
        from webbpulse.http import error_body  # noqa: PLC0415

        return JSONResponse(
            error_body(422, exc.message, request, error_code=exc.error_code),
            status_code=422,
        )

    def context(request: Request) -> tuple[str, str]:
        """The IP and user agent every flow method wants, read once per request."""
        from webbpulse.http import client_ip  # noqa: PLC0415

        return client_ip(request), request.headers.get("user-agent", "")

    def success_body(result: Any) -> dict[str, Any]:
        """The success envelope for an authentication.

        `access_token` and `expires_in` only, plus whatever the flow added, plus the
        product's `user` and `boot` when its `session_payload` hook supplied them. The
        refresh token is never in the body: it goes in the cookie.
        """
        return merge_session_payload(
            {
                "access_token": result.access_token,
                "token_type": "Bearer",
                "expires_in": result.expires_in,
                **dict(result.extra),
            },
            result.session_payload,
        )

    @no_store_route(
        router,
        f"{prefix}{REGISTER_PATH}",
        dependencies=limits(("register", REGISTER_IP_LIMIT, "ip")),
    )
    async def register(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Register an account, returning tokens unless the address already has one.

        The body's `attributes` is client supplied: a non-object value is dropped, and the
        flow keeps only the keys named in `settings.registration_attributes`.
        """
        ip, user_agent = context(request)
        raw_attributes = payload.get("attributes")
        client_attributes = raw_attributes if isinstance(raw_attributes, dict) else {}
        try:
            result = await run_sync(
                lambda: flows.register(
                    email=str(payload.get("email", "")),
                    password=str(payload.get("password", "")),
                    ip=ip,
                    user_agent=user_agent,
                    attributes=client_attributes,
                )
            )
        except PasswordRejected as exc:
            return policy_rejected(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)

        if result is None:
            return JSONResponse({"registered": True}, status_code=200)

        return set_refresh_cookie(
            JSONResponse({"registered": True, **success_body(result)}, status_code=201),
            result.refresh_token,
        )

    @no_store_route(
        router,
        f"{prefix}{LOGIN_PATH}",
        dependencies=limits(
            ("login-ip", LOGIN_IP_LIMIT, "ip"),
            ("login-email", LOGIN_EMAIL_LIMIT, "email"),
        ),
    )
    async def login(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Sign in with a password, or answer an MFA challenge when one is required."""
        ip, user_agent = context(request)
        try:
            result = await run_sync(
                lambda: flows.login(
                    email=str(payload.get("email", "")),
                    password=str(payload.get("password", "")),
                    ip=ip,
                    user_agent=user_agent,
                )
            )
        except MfaChallengeRequired as challenge:
            return JSONResponse(challenge.challenge.as_body())
        except LoginRejected as exc:
            return rejected(request, exc)
        return set_refresh_cookie(JSONResponse(success_body(result)), result.refresh_token)

    @router.post(
        f"{prefix}{PASSWORD_PATH}",
        dependencies=limits(("password-change", PASSWORD_CHANGE_IP_LIMIT, "ip")),
    )
    async def change_password(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Change the caller's password, taking the subject from the verified claims."""
        subject = _subject_from_request(request, tokens)
        if not subject:
            return rejected(
                request,
                LoginRejected(
                    "Sign in to change your password.",
                    error_code="NOT_AUTHENTICATED",
                    status_code=401,
                ),
            )
        ip, user_agent = context(request)
        session_id = _session_from_request(request, tokens)
        try:
            await run_sync(
                lambda: flows.change_password(
                    user_id=subject,
                    current_password=str(payload.get("current_password", "")),
                    new_password=str(payload.get("new_password", "")),
                    ip=ip,
                    user_agent=user_agent,
                    keep_family_id=session_id,
                    family_ids=_string_list(payload.get("family_ids")),
                )
            )
        except PasswordRejected as exc:
            return policy_rejected(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"changed": True})

    admit_refresh = _refresh_admission(limiter_enabled)

    @no_store_route(
        router,
        f"{prefix}{REFRESH_PATH}",
        dependencies=limits(("refresh", REFRESH_IP_LIMIT, "ip64")),
    )
    async def refresh(request: _FastAPIRequest) -> JSONResponse:
        """Exchange the refresh cookie for a new access token and a rotated cookie.

        The address backstop is counted before the token is read, then `admit_refresh`
        counts the session it belongs to. Either limit's 429 leaves the cookie alone. A
        request whose cookie is missing or dead meets only the backstop, so someone signed
        out at a busy address is told 401, not to wait.
        """
        if not _fetch_site_allowed(request):
            return rejected(
                request,
                LoginRejected(
                    "This request did not come from an allowed origin.",
                    error_code="CROSS_SITE_REQUEST",
                    status_code=403,
                ),
            )
        ip, user_agent = context(request)
        presented = request.cookies.get(settings.cookie_name, "")
        try:
            result = await run_sync(
                lambda: flows.refresh(presented, ip=ip, user_agent=user_agent, admit=admit_refresh(request))
            )
        except LoginRejected as exc:
            return clear_refresh_cookie(rejected(request, exc))
        return set_refresh_cookie(JSONResponse(success_body(result)), result.refresh_token)

    @router.post(f"{prefix}{LOGOUT_PATH}")
    async def logout(request: _FastAPIRequest) -> JSONResponse:
        """End the cookie's session and the bearer's own, and clear the refresh cookie.

        A cookie that belongs to another account than the bearer's is left alone. Answers 503,
        keeping the cookie, when either session could not be ended or the bearer could not be
        checked; the call is safe to repeat.
        """
        if not _fetch_site_allowed(request):
            return rejected(
                request,
                LoginRejected(
                    "This request did not come from an allowed origin.",
                    error_code="CROSS_SITE_REQUEST",
                    status_code=403,
                ),
            )
        ip, _ = context(request)
        presented = request.cookies.get(settings.cookie_name, "")

        def sign_out() -> SignOutResult:
            """Identify the tab and end its session, off the event loop."""
            account, session_id = _signing_out_caller(request, tokens)
            return flows.logout(presented, ip=ip, account=account, session_id=session_id)

        try:
            result = await run_sync(sign_out)
        except LoginRejected as exc:
            return rejected(request, exc)
        response = JSONResponse({"signed_out": True})
        return clear_refresh_cookie(response) if result.clear_cookie else response

    @router.post(f"{prefix}{LOGOUT_ALL_PATH}")
    async def logout_all(request: _FastAPIRequest) -> JSONResponse:
        """Revoke the caller's sessions and device logins, and clear the refresh cookie if it is theirs.

        `partial` is true when the store cannot list the caller's sessions, so only the one
        that asked was ended.
        """
        subject = _subject_from_request(request, tokens)
        if not subject:
            return rejected(
                request,
                LoginRejected(
                    "Sign in to sign out everywhere.",
                    error_code="NOT_AUTHENTICATED",
                    status_code=401,
                ),
            )
        ip, _ = context(request)
        session_id = _session_from_request(request, tokens)
        presented = request.cookies.get(settings.cookie_name, "")
        result = await run_sync(
            lambda: flows.logout_all(subject, ip=ip, family_ids=[session_id] if session_id else [], presented=presented)
        )
        if device_grant_stores is not None:
            await run_sync(lambda: device_grant_stores.grants.revoke_all_for_user(subject))
        response = JSONResponse({"signed_out": True, "partial": not result.complete})
        return clear_refresh_cookie(response) if result.clear_cookie else response

    @router.get(f"{prefix}{SESSIONS_PATH}")
    async def list_sessions(request: _FastAPIRequest) -> JSONResponse:
        """List the caller's live sign-in sessions, marking the one this request came from."""
        subject = _subject_from_request(request, tokens)
        if not subject:
            return rejected(
                request,
                LoginRejected(
                    "Sign in to see your sessions.",
                    error_code="NOT_AUTHENTICATED",
                    status_code=401,
                ),
            )
        current = _session_from_request(request, tokens)
        sessions = await run_sync(lambda: flows.list_sessions(subject))
        return JSONResponse(
            {
                "sessions": [
                    {
                        "id": session.family_id,
                        "device": session.device,
                        "ip": session.ip,
                        "last_ip": session.last_ip or session.ip,
                        "client": session.client,
                        "platform": session.platform,
                        "browser": session.browser,
                        "client_id": session.client_id,
                        "started_at": session.started_at,
                        "last_active_at": session.last_active_at,
                        "expires_at": session.expires_at,
                        "amr": list(session.amr),
                        "current": bool(current) and session.family_id == current,
                    }
                    for session in sessions
                ]
            }
        )

    @router.post(f"{prefix}{SESSIONS_REVOKE_OTHERS_PATH}")
    async def revoke_other_sessions(request: _FastAPIRequest) -> JSONResponse:
        """Sign every one of the caller's sessions out except the one this request came from.

        Answers with how many sessions ended, 0 when the caller had no other. The current
        session is the access token's `sid`, so the refresh cookie stays valid.
        """
        subject = _subject_from_request(request, tokens)
        if not subject:
            return rejected(
                request,
                LoginRejected(
                    "Sign in to manage your sessions.",
                    error_code="NOT_AUTHENTICATED",
                    status_code=401,
                ),
            )
        current = _session_from_request(request, tokens)
        ip, _ = context(request)
        revoked = await run_sync(lambda: flows.revoke_other_sessions(subject, current, ip=ip))
        return JSONResponse({"revoked": revoked})

    @router.delete(f"{prefix}{SESSIONS_PATH}/{{family_id}}")
    async def revoke_session(request: _FastAPIRequest, family_id: str) -> JSONResponse:
        """Sign one of the caller's other sessions out.

        Another user's session answers 404 like an unknown one. The session the request came
        from is refused with 400, since ending it is what `logout` does and clears the cookie.
        """
        subject = _subject_from_request(request, tokens)
        if not subject:
            return rejected(
                request,
                LoginRejected(
                    "Sign in to manage your sessions.",
                    error_code="NOT_AUTHENTICATED",
                    status_code=401,
                ),
            )
        if family_id == _session_from_request(request, tokens):
            return rejected(
                request,
                LoginRejected(
                    "This is the session you are using. Sign out to end it.",
                    error_code="CURRENT_SESSION",
                    status_code=400,
                ),
            )
        ip, _ = context(request)
        found = await run_sync(lambda: flows.revoke_session(subject, family_id, ip=ip))
        if not found:
            return rejected(
                request,
                LoginRejected(
                    "No such session.",
                    error_code="SESSION_NOT_FOUND",
                    status_code=404,
                ),
            )
        return JSONResponse({"revoked": True})

    _mount_step_up(
        router,
        prefix=prefix,
        flows=flows,
        tokens=tokens,
        limits=limits,
        context=context,
        rejected=rejected,
        success_body=success_body,
    )

    if flows.desktop_handoff is not None:
        _mount_desktop_handoff(
            router,
            prefix=prefix,
            flows=flows,
            tokens=tokens,
            limits=limits,
            context=context,
            rejected=rejected,
            success_body=success_body,
            set_refresh_cookie=set_refresh_cookie,
        )

    if flows.mfa is not None:
        _mount_mfa(
            router,
            prefix=prefix,
            flows=flows,
            tokens=tokens,
            limits=limits,
            context=context,
            rejected=rejected,
            success_body=success_body,
            set_refresh_cookie=set_refresh_cookie,
        )

    if stores.oauth_states is not None and stores.oauth_links is not None:
        from webbpulse.identity.oauth import OAuthService  # noqa: PLC0415
        from webbpulse.identity.oauth_routes import register_oauth_routes  # noqa: PLC0415

        oauth_service = OAuthService(
            settings,
            hooks,
            states=stores.oauth_states,
            links=stores.oauth_links,
            credentials=stores.credentials,
            passkeys=stores.passkeys,
            client_secrets=oauth_client_secrets,
            kms_client=kms_client,
        )
        if oauth_service.enabled_providers():
            register_oauth_routes(
                router,
                prefix=prefix,
                settings=settings,
                oauth=oauth_service,
                flows=flows,
                tokens=tokens,
                limits=limits,
                context=context,
                rejected=rejected,
                success_body=success_body,
                set_refresh_cookie=set_refresh_cookie,
            )

    if sso is not None:
        from webbpulse.identity.sso_routes import register_sso_routes  # noqa: PLC0415

        register_sso_routes(
            router,
            prefix=prefix,
            settings=settings,
            sso=sso,
            flows=flows,
            limits=limits,
            context=context,
        )

    if flows.passkeys is not None:
        from webbpulse.identity.passkey_routes import register_passkey_routes  # noqa: PLC0415

        register_passkey_routes(
            router,
            prefix=prefix,
            flows=flows,
            tokens=tokens,
            limits=limits,
            context=context,
            rejected=rejected,
            success_body=success_body,
            set_refresh_cookie=set_refresh_cookie,
        )

    from webbpulse.identity.ephemeral_routes import register_ephemeral_routes  # noqa: PLC0415

    register_ephemeral_routes(
        router,
        prefix=prefix,
        settings=settings,
        flows=flows,
        tokens=tokens,
        rejected=rejected,
    )

    if not flows.email_enabled:
        return

    from webbpulse.identity.verification import ConfirmationFailed  # noqa: PLC0415

    def link_refused(request: Request, exc: ConfirmationFailed) -> JSONResponse:
        """Render a refused verification or reset link.

        `exc.reason` is never rendered: whether a token was unknown, expired or already
        spent is information about somebody else's link.
        """
        from webbpulse.http import error_body  # noqa: PLC0415

        return JSONResponse(
            error_body(exc.status_code, exc.message, request, error_code=exc.error_code),
            status_code=exc.status_code,
        )

    @router.post(
        f"{prefix}{VERIFY_REQUEST_PATH}",
        dependencies=limits(
            ("verify-email", VERIFY_EMAIL_LIMIT, "email"),
            ("verify-ip", VERIFY_IP_LIMIT, "ip"),
        ),
    )
    async def request_verification(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Send a verification link, answering the same 200 whatever the address is."""
        ip, _ = context(request)
        try:
            await run_sync(lambda: flows.request_verification(str(payload.get("email", "")), ip=ip))
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"sent": True})

    @router.post(f"{prefix}{VERIFY_CONFIRM_PATH}")
    async def confirm_verification(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Spend a verification token and mark the address verified."""
        ip, _ = context(request)
        try:
            user_id = await run_sync(lambda: flows.confirm_verification(str(payload.get("token", "")), ip=ip))
        except ConfirmationFailed as exc:
            return link_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"verified": True, "user_id": user_id})

    @router.post(
        f"{prefix}{RESET_REQUEST_PATH}",
        dependencies=limits(
            ("reset-email", RESET_EMAIL_LIMIT, "email"),
            ("reset-ip", RESET_IP_LIMIT, "ip"),
        ),
    )
    async def request_password_reset(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Send a password reset link, answering the same 200 whatever the address is."""
        ip, _ = context(request)
        try:
            await run_sync(lambda: flows.request_password_reset(str(payload.get("email", "")), ip=ip))
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"sent": True, "detail": RESET_REQUESTED_MESSAGE})

    @router.post(f"{prefix}{RESET_CONFIRM_PATH}")
    async def confirm_password_reset(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Spend a reset token, set the new password and clear the refresh cookie."""
        ip, _ = context(request)
        try:
            await run_sync(
                lambda: flows.confirm_password_reset(
                    token=str(payload.get("token", "")),
                    new_password=str(payload.get("new_password", "")),
                    ip=ip,
                    family_ids=_string_list(payload.get("family_ids")),
                )
            )
        except ConfirmationFailed as exc:
            return link_refused(request, exc)
        except PasswordRejected as exc:
            return policy_rejected(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return clear_refresh_cookie(JSONResponse({"reset": True}))

    def email_change_step_up(request: Request) -> JSONResponse | None:
        """A 401 `STEP_UP_REQUIRED` when the caller's sign-in is older than the email change window."""
        max_age = int(settings.email_change_max_age.total_seconds())
        if max_age <= 0:
            return None
        from webbpulse.http import error_body  # noqa: PLC0415
        from webbpulse.identity import recent_auth  # noqa: PLC0415
        from webbpulse.identity.scopes import (  # noqa: PLC0415
            STEP_UP_REQUIRED_ERROR_CODE,
            STEP_UP_REQUIRED_MESSAGE,
            step_up_challenge,
        )

        claims = _claims_from_request(request, tokens)
        if recent_auth.is_recently_authenticated((), recent_auth.auth_time_of(claims), max_age=max_age, methods=None):
            return None
        return JSONResponse(
            error_body(
                401,
                STEP_UP_REQUIRED_MESSAGE,
                request,
                error_code=STEP_UP_REQUIRED_ERROR_CODE,
                max_age=max_age,
            ),
            status_code=401,
            headers={"WWW-Authenticate": step_up_challenge(max_age)},
        )

    @router.post(
        f"{prefix}{EMAIL_CHANGE_PATH}",
        dependencies=limits(
            ("email-change-email", VERIFY_EMAIL_LIMIT, "email"),
            ("email-change-ip", VERIFY_IP_LIMIT, "ip"),
        ),
    )
    async def request_email_change(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Mail a confirmation link to a new sign-in address. Nothing changes until it is confirmed.

        Needs a recent sign-in: an older session gets 401 `STEP_UP_REQUIRED` and steps up.
        """
        subject = _subject_from_request(request, tokens)
        if not subject:
            return rejected(
                request,
                LoginRejected(
                    "Sign in to change your email address.",
                    error_code="NOT_AUTHENTICATED",
                    status_code=401,
                ),
            )
        refusal = email_change_step_up(request)
        if refusal is not None:
            return refusal
        ip, _ = context(request)
        session_id = _session_from_request(request, tokens)
        try:
            await run_sync(
                lambda: flows.request_email_change(
                    user_id=subject,
                    new_email=str(payload.get("email", "")),
                    family_id=session_id,
                    ip=ip,
                )
            )
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"sent": True})

    @router.post(
        f"{prefix}{EMAIL_CHANGE_CONFIRM_PATH}",
        dependencies=limits(("email-change-confirm-ip", VERIFY_IP_LIMIT, "ip")),
    )
    async def confirm_email_change(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Spend an email change link, move the sign-in address and end the other sessions."""
        ip, _ = context(request)
        try:
            await run_sync(lambda: flows.confirm_email_change(str(payload.get("token", "")), ip=ip))
        except ConfirmationFailed as exc:
            return link_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"changed": True})


def _mount_mfa(
    router: APIRouter,
    *,
    prefix: str,
    flows: Any,
    tokens: TokenService,
    limits: Callable[..., list[Any]],
    context: Callable[[Request], tuple[str, str]],
    rejected: Callable[[Request, Any], JSONResponse],
    success_body: Callable[[Any], dict[str, Any]],
    set_refresh_cookie: Callable[[JSONResponse, str], JSONResponse],
) -> None:
    """Add M4's five MFA routes, given the closures `_mount_flows` already built.

    `login/totp` stays outside the gateway authorizer because it carries an MFA ticket
    audienced to `<issuer>/mfa`; the other four sit behind it. Step-up is mounted by
    `_mount_step_up`, since a password step-up needs no MFA.
    """
    from fastapi import Body  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.identity.flows import LoginRejected  # noqa: PLC0415
    from webbpulse.identity.mfa import MfaRejected  # noqa: PLC0415
    from webbpulse.identity.no_store import no_store_route  # noqa: PLC0415

    def require_subject(request: Request) -> str:
        """The verified subject of the request, or a `LoginRejected` when there is none."""
        subject = _subject_from_request(request, tokens)
        if not subject:
            msg = "Sign in first."
            raise LoginRejected(msg, error_code="NOT_AUTHENTICATED", status_code=401)
        return subject

    @no_store_route(
        router,
        f"{prefix}{LOGIN_TOTP_PATH}",
        dependencies=limits(("mfa-verify", TOTP_VERIFY_LIMIT, "ip")),
    )
    async def complete_totp_login(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Complete the second leg of an MFA login using a ticket and a code."""
        ip, user_agent = context(request)
        try:
            result = await run_sync(
                lambda: flows.complete_mfa(
                    ticket=str(payload.get("mfa_ticket", "")),
                    code=str(payload.get("code", "")),
                    ip=ip,
                    user_agent=user_agent,
                )
            )
        except MfaRejected as exc:
            return _mfa_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return set_refresh_cookie(JSONResponse(success_body(result)), result.refresh_token)

    @router.post(
        f"{prefix}{TOTP_ENROL_PATH}",
        dependencies=limits(("totp-enrol", TOTP_ENROL_IP_LIMIT, "ip")),
    )
    async def enrol_totp(request: _FastAPIRequest) -> JSONResponse:
        """Begin TOTP enrolment, returning the seed and provisioning URI exactly once."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)

        claims = _claims_from_request(request, tokens)
        account = claims.get("email", "") or subject
        try:
            enrolment = await run_sync(lambda: flows.begin_totp_enrolment(user_id=subject, account_name=account))
        except MfaRejected as exc:
            return _mfa_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse(
            {
                "secret": enrolment.secret,
                "provisioning_uri": enrolment.provisioning_uri,
            }
        )

    @router.post(
        f"{prefix}{TOTP_ACTIVATE_PATH}",
        dependencies=limits(("mfa-verify", TOTP_VERIFY_LIMIT, "ip")),
    )
    async def activate_totp(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Activate TOTP with a code, returning the recovery codes exactly once."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        try:
            codes = await run_sync(lambda: flows.activate_totp(user_id=subject, code=str(payload.get("code", ""))))
        except MfaRejected as exc:
            return _mfa_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"activated": True, "recovery_codes": codes.codes})

    @router.post(
        f"{prefix}{TOTP_DISABLE_PATH}",
        dependencies=limits(("mfa-verify", TOTP_VERIFY_LIMIT, "ip")),
    )
    async def disable_totp(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Turn TOTP off, requiring a current code as well as the bearer token."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        code = _required_code(payload)
        ip, user_agent = context(request)
        try:
            await run_sync(lambda: flows.disable_totp(user_id=subject, code=code, ip=ip, user_agent=user_agent))
        except MfaRejected as exc:
            return _mfa_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"disabled": True})

    @router.post(
        f"{prefix}{RECOVERY_CODES_PATH}",
        dependencies=limits(("mfa-verify", TOTP_VERIFY_LIMIT, "ip")),
    )
    async def regenerate_recovery_codes(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Issue a fresh set of recovery codes, requiring a current code."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        code = _required_code(payload)
        ip, user_agent = context(request)
        try:
            codes = await run_sync(
                lambda: flows.regenerate_recovery_codes(user_id=subject, code=code, ip=ip, user_agent=user_agent)
            )
        except MfaRejected as exc:
            return _mfa_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"recovery_codes": codes.codes})


def _mount_step_up(
    router: APIRouter,
    *,
    prefix: str,
    flows: Any,
    tokens: TokenService,
    limits: Callable[..., list[Any]],
    context: Callable[[Request], tuple[str, str]],
    rejected: Callable[[Request, Any], JSONResponse],
    success_body: Callable[[Any], dict[str, Any]],
) -> None:
    """Add the step-up route, mounted whenever the flows are, since a password needs no MFA."""
    from fastapi import Body  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.identity.flows import LoginRejected  # noqa: PLC0415
    from webbpulse.identity.mfa import MfaRejected  # noqa: PLC0415
    from webbpulse.identity.no_store import no_store_route  # noqa: PLC0415

    @no_store_route(
        router,
        f"{prefix}{STEP_UP_PATH}",
        dependencies=limits(("mfa-verify", TOTP_VERIFY_LIMIT, "ip")),
    )
    async def step_up(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Re-authenticate inside the session, returning a fresher token and no cookie.

        One route and three bodies: `{"password": ...}`, `{"code": ...}` or
        `{"challenge_id": ..., "credential": ...}`. None, or more than one, is the same 422,
        so a client is told what it sent rather than that its factor was wrong.
        """
        subject = _subject_from_request(request, tokens)
        if not subject:
            return rejected(
                request,
                LoginRejected("Sign in first.", error_code="NOT_AUTHENTICATED", status_code=401),
            )
        session_id = _session_from_request(request, tokens)
        password = _step_up_password(payload)
        if password is not None:
            ip, user_agent = context(request)
            try:
                result = await run_sync(
                    lambda: flows.step_up_with_password(
                        user_id=subject,
                        session_id=session_id,
                        password=password,
                        ip=ip,
                        user_agent=user_agent,
                    )
                )
            except MfaRejected as exc:
                return _mfa_refused(request, exc)
            except LoginRejected as exc:
                return rejected(request, exc)
            return JSONResponse(success_body(result))

        credential = _step_up_credential(payload)
        if credential is None:
            code = _required_code(payload)
            ip, user_agent = context(request)
            try:
                result = await run_sync(
                    lambda: flows.step_up(
                        user_id=subject,
                        session_id=session_id,
                        code=code,
                        ip=ip,
                        user_agent=user_agent,
                    )
                )
            except MfaRejected as exc:
                return _mfa_refused(request, exc)
            except LoginRejected as exc:
                return rejected(request, exc)
            return JSONResponse(success_body(result))

        from webbpulse.identity.passkeys import PasskeyRejected  # noqa: PLC0415

        try:
            result = await run_sync(
                lambda: flows.step_up_with_passkey(
                    user_id=subject,
                    session_id=session_id,
                    challenge_id=str(payload.get("challenge_id", "")),
                    credential=credential,
                )
            )
        except PasskeyRejected as exc:
            return _passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse(success_body(result))


def _mount_desktop_handoff(
    router: APIRouter,
    *,
    prefix: str,
    flows: Any,
    tokens: TokenService,
    limits: Callable[..., list[Any]],
    context: Callable[[Request], tuple[str, str]],
    rejected: Callable[[Request, Any], JSONResponse],
    success_body: Callable[[Any], dict[str, Any]],
    set_refresh_cookie: Callable[[JSONResponse, str], JSONResponse],
) -> None:
    """Add the browser to desktop handoff routes, mounted only when a scheme is allowlisted."""
    from fastapi import Body  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.identity.flows import LoginRejected  # noqa: PLC0415
    from webbpulse.identity.no_store import no_store_route  # noqa: PLC0415

    @no_store_route(
        router,
        f"{prefix}{DESKTOP_HANDOFF_PATH}",
        dependencies=limits(("desktop-handoff", DESKTOP_HANDOFF_LIMIT, "ip")),
    )
    async def mint_desktop_handoff(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Mint a single-use code a desktop app redeems for its own session.

        Takes `code_challenge`, `code_challenge_method` (`S256`) and `scheme`, and answers
        `code` and `expires_in`. Needs a browser session's bearer token.
        """
        presented = _presented_claims(request, tokens)
        claims = _claims_from_request(request, tokens)
        subject = claims.get("sub", "")
        if not subject:
            return rejected(
                request,
                LoginRejected("Sign in first.", error_code="NOT_AUTHENTICATED", status_code=401),
            )
        ip, _ = context(request)
        try:
            minted = await run_sync(
                lambda: flows.mint_desktop_handoff(
                    user_id=subject,
                    session_id=claims.get("sid", ""),
                    token_amr=_amr_claim(presented or {}),
                    auth_time=_int_claim(claims.get("auth_time", "")),
                    code_challenge=str(payload.get("code_challenge", "")),
                    code_challenge_method=str(payload.get("code_challenge_method", "")),
                    scheme=str(payload.get("scheme", "")),
                    ip=ip,
                )
            )
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"code": minted.code, "expires_in": minted.expires_in})

    @no_store_route(
        router,
        f"{prefix}{DESKTOP_HANDOFF_EXCHANGE_PATH}",
        dependencies=limits(("desktop-handoff-exchange", DESKTOP_HANDOFF_LIMIT, "ip")),
    )
    async def exchange_desktop_handoff(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Redeem a handoff code with its PKCE verifier for the same session a sign-in issues.

        Takes `code`, `code_verifier` and `scheme`, and answers like `POST /login`: the
        access token in the body and the refresh token in the cookie.
        """
        if not _fetch_site_allowed(request):
            return rejected(
                request,
                LoginRejected(
                    "This request did not come from an allowed origin.",
                    error_code="CROSS_SITE_REQUEST",
                    status_code=403,
                ),
            )
        ip, user_agent = context(request)
        try:
            result = await run_sync(
                lambda: flows.exchange_desktop_handoff(
                    code=str(payload.get("code", "")),
                    code_verifier=str(payload.get("code_verifier", "")),
                    scheme=str(payload.get("scheme", "")),
                    ip=ip,
                    user_agent=user_agent,
                )
            )
        except LoginRejected as exc:
            return rejected(request, exc)
        return set_refresh_cookie(JSONResponse(success_body(result)), result.refresh_token)


def _mfa_refused(request: Request, exc: MfaRejected) -> JSONResponse:
    """Render an MFA refusal in the shared envelope."""
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.http import error_body  # noqa: PLC0415

    return JSONResponse(
        error_body(exc.status_code, exc.message, request, error_code=exc.error_code),
        status_code=exc.status_code,
    )


def _step_up_password(payload: Mapping[str, Any]) -> str | None:
    """The `password` of a password step-up body, or `None` when the body is another kind.

    A blank password, or one sent alongside a code or a credential, is a 422.
    """
    from fastapi.exceptions import RequestValidationError  # noqa: PLC0415

    if "password" not in payload:
        return None
    value = payload.get("password")
    code = payload.get("code")
    if (isinstance(code, str) and code.strip()) or payload.get("credential") is not None:
        raise RequestValidationError(
            [
                {
                    "loc": ("body", "password"),
                    "msg": "Send one of a password, a code or a passkey credential.",
                    "type": "value_error",
                }
            ]
        )
    if not isinstance(value, str) or not value:
        raise RequestValidationError([{"loc": ("body", "password"), "msg": "Field required", "type": "missing"}])
    return value


def _step_up_credential(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    """The `credential` of a passkey step-up body, or `None` when it is the code body.

    A body carrying both a code and a credential is a 422 rather than a silent preference
    for one of them, since a client that sent both does not know which factor it proved.
    """
    from fastapi.exceptions import RequestValidationError  # noqa: PLC0415

    credential = payload.get("credential")
    code = payload.get("code")
    has_code = isinstance(code, str) and bool(code.strip())
    if credential is None:
        return None
    if not isinstance(credential, dict) or has_code:
        raise RequestValidationError(
            [
                {
                    "loc": ("body", "credential"),
                    "msg": "Send either a code or a passkey credential, not both.",
                    "type": "value_error",
                }
            ]
        )
    return credential


def _passkey_refused(request: Request, exc: PasskeyRejected) -> JSONResponse:
    """Render a passkey refusal in the shared envelope, as the passkey routes do."""
    from webbpulse.http import error_body  # noqa: PLC0415

    return JSONResponse(
        error_body(exc.status_code, exc.message, request, error_code=exc.error_code),
        status_code=exc.status_code,
    )


def _required_code(payload: Mapping[str, Any]) -> str:
    """The `code` field of a re-authentication body, or a 422 saying it is missing.

    Raised as a `RequestValidationError` so a client that omitted the field is told so
    rather than being told its code was wrong. A blank string is the same case.
    """
    from fastapi.exceptions import RequestValidationError  # noqa: PLC0415

    value = payload.get("code")
    if not isinstance(value, str) or not value.strip():
        raise RequestValidationError(
            [
                {
                    "loc": ("body", "code"),
                    "msg": "Field required",
                    "type": "missing",
                }
            ]
        )
    return value


def _string_list(value: object) -> list[str] | None:
    """A JSON array of strings from a request body, or `None`.

    `None` and an empty list mean different things to `confirm_password_reset`: `None`
    falls through to the store, an empty list revokes exactly nothing.
    """
    if value is None:
        return None
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    return None


async def run_sync[T](work: Callable[[], T]) -> T:
    """Run blocking work off the event loop.

    Every flow method is synchronous, and bcrypt and boto3 would otherwise stall the
    worker for the whole call. Uses Starlette's threadpool.
    """
    from starlette.concurrency import run_in_threadpool  # noqa: PLC0415

    return await run_in_threadpool(work)


async def _email_key_fn(request: _FastAPIRequest) -> str:
    """Rate limit key for the per-email login limit, falling back to the IP.

    Reads the buffered request body, which does not consume the stream the route handler
    later parses. A malformed body is limited by IP under a different namespace.
    """
    from webbpulse.http import client_ip  # noqa: PLC0415

    try:
        raw = await request.body()
        payload = json.loads(raw) if raw else {}
        email = str(payload.get("email", "")).strip().lower() if isinstance(payload, dict) else ""
    except (TypeError, ValueError, UnicodeDecodeError):
        email = ""
    return f"email:{email}" if email else f"ip:{client_ip(request)}"


def _samesite(value: str) -> Literal["lax", "strict", "none"]:
    """Narrow a configured `samesite` to the three values Starlette accepts.

    `IdentitySettings` already validates the value, so the fallback is unreachable in
    practice and exists to give the type checker a literal.
    """
    return value if value in {"lax", "strict", "none"} else "lax"  # type: ignore[return-value]


def _fetch_site_allowed(request: Request) -> bool:
    """Whether `Sec-Fetch-Site` allows this state-changing cookie request.

    A `cross-site` value is a forged request, because page JavaScript cannot set the
    header. A missing header is allowed, since non-browser clients send none.
    """
    value = request.headers.get("sec-fetch-site", "")
    return not value or value.lower() in ALLOWED_FETCH_SITES


def _int_claim(value: str) -> int:
    """An integer claim carried as a string, or 0 when absent or malformed."""
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _amr_claim(claims: Mapping[str, Any]) -> tuple[str, ...]:
    """The `amr` of verified claims as a tuple, whether it arrived as a list or the gateway's string."""
    from webbpulse.identity.claims import coerce_claims  # noqa: PLC0415

    value = coerce_claims(claims).get("amr")
    if isinstance(value, list):
        return tuple(str(method) for method in value)
    return ()


def _subject_from_request(request: Request, tokens: TokenService) -> str:
    """The `sub` claim of the calling request, or an empty string."""
    return _claims_from_request(request, tokens).get("sub", "")


def _session_from_request(request: Request, tokens: TokenService) -> str:
    """The `sid` session claim of the calling request, or an empty string."""
    return _claims_from_request(request, tokens).get("sid", "")


def _signing_out_caller(request: Request, tokens: TokenService) -> tuple[str, str]:
    """The account and session id a tab is signing out of, even when its token has expired.

    Both are empty without a browser session token this service signed. They only say whose
    session to end and must not authorise anything.

    Raises:
        LoginRejected: A 503, when a signing key did not load and the token cannot be checked.
    """
    from webbpulse.identity.claims import is_browser_session  # noqa: PLC0415
    from webbpulse.identity.flows import LoginRejected  # noqa: PLC0415
    from webbpulse.identity.service import InvalidToken, SigningKeyUnavailable  # noqa: PLC0415

    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return "", ""
    try:
        claims = tokens.identify_expired_session_for_sign_out(token)
    except InvalidToken:
        return "", ""
    except SigningKeyUnavailable as exc:
        msg = "Signing out did not finish. Try again."
        raise LoginRejected(msg, error_code="SIGN_OUT_INCOMPLETE", status_code=503) from exc
    if not is_browser_session(claims, tokens.settings.audience):
        return "", ""
    return str(claims["sub"]), str(claims.get("sid") or "")


def _claims_from_request(request: Request, tokens: TokenService) -> dict[str, str]:
    """Verified claims for a route the gateway's JWT authorizer sits in front of.

    Prefers the authorizer context header the gateway has already verified, and falls
    back to verifying the bearer token locally. Empty mapping means not authenticated,
    which is also the answer for any token that is not a browser session: a client's grant
    (`client_id` or `grant`) or a token for another audience, such as a device login's.
    """
    from webbpulse.identity.claims import is_browser_session  # noqa: PLC0415

    claims = _presented_claims(request, tokens)
    if claims is None or not is_browser_session(claims, tokens.settings.audience):
        return {}
    return {str(k): str(v) for k, v in claims.items()}


def _presented_claims(request: Request, tokens: TokenService) -> dict[str, Any] | None:
    """The verified claims of whatever token the request presents, browser session or not.

    The authorizer context first, then the bearer verified locally against the session
    and device audiences, so a device token is recognised as one rather than read as no
    token at all. `None` when nothing verifiable was presented.
    """
    from webbpulse.identity.claims import ClaimsUnavailable, read_authorizer_claims  # noqa: PLC0415

    try:
        return read_authorizer_claims(request).raw
    except ClaimsUnavailable:
        pass

    authorization = request.headers.get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    settings = tokens.settings
    try:
        return dict(tokens.verify_access_token(token, audience=[settings.audience, settings.device_token_audience]))
    except Exception:
        return None


IDENTITY_ROUTE_RESPONSES: Final[dict[tuple[str, str], dict[int, str]]] = {
    ("POST", REGISTER_PATH): {
        201: "Account created and signed in",
        400: "The request carried no email address",
        403: "Registration or password sign up is closed on this deployment",
        429: "Too many registration attempts from this address",
    },
    ("POST", LOGIN_PATH): {
        400: "The request carried no email address",
        401: "The credentials were refused",
        403: "The account is locked or password sign in is closed",
        429: "Too many sign in attempts from this address",
    },
    ("POST", REFRESH_PATH): {
        401: "The refresh material was refused",
        403: "The request did not come from an allowed origin",
        429: "Too many refresh attempts from this address",
    },
    ("POST", LOGOUT_PATH): {403: "The request did not come from an allowed origin"},
    ("POST", LOGOUT_ALL_PATH): {401: "No bearer token was presented"},
    ("GET", SESSIONS_PATH): {401: "No bearer token was presented"},
    ("POST", SESSIONS_REVOKE_OTHERS_PATH): {401: "No bearer token was presented"},
    ("DELETE", f"{SESSIONS_PATH}/{{family_id}}"): {
        400: "The session is the one the request came from",
        401: "No bearer token was presented",
        404: "No live session of that id belongs to the caller",
    },
    ("POST", EMAIL_CHANGE_PATH): {
        400: "The address is malformed or already the sign-in address",
        401: "No bearer token was presented, or the sign-in is too old and needs a step-up",
        409: "Another account already uses the address",
        429: "Too many email change requests",
        501: "The product cannot change a sign-in address",
    },
    ("POST", EMAIL_CHANGE_CONFIRM_PATH): {
        400: "The link is unknown, expired or already used",
        409: "Another account claimed the address since the request",
        429: "Too many attempts from this address",
    },
    ("POST", PASSWORD_PATH): {
        401: "The current password was refused",
        429: "Too many attempts from this address, or the account is locked",
    },
    ("POST", VERIFY_REQUEST_PATH): {429: "Too many verification requests"},
    ("POST", VERIFY_CONFIRM_PATH): {400: "The link is unknown, expired or already used"},
    ("POST", RESET_REQUEST_PATH): {429: "Too many reset requests"},
    ("POST", RESET_CONFIRM_PATH): {400: "The link is unknown, expired or already used"},
    ("POST", LOGIN_TOTP_PATH): {
        401: "The code was refused",
        403: "The challenge is no longer open",
        429: "Too many attempts from this address, or the account is locked",
    },
    ("POST", TOTP_ENROL_PATH): {
        401: "No bearer token was presented, or the account may not sign in",
        404: "No such account",
        429: "Too many enrolment attempts",
    },
    ("POST", TOTP_ACTIVATE_PATH): {
        401: "No bearer token was presented, the code was refused, or the account may not sign in",
        404: "No such account",
        429: "Too many attempts from this address",
    },
    ("POST", TOTP_DISABLE_PATH): {
        401: "No bearer token was presented, or the code was refused",
        429: "Too many attempts from this address, or the account is locked",
    },
    ("POST", RECOVERY_CODES_PATH): {
        401: "No bearer token was presented, or the code was refused",
        429: "Too many attempts from this address, or the account is locked",
    },
    ("POST", DESKTOP_HANDOFF_PATH): {
        400: "The scheme is not allowlisted, or the challenge is not a PKCE S256 challenge",
        401: "No browser session bearer token was presented",
        429: "Too many handoffs from this address",
    },
    ("POST", DESKTOP_HANDOFF_EXCHANGE_PATH): {
        400: "The code is unknown, spent, expired, or does not match the verifier or scheme",
        403: "The request came from another site, or the account may not sign in",
        429: "Too many handoffs from this address",
    },
    ("POST", STEP_UP_PATH): {
        401: "No bearer token was presented, or the password or factor was refused",
        403: "Password sign in is closed on this deployment",
        429: "Too many attempts from this address, or the account is locked",
        501: "A passkey step-up was sent to a deployment with passkeys off",
        503: "Neither a password nor a second factor is available to this user",
    },
}
"""The statuses the identity routes really answer, keyed by method and unprefixed path.

FastAPI declares a route with 200 and 422 alone, so without this the published document
promises statuses the routes do not keep: `POST /register` answers 400 to a body with no
email, `GET /oauth/callback` answers 303 on every browser leg, and every rate limited route
answers 429. That is not cosmetic, because the post-deploy suite holds each operation to its
own `responses` table.

A route's rate limited statuses are declared here whether or not this deployment mounts the
limiter, since the document describes the route rather than one environment's settings.
"""


def _declare_route_responses(router: APIRouter, prefix: str, table: Mapping[tuple[str, str], dict[int, str]]) -> None:
    """Add each route's real statuses to its OpenAPI responses, leaving existing ones alone.

    Keyed by unprefixed path so one table serves every deployment whatever issuer path the
    settings give it. A status a route already describes keeps its own description.
    """
    from fastapi.routing import APIRoute  # noqa: PLC0415

    for route in router.routes:
        if not isinstance(route, APIRoute):
            continue
        if not route.path.startswith(prefix):
            continue
        bare = route.path[len(prefix) :]
        for method in route.methods or ():
            for status_code, description in table.get((method, bare), {}).items():
                route.responses.setdefault(status_code, {"description": description})


def _account_of(user: Mapping[str, Any] | None) -> tuple[str, str]:
    """The email and display name a user record carries, for the consent screen."""
    if not user:
        return "", ""
    name = user.get("name") or user.get("display_name") or user.get("full_name") or ""
    return str(user.get("email", "") or ""), str(name)
