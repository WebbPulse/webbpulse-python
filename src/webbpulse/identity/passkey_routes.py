"""The eight passkey HTTP routes, plus the unconditional availability route.

The eight mount onto the identity router when both passkey tables exist;
`GET /passkeys/availability` mounts in every deployment through its own function. The two
`/login/mfa/passkey` routes, which answer a login MFA challenge with a passkey, mount
alongside them only when `passkeys_second_factor` is on.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

from webbpulse.identity.router import (
    _mfa_refused,
    _subject_from_request,
    run_sync,
)

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Callable

    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse

    from webbpulse.identity.service import TokenService
    from webbpulse.identity.settings import IdentitySettings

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


__all__ = [
    "LOGIN_MFA_PASSKEY_OPTIONS_PATH",
    "LOGIN_MFA_PASSKEY_VERIFY_PATH",
    "LOGIN_PASSKEY_OPTIONS_PATH",
    "LOGIN_PASSKEY_VERIFY_PATH",
    "PASSKEYS_PATH",
    "PASSKEY_AVAILABILITY_CACHE_CONTROL",
    "PASSKEY_AVAILABILITY_PATH",
    "PASSKEY_ITEM_PATH",
    "PASSKEY_LOGIN_LIMIT",
    "PASSKEY_OPTIONS_LIMIT",
    "PASSKEY_REGISTER_LIMIT",
    "PASSKEY_REGISTER_OPTIONS_PATH",
    "PASSKEY_REGISTER_VERIFY_PATH",
    "PASSKEY_ROUTE_RESPONSES",
    "STEP_UP_PASSKEY_OPTIONS_PATH",
    "register_passkey_availability",
    "register_passkey_routes",
]

PASSKEY_REGISTER_OPTIONS_PATH = "/passkeys/register/options"
PASSKEY_REGISTER_VERIFY_PATH = "/passkeys/register/verify"

LOGIN_PASSKEY_OPTIONS_PATH = "/login/passkey/options"
LOGIN_PASSKEY_VERIFY_PATH = "/login/passkey/verify"

LOGIN_MFA_PASSKEY_OPTIONS_PATH = "/login/mfa/passkey/options"
LOGIN_MFA_PASSKEY_VERIFY_PATH = "/login/mfa/passkey/verify"

PASSKEYS_PATH = "/passkeys"
PASSKEY_ITEM_PATH = "/passkeys/{credential_id}"

STEP_UP_PASSKEY_OPTIONS_PATH = "/step-up/passkey/options"

PASSKEY_AVAILABILITY_PATH = "/passkeys/availability"

PASSKEY_AVAILABILITY_CACHE_CONTROL = "public, max-age=300"

PASSKEY_OPTIONS_LIMIT = (30, 900)
PASSKEY_LOGIN_LIMIT = (30, 900)
PASSKEY_REGISTER_LIMIT = (10, 3600)


def register_passkey_availability(
    router: APIRouter,
    *,
    prefix: str,
    settings: IdentitySettings,
) -> None:
    """Add `GET <prefix>/passkeys/availability`, the one passkey route that always mounts.

    Anonymous and unrated, answering `{"enabled": ..., "passwordless": ...}` from settings.
    `passwordless` is false whenever `enabled` is false.
    """
    from fastapi.responses import JSONResponse as _JSONResponse  # noqa: PLC0415

    enabled = bool(settings.passkeys_enabled)
    passwordless = enabled and bool(settings.passkeys_passwordless)

    @router.get(
        f"{prefix}{PASSKEY_AVAILABILITY_PATH}",
        tags=["passkeys"],
        summary="Whether this deployment offers passkeys, and passwordless sign-in",
        response_model=None,
    )
    async def passkey_availability() -> Any:
        """Whether this deployment offers passkeys, and whether they are an entry point.

        Both flags are read back from settings rather than inferred from store presence.
        Annotated `-> Any` with `response_model=None` so the OpenAPI schema still builds.
        """
        return _JSONResponse(
            {"enabled": enabled, "passwordless": passwordless},
            headers={"Cache-Control": PASSKEY_AVAILABILITY_CACHE_CONTROL},
        )

    _ = passkey_availability


def register_passkey_routes(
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
    """Add the eight passkey routes. Call only when `flows.passkeys` is not `None`.

    The caller gates the mount so the OpenAPI document describes only what the deployment
    can actually do; the two MFA passkey routes are gated here on
    `flows.passkey_second_factor_enabled` for the same reason.
    """
    from fastapi import Body  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.identity.no_store import no_store_route  # noqa: PLC0415

    _bind_fastapi_request()

    from webbpulse.identity.flows import LoginRejected, MfaChallengeRequired  # noqa: PLC0415
    from webbpulse.identity.passkeys import (  # noqa: PLC0415
        PasskeyRejected,
        passkey_summaries,
        passkey_summary,
    )

    def passkey_refused(request: Request, exc: PasskeyRejected) -> JSONResponse:
        """Render a passkey refusal in the shared envelope."""
        from webbpulse.http import error_body  # noqa: PLC0415

        return JSONResponse(
            error_body(exc.status_code, exc.message, request, error_code=exc.error_code),
            status_code=exc.status_code,
        )

    def require_subject(request: Request) -> str:
        """Return the verified subject claim, raising `LoginRejected` when there is none."""
        subject = _subject_from_request(request, tokens)
        if not subject:
            msg = "Sign in first."
            raise LoginRejected(msg, error_code="NOT_AUTHENTICATED", status_code=401)
        return subject

    @router.post(
        f"{prefix}{PASSKEY_REGISTER_OPTIONS_PATH}",
        dependencies=limits(("passkey-register", PASSKEY_REGISTER_LIMIT, "ip")),
    )
    async def passkey_register_options(request: _FastAPIRequest) -> JSONResponse:
        """Issue a WebAuthn creation challenge for the signed-in caller."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        try:
            challenge = await run_sync(lambda: flows.begin_passkey_registration(user_id=subject))
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"challenge_id": challenge.challenge_id, "publicKey": challenge.options})

    @router.post(
        f"{prefix}{PASSKEY_REGISTER_VERIFY_PATH}",
        dependencies=limits(("passkey-register", PASSKEY_REGISTER_LIMIT, "ip")),
    )
    async def passkey_register_verify(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Verify a WebAuthn creation response and store the new passkey."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        credential = payload.get("credential")
        if not isinstance(credential, dict):
            return passkey_refused(
                request,
                PasskeyRejected(
                    "A credential is required.",
                    error_code="CREDENTIAL_REQUIRED",
                    status_code=422,
                ),
            )
        try:
            record = await run_sync(
                lambda: flows.finish_passkey_registration(
                    user_id=subject,
                    challenge_id=str(payload.get("challenge_id", "")),
                    credential=credential,
                    name=str(payload.get("name", "")),
                )
            )
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"registered": True, "passkey": passkey_summary(record)}, status_code=201)

    @router.post(
        f"{prefix}{LOGIN_PASSKEY_OPTIONS_PATH}",
        dependencies=limits(("passkey-options", PASSKEY_OPTIONS_LIMIT, "ip")),
    )
    async def passkey_login_options(
        request: _FastAPIRequest, payload: dict[str, Any] = Body(default_factory=dict)
    ) -> JSONResponse:
        """Issue an anonymous WebAuthn assertion challenge; the body is optional."""
        try:
            challenge = await run_sync(lambda: flows.begin_passkey_login(email=str(payload.get("email", ""))))
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"challenge_id": challenge.challenge_id, "publicKey": challenge.options})

    @no_store_route(
        router,
        f"{prefix}{LOGIN_PASSKEY_VERIFY_PATH}",
        dependencies=limits(("passkey-login", PASSKEY_LOGIN_LIMIT, "ip")),
    )
    async def passkey_login_verify(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Verify an assertion and issue tokens, or answer an MFA challenge."""
        ip, user_agent = context(request)
        credential = payload.get("credential")
        if not isinstance(credential, dict):
            return passkey_refused(
                request,
                PasskeyRejected(
                    "A credential is required.",
                    error_code="CREDENTIAL_REQUIRED",
                    status_code=422,
                ),
            )
        try:
            result = await run_sync(
                lambda: flows.login_with_passkey(
                    challenge_id=str(payload.get("challenge_id", "")),
                    credential=credential,
                    ip=ip,
                    user_agent=user_agent,
                )
            )
        except MfaChallengeRequired as challenge:
            return JSONResponse(challenge.challenge.as_body())
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return set_refresh_cookie(JSONResponse(success_body(result)), result.refresh_token)

    if bool(getattr(flows, "passkey_second_factor_enabled", False)):
        _mount_mfa_passkey(
            router,
            prefix=prefix,
            flows=flows,
            limits=limits,
            context=context,
            rejected=rejected,
            success_body=success_body,
            set_refresh_cookie=set_refresh_cookie,
            passkey_refused=passkey_refused,
        )

    @router.post(
        f"{prefix}{STEP_UP_PASSKEY_OPTIONS_PATH}",
        dependencies=limits(("passkey-options", PASSKEY_OPTIONS_LIMIT, "ip")),
    )
    async def step_up_passkey_options(
        request: _FastAPIRequest, payload: dict[str, Any] = Body(default_factory=dict)
    ) -> JSONResponse:
        """Issue an assertion challenge scoped to the signed-in caller's own passkeys.

        Re-authentication rather than sign-in, so it is not gated on passwordless login.
        The body is ignored and may be empty.
        """
        _ = payload
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        try:
            challenge = await run_sync(lambda: flows.begin_passkey_step_up(user_id=subject))
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"challenge_id": challenge.challenge_id, "publicKey": challenge.options})

    @router.get(f"{prefix}{PASSKEYS_PATH}")
    async def list_passkeys(request: _FastAPIRequest) -> JSONResponse:
        """Every passkey enrolled on the authenticated account."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        try:
            records = await run_sync(lambda: flows.list_passkeys(user_id=subject))
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"passkeys": passkey_summaries(records)})

    @router.patch(f"{prefix}{PASSKEY_ITEM_PATH}")
    async def rename_passkey(
        request: _FastAPIRequest,
        credential_id: str,
        payload: dict[str, Any] = Body(...),
    ) -> JSONResponse:
        """Rename one of the caller's own passkeys."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        try:
            record = await run_sync(
                lambda: flows.rename_passkey(
                    user_id=subject,
                    credential_id=credential_id,
                    name=str(payload.get("name", "")),
                )
            )
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"passkey": passkey_summary(record)})

    @router.delete(f"{prefix}{PASSKEY_ITEM_PATH}")
    async def delete_passkey(request: _FastAPIRequest, credential_id: str) -> JSONResponse:
        """Delete one of the caller's own passkeys."""
        try:
            subject = require_subject(request)
        except LoginRejected as exc:
            return rejected(request, exc)
        try:
            await run_sync(lambda: flows.delete_passkey(user_id=subject, credential_id=credential_id))
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"deleted": True})


def _mount_mfa_passkey(
    router: APIRouter,
    *,
    prefix: str,
    flows: Any,
    limits: Callable[..., list[Any]],
    context: Callable[[Request], tuple[str, str]],
    rejected: Callable[[Request, Any], JSONResponse],
    success_body: Callable[[Any], dict[str, Any]],
    set_refresh_cookie: Callable[[JSONResponse, str], JSONResponse],
    passkey_refused: Callable[[Request, Any], JSONResponse],
) -> None:
    """Add the two routes that answer a login MFA challenge with a passkey.

    Both carry the `mfa_ticket` from the challenge body and sit outside the gateway
    authorizer, like `login/totp`. Options does not spend the ticket; verify does.
    """
    from fastapi import Body  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from webbpulse.identity.flows import LoginRejected  # noqa: PLC0415
    from webbpulse.identity.mfa import MfaRejected  # noqa: PLC0415
    from webbpulse.identity.no_store import no_store_route  # noqa: PLC0415
    from webbpulse.identity.passkeys import PasskeyRejected  # noqa: PLC0415

    @router.post(
        f"{prefix}{LOGIN_MFA_PASSKEY_OPTIONS_PATH}",
        dependencies=limits(("passkey-options", PASSKEY_OPTIONS_LIMIT, "ip")),
    )
    async def mfa_passkey_options(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Issue an assertion challenge scoped to the user an MFA ticket names."""
        try:
            challenge = await run_sync(lambda: flows.begin_mfa_passkey(ticket=str(payload.get("mfa_ticket", ""))))
        except MfaRejected as exc:
            return _mfa_refused(request, exc)
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return JSONResponse({"challenge_id": challenge.challenge_id, "publicKey": challenge.options})

    @no_store_route(
        router,
        f"{prefix}{LOGIN_MFA_PASSKEY_VERIFY_PATH}",
        dependencies=limits(("passkey-login", PASSKEY_LOGIN_LIMIT, "ip")),
    )
    async def mfa_passkey_verify(request: _FastAPIRequest, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Spend an MFA ticket against a passkey assertion and issue the session."""
        ip, user_agent = context(request)
        credential = payload.get("credential")
        if not isinstance(credential, dict):
            return passkey_refused(
                request,
                PasskeyRejected(
                    "A credential is required.",
                    error_code="CREDENTIAL_REQUIRED",
                    status_code=422,
                ),
            )
        try:
            result = await run_sync(
                lambda: flows.complete_mfa_with_passkey(
                    ticket=str(payload.get("mfa_ticket", "")),
                    challenge_id=str(payload.get("challenge_id", "")),
                    credential=credential,
                    ip=ip,
                    user_agent=user_agent,
                )
            )
        except MfaRejected as exc:
            return _mfa_refused(request, exc)
        except PasskeyRejected as exc:
            return passkey_refused(request, exc)
        except LoginRejected as exc:
            return rejected(request, exc)
        return set_refresh_cookie(JSONResponse(success_body(result)), result.refresh_token)

    _ = (mfa_passkey_options, mfa_passkey_verify)


PASSKEY_ROUTE_RESPONSES: Final[dict[tuple[str, str], dict[int, str]]] = {
    ("POST", PASSKEY_REGISTER_OPTIONS_PATH): {
        401: "No bearer token was presented, or the account may not sign in",
        404: "No such account",
        429: "Too many registration attempts from this address",
    },
    ("POST", PASSKEY_REGISTER_VERIFY_PATH): {
        201: "Passkey registered",
        401: "No bearer token was presented, or the attestation was refused",
        409: "That credential is already registered",
        429: "Too many registration attempts from this address",
    },
    ("POST", LOGIN_PASSKEY_OPTIONS_PATH): {
        400: "The request named no account",
        403: "Passwordless sign in is closed on this deployment",
        429: "Too many attempts from this address",
    },
    ("POST", LOGIN_PASSKEY_VERIFY_PATH): {
        401: "The assertion was refused, or the account may not sign in",
        403: "Passwordless sign in is closed on this deployment",
        429: "Too many attempts from this address",
    },
    ("POST", LOGIN_MFA_PASSKEY_OPTIONS_PATH): {
        401: "The MFA ticket is invalid or expired",
        403: "Passkeys cannot complete sign in on this deployment",
        404: "No passkey is registered on this account",
        429: "Too many attempts from this address",
    },
    ("POST", LOGIN_MFA_PASSKEY_VERIFY_PATH): {
        401: "The MFA ticket or the assertion was refused, or the account may not sign in",
        403: "Passkeys cannot complete sign in on this deployment",
        429: "Too many attempts from this address",
    },
    ("POST", STEP_UP_PASSKEY_OPTIONS_PATH): {
        401: "No bearer token was presented, or the account may not sign in",
        404: "No passkey is registered on this account, or no such account",
        429: "Too many attempts from this address",
        501: "Passkeys are not configured on this deployment",
    },
    ("GET", PASSKEYS_PATH): {401: "No bearer token was presented"},
    ("PATCH", PASSKEY_ITEM_PATH): {
        401: "No bearer token was presented",
        404: "No such passkey for this account",
    },
    ("DELETE", PASSKEY_ITEM_PATH): {
        401: "No bearer token was presented",
        404: "No such passkey for this account",
        409: "That passkey is the last way into the account",
    },
}
"""The statuses the passkey routes really answer, keyed by method and unprefixed path.

A management route answers 404 for a passkey that is not the caller's and 409 when deleting
one would leave the account with no way in; every login and verify refusal stays a 401.
"""
