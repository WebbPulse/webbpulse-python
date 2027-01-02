"""Check a request's bearer token in the function as well as at the gateway.

Opt in with `app.add_middleware(RequestTokenCheckMiddleware)`, placed inside CORS and the
request id and outside anything that reads claims, such as a rate limiter. It acts only on a
request whose gateway context carries identity claims. A request without them, such as a
session refresh, a public route or an API key, passes through untouched.

`IDENTITY_REQUEST_TOKEN_CHECK` selects the mode:

- `off`, the default: nothing is checked.
- `report`: every check is logged and no answer changes.
- `enforce`: a request that fails is refused, and the claim readers in
  `webbpulse.identity.claims` return only the claims this check verified. They answer 503
  when the gateway sent claims and the check did not run.

An expired token is a 401, so a client renews it. Any other bad token is a 403 with the error
code `REQUEST_TOKEN_REFUSED`. A token that cannot be judged, because no key is available or it
is not valid yet, is a 503 with `REQUEST_TOKEN_UNAVAILABLE` and `Retry-After`.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse

from webbpulse.identity.claims import (
    AUDIENCE_ENV,
    ISSUER_ENV,
    JWKS_URL_ENV,
    REQUEST_TOKEN_SCOPE_KEY,
    UNAUTHENTICATED_DETAIL,
    gateway_claims,
    request_token_mode,
)
from webbpulse.identity.scopes import bearer_credential
from webbpulse.identity.service import InvalidToken
from webbpulse.identity.signing_keys import SigningKeyStore, fetch_signing_jwks, packaged_signing_keys
from webbpulse.identity.verifier import JwksVerifier
from webbpulse.jose import JWKS_PATH

__all__ = [
    "AUDIENCES_ENV",
    "PACKAGED_KEYS_ENV",
    "REQUEST_TOKEN_EXPIRED",
    "REQUEST_TOKEN_REFUSED",
    "REQUEST_TOKEN_UNAVAILABLE",
    "RequestTokenCheckMiddleware",
    "RequestTokenUnchecked",
    "TokenCheck",
    "build_request_verifier",
    "check_request_token",
]

PACKAGED_KEYS_ENV: Final = "IDENTITY_SIGNING_PUBLIC_KEYS"
"""The environment variable holding the issuer's public keys as PEM blocks."""

AUDIENCES_ENV: Final = "IDENTITY_REQUEST_TOKEN_AUDIENCES"
"""The audiences the gateway accepts, comma separated. Blank means `IDENTITY_AUDIENCE` alone."""

REQUEST_TOKEN_EXPIRED: Final = "REQUEST_TOKEN_EXPIRED"
REQUEST_TOKEN_REFUSED: Final = "REQUEST_TOKEN_REFUSED"
REQUEST_TOKEN_UNAVAILABLE: Final = "REQUEST_TOKEN_UNAVAILABLE"

LEEWAY_SECONDS: Final = 60.0
"""Clock difference allowed, the same as the gateway authorizer's."""

RETRY_AFTER_SECONDS: Final = 5
"""The `Retry-After` on a 503."""

_EXACT_CLAIMS: Final[tuple[str, ...]] = ("sid", "jti")

_UNJUDGED_CODES: Final[frozenset[str]] = frozenset({"error", "keys_unavailable", "not_yet_valid"})
"""The verifier's codes for a token it could not judge either way."""

_log = logging.getLogger(__name__)

TokenVerifier = Callable[[str], Mapping[str, Any]]
"""Verifies a token and returns its claims, or raises `InvalidToken`."""


class RequestTokenUnchecked(HTTPException):
    """The gateway sent claims in `enforce` and nothing in this function verified them.

    An HTTP 503 rather than a `ClaimsUnavailable`, so it never reads as an anonymous caller.
    It means the middleware is missing, or runs after something that reads claims.
    """

    def __init__(self) -> None:
        """Build the 503 with its `Retry-After`."""
        super().__init__(
            status_code=503,
            detail="The sign-in could not be checked. Try again shortly.",
            headers={"Retry-After": str(RETRY_AFTER_SECONDS)},
        )


@dataclass(frozen=True, slots=True)
class TokenCheck:
    """What checking one request's token found.

    Attributes:
        outcome: Whether the token was accepted, and if not, which kind of answer it gets.
        reason: A fixed word for why, safe to log.
        claims: The verified claims when accepted, otherwise empty.
        notes: Facts worth counting that do not refuse the request.
    """

    outcome: Literal["accepted", "expired", "refused", "unavailable"]
    reason: str = ""
    claims: Mapping[str, Any] | None = None
    notes: tuple[str, ...] = ()


def build_request_verifier() -> JwksVerifier:
    """Build the verifier the `IDENTITY_` environment describes.

    Packaged keys that cannot be read are logged and left out, so the published keys still
    serve and a bad value never stops the function from starting.

    Returns:
        A verifier over the packaged keys, then the issuer's published ones.

    Raises:
        ValueError: The issuer or the audience is not set.
    """
    issuer = os.environ.get(ISSUER_ENV, "").strip().rstrip("/")
    audiences = [
        value.strip()
        for value in (os.environ.get(AUDIENCES_ENV, "").strip() or os.environ.get(AUDIENCE_ENV, "")).split(",")
        if value.strip()
    ]
    url = os.environ.get(JWKS_URL_ENV, "").strip() or f"{issuer}{JWKS_PATH}"
    try:
        packaged = packaged_signing_keys(os.environ.get(PACKAGED_KEYS_ENV, ""))
    except ValueError:
        _log.exception(
            "The packaged signing keys could not be read.", extra={"event": "identity.packaged_signing_keys_invalid"}
        )
        packaged = []
    return JwksVerifier(
        issuer=issuer,
        audience=audiences,
        jwks_uri=url,
        leeway=LEEWAY_SECONDS,
        key_source=SigningKeyStore(packaged=packaged, fetch=lambda: fetch_signing_jwks(url)).get,
        accept_future_iat=True,
    )


def check_request_token(
    token: str, gateway: Mapping[str, Any], verify: TokenVerifier, *, now: float | None = None
) -> TokenCheck:
    """Verify a bearer token and compare it with the claims the gateway sent.

    `sub` and `exp` must match. `sid` and `jti` must match when both sides carry them; one
    missing on either side is a note, since not every token has a session.

    Args:
        token: The bearer token, or `""` when the request carried none.
        gateway: The claims in the gateway's request context.
        verify: Verifies a token and returns its claims, or raises `InvalidToken`.
        now: The current Unix time. Defaults to `time.time()`.

    Returns:
        The outcome, with the verified claims when the token was accepted.
    """
    if not token:
        return TokenCheck("refused", "bearer_missing")
    try:
        claims = verify(token)
    except InvalidToken as exc:
        if exc.code == "expired":
            return TokenCheck("expired", exc.code)
        if exc.code in _UNJUDGED_CODES:
            return TokenCheck("unavailable", exc.code)
        return TokenCheck("refused", exc.code)

    if not _same_text(claims.get("sub"), gateway.get("sub")):
        return TokenCheck("refused", "mismatch_sub")
    expires = _whole_number(claims.get("exp"))
    if expires is None or expires != _whole_number(gateway.get("exp")):
        return TokenCheck("refused", "mismatch_exp")
    notes: list[str] = []
    for name in _EXACT_CLAIMS:
        if name not in claims or name not in gateway:
            notes.append(f"{name}_missing")
        elif not _same_text(claims[name], gateway[name]):
            return TokenCheck("refused", f"mismatch_{name}")
    issued = _whole_number(claims.get("iat"))
    if issued is not None and issued > (time.time() if now is None else now) + LEEWAY_SECONDS:
        notes.append("iat_future")
    return TokenCheck("accepted", "", claims, tuple(notes))


def _same_text(left: object, right: object) -> bool:
    """Whether both values are the same non-empty string."""
    return isinstance(left, str) and bool(left) and left == right


def _whole_number(value: object) -> int | None:
    """A whole number from a claim or the gateway's quoted form of one, or `None`."""
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            pass
        try:
            value = float(value)
        except ValueError:
            return None
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class RequestTokenCheckMiddleware:
    """Checks the bearer token of every request whose gateway context carries identity claims.

    Pure ASGI, and the response is written here, because an exception raised in a middleware
    never reaches the application's error handlers. The mode is read once, when the
    application is built; an unknown mode raises then rather than being read as `off`.

    Add it after every middleware that reads claims, such as the rate limiter, because the
    last one added runs first. That puts it outside `create_app`'s CORS and request id
    middleware too, so a refusal gets its request id and CORS headers here.
    """

    def __init__(self, app: Any, *, verify: TokenVerifier | None = None, logger: logging.Logger | None = None) -> None:
        """Wrap `app`.

        Args:
            app: The application to protect.
            verify: The token verifier. Defaults to `build_request_verifier`, built on the
                first checked request so a cold start loads no cryptography.
            logger: Where outcomes are logged. Defaults to this module's logger.
        """
        self.app = app
        self._mode = request_token_mode()
        self._verify = verify
        self._logger = logger if logger is not None else _log
        self._build_lock = threading.Lock()
        self._first = True

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        """Check the request, then pass it on or refuse it."""
        if self._mode == "off" or scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        started = time.perf_counter()
        try:
            gateway = gateway_claims(request)
            check: TokenCheck | None = None
            if gateway is not None:
                check = await run_in_threadpool(self._check, bearer_credential(request), gateway)
        except Exception as exc:
            check = TokenCheck("unavailable", f"error_{type(exc).__name__}")
        if check is not None:
            if self._mode == "enforce" and check.outcome != "accepted":
                response = _refusal(self.app, request, check)
                self._record(request, check, started)
                await response(scope, receive, send)
                return
            self._record(request, check, started)
            scope[REQUEST_TOKEN_SCOPE_KEY] = check.claims or {}
        await self.app(scope, receive, send)

    def _check(self, token: str, gateway: Mapping[str, Any]) -> TokenCheck:
        """Check one token, building the verifier on the first call."""
        with self._build_lock:
            if self._verify is None:
                self._verify = build_request_verifier().verify
            verify = self._verify
        return check_request_token(token, gateway, verify)

    def _record(self, request: Request, check: TokenCheck, started: float) -> None:
        """Log one outcome, with no token, claim or user id.

        `report` logs every check, so a function that checks nothing is noticed. `enforce`
        logs a passing request only when it has something to note.
        """
        first, self._first = self._first, False
        if self._mode == "enforce" and check.outcome == "accepted" and not check.notes:
            return
        from webbpulse.http import adopt_request_id, route_key  # noqa: PLC0415

        level = {"accepted": logging.INFO, "unavailable": logging.ERROR}.get(check.outcome, logging.WARNING)
        self._logger.log(
            level,
            "request token checked",
            extra={
                "event": "identity.request_token_checked",
                "check_mode": self._mode,
                "check_outcome": check.outcome,
                "check_reason": check.reason,
                "check_notes": list(check.notes),
                "check_first": first,
                "check_ms": round((time.perf_counter() - started) * 1000, 3),
                "route_key": route_key(request),
                "request_id": adopt_request_id(request),
                "function": os.environ.get("AWS_LAMBDA_FUNCTION_NAME", ""),
            },
        )


def _refusal(app: Any, request: Request, check: TokenCheck) -> JSONResponse:
    """The response for a request `enforce` turns away, with its request id and CORS headers."""
    from webbpulse.http import (  # noqa: PLC0415
        REQUEST_ID_HEADER,
        adopt_request_id,
        apply_cors_headers,
        error_body,
    )

    headers = {"Cache-Control": "no-store", REQUEST_ID_HEADER: adopt_request_id(request)}
    if check.outcome == "expired":
        status, message, code = 401, UNAUTHENTICATED_DETAIL, REQUEST_TOKEN_EXPIRED
        headers["WWW-Authenticate"] = "Bearer"
    elif check.outcome == "refused":
        status, message, code = 403, "This sign-in was not accepted.", REQUEST_TOKEN_REFUSED
    else:
        status, message, code = 503, "The sign-in could not be checked. Try again shortly.", REQUEST_TOKEN_UNAVAILABLE
        headers["Retry-After"] = str(RETRY_AFTER_SECONDS)
    body = error_body(status, message, request, error_code=code)
    response = JSONResponse(body, status_code=status, headers=headers)
    apply_cors_headers(app, request.scope, response)
    return response
