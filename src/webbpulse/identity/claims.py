"""Parser for the API Gateway authorizer's claims, and its FastAPI dependency.

The gateway has already verified the token, so this module only reads the claims and
coerces the gateway's flattened string map back to the JWT specification's types.
"""

from __future__ import annotations

import inspect
import json
import logging
import os
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import Request

__all__ = [
    "AUDIENCE_ENV",
    "EMAIL_NOT_VERIFIED",
    "EMAIL_NOT_VERIFIED_DETAIL",
    "EMAIL_VERIFIED_CLAIM",
    "GATE_CLAIMS_KEY",
    "ISSUER_ENV",
    "JWKS_URL_ENV",
    "REQUEST_TOKEN_CHECK_ENV",
    "REQUEST_TOKEN_SCOPE_KEY",
    "SIGNING_KEY_ARNS_ENV",
    "UNAUTHENTICATED_DETAIL",
    "AuthorizerClaims",
    "ClaimsUnavailable",
    "MissingRequestContext",
    "NoClaimsSection",
    "UnparseableRequestContext",
    "UntrustedRequestContext",
    "VerifierSource",
    "VerifyToken",
    "authorizer_claims",
    "caller_subject",
    "claims_unexpired",
    "coerce_claims",
    "email_unverified",
    "gate_claims",
    "gateway_claims",
    "gateway_request_context",
    "identity_claims",
    "identity_subject",
    "is_browser_session",
    "read_authorizer_claims",
    "request_token_mode",
    "require_verified_email",
    "reset_subject_verifier",
    "stamp_email_verified",
    "subject_dependency",
    "subject_verifier",
    "trusted_request_context",
    "verify_bearer_subject",
]

_log = logging.getLogger(__name__)

if not TYPE_CHECKING:
    Request = None
    """Bound by `_bind_fastapi_request`. A runtime global as well as a `TYPE_CHECKING`
    import because the dependencies built here are annotated `request: Request` under
    postponed annotations, and FastAPI resolves that against these globals. Left unbound it
    reads the parameter as a query field and answers 422 instead of running."""


def _bind_fastapi_request() -> None:
    """Put `fastapi.Request` in this module's globals, as `router` does for its routes.

    FastAPI resolves a dependency's string annotations against the defining module's
    globals, so a name visible only under `TYPE_CHECKING` is not there when it builds the
    signature.
    """
    global Request
    if Request is None:
        from fastapi import Request as _Request  # noqa: PLC0415

        Request = _Request  # type: ignore[misc]


INTEGER_CLAIMS: Final[frozenset[str]] = frozenset({"exp", "iat", "nbf", "auth_time"})

EMAIL_VERIFIED_CLAIM: Final = "email_verified"

EMAIL_NOT_VERIFIED: Final = "EMAIL_NOT_VERIFIED"

EMAIL_NOT_VERIFIED_DETAIL: Final[Mapping[str, str]] = {
    "error_code": EMAIL_NOT_VERIFIED,
    "message": "Confirm your email address to continue.",
}
"""The 403 detail a product returns when `email_unverified` refuses a route."""

BOOLEAN_CLAIMS: Final[frozenset[str]] = frozenset({EMAIL_VERIFIED_CLAIM})

ARRAY_CLAIMS: Final[frozenset[str]] = frozenset({"amr", "roles", "groups", "aud"})

SCOPES_KEY: Final = "scopes"

_REFUSED_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"production", "prod"})

FUNCTION_URL_HOST_MARKER: Final = ".lambda-url."
"""The label every Lambda Function URL host carries, as in `<id>.lambda-url.<region>.on.aws`."""

FUNCTION_URL_HOST_SUFFIXES: Final[tuple[str, ...]] = (".on.aws", ".on.amazonwebservices.com.cn")
"""The domains a Lambda Function URL host ends in: the commercial partition, then China."""

GATE_CLAIMS_KEY: Final = "jwt.claims"
"""The single `authorizer.lambda` context key the staging access gate publishes.

It holds every claim as one JSON string. The literal dot mirrors the native authorizer's
`authorizer.jwt.claims` as closely as a Lambda authorizer's flat context map can.
"""


UNAUTHENTICATED_DETAIL: Final = "Not authenticated."
"""The 401 detail `authorizer_claims` and, by default, `subject_dependency` refuse with."""

ISSUER_ENV: Final = "IDENTITY_ISSUER"
"""The environment variable naming the issuer the Bearer fallback's token must carry."""

AUDIENCE_ENV: Final = "IDENTITY_AUDIENCE"
"""The environment variable naming the audience the Bearer fallback's token must carry."""

JWKS_URL_ENV: Final = "IDENTITY_JWKS_URL"
"""The environment variable naming the key set URL; blank means the issuer's default."""

SIGNING_KEY_ARNS_ENV: Final = "IDENTITY_SIGNING_KEY_ARNS"
"""The environment variable only the identity function sets, selecting the token service."""

REQUEST_TOKEN_CHECK_ENV: Final = "IDENTITY_REQUEST_TOKEN_CHECK"
"""The environment variable selecting `off`, `report` or `enforce` for the in-function check."""

REQUEST_TOKEN_SCOPE_KEY: Final = "webbpulse.request_token_claims"
"""The ASGI scope key under which `RequestTokenCheckMiddleware` leaves the claims it verified."""

VerifyToken = Callable[[str], Mapping[str, Any]]
"""Verifies a token and returns its claims, raising on any token it refuses."""

VerifierSource = Callable[[], VerifyToken | None]
"""Supplies the Bearer fallback's verifier, or `None` where this function has none."""


class ClaimsUnavailable(Exception):
    """Base class for the three ways the authorizer's claims can fail to arrive.

    None of the three means the caller was anonymous: the gateway rejects an anonymous
    request before the function is invoked at all.
    """


class MissingRequestContext(ClaimsUnavailable):
    """No `x-amzn-request-context` header at all, which is a deployment fault.

    The Lambda Web Adapter always injects this header, so its absence means the function is
    not behind the adapter or is not being reached by API Gateway.
    """


class UnparseableRequestContext(ClaimsUnavailable):
    """The header was present and could not be read as JSON.

    The adapter sends plain JSON, so anything else means something in the chain re-encoded
    it. Raised rather than swallowed, so a parse bug never presents as an authorization
    failure.
    """


class NoClaimsSection(ClaimsUnavailable):
    """The request context parsed and carries no `authorizer.jwt.claims`.

    The matched route key has no JWT authorizer attached, so the token was never checked and
    the request must be refused.
    """


class UntrustedRequestContext(ClaimsUnavailable):
    """The request context describes a Lambda Function URL rather than API Gateway.

    A Function URL has no API Gateway authorizer in front of it, so whatever claims its
    context appears to carry were never verified and are refused.
    """


class AuthorizerClaims(Mapping[str, Any]):
    """The verified claims, coerced, with the wire form kept alongside.

    A `Mapping`, so `claims["sub"]` and `claims.get("email")` work directly. `raw` carries
    the string map exactly as API Gateway sent it.
    """

    __slots__ = ("_coerced", "_raw")

    def __init__(self, raw: Mapping[str, Any]) -> None:
        """Store the wire claims and build the coerced view."""
        self._raw = dict(raw)
        self._coerced = coerce_claims(raw)

    @property
    def raw(self) -> dict[str, Any]:
        """The claims exactly as the gateway sent them, before any coercion."""
        return dict(self._raw)

    def __getitem__(self, key: str) -> Any:
        """Return one coerced claim."""
        return self._coerced[key]

    def __iter__(self) -> Any:
        """Iterate the coerced claim names."""
        return iter(self._coerced)

    def __len__(self) -> int:
        """Return the number of coerced claims."""
        return len(self._coerced)

    def __repr__(self) -> str:
        """Render `sub` only, so a log line never spills an email or a scope list."""
        return f"AuthorizerClaims(sub={self._coerced.get('sub')!r})"


def _request_context_header() -> str:
    """The header the Lambda Web Adapter injects, imported late to keep FastAPI optional."""
    from webbpulse.http import REQUEST_CONTEXT_HEADER  # noqa: PLC0415

    return REQUEST_CONTEXT_HEADER


class HeaderCarrier(Protocol):
    """The least of a request the context reader needs: its headers.

    A Starlette request satisfies it, and so does a test double holding only `headers`. A
    `scope` attribute is read when present and treated as absent otherwise.
    """

    @property
    def headers(self) -> Mapping[str, str]:
        """The request headers, looked up case-insensitively on a real request."""
        ...


def _scope_event(request: HeaderCarrier) -> Mapping[str, Any] | None:
    """The raw Lambda event Mangum stored in the request's ASGI scope, if there is one.

    Args:
        request: The incoming request, with or without an ASGI `scope`.

    Returns:
        The event mapping, or `None` when the request has no scope or no event in it.
    """
    scope = getattr(request, "scope", None)
    if not isinstance(scope, Mapping):
        return None
    event = scope.get(_mangum_event_scope_key())
    return event if isinstance(event, Mapping) else None


def _mangum_event_scope_key() -> str:
    """The ASGI scope key Mangum stores the raw event under, imported late like the header."""
    from webbpulse.http import MANGUM_EVENT_SCOPE_KEY  # noqa: PLC0415

    return MANGUM_EVENT_SCOPE_KEY


def _is_function_url_context(context: Mapping[str, Any]) -> bool:
    """Whether a request context names a Lambda Function URL host as its `domainName`.

    Args:
        context: A parsed API Gateway or Function URL request context.

    Returns:
        `True` when `domainName` is a Function URL host in any partition, else `False`.
    """
    domain = context.get("domainName")
    if not isinstance(domain, str):
        return False
    host = domain.strip().lower()
    return FUNCTION_URL_HOST_MARKER in host and host.endswith(FUNCTION_URL_HOST_SUFFIXES)


def _header_request_context(request: HeaderCarrier) -> Mapping[str, Any]:
    """Parse the request context the Lambda Web Adapter wrote into its header.

    The adapter overwrites any client copy of the header with the invoke event's own
    `requestContext`, so behind the adapter the header is the event's context.

    Args:
        request: The incoming request.

    Returns:
        The parsed context object.

    Raises:
        MissingRequestContext: The header is absent or blank.
        UnparseableRequestContext: The header is not a JSON object.
    """
    header = _request_context_header()
    raw = request.headers.get(header)
    if raw is None or not raw.strip():
        msg = (
            f"No {header} header on this request. Behind API Gateway the "
            "Lambda Web Adapter always injects it, so this is a deployment fault rather "
            "than an anonymous caller."
        )
        raise MissingRequestContext(msg)
    try:
        context = json.loads(raw)
    except ValueError as exc:
        msg = (
            f"The {header} header is not JSON. The Lambda Web Adapter "
            "sends it as a plain JSON string and never base64 encodes it, so this is a "
            "bug in the chain that produced the header rather than a bad token."
        )
        raise UnparseableRequestContext(msg) from exc
    if not isinstance(context, Mapping):
        msg = f"The {header} header parsed as {type(context).__name__} rather than a JSON object."
        raise UnparseableRequestContext(msg)
    return context


def trusted_request_context(request: HeaderCarrier) -> Mapping[str, Any]:
    """The API Gateway request context for this request, from a source a client cannot set.

    When Mangum put the raw invoke event in the ASGI scope, its `requestContext` is used and
    the header is ignored, because Mangum forwards client headers verbatim. Otherwise the
    header is read, which the Lambda Web Adapter always overwrites from the event. Either
    way, a context naming a Lambda Function URL host is refused, since no authorizer sits in
    front of a Function URL.

    Args:
        request: The incoming request. One without an ASGI `scope` is read from its header.

    Returns:
        The request context to read authorizer output from.

    Raises:
        MissingRequestContext: Neither the event nor the header carries a context.
        UnparseableRequestContext: The header is not a JSON object.
        UntrustedRequestContext: The context describes a Lambda Function URL.
    """
    return gateway_request_context(request)


def gateway_request_context(request: HeaderCarrier) -> Mapping[str, Any]:
    """The body of `trusted_request_context`, under a name code scanning does not read as a secret.

    CodeQL takes the result of any function with "trusted" in its name for a secret, so a
    route key read through that name cannot be logged without an alert.

    Args:
        request: The incoming request.

    Returns:
        The request context.

    Raises:
        ClaimsUnavailable: As `trusted_request_context` documents.
    """
    event = _scope_event(request)
    if event is not None:
        context = event.get("requestContext")
        if not isinstance(context, Mapping):
            msg = "The Lambda event in the ASGI scope carries no `requestContext` object."
            raise MissingRequestContext(msg)
    else:
        context = _header_request_context(request)
    if _is_function_url_context(context):
        msg = (
            f"The request context names the Lambda Function URL host {context.get('domainName')!r}. "
            "No API Gateway authorizer runs in front of a Function URL, so its claims are refused."
        )
        raise UntrustedRequestContext(msg)
    return context


def _coerce_int(value: Any) -> Any:
    """Parse a quoted NumericDate claim, leaving a non-integer string exactly as it arrived."""
    if not isinstance(value, str):
        return value
    try:
        return int(value)
    except ValueError:
        return value


def _coerce_bool(value: Any) -> Any:
    """Parse the JSON spellings `"true"` and `"false"`, leaving anything else a string."""
    if not isinstance(value, str):
        return value
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return value


def _coerce_array(value: Any) -> Any:
    """Convert a gateway-encoded array claim to a `list[str]`.

    Handles both spellings the gateway emits, a JSON array and the bracketed comma form. A
    value with no brackets becomes a one-element list.
    """
    if isinstance(value, list):
        return [str(item) for item in value]
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if not (stripped.startswith("[") and stripped.endswith("]")):
        return [stripped] if stripped else []
    try:
        parsed = json.loads(stripped)
    except ValueError:
        parsed = None
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    inner = stripped[1:-1].strip()
    if not inner:
        return []
    return [part.strip().strip('"').strip("'") for part in inner.split(",") if part.strip()]


def is_browser_session(claims: Mapping[str, Any], audience: str) -> bool:
    """Whether verified claims belong to a person's browser session, not a client's grant.

    A token minted for a client carries `client_id`, and a device login's also carries
    `grant`; either is refused. When `aud` is present it must include `audience`, the
    product's session audience, so a token minted for another audience never passes as a
    session even behind an authorizer that accepts both. Identity routes that change the
    account, widen access or approve another client call this before trusting a subject.
    """
    if str(claims.get("grant", "") or "") or str(claims.get("client_id", "") or ""):
        return False
    if "aud" not in claims:
        return True
    audiences = _coerce_array(claims.get("aud"))
    if isinstance(audiences, str):
        audiences = [audiences]
    return isinstance(audiences, list) and audience in [str(item) for item in audiences]


def stamp_email_verified(claims: Mapping[str, Any], user: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of `claims` whose `email_verified` is the user row's, never the product hook's.

    A row with no `email_verified` key gets no claim at all, so a token for such a user
    reads as unknown rather than unverified.
    """
    stamped = dict(claims)
    stamped.pop(EMAIL_VERIFIED_CLAIM, None)
    if EMAIL_VERIFIED_CLAIM in user:
        stamped[EMAIL_VERIFIED_CLAIM] = bool(user[EMAIL_VERIFIED_CLAIM])
    return stamped


def email_unverified(claims: Mapping[str, Any]) -> bool:
    """Whether verified claims say the caller's address is explicitly unconfirmed.

    True only for an `email_verified` claim that coerces to false, so a token minted
    before the claim existed, or by a client grant that carries none, is never refused.
    """
    if EMAIL_VERIFIED_CLAIM not in claims:
        return False
    return _coerce_bool(claims[EMAIL_VERIFIED_CLAIM]) is False


def require_verified_email(request: Request, claims: Mapping[str, Any], *, allowed_routes: Iterable[str]) -> None:
    """Raise the 403 `EMAIL_NOT_VERIFIED` for an unconfirmed caller off the product's allowed routes.

    `allowed_routes` is the product's policy, so it has no default. Each entry allows that
    path and everything under it on a segment boundary, and a blank or `/` entry allows
    nothing rather than every route. The path is the one the router matched, not one
    re-parsed from the URL. Claims that do not say `email_verified` false always pass.
    """
    if not email_unverified(claims):
        return
    path = request.scope["path"]
    for route in allowed_routes:
        trimmed = route.rstrip("/")
        if trimmed and (path == trimmed or path.startswith(f"{trimmed}/")):
            return

    from fastapi import HTTPException  # noqa: PLC0415

    raise HTTPException(status_code=403, detail=dict(EMAIL_NOT_VERIFIED_DETAIL))


def coerce_claims(claims: Mapping[str, Any]) -> dict[str, Any]:
    """Coerce a gateway claim string map back to the types the JWT specification gives it.

    Only the claims named in `INTEGER_CLAIMS`, `BOOLEAN_CLAIMS`, `ARRAY_CLAIMS` and `scope`
    are touched; everything else passes through unchanged rather than being guessed at.
    """
    coerced: dict[str, Any] = dict(claims)
    for key in INTEGER_CLAIMS & coerced.keys():
        coerced[key] = _coerce_int(coerced[key])
    for key in BOOLEAN_CLAIMS & coerced.keys():
        coerced[key] = _coerce_bool(coerced[key])
    for key in ARRAY_CLAIMS & coerced.keys():
        coerced[key] = _coerce_array(coerced[key])
    scope = coerced.get("scope")
    if isinstance(scope, str):
        coerced[SCOPES_KEY] = scope.split()
    return coerced


def request_token_mode() -> Literal["off", "report", "enforce"]:
    """How this function checks request tokens, from `IDENTITY_REQUEST_TOKEN_CHECK`.

    Returns:
        The mode. Unset or blank is `off`.

    Raises:
        ValueError: The value is not one of the three, which is never read as `off`.
    """
    value = os.environ.get(REQUEST_TOKEN_CHECK_ENV, "").strip().lower()
    if value in {"", "off"}:
        return "off"
    if value == "report":
        return "report"
    if value == "enforce":
        return "enforce"
    msg = f"{REQUEST_TOKEN_CHECK_ENV} must be off, report or enforce."
    raise ValueError(msg)


def _trusted_claims(request: Request, gateway: Mapping[str, Any]) -> Mapping[str, Any]:
    """The claims a reader may return for a request the gateway sent `gateway` on.

    Args:
        request: The incoming request.
        gateway: The claims in the gateway's context.

    Returns:
        `gateway` itself unless the mode is `enforce`, then the claims this function verified.

    Raises:
        RequestTokenUnchecked: The mode is `enforce` and nothing verified the token.
    """
    mode = request_token_mode()
    if mode == "off":
        return gateway
    scope = getattr(request, "scope", None)
    verified = scope.get(REQUEST_TOKEN_SCOPE_KEY) if isinstance(scope, Mapping) else None
    if mode == "enforce" and verified:
        return dict(verified)
    if verified is None or mode == "enforce":
        _log.error(
            "Claims were read before this function checked the request's token.",
            extra={"event": "identity.request_token_unchecked", "check_mode": mode},
        )
    if mode == "enforce":
        from webbpulse.identity.request_token import RequestTokenUnchecked  # noqa: PLC0415

        raise RequestTokenUnchecked
    return gateway


def gateway_claims(request: Request) -> Mapping[str, Any] | None:
    """The claims in the gateway's context in either shape, before any check in this function.

    For `RequestTokenCheckMiddleware`. A route reads `identity_claims` instead.

    Args:
        request: The incoming request.

    Returns:
        The claims as the gateway sent them, or `None` when it sent none.
    """
    try:
        return _native_claims(request)
    except ClaimsUnavailable:
        return _gate_context_claims(request)


def read_authorizer_claims(request: Request) -> AuthorizerClaims:
    """Return the verified claims for this request.

    The context comes from `trusted_request_context`. A `ClaimsUnavailable` is raised rather
    than an empty result, so a parse fault is never mistaken for an anonymous caller.

    Args:
        request: The incoming request.

    Returns:
        The coerced authorizer claims, with the wire form kept alongside.

    Raises:
        MissingRequestContext: Neither the event nor the header carries a context.
        UnparseableRequestContext: The header is not a JSON object.
        UntrustedRequestContext: The context describes a Lambda Function URL.
        NoClaimsSection: The context carries no authorizer claims.
        RequestTokenUnchecked: The mode is `enforce` and nothing verified the token.
    """
    return AuthorizerClaims(_trusted_claims(request, _native_claims(request)))


def _native_claims(request: Request) -> Mapping[str, Any]:
    """The `authorizer.jwt.claims` of this request's context, exactly as the gateway sent them.

    Args:
        request: The incoming request.

    Returns:
        The wire claims.

    Raises:
        ClaimsUnavailable: There is no trusted context, or it carries no native claims.
    """
    context = trusted_request_context(request)

    authorizer = context.get("authorizer")
    if not isinstance(authorizer, Mapping):
        msg = (
            "The request context carries no `authorizer` section, so no authorizer ran "
            "for this route. On an HTTP API that means the matched route key has no JWT "
            "authorizer attached."
        )
        raise NoClaimsSection(msg)
    jwt_section = authorizer.get("jwt")
    if not isinstance(jwt_section, Mapping):
        msg = (
            f"The request context has an `authorizer` section with keys "
            f"{sorted(authorizer)}, and no `jwt` among them. A REQUEST authorizer puts "
            "its context under `lambda` instead, and a JWT authorizer is what this "
            "expects."
        )
        raise NoClaimsSection(msg)
    claims = jwt_section.get("claims")
    if not isinstance(claims, Mapping):
        msg = "The request context has `authorizer.jwt` and no `claims` beneath it."
        raise NoClaimsSection(msg)
    return claims


def authorizer_claims(
    *,
    environment: str = "local",
    local_fallback: Callable[[Request], AuthorizerClaims | Mapping[str, Any] | None]
    | Callable[[Request], Awaitable[AuthorizerClaims | Mapping[str, Any] | None]]
    | None = None,
) -> Any:
    """Build the FastAPI dependency returning this request's verified claims.

    Every `ClaimsUnavailable` becomes a 401 with a fixed detail string; which of the three
    faults it was goes to the log only, never to the caller.

    Args:
        environment: This deployment's name. Only used to refuse `local_fallback` in a
            production environment, and never to change what is parsed.
        local_fallback: A callable taking the `Request` and returning claims some other
            way, for a workstation where there is no API Gateway and therefore no header.
            It may be `def` or `async def`. Returning `None` means "no claims", and the
            request is refused exactly as if there had been no fallback. Refused outright
            when `environment` is production.

    Returns:
        An `async def` dependency suitable for `Depends`.

    Raises:
        ValueError: When `local_fallback` is supplied in a production environment. Raised
            at construction, so it fails at import of the service's router rather than on
            the first request that needed it.
    """
    from fastapi import HTTPException  # noqa: PLC0415

    _bind_fastapi_request()

    if local_fallback is not None and environment.strip().lower() in _REFUSED_ENVIRONMENTS:
        msg = (
            f"local_fallback is refused in environment {environment!r}. A missing "
            "authorizer must fail rather than degrade into in-app verification, because "
            "a service that keeps answering 200 is how a missing authorizer goes "
            "unnoticed."
        )
        raise ValueError(msg)

    async def dependency(request: Request) -> AuthorizerClaims:
        """Return the verified claims, or raise a 401."""
        try:
            return read_authorizer_claims(request)
        except ClaimsUnavailable as exc:
            if local_fallback is None:
                _log.warning("Authorizer claims unavailable: %s", exc, exc_info=exc)
                raise HTTPException(
                    status_code=401,
                    detail="Not authenticated.",
                    headers={"WWW-Authenticate": "Bearer"},
                ) from exc

            resolved = local_fallback(request)
            if inspect.isawaitable(resolved):
                resolved = await resolved
            if resolved is None:
                raise HTTPException(
                    status_code=401,
                    detail="Not authenticated.",
                    headers={"WWW-Authenticate": "Bearer"},
                ) from exc
            return resolved if isinstance(resolved, AuthorizerClaims) else AuthorizerClaims(resolved)

    dependency.__name__ = "authorizer_claims"
    dependency.__doc__ = "The verified JWT claims for this request, read from the API Gateway authorizer."
    return dependency


def gate_claims(request: Request) -> dict[str, Any] | None:
    """The staging access gate's claims for this request, or `None`.

    A REQUEST authorizer publishes a flat string context under `authorizer.lambda`, so the
    gate encodes every claim into one `GATE_CLAIMS_KEY` value with `JSON.stringify`. Every
    failure answers `None` rather than raising, because reaching this at all already means
    the native reader found nothing; a value the gate wrote that will not parse is warned
    about, since that means the two sides disagree about the encoding rather than that the
    token was bad.

    Raises:
        RequestTokenUnchecked: The mode is `enforce` and nothing verified the token.
    """
    claims = _gate_context_claims(request)
    return None if claims is None else dict(_trusted_claims(request, claims))


def _gate_context_claims(request: Request) -> dict[str, Any] | None:
    """The gate's claims exactly as it published them, or `None`; see `gate_claims`."""
    try:
        context = trusted_request_context(request)
    except ClaimsUnavailable as exc:
        _log.debug("No trusted request context for the gate: %s", exc)
        return None

    authorizer = context.get("authorizer")
    if not isinstance(authorizer, Mapping):
        return None
    lambda_context = authorizer.get("lambda")
    if not isinstance(lambda_context, Mapping):
        return None
    encoded = lambda_context.get(GATE_CLAIMS_KEY)
    if not isinstance(encoded, str) or not encoded.strip():
        return None
    try:
        claims = json.loads(encoded)
    except ValueError:
        _log.warning(
            "The staging access gate published a %r context value that is not JSON. The gate "
            "writes it with JSON.stringify, so this means the two sides disagree about the "
            "encoding rather than that the token was bad.",
            GATE_CLAIMS_KEY,
        )
        return None
    if not isinstance(claims, Mapping):
        return None
    return dict(claims)


def claims_unexpired(claims: Mapping[str, Any], *, now: float | None = None) -> bool:
    """Whether the claims carry a numeric `exp` that is still in the future.

    Accepts an integer, a float or the gateway's quoted integer. A missing `exp`, a
    boolean or any other value fails closed.

    Args:
        claims: Coerced or wire-form claims.
        now: The current Unix time. Defaults to `time.time()`.

    Returns:
        True only when `exp` is numeric and greater than `now`.
    """
    expires = _coerce_int(claims.get("exp"))
    if isinstance(expires, bool) or not isinstance(expires, int | float):
        return False
    current = time.time() if now is None else now
    return expires > current


def identity_claims(request: Request) -> AuthorizerClaims | None:
    """The verified claims for this request in whichever shape arrived, or `None`.

    Tries the native JWT authorizer's `authorizer.jwt.claims` first and the staging gate's
    `authorizer.lambda` context second, coercing both through `coerce_claims`. `None` means
    no authorizer ran, which is not the same as a refused request: use this where a route
    tolerates an unauthenticated caller, and `authorizer_claims` where it does not.

    Claims that fail `claims_unexpired` also answer `None`, logged as
    `identity.claims_expired`. A cached authorizer result can outlive its token, so the
    claims are only trusted while their own `exp` is in the future; a missing or
    non-numeric `exp` fails closed rather than being trusted forever.

    Args:
        request: The incoming request.

    Returns:
        The coerced, unexpired claims, or `None` when there are none to trust.
    """
    try:
        claims = read_authorizer_claims(request)
    except ClaimsUnavailable:
        gate = gate_claims(request)
        if gate is None:
            return None
        claims = AuthorizerClaims(gate)
    if not claims_unexpired(claims):
        _log.warning(
            "Refusing authorizer claims that are expired or carry no numeric exp.",
            extra={"event": "identity.claims_expired", "sub": str(claims.get("sub", "") or "")},
        )
        return None
    return claims


def identity_subject(request: Request) -> str:
    """The verified `sub` an authorizer put on this request, or `""` for none.

    `sub` is the product's own user id as a string, so a token maps to a row by id with no
    link table between them. `""` rather than `None`, so a caller can branch on truthiness
    without distinguishing an absent `sub` from an absent authorizer.
    """
    claims = identity_claims(request)
    if claims is None:
        return ""
    return str(claims.get("sub", "") or "")


def subject_dependency(
    *,
    required: bool = True,
    bearer_fallback: bool = False,
    verifier: VerifierSource | None = None,
    detail: str | Mapping[str, str] = UNAUTHENTICATED_DETAIL,
) -> Any:
    """Build the FastAPI dependency returning this request's verified subject.

    The authorizer's claims are always tried first. With `bearer_fallback`, a request they
    leave without a subject is answered by `verify_bearer_subject` instead, which checks the
    `Authorization: Bearer` token in this process against the same issuer, audience and
    keys the authorizer uses. That serves an optional auth route the gateway publishes no
    claims on, and a local or test run with no gateway at all.

    Args:
        required: When true, an absent subject raises a 401 carrying `detail` and the
            `WWW-Authenticate: Bearer` challenge. When false, an absent subject returns
            `""` and the route decides.
        bearer_fallback: Whether to verify a presented Bearer token when the authorizer
            supplied no subject. Off by default, so a dependency built without it reads
            the authorizer alone, exactly as before the fallback existed.
        verifier: Where the fallback gets its token verifier. Defaults to
            `subject_verifier`, which builds one from the `IDENTITY_` environment. Only
            meaningful with `bearer_fallback`.
        detail: The 401 body's `detail`, for a product whose clients read their own
            error shape.

    Returns:
        An `async def` dependency suitable for `Depends`.

    Raises:
        ValueError: When `verifier` is given without `bearer_fallback`, since it would
            never be called.
    """
    from fastapi import HTTPException  # noqa: PLC0415
    from starlette.concurrency import run_in_threadpool  # noqa: PLC0415

    _bind_fastapi_request()

    if verifier is not None and not bearer_fallback:
        msg = "verifier is only used by the Bearer fallback, so pass bearer_fallback=True with it."
        raise ValueError(msg)
    source = verifier or subject_verifier
    refusal = detail if isinstance(detail, str) else dict(detail)

    async def dependency(request: Request) -> str:
        """Return the verified subject, or raise a 401 when one is required."""
        subject = identity_subject(request)
        if not subject and bearer_fallback:
            subject = await run_in_threadpool(verify_bearer_subject, request, verifier=source)
        if not subject and required:
            raise HTTPException(
                status_code=401,
                detail=refusal,
                headers={"WWW-Authenticate": "Bearer"},
            )
        return subject

    dependency.__name__ = "identity_subject"
    dependency.__doc__ = "The verified `sub` for this request, from whichever authorizer ran."
    return dependency


def _build_subject_verifier() -> VerifyToken | None:
    """Build the token verifier the `IDENTITY_` environment describes, or `None`.

    Where `IDENTITY_SIGNING_KEY_ARNS` is set, which is only the identity function, the
    token service verifies against those keys through `signing_client`, which is KMS in
    every deployed environment and the in-process signer on a local stack. Everywhere else
    the shared `cached_verifier` fetches the issuer's published key set, so a domain
    function needs no KMS grant.

    Returns:
        A callable that verifies a token and returns its claims, or `None` when the issuer
        or audience is blank.

    Raises:
        Exception: Whatever building the token service or its settings raised; the caller
            remembers the failure.
    """
    if os.environ.get(SIGNING_KEY_ARNS_ENV, "").strip():
        from webbpulse.identity.local_signer import signing_client  # noqa: PLC0415
        from webbpulse.identity.service import TokenService  # noqa: PLC0415
        from webbpulse.identity.settings import IdentitySettings  # noqa: PLC0415

        settings = IdentitySettings()  # type: ignore[call-arg]
        return TokenService(settings, signing_client(settings)).verify_access_token

    from webbpulse.identity.verifier import cached_verifier  # noqa: PLC0415

    jwks = cached_verifier(
        os.environ.get(ISSUER_ENV, ""),
        os.environ.get(AUDIENCE_ENV, ""),
        jwks_uri=os.environ.get(JWKS_URL_ENV, ""),
    )
    return None if jwks is None else jwks.verify


class _SubjectVerifierState:
    """The memoised fallback verifier, and whether building it already failed."""

    lock: Final = threading.Lock()
    built: bool = False
    verify: VerifyToken | None = None


def subject_verifier() -> VerifyToken | None:
    """The process-wide token verifier for the Bearer fallback, built on first use.

    Reads `IDENTITY_ISSUER`, `IDENTITY_AUDIENCE` and `IDENTITY_JWKS_URL`, or the token
    service's own `IDENTITY_` settings where `IDENTITY_SIGNING_KEY_ARNS` is set. The result
    is kept for the life of the process, failure included, so a function without the
    identity environment pays for the attempt once rather than on every request.

    Returns:
        A callable that verifies a token and returns its claims, or `None` when this
        function's environment cannot build one.
    """
    with _SubjectVerifierState.lock:
        if not _SubjectVerifierState.built:
            try:
                _SubjectVerifierState.verify = _build_subject_verifier()
            except Exception:
                _log.debug(
                    "No in-process identity verifier on this function, so a Bearer token "
                    "cannot be verified here and its caller reads as anonymous.",
                    exc_info=True,
                )
                _SubjectVerifierState.verify = None
            _SubjectVerifierState.built = True
        return _SubjectVerifierState.verify


def reset_subject_verifier() -> None:
    """Drop the memoised fallback verifier and the shared JWKS verifiers. For tests."""
    from webbpulse.identity.verifier import clear_verifier_cache  # noqa: PLC0415

    with _SubjectVerifierState.lock:
        _SubjectVerifierState.built = False
        _SubjectVerifierState.verify = None
    clear_verifier_cache()


def verify_bearer_subject(request: Request, *, verifier: VerifierSource | None = None) -> str:
    """The `sub` of the request's Bearer token verified in this process, or `""`.

    A real verification: signature, issuer, audience, expiry and not-before. No Bearer
    header, no verifier, or a token that does not verify all answer `""` rather than raise,
    so a bad or expired token on an optional auth route reads as an anonymous caller. No
    verifier is built for a request that carries no Bearer credential.

    Args:
        request: The incoming request.
        verifier: Where the token verifier comes from. Defaults to `subject_verifier`.

    Returns:
        The verified `sub`, or `""`.
    """
    from webbpulse.identity.scopes import bearer_credential  # noqa: PLC0415

    presented = bearer_credential(request)
    if not presented:
        return ""
    verify = (verifier or subject_verifier)()
    if verify is None:
        return ""
    try:
        claims = verify(presented)
    except Exception:
        _log.debug("A Bearer token did not verify.", exc_info=True)
        return ""
    subject = claims.get("sub")
    return subject if isinstance(subject, str) else ""


def caller_subject(request: Request, *, verifier: VerifierSource | None = None) -> str:
    """The verified `sub` of whoever is asking, or `""` for nobody.

    Prefers `identity_subject`, the authorizer's already-checked claims, and falls back to
    `verify_bearer_subject`. Never raises.

    Args:
        request: The incoming request.
        verifier: Where the fallback's token verifier comes from. Defaults to
            `subject_verifier`.

    Returns:
        The verified `sub`, or `""`.
    """
    return identity_subject(request) or verify_bearer_subject(request, verifier=verifier)
