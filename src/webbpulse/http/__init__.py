"""FastAPI app factory, request id, error handlers, the client IP, and the wire helpers.

`create_app` builds one domain's application and `mount_all` composes several into the app
local development and tests run. Bind the user id with `user_id_dependency`, never from a
sync dependency, whose context Starlette's threadpool discards.

`verify_hmac_signature` is the receiving half of a signed webhook and `CursorPage` with
`encode_cursor` and `decode_cursor` is the paginated response shape, which carries a
data-layer cursor across the wire without this module knowing what is in it. `cursor_page`
builds the same page under an API's own plural key.

`conditional_response` answers a polled GET with a weak `ETag`, a 304 with an empty body
when `If-None-Match` already holds it, and `Cache-Control: private, no-cache`.

`TrailingSlashMiddleware` serves a path whose trailing slash no route declares, and
`DomainHeaderMiddleware` names the application that answered on every response.

`GitHubSignatureMiddleware` puts `verify_hmac_signature` in front of one GitHub webhook
path, capping and verifying the body before the route sees it and replaying it after.

`send_with_retry` with a `RetryPolicy` retries an outbound call on rate limits, server errors
and dropped connections, honouring `Retry-After` (`parse_retry_after`) up to a capped wait.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import inspect
import ipaddress
import json
import logging
import os
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, create_model
from starlette._utils import is_async_callable
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.middleware.errors import ServerErrorMiddleware
from starlette.middleware.gzip import DEFAULT_EXCLUDED_CONTENT_TYPES, GZipMiddleware
from starlette.responses import Response
from starlette.routing import Match

from webbpulse.http.retry import (
    DEFAULT_RETRY_STATUSES,
    RETRY_AFTER_HEADER,
    RetryPolicy,
    parse_retry_after,
    send_with_retry,
)
from webbpulse.log_context import current_context, request_id_var, set_request_id, set_user_id, user_id_var
from webbpulse.messages import DEFAULT_MESSAGE, STATUS_MESSAGES
from webbpulse.url_redaction import redact_path

if TYPE_CHECKING:  # pragma: no cover
    from starlette.routing import Router

    from webbpulse.config import BaseServiceSettings

__all__ = [
    "COMPRESS_EXCLUDED_CONTENT_TYPES",
    "CONDITIONAL_CACHE_CONTROL",
    "DEFAULT_COMPRESS_LEVEL",
    "DEFAULT_COMPRESS_MINIMUM_SIZE",
    "DEFAULT_CORS_ALLOW_HEADERS",
    "DEFAULT_CORS_EXPOSE_HEADERS",
    "DEFAULT_ERROR_STATUSES",
    "DEFAULT_RETRY_STATUSES",
    "DOMAIN_HEADER",
    "DYNAMODB_ERROR_MESSAGES",
    "DYNAMODB_RETRY_AFTER_SECONDS",
    "GITHUB_DELIVERY_HEADER",
    "GITHUB_MAX_PAYLOAD_BYTES",
    "GITHUB_SIGNATURE_HEADER",
    "LAMBDA_CONTEXT_HEADER",
    "MANGUM_EVENT_SCOPE_KEY",
    "MONOLITH_DOMAIN",
    "ORIGIN_VERIFY_SECRET",
    "REQUEST_CONTEXT_HEADER",
    "REQUEST_ID_HEADER",
    "RETRY_AFTER_HEADER",
    "RETRY_ATTEMPT_HEADER",
    "ROUTE_KEY_HEADER",
    "SIGNATURE_ALGORITHMS",
    "WEBHOOK_REFUSED_ERROR_CODE",
    "CursorPage",
    "DomainHeaderMiddleware",
    "DynamoDBErrorHandlerOptions",
    "DynamoDBErrors",
    "ErrorContext",
    "ErrorEnvelope",
    "ErrorRenderer",
    "ErrorResponse",
    "ErrorSpec",
    "ExceptionGroupMiddleware",
    "ExceptionMap",
    "GitHubSignatureMiddleware",
    "InvalidCursor",
    "Readiness",
    "RequestIdMiddleware",
    "RequestLoggingMiddleware",
    "RetryPolicy",
    "SignatureMismatch",
    "TrailingSlashMiddleware",
    "ValidationErrorDetail",
    "adopt_request_id",
    "apply_cors_headers",
    "bind_user_id",
    "client_ip",
    "conditional_response",
    "create_app",
    "cursor_page",
    "decode_cursor",
    "deployed_commit",
    "detailed_error_body",
    "encode_cursor",
    "error_body",
    "error_envelope_responses",
    "etag_matches",
    "guard_exception_groups",
    "health_router",
    "install_dynamodb_error_handlers",
    "install_dynamodb_handlers",
    "mount_all",
    "not_modified_response",
    "parse_retry_after",
    "register_error_handlers",
    "request_context",
    "request_id",
    "reset_origin_verify_cache",
    "resolve_error_envelope",
    "route_key",
    "send_with_retry",
    "user_id_dependency",
    "verify_hmac_signature",
    "weak_etag",
]

_log = logging.getLogger(__name__)

REQUEST_CONTEXT_HEADER: Final = "x-amzn-request-context"

LAMBDA_CONTEXT_HEADER: Final = "x-amzn-lambda-context"

MANGUM_EVENT_SCOPE_KEY: Final = "aws.event"
"""The ASGI scope key Mangum stores the raw Lambda event under."""

ORIGIN_VERIFY_SECRET: Final = "ORIGIN_VERIFY_SECRET"
"""The secret name, resolved by `resolve_secret`, whose value CloudFront sends in `origin_verify_header`."""

VIEWER_ADDRESS_HEADER: Final = "cloudfront-viewer-address"
"""The CloudFront header carrying the viewer's `ip:port`."""

REQUEST_ID_HEADER: Final = "X-Request-ID"

RETRY_ATTEMPT_HEADER: Final = "X-Retry-Attempt"

ROUTE_KEY_HEADER: Final = "X-WebbPulse-Route-Key"

DOMAIN_HEADER: Final = "x-webbpulse-domain"
"""Names the application that served a request, so which function answered is readable from the response."""

MONOLITH_DOMAIN: Final = "monolith"
"""What a whole-surface composition root reports, since no single domain name is true of it."""

CONDITIONAL_CACHE_CONTROL: Final = "private, no-cache"
"""The `Cache-Control` every conditional response carries: cache per user, revalidate each time."""

_CONDITIONAL_METHODS: Final = frozenset({"GET", "HEAD"})

DEFAULT_CORS_ALLOW_HEADERS: Final = (
    "Accept",
    "Accept-Language",
    "Authorization",
    "Content-Language",
    "Content-Type",
    "Origin",
    "If-None-Match",
    REQUEST_ID_HEADER,
    RETRY_ATTEMPT_HEADER,
)

DEFAULT_CORS_EXPOSE_HEADERS: Final = (
    REQUEST_ID_HEADER,
    "ETag",
    "RateLimit",
    "RateLimit-Policy",
    "Retry-After",
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
)
"""The response headers a browser client may read: the request id, the ETag and the rate limit set."""

type Readiness = Callable[[], bool | None]
"""A readiness probe: not ready when it returns `False` or raises, ready otherwise.

Both shapes a product has are covered: a `TableResolver.check_ready` bound to its tables,
which answers a bool, and a check that raises on the first dependency it cannot reach.
"""

_READY_BODY: Final[Mapping[str, str]] = {"status": "ready", "database": "up"}

_NOT_READY_BODY: Final[Mapping[str, object]] = {
    "success": False,
    "message": "Service starting; database not ready. Please retry.",
    "error_code": "SERVICE_UNAVAILABLE",
}

_NOT_READY_RETRY_AFTER: Final = "2"

_REQUEST_ID_STATE: Final = "webbpulse_request_id"

_USER_ID_STATE: Final = "webbpulse_user_id"

_STATUS_ERROR_CODES: Final[Mapping[int, str]] = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    409: "CONFLICT",
    422: "VALIDATION_ERROR",
    429: "RATE_LIMITED",
    500: "INTERNAL_ERROR",
    503: "SERVICE_UNAVAILABLE",
}

_INTERNAL_ERROR_MESSAGE: Final = "Internal server error."
"""The wording every 500 renders, kept in one place so the group guard cannot drift from it."""

_ROUTING_DETAILS: Final[Mapping[str, str]] = {
    "Not Found": "The requested resource was not found.",
    "Method Not Allowed": "That method is not allowed on this resource.",
}


def request_context(request: Request) -> Mapping[str, Any] | None:
    """The API Gateway request context for this request, from a source a client cannot set.

    Reads it through `webbpulse.identity.trusted_request_context`: the `requestContext` of
    the event Mangum put in the scope when there is one, since Mangum forwards client
    headers verbatim, and otherwise the header the Lambda Web Adapter overwrites. A context
    naming a Lambda Function URL host is not trusted.

    Args:
        request: The incoming request.

    Returns:
        The request context, or None when neither source carries one, as on a local run,
        when the header is not a JSON object, which is logged and then ignored rather than
        failing the request, or when the context describes a Function URL.
    """
    from webbpulse.identity.claims import ClaimsUnavailable, UnparseableRequestContext, gateway_request_context  # noqa: PLC0415

    try:
        return gateway_request_context(request)
    except UnparseableRequestContext:
        _log.warning("Could not parse %s as a JSON object; ignoring it.", REQUEST_CONTEXT_HEADER)
        return None
    except ClaimsUnavailable:
        return None


def route_key(request: Request) -> str:
    """The `routeKey` API Gateway matched this request to, or "" when it is not known.

    The access log is the other place that says which route key served a request, and it
    takes half a minute to deliver. This is the same fact on the response itself, so a
    route cut is provable the moment the probe answers.

    Args:
        request: The incoming request.

    Returns:
        The `routeKey` of the trusted request context from `request_context`, or "" when
        there is no context or it carries no non-empty string `routeKey`.
    """
    context = request_context(request)
    if context is None:
        return ""
    value = context.get("routeKey")
    return value if isinstance(value, str) and value else ""


def _source_ip(context: Any) -> str:
    """The `sourceIp` in one API Gateway request context, v2 `http` before v1 `identity`."""
    if not isinstance(context, Mapping):
        return ""
    for section in ("http", "identity"):
        values = context.get(section)
        if isinstance(values, Mapping):
            source_ip = values.get("sourceIp")
            if isinstance(source_ip, str) and source_ip:
                return source_ip
    return ""


@dataclass(frozen=True)
class _OriginVerify:
    """The configured origin-verify header name, lower case, and its expected value."""

    header: str
    secret: bytes


@lru_cache(maxsize=1)
def _origin_verify() -> _OriginVerify | None:
    """The origin-verify header and secret, resolved once per process.

    Returns:
        Both values, or `None` when `origin_verify_header` or `ORIGIN_VERIFY_SECRET` is unset.

    Raises:
        SecretNotJsonObjectError: When the app secret is not a JSON object.
    """
    from webbpulse.config import BaseServiceSettings  # noqa: PLC0415

    settings = BaseServiceSettings()
    header = settings.origin_verify_header.strip().lower()
    if not header:
        return None
    secret = settings.resolve_secret(ORIGIN_VERIFY_SECRET)
    if not secret:
        return None
    return _OriginVerify(header=header, secret=secret.encode())


def reset_origin_verify_cache() -> None:
    """Forget the origin-verify header and secret, so the next `client_ip` resolves them again."""
    _origin_verify.cache_clear()


def _verified_origin(request: Request) -> bool:
    """Whether the request carries the configured origin-verify header with the right value.

    Args:
        request: The incoming request.

    Returns:
        True only when the setting and secret are both configured and the header's value
        matches the secret, compared in constant time.
    """
    config = _origin_verify()
    if config is None:
        return False
    presented = request.headers.get(config.header)
    if presented is None:
        return False
    return hmac.compare_digest(presented.encode(), config.secret)


def _normalised_ip(value: str) -> str:
    """The address in `value` in canonical form, or "" when it is not an IP address."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def _viewer_address_ip(value: str) -> str:
    """The IP in a `CloudFront-Viewer-Address` value.

    Args:
        value: The header value: `ip:port`, `[ipv6]:port`, or a bare IPv6 address followed
            by `:port`.

    Returns:
        The address in canonical form, or "" when the value holds none.
    """
    stripped = value.strip()
    if stripped.startswith("["):
        host, bracket, _ = stripped[1:].partition("]")
        return _normalised_ip(host) if bracket else ""
    host, colon, port = stripped.rpartition(":")
    if not colon or not port.isdigit():
        return _normalised_ip(stripped)
    return _normalised_ip(host) or _normalised_ip(stripped)


def _forwarded_for_ip(value: str, source_ip: str) -> str:
    """The viewer's entry in an `X-Forwarded-For` value that came through CloudFront.

    CloudFront appends the address that connected to it, the viewer, after anything the
    viewer sent. API Gateway may then append the address that connected to it, the
    CloudFront edge, which is its `sourceIp`. So the viewer is the last entry once a
    trailing entry equal to `source_ip` is dropped: the second from the right when API
    Gateway appended, the rightmost when it did not. Entries to the left of the viewer are
    whatever the client sent and are never read.

    Args:
        value: The `X-Forwarded-For` header value.
        source_ip: The `sourceIp` API Gateway observed, or "" when there is none.

    Returns:
        The viewer's IP in canonical form, or "" when there is no such entry.
    """
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    if len(entries) > 1 and source_ip and _normalised_ip(entries[-1]) == _normalised_ip(source_ip):
        entries.pop()
    return _normalised_ip(entries[-1]) if entries else ""


def _trusted_source_ip(request: Request) -> str:
    """The `sourceIp` from the Mangum event or the trusted request context, else ""."""
    event = request.scope.get(MANGUM_EVENT_SCOPE_KEY)
    if isinstance(event, Mapping):
        source_ip = _source_ip(event.get("requestContext"))
        if source_ip:
            return source_ip

    context = request_context(request)
    if context is not None:
        return _source_ip(context) or _source_ip(context.get("requestContext"))
    return ""


def client_ip(request: Request, *, local_fallback: bool = True) -> str:
    """The caller's IP address, as CloudFront, API Gateway or Lambda observed it.

    When the request carries the `origin_verify_header` setting's header and its value
    matches the `ORIGIN_VERIFY_SECRET` secret, compared in constant time, the request came
    through a CloudFront behavior that adds that header, and the viewer IP CloudFront
    reports is returned: `CloudFront-Viewer-Address` first, else the viewer's
    `X-Forwarded-For` entry as `_forwarded_for_ip` picks it. Products serving the API
    same-origin through CloudFront must set both, or every caller shares an edge IP.

    Otherwise, and when the verified headers hold no address, the source IP is read first
    from the `requestContext` of the event Mangum put in the scope, whatever host it names:
    Lambda sets that `sourceIp` itself, so it is trusted even on a Lambda Function URL,
    which lacks only authorizer output. Without one, it is read from the trusted request
    context `request_context` returns, which never reads a client's copy of the header
    under Mangum and refuses a Function URL context. Either context is read flat or nested
    under `requestContext`, the HTTP API v2 `http.sourceIp` before the REST v1
    `identity.sourceIp`. `X-Forwarded-For` is never read without the verified header.

    Args:
        request: The incoming request.
        local_fallback: Whether to fall back to the peer address when no trusted context
            carries a source IP.

    Returns:
        The viewer IP behind a verified CloudFront origin, else the source IP, else the
        peer address when `local_fallback` is set and there is one, else `"unknown"`.

    Raises:
        SecretNotJsonObjectError: When the origin-verify secret must come from an app
            secret that is not a JSON object.
    """
    source_ip = _trusted_source_ip(request)

    if _verified_origin(request):
        viewer_ip = _viewer_address_ip(request.headers.get(VIEWER_ADDRESS_HEADER, ""))
        if not viewer_ip:
            viewer_ip = _forwarded_for_ip(request.headers.get("x-forwarded-for", ""), source_ip)
        if viewer_ip:
            return viewer_ip

    if source_ip:
        return source_ip
    if local_fallback and request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def request_id(request: Request) -> str:
    """The current request's id, as set by `RequestIdMiddleware`.

    Usable as a FastAPI dependency: `rid: str = Depends(request_id)`.
    """
    value = getattr(request.state, _REQUEST_ID_STATE, None)
    return value if isinstance(value, str) else "-"


def adopt_request_id(request: Request) -> str:
    """Give the request its id: the one it already has, the caller's `X-Request-ID`, or a new UUID4.

    `RequestIdMiddleware` does this for every request it sees. A middleware outside it calls
    this before answering a request itself, so its response carries an id too.

    Args:
        request: The request to name.

    Returns:
        The id, which `request_id` answers from then on.
    """
    existing = getattr(request.state, _REQUEST_ID_STATE, None)
    if isinstance(existing, str):
        return existing
    incoming = request.headers.get(REQUEST_ID_HEADER, "").strip()
    rid = incoming[:128] if incoming else str(uuid.uuid4())
    setattr(request.state, _REQUEST_ID_STATE, rid)
    return rid


async def bind_user_id(user_id: object, request: Request | None = None) -> str:
    """Bind the user id for the rest of the request and return the cleaned string.

    Being a coroutine is the point: it runs in the request's own context, unlike the same
    binding made from a sync dependency. Await it; never call it from a `def` dependency.

    Passing `request` also records the id on the request scope, which is what lets the
    request log report a subject bound inside a route handler.
    """
    set_user_id(user_id)

    cleaned = user_id_var.get()
    if request is not None:
        setattr(request.state, _USER_ID_STATE, cleaned)
    return cleaned


def user_id_dependency[UserT](
    get_user: Callable[..., UserT | Awaitable[UserT]],
    *,
    attribute: str = "id",
    extract: Callable[[UserT], object] | None = None,
) -> Callable[..., Awaitable[UserT]]:
    """Wrap a user-resolving dependency so the resolved id reaches the log context.

    Returns an `async def` dependency that resolves `get_user`, binds the id read via
    `extract` or `attribute`, and passes the same object through unchanged. A `None` user
    or a missing id binds nothing rather than failing the request.
    """

    async def dependency(request: Request, resolved: Any = Depends(get_user)) -> UserT:
        """Resolve the wrapped dependency, bind its user id, and return it unchanged."""
        user: UserT = resolved
        if user is not None:
            value = extract(user) if extract is not None else getattr(user, attribute, None)
            if value is not None:
                await bind_user_id(value, request)
        return user

    dependency.__name__ = getattr(get_user, "__name__", "user_id_dependency")
    dependency.__doc__ = inspect.getdoc(get_user)
    return dependency


class RequestIdMiddleware(BaseHTTPMiddleware):
    """Assign every request an id, expose it everywhere the id is needed, echo it back.

    An inbound `X-Request-ID` is honoured and a UUID4 minted otherwise. The id reaches
    `request.state`, the log context variable, and the active OpenTelemetry span.

    It also echoes the gateway's own `routeKey` as `X-WebbPulse-Route-Key`, in every
    environment, so which route served a request is provable from the response rather than
    only from an access log that lags. The header is absent on a local run, where nothing
    forwards a request context.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Bind the request id for the call, then echo it and the route key on the response."""
        rid = adopt_request_id(request)
        token = set_request_id(rid)

        try:
            from opentelemetry import trace  # noqa: PLC0415

            span = trace.get_current_span()
            if span.get_span_context().is_valid:
                span.set_attribute("webbpulse.request_id", rid)
        except ImportError:  # pragma: no cover
            pass

        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)
        response.headers[REQUEST_ID_HEADER] = rid
        matched = route_key(request)
        if matched:
            response.headers[ROUTE_KEY_HEADER] = matched
        return response


class RequestLoggingMiddleware:
    """Emit one structured log line per HTTP request, after the response is decided.

    Pure ASGI rather than `BaseHTTPMiddleware` on purpose: `call_next` runs the application
    in a child task, whose context a `BaseHTTPMiddleware` cannot read back, so a user id
    bound by `user_id_dependency` would never reach the line. Only the method, the route
    template or path, the status, the duration and the bound context are logged; a body, a
    header, a token and a query string are never touched.
    """

    def __init__(self, app: Any, *, logger: logging.Logger | None = None) -> None:
        """Wrap `app`, logging to `logger` or to this module's logger."""
        self.app = app
        self._logger = logger if logger is not None else _log

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        """Time the request and log its outcome, whether it returns or raises."""
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        started = time.perf_counter()
        status: dict[str, int | None] = {"code": None}

        async def send_wrapper(message: Any) -> None:
            """Capture the response status as the response starts."""
            if message.get("type") == "http.response.start":
                status["code"] = message.get("status")
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            self._emit(scope, status["code"] or 500, started)
            raise
        else:
            self._emit(scope, status["code"], started)

    def _emit(self, scope: Any, status_code: int | None, started: float) -> None:
        """Write the line, merging the bound request and user ids."""
        extra: dict[str, Any] = {
            "http_method": scope.get("method"),
            "http_path": _route_path(scope),
            "http_status": status_code,
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        }
        extra.update(current_context())
        extra.setdefault("request_id", request_id_var.get())
        subject = _scope_user_id(scope)
        if subject is not None:
            extra["user_id"] = subject
        self._logger.info("request", extra=extra)


class TrailingSlashMiddleware:
    """Serve a path whose trailing slash does not match any declared route.

    A request for `/items/` that only `/items` matches, or the reverse, is rewritten to the
    path that does match rather than redirected, so a preflight or a POST body survives.
    A path either spelling already matches, or neither does, passes through unchanged.
    """

    def __init__(self, app: Any, router: Router) -> None:
        """Wrap `app`, matching candidate paths against `router`."""
        self.app = app
        self.router = router

    def _matches(self, scope: Mapping[str, Any]) -> bool:
        """Whether any route in the router matches this scope's path."""
        for route in self.router.routes:
            match, _ = route.matches(dict(scope))
            if match != Match.NONE:
                return True
        return False

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        """Rewrite the scope's path to its matching alternate, then pass it on."""
        if scope.get("type") == "http" and not self._matches(scope):
            path = str(scope["path"])
            alternate = path[:-1] if path.endswith("/") and path != "/" else path + "/"
            if self._matches({**scope, "path": alternate}):
                scope["path"] = alternate
                scope["raw_path"] = alternate.encode("utf-8")
        await self.app(scope, receive, send)


class DomainHeaderMiddleware:
    """Stamp every response with the name of the application that produced it.

    Written on `http.response.start`, so it lands on the error envelopes too. `header`
    defaults to `DOMAIN_HEADER`.
    """

    def __init__(self, app: Any, domain: str, *, header: str = DOMAIN_HEADER) -> None:
        """Wrap `app`, stamping responses with `domain` under `header`."""
        self.app = app
        self.header = header.lower().encode("latin-1")
        self.value = domain.encode("latin-1")

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        """Add the domain header to the outgoing response."""
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message: Any) -> None:
            """Append the domain header as the response starts."""
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                headers.append((self.header, self.value))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


def _route_path(scope: Mapping[str, Any]) -> str | None:
    """The matched route template, falling back to the raw path with its secrets replaced.

    The template is preferred so an id in the path does not give every request its own
    distinct value, which would make the lines impossible to aggregate, and so a token in
    the path is never logged. With no matched route, such as a 404, the raw path is kept but
    every segment that looks like a token goes through `webbpulse.url_redaction.redact_path`.
    The root path is redacted the same way, since under a mount such as `/s/{token}` it is
    the concrete path rather than a template. The query string is never part of the result.

    Args:
        scope: The ASGI scope of the request.

    Returns:
        The route template, the redacted raw path, or `None` when the scope has neither.
    """
    route = scope.get("route")
    template = getattr(route, "path", None)
    if isinstance(template, str) and template:
        root = scope.get("root_path") or ""
        return f"{redact_path(root)}{template}" if isinstance(root, str) else template
    path = scope.get("path")
    return redact_path(path) if isinstance(path, str) else None


def _scope_user_id(scope: Mapping[str, Any]) -> str | None:
    """The subject recorded on the request scope by `bind_user_id`, when there is one."""
    state = scope.get("state")
    if isinstance(state, Mapping):
        value = state.get(_USER_ID_STATE)
        if isinstance(value, str) and value and value != "-":
            return value
    return None


_EXCEPTION_GROUP_WRAPPED_ATTR: Final = "_webbpulse_exception_group_wrapped"


def _group_leaves(error: BaseException) -> list[BaseException]:
    """Every non-group exception reachable inside `error`, flattened depth first.

    Groups nest: a group raised by one `anyio` task group can hold another group raised by a
    task group one layer in, so unwrapping a single level is not enough.
    """
    if isinstance(error, BaseExceptionGroup):
        leaves: list[BaseException] = []
        for nested in error.exceptions:
            leaves.extend(_group_leaves(nested))
        return leaves
    return [error]


def _is_cancellation(error: BaseException) -> bool:
    """Whether `error` is a cancellation rather than a fault worth rendering.

    Both spellings are checked because `anyio` raises the running backend's own cancellation
    type: `asyncio.CancelledError` on asyncio, and on trio a distinct class this module
    cannot name at import time without importing trio.
    """
    if isinstance(error, asyncio.CancelledError):
        return True
    return type(error).__name__ == "Cancelled"


def _primary_leaf(leaves: Sequence[BaseException]) -> BaseException | None:
    """The leaf a group should be reported as: the first that is not a cancellation.

    `None` when every leaf is a cancellation, which tells the caller to re-raise the group
    untouched rather than turn a cancelled request into a 500 nobody is waiting for.
    """
    for leaf in leaves:
        if not _is_cancellation(leaf):
            return leaf
    return None


def _handler_tables(scope: Mapping[str, Any]) -> list[Mapping[Any, Any]]:
    """The exception handler tables to search, most specific first.

    The request scope is preferred, because Starlette's `ExceptionMiddleware` puts the exact
    table that request would have used there on the way in. It is not always present: a
    middleware that fails above `ExceptionMiddleware` never reached it, and that is precisely
    the case where a registered handler is otherwise skipped. So the application's own
    `exception_handlers` is the fallback, read from the scope Starlette populates with the
    application object.
    """
    tables: list[Mapping[Any, Any]] = []
    entry = scope.get("starlette.exception_handlers")
    if entry:
        handlers = entry[0] if isinstance(entry, tuple) else entry
        if isinstance(handlers, Mapping):
            tables.append(handlers)

    registered = getattr(scope.get("app"), "exception_handlers", None)
    if isinstance(registered, Mapping):
        tables.append(registered)
    return tables


def _scope_exception_handler(scope: Mapping[str, Any], error: BaseException) -> Any:
    """The handler the application registered for `error`, walking its MRO, or None.

    The catch-all `Exception` handler is deliberately skipped: it renders the same flat 500
    this middleware falls back to anyway, and matching it would mask a group whose leaf has no
    handler of its own behind a response that claims it was handled.
    """
    tables = _handler_tables(scope)
    if not tables:
        return None
    for klass in type(error).__mro__:
        if klass in (Exception, BaseException, object):
            return None
        for table in tables:
            handler = table.get(klass)
            if handler is not None:
                return handler
    return None


async def _call_exception_handler(handler: Any, request: Request, error: BaseException) -> Response | None:
    """Invoke one exception handler, on the loop or in the threadpool as it needs."""
    if is_async_callable(handler):
        result = await handler(request, error)
    else:
        result = await run_in_threadpool(handler, request, error)
    return result if isinstance(result, Response) else None


def _find_cors_middleware(app: Any) -> CORSMiddleware | None:
    """The built `CORSMiddleware` instance inside `app`, or None when there is none.

    Walks the chain of wrapped applications rather than reading `user_middleware`, because by
    the time a request runs the stack is built and only the built instance holds the resolved
    header values. The hop limit stops a middleware whose `app` points back at itself from
    spinning here.
    """
    current: Any = app
    for _ in range(32):
        if current is None:
            return None
        if isinstance(current, CORSMiddleware):
            return current
        current = getattr(current, "app", None)
    return None


def apply_cors_headers(app: Any, scope: Mapping[str, Any], response: Response) -> None:
    """Add the CORS headers the application's own `CORSMiddleware` would have added.

    For a middleware that sits above `CORSMiddleware`, whose own response never passes back
    out through it and would otherwise reach a browser with no `Access-Control-Allow-Origin`
    header at all. The caller would then see a CORS failure in place of the 500 the server
    actually sent, which hides the real fault behind the least informative error a browser
    has. The decision mirrors Starlette's own: the wildcard origin is echoed explicitly only
    when credentials are allowed, and a listed origin is always mirrored back.
    """
    origin = ""
    for key, value in scope.get("headers") or ():
        if key.lower() == b"origin":
            origin = value.decode("latin-1")
            break
    if not origin:
        return

    cors = _find_cors_middleware(app)
    if cors is None:
        return

    response.headers.update(cors.simple_headers)
    mirror_wildcard = cors.allow_all_origins and cors.allow_credentials
    mirror_listed = not cors.allow_all_origins and cors.is_allowed_origin(origin=origin)
    if mirror_wildcard or mirror_listed:
        cors.allow_explicit_origin(response.headers, origin)


class ExceptionGroupMiddleware:
    """Keep a `BaseExceptionGroup` from ever reaching the server, rendering its leaf instead.

    Installed beneath Starlette's `ServerErrorMiddleware` and above every product middleware
    in every application `create_app` builds, and it exists because of one production failure
    mode. Starlette's `BaseHTTPMiddleware` runs the application inside
    an `anyio` task group, and a task group raises a `BaseExceptionGroup`. Starlette collapses
    a group holding exactly one leaf, but a group with several leaves, or one nested inside
    another group, escapes as a group. No FastAPI exception handler matches it, because
    handlers are registered against the plain exception type and a group is not a subclass of
    its leaves, so `ServerErrorMiddleware` re-raises it into the server.

    Under the Lambda Web Adapter that kills the uvicorn worker, which takes every other
    in-flight request in that execution environment down with it and makes the gateway report
    `INTEGRATION_FAILURE` on paths that had nothing to do with the fault. The package owns
    this rather than each product, deliberately: a product cannot know it needs the guard
    until it has already lost a worker to it.

    On a group it unwraps to the leaves, picks the first that is not a cancellation, and
    routes that leaf through the application's own registered exception handlers, so a domain
    exception renders exactly the response it would have rendered unwrapped. With no matching
    handler it renders the package's standard 500 envelope with the request id, and adds the
    CORS headers `CORSMiddleware` would have added, since this layer sits outside it. Once the
    response has started nothing more can be sent, so it logs and re-raises the leaf: a
    truncated body is a better failure than a second `http.response.start`.
    """

    def __init__(self, app: Any, *, logger: logging.Logger | None = None) -> None:
        """Wrap `app`, logging unwrapped groups to `logger` or to this module's logger."""
        self.app = app
        self._logger = logger if logger is not None else _log

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        """Run the application, turning any escaping group into one rendered response."""
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        started = False

        async def send_wrapper(message: Any) -> None:
            """Record that the response has started, then pass the message on."""
            nonlocal started
            if message.get("type") == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except BaseExceptionGroup as group:
            await self._handle_group(group, scope, receive, send, started=started)

    async def _handle_group(
        self,
        group: BaseExceptionGroup[BaseException],
        scope: Any,
        receive: Any,
        send: Any,
        *,
        started: bool,
    ) -> None:
        """Answer `group` as one of its leaves, or re-raise when no response can be sent."""
        leaves = _group_leaves(group)
        leaf = _primary_leaf(leaves)
        if leaf is None:
            raise group

        request = Request(scope, receive)
        rid = request_id(request)
        if len(leaves) > 1:
            self._logger.error(
                "An exception group reached the server with several leaves; reporting the "
                "first non-cancellation leaf and recording the rest here.",
                extra={
                    "request_id": rid,
                    "path": _route_path(request.scope),
                    "method": request.method,
                    "leaf_count": len(leaves),
                    "reported_leaf": type(leaf).__name__,
                    "other_leaves": [f"{type(other).__name__}: {other}" for other in leaves if other is not leaf],
                },
            )

        if started:
            self._logger.error(
                "An exception group reached the server after the response had already "
                "started, so no error body can be sent.",
                exc_info=leaf,
                extra={"request_id": rid, "path": _route_path(request.scope), "method": request.method},
            )
            raise leaf from group

        response = await self._render(request, leaf)
        apply_cors_headers(self.app, scope, response)
        await response(scope, receive, send)

    async def _render(self, request: Request, leaf: BaseException) -> Response:
        """The response for one leaf: its registered handler's, or the standard 500."""
        handler = _scope_exception_handler(request.scope, leaf)
        if handler is not None:
            try:
                rendered = await _call_exception_handler(handler, request, leaf)
            except Exception:
                self._logger.exception(
                    "The registered handler for an unwrapped group leaf itself failed.",
                    extra={"request_id": request_id(request), "path": _route_path(request.scope)},
                )
            else:
                if rendered is not None:
                    return rendered

        self._logger.error(
            "Unhandled exception group serving the request.",
            exc_info=leaf,
            extra={"request_id": request_id(request), "path": _route_path(request.scope), "method": request.method},
        )
        return JSONResponse(status_code=500, content=error_body(500, _INTERNAL_ERROR_MESSAGE, request))


def _guard_beneath_server_errors(stack: Any, logger: logging.Logger | None) -> Any:
    """Slip the guard under the innermost `ServerErrorMiddleware`, or around `stack` without one.

    Position is the whole design, and it is forced by what the two group types are. A group
    whose leaves are all `Exception` is itself an `ExceptionGroup`, which *is* an `Exception`,
    so the catch-all `Exception` handler `register_error_handlers` installs on
    `ServerErrorMiddleware` matches it and renders a flat 500, throwing away the domain
    handler its leaf deserved. A group holding a cancellation alongside a fault is a
    `BaseExceptionGroup`, which is *not* an `Exception`, so nothing matches it at all and it
    travels out to uvicorn and kills the worker. Going under `ServerErrorMiddleware` heads off
    both, and leaves it in place above as the last resort for whatever this does not convert.

    The *innermost* one, because the OpenTelemetry FastAPI instrumentor can leave a second
    `ServerErrorMiddleware` of its own above the application's, carrying the same handler. A
    guard placed under the outer one alone would never see a group the inner one had already
    absorbed.

    The top of the stack is returned unchanged on purpose. That instrumentor builds the stack
    beneath it through this same hook and skips instrumentation, logging an error, unless what
    it gets back is a `ServerErrorMiddleware`, so a guard wrapped around the outside would
    silently cost every product its request spans whenever it was installed before tracing.
    Only a stack with no `ServerErrorMiddleware` at all, which `create_app` never builds, gets
    the guard around the outside, since there is nothing above to hide it behind.
    """
    innermost: Any = None
    current: Any = stack
    for _ in range(32):
        if current is None:
            break
        if isinstance(current, ExceptionGroupMiddleware):
            return stack
        if isinstance(current, ServerErrorMiddleware):
            innermost = current
        current = getattr(current, "app", None)

    if innermost is None:
        return ExceptionGroupMiddleware(stack, logger=logger)
    innermost.app = ExceptionGroupMiddleware(innermost.app, logger=logger)
    return stack


def guard_exception_groups(app: FastAPI, *, logger: logging.Logger | None = None) -> None:
    """Install `ExceptionGroupMiddleware` beneath `ServerErrorMiddleware` on `app`.

    Wraps `build_middleware_stack` rather than calling `add_middleware`, for two reasons.
    `add_middleware` lands the guard at the head of `user_middleware`, which a product that
    adds its own middleware afterwards would then push the guard underneath, leaving the
    `BaseHTTPMiddleware` that raises the group above it. And `add_middleware` raises once the
    application has started, so it cannot be applied to a built stack at all.

    Order against `webbpulse.otel.instrument_fastapi` does not matter. Installed first, the
    instrumentor still finds a `ServerErrorMiddleware` on top of the stack this builds and
    wraps its server span middleware above the guard. Installed second, the guard slips under
    whichever `ServerErrorMiddleware` the instrumentor left innermost. Either way the guard
    sits above every product middleware and below the catch-all handler, which is the only
    place it works. `build_domain_app`, which instruments after `create_app`, relies on this.

    Idempotent: a second call on an already-guarded application does nothing, and the stack
    builder leaves a stack that already holds a guard anywhere in it alone, so a group is
    unwrapped and logged once.

    `create_app` calls this for every application it builds, so it is on by default and needs
    no flag. Call it directly only on an application assembled without `create_app`.
    """
    if getattr(app, _EXCEPTION_GROUP_WRAPPED_ATTR, False):
        return
    setattr(app, _EXCEPTION_GROUP_WRAPPED_ATTR, True)

    built = app.build_middleware_stack

    def build_middleware_stack() -> Any:
        """Build the application's own stack, then slip the guard in under server errors."""
        return _guard_beneath_server_errors(built(), logger)

    app.build_middleware_stack = build_middleware_stack  # type: ignore[method-assign]
    if getattr(app, "middleware_stack", None) is not None:
        app.middleware_stack = _guard_beneath_server_errors(app.middleware_stack, logger)


_DEPLOY_COMMIT_SHA: Final = "DEPLOY_COMMIT_SHA"
_COMMIT_SHA: Final = re.compile(r"[0-9a-f]{40}")


def _valid_commit(value: str | None) -> str | None:
    """Accept a commit sha only in its canonical form.

    Args:
        value: The candidate sha, or `None` when its source was absent.

    Returns:
        The value when it is exactly 40 lowercase hex characters, otherwise `None`.
    """
    if value is None or _COMMIT_SHA.fullmatch(value) is None:
        return None
    return value


def _commit_from_task_root() -> str | None:
    """Read the commit sha a Lambda zip carries at `$LAMBDA_TASK_ROOT/DEPLOY_COMMIT_SHA`.

    Returns:
        The stripped file contents when they are a valid sha, otherwise `None`, including
        when `LAMBDA_TASK_ROOT` is unset or the file is missing or unreadable.
    """
    task_root = os.environ.get("LAMBDA_TASK_ROOT")
    if not task_root:
        return None
    try:
        contents = (Path(task_root) / _DEPLOY_COMMIT_SHA).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    return _valid_commit(contents.strip())


def deployed_commit() -> str | None:
    """Resolve the deployed git commit sha, as `GET /health` from `health_router` reports it.

    A service with its own `/health` route calls this to report the same `commit` field. The
    `DEPLOY_COMMIT_SHA` environment variable wins when it is exactly 40 lowercase hex
    characters, as container images set it; otherwise the `$LAMBDA_TASK_ROOT/DEPLOY_COMMIT_SHA`
    file a Lambda zip carries is read, with surrounding whitespace stripped. Each call reads
    both sources again, so cache the result where it is called per request.

    Returns:
        A valid `DEPLOY_COMMIT_SHA` environment variable, otherwise a valid
        `$LAMBDA_TASK_ROOT/DEPLOY_COMMIT_SHA` file, otherwise `None`.
    """
    return _valid_commit(os.environ.get(_DEPLOY_COMMIT_SHA)) or _commit_from_task_root()


def health_router(
    *,
    service: str,
    version: str,
    checks: Mapping[str, Any] | None = None,
    readiness: Readiness | None = None,
    include_root: bool = False,
) -> APIRouter:
    """A router exposing `GET /health`, and `GET /ready` and `GET /` when asked.

    `/health` is liveness only: it always returns 200 and touches no dependency, because the
    Lambda Web Adapter polls this path on every cold start.

    `/ready` is added when `readiness` is given. It answers 200 with
    `{"status": "ready", "database": "up"}` when the probe passes, and 503 with the standard
    envelope, `error_code` `SERVICE_UNAVAILABLE` and `Retry-After: 2` when it returns `False` or
    raises. The route is a plain function, so a blocking probe such as a DynamoDB
    `DescribeTable` runs in the threadpool rather than on the event loop.

    `/health` also reports `commit`, the deployed git commit, resolved once when the router is
    built: the `DEPLOY_COMMIT_SHA` environment variable if it is valid (container images set
    it), otherwise the `$LAMBDA_TASK_ROOT/DEPLOY_COMMIT_SHA` file with surrounding whitespace
    stripped (Lambda zips carry it at the package root). Both must be exactly 40 lowercase hex
    characters. When neither source gives a valid sha, `commit` is `null`; the field is always
    present. `version` stays the app version.

    `include_root` adds `/`, naming the service and version and pointing at the docs and the
    liveness probe. None of the three is published in the OpenAPI document.

    Args:
        service: The service name `/health` and `/` report.
        version: The version `/health` and `/` report.
        checks: Static fields merged into the `/health` body.
        readiness: The probe `/ready` runs on every request, or `None` for no `/ready`.
        include_root: Whether to serve `/`.

    Returns:
        The router.
    """
    router = APIRouter(tags=["health"])
    static: dict[str, Any] = dict(checks or {})
    commit = deployed_commit()

    if include_root:

        @router.get("/", include_in_schema=False)
        async def root() -> dict[str, str]:  # pyright: ignore[reportUnusedFunction]
            """Name, version and the two probe paths, for a bare hit on the root."""
            return {"name": service, "version": version, "status": "running", "docs": "/docs", "health": "/health"}

    @router.get("/health", include_in_schema=False)
    async def health() -> dict[str, Any]:
        """Report the service as live, with its name, version, deployed commit and static checks."""
        return {"status": "healthy", "service": service, "version": version, "commit": commit, **static}

    if readiness is not None:
        probe = readiness

        @router.get("/ready", response_model=None, include_in_schema=False)
        def ready() -> dict[str, str] | JSONResponse:  # pyright: ignore[reportUnusedFunction]
            """Return 200 when the probe passes and 503 otherwise."""
            if _probe_passes(probe):
                return dict(_READY_BODY)
            return JSONResponse(
                status_code=503,
                content=dict(_NOT_READY_BODY),
                headers={"Retry-After": _NOT_READY_RETRY_AFTER},
            )

    return router


def _probe_passes(probe: Readiness) -> bool:
    """Run one readiness probe, reading a raised exception as not ready.

    Args:
        probe: The probe to run.

    Returns:
        False when the probe returned `False` or raised, True otherwise.
    """
    try:
        result = probe()
    except Exception:
        _log.warning("Readiness probe raised; reporting not ready.", exc_info=True)
        return False
    return result is not False


def error_body(
    status_code: int,
    message: str,
    request: Request,
    *,
    error_code: str | None = None,
    details: Sequence[Any] | Mapping[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build the standard error envelope of `success`, `status`, `message` and `request_id`.

    `error_code` and `details` are omitted when `None`. `details` is echoed verbatim, so it
    must never carry a rejected input value, a credential or an internal identifier.
    """
    body: dict[str, Any] = {
        "success": False,
        "status": status_code,
        "message": message,
        "request_id": request_id(request),
    }
    if error_code is not None:
        body["error_code"] = error_code
    if details is not None:
        body["details"] = list(details) if isinstance(details, Sequence) else dict(details)
    body.update(extra)
    return body


def detailed_error_body(
    status_code: int,
    message: str,
    request: Request,
    *,
    error_code: str | None = None,
    details: Sequence[Any] | Mapping[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build the `"detailed"` envelope: the four base fields plus an always-present `error_code`.

    The shape CarModPicker emits today. A 422 carries `details` as a flat
    `[{field, message, type}]` list and no `errors` key, and no shape ever carries Starlette's
    `detail`. `error_code` falls back to the stable code for the status when none is given.
    """
    body: dict[str, Any] = {
        "success": False,
        "status": status_code,
        "message": message,
        "request_id": request_id(request),
        "error_code": error_code or _status_error_code(status_code),
    }
    if details is not None:
        body["details"] = list(details) if isinstance(details, Sequence) else dict(details)
    body.update(extra)
    return body


class ValidationErrorDetail(BaseModel):
    """One offending field in a 422, carrying its location and reason but never its input."""

    field: str = Field(description="Dotted path to the offending field, or `_root` for the body itself.")
    message: str = Field(description="Why the value was rejected.")
    type: str = Field(description="The pydantic error type, such as `missing` or `string_type`.")


class ErrorResponse(BaseModel):
    """The `"detailed"` error envelope every handler renders, and what OpenAPI advertises.

    `details` is present only on a 422, where it holds one entry per offending field.
    """

    success: bool = Field(default=False, description="Always `false` on an error response.")
    status: int = Field(description="The HTTP status code, repeated in the body.")
    message: str = Field(description="A human readable summary safe to surface to a caller.")
    request_id: str = Field(description="The request id, echoed in the `X-Request-ID` header.")
    error_code: str = Field(description="A stable machine readable code, such as `NOT_FOUND`.")
    details: list[ValidationErrorDetail] | None = Field(
        default=None,
        description="Per-field validation failures. Present only on a 422.",
    )


def _status_error_code(status_code: int) -> str:
    """The stable `error_code` string for an HTTP status."""
    fallback = "HTTP_ERROR" if status_code < 500 else "INTERNAL_ERROR"
    return _STATUS_ERROR_CODES.get(status_code, fallback)


@dataclass(frozen=True, slots=True)
class ErrorContext:
    """Everything a renderer needs to turn one error into a response body.

    `validation_errors` is populated only for a 422 and holds one `{loc, msg, type}` entry per
    offending field, never the rejected input. `extra` carries keys a built-in shape adds, such
    as the legacy `errors` list.
    """

    status: int
    message: str
    request: Request
    error_code: str | None = None
    details: Sequence[Any] | Mapping[str, Any] | None = None
    validation_errors: Sequence[Mapping[str, Any]] | None = None
    exception: BaseException | None = None
    extra: Mapping[str, Any] = field(default_factory=dict)


type ErrorRenderer = Callable[[ErrorContext], Mapping[str, Any]]

type ErrorEnvelope = str | ErrorRenderer

_ENVELOPE_SHAPES: Final = ("default", "detailed")

_ENVELOPE_BASE_KEYS: Final = frozenset(
    {"success", "status", "message", "request_id", "error_code", "details", "errors"}
)


def _render_default(context: ErrorContext) -> Mapping[str, Any]:
    """Render the historical envelope, where `error_code` and `details` are opt in."""
    return error_body(
        context.status,
        context.message,
        context.request,
        error_code=context.error_code,
        details=context.details,
        **dict(context.extra),
    )


def _render_detailed(context: ErrorContext) -> Mapping[str, Any]:
    """Render the `"detailed"` envelope, dropping the legacy `errors` key from a 422."""
    extra = {key: value for key, value in context.extra.items() if key != "errors"}
    return detailed_error_body(
        context.status,
        context.message,
        context.request,
        error_code=context.error_code,
        details=context.details,
        **extra,
    )


def resolve_error_envelope(envelope: ErrorEnvelope | None) -> ErrorRenderer:
    """Turn an `error_envelope` argument into the renderer the handlers call.

    Accepts `None` or `"default"` for the historical shape, `"detailed"` for the shape that
    always carries `error_code`, or any callable taking an `ErrorContext`. An unknown name
    raises `ValueError` here, at app build time, rather than as a 500 under load.
    """
    if envelope is None or envelope == "default":
        return _render_default
    if envelope == "detailed":
        return _render_detailed
    if callable(envelope):
        return envelope
    msg = f"error_envelope must be one of {_ENVELOPE_SHAPES} or a callable, got {envelope!r}."
    raise ValueError(msg)


_ENVELOPE_STATUS_DESCRIPTIONS: Final = {
    400: "Bad request.",
    401: "Authentication required.",
    403: "Not permitted.",
    404: "Resource not found.",
    409: "Conflict with the current state.",
    422: "Request validation failed.",
    429: "Rate limit exceeded.",
    500: "Internal server error.",
}

DEFAULT_ERROR_STATUSES: Final = (422,)


def error_envelope_responses(
    statuses: Iterable[int] = DEFAULT_ERROR_STATUSES,
) -> dict[int | str, dict[str, Any]]:
    """Build the OpenAPI `responses` mapping that advertises `ErrorResponse` for each status.

    Passed as `responses` to `FastAPI(...)` so every operation documents the envelope the
    handlers actually render, in place of FastAPI's default `HTTPValidationError`.
    """
    return {
        status_code: {
            "model": ErrorResponse,
            "description": _ENVELOPE_STATUS_DESCRIPTIONS.get(status_code, "Request failed."),
        }
        for status_code in statuses
    }


def _renders_codes(renderer: ErrorRenderer, *, error_codes: bool) -> bool:
    """Whether the resolved renderer should be handed an `error_code` to render.

    The default shape suppresses one unless `error_codes=True`; every other shape decides for
    itself, so a custom renderer always receives the code the handler derived.
    """
    return error_codes or renderer is not _render_default


def register_error_handlers(
    app: FastAPI,
    *,
    error_codes: bool = False,
    validation_details: bool = False,
    validation_error_code: str = "VALIDATION_ERROR",
    error_envelope: ErrorEnvelope | None = None,
    dynamodb: bool = False,
    dynamodb_errors: DynamoDBErrors = False,
    exception_map: ExceptionMap | None = None,
) -> None:
    """Install handlers that render every error in one JSON envelope.

    Every option defaults off, so the base body is unchanged: `error_codes` adds a stable
    `error_code`, `validation_details` adds per-field 422 `details`, `dynamodb` installs the
    botocore handlers, `dynamodb_errors` installs the handlers for this package's own
    `webbpulse.dynamodb` exception types, and `exception_map` maps the service's own types.

    `dynamodb_errors` also accepts a `DynamoDBErrorHandlerOptions`, which installs the same
    handlers with the consumer's own wording instead of the package defaults.

    `error_envelope` chooses the body shape for every handler installed here, including the
    unmatched-route 404. `"detailed"` implies `error_codes` and `validation_details`, so a
    consumer gets the `{"success", "status", "message", "request_id", "error_code"}` shape with
    a flat 422 `details` list and no `errors` key.

    An `HTTPException` whose `detail` is a mapping may carry `message`, `error_code`, `details`
    and an `extra` mapping of further top-level keys, such as `max_age`. `extra` never
    overrides a base key and is dropped from a 5xx.
    """
    renderer = resolve_error_envelope(error_envelope)
    detailed = renderer is _render_detailed
    if detailed:
        error_codes = True
        validation_details = True
    render_codes = _renders_codes(renderer, error_codes=error_codes)

    def _code(status_code: int, override: str | None = None) -> str | None:
        """The `error_code` for a response, honouring an explicit override."""
        if override is not None:
            return override
        if not render_codes:
            return None
        return _status_error_code(status_code)

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        """Render any `HTTPException`, including Starlette's own 404 and 405, as the envelope."""
        override_code: str | None = None
        override_details: Any = None
        override_extra: dict[str, Any] = {}
        raw: Any = exc.detail
        if isinstance(raw, str):
            detail = raw
        elif isinstance(raw, Mapping):
            candidate = raw.get("message")
            detail = candidate if isinstance(candidate, str) else "Request failed."
            candidate_code = raw.get("error_code")
            override_code = candidate_code if isinstance(candidate_code, str) else None
            override_details = raw.get("details")
            candidate_extra = raw.get("extra")
            if isinstance(candidate_extra, Mapping):
                override_extra = {
                    str(key): value for key, value in candidate_extra.items() if key not in _ENVELOPE_BASE_KEYS
                }
        else:
            detail = "Request failed."

        if exc.status_code in (404, 405) and detail in _ROUTING_DETAILS:
            detail = _ROUTING_DETAILS[detail]

        if exc.status_code >= 500:
            _log.error(detail, extra={"status": exc.status_code, "path": _route_path(request.scope)})
            detail = "Internal server error."
            override_details = None
            override_extra = {}

        return JSONResponse(
            status_code=exc.status_code,
            content=dict(
                renderer(
                    ErrorContext(
                        status=exc.status_code,
                        message=detail,
                        request=request,
                        error_code=_code(exc.status_code, override_code),
                        details=override_details,
                        exception=exc,
                        extra=override_extra,
                    )
                )
            ),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        """Render a 422, returning only each error's location and reason, never its input."""
        errors = [
            {
                "loc": list(error.get("loc", ())),
                "msg": error.get("msg", ""),
                "type": error.get("type", ""),
            }
            for error in exc.errors()
        ]
        details = (
            [
                {
                    "field": ".".join(str(part) for part in error["loc"][1:]) or "_root",
                    "message": error["msg"],
                    "type": error["type"],
                }
                for error in errors
            ]
            if validation_details
            else None
        )
        return JSONResponse(
            status_code=422,
            content=dict(
                renderer(
                    ErrorContext(
                        status=422,
                        message="Request validation failed.",
                        request=request,
                        error_code=_code(422, validation_error_code if render_codes else None),
                        details=details,
                        validation_errors=errors,
                        exception=exc,
                        extra={"errors": errors},
                    )
                )
            ),
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        """Render any unhandled exception as a generic 500, with the detail left in the log."""
        _log.exception(
            "Unhandled exception serving the request.",
            extra={"path": _route_path(request.scope), "method": request.method},
        )
        return JSONResponse(
            status_code=500,
            content=dict(
                renderer(
                    ErrorContext(
                        status=500,
                        message="Internal server error.",
                        request=request,
                        error_code=_code(500),
                        exception=exc,
                    )
                )
            ),
        )

    if dynamodb:
        install_dynamodb_handlers(
            app,
            error_codes=error_codes,
            error_envelope=renderer,
            exception_map=exception_map,
        )
    elif exception_map:
        _install_exception_map(
            app,
            _normalise_exception_map(exception_map),
            error_codes=error_codes,
            renderer=renderer,
        )

    if dynamodb_errors:
        options = (
            dynamodb_errors
            if isinstance(dynamodb_errors, DynamoDBErrorHandlerOptions)
            else DynamoDBErrorHandlerOptions()
        )
        install_dynamodb_error_handlers(
            app,
            error_codes=error_codes,
            error_envelope=renderer,
            not_found_message=options.not_found_message,
            conflict_message=options.conflict_message,
            internal_error_message=options.internal_error_message,
            unprocessed_message=options.unprocessed_message,
        )


DYNAMODB_RETRY_AFTER_SECONDS: Final = 1

_DYNAMODB_THROTTLE_CODES: Final = frozenset(
    {
        "ProvisionedThroughputExceededException",
        "ThrottlingException",
        "RequestLimitExceeded",
    }
)


@dataclass(frozen=True, slots=True)
class ErrorSpec:
    """How one caller-supplied exception type renders in the envelope.

    `message` defaults to the wording for that status, `error_code` is honoured only with
    `error_codes=True`, and a status of 500 or above never echoes `message` to the caller.
    """

    status: int
    message: str | None = None
    error_code: str | None = None
    retry_after: int | None = None


type ExceptionMap = Mapping[type[BaseException], int | ErrorSpec]

_STATUS_MESSAGES: Final[Mapping[int, str]] = STATUS_MESSAGES
"""The per-status default wording, owned by `webbpulse.messages` and aliased here."""


def _normalise_exception_map(
    exception_map: ExceptionMap | None,
) -> list[tuple[type[BaseException], ErrorSpec]]:
    """Validate the caller's mapping and turn every value into an `ErrorSpec`.

    Entries come back most derived first, and a bad key or status raises here, at app build
    time, rather than as a 500 at request time.
    """
    if not exception_map:
        return []

    entries: list[tuple[type[BaseException], ErrorSpec]] = []
    raw_items: Iterable[tuple[Any, Any]] = exception_map.items()
    for exc_type, value in raw_items:
        if not isinstance(exc_type, type) or not issubclass(exc_type, BaseException):
            msg = f"exception_map keys must be exception classes, got {exc_type!r}."
            raise TypeError(msg)
        spec = ErrorSpec(value) if isinstance(value, int) else value
        if not isinstance(spec, ErrorSpec):
            msg = f"exception_map values must be an int status or an ErrorSpec, got {value!r} for {exc_type.__name__}."
            raise TypeError(msg)
        if not 100 <= spec.status <= 599:
            msg = f"exception_map status for {exc_type.__name__} must be a valid HTTP status, got {spec.status}."
            raise ValueError(msg)
        entries.append((exc_type, spec))

    entries.sort(key=lambda item: len(item[0].__mro__), reverse=True)
    return entries


def _install_exception_map(
    app: FastAPI,
    entries: Sequence[tuple[type[BaseException], ErrorSpec]],
    *,
    error_codes: bool,
    renderer: ErrorRenderer | None = None,
) -> None:
    """Register one handler per caller-supplied exception type.

    Each handler renders through the same envelope renderer every other error uses.
    """
    render = renderer if renderer is not None else _render_default
    render_codes = _renders_codes(render, error_codes=error_codes)

    def _register(exc_type: type[BaseException], spec: ErrorSpec) -> None:
        """Install the handler rendering one exception type as its `ErrorSpec`."""
        status = spec.status
        is_server_fault = status >= 500
        message = (
            "Internal server error."
            if is_server_fault
            else (spec.message or _STATUS_MESSAGES.get(status) or DEFAULT_MESSAGE)
        )
        code: str | None = None
        if render_codes:
            code = spec.error_code or _status_error_code(status)
        headers = {"Retry-After": str(spec.retry_after)} if spec.retry_after is not None else None

        async def _handler(request: Request, exc: BaseException) -> JSONResponse:
            """Log the mapped exception and return its envelope."""
            log_extra = {
                "path": _route_path(request.scope),
                "method": request.method,
                "request_id": request_id(request),
                "exception_type": type(exc).__name__,
            }
            if is_server_fault:
                _log.exception("Mapped exception raised a server fault.", extra=log_extra)
            else:
                _log.warning("Mapped exception handled.", extra=log_extra)
            return JSONResponse(
                status_code=status,
                content=dict(
                    render(
                        ErrorContext(
                            status=status,
                            message=message,
                            request=request,
                            error_code=code,
                            exception=exc,
                        )
                    )
                ),
                headers=headers,
            )

        app.add_exception_handler(exc_type, _handler)  # type: ignore[arg-type]

    for exc_type, spec in entries:
        _register(exc_type, spec)


def install_dynamodb_handlers(
    app: FastAPI,
    *,
    error_codes: bool = False,
    error_envelope: ErrorEnvelope | None = None,
    exception_map: ExceptionMap | None = None,
) -> None:
    """Install exception handlers for botocore `ClientError` raised by DynamoDB.

    Maps a failed condition to 409, throttling to 503 with `Retry-After`, a missing table to
    500, and a cancelled transaction by its reasons: a failed condition to 409, contention
    or throttling alone to 503 with `Retry-After`, and anything else to 500. `exception_map` covers the
    service's own types, and `error_envelope` chooses the body shape. Opt in, since it needs
    the `dynamodb` extra.
    """
    entries = _normalise_exception_map(exception_map)
    renderer = resolve_error_envelope(error_envelope)
    if renderer is _render_detailed:
        error_codes = True
    render_codes = _renders_codes(renderer, error_codes=error_codes)

    from botocore.exceptions import ClientError  # noqa: PLC0415

    from webbpulse.dynamodb import TransactionCanceled  # noqa: PLC0415

    def _code(status_code: int, override: str | None = None) -> str | None:
        """The `error_code` for a response, or `None` when codes are off."""
        if override is not None:
            return override if render_codes else None
        return _status_error_code(status_code) if render_codes else None

    def _body(status_code: int, message: str, request: Request, exc: BaseException) -> Any:
        """Render one DynamoDB failure through the configured envelope."""
        return dict(
            renderer(
                ErrorContext(
                    status=status_code,
                    message=message,
                    request=request,
                    error_code=_code(status_code),
                    exception=exc,
                )
            )
        )

    @app.exception_handler(ClientError)
    async def _dynamodb_client_error(request: Request, exc: ClientError) -> JSONResponse:
        """Render a botocore `ClientError` as the envelope, by its AWS error code."""
        error = exc.response.get("Error", {})
        aws_code = error.get("Code", "")
        log_extra = {
            "path": _route_path(request.scope),
            "method": request.method,
            "request_id": request_id(request),
            "aws_error_code": aws_code,
        }

        if aws_code == "ConditionalCheckFailedException":
            _log.warning("DynamoDB conditional check failed.", extra=log_extra)
            return JSONResponse(
                status_code=409,
                content=_body(409, "The resource was modified by another request. Try again.", request, exc),
            )

        if aws_code in _DYNAMODB_THROTTLE_CODES:
            _log.warning("DynamoDB throttled the request.", extra=log_extra)
            return JSONResponse(
                status_code=503,
                content=_body(503, "The service is busy. Try again shortly.", request, exc),
                headers={"Retry-After": str(DYNAMODB_RETRY_AFTER_SECONDS)},
            )

        if aws_code == "ResourceNotFoundException":
            _log.error("DynamoDB table or index is missing.", extra=log_extra)
            return JSONResponse(
                status_code=500,
                content=_body(500, "Internal server error.", request, exc),
            )

        if aws_code == "TransactionCanceledException":
            reasons = exc.response.get("CancellationReasons") or []
            codes = [str(reason.get("Code", "")) for reason in reasons]
            if "ConditionalCheckFailed" in codes:
                _log.warning(
                    "DynamoDB transaction cancelled by a failed condition.",
                    extra={**log_extra, "cancellation_reasons": codes},
                )
                return JSONResponse(
                    status_code=409,
                    content=_body(
                        409,
                        "The resource was modified by another request. Try again.",
                        request,
                        exc,
                    ),
                )
            if TransactionCanceled(reasons).retryable:
                _log.warning(
                    "DynamoDB transaction cancelled by contention.",
                    extra={**log_extra, "cancellation_reasons": codes},
                )
                return JSONResponse(
                    status_code=503,
                    content=_body(503, "The service is busy. Try again shortly.", request, exc),
                    headers={"Retry-After": str(DYNAMODB_RETRY_AFTER_SECONDS)},
                )
            _log.error(
                "DynamoDB transaction cancelled.",
                extra={**log_extra, "cancellation_reasons": codes},
            )
            return JSONResponse(
                status_code=500,
                content=_body(500, "Internal server error.", request, exc),
            )

        _log.exception("Unhandled DynamoDB client error.", extra=log_extra)
        return JSONResponse(
            status_code=500,
            content=_body(500, "Internal server error.", request, exc),
        )

    _install_exception_map(app, entries, error_codes=error_codes, renderer=renderer)


DYNAMODB_ERROR_MESSAGES: Final[Mapping[str, str]] = {
    "not_found": "The requested resource was not found.",
    "conflict": "The resource was modified by another request. Try again.",
    "internal": "Internal server error.",
    "unprocessed": "The service is busy. Try again shortly.",
}


@dataclass(frozen=True, slots=True)
class DynamoDBErrorHandlerOptions:
    """The wording `install_dynamodb_error_handlers` renders, for forwarding through a flag.

    Pass one in place of `True` to `register_error_handlers(dynamodb_errors=...)` or
    `create_app(dynamodb_error_handlers=...)`. Every field left `None` keeps the package
    default from `DYNAMODB_ERROR_MESSAGES`.
    """

    not_found_message: str | None = None
    conflict_message: str | None = None
    internal_error_message: str | None = None
    unprocessed_message: str | None = None


type DynamoDBErrors = bool | DynamoDBErrorHandlerOptions


def install_dynamodb_error_handlers(
    app: FastAPI,
    *,
    error_codes: bool = False,
    error_envelope: ErrorEnvelope | None = None,
    not_found_message: str | None = None,
    conflict_message: str | None = None,
    internal_error_message: str | None = None,
    unprocessed_message: str | None = None,
) -> None:
    """Install handlers for `webbpulse.dynamodb`'s own exception types.

    `ItemNotFound` renders as a 404, `ConditionFailed` as a 409, `UnprocessedItems` as a 503
    with `Retry-After`, and `TransactionCanceled` as a 409 when any cancellation reason is a
    failed condition, a 503 with `Retry-After` when it is `retryable` (contention such as
    `TransactionConflict`, or throttling), and a 500 otherwise. Opt in, and needs no extra: the types live in
    `webbpulse.dynamodb` and importing them pulls in no botocore. Pair it with
    `install_dynamodb_handlers` when raw `ClientError` can also escape.

    The four message arguments pin a consumer's own wording; each one left `None` keeps the
    package default.
    """
    from webbpulse.dynamodb import ConditionFailed, ItemNotFound, TransactionCanceled, UnprocessedItems  # noqa: PLC0415

    renderer = resolve_error_envelope(error_envelope)
    if renderer is _render_detailed:
        error_codes = True
    render_codes = _renders_codes(renderer, error_codes=error_codes)
    not_found = not_found_message or DYNAMODB_ERROR_MESSAGES["not_found"]
    conflict = conflict_message or DYNAMODB_ERROR_MESSAGES["conflict"]
    internal = internal_error_message or DYNAMODB_ERROR_MESSAGES["internal"]
    unprocessed = unprocessed_message or DYNAMODB_ERROR_MESSAGES["unprocessed"]

    def _body(status_code: int, message: str, request: Request, exc: BaseException) -> Any:
        """Render one repository failure through the configured envelope."""
        return dict(
            renderer(
                ErrorContext(
                    status=status_code,
                    message=message,
                    request=request,
                    error_code=_status_error_code(status_code) if render_codes else None,
                    exception=exc,
                )
            )
        )

    def _log_extra(request: Request, exc: BaseException) -> dict[str, Any]:
        """The log fields every branch records, none of which reach the response body."""
        return {
            "path": _route_path(request.scope),
            "method": request.method,
            "request_id": request_id(request),
            "exception_type": type(exc).__name__,
        }

    @app.exception_handler(ItemNotFound)
    async def _item_not_found(request: Request, exc: ItemNotFound) -> JSONResponse:
        """Render a missing item as a 404, leaving the table and key in the log."""
        _log.warning("DynamoDB item not found.", extra=_log_extra(request, exc))
        return JSONResponse(status_code=404, content=_body(404, not_found, request, exc))

    @app.exception_handler(ConditionFailed)
    async def _condition_failed(request: Request, exc: ConditionFailed) -> JSONResponse:
        """Render a rejected conditional write as a 409, leaving the condition in the log."""
        _log.warning("DynamoDB condition failed.", extra=_log_extra(request, exc))
        return JSONResponse(status_code=409, content=_body(409, conflict, request, exc))

    @app.exception_handler(UnprocessedItems)
    async def _unprocessed_items(request: Request, exc: UnprocessedItems) -> JSONResponse:
        """Render an exhausted batch as a 503 with `Retry-After`, the way throttling renders.

        A batch that still had keys or items outstanding after the retry cap is DynamoDB
        shedding load, which is transient and retryable. A 500 would tell the caller not to
        bother retrying and would page someone for capacity working as designed.
        """
        extra = {**_log_extra(request, exc), "unprocessed_count": exc.count, "attempts": exc.attempts}
        _log.warning("DynamoDB left a batch unprocessed.", extra=extra)
        return JSONResponse(
            status_code=503,
            content=_body(503, unprocessed, request, exc),
            headers={"Retry-After": str(DYNAMODB_RETRY_AFTER_SECONDS)},
        )

    @app.exception_handler(TransactionCanceled)
    async def _transaction_canceled(request: Request, exc: TransactionCanceled) -> JSONResponse:
        """Render a cancelled transaction by its reasons.

        A failed condition is a 409. Contention or throttling alone (`retryable`) is a 503
        with `Retry-After`, the way an exhausted batch renders, since the same request can
        succeed shortly. Anything else is a real fault and a 500.
        """
        codes = [str(reason.get("Code", "")) for reason in exc.reasons]
        extra = {**_log_extra(request, exc), "cancellation_reasons": codes}
        if exc.conditional_check_failed:
            _log.warning("DynamoDB transaction cancelled by a failed condition.", extra=extra)
            return JSONResponse(status_code=409, content=_body(409, conflict, request, exc))
        if exc.retryable:
            _log.warning("DynamoDB transaction cancelled by contention.", extra=extra)
            return JSONResponse(
                status_code=503,
                content=_body(503, unprocessed, request, exc),
                headers={"Retry-After": str(DYNAMODB_RETRY_AFTER_SECONDS)},
            )
        _log.error("DynamoDB transaction cancelled.", extra=extra, exc_info=True)
        return JSONResponse(status_code=500, content=_body(500, internal, request, exc))


DEFAULT_COMPRESS_MINIMUM_SIZE: Final = 1000
"""The smallest response body, in bytes, `create_app` compresses by default."""

COMPRESS_EXCLUDED_CONTENT_TYPES: Final = (*DEFAULT_EXCLUDED_CONTENT_TYPES, "text/html")
"""Media types `create_app` never compresses: Starlette's defaults, which hold
`text/event-stream`, plus `text/html`, since a cookie-authenticated page that reflects
request input beside a secret is what a BREACH attack reads."""

DEFAULT_COMPRESS_LEVEL: Final = 6
"""The gzip level `create_app` compresses at: most of level 9's saving for a fraction of its CPU."""


def create_app(
    domain_routers: Iterable[APIRouter] = (),
    *,
    title: str = "WebbPulse service",
    version: str = "0.0.0",
    service_name: str = "webbpulse",
    settings: BaseServiceSettings | None = None,
    cors_allow_origins: Sequence[str] | None = None,
    cors_allow_credentials: bool | None = None,
    cors_allow_headers: Sequence[str] | None = None,
    cors_extra_allow_headers: Sequence[str] = (),
    cors_extra_expose_headers: Sequence[str] = (),
    router_prefix: str = "",
    include_health: bool = True,
    readiness: Readiness | None = None,
    include_root: bool = False,
    instrument: bool = True,
    request_log: bool = True,
    error_codes: bool = False,
    validation_details: bool = False,
    error_envelope: ErrorEnvelope | None = None,
    dynamodb_handlers: bool = False,
    dynamodb_error_handlers: DynamoDBErrors = False,
    exception_map: ExceptionMap | None = None,
    compress: bool = True,
    compress_minimum_size: int = DEFAULT_COMPRESS_MINIMUM_SIZE,
    **fastapi_kwargs: Any,
) -> FastAPI:
    """Build one domain's FastAPI application.

    Adds CORS, the request id middleware, the request log, the structured error handlers
    and `GET /health`. Set `request_log=False` where the API Gateway access log is the only
    per-request record a service wants.

    Every application also gets `ExceptionGroupMiddleware` beneath `ServerErrorMiddleware`,
    always and with no flag, so a `BaseExceptionGroup` raised inside a `BaseHTTPMiddleware` task
    group renders as one of its leaves instead of killing the uvicorn worker and every other
    request sharing it. See `guard_exception_groups`.
    CORS origins come from `settings` or `cors_allow_origins`, and must be exact when
    credentials are allowed. `cors_allow_headers` replaces `DEFAULT_CORS_ALLOW_HEADERS`,
    which covers the request id and retry attempt headers the API clients send.
    `cors_extra_allow_headers` and `cors_extra_expose_headers` append to the allowed and the
    exposed sets rather than replacing them, which is what a product listing one more header
    than the default wants.

    `readiness` and `include_root` add `/ready` and `/` beside `/health`; see `health_router`.
    Both are ignored when `include_health` is `False`.

    `error_envelope` chooses the error body shape: the default, `"detailed"`, or a callable
    taking an `ErrorContext`. `dynamodb_error_handlers` maps this package's own
    `webbpulse.dynamodb` exception types, and `dynamodb_handlers` the raw botocore ones. Pass a
    `DynamoDBErrorHandlerOptions` in place of `True` to pin the wording those handlers render.

    `compress` gzips a response body of at least `compress_minimum_size` bytes when the
    request's `Accept-Encoding` allows gzip, and adds `Vary: Accept-Encoding`. API Gateway
    HTTP APIs and Lambda Function URLs never compress, so the application does. Server-sent
    events (`text/event-stream`), HTML pages and already compressed media types pass through
    unbuffered and uncompressed; see `COMPRESS_EXCLUDED_CONTENT_TYPES`. Pass
    `compress=False` where a proxy in front already compresses.
    """
    origins = (
        list(cors_allow_origins)
        if cors_allow_origins is not None
        else (list(settings.cors_allow_origins) if settings is not None else [])
    )
    allow_credentials = (
        cors_allow_credentials
        if cors_allow_credentials is not None
        else (settings.cors_allow_credentials if settings is not None else True)
    )
    if allow_credentials and "*" in origins:
        msg = "CORS cannot allow credentials with a wildcard origin. List the exact origins."
        raise ValueError(msg)

    allow_headers = _extended(
        cors_allow_headers if cors_allow_headers is not None else DEFAULT_CORS_ALLOW_HEADERS,
        cors_extra_allow_headers,
    )
    expose_headers = _extended(DEFAULT_CORS_EXPOSE_HEADERS, cors_extra_expose_headers)

    if resolve_error_envelope(error_envelope) is _render_detailed:
        fastapi_kwargs.setdefault("responses", error_envelope_responses())

    app = FastAPI(title=title, version=version, **fastapi_kwargs)

    if compress:
        app.add_middleware(
            GZipMiddleware,
            minimum_size=compress_minimum_size,
            compresslevel=DEFAULT_COMPRESS_LEVEL,
            exclude_content_types=COMPRESS_EXCLUDED_CONTENT_TYPES,
        )
    if request_log:
        app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(RequestIdMiddleware)
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=allow_credentials,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=allow_headers,
            expose_headers=expose_headers,
            max_age=86400,
        )

    register_error_handlers(
        app,
        error_codes=error_codes,
        validation_details=validation_details,
        error_envelope=error_envelope,
        dynamodb=dynamodb_handlers,
        dynamodb_errors=dynamodb_error_handlers,
        exception_map=exception_map,
    )

    if include_health:
        app.include_router(
            health_router(service=service_name, version=version, readiness=readiness, include_root=include_root)
        )
    for router in domain_routers:
        app.include_router(router, prefix=router_prefix)

    if instrument:
        from webbpulse.otel import instrument_fastapi  # noqa: PLC0415

        instrument_fastapi(app)

    guard_exception_groups(app)
    return app


def _extended(base: Sequence[str], extra: Sequence[str]) -> list[str]:
    """`base` followed by each header of `extra` it does not already name, case insensitively.

    Args:
        base: The headers to start from, in order.
        extra: The headers to append.

    Returns:
        The combined list.
    """
    combined = list(base)
    seen = {header.lower() for header in combined}
    for header in extra:
        if header.lower() not in seen:
            combined.append(header)
            seen.add(header.lower())
    return combined


def mount_all(
    apps: Mapping[str, FastAPI],
    *,
    title: str = "WebbPulse",
    version: str = "0.0.0",
    service_name: str = "webbpulse",
    **fastapi_kwargs: Any,
) -> FastAPI:
    """Mount several domain apps under one parent. The local and test composition root.

    Each mount path must be the prefix API Gateway routes to that domain's function. A
    mounted app keeps its own middleware and handlers; the parent adds its own `/health`.
    The parent's own FastAPI tracing is off unless `telemetry` is passed, since its span
    would carry the raw URL beside the mounted app's redacted one.
    """
    fastapi_kwargs.setdefault("telemetry", {"tracing": False})
    parent = FastAPI(title=title, version=version, **fastapi_kwargs)
    parent.include_router(health_router(service=service_name, version=version))
    register_error_handlers(parent)

    for path, sub_app in apps.items():
        if not path.startswith("/"):
            msg = f"Mount path must start with '/', got {path!r}."
            raise ValueError(msg)
        parent.mount(path.rstrip("/") or "/", sub_app)
    return parent


SIGNATURE_ALGORITHMS: Final[Mapping[str, str]] = {
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
}
"""The hash names `verify_hmac_signature` accepts, so a header cannot name an arbitrary one."""


class SignatureMismatch(ValueError):
    """A signed body did not verify under the shared secret.

    A `ValueError`, so a service that maps it renders a 401 and never says which of the
    header's shape, its algorithm or its digest was wrong. Telling a caller that much is a
    verification oracle.
    """


class InvalidCursor(ValueError):
    """An opaque cursor was missing, malformed, or not signed under the caller's key.

    One error for all three, for the same reason: a caller who can tell a tampered cursor
    from a stale one learns something about the signing key.
    """


def verify_hmac_signature(
    body: bytes,
    header_value: str | None,
    secret: str | bytes,
    *,
    algorithm: str = "sha256",
    prefix: str = "sha256=",
) -> bool:
    """Verify a signature header over `body`, in constant time, or raise `SignatureMismatch`.

    This is GitHub's `X-Hub-Signature-256` shape, `sha256=<hex>`, which the defaults match,
    and it is also the shape `webbpulse.events.webhooks` sends. Pass `prefix=""` for a scheme
    that sends a bare hex digest. The comparison runs through `hmac.compare_digest` on the
    digest bytes, so neither the length of the presented value nor how many leading
    characters matched leaks through the time it takes.

    Returns `True` on a match and never returns `False`: a caller that forgets to check a
    boolean is the failure mode this guards against, so a mismatch raises. For a webhook
    signed over a timestamp and the body together, verify
    `webbpulse.events.webhooks.signed_message(timestamp, body)` here rather than `body`, and
    check the timestamp with `within_replay_window` before doing any work.
    """
    digestmod = SIGNATURE_ALGORITHMS.get(algorithm.lower())
    if digestmod is None:
        msg = "Unsupported signature algorithm."
        raise SignatureMismatch(msg)
    if not header_value:
        msg = "The signature header is missing."
        raise SignatureMismatch(msg)

    presented = header_value.strip()
    if prefix:
        if not presented.startswith(prefix):
            msg = "The signature header is not in the expected form."
            raise SignatureMismatch(msg)
        presented = presented[len(prefix) :]

    key = secret.encode() if isinstance(secret, str) else secret
    expected = hmac.new(key, body, getattr(hashlib, digestmod)).digest()
    try:
        presented_bytes = bytes.fromhex(presented)
    except ValueError as exc:
        msg = "The signature is not hex."
        raise SignatureMismatch(msg) from exc

    if not hmac.compare_digest(expected, presented_bytes):
        msg = "The signature does not match."
        raise SignatureMismatch(msg)
    return True


_CURSOR_SIGNATURE_BYTES: Final = 16
_CURSOR_TAIL: Final = _CURSOR_SIGNATURE_BYTES + 1


def encode_cursor(state: Mapping[str, Any], key: str | bytes) -> str:
    """One opaque, tamper-evident cursor carrying `state` across the wire.

    The state is serialised compactly with sorted keys, so the same state always encodes to
    the same string, then signed with HMAC-SHA256 under `key` and packed as urlsafe base64
    with the padding stripped. The result is opaque and safe in a query string, and a client
    that edits it gets `InvalidCursor` from `decode_cursor` rather than a page of somebody
    else's rows.

    It is signed, not encrypted: a client can decode what is in it, so a cursor carries keys
    and positions, never anything the caller may not already see.
    """
    payload = json.dumps(dict(state), separators=(",", ":"), sort_keys=True).encode()
    signature = hmac.new(_cursor_key(key), payload, hashlib.sha256).digest()[:_CURSOR_SIGNATURE_BYTES]
    return _b64encode(payload + b"." + signature)


def decode_cursor(cursor: str, key: str | bytes) -> dict[str, Any]:
    """Read a cursor `encode_cursor` produced, or raise `InvalidCursor`.

    Every failure, a cursor that is not base64, not JSON, not an object, or not signed under
    `key`, raises the same error with the same message, so nothing about the key is learnable
    by feeding cursors in.
    """
    try:
        raw = _b64decode(cursor)
    except (ValueError, binascii.Error) as exc:
        msg = "The cursor is not valid."
        raise InvalidCursor(msg) from exc

    if len(raw) < _CURSOR_TAIL or raw[-_CURSOR_TAIL:-_CURSOR_SIGNATURE_BYTES] != b".":
        msg = "The cursor is not valid."
        raise InvalidCursor(msg)
    payload = raw[:-_CURSOR_TAIL]
    signature = raw[-_CURSOR_SIGNATURE_BYTES:]

    expected = hmac.new(_cursor_key(key), payload, hashlib.sha256).digest()[:_CURSOR_SIGNATURE_BYTES]
    if not hmac.compare_digest(expected, signature):
        msg = "The cursor is not valid."
        raise InvalidCursor(msg)

    try:
        state = json.loads(payload)
    except ValueError as exc:
        msg = "The cursor is not valid."
        raise InvalidCursor(msg) from exc
    if not isinstance(state, dict):
        msg = "The cursor is not valid."
        raise InvalidCursor(msg)
    return state


def _cursor_key(key: str | bytes) -> bytes:
    """The signing key as bytes, refusing an empty one rather than signing under nothing."""
    material = key.encode() if isinstance(key, str) else key
    if not material:
        msg = "A cursor signing key is required."
        raise ValueError(msg)
    return material


def _b64encode(raw: bytes) -> str:
    """Urlsafe base64 without padding, which is what keeps a cursor clean in a query string."""
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64decode(value: str) -> bytes:
    """Read unpadded urlsafe base64, restoring the padding the encoder stripped."""
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode())


class CursorPage[ItemT](BaseModel):
    """One page of results and the opaque cursor for the next, as a response body.

    Generic in the item type, so a route returns `CursorPage[PostOut]` and FastAPI documents
    the item schema rather than a bare object. `next_cursor` is `None` exactly when the
    result set is exhausted, and `has_more` is derived from it, so the two can never disagree.

    `from_page` bridges `webbpulse.dynamodb.Page` without this module importing that one:
    it takes the items and the `last_evaluated_key` as arguments, so `http` stays usable in a
    service with no `dynamodb` extra installed and the data layer keeps knowing nothing about
    the wire.

    The items render under `items`. An API whose list bodies each name their own plural key
    builds its model with `cursor_page` instead, which aliases that one field and changes
    nothing else.
    """

    model_config = ConfigDict(populate_by_name=True, serialize_by_alias=True)

    items: list[ItemT]
    next_cursor: str | None = None

    @property
    def has_more(self) -> bool:
        """Whether another page exists, which is exactly whether a cursor was issued."""
        return self.next_cursor is not None

    @classmethod
    def from_page(
        cls,
        items: Sequence[ItemT],
        last_evaluated_key: Mapping[str, Any] | None,
        key: str | bytes,
    ) -> CursorPage[ItemT]:
        """Build a page from a data-layer result and its raw cursor.

        `last_evaluated_key` is `Page.last_evaluated_key` straight from the repository. It is
        signed into an opaque cursor here, so the key shape never reaches a client and a
        client cannot hand one back that it made up.
        """
        return cls(
            items=list(items),
            next_cursor=encode_cursor(dict(last_evaluated_key), key) if last_evaluated_key else None,
        )


_CURSOR_PAGE_MODELS: dict[tuple[type, str, str], type[CursorPage[Any]]] = {}
"""Every model `cursor_page` has built, so the same request returns the same class.

FastAPI names an OpenAPI schema after the model class, and two distinct classes with one
name are emitted as `IssuesPage` and `IssuesPage1`, which a generated client then exposes as
two unrelated types for one response body.
"""


def cursor_page[ItemT](
    item_type: type[ItemT],
    items_key: str,
    *,
    model_name: str | None = None,
) -> type[CursorPage[ItemT]]:
    """A `CursorPage` whose items render under `items_key` rather than under `items`.

    For an API whose list bodies each name what they hold, `{"issues": [...]}` rather than
    `{"items": [...]}`, which is a house style a product otherwise keeps by hand-rolling the
    envelope and losing `from_page`, `has_more` and the cursor along with it:

    ```python
    IssuesPage = cursor_page(IssueOut, "issues")


    @router.get("")
    async def list_issues(cursor: str | None = None) -> IssuesPage:
        start = decode_cursor(cursor, settings.cursor_key) if cursor else None
        page = repositories().issues.query(workspace_id, start_key=start)
        return IssuesPage.from_page(
            [IssueOut.model_validate(item) for item in page.items],
            page.last_evaluated_key,
            settings.cursor_key,
        )
    ```

    The result is a real subclass of `CursorPage[ItemT]`, so `from_page`, `has_more` and
    `next_cursor` are the ones documented above and nothing is reimplemented. Only the wire
    name moves: the field is still `items` in Python, so `page.items` reads the same whichever
    model a route returns, and a helper written against `CursorPage` keeps working.

    This is an alias rather than a renamed field, which is what keeps `items` working for
    every existing caller. `populate_by_name` is on, so the model is constructible by either
    name, and `serialize_by_alias` makes a response render under the plural key without a
    route remembering `by_alias=True`. FastAPI reads the alias for the OpenAPI document too,
    so the schema shows `issues` and the generated client matches what the route actually
    sends.

    Models are cached per `(item_type, items_key, model_name)`, so a module-level
    `IssuesPage = cursor_page(IssueOut, "issues")` and the same call inside a route return
    one class. That matters for FastAPI: two structurally identical models with one name
    collide in the OpenAPI document and are emitted as `IssuesPage` and `IssuesPage1`.

    Args:
        item_type: The item model, which is what `CursorPage[ItemT]` is parameterised with.
        items_key: The wire name for the items, such as `"issues"` or `"comments"`.
        model_name: The generated class's name, and so its OpenAPI schema name. Defaults to
            the item type's name plus `Page`, `IssueOutPage`, which stays unique across two
            pages of different types sharing a plural key.

    Raises:
        ValueError: When `items_key` is empty or is `next_cursor`, which would collide with
            the cursor field and render one of the two unreachable.
    """
    key = items_key.strip()
    if not key:
        msg = "cursor_page needs an items key; an empty one would render no field name."
        raise ValueError(msg)
    if key == "next_cursor":
        msg = "cursor_page cannot render items under 'next_cursor'; it is already the cursor field."
        raise ValueError(msg)

    name = model_name if model_name is not None else f"{item_type.__name__}Page"
    cache_key = (item_type, key, name)
    cached = _CURSOR_PAGE_MODELS.get(cache_key)
    if cached is not None:
        return cached

    model = create_model(
        name,
        __base__=CursorPage[item_type],  # type: ignore[valid-type]
        items=(list[item_type], Field(alias=key)),  # type: ignore[valid-type]
    )
    _CURSOR_PAGE_MODELS[cache_key] = model
    return model


def weak_etag(payload: Any = None, *, version: str | int | None = None) -> str:
    """A weak ETag, `W/"<32 lowercase hex>"`, for a payload or a caller-supplied version.

    With `version` the tag is derived from it alone, so a route can answer 304 without
    loading anything. Otherwise it is the SHA-256 of the payload's JSON form with sorted keys
    and compact separators, after `jsonable_encoder`, so a Pydantic model and the dict it
    dumps to share a tag.
    """
    if version is not None:
        material = f"version:{version}".encode()
    else:
        material = json.dumps(
            jsonable_encoder(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    return f'W/"{hashlib.sha256(material).hexdigest()[:32]}"'


def _opaque_tag(tag: str) -> str:
    """One entity tag with any `W/` prefix removed, for weak comparison."""
    stripped = tag.strip()
    return stripped[2:] if stripped[:2] in {"W/", "w/"} else stripped


def etag_matches(if_none_match: str | None, etag: str) -> bool:
    """Whether an `If-None-Match` value matches `etag` under weak comparison.

    The header may list several tags separated by commas, weak or strong, or be `*`. An
    absent or blank header never matches.
    """
    if not if_none_match or not if_none_match.strip():
        return False
    if if_none_match.strip() == "*":
        return True
    wanted = _opaque_tag(etag)
    return any(_opaque_tag(candidate) == wanted for candidate in if_none_match.split(",") if candidate.strip())


def _conditional_headers(etag: str, headers: Mapping[str, str] | None) -> dict[str, str]:
    """The caller's headers plus the ETag and the conditional `Cache-Control`."""
    merged = dict(headers or {})
    merged["ETag"] = etag
    merged["Cache-Control"] = CONDITIONAL_CACHE_CONTROL
    return merged


def not_modified_response(
    request: Request,
    etag: str,
    *,
    headers: Mapping[str, str] | None = None,
) -> Response | None:
    """A 304 with an empty body when a GET or HEAD already holds `etag`, else `None`.

    For a route that knows its version before loading the payload: return this response
    when it is not `None`, and build the 200 with `conditional_response` otherwise.
    """
    if request.method.upper() not in _CONDITIONAL_METHODS:
        return None
    if not etag_matches(request.headers.get("if-none-match"), etag):
        return None
    return Response(status_code=304, headers=_conditional_headers(etag, headers))


def conditional_response(
    request: Request,
    payload: Any = None,
    *,
    version: str | int | None = None,
    etag: str | None = None,
    status_code: int = 200,
    headers: Mapping[str, str] | None = None,
) -> Response:
    """Answer a polled GET with the payload and its weak ETag, or a 304 with an empty body.

    The tag is `etag` when given, else `weak_etag(payload, version=version)`. Every answer
    carries `ETag` and `Cache-Control: private, no-cache`. Only GET and HEAD are answered
    with 304; any other method gets the full response.
    """
    tag = etag if etag is not None else weak_etag(payload, version=version)
    unchanged = not_modified_response(request, tag, headers=headers)
    if unchanged is not None:
        return unchanged
    return JSONResponse(
        content=jsonable_encoder(payload),
        status_code=status_code,
        headers=_conditional_headers(tag, headers),
    )


from webbpulse.http.webhook_signature import (  # noqa: E402
    GITHUB_DELIVERY_HEADER,
    GITHUB_MAX_PAYLOAD_BYTES,
    GITHUB_SIGNATURE_HEADER,
    WEBHOOK_REFUSED_ERROR_CODE,
    GitHubSignatureMiddleware,
)
