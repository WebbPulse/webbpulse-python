"""The signature gate in front of a GitHub webhook route.

A webhook route has no authorizer, since GitHub cannot present one. What stands in for it
is `GitHubSignatureMiddleware`, wrapped around the application that serves the route. On
the one path it guards it buffers the raw body, checks `X-Hub-Signature-256` with
`verify_hmac_signature`, and only then replays the body to the application, so routing,
parsing and the handler never see an unsigned delivery. Every other path passes through
untouched.

The body is capped before it is read: a declared `Content-Length` over the cap is refused
without reading a byte, and a streamed body is refused the moment it crosses the cap, so an
unauthenticated caller cannot make the service buffer an arbitrarily large body. The
default cap is GitHub's own 25 MB payload ceiling, so no real delivery is refused.

With no secret configured every delivery is refused with a 503, since the service cannot
tell a genuine delivery from a forged one. A bad, missing or malformed signature is a 401
that never says which of those it was.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Final

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from webbpulse.http import SignatureMismatch, verify_hmac_signature

__all__ = [
    "GITHUB_DELIVERY_HEADER",
    "GITHUB_MAX_PAYLOAD_BYTES",
    "GITHUB_SIGNATURE_HEADER",
    "WEBHOOK_REFUSED_ERROR_CODE",
    "GitHubSignatureMiddleware",
]

_log = logging.getLogger(__name__)

GITHUB_SIGNATURE_HEADER: Final = "x-hub-signature-256"
"""The header GitHub signs each delivery's body under, as `sha256=<hex>`."""

GITHUB_DELIVERY_HEADER: Final = "x-github-delivery"
"""The header carrying a delivery's id, logged on a refusal so it can be found in GitHub."""

GITHUB_MAX_PAYLOAD_BYTES: Final = 25 * 1024 * 1024
"""GitHub's own payload ceiling, and the default body cap, so no real delivery is refused."""

WEBHOOK_REFUSED_ERROR_CODE: Final = "GITHUB_WEBHOOK_REFUSED"
"""The `error_code` every refusal's envelope carries."""

_DELIVERY_LOG_LENGTH: Final = 64


class GitHubSignatureMiddleware:
    """Refuse every request to one path whose body the webhook secret did not sign.

    A pure ASGI middleware. A request to `path`, ignoring a trailing slash, is answered
    413 when its body is over `max_body_bytes`, 503 when `secret()` returns no secret, and
    401 when `X-Hub-Signature-256` does not verify. A verified body is replayed to the
    wrapped application exactly as it arrived. Any other path, and any scope that is not
    HTTP, passes through untouched.

    `secret` is called once per guarded request, on the event loop, so it should return a
    cached value rather than fetch one.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        path: str,
        secret: Callable[[], str | None],
        max_body_bytes: int = GITHUB_MAX_PAYLOAD_BYTES,
    ) -> None:
        """Wrap `app`, guarding `path` with the secret `secret` provides.

        Args:
            app: The application the verified deliveries go on to.
            path: The one path to guard, such as `/api/v1/github/webhooks`.
            secret: Returns the webhook secret, or `None` or an empty string while none
                is configured.
            max_body_bytes: The largest body accepted, in bytes.

        Raises:
            ValueError: If `path` does not start with `/` or `max_body_bytes` is not
                positive.
        """
        if not path.startswith("/"):
            msg = f"The guarded path must start with '/', got {path!r}."
            raise ValueError(msg)
        if max_body_bytes <= 0:
            msg = "max_body_bytes must be positive."
            raise ValueError(msg)
        self.app = app
        self.path = path.rstrip("/") or "/"
        self.secret = secret
        self.max_body_bytes = max_body_bytes

    def _guarded(self, scope: Scope) -> bool:
        """Whether this request is one the gate must check.

        Args:
            scope: The ASGI connection scope.

        Returns:
            True for an HTTP request to the guarded path.
        """
        if scope["type"] != "http":
            return False
        path = str(scope.get("path", ""))
        return (path.rstrip("/") or "/") == self.path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Verify a guarded request's body, then replay it to the app or refuse it.

        Args:
            scope: The ASGI connection scope.
            receive: The server's receive channel.
            send: The server's send channel.
        """
        if not self._guarded(scope):
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        if _declared_length(headers) > self.max_body_bytes:
            await _refuse(send, 413, "The delivery is too large.")
            return

        secret = self.secret()
        if not secret:
            _log.warning(
                "Refused a webhook delivery because no secret is configured.",
                extra={"event": "github.webhook.unconfigured", "delivery": _delivery(headers)},
            )
            await _refuse(send, 503, "Webhook deliveries are not being accepted.")
            return

        chunks: list[bytes] = []
        size = 0
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = bytes(message.get("body", b""))
            size += len(chunk)
            if size > self.max_body_bytes:
                await _refuse(send, 413, "The delivery is too large.")
                return
            chunks.append(chunk)
            more = bool(message.get("more_body", False))
        body = b"".join(chunks)

        try:
            verify_hmac_signature(body, headers.get(GITHUB_SIGNATURE_HEADER), secret)
        except SignatureMismatch:
            _log.warning(
                "Refused a webhook delivery with a bad signature.",
                extra={"event": "github.webhook.refused", "delivery": _delivery(headers)},
            )
            await _refuse(send, 401, "The signature does not match.")
            return

        await self.app(scope, _replay(body, receive), send)


def _replay(body: bytes, receive: Receive) -> Receive:
    """A receive channel that hands over `body` once, then defers to the server's.

    Args:
        body: The buffered request body.
        receive: The server's receive channel, used after the body is handed over.

    Returns:
        The receive channel to give the wrapped application.
    """
    replayed = False

    async def replay() -> Message:
        """Hand the buffered body over once, then pass through to the real receive.

        Returns:
            The next ASGI receive message.
        """
        nonlocal replayed
        if not replayed:
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


def _declared_length(headers: Headers) -> int:
    """The body length the request declares, or zero when it declares none or nonsense.

    Args:
        headers: The request headers.

    Returns:
        The declared `Content-Length`, or zero.
    """
    value = headers.get("content-length", "")
    return int(value) if value.isdigit() else 0


def _delivery(headers: Headers) -> str:
    """The delivery id GitHub sent, truncated so a caller cannot flood the log line.

    Args:
        headers: The request headers.

    Returns:
        The `X-GitHub-Delivery` value, or an empty string.
    """
    return headers.get(GITHUB_DELIVERY_HEADER, "")[:_DELIVERY_LOG_LENGTH]


async def _refuse(send: Send, status: int, message: str) -> None:
    """Answer with the standard error envelope, without touching the app.

    Args:
        send: The server's send channel.
        status: The HTTP status to answer with.
        message: The envelope's human-readable message.
    """
    payload = json.dumps(
        {
            "success": False,
            "status": status,
            "message": message,
            "request_id": "-",
            "error_code": WEBHOOK_REFUSED_ERROR_CODE,
        }
    ).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode("latin-1")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})
