"""Tests for `GitHubSignatureMiddleware`.

Signatures are built the way GitHub builds `X-Hub-Signature-256`. The app behind the gate
echoes what it received, so a passing request proves the body was replayed intact, and a
refused one proves the app never ran.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from starlette.types import Message, Receive, Scope, Send

from webbpulse.http import (
    GITHUB_MAX_PAYLOAD_BYTES,
    WEBHOOK_REFUSED_ERROR_CODE,
    GitHubSignatureMiddleware,
)

SECRET = "webhook-secret"

PATH = "/api/v1/github/webhooks"

BODY = b'{"action":"opened","number":7}'


def _sign(body: bytes, secret: str = SECRET) -> str:
    """The `X-Hub-Signature-256` value GitHub sends for `body`.

    Args:
        body: The delivery body.
        secret: The webhook secret.

    Returns:
        The signature header value.
    """
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


async def _echo(request: Request) -> JSONResponse:
    """Answer with the body the route received.

    Args:
        request: The incoming request.

    Returns:
        The body, its length, and the path, as JSON.
    """
    body = await request.body()
    return JSONResponse({"body": body.decode(), "length": len(body), "path": request.url.path})


def _client(
    secret: Callable[[], str | None] = lambda: SECRET,
    *,
    max_body_bytes: int = GITHUB_MAX_PAYLOAD_BYTES,
) -> TestClient:
    """A client for an echo app behind the gate.

    Args:
        secret: The secret provider the gate uses.
        max_body_bytes: The gate's body cap.

    Returns:
        A test client for the wrapped app.
    """
    app = Starlette(
        routes=[
            Route(PATH, _echo, methods=["POST"]),
            Route("/other", _echo, methods=["POST"]),
        ]
    )
    gated = GitHubSignatureMiddleware(app, path=PATH, secret=secret, max_body_bytes=max_body_bytes)
    return TestClient(gated)


def test_a_valid_signature_reaches_the_route_with_the_body_intact() -> None:
    """A signed delivery is replayed to the route byte for byte."""
    response = _client().post(PATH, content=BODY, headers={"X-Hub-Signature-256": _sign(BODY)})
    assert response.status_code == 200
    assert response.json() == {"body": BODY.decode(), "length": len(BODY), "path": PATH}


def test_a_trailing_slash_is_still_guarded() -> None:
    """The guarded path cannot be sidestepped with a trailing slash."""
    response = _client().post(PATH + "/", content=BODY)
    assert response.status_code == 401


@pytest.mark.parametrize(
    "signature",
    [
        _sign(BODY, "another-secret"),
        _sign(b"a different body"),
        "sha256=not-hex",
        "sha1=" + hmac.new(SECRET.encode(), BODY, hashlib.sha1).hexdigest(),
        None,
    ],
)
def test_a_bad_or_missing_signature_is_refused_with_401(signature: str | None) -> None:
    """Any signature that does not verify is a 401 that never reaches the route."""
    headers = {"X-Hub-Signature-256": signature} if signature is not None else {}
    response = _client().post(PATH, content=BODY, headers=headers)
    assert response.status_code == 401
    assert response.json() == {
        "success": False,
        "status": 401,
        "message": "The signature does not match.",
        "request_id": "-",
        "error_code": WEBHOOK_REFUSED_ERROR_CODE,
    }


@pytest.mark.parametrize("configured", [None, ""])
def test_no_configured_secret_refuses_every_delivery_with_503(configured: str | None) -> None:
    """Without a secret the gate refuses even a delivery signed under an empty key."""
    response = _client(lambda: configured).post(PATH, content=BODY, headers={"X-Hub-Signature-256": _sign(BODY, "")})
    assert response.status_code == 503
    assert response.json()["error_code"] == WEBHOOK_REFUSED_ERROR_CODE


def test_other_paths_pass_through_unsigned() -> None:
    """A path the gate does not guard never needs a signature or a secret."""
    response = _client(lambda: None).post("/other", content=BODY)
    assert response.status_code == 200
    assert response.json()["body"] == BODY.decode()


def test_a_body_over_the_declared_cap_is_refused_with_413() -> None:
    """A declared length over the cap is refused, even with a valid signature."""
    body = b"x" * 101
    response = _client(max_body_bytes=100).post(PATH, content=body, headers={"X-Hub-Signature-256": _sign(body)})
    assert response.status_code == 413


def test_a_body_at_the_cap_is_accepted() -> None:
    """The cap is inclusive, so a body exactly at it still reaches the route."""
    body = b"x" * 100
    response = _client(max_body_bytes=100).post(PATH, content=body, headers={"X-Hub-Signature-256": _sign(body)})
    assert response.status_code == 200
    assert response.json()["length"] == 100


def test_the_default_cap_accepts_githubs_largest_payload() -> None:
    """The default cap is GitHub's 25 MB ceiling, so no real delivery is refused."""
    assert GITHUB_MAX_PAYLOAD_BYTES == 25 * 1024 * 1024


class _Recorder:
    """A raw ASGI harness that feeds chunks in and records what was sent back."""

    def __init__(self, chunks: list[bytes], *, disconnect: bool = False) -> None:
        """Prepare to feed `chunks`, optionally ending in a disconnect.

        Args:
            chunks: The body chunks to hand over, in order.
            disconnect: Whether to send `http.disconnect` instead of the last chunk.
        """
        self.messages: list[Message] = [
            {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
            for index, chunk in enumerate(chunks)
        ]
        if disconnect:
            self.messages[-1] = {"type": "http.disconnect"}
        self.received = 0
        self.sent: list[Message] = []

    async def receive(self) -> Message:
        """Hand over the next message, then a disconnect forever.

        Returns:
            The next ASGI receive message.
        """
        if self.received < len(self.messages):
            message = self.messages[self.received]
            self.received += 1
            return message
        return {"type": "http.disconnect"}

    async def send(self, message: Message) -> None:
        """Record one sent message.

        Args:
            message: The ASGI send message.
        """
        self.sent.append(message)

    def status(self) -> int | None:
        """The response status sent, if any.

        Returns:
            The status of the `http.response.start` message, or `None`.
        """
        for message in self.sent:
            if message["type"] == "http.response.start":
                status = message["status"]
                assert isinstance(status, int)
                return status
        return None


def _scope(body: bytes, *, content_length: bool = False, path: str = PATH) -> Scope:
    """An HTTP scope for a signed POST of `body`.

    Args:
        body: The body to sign.
        content_length: Whether to declare the body's length.
        path: The request path.

    Returns:
        The ASGI scope.
    """
    headers = [(b"x-hub-signature-256", _sign(body).encode())]
    if content_length:
        headers.append((b"content-length", str(len(body)).encode()))
    return {"type": "http", "method": "POST", "path": path, "headers": headers}


class _Downstream:
    """An app that reads every body chunk, recording whether it ran."""

    def __init__(self) -> None:
        """Start with nothing read."""
        self.body: bytes | None = None
        self.after: Message | None = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Read the whole body, then the next message, and answer 204.

        Args:
            scope: The ASGI connection scope.
            receive: The receive channel.
            send: The send channel.
        """
        chunks: list[bytes] = []
        while True:
            message = await receive()
            chunks.append(bytes(message.get("body", b"")))
            if not message.get("more_body", False):
                break
        self.body = b"".join(chunks)
        self.after = await receive()
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})


@pytest.mark.anyio
async def test_a_chunked_body_is_verified_whole_and_replayed_once() -> None:
    """A body streamed in chunks is verified as one and handed over once, then receive defers."""
    chunks = [b'{"action":', b'"opened",', b'"number":7}']
    body = b"".join(chunks)
    downstream = _Downstream()
    recorder = _Recorder(chunks)
    gate = GitHubSignatureMiddleware(downstream, path=PATH, secret=lambda: SECRET)
    await gate(_scope(body), recorder.receive, recorder.send)
    assert recorder.status() == 204
    assert downstream.body == body
    assert downstream.after == {"type": "http.disconnect"}


@pytest.mark.anyio
async def test_a_streamed_body_over_the_cap_is_refused_without_reading_further() -> None:
    """With no declared length the gate stops reading at the chunk that crosses the cap."""
    chunks = [b"x" * 60, b"x" * 60, b"x" * 60]
    downstream = _Downstream()
    recorder = _Recorder(chunks)
    gate = GitHubSignatureMiddleware(downstream, path=PATH, secret=lambda: SECRET, max_body_bytes=100)
    await gate(_scope(b"".join(chunks)), recorder.receive, recorder.send)
    assert recorder.status() == 413
    assert recorder.received == 2
    assert downstream.body is None


@pytest.mark.anyio
async def test_a_declared_length_over_the_cap_is_refused_before_reading() -> None:
    """A declared length over the cap is refused without reading a byte or asking for the secret."""
    body = b"x" * 200
    downstream = _Downstream()
    recorder = _Recorder([body])
    asked: list[bool] = []

    def secret() -> str:
        """Record that the secret was asked for.

        Returns:
            The webhook secret.
        """
        asked.append(True)
        return SECRET

    gate = GitHubSignatureMiddleware(downstream, path=PATH, secret=secret, max_body_bytes=100)
    await gate(_scope(body, content_length=True), recorder.receive, recorder.send)
    assert recorder.status() == 413
    assert recorder.received == 0
    assert asked == []


@pytest.mark.anyio
async def test_a_disconnect_mid_body_ends_quietly() -> None:
    """A client that goes away mid body gets no response and the app never runs."""
    downstream = _Downstream()
    recorder = _Recorder([b"x", b"y"], disconnect=True)
    gate = GitHubSignatureMiddleware(downstream, path=PATH, secret=lambda: SECRET)
    await gate(_scope(b"xy"), recorder.receive, recorder.send)
    assert recorder.sent == []
    assert downstream.body is None


@pytest.mark.anyio
async def test_a_non_http_scope_passes_through() -> None:
    """A lifespan or websocket scope is handed straight to the app."""
    seen: list[str] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        """Record the scope type.

        Args:
            scope: The ASGI connection scope.
            receive: The receive channel.
            send: The send channel.
        """
        seen.append(str(scope["type"]))

    recorder = _Recorder([b""])
    gate = GitHubSignatureMiddleware(app, path=PATH, secret=lambda: None)
    await gate({"type": "lifespan"}, recorder.receive, recorder.send)
    assert seen == ["lifespan"]


@pytest.mark.parametrize(
    ("path", "max_body_bytes"),
    [("api/v1/github/webhooks", 100), (PATH, 0), (PATH, -1)],
)
def test_construction_refuses_a_relative_path_or_a_non_positive_cap(path: str, max_body_bytes: int) -> None:
    """A guarded path must be absolute and the cap must be positive."""
    with pytest.raises(ValueError):
        GitHubSignatureMiddleware(_Downstream(), path=path, secret=lambda: SECRET, max_body_bytes=max_body_bytes)


def test_refusals_are_json_with_a_matching_content_length() -> None:
    """A refusal is a well-formed JSON response."""
    response = _client().post(PATH, content=BODY)
    assert response.headers["content-type"] == "application/json"
    assert int(response.headers["content-length"]) == len(response.content)
    assert json.loads(response.content)["status"] == 401
