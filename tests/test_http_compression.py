"""Tests for the gzip response compression `create_app` installs by default."""

from __future__ import annotations

import gzip
import json
import logging
from collections.abc import AsyncIterator

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.testclient import TestClient

from webbpulse.http import DEFAULT_COMPRESS_MINIMUM_SIZE, create_app

LARGE_ITEM_COUNT = 200
"""Enough items that the JSON list body is well past the compression threshold."""


def _router() -> APIRouter:
    """A router with a large JSON route, a small one, an SSE stream and a failing route.

    Returns:
        The router the tests mount on `create_app`.
    """
    router = APIRouter()

    @router.get("/items")
    def items() -> list[dict[str, str]]:
        """A list page large enough to compress."""
        return [{"id": str(index), "title": f"Issue number {index}"} for index in range(LARGE_ITEM_COUNT)]

    @router.get("/small")
    def small() -> dict[str, str]:
        """A body under the threshold."""
        return {"ok": "yes"}

    @router.get("/events")
    def events() -> StreamingResponse:
        """A server-sent event stream with a body past the threshold."""

        async def stream() -> AsyncIterator[bytes]:
            """Yield events whose total size exceeds the compression threshold."""
            for index in range(LARGE_ITEM_COUNT):
                yield f"data: event {index}\n\n".encode()

        return StreamingResponse(stream(), media_type="text/event-stream")

    @router.get("/page", response_class=HTMLResponse)
    def page() -> str:
        """An HTML page past the threshold."""
        rows = "".join(f"<li>Issue number {index}</li>" for index in range(LARGE_ITEM_COUNT))
        return f"<html><body><ul>{rows}</ul></body></html>"

    @router.get("/boom")
    def boom() -> None:
        """Fail with an exception no handler is registered for."""
        msg = "unhandled"
        raise RuntimeError(msg)

    return router


def _client(app: FastAPI) -> TestClient:
    """A client that reports server errors as responses rather than raising them.

    Args:
        app: The application under test.

    Returns:
        The test client.
    """
    return TestClient(app, raise_server_exceptions=False)


def test_a_large_json_body_is_gzipped_when_the_client_accepts_gzip() -> None:
    """A list page comes back gzipped, smaller, and marked to vary on the encoding."""
    client = _client(create_app([_router()], instrument=False))

    response = client.get("/items", headers={"Accept-Encoding": "gzip"})

    assert response.status_code == 200
    assert response.headers["content-encoding"] == "gzip"
    assert "Accept-Encoding" in response.headers["vary"]
    assert len(response.json()) == LARGE_ITEM_COUNT
    assert int(response.headers["content-length"]) < len(response.content) // 4


def test_the_compressed_bytes_decode_to_the_json_body() -> None:
    """The raw wire bytes are a gzip stream of the same JSON the route returned."""
    client = _client(create_app([_router()], instrument=False))

    with client.stream("GET", "/items", headers={"Accept-Encoding": "gzip"}) as response:
        raw = b"".join(response.iter_raw())

    assert json.loads(gzip.decompress(raw))[0] == {"id": "0", "title": "Issue number 0"}


def test_a_client_that_does_not_accept_gzip_gets_identity() -> None:
    """Without gzip in `Accept-Encoding` the body is sent as is."""
    client = _client(create_app([_router()], instrument=False))

    response = client.get("/items", headers={"Accept-Encoding": "identity"})

    assert response.status_code == 200
    assert "content-encoding" not in response.headers
    assert len(response.json()) == LARGE_ITEM_COUNT


def test_a_body_under_the_threshold_is_not_compressed() -> None:
    """A body smaller than the minimum size is sent as is even when gzip is accepted."""
    client = _client(create_app([_router()], instrument=False))

    response = client.get("/small", headers={"Accept-Encoding": "gzip"})

    assert len(response.content) < DEFAULT_COMPRESS_MINIMUM_SIZE
    assert "content-encoding" not in response.headers


def test_server_sent_events_are_neither_compressed_nor_buffered() -> None:
    """An event stream passes through as plain chunks, so each event reaches the client."""
    client = _client(create_app([_router()], instrument=False))

    with client.stream("GET", "/events", headers={"Accept-Encoding": "gzip"}) as response:
        chunks = list(response.iter_raw())

    assert "content-encoding" not in response.headers
    assert len(chunks) == LARGE_ITEM_COUNT
    assert chunks[0] == b"data: event 0\n\n"
    assert chunks[-1] == f"data: event {LARGE_ITEM_COUNT - 1}\n\n".encode()


def test_an_html_page_is_not_compressed_while_json_is() -> None:
    """HTML past the threshold goes out as is, so a reflected page cannot leak a secret by size."""
    client = _client(create_app([_router()], instrument=False))

    page = client.get("/page", headers={"Accept-Encoding": "gzip"})
    items = client.get("/items", headers={"Accept-Encoding": "gzip"})

    assert len(page.content) > DEFAULT_COMPRESS_MINIMUM_SIZE
    assert page.headers["content-type"].startswith("text/html")
    assert "content-encoding" not in page.headers
    assert items.headers["content-encoding"] == "gzip"


def test_compress_false_opts_out() -> None:
    """`compress=False` sends the large body uncompressed."""
    client = _client(create_app([_router()], instrument=False, compress=False))

    response = client.get("/items", headers={"Accept-Encoding": "gzip"})

    assert "content-encoding" not in response.headers


def test_compress_minimum_size_moves_the_threshold() -> None:
    """A lower threshold compresses a body the default would leave alone."""
    client = _client(create_app([_router()], instrument=False, compress_minimum_size=1))

    response = client.get("/small", headers={"Accept-Encoding": "gzip"})

    assert response.headers["content-encoding"] == "gzip"
    assert response.json() == {"ok": "yes"}


def test_the_request_log_records_the_status_and_path_of_a_compressed_response(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Request logging sits outside compression and still logs the status and route path."""
    client = _client(create_app([_router()], instrument=False))

    with caplog.at_level(logging.INFO, logger="webbpulse.http"):
        response = client.get("/items", headers={"Accept-Encoding": "gzip"})

    assert response.headers["content-encoding"] == "gzip"
    records = [record for record in caplog.records if record.getMessage() == "request"]
    assert [(record.__dict__["http_path"], record.__dict__["http_status"]) for record in records] == [("/items", 200)]


@pytest.mark.parametrize("compress", [True, False])
def test_an_unhandled_error_renders_the_same_with_or_without_compression(*, compress: bool) -> None:
    """Compression does not change how the error handlers render an unhandled exception."""
    client = _client(create_app([_router()], instrument=False, compress=compress))

    response = client.get("/boom", headers={"Accept-Encoding": "gzip"})

    assert response.status_code == 500
    assert response.headers["content-type"].startswith("application/json")
    assert "content-encoding" not in response.headers
