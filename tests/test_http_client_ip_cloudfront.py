"""`client_ip` behind a CloudFront `/api/*` behavior that adds a verified origin header."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from starlette.requests import Request

from webbpulse.http import (
    MANGUM_EVENT_SCOPE_KEY,
    ORIGIN_VERIFY_SECRET,
    client_ip,
    reset_origin_verify_cache,
)

HEADER = "X-Origin-Verify"
SECRET = "s3cr3t-origin-value"
EDGE_IP = "130.176.1.10"
VIEWER_IP = "198.51.100.23"
FORGED_IP = "203.0.113.66"


@pytest.fixture(autouse=True)
def _origin_verify_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Configure the origin-verify setting and secret, and forget them around each test."""
    monkeypatch.setenv("ORIGIN_VERIFY_HEADER", HEADER)
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET, SECRET)
    monkeypatch.delenv("APP_SECRETS_ARN", raising=False)
    reset_origin_verify_cache()
    yield
    reset_origin_verify_cache()


def _request(headers: dict[str, str], source_ip: str = EDGE_IP) -> Request:
    """Build a request as Mangum delivers it from an HTTP API v2 event.

    Args:
        headers: The request headers.
        source_ip: The `sourceIp` API Gateway observed.

    Returns:
        A Starlette request whose scope carries the Mangum event.
    """
    raw = [(key.lower().encode(), value.encode()) for key, value in headers.items()]
    event: dict[str, Any] = {"requestContext": {"http": {"sourceIp": source_ip}}}
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": raw,
        "client": ("127.0.0.1", 1234),
        MANGUM_EVENT_SCOPE_KEY: event,
    }
    return Request(scope)


def test_a_direct_call_returns_the_source_ip() -> None:
    """A request straight to API Gateway answers its `sourceIp`."""
    assert client_ip(_request({}, source_ip=VIEWER_IP)) == VIEWER_IP


def test_a_verified_call_returns_the_viewer_address() -> None:
    """A verified CloudFront request answers the IP in `CloudFront-Viewer-Address`."""
    request = _request({HEADER: SECRET, "CloudFront-Viewer-Address": f"{VIEWER_IP}:51234"})
    assert client_ip(request) == VIEWER_IP


def test_a_verified_call_reads_x_forwarded_for_after_api_gateway_appended() -> None:
    """Without the viewer header, the entry before API Gateway's own is the viewer."""
    request = _request({HEADER: SECRET, "X-Forwarded-For": f"{FORGED_IP}, {VIEWER_IP}, {EDGE_IP}"})
    assert client_ip(request) == VIEWER_IP


def test_a_verified_call_reads_x_forwarded_for_when_api_gateway_did_not_append() -> None:
    """When the last entry is not the edge, it is the viewer CloudFront appended."""
    request = _request({HEADER: SECRET, "X-Forwarded-For": f"{FORGED_IP}, {VIEWER_IP}"})
    assert client_ip(request) == VIEWER_IP


def test_a_forged_x_forwarded_for_without_the_header_is_ignored() -> None:
    """A client's own `X-Forwarded-For` and viewer header never replace the `sourceIp`."""
    request = _request(
        {"X-Forwarded-For": FORGED_IP, "CloudFront-Viewer-Address": f"{FORGED_IP}:1"},
        source_ip=VIEWER_IP,
    )
    assert client_ip(request) == VIEWER_IP


def test_the_wrong_secret_is_ignored() -> None:
    """A header carrying any other value is not trusted."""
    request = _request(
        {HEADER: "guess", "CloudFront-Viewer-Address": f"{FORGED_IP}:1", "X-Forwarded-For": FORGED_IP},
    )
    assert client_ip(request) == EDGE_IP


@pytest.mark.parametrize("unset", ["ORIGIN_VERIFY_HEADER", ORIGIN_VERIFY_SECRET])
def test_an_unset_setting_trusts_only_the_source_ip(monkeypatch: pytest.MonkeyPatch, unset: str) -> None:
    """With either the header name or the secret unset, the header is never trusted."""
    monkeypatch.delenv(unset)
    reset_origin_verify_cache()
    request = _request({HEADER: SECRET, "CloudFront-Viewer-Address": f"{FORGED_IP}:1"})
    assert client_ip(request) == EDGE_IP


def test_an_empty_secret_never_matches_an_empty_header(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty secret with the header sent empty is never trusted."""
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET, "")
    reset_origin_verify_cache()
    request = _request({HEADER: "", "CloudFront-Viewer-Address": f"{FORGED_IP}:1", "X-Forwarded-For": FORGED_IP})
    assert client_ip(request) == EDGE_IP


@pytest.mark.parametrize(
    ("viewer_address", "expected"),
    [
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:db8:0:0:0:0:0:7:51234", "2001:db8::7"),
        ("2001:db8::abcd:51234", "2001:db8::abcd"),
    ],
)
def test_a_verified_ipv6_viewer_address(viewer_address: str, expected: str) -> None:
    """IPv6 viewer addresses parse bracketed or bare, with the trailing port dropped."""
    request = _request({HEADER: SECRET, "CloudFront-Viewer-Address": viewer_address})
    assert client_ip(request) == expected


def test_a_verified_ipv6_x_forwarded_for() -> None:
    """An IPv6 viewer in `X-Forwarded-For` comes back in canonical form."""
    request = _request({HEADER: SECRET, "X-Forwarded-For": f"2001:DB8::9, {EDGE_IP}"})
    assert client_ip(request) == "2001:db8::9"


def test_a_malformed_viewer_header_falls_back_to_the_source_ip() -> None:
    """A verified request whose headers hold no address answers the `sourceIp`."""
    request = _request({HEADER: SECRET, "CloudFront-Viewer-Address": "nonsense", "X-Forwarded-For": "junk"})
    assert client_ip(request) == EDGE_IP
