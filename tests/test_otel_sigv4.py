"""Tests for `webbpulse._otel_sigv4`, the SigV4 session behind the X-Ray span exporter."""

from __future__ import annotations

from typing import Any

import pytest
import requests
from botocore.credentials import Credentials, ReadOnlyCredentials
from botocore.exceptions import NoCredentialsError
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SpanExportResult
from pytest import MonkeyPatch

from webbpulse._otel_sigv4 import XRAY_SIGNING_SERVICE, SigV4Session

_ENDPOINT = "https://xray.us-west-2.amazonaws.com/v1/traces"


class _Sent:
    """What reached the plain `requests` layer below the signing session."""

    def __init__(self) -> None:
        """Start with nothing sent."""
        self.calls: list[dict[str, Any]] = []


class _Response:
    """A minimal successful HTTP response."""

    ok = True
    status_code = 200
    reason = "OK"
    text = ""
    headers: dict[str, str] = {}  # noqa: RUF012


def _capture_sends(monkeypatch: MonkeyPatch) -> _Sent:
    """Replace the network send with a recorder that answers 200.

    Args:
        monkeypatch: the fixture that scopes the replacement to one test.

    Returns:
        The recorder the sends are appended to.
    """
    sent = _Sent()

    def fake_request(self: requests.Session, method: Any, url: Any, *args: Any, **kwargs: Any) -> _Response:
        """Record the request and answer 200."""
        sent.calls.append({"method": method, "url": url, **kwargs})
        return _Response()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    return sent


def _credentials(access_key: str = "AKIASIGNER") -> Credentials:
    """Static credentials for signing in a test."""
    return Credentials(access_key, f"secret-for-{access_key}", "session-token")


def test_a_request_carries_a_sigv4_authorization_for_xray_and_its_region(monkeypatch: MonkeyPatch) -> None:
    """The signature is scoped to the `xray` service and the session's region."""
    sent = _capture_sends(monkeypatch)
    session = SigV4Session(_credentials(), "eu-west-1")

    session.request("POST", _ENDPOINT, data=b"payload", headers={"Content-Type": "application/x-protobuf"})

    headers = sent.calls[0]["headers"]
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIASIGNER/")
    assert "/eu-west-1/xray/aws4_request" in headers["Authorization"]
    assert headers["X-Amz-Security-Token"] == "session-token"
    assert "X-Amz-Date" in headers
    assert sent.calls[0]["data"] == b"payload"


def test_the_callers_headers_are_kept_and_never_mutated(monkeypatch: MonkeyPatch) -> None:
    """The exporter reuses one headers dict per export, so signing must copy rather than write to it."""
    sent = _capture_sends(monkeypatch)
    session = SigV4Session(_credentials(), "us-west-2")
    caller_headers = {"Content-Type": "application/x-protobuf", "User-Agent": "otlp"}

    session.request("POST", _ENDPOINT, data=b"one", headers=caller_headers)
    session.request("POST", _ENDPOINT, data=b"two", headers=caller_headers)

    assert caller_headers == {"Content-Type": "application/x-protobuf", "User-Agent": "otlp"}
    assert all(call["headers"]["User-Agent"] == "otlp" for call in sent.calls)
    assert sent.calls[0]["headers"]["Authorization"] != sent.calls[1]["headers"]["Authorization"]


def test_credentials_are_read_on_every_request(monkeypatch: MonkeyPatch) -> None:
    """A rotated key is picked up by the next request, because the session caches nothing."""
    sent = _capture_sends(monkeypatch)

    class _Rotating:
        """Credentials whose key changes between requests."""

        key = "AKIAFIRST"

        def get_frozen_credentials(self) -> ReadOnlyCredentials:
            """One snapshot of the current values."""
            return ReadOnlyCredentials(self.key, f"secret-for-{self.key}", None)

    rotating = _Rotating()
    session = SigV4Session(rotating, "us-west-2")

    session.request("POST", _ENDPOINT, data=b"")
    rotating.key = "AKIASECOND"
    session.request("POST", _ENDPOINT, data=b"")

    keys = [call["headers"]["Authorization"].split("Credential=")[1].split("/")[0] for call in sent.calls]
    assert keys == ["AKIAFIRST", "AKIASECOND"]


def test_a_signing_failure_is_logged_and_the_request_still_goes_out(
    monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An unsigned request draws the endpoint's 403 into the exporter's own failure path."""
    sent = _capture_sends(monkeypatch)

    class _Missing:
        """Credentials that cannot be resolved."""

        def get_frozen_credentials(self) -> ReadOnlyCredentials:
            """Raise the way botocore does with no credential provider."""
            raise NoCredentialsError

    session = SigV4Session(_Missing(), "us-west-2")

    with caplog.at_level("ERROR", logger="webbpulse.otel"):
        session.request("POST", _ENDPOINT, data=b"", headers={"User-Agent": "otlp"})

    assert sent.calls[0]["headers"] == {"User-Agent": "otlp"}
    assert any("unsigned" in record.message for record in caplog.records)


def test_the_otlp_http_exporter_sends_a_signed_protobuf_batch(monkeypatch: MonkeyPatch) -> None:
    """End to end: a real span leaves through the OTLP/HTTP exporter, signed, to the endpoint."""
    sent = _capture_sends(monkeypatch)
    exporter = OTLPSpanExporter(endpoint=_ENDPOINT, timeout=1, session=SigV4Session(_credentials(), "us-west-2"))
    tracer = TracerProvider().get_tracer("test")
    with tracer.start_as_current_span("work") as span:
        pass

    assert exporter.export([span]) is SpanExportResult.SUCCESS  # type: ignore[list-item]

    call = sent.calls[0]
    assert call["url"] == _ENDPOINT
    assert call["headers"]["Content-Type"] == "application/x-protobuf"
    assert f"/us-west-2/{XRAY_SIGNING_SERVICE}/aws4_request" in call["headers"]["Authorization"]
