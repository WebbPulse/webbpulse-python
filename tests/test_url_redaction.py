"""Tests that no secret in a request URL reaches an exported span or an emitted log line.

The end to end cases drive a real `create_app` application through the FastAPI
instrumentation into an in-memory span exporter, and render every captured log record
through `JsonFormatter`, which is what a deployed service writes. The fake token sits in the
path, in the query and inside a nested `return_to` URL.
"""

from __future__ import annotations

import json
import logging
import secrets
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import quote, quote_plus

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter, SimpleLogRecordProcessor
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.util.types import AttributeValue

from webbpulse import otel
from webbpulse.http import create_app, mount_all
from webbpulse.logging import JsonFormatter
from webbpulse.otel import OtlpLoggingHandler, instrument_fastapi, redact_server_span
from webbpulse.url_redaction import (
    REDACTED,
    looks_like_secret,
    redact_path,
    redact_query,
    redact_route,
    redact_secrets_in_data,
    redact_url,
    redact_urls_in_data,
    redact_urls_in_text,
)

FAKE_TOKEN = "tok_FAKE123secret"
NESTED_RETURN_TO = f"https://app.example.com/callback?token={FAKE_TOKEN}&tab=billing"


def _leaks(text: str) -> bool:
    """Whether `text` carries the fake token in any encoding a URL could give it.

    Args:
        text: Rendered span or log output.

    Returns:
        Whether the token, or a percent-encoded form of it, appears.
    """
    forms = {FAKE_TOKEN, quote(FAKE_TOKEN, safe=""), quote_plus(FAKE_TOKEN), "FAKE123secret"}
    return any(form in text for form in forms)


def _span_text(span: ReadableSpan) -> str:
    """Everything a span would export as text: its name, attributes and event attributes.

    Args:
        span: A finished span.

    Returns:
        One string holding all of it.
    """
    parts = [span.name]
    parts.extend(f"{key}={value!r}" for key, value in (span.attributes or {}).items())
    for event in span.events:
        parts.append(event.name)
        parts.extend(f"{key}={value!r}" for key, value in (event.attributes or {}).items())
    return "\n".join(parts)


def _clear_global_tracer_provider() -> None:
    """Reset the set-once global tracer provider so the next install takes effect."""
    trace._TRACER_PROVIDER = None
    trace._TRACER_PROVIDER_SET_ONCE._done = False


@pytest.fixture
def exporter() -> Iterator[InMemorySpanExporter]:
    """Install a global SDK tracer provider that exports into memory, and remove it after.

    Yields:
        The exporter every finished span lands in.
    """
    otel._CONFIGURED = False
    otel._PROCESSOR = None
    _clear_global_tracer_provider()
    memory = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(memory))
    trace.set_tracer_provider(provider)
    yield memory
    provider.shutdown()
    otel._CONFIGURED = False
    otel._PROCESSOR = None
    _clear_global_tracer_provider()


def _app() -> Any:
    """A `create_app` service with a templated route and a route whose error quotes a URL.

    Returns:
        The instrumented application.
    """
    router = APIRouter()

    @router.get("/runs/{run_id}/log")
    def run_log(run_id: str) -> dict[str, str]:
        """Answer with the run id's length only, so the body never echoes it."""
        return {"length": str(len(run_id))}

    @router.get("/fetch")
    def fetch() -> dict[str, str]:
        """Fail the way an HTTP client does, quoting the URL it called."""
        msg = f"Client error '401 Unauthorized' for url 'https://api.example.com/v1/items?access_token={FAKE_TOKEN}'"
        raise RuntimeError(msg)

    app = create_app(domain_routers=[router], service_name="probe", version="1.0.0", instrument=False)
    instrument_fastapi(app, excluded_urls="", flush_per_request=False, flush_on_shutdown=False)
    return app


def _requests(client: TestClient) -> None:
    """Send the secret-bearing requests every end to end case shares.

    Args:
        client: The test client for `_app`.
    """
    query = {"token": FAKE_TOKEN, "page": "2", "sort": "created_at", "return_to": NESTED_RETURN_TO}
    assert client.get(f"/runs/{FAKE_TOKEN}/log", params=query).status_code == 200
    assert client.get(f"/missing/{FAKE_TOKEN}", params={"code": FAKE_TOKEN}).status_code == 404
    assert client.get("/fetch", params={"redirect_uri": NESTED_RETURN_TO}).status_code == 500


def _server_spans(exporter: InMemorySpanExporter) -> list[ReadableSpan]:
    """The server spans the requests produced.

    Args:
        exporter: The in-memory exporter.

    Returns:
        Each finished span of kind `SERVER`.
    """
    return [span for span in exporter.get_finished_spans() if span.kind == trace.SpanKind.SERVER]


def test_no_exported_span_carries_the_token(exporter: InMemorySpanExporter) -> None:
    """The token in the path, the query and a nested `return_to` never reaches a span."""
    with TestClient(_app(), raise_server_exceptions=False) as client:
        _requests(client)

    spans = exporter.get_finished_spans()
    assert len(_server_spans(exporter)) == 3
    leaked = [span.name for span in spans if _leaks(_span_text(span))]
    assert leaked == []


def test_the_server_span_is_named_for_the_route_template(exporter: InMemorySpanExporter) -> None:
    """The matched route's template names the span and fills `http.route`."""
    with TestClient(_app(), raise_server_exceptions=False) as client:
        _requests(client)

    first = _server_spans(exporter)[0]
    assert first.name == "GET /runs/{run_id}/log"
    assert (first.attributes or {}).get("http.route") == "/runs/{run_id}/log"


def test_an_unmatched_path_names_the_span_by_method_alone(exporter: InMemorySpanExporter) -> None:
    """A 404 has no route, so its span is named for the method and its raw path is redacted."""
    with TestClient(_app(), raise_server_exceptions=False) as client:
        _requests(client)

    missing = _server_spans(exporter)[1]
    assert missing.name == "GET"
    assert (missing.attributes or {}).get("http.target") == f"/missing/{REDACTED}?code={REDACTED}"


def test_a_non_secret_query_value_survives_on_the_span(exporter: InMemorySpanExporter) -> None:
    """Ordinary parameters stay readable next to the redacted ones."""
    with TestClient(_app(), raise_server_exceptions=False) as client:
        _requests(client)

    attributes: Mapping[str, Any] = _server_spans(exporter)[0].attributes or {}
    target = str(attributes.get("http.target"))
    url = str(attributes.get("http.url"))
    for rendered in (target, url):
        assert "page=2" in rendered
        assert "sort=created_at" in rendered
        assert f"token={REDACTED}" in rendered
        assert "tab%3Dbilling" in rendered


def test_no_emitted_log_line_carries_the_token(
    exporter: InMemorySpanExporter,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Rendered as a deployed service writes them, no log line holds the token."""
    del exporter
    with caplog.at_level(logging.DEBUG), TestClient(_app(), raise_server_exceptions=False) as client:
        _requests(client)

    formatter = JsonFormatter(service="probe")
    lines = [formatter.format(record) for record in caplog.records]
    assert any('"message":"request"' in line for line in lines)
    assert any("Unhandled exception" in line for line in lines)
    assert [line for line in lines if _leaks(line)] == []


def test_the_request_log_records_the_template_or_the_redacted_path(caplog: pytest.LogCaptureFixture) -> None:
    """The access log's path is the route template, or the raw path with its token replaced."""
    with (
        caplog.at_level(logging.INFO, logger="webbpulse.http"),
        TestClient(_app(), raise_server_exceptions=False) as client,
    ):
        _requests(client)

    paths = [getattr(record, "http_path", None) for record in caplog.records if record.getMessage() == "request"]
    assert paths == ["/runs/{run_id}/log", f"/missing/{REDACTED}", "/fetch"]


def test_redact_server_span_rewrites_the_stable_url_attributes() -> None:
    """`url.full`, `url.path` and `url.query` are rewritten as well as the old names."""
    memory = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(memory))
    raw_query = f"token={FAKE_TOKEN}&page=2&return_to={quote(NESTED_RETURN_TO, safe='')}"
    span = provider.get_tracer("test").start_span(
        f"GET /runs/{FAKE_TOKEN}",
        attributes={
            "url.full": f"https://api.example.com/runs/{FAKE_TOKEN}?token={FAKE_TOKEN}",
            "url.path": f"/runs/{FAKE_TOKEN}",
            "url.query": raw_query,
            "http.route": "/runs/{run_id}",
        },
    )
    scope = {"method": "GET", "path": f"/runs/{FAKE_TOKEN}", "query_string": raw_query.encode()}
    redact_server_span(span, scope)
    span.end()

    finished = memory.get_finished_spans()[0]
    attributes = finished.attributes or {}
    assert not _leaks(_span_text(finished))
    assert finished.name == "GET /runs/{run_id}"
    assert attributes["url.path"] == f"/runs/{REDACTED}"
    assert str(attributes["url.query"]).startswith(f"token={REDACTED}&page=2&return_to=")
    assert attributes["url.full"] == f"https://api.example.com/runs/{REDACTED}?" + str(attributes["url.query"])


@pytest.mark.parametrize(
    "name",
    ["token", "access_token", "id_token", "code", "state", "signature", "sig", "key", "secret", "password", "session"],
)
def test_every_deny_listed_name_is_redacted(name: str) -> None:
    """A deny-listed name loses its value whatever the value looks like."""
    assert redact_query(f"{name}=short&page=2") == f"{name}={REDACTED}&page=2"


def test_amazon_signed_url_parameters_are_redacted_by_prefix() -> None:
    """Every `X-Amz-*` parameter of a presigned URL is redacted, in any case."""
    query = "X-Amz-Credential=AKIDEXAMPLE&x-amz-date=20261227T000000Z&X-Amz-Signature=abc&inline=1"
    assert redact_query(query) == (
        f"X-Amz-Credential={REDACTED}&x-amz-date={REDACTED}&X-Amz-Signature={REDACTED}&inline=1"
    )


def test_a_high_entropy_value_is_redacted_whatever_its_name() -> None:
    """A token under an innocent name is still caught by the entropy heuristic."""
    assert redact_query(f"ref={FAKE_TOKEN}&q=hello+world") == f"ref={REDACTED}&q=hello+world"


def test_ordinary_values_are_not_mistaken_for_secrets() -> None:
    """Words, numbers, dates and short ids keep their values."""
    for value in ("created_at", "42", "2026-12-27", "billing", "hello world", "abc123"):
        assert not looks_like_secret(value), value


def test_a_nested_url_is_redacted_and_re_encoded() -> None:
    """A token inside an encoded `return_to` is redacted and the value re-encoded."""
    query = f"return_to={quote(NESTED_RETURN_TO, safe='')}&page=2"
    redacted = redact_query(query)
    assert not _leaks(redacted)
    assert redacted.endswith("&page=2")
    assert redacted.startswith("return_to=https%3A%2F%2Fapp.example.com%2Fcallback%3Ftoken%3D[redacted]")
    assert "tab%3Dbilling" in redacted


def test_a_doubly_nested_url_is_redacted() -> None:
    """A URL inside a URL inside a query is redacted at every level."""
    inner = quote(NESTED_RETURN_TO, safe="")
    outer = quote(f"https://idp.example.com/authorize?redirect_uri={inner}", safe="")
    assert not _leaks(redact_query(f"next={outer}"))


def test_redact_url_covers_userinfo_path_and_fragment() -> None:
    """Credentials, path tokens and an implicit-grant fragment are all redacted."""
    url = f"https://user:pw@example.com/a/{FAKE_TOKEN}/b?page=2#access_token={FAKE_TOKEN}&expires_in=3600"
    assert redact_url(url) == (
        f"https://{REDACTED}@example.com/a/{REDACTED}/b?page=2#access_token={REDACTED}&expires_in=3600"
    )


def test_redact_path_keeps_a_route_template() -> None:
    """Template placeholders and plain segments are left alone."""
    assert redact_path("/runs/{run_id}/log") == "/runs/{run_id}/log"


def test_redact_urls_in_text_rewrites_only_the_urls() -> None:
    """Text around a quoted URL is unchanged."""
    text = f"failed for url 'https://x.example.com/p?token={FAKE_TOKEN}' after 3 tries"
    assert redact_urls_in_text(text) == f"failed for url 'https://x.example.com/p?token={REDACTED}' after 3 tries"


def test_an_exported_log_exception_carries_no_token() -> None:
    """The OTLP log record's exception type, message and stack trace survive without the token."""
    memory = InMemoryLogRecordExporter()
    provider = LoggerProvider(shutdown_on_exit=False)
    provider.add_log_record_processor(SimpleLogRecordProcessor(memory))
    logger = logging.Logger("probe.otlp")
    logger.addHandler(OtlpLoggingHandler(provider))
    try:
        int(NESTED_RETURN_TO)
    except ValueError:
        logger.exception("callback failed")

    attributes = dict(memory.get_finished_logs()[0].log_record.attributes or {})
    assert attributes["exception.type"] == "ValueError"
    assert f"token={REDACTED}" in str(attributes["exception.message"])
    assert "Traceback" in str(attributes["exception.stacktrace"])
    assert not _leaks(repr(attributes))


@pytest.mark.parametrize(
    "query",
    [
        "a=1;token=short",
        f"a=1;x={FAKE_TOKEN}",
        f"x=Bearer+{FAKE_TOKEN}",
        f"x={FAKE_TOKEN}%2C",
        f"x=id%3A{FAKE_TOKEN}",
    ],
)
def test_a_delimiter_beside_a_query_token_does_not_hide_it(query: str) -> None:
    """A semicolon pair, a scheme word or stray punctuation leaves the token redacted."""
    redacted = redact_query(query)
    assert not _leaks(redacted)
    assert "short" not in redacted
    assert REDACTED in redacted


def test_semicolon_pairs_keep_their_separator_and_plain_values() -> None:
    """Splitting on `;` changes nothing in a query with no secret in it."""
    assert redact_query("a=1;b=two&page=2") == "a=1;b=two&page=2"


@pytest.mark.parametrize("segment", [f"id:{FAKE_TOKEN}", f"{FAKE_TOKEN},", f"{FAKE_TOKEN};a=1", f"{FAKE_TOKEN}%2C"])
def test_a_delimiter_beside_a_path_token_does_not_hide_it(segment: str) -> None:
    """Punctuation in a path segment does not stop the segment being redacted."""
    assert redact_path(f"/x/{segment}/view") == f"/x/{REDACTED}/view"


def test_punctuation_after_a_url_in_text_does_not_hide_its_token() -> None:
    """A closing bracket the URL match swallows does not hide a token in the last segment."""
    assert not _leaks(redact_urls_in_text(f"(url: https://h.example.com/s/{FAKE_TOKEN})"))


def test_a_semicolon_query_token_never_reaches_a_span(exporter: InMemorySpanExporter) -> None:
    """A real unmatched request with a `;` separated token exports no token."""
    with TestClient(_app()) as client:
        assert client.get(f"/missing?a=1;x={FAKE_TOKEN}").status_code == 404

    spans = _server_spans(exporter)
    assert len(spans) == 1
    assert not _leaks(_span_text(spans[0]))


def test_a_mount_path_parameter_is_redacted_in_the_request_log(caplog: pytest.LogCaptureFixture) -> None:
    """The concrete mount path in front of a sub-application's template is redacted."""
    sub = FastAPI()

    @sub.get("/view")
    def view() -> dict[str, bool]:
        """Return a trivial payload."""
        return {"ok": True}

    app = create_app(service_name="probe", version="1.0.0", instrument=False)
    app.mount("/s/{token}", sub)
    with caplog.at_level(logging.INFO, logger="webbpulse.http"), TestClient(app) as client:
        assert client.get(f"/s/{FAKE_TOKEN}/view").status_code == 200

    paths = [getattr(record, "http_path", None) for record in caplog.records if record.getMessage() == "request"]
    assert paths == [f"/s/{REDACTED}/view"]


def _mountable(*, fail: bool) -> FastAPI:
    """A plain FastAPI sub-application, with FastAPI's own tracing left at its default.

    Args:
        fail: Whether its one route raises instead of answering.

    Returns:
        The sub-application, serving `/view`.
    """
    sub = FastAPI()

    @sub.get("/view")
    def view() -> dict[str, bool]:
        """Return a trivial payload, or fail."""
        if fail:
            msg = "view failed"
            raise RuntimeError(msg)
        return {"ok": True}

    return sub


@pytest.mark.parametrize(("fail", "status"), [(False, 200), (True, 500)])
def test_a_mounted_fastapi_app_exports_no_raw_url(exporter: InMemorySpanExporter, fail: bool, status: int) -> None:
    """A sub-application under an instrumented app adds no second server span of its own."""
    app = create_app(service_name="probe", version="1.0.0", instrument=False)
    app.mount("/s/{token}", _mountable(fail=fail))
    instrument_fastapi(app, excluded_urls="", flush_per_request=False, flush_on_shutdown=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get(f"/s/{FAKE_TOKEN}/view", params={"t": FAKE_TOKEN, "page": "2"}).status_code == status

    assert len(_server_spans(exporter)) == 1
    exported = "\n".join(_span_text(span) for span in exporter.get_finished_spans())
    assert not _leaks(exported)
    assert "page=2" in exported


def test_mount_all_adds_no_raw_server_span_of_its_own(exporter: InMemorySpanExporter) -> None:
    """The parent leaves tracing to the mounted apps, so only their redacted span is exported."""
    app = mount_all({"/probe": _app()})
    with TestClient(app) as client:
        assert client.get(f"/probe/runs/{FAKE_TOKEN}/log", params={"t": FAKE_TOKEN}).status_code == 200

    assert len(_server_spans(exporter)) == 1
    assert not _leaks("\n".join(_span_text(span) for span in exporter.get_finished_spans()))


def test_a_long_parameter_name_stays_in_the_route_template(exporter: InMemorySpanExporter) -> None:
    """A placeholder that reads like a token is kept in `http.route` and the span name."""
    app = create_app(service_name="probe", version="1.0.0", instrument=False)

    @app.get("/v2/{oauth2_credential_id}")
    def credential(oauth2_credential_id: str) -> dict[str, int]:
        """Answer with the id's length only."""
        return {"length": len(oauth2_credential_id)}

    instrument_fastapi(app, excluded_urls="", flush_per_request=False, flush_on_shutdown=False)
    with TestClient(app) as client:
        assert client.get(f"/v2/{FAKE_TOKEN}").status_code == 200

    (span,) = _server_spans(exporter)
    assert span.name == "GET /v2/{oauth2_credential_id}"
    assert (span.attributes or {})["http.route"] == "/v2/{oauth2_credential_id}"
    assert not _leaks(_span_text(span))


def test_redact_route_still_redacts_literal_segments() -> None:
    """Only the placeholder itself is exempt, not a token elsewhere in the template."""
    assert redact_route("/files/{oauth2_credential_path:path}") == "/files/{oauth2_credential_path:path}"
    assert redact_route(f"/s/{FAKE_TOKEN}/{{oauth2_credential_id}}") == f"/s/{REDACTED}/{{oauth2_credential_id}}"
    assert redact_route(f"/s/{{id}}-{FAKE_TOKEN}") == f"/s/{REDACTED}"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Max retries exceeded with url: /cb?token=short (Caused by NewConnectionError)",
            f"Max retries exceeded with url: /cb?token={REDACTED} (Caused by NewConnectionError)",
        ),
        (f"with url: /reset/{FAKE_TOKEN} (Caused", f"with url: /reset/{REDACTED} (Caused"),
        (f"for url '/reset/{FAKE_TOKEN}'", f"for url '/reset/{REDACTED}'"),
        ("GET cb?page=2&code=short failed", f"GET cb?page=2&code={REDACTED} failed"),
        ("at /app#/callback?code=short", f"at /app#/callback?code={REDACTED}"),
        ("at /app#access_token=short", f"at /app#access_token={REDACTED}"),
        ("wss://ws.example.com/live?token=short", f"wss://ws.example.com/live?token={REDACTED}"),
        ("(ws://ws.example.com/live?token=short", f"(ws://ws.example.com/live?token={REDACTED}"),
        ("postgresql://user:pw@db.example.com/app", f"postgresql://{REDACTED}@db.example.com/app"),
        ("myapp:///cb?token=short", f"myapp:///cb?token={REDACTED}"),
        (
            "/go?next=wss%3A%2F%2Fh.example.com%2F%3Fpin%3D1",
            f"/go?next=wss%3A%2F%2Fh.example.com%2F%3Fpin%3D{REDACTED}",
        ),
    ],
)
def test_relative_and_other_scheme_urls_in_text_are_redacted(text: str, expected: str) -> None:
    """A URL needs neither a host nor an http scheme to be redacted in free text."""
    assert redact_urls_in_text(text).replace(quote(REDACTED, safe=""), REDACTED) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Really? Yes, see #general or WebbPulse/webbpulse-python#442.",
        'File "/var/task/oauth2_credentials_store_v2.py", line 12, in <module>',
        "webpack:///./src/index.ts and scheme:// and file:///etc/hosts",
        "GET /items?page=2&sort=created_at#top",
        "what?",
    ],
)
def test_ordinary_text_is_left_exactly_as_it_was(text: str) -> None:
    """Prose, issue references, file paths and harmless URLs come back unchanged."""
    assert redact_urls_in_text(text) == text


def test_structured_extras_and_the_stack_are_redacted_in_a_log_line() -> None:
    """Nested `extra` values, objects rendered with `str` and `stackInfo` carry no token."""
    record = logging.LogRecord("probe", logging.INFO, __file__, 1, "done", None, None)
    record.request = {"urls": [NESTED_RETURN_TO, ("/cb?token=short", 7)], NESTED_RETURN_TO: None}
    record.cause = ValueError(NESTED_RETURN_TO)
    record.stack_info = f"Stack (most recent call last):\n  fetch({NESTED_RETURN_TO})"
    line = JsonFormatter().format(record)

    assert not _leaks(line)
    payload = json.loads(line)
    assert payload["request"]["urls"][1] == [f"/cb?token={REDACTED}", 7]
    assert f"token={REDACTED}" in payload["cause"]
    assert f"token={REDACTED}" in payload["stackInfo"][1]


def test_redact_urls_in_data_keeps_other_values() -> None:
    """Numbers, booleans, `None` and plain strings survive, and the input is not changed."""
    original = {"count": 3, "ok": True, "none": None, "names": ["a", "b"], 4: "/x?pwd=short"}
    assert redact_urls_in_data(original) == {**original, 4: f"/x?pwd={REDACTED}"}
    assert original[4] == "/x?pwd=short"


@pytest.mark.parametrize(
    "name",
    [
        "pwd",
        "passcode",
        "pin",
        "nonce",
        "SAMLRequest",
        "credentials",
        "device_code",
        "user_code",
        "%74oken",
        "%2574oken",
        "%252574oken",
        "%2570in",
    ],
)
def test_more_names_and_encoded_names_are_redacted(name: str) -> None:
    """The added names are redacted, as is a name hidden behind repeated encoding."""
    assert redact_query(f"{name}=short&page=2") == f"{name}={REDACTED}&page=2"


def test_random_tokens_without_a_digit_look_like_secrets() -> None:
    """Nearly every digit-free `token_urlsafe` value is caught."""
    tokens: list[str] = []
    while len(tokens) < 1000:
        token = secrets.token_urlsafe(16)
        if not any(character.isdigit() for character in token):
            tokens.append(token)
    missed = sum(not looks_like_secret(token) for token in tokens)
    assert missed < 60


@pytest.mark.parametrize(
    "value",
    [
        "getUserAccountSettings",
        "OrganizationMembershipRequest",
        "webbpulse.identity.SessionRepository",
        "terraform-aws-platform-modules",
        "NOTIFICATION_PREFERENCES",
        "createdAtDescending",
    ],
)
def test_long_identifiers_are_not_mistaken_for_secrets(value: str) -> None:
    """Words joined by case or punctuation stay readable however long they are."""
    assert not looks_like_secret(value)


def test_a_child_span_exports_no_token_from_an_exception(exporter: InMemorySpanExporter) -> None:
    """A child span's exception event and status description are redacted, not only the server's."""
    app = create_app(service_name="probe", version="1.0.0", instrument=False)

    @app.get("/work")
    def work() -> None:
        """Fail inside a child span, quoting a relative URL and an absolute one."""
        with trace.get_tracer("probe").start_as_current_span("call"):
            msg = f"Max retries exceeded with url: /cb?token={FAKE_TOKEN} from {NESTED_RETURN_TO}"
            raise RuntimeError(msg)

    instrument_fastapi(app, excluded_urls="", flush_per_request=False, flush_on_shutdown=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get("/work").status_code == 500

    (child,) = [span for span in exporter.get_finished_spans() if span.name == "call"]
    assert [event.name for event in child.events] == ["exception"]
    assert f"/cb?token={REDACTED}" in str(child.status.description)
    for span in exporter.get_finished_spans():
        assert not _leaks(_span_text(span))
        assert not _leaks(str(span.status.description))


def test_configure_tracing_redacts_spans_with_no_app(monkeypatch: pytest.MonkeyPatch) -> None:
    """A worker that only calls `configure_tracing` gets the same redaction on its spans."""
    memory = InMemorySpanExporter()
    monkeypatch.setattr(otel, "_build_span_exporter", lambda *_args, **_kwargs: memory)
    monkeypatch.delenv("OTEL_SDK_DISABLED", raising=False)
    _clear_global_tracer_provider()
    try:
        assert otel.configure_tracing("probe", endpoint="https://ingest.example.com/v1/traces", force=True)
        with (
            pytest.raises(RuntimeError),
            trace.get_tracer("probe").start_as_current_span("job"),
        ):
            raise RuntimeError(NESTED_RETURN_TO)
        otel.flush_tracing()
        (span,) = memory.get_finished_spans()
        assert not _leaks(_span_text(span))
        assert not _leaks(str(span.status.description))
    finally:
        otel.shutdown_tracing(100)
        otel._CONFIGURED = False
        otel._PROCESSOR = None
        _clear_global_tracer_provider()


FAKE_SIGNATURE = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
FAKE_SESSION_TOKEN = "FwoGZXIvYXdzEFAKEsessionTOKENvalue0123456789"
PRESIGNED_URL = (
    "https://bucket.s3.us-west-2.amazonaws.com/exports/report.csv"
    "?X-Amz-Algorithm=AWS4-HMAC-SHA256"
    "&X-Amz-Credential=ASIAFAKEFAKEFAKEFAKE%2F20261227%2Fus-west-2%2Fs3%2Faws4_request"
    "&X-Amz-Date=20261227T000000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host"
    f"&X-Amz-Security-Token={FAKE_SESSION_TOKEN}&X-Amz-Signature={FAKE_SIGNATURE}&part=2"
)


def _redacting_provider() -> tuple[TracerProvider, InMemorySpanExporter]:
    """A provider that redacts every span the way `configure_tracing` arranges, exporting to memory.

    Returns:
        The provider and the exporter its finished spans land in.
    """
    memory = InMemorySpanExporter()
    provider = TracerProvider()
    otel._redact_errors_on_every_span(provider)
    provider.add_span_processor(SimpleSpanProcessor(memory))
    return provider, memory


def _assert_presigned_url_redacted(value: AttributeValue | None) -> None:
    """Check one exported URL attribute lost the presigned URL's signature and session token.

    Args:
        value: The attribute as exported.
    """
    assert isinstance(value, str)
    assert FAKE_SIGNATURE not in value
    assert FAKE_SESSION_TOKEN not in value
    assert f"X-Amz-Signature={REDACTED}" in value
    assert f"X-Amz-Security-Token={REDACTED}" in value
    assert value.startswith("https://bucket.s3.us-west-2.amazonaws.com/exports/report.csv?")
    assert value.endswith("&part=2")


@pytest.mark.parametrize("key", ["url.full", "http.url"])
def test_a_child_span_url_set_at_start_is_redacted(key: str) -> None:
    """A presigned URL passed to `start_span` loses its signature and token before export."""
    provider, memory = _redacting_provider()
    with provider.get_tracer("probe").start_as_current_span("S3.GetObject", attributes={key: PRESIGNED_URL}):
        pass

    (span,) = memory.get_finished_spans()
    _assert_presigned_url_redacted((span.attributes or {}).get(key))


@pytest.mark.parametrize("key", ["url.full", "http.url"])
def test_a_child_span_url_set_later_is_redacted(key: str) -> None:
    """A URL written by `set_attribute` or `set_attributes` after the span started is redacted."""
    provider, memory = _redacting_provider()
    tracer = provider.get_tracer("probe")
    with tracer.start_as_current_span("one") as one:
        one.set_attribute(key, PRESIGNED_URL)
    with tracer.start_as_current_span("many") as many:
        many.set_attributes({key: PRESIGNED_URL, "http.request.method": "GET"})

    spans = memory.get_finished_spans()
    assert len(spans) == 2
    for span in spans:
        _assert_presigned_url_redacted((span.attributes or {}).get(key))
    assert (spans[1].attributes or {}).get("http.request.method") == "GET"


def test_query_target_and_path_attributes_on_a_child_span_are_redacted() -> None:
    """`url.query`, `http.target` and `url.path` are redacted at start and when set later."""
    provider, memory = _redacting_provider()
    tracer = provider.get_tracer("probe")
    query = f"token={FAKE_TOKEN}&page=2"
    target = f"/reset/{FAKE_TOKEN}?{query}"
    with tracer.start_as_current_span("start", attributes={"url.query": query, "http.target": target}):
        pass
    with tracer.start_as_current_span("later") as later:
        later.set_attribute("url.query", query)
        later.set_attribute("http.target", target)
        later.set_attribute("url.path", f"/reset/{FAKE_TOKEN}")

    for span in memory.get_finished_spans():
        attributes = span.attributes or {}
        assert attributes.get("url.query") == f"token={REDACTED}&page=2"
        assert attributes.get("http.target") == f"/reset/{REDACTED}?token={REDACTED}&page=2"
        assert not _leaks(_span_text(span))
    assert (memory.get_finished_spans()[1].attributes or {}).get("url.path") == f"/reset/{REDACTED}"


def test_other_child_span_attributes_are_kept() -> None:
    """Attributes outside the URL keys are written as given, even when they hold a URL."""
    provider, memory = _redacting_provider()
    with provider.get_tracer("probe").start_as_current_span("call", attributes={"note": "x?token=raw"}) as span:
        span.set_attribute("rpc.method", "GetObject")
        span.set_attribute("url.full", "https://api.example.com/v1/items?page=2")

    (finished,) = memory.get_finished_spans()
    attributes = finished.attributes or {}
    assert attributes.get("note") == "x?token=raw"
    assert attributes.get("rpc.method") == "GetObject"
    assert attributes.get("url.full") == "https://api.example.com/v1/items?page=2"


def test_tail_sampling_redacts_child_span_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    """A worker on `configure_tracing` gets child span URL attributes redacted too."""
    memory = InMemorySpanExporter()
    monkeypatch.setattr(otel, "_build_span_exporter", lambda *_args, **_kwargs: memory)
    monkeypatch.delenv("OTEL_SDK_DISABLED", raising=False)
    _clear_global_tracer_provider()
    try:
        assert otel.configure_tracing("probe", endpoint="https://ingest.example.com/v1/traces", force=True)
        with trace.get_tracer("probe").start_as_current_span("job", attributes={"url.full": PRESIGNED_URL}) as span:
            span.set_attribute("http.url", PRESIGNED_URL)
        otel.flush_tracing()
        (finished,) = memory.get_finished_spans()
        _assert_presigned_url_redacted((finished.attributes or {}).get("url.full"))
        _assert_presigned_url_redacted((finished.attributes or {}).get("http.url"))
    finally:
        otel.shutdown_tracing(100)
        otel._CONFIGURED = False
        otel._PROCESSOR = None
        _clear_global_tracer_provider()


def test_redact_secrets_in_data_masks_credential_named_keys_at_any_depth() -> None:
    """A value under a credential-named key is masked in dicts, inside lists, whatever its type."""
    original: dict[object, object] = {
        "auth": {"api_key": "fake-api-key-value", "region": "us-west-2"},
        "calls": [{"client_secret": 12345, "attempt": 1}, ({"refresh_token": ["a", "b"]},)],
        "headers": {"X-Amz-Security-Token": {"nested": "fake"}},
        "count": 3,
        7: "plain",
    }

    assert redact_secrets_in_data(original) == {
        "auth": REDACTED,
        "calls": [{"client_secret": REDACTED, "attempt": 1}, [{"refresh_token": REDACTED}]],
        "headers": {"X-Amz-Security-Token": REDACTED},
        "count": 3,
        7: "plain",
    }
    assert redact_secrets_in_data({"wrapper": {"api_key": "fake"}}) == {"wrapper": {"api_key": REDACTED}}
    assert redact_secrets_in_data({"link": "/cb?token=short"}) == {"link": f"/cb?token={REDACTED}"}


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ({"token": "fake-token-value"}, {"token": REDACTED}),
        ({"password": 1234}, {"password": REDACTED}),
        ({"api_key": {"id": "fake"}}, {"api_key": REDACTED}),
        ({"payload": {"auth": {"api_key": "fake-key"}}}, {"payload": {"auth": REDACTED}}),
        ({"payload": {"inner": {"api_key": "fake-key"}}}, {"payload": {"inner": {"api_key": REDACTED}}}),
        ({"rows": [{"secret": "fake"}, {"id": 2}]}, {"rows": [{"secret": REDACTED}, {"id": 2}]}),
    ],
)
def test_json_formatter_masks_credential_named_extras(
    extra: dict[str, object],
    expected: dict[str, object],
) -> None:
    """A credential-named extra is masked at the top level and nested, whatever its value."""
    record = logging.LogRecord("app", logging.INFO, "/app.py", 1, "hello", (), None)
    record.__dict__.update(extra)

    payload = json.loads(JsonFormatter().format(record))

    for key, value in expected.items():
        assert payload[key] == value


def test_json_formatter_keeps_non_credential_extras() -> None:
    """Extras whose names are not credential names come through unchanged."""
    extra: dict[str, object] = {"count": 3, "job_id": "job-1", "detail": {"region": "us-west-2", "ok": True}}
    record = logging.LogRecord("app", logging.INFO, "/app.py", 1, "hello", (), None)
    record.__dict__.update(extra)

    payload = json.loads(JsonFormatter().format(record))

    for key, value in extra.items():
        assert payload[key] == value
