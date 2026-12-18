"""Tests for plain OTLP export in `webbpulse.otel`: bearer keys, gzip, and the opt-in log pipeline."""

from __future__ import annotations

import gzip
import logging
from collections.abc import Iterator
from typing import Any, ClassVar, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.logs import SeverityNumber
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter, SimpleLogRecordProcessor
from pytest import MonkeyPatch

from webbpulse import composition, otel
from webbpulse.otel import (
    LOGS_ENDPOINT_ENV,
    OTEL_DISABLED_ENV,
    OTLP_API_KEY_SECRET,
    OtlpLoggingHandler,
    TelemetryFlushMiddleware,
    configure_log_export,
    configure_tracing,
    flush_logs,
    flush_tracing,
    install_telemetry_flush,
    shutdown_log_export,
    shutdown_tracing,
)

COLLECTOR_TRACES: str = "https://collector.test/v1/traces"
COLLECTOR_LOGS: str = "https://collector.test/v1/logs"
XRAY_TRACES: str = "https://xray.us-west-2.amazonaws.com/v1/traces"


def _clear_global_tracer_provider() -> None:
    """Reset the set-once global tracer provider so the next install takes effect."""
    trace._TRACER_PROVIDER = None
    trace._TRACER_PROVIDER_SET_ONCE._done = False


@pytest.fixture(autouse=True)
def _reset_telemetry(monkeypatch: MonkeyPatch) -> Iterator[None]:
    """Each test starts with no tracing or log pipeline and no OTLP configuration in the environment."""
    for name in (OTEL_DISABLED_ENV, "OTEL_SDK_DISABLED", LOGS_ENDPOINT_ENV, OTLP_API_KEY_SECRET):
        monkeypatch.delenv(name, raising=False)
    otel._CONFIGURED = False
    otel._PROCESSOR = None
    _clear_global_tracer_provider()
    shutdown_log_export()
    yield
    shutdown_log_export()
    otel._CONFIGURED = False
    otel._PROCESSOR = None
    _clear_global_tracer_provider()


class _Ok:
    """A minimal successful HTTP response."""

    ok = True
    status_code = 200
    reason = "OK"
    headers: ClassVar[dict[str, str]] = {}
    content = b""
    text = ""


class _Recorder:
    """A `requests` session stand-in that records every request instead of sending it."""

    headers: ClassVar[dict[str, str]] = {}

    def __init__(self) -> None:
        """Start with no recorded requests."""
        self.requests: list[dict[str, Any]] = []

    def request(self, *args: Any, **kwargs: Any) -> _Ok:
        """Record the request and answer it with a 200.

        Args:
            *args: Positional request arguments.
            **kwargs: Keyword request arguments, headers and body included.

        Returns:
            A successful response.
        """
        self.requests.append({"args": args, **kwargs})
        return _Ok()

    def close(self) -> None:
        """Nothing to close."""


def _record_requests(exporter: object) -> _Recorder:
    """Replace the exporter's innermost HTTP session with a recorder.

    Args:
        exporter: An OTLP/HTTP exporter this package built.

    Returns:
        The recorder now standing in for the network.
    """
    guarded = cast("Any", exporter)._client._transport._session
    assert isinstance(guarded, otel._PositiveTimeoutSession)
    recorder = _Recorder()
    guarded._session = recorder
    return recorder


def _configured_span_recorder() -> _Recorder:
    """The recorder behind the span exporter `configure_tracing` just installed."""
    processor = otel._PROCESSOR
    assert processor is not None
    return _record_requests(processor._exporter)


def _export_one_span() -> None:
    """Record one span through the global provider and flush it."""
    with trace.get_tracer("tests").start_as_current_span("work"):
        pass
    assert flush_tracing(1000) is True


def _headers(request: dict[str, Any]) -> dict[str, str]:
    """The recorded request's headers with lower-cased names."""
    return {name.lower(): value for name, value in dict(request["headers"]).items()}


def test_a_plain_span_export_is_gzipped_and_carries_the_bearer_key() -> None:
    """A non X-Ray collector gets gzip bodies and `Authorization: Bearer <key>`."""
    assert configure_tracing("svc", endpoint=COLLECTOR_TRACES, api_key="k-explicit", sample_ratio=1.0, force=True)
    recorder = _configured_span_recorder()

    _export_one_span()

    assert len(recorder.requests) == 1
    request = recorder.requests[0]
    headers = _headers(request)
    assert headers["authorization"] == "Bearer k-explicit"
    assert headers["content-encoding"] == "gzip"
    payload = ExportTraceServiceRequest.FromString(gzip.decompress(request["data"]))
    assert payload.resource_spans[0].scope_spans[0].spans[0].name == "work"


def test_a_plain_span_export_without_a_key_sends_no_authorization() -> None:
    """With nothing supplying a key the export still goes out, gzipped, with no auth header."""
    assert configure_tracing("svc", endpoint=COLLECTOR_TRACES, sample_ratio=1.0, force=True)
    recorder = _configured_span_recorder()

    _export_one_span()

    headers = _headers(recorder.requests[0])
    assert "authorization" not in headers
    assert headers["content-encoding"] == "gzip"


def test_the_key_comes_from_the_secret_resolver() -> None:
    """The settings' `resolve_secret` is asked for the key by its secret name."""
    asked: list[str] = []

    def resolve(name: str) -> str | None:
        """Answer the key from a stand-in app secret."""
        asked.append(name)
        return "k-from-secret"

    assert configure_tracing("svc", endpoint=COLLECTOR_TRACES, secret_resolver=resolve, sample_ratio=1.0, force=True)
    recorder = _configured_span_recorder()

    _export_one_span()

    assert asked == [OTLP_API_KEY_SECRET]
    assert _headers(recorder.requests[0])["authorization"] == "Bearer k-from-secret"


def test_the_key_falls_back_to_the_environment_without_a_resolver(monkeypatch: MonkeyPatch) -> None:
    """A direct caller with no settings reads `WEBBPULSE_OTLP_API_KEY` from the environment."""
    monkeypatch.setenv(OTLP_API_KEY_SECRET, "  k-from-env  ")
    assert configure_tracing("svc", endpoint=COLLECTOR_TRACES, sample_ratio=1.0, force=True)
    recorder = _configured_span_recorder()

    _export_one_span()

    assert _headers(recorder.requests[0])["authorization"] == "Bearer k-from-env"


def test_a_failing_resolver_exports_without_a_key_and_logs_only_the_error_type(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A resolver with no secret grant warns by error type and the export goes on unauthenticated."""

    def resolve(name: str) -> str | None:
        """Fail the way a missing Secrets Manager grant does."""
        msg = f"AccessDenied reading {name} sk-must-not-leak"
        raise PermissionError(msg)

    with caplog.at_level(logging.WARNING, logger="webbpulse.otel"):
        assert configure_tracing(
            "svc",
            endpoint=COLLECTOR_TRACES,
            secret_resolver=resolve,
            sample_ratio=1.0,
            force=True,
        )
    recorder = _configured_span_recorder()
    _export_one_span()

    assert "authorization" not in _headers(recorder.requests[0])
    warnings = [record for record in caplog.records if "OTLP API key" in record.getMessage()]
    assert len(warnings) == 1
    assert cast("Any", warnings[0]).error_type == "PermissionError"
    assert "sk-must-not-leak" not in caplog.text


def test_the_key_is_never_logged(caplog: pytest.LogCaptureFixture) -> None:
    """Setup logs whether a key was found, never the key itself."""
    with caplog.at_level(logging.DEBUG):
        assert configure_tracing("svc", endpoint=COLLECTOR_TRACES, api_key="k-secret-value", force=True)
        assert configure_log_export("svc", endpoint=COLLECTOR_LOGS, api_key="k-secret-value")

    assert all("k-secret-value" not in repr(vars(record)) for record in caplog.records)
    configured = [record for record in caplog.records if record.getMessage() == "OpenTelemetry tracing configured."]
    assert cast("Any", configured[0]).otlp_authenticated is True


def test_an_xray_endpoint_never_resolves_the_key() -> None:
    """X-Ray is SigV4 signed, so the collector key is not looked up for it at all."""
    asked: list[str] = []

    def resolve(name: str) -> str | None:
        """Record that the key was asked for."""
        asked.append(name)
        return "k-unused"

    assert configure_tracing("svc", endpoint=XRAY_TRACES, secret_resolver=resolve, force=True)

    assert asked == []


def test_log_export_is_off_when_no_endpoint_is_set() -> None:
    """With `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` unset nothing is installed and the root logger is untouched."""
    before = list(logging.getLogger().handlers)

    assert configure_log_export("svc") is False

    assert logging.getLogger().handlers == before
    assert flush_logs() is False


def test_log_export_is_off_when_opentelemetry_is_disabled(monkeypatch: MonkeyPatch) -> None:
    """The package-wide disable switch turns log export off too."""
    monkeypatch.setenv(OTEL_DISABLED_ENV, "true")

    assert configure_log_export("svc", endpoint=COLLECTOR_LOGS) is False


def test_the_logs_endpoint_variable_turns_log_export_on(monkeypatch: MonkeyPatch) -> None:
    """Setting the variable alone installs the bridge handler on the root logger."""
    monkeypatch.setenv(LOGS_ENDPOINT_ENV, COLLECTOR_LOGS)

    assert configure_log_export("svc") is True

    assert any(isinstance(handler, OtlpLoggingHandler) for handler in logging.getLogger().handlers)
    assert configure_log_export("svc") is False


def _logger(name: str = "tests.otlp") -> logging.Logger:
    """A logger that passes every level on to the root handlers."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    return logger


def test_root_logger_records_are_exported_with_resource_level_and_extras() -> None:
    """A record logged anywhere reaches the exporter with its body, severity, extras and service."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", environment="staging", exporter=exporter)

    _logger().warning("disk at %d%%", 91, extra={"tenant_id": "t-1", "attempt": 2, "ignored": object()})
    assert flush_logs(1000) is True

    (exported,) = exporter.get_finished_logs()
    record = exported.log_record
    assert record.body == "disk at 91%"
    assert record.severity_number == SeverityNumber.WARN
    assert record.severity_text == "WARNING"
    attributes = dict(record.attributes or {})
    assert attributes["tenant_id"] == "t-1"
    assert attributes["attempt"] == 2
    assert "ignored" not in attributes
    assert attributes["code.function.name"] == "test_root_logger_records_are_exported_with_resource_level_and_extras"
    assert exported.resource.attributes["service.name"] == "svc"
    assert exported.resource.attributes["deployment.environment.name"] == "staging"
    assert exported.instrumentation_scope is not None
    assert exported.instrumentation_scope.name == "tests.otlp"


def test_records_below_the_level_are_not_exported() -> None:
    """The default level is INFO, so DEBUG records stay local."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", exporter=exporter)

    _logger().debug("noise")
    _logger().info("signal")
    flush_logs(1000)

    assert [log.log_record.body for log in exporter.get_finished_logs()] == ["signal"]


def test_opentelemetry_own_records_are_not_exported() -> None:
    """The exporter's own failure logs would feed back into the exporter, so they are dropped."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", exporter=exporter)

    _logger("opentelemetry.exporter.otlp").error("export failed")
    _logger("opentelemetry").error("sdk failure")
    _logger("opentelemetry_lookalike").error("kept")
    flush_logs(1000)

    assert [log.log_record.body for log in exporter.get_finished_logs()] == ["kept"]


def test_a_record_inside_a_span_carries_its_trace_context() -> None:
    """Logs correlate with traces through the active span's ids."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", exporter=exporter)
    assert configure_tracing("svc", endpoint=COLLECTOR_TRACES, sample_ratio=1.0, force=True)
    _configured_span_recorder()

    with trace.get_tracer("tests").start_as_current_span("work") as span:
        _logger().info("inside")
    flush_logs(1000)

    (exported,) = [log for log in exporter.get_finished_logs() if log.log_record.body == "inside"]
    assert exported.log_record.trace_id == span.get_span_context().trace_id
    assert exported.log_record.span_id == span.get_span_context().span_id


def _raise_value_error() -> None:
    """Raise the error the exception test logs.

    Raises:
        ValueError: Always.
    """
    msg = "boom"
    raise ValueError(msg)


def test_an_exception_is_exported_with_the_record() -> None:
    """`logger.exception` carries the exception type onto the log record."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", exporter=exporter)

    try:
        _raise_value_error()
    except ValueError:
        _logger().exception("failed")
    flush_logs(1000)

    (exported,) = exporter.get_finished_logs()
    assert dict(exported.log_record.attributes or {})["exception.type"] == "ValueError"
    assert exported.log_record.severity_number == SeverityNumber.ERROR


def test_shutdown_detaches_the_bridge_and_flushes() -> None:
    """Shutting log export down exports what is batched and leaves the root logger as it was."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", exporter=exporter)
    _logger().info("last words")

    shutdown_log_export(500)

    assert [log.log_record.body for log in exporter.get_finished_logs()] == ["last words"]
    assert not any(isinstance(handler, OtlpLoggingHandler) for handler in logging.getLogger().handlers)
    assert flush_logs() is False
    shutdown_log_export()


def test_the_plain_log_exporter_is_gzipped_and_carries_the_bearer_key() -> None:
    """The OTLP log exporter gets the same gzip and bearer key as the span exporter."""
    exporter = otel._build_log_exporter(COLLECTOR_LOGS, 1000, "k-logs")
    assert exporter is not None
    recorder = _record_requests(exporter)
    provider = LoggerProvider(shutdown_on_exit=False)
    provider.add_log_record_processor(SimpleLogRecordProcessor(exporter))
    handler = OtlpLoggingHandler(provider)
    logger = _logger("tests.otlp.direct")
    logger.addHandler(handler)
    logger.propagate = False
    try:
        logger.error("over the wire")
    finally:
        logger.removeHandler(handler)
        logger.propagate = True
        provider.shutdown()

    request = recorder.requests[0]
    headers = _headers(request)
    assert headers["authorization"] == "Bearer k-logs"
    assert headers["content-encoding"] == "gzip"
    payload = ExportLogsServiceRequest.FromString(gzip.decompress(request["data"]))
    assert payload.resource_logs[0].scope_logs[0].log_records[0].body.string_value == "over the wire"


def _app_that_logs() -> FastAPI:
    """A plain app whose one route logs a record."""
    app = FastAPI()

    @app.get("/thing")
    def thing() -> dict[str, str]:
        """Log once and return a trivial payload."""
        _logger("tests.otlp.route").info("handled")
        return {"ok": "yes"}

    return app


def test_the_per_request_flush_exports_the_requests_log_records() -> None:
    """The Lambda per-request flush drains the batch, so records do not wait for the batch timer."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", exporter=exporter)

    with TestClient(TelemetryFlushMiddleware(_app_that_logs(), 1000, enabled=True)) as client:
        assert client.get("/thing").json() == {"ok": "yes"}

    assert "handled" in [log.log_record.body for log in exporter.get_finished_logs()]


def test_install_telemetry_flush_flushes_logs_with_the_budget(monkeypatch: MonkeyPatch) -> None:
    """`install_telemetry_flush` flushes logs next to spans and metrics, with the same budget."""
    calls: list[int] = []

    def record(timeout_millis: int = 30000) -> bool:
        """Record the budget the flush was given."""
        calls.append(timeout_millis)
        return True

    monkeypatch.setattr(otel, "flush_logs", record)
    app = _app_that_logs()
    install_telemetry_flush(app, timeout_millis=400, enabled=True)
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200

    assert calls == [400]


def test_a_log_flush_failure_does_not_change_the_response(monkeypatch: MonkeyPatch) -> None:
    """A log pipeline that raises on flush is logged, and the response is unchanged."""

    def boom(timeout_millis: int = 30000) -> bool:
        """Raise instead of flushing."""
        msg = "collector is down"
        raise RuntimeError(msg)

    monkeypatch.setattr(otel, "flush_logs", boom)
    with TestClient(TelemetryFlushMiddleware(_app_that_logs(), 200, enabled=True)) as client:
        response = client.get("/thing")

    assert response.status_code == 200
    assert response.json() == {"ok": "yes"}


def test_the_lifespan_shutdown_flushes_log_export(monkeypatch: MonkeyPatch) -> None:
    """The container shutdown path shuts log export down after tracing, within its budget."""
    calls: list[int | None] = []
    monkeypatch.setattr(otel, "shutdown_log_export", calls.append)
    monkeypatch.setattr(otel, "shutdown_tracing", lambda timeout_millis=None: None)

    import asyncio  # noqa: PLC0415

    asyncio.run(otel._shutdown_tracing_async(250))

    assert calls == [250]


class _Settings:
    """Settings with the secret resolver `BaseServiceSettings` has."""

    environment = "staging"
    log_level = "INFO"

    def __init__(self) -> None:
        """Start with no secrets asked for."""
        self.asked: list[str] = []

    def resolve_secret(self, name: str) -> str | None:
        """Answer every secret with a fixed value, recording the name."""
        self.asked.append(name)
        return "k-settings"


def test_composition_configures_log_export_behind_its_own_gate(monkeypatch: MonkeyPatch) -> None:
    """The domain wiring turns log export on from its own variable, resolving the key through settings."""
    monkeypatch.delenv(composition.OTLP_ENDPOINT_ENV, raising=False)
    monkeypatch.setenv(composition.OTLP_LOGS_ENDPOINT_ENV, COLLECTOR_LOGS)
    captured: dict[str, Any] = {}

    def fake(service_name: str, **kwargs: Any) -> bool:
        """Record what log export would have been configured with."""
        captured["service_name"] = service_name
        captured.update(kwargs)
        return True

    monkeypatch.setattr(otel, "configure_log_export", fake)
    settings = _Settings()

    assert composition.configure_tracing("posts", settings, registry={"posts": composition.Domain("posts")}) is False

    assert captured["service_name"] == "posts"
    assert captured["environment"] == "staging"
    assert captured["secret_resolver"](OTLP_API_KEY_SECRET) == "k-settings"
    assert settings.asked == [OTLP_API_KEY_SECRET]


def test_composition_leaves_logging_alone_without_the_logs_endpoint(monkeypatch: MonkeyPatch) -> None:
    """With the logs variable unset the domain wiring never reaches the log pipeline."""
    monkeypatch.delenv(composition.OTLP_LOGS_ENDPOINT_ENV, raising=False)
    monkeypatch.delenv(composition.OTLP_ENDPOINT_ENV, raising=False)
    called: list[str] = []
    monkeypatch.setattr(otel, "configure_log_export", lambda *args, **kwargs: called.append("logs"))

    assert (
        composition.configure_log_export("posts", _Settings(), registry={"posts": composition.Domain("posts")}) is False
    )
    assert called == []


def test_composition_passes_the_settings_resolver_to_tracing(monkeypatch: MonkeyPatch) -> None:
    """Traces to a plain collector resolve their key through the same settings."""
    monkeypatch.setenv(composition.OTLP_ENDPOINT_ENV, COLLECTOR_TRACES)
    captured: dict[str, Any] = {}

    def fake(service_name: str, **kwargs: Any) -> bool:
        """Record what tracing would have been configured with."""
        captured.update(kwargs)
        return True

    monkeypatch.setattr(otel, "configure_tracing", fake)

    assert composition.configure_tracing("posts", _Settings(), registry={"posts": composition.Domain("posts")})
    assert captured["secret_resolver"](OTLP_API_KEY_SECRET) == "k-settings"


def test_shutdown_tracing_alone_leaves_log_export_running() -> None:
    """The two pipelines are independent: shutting traces down does not detach the log bridge."""
    exporter = InMemoryLogRecordExporter()
    assert configure_log_export("svc", exporter=exporter)

    shutdown_tracing()

    assert flush_logs(500) is True


@pytest.mark.parametrize(
    ("endpoint", "sends_key"),
    [
        ("http://collector.test/v1/traces", False),
        ("https://collector.test/v1/traces", True),
        ("http://localhost:4318/v1/traces", True),
        ("http://127.0.0.1:4318/v1/traces", True),
        ("http://[::1]:4318/v1/traces", True),
    ],
)
def test_the_key_is_sent_only_over_https_or_to_loopback(
    endpoint: str,
    *,
    sends_key: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A remote plain-http collector never receives the key in cleartext; it is warned about by host."""
    with caplog.at_level(logging.WARNING, logger="webbpulse.otel"):
        assert configure_tracing("svc", endpoint=endpoint, api_key="k-transport", sample_ratio=1.0, force=True)
    recorder = _configured_span_recorder()

    _export_one_span()

    headers = _headers(recorder.requests[0])
    warnings = [record for record in caplog.records if "non-https" in record.getMessage()]
    if sends_key:
        assert headers["authorization"] == "Bearer k-transport"
        assert warnings == []
    else:
        assert "authorization" not in headers
        assert len(warnings) == 1
        assert cast("Any", warnings[0]).otlp_endpoint_host == "collector.test"
    assert "k-transport" not in caplog.text


def test_the_log_exporter_withholds_the_key_from_a_remote_http_endpoint() -> None:
    """The log exporter shares the transport check, so a plain-http collector gets no key."""
    exporter = otel._build_log_exporter("http://collector.test/v1/logs", 1000, "k-logs")
    assert exporter is not None
    recorder = _record_requests(exporter)
    provider = LoggerProvider(shutdown_on_exit=False)
    provider.add_log_record_processor(SimpleLogRecordProcessor(exporter))
    logger = _logger("tests.otlp.cleartext")
    handler = OtlpLoggingHandler(provider)
    logger.addHandler(handler)
    logger.propagate = False
    try:
        logger.error("no key please")
    finally:
        logger.removeHandler(handler)
        logger.propagate = True
        provider.shutdown()

    assert "authorization" not in _headers(recorder.requests[0])


def test_the_configured_notice_is_not_exported_even_at_info() -> None:
    """The startup notice is logged before the bridge attaches, so an INFO-level logger never exports it."""
    otel_logger = logging.getLogger("webbpulse.otel")
    previous = otel_logger.level
    otel_logger.setLevel(logging.INFO)
    try:
        exporter = InMemoryLogRecordExporter()
        assert configure_log_export("svc", exporter=exporter)
        _logger().warning("only")
        assert flush_logs(1000) is True
        assert [log.log_record.body for log in exporter.get_finished_logs()] == ["only"]
    finally:
        otel_logger.setLevel(previous)
