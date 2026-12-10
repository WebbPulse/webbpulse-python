"""Tests for `webbpulse.lambda_entry`.

Port resolution is covered closely: binding a port the Web Adapter is not polling
presents as a readiness check that never passes, with no application logs at all.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind
from pytest import LogCaptureFixture, MonkeyPatch

from webbpulse import lambda_entry, otel
from webbpulse.lambda_entry import (
    ADAPTER_IMAGE,
    AWS_LWA_PORT_ENV,
    DEFAULT_PORT,
    is_lambda,
    resolve_port,
    run_uvicorn,
)
from webbpulse.otel import TailSamplingSpanProcessor, shutdown_tracing

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Iterator, Mapping, Sequence

    from fastapi import FastAPI
    from opentelemetry.sdk.trace import ReadableSpan
    from starlette.types import ASGIApp


@pytest.fixture(autouse=True)
def _clear_port_environment(monkeypatch: MonkeyPatch) -> None:
    """Neither variable may leak in from the surrounding shell."""
    monkeypatch.delenv(AWS_LWA_PORT_ENV, raising=False)
    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)


def test_the_default_port_is_the_adapters_default() -> None:
    """The adapter's documented default for AWS_LWA_PORT is 8080."""
    assert DEFAULT_PORT == 8080
    assert resolve_port() == 8080


def test_aws_lwa_port_wins(monkeypatch: MonkeyPatch) -> None:
    """AWS_LWA_PORT sets the resolved port."""
    monkeypatch.setenv(AWS_LWA_PORT_ENV, "9000")
    assert resolve_port() == 9000


def test_port_is_the_documented_fallback(monkeypatch: MonkeyPatch) -> None:
    """The adapter reads AWS_LWA_PORT and falls back to PORT, which is not deprecated."""
    monkeypatch.setenv("PORT", "7000")
    assert resolve_port() == 7000


def test_aws_lwa_port_takes_precedence_over_port(monkeypatch: MonkeyPatch) -> None:
    """With both set, AWS_LWA_PORT wins over PORT."""
    monkeypatch.setenv(AWS_LWA_PORT_ENV, "9000")
    monkeypatch.setenv("PORT", "7000")
    assert resolve_port() == 9000, "AWS_LWA_PORT is the adapter's own variable and wins"


def test_a_non_numeric_port_is_ignored_and_warned(monkeypatch: MonkeyPatch, caplog: LogCaptureFixture) -> None:
    """A non-numeric port falls back to the default and logs a warning instead of crashing."""
    monkeypatch.setenv(AWS_LWA_PORT_ENV, "not-a-port")
    with caplog.at_level("WARNING"):
        assert resolve_port() == DEFAULT_PORT
    assert "not an integer" in caplog.text


def test_an_empty_port_falls_through(monkeypatch: MonkeyPatch) -> None:
    """A blank AWS_LWA_PORT falls through to PORT."""
    monkeypatch.setenv(AWS_LWA_PORT_ENV, "   ")
    monkeypatch.setenv("PORT", "7001")
    assert resolve_port() == 7001


def test_an_explicit_default_is_honoured() -> None:
    """With no environment set, `resolve_port` returns the caller's default."""
    assert resolve_port(default=1234) == 1234


def test_is_lambda_reads_the_function_name(monkeypatch: MonkeyPatch) -> None:
    """`is_lambda` is true only when AWS_LAMBDA_FUNCTION_NAME is set."""
    assert is_lambda() is False
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "webbpulse-staging-posts")
    assert is_lambda() is True


def test_the_adapter_image_is_pinned_to_an_exact_version() -> None:
    """An unpinned or `latest` adapter would change under the service without a deploy."""
    assert ADAPTER_IMAGE == "public.ecr.aws/awsguru/aws-lambda-adapter:1.0.1"
    tag = ADAPTER_IMAGE.rsplit(":", 1)[1]
    assert tag != "latest"
    assert all(part.isdigit() for part in tag.split(".")), "the tag must be a version"


def test_run_uvicorn_binds_the_resolved_port(monkeypatch: MonkeyPatch) -> None:
    """The port uvicorn binds must be the one the adapter polls, or nothing ever starts."""
    captured: dict[str, Any] = {}

    def fake_run(app: Any, **kwargs: Any) -> None:
        """Record the arguments `run_uvicorn` passes to uvicorn."""
        captured["app"] = app
        captured.update(kwargs)

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", fake_run)
    monkeypatch.setenv(AWS_LWA_PORT_ENV, "9100")

    run_uvicorn("myapp:app")

    assert captured["app"] == "myapp:app"
    assert captured["port"] == 9100
    assert captured["host"] == "0.0.0.0"
    assert captured["log_config"] is None
    assert captured["access_log"] is False


def test_run_uvicorn_accepts_an_explicit_port_and_extra_kwargs(monkeypatch: MonkeyPatch) -> None:
    """An explicit port and extra kwargs are passed through to uvicorn."""
    captured: dict[str, Any] = {}

    def fake_run(app: Any, **kwargs: Any) -> None:
        """Record the keyword arguments `run_uvicorn` passes to uvicorn."""
        captured.update(kwargs)

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", fake_run)
    monkeypatch.setenv(AWS_LWA_PORT_ENV, "9100")

    run_uvicorn("myapp:app", port=5555, access_log=True, timeout_keep_alive=65)

    assert captured["port"] == 5555, "an explicit port overrides the environment"
    assert captured["access_log"] is True, "a caller may opt the access log back in"
    assert captured["timeout_keep_alive"] == 65


def test_the_module_docstring_documents_the_pinned_adapter_image() -> None:
    """The README and the Dockerfile snippet must not drift from ADAPTER_IMAGE."""
    docstring = lambda_entry.__doc__ or ""
    assert ADAPTER_IMAGE in docstring
    assert "/opt/extensions/lambda-adapter" in docstring


@pytest.fixture
def tail_pipeline() -> Iterator[tuple[InMemorySpanExporter, TailSamplingSpanProcessor]]:
    """Install a real tail sampling pipeline exporting into memory, and tear it down after.

    Yields:
        The in-memory exporter and the processor `flush_tracing` drains.
    """
    from opentelemetry import trace
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    exporter = InMemorySpanExporter()
    processor = TailSamplingSpanProcessor(exporter, sample_ratio=1.0)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))
    _reset_tracing()
    trace.set_tracer_provider(provider)
    otel._PROCESSOR = processor
    yield exporter, processor
    shutdown_tracing()
    _reset_tracing()


def _reset_tracing() -> None:
    """Return the process-global tracer provider and this package's tracing state to cold start."""
    from opentelemetry import trace

    otel._CONFIGURED = False
    otel._PROCESSOR = None
    otel._DROP_PARENTLESS_AWS_CALLS.clear()
    otel._SHUTTING_DOWN.clear()
    trace._TRACER_PROVIDER = None
    trace._TRACER_PROVIDER_SET_ONCE._done = False


def _serve(monkeypatch: MonkeyPatch, app: FastAPI) -> ASGIApp:
    """Run `app` through `run_uvicorn` with uvicorn stubbed, returning what it would have served.

    Args:
        monkeypatch: The test's monkeypatch fixture.
        app: The application handed to `run_uvicorn`.

    Returns:
        The ASGI application uvicorn was asked to serve.
    """
    import uvicorn

    served: list[ASGIApp] = []

    def fake_run(target: ASGIApp, **kwargs: object) -> None:
        """Record the application instead of binding a port."""
        del kwargs
        served.append(target)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    run_uvicorn(app)
    assert len(served) == 1
    return served[0]


def _stream_batch() -> dict[str, list[dict[str, object]]]:
    """One DynamoDB Streams record, shaped the way the adapter posts it to the pass-through path."""
    return {
        "Records": [
            {
                "eventID": "1",
                "eventName": "INSERT",
                "eventSourceARN": "arn:aws:dynamodb:us-west-2:123456789012:table/votes/stream/2026",
                "dynamodb": {"SequenceNumber": "100", "NewImage": {"pk": {"S": "vote#1"}}},
            }
        ]
    }


def _consumer_recording_a_span(span_name: str) -> FastAPI:
    """An uninstrumented consumer whose record handler records one span, as an AWS SDK call does.

    Args:
        span_name: The name of the span each record produces.

    Returns:
        The consumer application, built the way a worker builds it: without `instrument_fastapi`.
    """
    from opentelemetry import trace

    from webbpulse.events import stream_consumer_app

    def handle(record: Mapping[str, object]) -> None:
        """Record one span for the record, standing in for the consumer's DynamoDB write."""
        del record
        with trace.get_tracer("worker-test").start_as_current_span(span_name):
            pass

    return stream_consumer_app(handle, title="Worker")


def _trace_ids(spans: Sequence[ReadableSpan]) -> set[int]:
    """The distinct trace ids among exported spans.

    Args:
        spans: The exported spans.

    Returns:
        One id per exported trace.
    """
    return {span.context.trace_id for span in spans if span.context is not None}


@pytest.fixture
def _default_events_path(monkeypatch: MonkeyPatch) -> None:
    """Mount the consumer at the adapter's default pass-through path, `/events`."""
    from webbpulse.events import APP_EVENTS_PATH_ENV, EVENTS_PATH_ENV, LWA_PASS_THROUGH_PATH_ENV

    for name in (EVENTS_PATH_ENV, APP_EVENTS_PATH_ENV, LWA_PASS_THROUGH_PATH_ENV):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.usefixtures("_default_events_path")
def test_a_pass_through_batch_flushes_its_trace_before_the_response_on_lambda(
    monkeypatch: MonkeyPatch,
    tail_pipeline: tuple[InMemorySpanExporter, TailSamplingSpanProcessor],
) -> None:
    """A finished worker batch is exported by its own request, not left for the age bound to evict."""
    from fastapi.testclient import TestClient

    exporter, processor = tail_pipeline
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "carmodpicker-staging-worker")
    served = _serve(monkeypatch, _consumer_recording_a_span("dynamodb.put_item"))

    with TestClient(served) as client:
        response = client.post("/events", json=_stream_batch())
        assert response.status_code == 200
        assert response.json() == {"batchItemFailures": []}
        spans = exporter.get_finished_spans()
        assert "dynamodb.put_item" in [span.name for span in spans], (
            "the batch's finished trace was still buffered when its response returned"
        )
        assert any(span.kind is SpanKind.SERVER for span in spans), "the batch's server span was not exported"
        assert len(_trace_ids(spans)) == 1, "the batch's spans belong to one trace"

    assert processor.evicted_traces == 0


@pytest.mark.usefixtures("_default_events_path")
def test_every_pass_through_batch_flushes_its_own_trace(
    monkeypatch: MonkeyPatch,
    tail_pipeline: tuple[InMemorySpanExporter, TailSamplingSpanProcessor],
) -> None:
    """Each batch's request ends in a flush, so traces never pile up across warm invocations."""
    from fastapi.testclient import TestClient

    exporter, _ = tail_pipeline
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "carmodpicker-staging-worker")
    served = _serve(monkeypatch, _consumer_recording_a_span("sqs.batch"))

    with TestClient(served) as client:
        for expected in (1, 2, 3):
            assert client.post("/events", json=_stream_batch()).status_code == 200
            assert len(_trace_ids(exporter.get_finished_spans())) == expected


@pytest.mark.usefixtures("_default_events_path")
def test_a_pass_through_batch_is_not_flushed_per_request_off_lambda(
    monkeypatch: MonkeyPatch,
    tail_pipeline: tuple[InMemorySpanExporter, TailSamplingSpanProcessor],
) -> None:
    """A long-lived server exports on its own schedule, so serving it adds no per-request flush."""
    from fastapi.testclient import TestClient

    exporter, _ = tail_pipeline
    served = _serve(monkeypatch, _consumer_recording_a_span("dynamodb.put_item"))

    with TestClient(served) as client:
        assert client.post("/events", json=_stream_batch()).status_code == 200
        assert exporter.get_finished_spans() == ()


def test_an_instrumented_app_is_flushed_once_per_request_and_keeps_its_server_span(
    monkeypatch: MonkeyPatch,
    tail_pipeline: tuple[InMemorySpanExporter, TailSamplingSpanProcessor],
) -> None:
    """Serving an app `instrument_fastapi` already wrapped neither doubles the flush nor drops the server span."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from webbpulse.otel import instrument_fastapi

    exporter, _ = tail_pipeline
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "carmodpicker-staging-api")
    app = FastAPI()

    @app.get("/thing")
    def thing() -> dict[str, str]:
        """Return a trivial payload."""
        return {"ok": "yes"}

    instrument_fastapi(app, excluded_urls="", flush_on_shutdown=False)
    flushes: list[int] = []
    real_flush = otel.flush_tracing

    def counting_flush(timeout_millis: int = 30000) -> bool:
        """Count each flush, then flush for real."""
        flushes.append(timeout_millis)
        return real_flush(timeout_millis)

    monkeypatch.setattr(otel, "flush_tracing", counting_flush)
    served = _serve(monkeypatch, app)

    with TestClient(served) as client:
        assert client.get("/thing").status_code == 200

    assert len(flushes) == 1
    assert any("/thing" in span.name for span in exporter.get_finished_spans())
