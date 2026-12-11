"""Tests for `webbpulse.otel`."""

from __future__ import annotations

import logging
import math
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, ClassVar, cast

import pytest
from opentelemetry import trace as trace_api
from pytest import MonkeyPatch

from webbpulse import otel
from webbpulse.otel import (
    OTEL_DISABLED_ENV,
    SAMPLE_RATIO_ENV,
    SHUTDOWN_FLUSH_TIMEOUT_ENV,
    TailSamplingSpanProcessor,
    TelemetryFlushMiddleware,
    configure_tracing,
    flush_metrics,
    flush_tracing,
    install_telemetry_flush,
    is_tracing_enabled,
    resolve_sample_ratio,
    resolve_shutdown_flush_timeout,
    shutdown_tracing,
    xray_otlp_endpoint,
)


def _clear_global_tracer_provider() -> None:
    """Reset the set-once global tracer provider so the next install actually takes effect."""
    from opentelemetry import trace

    trace._TRACER_PROVIDER = None
    trace._TRACER_PROVIDER_SET_ONCE._done = False


def _reset_shutdown_state() -> None:
    """Close the teardown window a previous test opened.

    A real process only shuts down once, so the flag is deliberately global and never cleared
    in production. Tests need it back to its cold-start state.
    """
    otel._SHUTTING_DOWN.clear()
    otel._EXPORTER_DEMOTE_FILTER.forced = False


@pytest.fixture(autouse=True)
def _reset_provider() -> Any:
    """The tracer provider is a process global, so each test starts from a clean one."""
    otel._CONFIGURED = False
    otel._PROCESSOR = None
    otel._DROP_PARENTLESS_AWS_CALLS.clear()
    _reset_shutdown_state()
    _clear_global_tracer_provider()
    yield
    otel._CONFIGURED = False
    otel._PROCESSOR = None
    otel._DROP_PARENTLESS_AWS_CALLS.clear()
    _reset_shutdown_state()
    _clear_global_tracer_provider()


@pytest.fixture(autouse=True)
def _clear_sampling_env(monkeypatch: MonkeyPatch) -> None:
    """Each test starts from an environment with no sampling configuration in it."""
    for name in (
        SAMPLE_RATIO_ENV,
        SHUTDOWN_FLUSH_TIMEOUT_ENV,
        "OTEL_TRACES_SAMPLER",
        "OTEL_TRACES_SAMPLER_ARG",
    ):
        monkeypatch.delenv(name, raising=False)


def test_the_xray_endpoint_matches_the_documented_shape() -> None:
    """`https://xray.<region>.amazonaws.com/v1/traces`, per the CloudWatch OTLP endpoint docs."""
    assert xray_otlp_endpoint("us-west-2") == "https://xray.us-west-2.amazonaws.com/v1/traces"


def test_the_endpoint_region_comes_from_the_lambda_environment(monkeypatch: MonkeyPatch) -> None:
    """`AWS_REGION` picks the region in the generated X-Ray endpoint."""
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    assert xray_otlp_endpoint() == "https://xray.eu-west-1.amazonaws.com/v1/traces"


def test_the_endpoint_defaults_to_the_only_region_this_estate_uses(
    monkeypatch: MonkeyPatch,
) -> None:
    """With no region in the environment the endpoint falls back to us-west-2."""
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    assert xray_otlp_endpoint() == "https://xray.us-west-2.amazonaws.com/v1/traces"


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on"])
def test_tracing_can_be_disabled_by_env_var(monkeypatch: MonkeyPatch, value: str) -> None:
    """Every truthy spelling of the disable variable turns tracing off."""
    monkeypatch.setenv(OTEL_DISABLED_ENV, value)
    assert is_tracing_enabled() is False


def test_the_specification_disable_flag_is_honoured(monkeypatch: MonkeyPatch) -> None:
    """`OTEL_SDK_DISABLED` is defined by the OpenTelemetry specification itself."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.setenv("OTEL_SDK_DISABLED", "true")
    assert is_tracing_enabled() is False


def test_tracing_is_enabled_by_default(monkeypatch: MonkeyPatch) -> None:
    """With neither disable variable set, tracing is on."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.delenv("OTEL_SDK_DISABLED", raising=False)
    assert is_tracing_enabled() is True


def test_configure_tracing_is_a_no_op_when_disabled(monkeypatch: MonkeyPatch) -> None:
    """`configure_tracing` reports False and installs nothing when tracing is disabled."""
    monkeypatch.setenv(OTEL_DISABLED_ENV, "1")
    assert configure_tracing("posts") is False


def test_configure_tracing_installs_a_provider(monkeypatch: MonkeyPatch) -> None:
    """The installed provider carries the service, namespace and environment attributes."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.delenv("OTEL_SDK_DISABLED", raising=False)

    assert configure_tracing("posts", environment="staging") is True

    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider

    provider = trace.get_tracer_provider()
    assert isinstance(provider, TracerProvider)

    attributes = provider.resource.attributes
    assert attributes["service.name"] == "posts"
    assert attributes["service.namespace"] == "webbpulse"
    assert attributes["deployment.environment.name"] == "staging"
    assert attributes["deployment.environment"] == "staging"

    shutdown_tracing()


def test_configure_tracing_is_idempotent(monkeypatch: MonkeyPatch) -> None:
    """A second BatchSpanProcessor would double-export every span."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    assert configure_tracing("posts") is True
    assert configure_tracing("posts") is False
    shutdown_tracing()


def test_lambda_resource_attributes_are_detected(monkeypatch: MonkeyPatch) -> None:
    """The Lambda function name and version become `faas.name` and `faas.version`."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "webbpulse-staging-posts")
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_VERSION", "7")

    configure_tracing("posts")

    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider

    provider = trace.get_tracer_provider()
    assert isinstance(provider, TracerProvider)
    assert provider.resource.attributes["faas.name"] == "webbpulse-staging-posts"
    assert provider.resource.attributes["faas.version"] == "7"
    shutdown_tracing()


def test_custom_resource_attributes_win(monkeypatch: MonkeyPatch) -> None:
    """Attributes passed to `configure_tracing` land on the resource."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    configure_tracing("posts", resource_attributes={"service.version": "2.1.0"})

    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider

    provider = trace.get_tracer_provider()
    assert isinstance(provider, TracerProvider)
    assert provider.resource.attributes["service.version"] == "2.1.0"
    shutdown_tracing()


def _without_adot_distro(monkeypatch: MonkeyPatch) -> None:
    """Make the ADOT distro import fail the way a minimal install does."""
    import builtins

    real_import = builtins.__import__

    def fake_import(name: str, *args: object, **kwargs: object) -> object:
        """Raise ImportError for the distro, delegating everything else."""
        if name.startswith("amazon.opentelemetry"):
            msg = f"No module named {name!r}"
            raise ImportError(msg)
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(builtins, "__import__", fake_import)


def test_an_unsigned_xray_export_warns(monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """Without the distro an X-Ray endpoint warns about SigV4 and still returns a usable exporter."""
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    _without_adot_distro(monkeypatch)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        exporter = otel._build_span_exporter("https://xray.us-west-2.amazonaws.com/v1/traces", 1000)

    assert any("SigV4" in record.message for record in caplog.records)
    assert any("aws-otel" in record.message for record in caplog.records)
    assert type(exporter) is OTLPSpanExporter


def test_an_xray_endpoint_gets_the_signing_exporter() -> None:
    """The whole point of the extra: X-Ray must get the SigV4 subclass, not the plain one."""
    from amazon.opentelemetry.distro.exporter.otlp.aws.traces.otlp_aws_span_exporter import (
        OTLPAwsSpanExporter,
    )

    exporter = otel._build_span_exporter("https://xray.eu-west-1.amazonaws.com/v1/traces", 1000)

    assert isinstance(exporter, OTLPAwsSpanExporter)


def test_no_warning_when_the_distro_is_present(caplog: pytest.LogCaptureFixture) -> None:
    """With the distro installed, building an X-Ray exporter emits no SigV4 warning."""
    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        otel._build_span_exporter("https://xray.us-west-2.amazonaws.com/v1/traces", 1000)

    assert not [r for r in caplog.records if "SigV4" in r.message]


def test_a_non_aws_endpoint_gets_the_plain_exporter(monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """A local collector needs no SigV4, so it must not be signed and must not warn."""
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    _without_adot_distro(monkeypatch)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        exporter = otel._build_span_exporter("http://localhost:4318/v1/traces", 1000)

    assert type(exporter) is OTLPSpanExporter
    assert not [r for r in caplog.records if "SigV4" in r.message]


def test_the_signing_region_comes_from_the_endpoint(monkeypatch: MonkeyPatch) -> None:
    """An explicit cross-region endpoint must be signed for its own region, not AWS_REGION."""
    monkeypatch.setenv("AWS_REGION", "us-west-2")

    assert otel._region_for_endpoint("https://xray.eu-west-1.amazonaws.com/v1/traces") == "eu-west-1"


def test_the_signing_region_falls_back_to_the_environment(monkeypatch: MonkeyPatch) -> None:
    """An endpoint with no region in its host is signed for `AWS_REGION`."""
    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)

    assert otel._region_for_endpoint("https://otlp.example.com/v1/traces") == "ap-southeast-2"


def test_instrumenting_an_app_does_not_break_it(monkeypatch: MonkeyPatch) -> None:
    """An instrumented app still serves `/health` normally."""
    from fastapi.testclient import TestClient

    from webbpulse.http import create_app

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    configure_tracing("posts")
    app = create_app(service_name="posts")

    assert TestClient(app).get("/health").status_code == 200
    shutdown_tracing()


def test_instrumenting_is_skipped_when_disabled(monkeypatch: MonkeyPatch) -> None:
    """`instrument_fastapi` neither raises nor installs anything when tracing is disabled."""
    from fastapi import FastAPI

    from webbpulse.otel import instrument_fastapi

    monkeypatch.setenv(OTEL_DISABLED_ENV, "1")
    instrument_fastapi(FastAPI())


def _tail_harness(ratio: float, **kwargs: Any) -> tuple[Any, TailSamplingSpanProcessor, Any]:
    """An in-memory exporter, the processor under test, and a tracer feeding it."""
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    exporter = InMemorySpanExporter()
    processor = TailSamplingSpanProcessor(exporter, sample_ratio=ratio, **kwargs)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))
    return exporter, processor, provider.get_tracer("test")


def test_an_error_trace_is_kept_even_at_ratio_zero() -> None:
    """The whole point of the tail step. At 0.0 a ratio decision keeps nothing."""
    from opentelemetry.trace import Status, StatusCode

    exporter, processor, tracer = _tail_harness(0.0)

    with tracer.start_as_current_span("failing") as span:
        span.set_status(Status(StatusCode.ERROR))
    processor.force_flush()

    assert [s.name for s in exporter.get_finished_spans()] == ["failing"]
    assert processor.exported_traces == 1
    assert processor.sampled_out_traces == 0


def test_an_exception_event_keeps_a_trace_without_an_error_status() -> None:
    """A recorded exception event keeps the trace even when the status is not ERROR."""
    exporter, processor, tracer = _tail_harness(0.0)

    with pytest.raises(ValueError, match="boom"), tracer.start_as_current_span("calling"):
        msg = "boom"
        raise ValueError(msg)
    processor.force_flush()

    exported = exporter.get_finished_spans()
    assert [s.name for s in exported] == ["calling"]
    assert any(event.name == "exception" for event in exported[0].events)


def test_an_exception_event_alone_is_enough(monkeypatch: MonkeyPatch) -> None:
    """A span carrying only the event, with an unset status, still keeps its trace."""
    from opentelemetry.trace import StatusCode

    exporter, processor, tracer = _tail_harness(0.0)

    span = tracer.start_span("recorded")
    span.record_exception(RuntimeError("noted"))
    span.end()
    processor.force_flush()

    exported = exporter.get_finished_spans()
    assert len(exported) == 1
    assert exported[0].status.status_code is not StatusCode.ERROR


def test_a_non_error_trace_is_dropped_at_ratio_zero() -> None:
    """At ratio 0.0 a healthy trace is sampled out and nothing is exported."""
    exporter, processor, tracer = _tail_harness(0.0)

    with tracer.start_as_current_span("healthy"):
        pass
    processor.force_flush()

    assert exporter.get_finished_spans() == ()
    assert processor.sampled_out_traces == 1
    assert processor.exported_traces == 0


def test_a_non_error_trace_is_kept_at_ratio_one() -> None:
    """At ratio 1.0 a healthy trace is exported."""
    exporter, processor, tracer = _tail_harness(1.0)

    with tracer.start_as_current_span("healthy"):
        pass
    processor.force_flush()

    assert [s.name for s in exporter.get_finished_spans()] == ["healthy"]
    assert processor.exported_traces == 1


def test_an_error_keeps_every_span_in_its_trace() -> None:
    """A trace is kept or dropped whole. A root plus its children arrive together."""
    from opentelemetry.trace import Status, StatusCode

    exporter, processor, tracer = _tail_harness(0.0)

    with tracer.start_as_current_span("root"):
        with tracer.start_as_current_span("child-ok"):
            pass
        with tracer.start_as_current_span("child-bad") as bad:
            bad.set_status(Status(StatusCode.ERROR))
    processor.force_flush()

    assert {s.name for s in exporter.get_finished_spans()} == {"root", "child-ok", "child-bad"}


def test_errors_can_be_opted_out_of() -> None:
    """`always_sample_errors=False` reduces the processor to pure ratio sampling."""
    from opentelemetry.trace import Status, StatusCode

    exporter, processor, tracer = _tail_harness(0.0, always_sample_errors=False)

    with tracer.start_as_current_span("failing") as span:
        span.set_status(Status(StatusCode.ERROR))
    processor.force_flush()

    assert exporter.get_finished_spans() == ()
    assert processor.sampled_out_traces == 1


def test_nothing_is_exported_before_a_flush() -> None:
    """An ended span stays buffered until a flush, so the flush is mandatory."""
    exporter, processor, tracer = _tail_harness(1.0)

    with tracer.start_as_current_span("healthy"):
        pass

    assert exporter.get_finished_spans() == ()
    processor.force_flush()
    assert len(exporter.get_finished_spans()) == 1


def test_the_bound_matches_the_sdk_sampler() -> None:
    """The tail decision has to agree with `TraceIdRatioBased` or it stops composing."""
    from opentelemetry.sdk.trace.sampling import TraceIdRatioBased

    for ratio in (0.0, 0.05, 0.1, 0.5, 1.0):
        assert otel._ratio_bound(ratio) == TraceIdRatioBased.get_bound_for_rate(ratio)


def test_the_keep_decision_matches_the_sdk_sampler() -> None:
    """Same arithmetic, span by span, across a spread of trace ids."""
    from opentelemetry.sdk.trace.sampling import Decision, TraceIdRatioBased

    sampler = TraceIdRatioBased(0.5)
    bound = otel._ratio_bound(0.5)

    for trace_id in (1, 2**63 - 1, 2**63, 2**64 - 1, 2**127, 0xDEADBEEF):
        sdk_decision = sampler.should_sample(None, trace_id, "span").decision
        expected = sdk_decision is Decision.RECORD_AND_SAMPLE
        assert otel._trace_id_is_sampled(trace_id, bound) is expected


def test_the_decision_at_half_is_deterministic_by_trace_id() -> None:
    """The same trace id always lands the same way, and the split is by the low 64 bits."""
    bound = otel._ratio_bound(0.5)

    assert otel._trace_id_is_sampled(0x0000_0000_0000_0001, bound) is True
    assert otel._trace_id_is_sampled((1 << 63) - 1, bound) is True
    assert otel._trace_id_is_sampled(1 << 63, bound) is False
    assert otel._trace_id_is_sampled((1 << 64) - 1, bound) is False
    assert otel._trace_id_is_sampled((0xFFFF_FFFF_FFFF_FFFF << 64) | 1, bound) is True


def test_a_trace_kept_at_a_low_ratio_is_kept_at_a_higher_one() -> None:
    """The bound is monotonic, so raising the ratio only ever adds traces."""
    low, high = otel._ratio_bound(0.1), otel._ratio_bound(0.5)
    kept_at_low = [i for i in range(0, 1 << 64, 1 << 55) if otel._trace_id_is_sampled(i, low)]

    assert kept_at_low
    assert all(otel._trace_id_is_sampled(i, high) for i in kept_at_low)


def test_a_trace_over_the_cap_is_exported_by_default() -> None:
    """`on_overflow="export"` keeps the outlier, which is the useful bias for a big trace."""
    exporter, processor, tracer = _tail_harness(0.0, max_spans_per_trace=3)

    with tracer.start_as_current_span("root"):
        for i in range(6):
            with tracer.start_as_current_span(f"child-{i}"):
                pass
    processor.force_flush()

    assert len(exporter.get_finished_spans()) == 7
    assert processor.dropped_traces == 0


def test_a_trace_over_the_cap_can_be_dropped_with_a_counter() -> None:
    """`on_overflow="drop"` discards the trace even at ratio 1.0 and counts it."""
    exporter, processor, tracer = _tail_harness(1.0, max_spans_per_trace=3, on_overflow="drop")

    with tracer.start_as_current_span("root"):
        for i in range(6):
            with tracer.start_as_current_span(f"child-{i}"):
                pass
    processor.force_flush()

    assert exporter.get_finished_spans() == ()
    assert processor.dropped_traces == 1


def test_the_buffer_never_grows_past_the_cap() -> None:
    """The memory bound is the claim being tested, so assert on the buffer itself."""
    _, processor, tracer = _tail_harness(1.0, max_spans_per_trace=4, on_overflow="drop")

    with tracer.start_as_current_span("root"):
        for i in range(20):
            with tracer.start_as_current_span(f"child-{i}"):
                pass

    assert all(len(buffer) <= 4 for buffer in processor._buffers.values())


def test_a_trace_under_the_cap_is_unaffected() -> None:
    """A trace smaller than the cap is exported whole and nothing is dropped."""
    exporter, processor, tracer = _tail_harness(1.0, max_spans_per_trace=100)

    with tracer.start_as_current_span("root"), tracer.start_as_current_span("child"):
        pass
    processor.force_flush()

    assert len(exporter.get_finished_spans()) == 2
    assert processor.dropped_traces == 0


def test_traces_are_decided_independently() -> None:
    """One trace overflowing must not resolve another one."""
    exporter, processor, tracer = _tail_harness(1.0, max_spans_per_trace=2, on_overflow="drop")

    with tracer.start_as_current_span("big"):
        for i in range(5):
            with tracer.start_as_current_span(f"child-{i}"):
                pass
    with tracer.start_as_current_span("small"):
        pass
    processor.force_flush()

    assert [s.name for s in exporter.get_finished_spans()] == ["small"]
    assert processor.dropped_traces == 1


def test_the_constructor_rejects_nonsense() -> None:
    """Out of range ratio, zero span cap and an unknown overflow mode each raise ValueError."""
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    with pytest.raises(ValueError, match="sample_ratio"):
        TailSamplingSpanProcessor(exporter, sample_ratio=1.5)
    with pytest.raises(ValueError, match="max_spans_per_trace"):
        TailSamplingSpanProcessor(exporter, max_spans_per_trace=0)
    with pytest.raises(ValueError, match="on_overflow"):
        TailSamplingSpanProcessor(exporter, on_overflow="explode")  # type: ignore[arg-type]


def test_shutdown_flushes_what_is_buffered() -> None:
    """The container shutdown path must not lose a trace that was already decided keep."""
    exporter, processor, tracer = _tail_harness(1.0)

    with tracer.start_as_current_span("healthy"):
        pass
    processor.shutdown()

    assert len(exporter.get_finished_spans()) == 1


def test_an_exporter_that_raises_does_not_break_the_request() -> None:
    """A failing exporter must never surface as a 500 on the request that produced the span."""
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.export import SpanExporter
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    class Exploding(SpanExporter):
        """A span exporter whose `export` always raises."""

        def export(self, spans: Any) -> Any:
            """Raise instead of exporting."""
            msg = "network gone"
            raise RuntimeError(msg)

    processor = TailSamplingSpanProcessor(Exploding(), sample_ratio=1.0)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))

    with provider.get_tracer("test").start_as_current_span("healthy"):
        pass
    assert processor.force_flush() is True


def test_the_ratio_defaults_to_keeping_everything() -> None:
    """A service with nothing configured should not silently lose traces."""
    assert resolve_sample_ratio() == 1.0


def test_an_explicit_ratio_wins_over_the_environment(monkeypatch: MonkeyPatch) -> None:
    """An argument beats `SAMPLE_RATIO_ENV`."""
    monkeypatch.setenv(SAMPLE_RATIO_ENV, "0.5")
    assert resolve_sample_ratio(0.1) == 0.1


def test_an_explicit_ratio_out_of_range_is_a_programming_error() -> None:
    """An argument is code, so it raises. An environment variable is config, so it warns."""
    with pytest.raises(ValueError, match="sample_ratio"):
        resolve_sample_ratio(1.5)


def test_the_package_env_var_sets_the_ratio(monkeypatch: MonkeyPatch) -> None:
    """This is the variable Terraform sets: 1.0 on staging, 0.1 on production."""
    monkeypatch.setenv(SAMPLE_RATIO_ENV, "0.1")
    assert resolve_sample_ratio() == 0.1


def test_the_sampler_arg_is_the_fallback_under_a_ratio_sampler(monkeypatch: MonkeyPatch) -> None:
    """A service already configured the OpenTelemetry way keeps its ratio."""
    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "parentbased_traceidratio")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER_ARG", "0.25")
    assert resolve_sample_ratio() == 0.25


def test_the_bare_ratio_sampler_name_is_honoured_too(monkeypatch: MonkeyPatch) -> None:
    """`traceidratio` without the parentbased prefix also supplies the ratio."""
    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "traceidratio")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER_ARG", "0.4")
    assert resolve_sample_ratio() == 0.4


def test_the_sampler_arg_is_ignored_under_a_non_ratio_sampler(monkeypatch: MonkeyPatch) -> None:
    """Under `always_on` the arg is meaningless, and reading it would invent a ratio."""
    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "always_on")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER_ARG", "0.01")
    assert resolve_sample_ratio() == 1.0


def test_the_package_env_var_beats_the_sampler_arg(monkeypatch: MonkeyPatch) -> None:
    """`SAMPLE_RATIO_ENV` takes precedence over `OTEL_TRACES_SAMPLER_ARG`."""
    monkeypatch.setenv(SAMPLE_RATIO_ENV, "0.9")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "traceidratio")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER_ARG", "0.01")
    assert resolve_sample_ratio() == 0.9


@pytest.mark.parametrize("value", ["not-a-number", "-0.5", "2.0", ""])
def test_an_unusable_ratio_degrades_to_keeping_everything(monkeypatch: MonkeyPatch, value: str) -> None:
    """A typo in a Terraform variable should cost money, not availability."""
    monkeypatch.setenv(SAMPLE_RATIO_ENV, value)
    assert resolve_sample_ratio() == 1.0


def test_a_bad_package_var_still_falls_through_to_the_sampler_arg(
    monkeypatch: MonkeyPatch,
) -> None:
    """An unparseable package variable falls back to the sampler arg rather than to 1.0."""
    monkeypatch.setenv(SAMPLE_RATIO_ENV, "banana")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "traceidratio")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER_ARG", "0.3")
    assert resolve_sample_ratio() == 0.3


def test_configure_tracing_installs_an_always_on_sampler(monkeypatch: MonkeyPatch) -> None:
    """The head sampler must not pre-drop, or "errors are always sampled" is a lie."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "parentbased_traceidratio")
    monkeypatch.setenv("OTEL_TRACES_SAMPLER_ARG", "0.0")

    assert configure_tracing("posts") is True

    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.sampling import Decision, ParentBased

    provider = trace.get_tracer_provider()
    assert isinstance(provider, TracerProvider)
    assert isinstance(provider.sampler, ParentBased)
    for trace_id in (1, 1 << 63, (1 << 128) - 1):
        result = provider.sampler.should_sample(None, trace_id, "request")
        assert result.decision is Decision.RECORD_AND_SAMPLE

    assert otel._PROCESSOR is not None
    assert otel._PROCESSOR.sample_ratio == 0.0
    shutdown_tracing()


def test_configure_tracing_takes_the_ratio_as_a_keyword(monkeypatch: MonkeyPatch) -> None:
    """`sample_ratio` and `always_sample_errors` reach the installed processor."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)

    configure_tracing("posts", sample_ratio=0.1, always_sample_errors=False)

    assert otel._PROCESSOR is not None
    assert otel._PROCESSOR.sample_ratio == 0.1
    assert otel._PROCESSOR._always_sample_errors is False
    shutdown_tracing()


def test_configure_tracing_registers_exactly_one_processor(monkeypatch: MonkeyPatch) -> None:
    """A BatchSpanProcessor alongside the tail one would double-export every kept trace."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)

    configure_tracing("posts")

    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider

    provider = trace.get_tracer_provider()
    assert isinstance(provider, TracerProvider)
    processors = provider._active_span_processor._span_processors
    assert len(processors) == 1
    assert isinstance(processors[0], TailSamplingSpanProcessor)
    shutdown_tracing()


def test_flush_tracing_is_safe_with_no_provider(monkeypatch: MonkeyPatch) -> None:
    """A service that never configured tracing can still call the flush hook."""
    monkeypatch.setenv(OTEL_DISABLED_ENV, "1")
    otel._PROCESSOR = None
    assert flush_tracing() is False


def test_flush_tracing_drives_the_installed_processor(monkeypatch: MonkeyPatch) -> None:
    """With tracing configured, `flush_tracing` reports that it flushed."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    configure_tracing("posts", sample_ratio=1.0)

    assert otel._PROCESSOR is not None
    assert flush_tracing() is True
    shutdown_tracing()


def test_a_record_only_span_is_still_tail_sampled() -> None:
    """A RECORD_ONLY span with the sampled flag clear is still kept when its trace errors."""
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.sdk.trace.sampling import (
        Decision,
        Sampler,
        SamplingResult,
        TraceIdRatioBased,
    )
    from opentelemetry.trace import Status, StatusCode

    class AlwaysRecord(Sampler):
        """The distro's wrapper: DROP becomes RECORD_ONLY, everything else passes through."""

        def __init__(self, root: Sampler) -> None:
            """Wrap the root sampler whose DROP decisions are upgraded."""
            self._root = root

        def should_sample(
            self,
            parent_context: Any = None,
            trace_id: int = 0,
            name: str = "",
            kind: Any = None,
            attributes: Any = None,
            links: Any = None,
            trace_state: Any = None,
        ) -> SamplingResult:
            """Delegate to the root sampler, turning a DROP into RECORD_ONLY."""
            result = self._root.should_sample(parent_context, trace_id, name, kind, attributes, links, trace_state)
            if result.decision is Decision.DROP:
                return SamplingResult(Decision.RECORD_ONLY, attributes or {}, result.trace_state)
            return result

        def get_description(self) -> str:
            """Name this sampler for the SDK."""
            return "AlwaysRecord"

    exporter = InMemorySpanExporter()
    processor = TailSamplingSpanProcessor(exporter, sample_ratio=0.0)
    provider = TracerProvider(sampler=AlwaysRecord(TraceIdRatioBased(0.0)))
    provider.add_span_processor(cast("SpanProcessor", processor))

    with provider.get_tracer("test").start_as_current_span("failing") as span:
        assert span.get_span_context().trace_flags.sampled is False
        assert span.is_recording() is True
        span.set_status(Status(StatusCode.ERROR))
    processor.force_flush()

    assert [s.name for s in exporter.get_finished_spans()] == ["failing"]


def _recording_flush(calls: list[int]) -> Any:
    """A `flush_tracing` stand-in that records that it was called."""

    def fake_flush(timeout_millis: int = 30000) -> bool:
        """Record the timeout it was called with and report success."""
        calls.append(timeout_millis)
        return True

    return fake_flush


def _app_with_flush_middleware(*, flush_per_request: bool | None = True) -> Any:
    """A minimal FastAPI app carrying the flush middleware, with tracing configured."""
    from fastapi import FastAPI

    from webbpulse.otel import instrument_fastapi

    configure_tracing("posts", endpoint="http://localhost:4318/v1/traces")
    app = FastAPI()

    @app.get("/thing")
    def thing() -> dict[str, str]:
        """Return a trivial payload."""
        return {"ok": "yes"}

    instrument_fastapi(app, flush_per_request=flush_per_request)
    return app


def test_the_middleware_flushes_before_returning_the_response(monkeypatch: MonkeyPatch) -> None:
    """The flush runs while the request is still in flight, with the per-request budget."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    calls: list[int] = []
    monkeypatch.setattr(otel, "flush_tracing", _recording_flush(calls))

    app = _app_with_flush_middleware()
    with TestClient(app) as client:
        response = client.get("/thing")

    assert response.status_code == 200
    assert calls == [otel._DEFAULT_FLUSH_BUDGET_MILLIS]
    shutdown_tracing()


def test_a_flush_failure_does_not_change_the_response(monkeypatch: MonkeyPatch) -> None:
    """Telemetry must never turn a healthy 200 into a 500."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)

    def boom(timeout_millis: int = 30000) -> bool:
        """Raise instead of flushing."""
        msg = "exporter is down"
        raise RuntimeError(msg)

    monkeypatch.setattr(otel, "flush_tracing", boom)

    app = _app_with_flush_middleware()
    with TestClient(app) as client:
        response = client.get("/thing")

    assert response.status_code == 200
    assert response.json() == {"ok": "yes"}
    shutdown_tracing()


def test_the_flush_middleware_is_off_outside_lambda(monkeypatch: MonkeyPatch) -> None:
    """A long-lived server flushes on its own schedule and should not pay per request."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    calls: list[int] = []
    monkeypatch.setattr(otel, "flush_tracing", _recording_flush(calls))

    app = _app_with_flush_middleware(flush_per_request=None)
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200

    assert calls == []
    shutdown_tracing()


def test_the_flush_middleware_is_on_under_lambda(monkeypatch: MonkeyPatch) -> None:
    """Under Lambda the middleware defaults on and flushes once per request."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "webbpulse-staging-posts")
    calls: list[int] = []
    monkeypatch.setattr(otel, "flush_tracing", _recording_flush(calls))

    app = _app_with_flush_middleware(flush_per_request=None)
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200

    assert calls == [otel._DEFAULT_FLUSH_BUDGET_MILLIS]
    shutdown_tracing()


def _real_pipeline_app(ratio: float) -> tuple[Any, Any]:
    """A real FastAPI app whose tail processor exports into memory, wired end to end."""
    from fastapi import FastAPI
    from opentelemetry import trace
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    from webbpulse.otel import instrument_fastapi

    exporter = InMemorySpanExporter()
    processor = TailSamplingSpanProcessor(exporter, sample_ratio=ratio)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))
    trace.set_tracer_provider(provider)
    otel._PROCESSOR = processor

    app = FastAPI()

    @app.get("/thing")
    def thing() -> dict[str, str]:
        """Return a trivial payload."""
        return {"ok": "yes"}

    @app.get("/boom")
    def boom() -> dict[str, str]:
        """Raise so the request produces an error trace."""
        msg = "kaboom"
        raise RuntimeError(msg)

    instrument_fastapi(app, excluded_urls="", flush_per_request=True)
    return app, exporter


def test_the_request_own_server_span_is_exported_before_the_response_returns() -> None:
    """The flush must run outside the OTel middleware so the request's own span is exported."""
    from fastapi.testclient import TestClient

    app, exporter = _real_pipeline_app(1.0)
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200

    names = [s.name for s in exporter.get_finished_spans()]
    assert names, "the request's own trace was still buffered when the response returned"
    assert any("/thing" in name for name in names), names
    shutdown_tracing()


def test_an_error_trace_is_exported_at_ratio_zero_through_the_real_stack() -> None:
    """At ratio 0.0 a 500's trace is still exported through the real FastAPI stack."""
    from fastapi.testclient import TestClient

    app, exporter = _real_pipeline_app(0.0)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get("/boom").status_code == 500

    names = [s.name for s in exporter.get_finished_spans()]
    assert names, "the error trace was judged keep-worthy and then left buffered"
    shutdown_tracing()


def test_a_non_error_request_exports_nothing_at_ratio_zero() -> None:
    """The other half: the flush firing must not mean the trace is kept regardless."""
    from fastapi.testclient import TestClient

    app, exporter = _real_pipeline_app(0.0)
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200

    assert exporter.get_finished_spans() == ()
    shutdown_tracing()


def test_a_flush_leaves_a_concurrent_in_flight_trace_alone() -> None:
    """One request's flush must not judge another request's half-built trace."""
    from opentelemetry.trace import Status, StatusCode

    exporter, processor, tracer = _tail_harness(0.0)

    a_root = tracer.start_span("a-root")
    with trace_api.use_span(a_root, end_on_exit=False):
        child = tracer.start_span("a-child")
        child.end()

    with tracer.start_as_current_span("b-root"):
        pass
    processor.force_flush()

    assert exporter.get_finished_spans() == (), "an in-flight trace was judged early"

    a_root.set_status(Status(StatusCode.ERROR))
    a_root.end()
    processor.force_flush()

    assert sorted(s.name for s in exporter.get_finished_spans()) == ["a-child", "a-root"]


def test_a_flush_still_exports_traces_that_are_complete() -> None:
    """The in-flight guard must not stall traces that are genuinely finished."""
    exporter, processor, tracer = _tail_harness(1.0)

    open_root = tracer.start_span("open-root")
    with tracer.start_as_current_span("done-root"):
        pass
    processor.force_flush()

    assert [s.name for s in exporter.get_finished_spans()] == ["done-root"]
    open_root.end()


def test_shutdown_resolves_a_trace_that_is_still_in_flight() -> None:
    """Shutdown judges an open trace on what it has rather than discarding it silently."""
    from opentelemetry.trace import Status, StatusCode

    exporter, processor, tracer = _tail_harness(0.0)

    root = tracer.start_span("dangling")
    with trace_api.use_span(root, end_on_exit=False):
        child = tracer.start_span("dangling-child")
        child.set_status(Status(StatusCode.ERROR))
        child.end()

    processor.force_flush()
    assert exporter.get_finished_spans() == ()

    processor.shutdown()
    assert [s.name for s in exporter.get_finished_spans()] == ["dangling-child"]


def test_too_many_buffered_traces_evicts_the_oldest() -> None:
    """`max_buffered_traces` bounds the number of buffered traces by resolving the oldest."""
    exporter, processor, tracer = _tail_harness(1.0, max_buffered_traces=2)

    for i in range(4):
        with tracer.start_as_current_span(f"root-{i}"):
            pass

    assert processor.evicted_traces == 2
    assert exporter.get_finished_spans() == (), "eviction exported inline from on_end"
    assert processor.queued_spans == 2
    assert len(processor._buffers) == 2

    processor.force_flush()

    assert sorted(s.name for s in exporter.get_finished_spans()) == ["root-0", "root-1", "root-2", "root-3"]


def test_eviction_still_honours_the_error_rule() -> None:
    """An evicted trace is judged, not dumped, so an error survives eviction at ratio 0."""
    from opentelemetry.trace import Status, StatusCode

    exporter, processor, tracer = _tail_harness(0.0, max_buffered_traces=1)

    with tracer.start_as_current_span("failing") as span:
        span.set_status(Status(StatusCode.ERROR))
    for i in range(2):
        with tracer.start_as_current_span(f"fine-{i}"):
            pass
    processor.force_flush()

    assert [s.name for s in exporter.get_finished_spans()] == ["failing"]
    assert processor.sampled_out_traces >= 1


def test_eviction_skips_traces_that_are_still_open() -> None:
    """Evicting an in-flight trace would reintroduce the partial-judgement bug."""
    exporter, processor, tracer = _tail_harness(1.0, max_buffered_traces=1)

    open_root = tracer.start_span("still-open")
    with trace_api.use_span(open_root, end_on_exit=False):
        child = tracer.start_span("open-child")
        child.end()
    for i in range(2):
        with tracer.start_as_current_span(f"complete-{i}"):
            pass
    processor.force_flush()

    names = [s.name for s in exporter.get_finished_spans()]
    assert "open-child" not in names, "an in-flight trace was evicted and judged early"
    open_root.end()


def test_a_flush_does_not_reset_an_open_traces_overflow_decision() -> None:
    """A flush must leave an open trace's overflow drop decision standing for its later spans."""
    exporter, processor, tracer = _tail_harness(1.0, max_spans_per_trace=2, on_overflow="drop")

    root = tracer.start_span("over-root")
    with trace_api.use_span(root, end_on_exit=False):
        for i in range(3):
            child = tracer.start_span(f"over-child-{i}")
            child.end()
        assert processor.dropped_traces == 1

        processor.force_flush()

        late = tracer.start_span("over-child-late")
        late.end()
    root.end()
    processor.force_flush()

    assert exporter.get_finished_spans() == (), "a dropped trace leaked a fragment"


def test_an_export_does_not_hold_the_lock() -> None:
    """`export` is an HTTP round trip, so the processor lock must not be held across it."""
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.export import SpanExportResult
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    seen: list[int] = []

    class ReentrantExporter:
        """An exporter that reaches back for the processor lock while exporting."""

        def export(self, spans: Any) -> Any:
            """Assert the processor lock is free, then record the batch size."""
            acquired = processor._lock.acquire(timeout=2)
            assert acquired, "export ran while the processor lock was held"
            processor._lock.release()
            seen.extend(range(len(spans)))
            return SpanExportResult.SUCCESS

        def shutdown(self) -> None:
            """Do nothing."""

    processor = TailSamplingSpanProcessor(cast("Any", ReentrantExporter()), sample_ratio=1.0)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))

    with provider.get_tracer("test").start_as_current_span("work"):
        pass
    processor.force_flush()

    assert seen == [0]


def test_the_vpc_endpoint_form_is_detected_and_signed_for_its_own_region(
    monkeypatch: MonkeyPatch,
) -> None:
    """An X-Ray interface VPC endpoint is recognised and signed for the region in its host."""
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    endpoint = "https://vpce-123-abc.xray.us-west-2.vpce.amazonaws.com/v1/traces"

    assert otel._is_xray_endpoint(endpoint) is True
    assert otel._region_for_endpoint(endpoint) == "us-west-2"


def test_another_aws_hosted_otlp_endpoint_is_not_treated_as_xray() -> None:
    """A substring match on `.amazonaws.com` would sign endpoints that must not be signed."""
    assert otel._is_xray_endpoint("https://otlp.example.amazonaws.com/v1/traces") is False
    assert otel._is_xray_endpoint("https://logs.us-west-2.amazonaws.com/v1/logs") is False
    assert otel._is_xray_endpoint("http://localhost:4318/v1/traces") is False
    assert otel._is_xray_endpoint("https://xray.us-west-2.amazonaws.com/v1/traces") is True


def test_an_overflowed_trace_leaves_no_marker_behind() -> None:
    """Repeated overflow drops leave no overflow markers or open-span bookkeeping behind."""
    _exporter, processor, tracer = _tail_harness(1.0, max_spans_per_trace=2, on_overflow="drop")

    for i in range(50):
        root = tracer.start_span(f"root-{i}")
        with trace_api.use_span(root, end_on_exit=False):
            for j in range(3):
                child = tracer.start_span(f"child-{j}")
                child.end()
        root.end()
        processor.force_flush()

    assert processor.dropped_traces == 50
    assert processor._overflowed_drop == set(), "overflow markers leaked"
    assert processor._overflowed_keep == set()
    assert processor._open_spans == {}
    assert processor._started_at == {}


def test_an_overflowed_keep_trace_also_clears_its_marker() -> None:
    """Under `on_overflow="export"` the keep marker is cleared once the trace completes."""
    exporter, processor, tracer = _tail_harness(1.0, max_spans_per_trace=2, on_overflow="export")

    root = tracer.start_span("over-root")
    with trace_api.use_span(root, end_on_exit=False):
        for j in range(3):
            child = tracer.start_span(f"c{j}")
            child.end()
    root.end()

    assert processor._overflowed_keep == set()
    assert exporter.get_finished_spans() == (), "an overflowed trace was exported from on_end"
    processor.force_flush()
    assert [s.name for s in exporter.get_finished_spans()][-1] == "over-root"


def test_traces_that_never_complete_are_reclaimed_by_age() -> None:
    """The age bound reclaims buffers for traces whose spans never end."""
    _exporter, processor, tracer = _tail_harness(1.0, max_buffered_traces=10, max_trace_age_seconds=0.05)

    leaked = []
    for i in range(50):
        root = tracer.start_span(f"leak-{i}")
        with trace_api.use_span(root, end_on_exit=False):
            child = tracer.start_span(f"leak-child-{i}")
            child.end()
        leaked.append(root)

    time.sleep(0.06)
    with tracer.start_as_current_span("trigger"):
        pass

    assert processor.evicted_traces > 0, "leaked traces were never reclaimed"
    assert len(processor._buffers) <= 11
    for root in leaked:
        root.end()


def test_age_eviction_still_honours_the_error_rule() -> None:
    """Evicting by age judges the trace, so a stale error trace is exported, not binned."""
    from opentelemetry.trace import Status, StatusCode

    exporter, processor, tracer = _tail_harness(0.0, max_trace_age_seconds=0.05)

    root = tracer.start_span("stale-failing")
    with trace_api.use_span(root, end_on_exit=False):
        child = tracer.start_span("stale-child")
        child.set_status(Status(StatusCode.ERROR))
        child.end()

    time.sleep(0.06)
    with tracer.start_as_current_span("trigger"):
        pass
    processor.force_flush()

    assert [s.name for s in exporter.get_finished_spans()] == ["stale-child"]
    root.end()


def test_a_young_in_flight_trace_is_not_evicted_by_age() -> None:
    """The age bound must not turn into the partial-judgement bug for ordinary requests."""
    exporter, processor, tracer = _tail_harness(1.0, max_trace_age_seconds=300.0)

    root = tracer.start_span("in-progress")
    with trace_api.use_span(root, end_on_exit=False):
        child = tracer.start_span("in-progress-child")
        child.end()
    with tracer.start_as_current_span("other"):
        pass
    processor.force_flush()

    assert "in-progress-child" not in [s.name for s in exporter.get_finished_spans()]
    assert processor.evicted_traces == 0
    root.end()


def test_the_exporter_is_given_the_export_deadline() -> None:
    """The flush timeout reaches the exporter's own timeout, with a one second floor."""
    exporter = otel._build_span_exporter("http://localhost:4318/v1/traces", 2000)
    assert exporter._client._timeout == 2  # type: ignore[attr-defined]

    signed = otel._build_span_exporter("https://xray.us-west-2.amazonaws.com/v1/traces", 3000)
    assert signed._client._timeout == 3  # type: ignore[attr-defined]

    floored = otel._build_span_exporter("http://localhost:4318/v1/traces", 100)
    assert floored._client._timeout == 1  # type: ignore[attr-defined]


async def _noop_asgi_app(scope: Any, receive: Any, send: Any) -> None:
    """A minimal downstream app, standing in for the instrumented stack."""
    return None


async def _noop_receive() -> dict[str, Any]:
    """Return a single empty HTTP request message."""
    return {"type": "http.request"}


async def _noop_send(message: dict[str, Any]) -> None:
    """Discard the outgoing ASGI message."""
    return None


def _drive_flush_middleware(
    monkeypatch: MonkeyPatch, app: Any, scope_type: str = "http"
) -> tuple[list[str], BaseException | None]:
    """Run the flush middleware around `app` and return the ordered send and flush events."""
    import asyncio

    events: list[str] = []

    def flush(timeout_millis: int = 30000) -> bool:
        """Record the flush in the event order."""
        events.append(f"flush:{timeout_millis}")
        return True

    monkeypatch.setattr(otel, "flush_tracing", flush)

    async def send(message: dict[str, Any]) -> None:
        """Record each outgoing message in the event order."""
        more = "more" if message.get("more_body") else "last"
        suffix = f":{more}" if message["type"] == "http.response.body" else ""
        events.append(f"{message['type']}{suffix}")

    middleware = otel.TelemetryFlushMiddleware(app, 750, enabled=True)
    error: BaseException | None = None
    try:
        asyncio.run(middleware({"type": scope_type}, _noop_receive, send))
    except Exception as exc:
        error = exc
    return events, error


def test_the_final_body_is_sent_only_after_the_flush(monkeypatch: MonkeyPatch) -> None:
    """The last body message ends a Lambda invocation, so it must wait for the flush."""

    async def app(scope: Any, receive: Any, send: Any) -> None:
        """Send a complete single-message response."""
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    events, error = _drive_flush_middleware(monkeypatch, app)

    assert error is None
    assert events == ["http.response.start", "flush:750", "http.response.body:last"]


def test_streaming_chunks_pass_through_and_only_the_last_is_held(monkeypatch: MonkeyPatch) -> None:
    """Earlier chunks of a streaming response are forwarded as they are produced."""
    forwarded_before_return: list[int] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        """Stream two chunks and then an explicit final chunk."""
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"a", "more_body": True})
        await send({"type": "http.response.body", "body": b"b", "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})
        forwarded_before_return.append(1)

    events, error = _drive_flush_middleware(monkeypatch, app)

    assert error is None
    assert forwarded_before_return == [1]
    assert events == [
        "http.response.start",
        "http.response.body:more",
        "http.response.body:more",
        "flush:750",
        "http.response.body:last",
    ]


def test_a_request_that_raises_flushes_then_raises(monkeypatch: MonkeyPatch) -> None:
    """An exception still flushes first, and a held final body is still delivered."""

    async def fails_after_body(scope: Any, receive: Any, send: Any) -> None:
        """Complete the response, then fail."""
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
        msg = "after the body"
        raise RuntimeError(msg)

    events, error = _drive_flush_middleware(monkeypatch, fails_after_body)
    assert isinstance(error, RuntimeError)
    assert events == ["http.response.start", "flush:750", "http.response.body:last"]

    async def fails_before_response(scope: Any, receive: Any, send: Any) -> None:
        """Fail before sending anything."""
        msg = "before the response"
        raise RuntimeError(msg)

    events, error = _drive_flush_middleware(monkeypatch, fails_before_response)
    assert isinstance(error, RuntimeError)
    assert events == ["flush:750"]


def test_a_response_with_no_body_message_still_flushes(monkeypatch: MonkeyPatch) -> None:
    """With nothing to hold, the middleware flushes after the app returns and sends nothing."""

    async def app(scope: Any, receive: Any, send: Any) -> None:
        """Send only the response start."""
        await send({"type": "http.response.start", "status": 204, "headers": []})

    events, error = _drive_flush_middleware(monkeypatch, app)

    assert error is None
    assert events == ["http.response.start", "flush:750"]


def test_non_http_scopes_are_passed_through_without_a_flush(monkeypatch: MonkeyPatch) -> None:
    """A websocket or lifespan scope is served untouched and never flushed."""

    async def app(scope: Any, receive: Any, send: Any) -> None:
        """Send one message that would be held on an http scope."""
        await send({"type": "http.response.body", "body": b"x"})

    events, error = _drive_flush_middleware(monkeypatch, app, scope_type="websocket")

    assert error is None
    assert events == ["http.response.body:last"]


def test_a_fastapi_response_body_arrives_after_the_flush(monkeypatch: MonkeyPatch) -> None:
    """End to end through FastAPI, the body is intact and the flush ran first."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    order: list[str] = []

    def flush(timeout_millis: int = 30000) -> bool:
        """Record the flush."""
        order.append("flush")
        return True

    monkeypatch.setattr(otel, "flush_tracing", flush)
    app = _app_with_flush_middleware()
    with TestClient(app) as client:
        response = client.get("/thing")

    assert response.status_code == 200
    assert response.json() == {"ok": "yes"}
    assert order == ["flush"]
    shutdown_tracing()


def test_a_slow_export_does_not_stall_the_whole_event_loop() -> None:
    """The synchronous flush runs off the event loop, so other coroutines keep making progress."""
    import asyncio

    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.export import SpanExportResult
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    release_export = threading.Event()

    class BlockingExporter:
        """An exporter that blocks in `export` until it is released."""

        def __init__(self) -> None:
            """Start with no recorded export calls."""
            self.calls = 0

        def export(self, spans: Any) -> Any:
            """Block until released, standing in for a slow endpoint."""
            self.calls += 1
            release_export.wait(timeout=5)
            return SpanExportResult.SUCCESS

        def shutdown(self) -> None:
            """Do nothing."""

    blocking = BlockingExporter()
    processor = TailSamplingSpanProcessor(cast("Any", blocking), sample_ratio=1.0)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))
    tracer = provider.get_tracer("test")
    otel._PROCESSOR = processor
    middleware = otel.TelemetryFlushMiddleware(_noop_asgi_app, 1000, enabled=True)

    with tracer.start_as_current_span("request"):
        pass

    ticks = 0

    async def ticker() -> None:
        """Count loop iterations until the export is released."""
        nonlocal ticks
        while not release_export.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    async def drive() -> None:
        """Run the middleware against a blocking export and assert the loop kept ticking."""
        nonlocal ticks
        tick_task = asyncio.ensure_future(ticker())
        await asyncio.sleep(0.05)
        before = ticks

        def release_after_delay() -> None:
            """Release the export from outside the loop after a fixed delay."""
            time.sleep(0.3)
            release_export.set()

        threading.Thread(target=release_after_delay, daemon=True).start()

        await middleware({"type": "http"}, _noop_receive, _noop_send)

        gained = ticks - before
        await tick_task
        assert blocking.calls == 1, "the flush never exported"
        assert gained > 0, (
            f"the event loop made no progress ({gained} ticks) while the export was in "
            "flight, so the flush is blocking it"
        )

    asyncio.run(asyncio.wait_for(drive(), timeout=10))
    shutdown_tracing()


def test_the_flush_wrapper_is_installed_only_once() -> None:
    """Two instrument_fastapi calls must not nest two flush layers and flush twice."""
    from fastapi import FastAPI

    from webbpulse.otel import instrument_fastapi

    configure_tracing("posts", endpoint="http://localhost:4318/v1/traces")
    app = FastAPI()

    @app.get("/thing")
    def thing() -> dict[str, str]:
        """Return a trivial payload."""
        return {"ok": "yes"}

    instrument_fastapi(app, flush_per_request=True)
    instrument_fastapi(app, flush_per_request=True)

    stack = app.build_middleware_stack()
    layers = 0
    node: Any = stack
    while isinstance(node, otel.TelemetryFlushMiddleware):
        layers += 1
        node = node.app
    assert layers == 1, f"the flush wrapper nested {layers} deep"
    shutdown_tracing()


def test_instrumenting_a_started_app_warns_that_there_will_be_no_spans(
    monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An app whose middleware stack is already built warns that it cannot be instrumented."""
    from fastapi import FastAPI

    from webbpulse.otel import instrument_fastapi

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    configure_tracing("posts", endpoint="http://localhost:4318/v1/traces")
    app = FastAPI()
    app.build_middleware_stack()
    app.middleware_stack = app.build_middleware_stack()

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        instrument_fastapi(app, flush_per_request=True)

    assert any("already started" in r.message for r in caplog.records)
    shutdown_tracing()


def test_the_fips_endpoint_is_detected_and_signed_for_its_own_region(
    monkeypatch: MonkeyPatch,
) -> None:
    """`xray-fips.<region>.amazonaws.com` is a real endpoint and needs signing like any other."""
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    endpoint = "https://xray-fips.us-gov-west-1.amazonaws.com/v1/traces"

    assert otel._is_xray_endpoint(endpoint) is True
    assert otel._region_for_endpoint(endpoint) == "us-gov-west-1"


def _lambda_style_env(monkeypatch: MonkeyPatch, access_key: str) -> None:
    """Set the three Lambda credential variables and clear anything that would bypass them."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", access_key)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", f"secret-for-{access_key}")
    monkeypatch.setenv("AWS_SESSION_TOKEN", f"token-for-{access_key}")
    for name in ("AWS_CREDENTIAL_EXPIRATION", "AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)


def _signing_probe(monkeypatch: MonkeyPatch, exporter: Any) -> tuple[Any, list[str]]:
    """A callable that posts once through the exporter's signing session, and the keys it used."""
    import requests

    signed: list[str] = []
    auth_session = exporter._client._transport._session._session

    def fake_request(self: Any, method: Any = None, url: Any = None, *args: Any, **kwargs: Any) -> Any:
        """Record the access key id from the Authorization header and return a stub response."""
        header = dict(kwargs.get("headers") or {}).get("Authorization", "")
        signed.append(header.split("Credential=")[1].split("/")[0])

        class _Response:
            """A minimal successful HTTP response."""

            ok = True
            status_code = 200
            reason = "OK"

        return _Response()

    monkeypatch.setattr(requests.Session, "request", fake_request)

    def post_once() -> None:
        """Post one signed request through the exporter's session."""
        auth_session.request("POST", "https://xray.us-west-2.amazonaws.com/v1/traces", data=b"")

    return post_once, signed


def test_rotated_lambda_credentials_are_picked_up_by_the_next_export(
    monkeypatch: MonkeyPatch,
) -> None:
    """Rewriting the credential environment makes the next export sign with the new key."""
    _lambda_style_env(monkeypatch, "AKIAFIRSTKEY")

    exporter = otel._build_span_exporter("https://xray.us-west-2.amazonaws.com/v1/traces", 1000)
    post_once, signed = _signing_probe(monkeypatch, exporter)

    post_once()
    _lambda_style_env(monkeypatch, "AKIASECONDKEY")
    post_once()

    assert signed == ["AKIAFIRSTKEY", "AKIASECONDKEY"]


def test_unchanged_credentials_still_sign_consistently(monkeypatch: MonkeyPatch) -> None:
    """With nothing rotated, both exports sign with the same key."""
    _lambda_style_env(monkeypatch, "AKIASTABLEKEY")

    exporter = otel._build_span_exporter("https://xray.us-west-2.amazonaws.com/v1/traces", 1000)
    post_once, signed = _signing_probe(monkeypatch, exporter)

    post_once()
    post_once()

    assert signed == ["AKIASTABLEKEY", "AKIASTABLEKEY"]


def test_refreshable_credentials_are_left_to_refresh_themselves() -> None:
    """`RefreshableCredentials` are returned as they are, without re-running the resolver chain."""
    from botocore.credentials import RefreshableCredentials

    refreshable = RefreshableCredentials(
        "AKIAREFRESHABLE",
        "secret",
        "token",
        _far_future(),
        refresh_using=lambda: {},
        method="test",
    )

    class _Session:
        """A botocore session stand-in holding refreshable credentials."""

        _credentials = refreshable
        cleared = False

        def get_credentials(self) -> Any:
            """Return the refreshable credentials."""
            return refreshable

    session = _Session()
    credentials = otel._ReresolvingCredentials(session)

    assert credentials._current() is refreshable
    assert session._credentials is refreshable


def test_missing_credentials_raise_rather_than_sign_unsigned() -> None:
    """With no credentials resolvable, freezing them raises `NoCredentialsError`."""
    from botocore.exceptions import NoCredentialsError

    class _Session:
        """A botocore session stand-in that resolves no credentials."""

        _credentials = None

        def get_credentials(self) -> Any:
            """Return no credentials."""
            return None

    credentials = otel._ReresolvingCredentials(_Session())

    with pytest.raises(NoCredentialsError):
        credentials.get_frozen_credentials()


def _far_future() -> Any:
    """An expiry far enough out that `RefreshableCredentials` never tries to refresh."""
    import datetime

    return datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365)


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (-221.002, otel._MIN_EXPORT_TIMEOUT_SECONDS),
        (0, otel._MIN_EXPORT_TIMEOUT_SECONDS),
        (0.0, otel._MIN_EXPORT_TIMEOUT_SECONDS),
        (5.0, 5.0),
        (None, None),
    ],
)
def test_a_non_positive_timeout_is_raised_to_the_floor(given: Any, expected: Any) -> None:
    """Only the non-positive values move. `None` means "no timeout" and is left alone."""
    assert otel._clamp_timeout(given) == expected


def test_both_halves_of_a_connect_read_timeout_are_clamped() -> None:
    """`requests` also accepts the tuple form, and urllib3 validates each half separately."""
    assert otel._clamp_timeout((-3.0, 4.0)) == (otel._MIN_EXPORT_TIMEOUT_SECONDS, 4.0)


def test_a_frozen_then_thawed_export_does_not_raise(monkeypatch: MonkeyPatch) -> None:
    """A clock jump past the exporter's deadline still yields a positive timeout and no raise."""
    import opentelemetry.exporter.otlp.common.http as upstream

    exporter = otel._build_span_exporter("http://localhost:4318/v1/traces", 1000)

    seen: list[Any] = []

    class _Transport:
        """A requests session stand-in that records the timeout it was given."""

        headers: ClassVar[dict[str, str]] = {}

        def request(self, *args: Any, timeout: Any = None, **kwargs: Any) -> Any:
            """Record the timeout and return a stub successful response."""
            seen.append(timeout)

            class _Response:
                """A minimal successful HTTP response."""

                ok = True
                status_code = 200
                reason = "OK"

            return _Response()

    guarded = cast("Any", exporter)._client._transport._session
    assert isinstance(guarded, otel._PositiveTimeoutSession)
    guarded._session = _Transport()

    class _JumpingClock:
        """A clock that lands an hour further on every read, as a thawed sandbox sees it."""

        now = time.time()

        def time(self) -> float:
            """Advance an hour and report it."""
            self.now += 3600
            return self.now

    monkeypatch.setattr(upstream, "time", _JumpingClock())

    exporter.export([])

    assert seen, "the exporter never reached the session"
    assert all(value > 0 for value in seen), seen


def test_the_signing_transport_pins_and_clamps_around_the_auth_session() -> None:
    """The wrappers sit on the session the exporter really sends through, not on a stale one."""
    from amazon.opentelemetry.distro.exporter.otlp.aws.common.aws_auth_session import AwsAuthSession

    exporter = otel._build_span_exporter("https://xray.us-west-2.amazonaws.com/v1/traces", 1000)

    guarded = cast("Any", exporter)._client._transport._session
    assert isinstance(guarded, otel._PositiveTimeoutSession)
    assert isinstance(guarded._session, otel._PinnedCredentialSession)
    assert isinstance(guarded._session._session, AwsAuthSession)


def test_a_session_on_the_exporter_itself_is_still_wrapped() -> None:
    """An older exporter with no transport keeps its session on the exporter, and that is wrapped."""

    class _OlderExporter:
        """An exporter from before the upstream transport split."""

        _session = object()

    exporter = _OlderExporter()
    otel._guard_export_timeouts(exporter)

    assert isinstance(exporter._session, otel._PositiveTimeoutSession)


def test_a_rejected_response_from_the_real_transport_logs_its_body(caplog: pytest.LogCaptureFixture) -> None:
    """A real exporter's transport result carries the response, and its body reaches the log."""
    exporter = otel._build_span_exporter("http://localhost:4318/v1/traces", 1000)

    class _Rejected:
        """A rejected HTTP response."""

        ok = False
        status_code = 403
        reason = "Forbidden"
        text = "explicit deny"
        headers: ClassVar[dict[str, str]] = {}

    class _Session:
        """A requests session stand-in that always answers with the rejection."""

        def request(self, *args: Any, **kwargs: Any) -> Any:
            """Answer the way the endpoint does when it refuses the batch."""
            return _Rejected()

    cast("Any", exporter)._client._transport._session = _Session()

    with caplog.at_level(logging.WARNING, logger="webbpulse.otel"):
        exporter.export([])

    records = [r for r in caplog.records if "rejected an export" in r.message]
    assert len(records) == 1
    assert records[0].otlp_response_body == "explicit deny"  # type: ignore[attr-defined]


def test_a_thawed_sandbox_does_not_log_an_error(caplog: pytest.LogCaptureFixture) -> None:
    """A non-positive timeout ValueError is logged once at WARNING, never at ERROR."""

    class _RaisingExporter:
        """An exporter that raises the urllib3 non-positive timeout ValueError."""

        def export(self, spans: Any) -> None:
            """Raise the timeout ValueError a thawed sandbox produces."""
            msg = (
                "Attempted to set connect timeout to -221.00219130516052, but the timeout "
                "cannot be set to a value less than or equal to 0."
            )
            raise ValueError(msg)

    processor = TailSamplingSpanProcessor(cast("Any", _RaisingExporter()), sample_ratio=1.0)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        processor._export([cast("Any", object())])

    assert not [record for record in caplog.records if record.levelname == "ERROR"]
    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert len(warnings) == 1
    assert "deadline had already passed" in warnings[0].message


def test_a_genuine_exporter_error_is_still_an_error(caplog: pytest.LogCaptureFixture) -> None:
    """An unrelated ValueError from the exporter keeps its ERROR log."""

    class _RaisingExporter:
        """An exporter that raises an unrelated ValueError."""

        def export(self, spans: Any) -> None:
            """Raise a ValueError that is not the timeout one."""
            msg = "encoded span batch is malformed"
            raise ValueError(msg)

    processor = TailSamplingSpanProcessor(cast("Any", _RaisingExporter()), sample_ratio=1.0)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        processor._export([cast("Any", object())])

    errors = [record for record in caplog.records if record.levelname == "ERROR"]
    assert len(errors) == 1
    assert "The span exporter raised" in errors[0].message


def test_a_non_value_error_from_the_exporter_is_still_an_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The pre-existing catch-all is unchanged: an exporter must never break the request."""

    class _RaisingExporter:
        """An exporter that raises a RuntimeError."""

        def export(self, spans: Any) -> None:
            """Raise a non-ValueError exception."""
            msg = "the endpoint went away"
            raise RuntimeError(msg)

    processor = TailSamplingSpanProcessor(cast("Any", _RaisingExporter()), sample_ratio=1.0)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        processor._export([cast("Any", object())])

    assert [record for record in caplog.records if record.levelname == "ERROR"]


def test_the_timeout_guard_survives_an_upstream_rename(caplog: pytest.LogCaptureFixture) -> None:
    """`_session` is private to upstream, so losing it must degrade rather than crash."""

    class _NoSession:
        """An exporter stand-in with no `_session` attribute."""

    exporter = _NoSession()
    otel._guard_export_timeouts(exporter)

    assert not hasattr(exporter, "_session")


def test_the_shutdown_flush_timeout_defaults_to_the_lambda_grace_period() -> None:
    """300 ms, which fits inside the slice Lambda gives the runtime before SIGKILL."""
    assert resolve_shutdown_flush_timeout() == 300


def test_an_explicit_shutdown_flush_timeout_wins(monkeypatch: MonkeyPatch) -> None:
    """The argument beats the environment, matching `resolve_sample_ratio`."""
    monkeypatch.setenv(SHUTDOWN_FLUSH_TIMEOUT_ENV, "900")
    assert resolve_shutdown_flush_timeout(250) == 250


def test_the_env_var_sets_the_shutdown_flush_timeout(monkeypatch: MonkeyPatch) -> None:
    """Configuration comes through the environment, as everywhere else in this module."""
    monkeypatch.setenv(SHUTDOWN_FLUSH_TIMEOUT_ENV, "450")
    assert resolve_shutdown_flush_timeout() == 450


def test_the_shutdown_flush_timeout_is_clamped_to_the_shutdown_budget(
    monkeypatch: MonkeyPatch,
) -> None:
    """No configuration may push the flush past the whole 2000 ms shutdown phase."""
    monkeypatch.setenv(SHUTDOWN_FLUSH_TIMEOUT_ENV, "60000")
    assert resolve_shutdown_flush_timeout() == 1500
    assert resolve_shutdown_flush_timeout(60000) == 1500


@pytest.mark.parametrize("raw", ["nonsense", "0", "-5"])
def test_an_unusable_shutdown_flush_timeout_falls_back_to_the_default(
    monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture, raw: str
) -> None:
    """A bad value warns and degrades rather than raising on the shutdown path."""
    monkeypatch.setenv(SHUTDOWN_FLUSH_TIMEOUT_ENV, raw)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        assert resolve_shutdown_flush_timeout() == 300

    assert [record for record in caplog.records if record.levelname == "WARNING"]


def test_an_explicit_non_positive_shutdown_timeout_is_a_programming_error() -> None:
    """An argument is the caller's own code, so it raises rather than degrading silently."""
    with pytest.raises(ValueError, match="at least 1"):
        resolve_shutdown_flush_timeout(0)


def _app_with_lifespan(ratio: float = 1.0, *, record_on_shutdown: list[str] | None = None) -> tuple[Any, Any]:
    """A real app with an explicit lifespan, exporting into memory through the tail processor.

    The explicit `lifespan=` is the point: it is what every service in this estate passes, and
    it is what makes `router.on_shutdown` unusable as a hook.
    """
    from contextlib import asynccontextmanager

    from fastapi import FastAPI
    from opentelemetry import trace
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    from webbpulse.otel import instrument_fastapi

    exporter = InMemorySpanExporter()
    processor = TailSamplingSpanProcessor(exporter, sample_ratio=ratio)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))
    trace.set_tracer_provider(provider)
    otel._PROCESSOR = processor

    @asynccontextmanager
    async def lifespan(_app: Any) -> Any:
        """Record a span on the way out, as a client being closed at shutdown would."""
        yield
        if record_on_shutdown is not None:
            record_on_shutdown.append("app-shutdown")
            tracer = trace.get_tracer("test")
            with tracer.start_as_current_span("closing-the-client"):
                pass

    app = FastAPI(lifespan=lifespan)

    @app.get("/thing")
    def thing() -> dict[str, str]:
        """Return a trivial payload."""
        return {"ok": "yes"}

    instrument_fastapi(app, excluded_urls="", flush_per_request=False)
    return app, exporter


def test_a_span_recorded_just_before_shutdown_is_exported() -> None:
    """The gap this closes: a trace still buffered when the container goes away.

    `flush_per_request=False` is what leaves the request's own trace buffered, which is the
    same state a trace with a still-open span is in when the response returns.
    """
    from fastapi.testclient import TestClient

    app, exporter = _app_with_lifespan()

    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200
        assert exporter.get_finished_spans() == (), "nothing should be exported before shutdown"

    names = [span.name for span in exporter.get_finished_spans()]
    assert names, "the buffered trace was lost when the lifespan shut down"
    assert any("/thing" in name for name in names), names


def test_the_shutdown_flush_runs_after_the_apps_own_lifespan_shutdown() -> None:
    """A span recorded while the app closes its own resources still gets exported."""
    from fastapi.testclient import TestClient

    order: list[str] = []
    app, exporter = _app_with_lifespan(record_on_shutdown=order)

    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200

    assert order == ["app-shutdown"]
    names = [span.name for span in exporter.get_finished_spans()]
    assert "closing-the-client" in names, names


def test_the_lifespan_wrapper_is_installed_only_once() -> None:
    """Wrapping twice would flush twice, and the second flush has nothing left to export."""
    from fastapi import FastAPI

    from webbpulse.otel import instrument_fastapi

    configure_tracing("posts", endpoint="http://localhost:4318/v1/traces")
    app = FastAPI()
    first = app.router.lifespan_context

    instrument_fastapi(app, flush_per_request=False)
    wrapped = app.router.lifespan_context
    assert wrapped is not first

    instrument_fastapi(app, flush_per_request=False)
    assert app.router.lifespan_context is wrapped
    shutdown_tracing()


def test_the_lifespan_wrapper_can_be_turned_off() -> None:
    """A consumer owning its own shutdown path must be able to opt out."""
    from fastapi import FastAPI

    from webbpulse.otel import instrument_fastapi

    configure_tracing("posts", endpoint="http://localhost:4318/v1/traces")
    app = FastAPI()
    first = app.router.lifespan_context

    instrument_fastapi(app, flush_per_request=False, flush_on_shutdown=False)

    assert app.router.lifespan_context is first
    shutdown_tracing()


def test_a_shutdown_flush_failure_does_not_break_the_shutdown(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An export that fails on the way out must not turn into a failed container shutdown."""
    from fastapi.testclient import TestClient

    app, _ = _app_with_lifespan()

    def boom(spans: Any) -> None:
        """Raise instead of exporting."""
        msg = "the endpoint went away"
        raise RuntimeError(msg)

    assert otel._PROCESSOR is not None
    monkeypatched = otel._PROCESSOR
    cast("Any", monkeypatched)._exporter.export = boom

    with caplog.at_level("WARNING", logger="webbpulse.otel"), TestClient(app) as client:
        assert client.get("/thing").status_code == 200

    assert not [record for record in caplog.records if record.levelname == "ERROR"]
    assert [record for record in caplog.records if record.levelname == "WARNING"]


def test_a_teardown_export_failure_is_a_single_warning_without_a_traceback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The flush-on-exit path must not page anyone with an ERROR and a stack trace."""

    class _RaisingExporter:
        """An exporter that fails the way a torn-down sandbox does."""

        def export(self, spans: Any) -> None:
            """Raise as a connection against a dying sandbox would."""
            msg = "connection reset by peer"
            raise OSError(msg)

        def shutdown(self) -> None:
            """Shut down without complaint."""

    processor = TailSamplingSpanProcessor(cast("Any", _RaisingExporter()), sample_ratio=1.0)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        processor._tearing_down = True
        processor._export([cast("Any", object())])

    assert not [record for record in caplog.records if record.levelname == "ERROR"]
    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert len(warnings) == 1
    assert warnings[0].exc_info is None
    assert "shutting down" in warnings[0].message


def test_an_export_failure_outside_teardown_keeps_its_error_and_traceback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Quieting the teardown path must not quiet a real in-request export failure."""

    class _RaisingExporter:
        """An exporter that raises mid-request."""

        def export(self, spans: Any) -> None:
            """Raise a genuine failure."""
            msg = "connection reset by peer"
            raise OSError(msg)

    processor = TailSamplingSpanProcessor(cast("Any", _RaisingExporter()), sample_ratio=1.0)

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        processor._export([cast("Any", object())])

    errors = [record for record in caplog.records if record.levelname == "ERROR"]
    assert len(errors) == 1
    assert errors[0].exc_info is not None


def test_processor_shutdown_never_raises() -> None:
    """Shutdown runs on the way out, where a raise can only make things worse."""

    class _HostileExporter:
        """An exporter that fails at both export and shutdown."""

        def export(self, spans: Any) -> None:
            """Raise on export."""
            msg = "export is down"
            raise RuntimeError(msg)

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Raise on flush."""
            msg = "flush is down"
            raise RuntimeError(msg)

        def shutdown(self) -> None:
            """Raise on shutdown."""
            msg = "shutdown is down"
            raise RuntimeError(msg)

    processor = TailSamplingSpanProcessor(cast("Any", _HostileExporter()), sample_ratio=1.0)

    processor.shutdown(250)

    assert processor._shutdown is True


def test_the_shutdown_flush_is_bounded_by_the_timeout() -> None:
    """The bound is what keeps the flush inside Lambda's grace period."""
    seen: list[int] = []

    class _RecordingExporter:
        """An exporter that records the flush deadline it was given."""

        def export(self, spans: Any) -> None:
            """Accept the batch."""

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Record the deadline and report success."""
            seen.append(timeout_millis)
            return True

        def shutdown(self) -> None:
            """Shut down without complaint."""

    processor = TailSamplingSpanProcessor(cast("Any", _RecordingExporter()), sample_ratio=1.0)
    processor.shutdown(275)

    assert seen == [275]


def test_shutdown_tracing_passes_the_timeout_through_to_the_processor() -> None:
    """`shutdown_tracing` is the public door onto the bounded processor shutdown."""
    seen: list[int] = []

    class _RecordingExporter:
        """An exporter that records the flush deadline it was given."""

        def export(self, spans: Any) -> None:
            """Accept the batch."""

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Record the deadline and report success."""
            seen.append(timeout_millis)
            return True

        def shutdown(self) -> None:
            """Shut down without complaint."""

    otel._PROCESSOR = TailSamplingSpanProcessor(cast("Any", _RecordingExporter()), sample_ratio=1.0)

    shutdown_tracing(300)

    assert seen == [300]
    assert otel._PROCESSOR is None


def test_shutdown_tracing_without_a_timeout_is_still_backward_compatible() -> None:
    """The old no-argument call must keep working for any consumer already making it."""
    configure_tracing("posts", endpoint="http://localhost:4318/v1/traces")

    shutdown_tracing()

    assert otel._PROCESSOR is None
    assert otel._CONFIGURED is False


class _AlternatingCredentialSession:
    """A botocore-shaped session whose provider alternates credential values each resolution.

    Re-resolving is what the real non-refreshable Lambda path does, and alternating the values
    is what makes an inconsistent signature observable rather than merely possible.
    """

    PAIRS: ClassVar[list[tuple[str, str, str]]] = [
        ("AKIAAAAAAAAAAAAAAAAA", "secret-a" + "a" * 32, "token-a"),
        ("AKIABBBBBBBBBBBBBBBB", "secret-b" + "b" * 32, "token-b"),
    ]

    def __init__(self) -> None:
        """Start with nothing resolved, like a fresh botocore session."""
        self._credentials: Any = None
        self._resolutions = 0
        self._lock = threading.Lock()

    def get_credentials(self) -> Any:
        """Resolve a credential set, alternating values so a mix is detectable."""
        from botocore.credentials import Credentials

        if self._credentials is None:
            with self._lock:
                self._resolutions += 1
                values = self.PAIRS[self._resolutions % 2]
            self._credentials = Credentials(*values)
        return self._credentials


def _secret_for(access_key: str) -> str:
    """The secret that belongs with an access key id in `_AlternatingCredentialSession`."""
    return next(p[1] for p in _AlternatingCredentialSession.PAIRS if p[0] == access_key)


def test_pinned_credentials_keep_one_signature_internally_consistent() -> None:
    """A signature must not mix the access key of one resolution with the secret of another.

    `SigV4Auth` reads `token`, `secret_key` and `access_key` separately, so without pinning a
    concurrent re-resolution can stamp one resolution's key id beside another's signature.
    X-Ray rejects that with 403, which is the intermittent failure this guards.
    """
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    credentials = otel._ReresolvingCredentials(_AlternatingCredentialSession())
    mixed: list[str] = []
    barrier = threading.Barrier(8)

    def sign_repeatedly() -> None:
        """Sign many requests inside a pinned scope and check each one agrees with itself."""
        barrier.wait()
        for _ in range(150):
            with credentials.pinned():
                request = AWSRequest(
                    method="POST",
                    url="https://xray.us-west-2.amazonaws.com/v1/traces",
                    data=b"payload",
                    headers={"Content-Type": "application/x-protobuf"},
                )
                signer = SigV4Auth(cast("Any", credentials), "xray", "us-west-2")
                secret_used = signer.credentials.secret_key
                signer.add_auth(request)
                key_id = request.headers["Authorization"].split("Credential=")[1].split("/")[0]
                if _secret_for(key_id) != secret_used:
                    mixed.append(key_id)

    threads = [threading.Thread(target=sign_repeatedly) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert mixed == []


def test_pinned_scope_returns_the_same_snapshot_for_every_read() -> None:
    """Inside one scope the three signing attributes come from a single resolution."""
    credentials = otel._ReresolvingCredentials(_AlternatingCredentialSession())

    with credentials.pinned():
        first = credentials.get_frozen_credentials()
        assert credentials.get_frozen_credentials() is first
        assert _secret_for(credentials.access_key) == credentials.secret_key


def test_pinned_scope_is_reentrant_and_keeps_the_outer_snapshot() -> None:
    """A nested scope must not re-resolve, or a nested signer would see different values."""
    credentials = otel._ReresolvingCredentials(_AlternatingCredentialSession())

    with credentials.pinned():
        outer = credentials.get_frozen_credentials()
        with credentials.pinned():
            assert credentials.get_frozen_credentials() is outer
        assert credentials.get_frozen_credentials() is outer


def test_credentials_resolve_afresh_once_the_pinned_scope_is_left() -> None:
    """Pinning must not become a cache, or rotated credentials would never be picked up."""
    credentials = otel._ReresolvingCredentials(_AlternatingCredentialSession())

    with credentials.pinned():
        inside = credentials.get_frozen_credentials()
    after = credentials.get_frozen_credentials()

    assert inside.access_key != after.access_key


def test_pinned_scopes_in_different_threads_do_not_share_a_snapshot() -> None:
    """The pin is per thread, so one thread's scope cannot leak into another's signature."""
    credentials = otel._ReresolvingCredentials(_AlternatingCredentialSession())
    seen: dict[str, Any] = {}
    released = threading.Event()
    entered = threading.Event()

    def hold() -> None:
        """Pin a snapshot and keep the scope open while the main thread pins its own."""
        with credentials.pinned():
            seen["other"] = credentials.get_frozen_credentials()
            entered.set()
            released.wait(5)

    thread = threading.Thread(target=hold)
    thread.start()
    entered.wait(5)
    with credentials.pinned():
        seen["main"] = credentials.get_frozen_credentials()
    released.set()
    thread.join()

    assert seen["main"] is not seen["other"]


def test_no_credentials_inside_a_pinned_scope_raises() -> None:
    """A session resolving nothing must fail loudly rather than sign with empty values."""
    from botocore.exceptions import NoCredentialsError

    class _EmptySession:
        """A session that never resolves credentials."""

        def get_credentials(self) -> Any:
            """Resolve nothing."""
            return None

    credentials = otel._ReresolvingCredentials(_EmptySession())

    with pytest.raises(NoCredentialsError), credentials.pinned():
        pass


def test_pinned_credential_session_wraps_each_request_in_one_scope() -> None:
    """The signing session has to enter the scope, or the pin would never apply in production."""
    credentials = otel._ReresolvingCredentials(_AlternatingCredentialSession())
    snapshots: list[Any] = []

    class _Inner:
        """A transport that records the snapshot visible while it is called."""

        def request(self, *args: Any, **kwargs: Any) -> str:
            """Record the pinned snapshot and report success."""
            snapshots.append(credentials.get_frozen_credentials())
            return "ok"

        def post(self, *args: Any, **kwargs: Any) -> str:
            """Record the pinned snapshot and report success."""
            return self.request(*args, **kwargs)

    session = otel._PinnedCredentialSession(_Inner(), credentials)

    assert session.request("POST", "https://example.invalid") == "ok"
    assert session.post("https://example.invalid") == "ok"
    assert len(snapshots) == 2
    assert all(_secret_for(s.access_key) == s.secret_key for s in snapshots)


def test_pinned_credential_session_delegates_unknown_attributes() -> None:
    """Everything the exporter touches beyond the two request methods must still work."""

    class _Inner:
        """A transport carrying an attribute the wrapper does not define."""

        headers: ClassVar[dict[str, str]] = {"x": "y"}

    session = otel._PinnedCredentialSession(_Inner(), cast("Any", None))

    assert session.headers == {"x": "y"}


def test_exports_are_single_flight_across_threads() -> None:
    """Two threads must never be inside the exporter at once.

    The signing session underneath is driven per request, and overlapping exports were what
    let two signatures interleave. At shutdown the overlap is the normal case, since an
    in-flight request's flush and the lifespan flush run on separate executor threads.
    """
    overlap = {"max": 0, "now": 0, "entries": 0}
    guard = threading.Lock()

    class _OverlapDetectingExporter:
        """Records the high-water mark of threads inside `export`."""

        def export(self, spans: Any) -> None:
            """Count concurrent entries and dwell long enough for a race to show."""
            with guard:
                overlap["now"] += 1
                overlap["entries"] += 1
                overlap["max"] = max(overlap["max"], overlap["now"])
            time.sleep(0.005)
            with guard:
                overlap["now"] -= 1

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Report success."""
            return True

        def shutdown(self) -> None:
            """Shut down without complaint."""

    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    processor = TailSamplingSpanProcessor(cast("Any", _OverlapDetectingExporter()), sample_ratio=1.0)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))
    tracer = provider.get_tracer("overlap")

    stop = threading.Event()

    def record() -> None:
        """Keep completed traces arriving so both flush paths have work."""
        while not stop.is_set():
            with tracer.start_as_current_span("unit"):
                pass
            time.sleep(0.001)

    def flush_repeatedly() -> None:
        """Drive the per-request flush path."""
        for _ in range(25):
            processor.force_flush(5000)
            time.sleep(0.001)

    feeder = threading.Thread(target=record)
    feeder.start()
    time.sleep(0.05)
    workers = [threading.Thread(target=flush_repeatedly) for _ in range(6)]
    workers.append(threading.Thread(target=lambda: processor.shutdown(300)))
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    stop.set()
    feeder.join()

    assert overlap["entries"] > 1
    assert overlap["max"] == 1


def test_shutdown_demotes_the_otlp_exporters_own_error_lines(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A bounded teardown flush reporting a timeout is expected, so it must not stay ERROR."""
    exporter_log = logging.getLogger(otel._OTLP_EXPORTER_LOGGER)

    class _ComplainingExporter:
        """An exporter that logs like the real OTLP one when a flush times out."""

        def export(self, spans: Any) -> None:
            """Accept the batch."""

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Report the failure the way the upstream exporter does."""
            exporter_log.error("Failed to export span batch due to timeout, max retries or shutdown.")
            return False

        def shutdown(self) -> None:
            """Shut down without complaint."""

    processor = TailSamplingSpanProcessor(cast("Any", _ComplainingExporter()), sample_ratio=1.0)

    with caplog.at_level(logging.WARNING, logger=otel._OTLP_EXPORTER_LOGGER):
        processor.shutdown(300)

    records = [r for r in caplog.records if "due to timeout" in r.getMessage()]
    assert records
    assert all(r.levelno == logging.WARNING for r in records)


def test_the_demotion_is_scoped_to_the_teardown_flush(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Outside teardown an exporter error is a real fault and keeps its ERROR level."""
    exporter_log = logging.getLogger(otel._OTLP_EXPORTER_LOGGER)

    class _QuietExporter:
        """An exporter that shuts down without logging anything."""

        def export(self, spans: Any) -> None:
            """Accept the batch."""

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Report success."""
            return True

        def shutdown(self) -> None:
            """Shut down without complaint."""

    processor = TailSamplingSpanProcessor(cast("Any", _QuietExporter()), sample_ratio=1.0)
    processor.shutdown(300)

    with caplog.at_level(logging.ERROR, logger=otel._OTLP_EXPORTER_LOGGER):
        exporter_log.error("Failed to export span batch code: 403, reason: Forbidden")

    records = [r for r in caplog.records if "403" in r.getMessage()]
    assert records
    assert all(r.levelno == logging.ERROR for r in records)


def test_the_sigterm_hook_chains_the_handler_that_was_already_installed() -> None:
    """uvicorn's graceful shutdown must survive the hook that watches for the same signal."""
    calls: list[str] = []

    def previous(signum: int, frame: Any) -> None:
        """Stand in for uvicorn's own SIGTERM handler."""
        calls.append("previous")

    installed = signal.signal(signal.SIGTERM, previous)
    try:
        otel._install_sigterm_hook()
        handler = signal.getsignal(signal.SIGTERM)
        assert handler is not previous, "the hook was never installed"
        assert callable(handler)

        handler(signal.SIGTERM, None)

        assert calls == ["previous"], "the previously installed handler was not called"
        assert otel.shutdown_signalled(), "the demotion window did not open on SIGTERM"
    finally:
        signal.signal(signal.SIGTERM, installed)


def test_the_sigterm_hook_is_installed_only_once() -> None:
    """Re-entering configure_tracing must not stack a second hook onto the first."""
    installed = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        otel._install_sigterm_hook()
        first = signal.getsignal(signal.SIGTERM)
        otel._install_sigterm_hook()
        assert signal.getsignal(signal.SIGTERM) is first
    finally:
        signal.signal(signal.SIGTERM, installed)


def test_the_sigterm_hook_goes_back_on_over_a_handler_that_replaced_it() -> None:
    """A later install chains the handler that replaced the hook, as uvicorn's replaces it."""
    calls: list[str] = []

    def replacement(signum: int, frame: Any) -> None:
        """Stand in for the handler `capture_signals` installs."""
        calls.append("replacement")

    installed = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        otel._install_sigterm_hook()
        signal.signal(signal.SIGTERM, replacement)
        otel._install_sigterm_hook()
        handler = signal.getsignal(signal.SIGTERM)
        assert handler is not replacement, "the hook did not go back on"
        assert callable(handler)

        handler(signal.SIGTERM, None)

        assert calls == ["replacement"]
        assert otel.shutdown_signalled()
    finally:
        signal.signal(signal.SIGTERM, installed)


def test_the_sigterm_hook_still_delegates_when_noting_the_signal_fails(monkeypatch: MonkeyPatch) -> None:
    """uvicorn must receive the signal whatever happens in the hook."""
    calls: list[str] = []

    def previous(signum: int, frame: Any) -> None:
        """Stand in for uvicorn's own SIGTERM handler."""
        calls.append("previous")

    def explode(source: str) -> None:
        """Fail where the hook notes the signal."""
        raise RuntimeError(source)

    installed = signal.signal(signal.SIGTERM, previous)
    try:
        otel._install_sigterm_hook()
        handler = signal.getsignal(signal.SIGTERM)
        assert callable(handler)
        monkeypatch.setattr(otel, "note_shutdown_signal", explode)

        with pytest.raises(RuntimeError):
            handler(signal.SIGTERM, None)

        assert calls == ["previous"]
    finally:
        signal.signal(signal.SIGTERM, installed)


_UVICORN_ORDER_SCRIPT = """
import asyncio
import logging
import signal
from contextlib import asynccontextmanager
from types import SimpleNamespace

from fastapi import FastAPI

from webbpulse import otel
from webbpulse.lambda_entry import run_uvicorn


class Emit(logging.Handler):
    def emit(self, record):
        source = getattr(record, "shutdown_source", "")
        print(f"{record.levelname}|{record.getMessage()}|{source}", flush=True)


for name in ("webbpulse.otel", otel._OTLP_EXPORTER_LOGGER):
    logger = logging.getLogger(name)
    logger.addHandler(Emit())
    logger.setLevel(logging.INFO)


def fail_an_export():
    otel._log_failed_export_response(SimpleNamespace(status_code=403, text="expired", headers={}))
    logging.getLogger(otel._OTLP_EXPORTER_LOGGER).error("Failed to export spans batch")


async def drive():
    await asyncio.sleep(0.2)
    fail_an_export()
    signal.raise_signal(signal.SIGTERM)
    fail_an_export()


@asynccontextmanager
async def lifespan(_app):
    task = asyncio.create_task(drive())
    yield
    await task
    print("APP_LIFESPAN_FINISHED", flush=True)


otel.configure_tracing("order-test", endpoint="http://127.0.0.1:9/v1/traces")
app = FastAPI(lifespan=lifespan)
otel.instrument_fastapi(app, flush_per_request=False)
run_uvicorn(app, host="127.0.0.1", port=0)
"""


def test_export_failures_after_sigterm_are_demoted_under_a_real_uvicorn() -> None:
    """The entrypoint's real order: configure tracing, instrument, then `uvicorn.run`.

    In a subprocess because uvicorn owns the process's signal handlers and the signal ends it.
    The failures run on the event loop either side of the signal, with no tick in between, so
    the second pair lands before uvicorn has started its lifespan shutdown.
    """
    env = {k: v for k, v in os.environ.items() if k not in {OTEL_DISABLED_ENV, "OTEL_SDK_DISABLED"}}
    result = subprocess.run(
        [sys.executable, "-c", _UVICORN_ORDER_SCRIPT],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )
    lines = result.stdout.splitlines()
    assert result.returncode == -signal.SIGTERM, result.stderr
    failures = [line.split("|")[0] for line in lines if "rejected an export" in line or "Failed to export" in line]
    assert failures == ["ERROR", "ERROR", "WARNING", "WARNING"], lines
    assert "INFO|Shutdown signalled; demoting later span export failures.|sigterm" in lines, lines
    assert lines[-1] == "APP_LIFESPAN_FINISHED", lines


def test_an_export_failure_after_a_shutdown_signal_is_demoted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The window the signal opens is what the last request's flush failure is judged against.

    `_tearing_down` is still false here, which is exactly the state the in-flight flush is in
    when it runs between the signal and the lifespan shutdown event.
    """

    class _RaisingExporter:
        """An exporter that fails the way a sandbox being torn down does."""

        def export(self, spans: Any) -> None:
            """Raise as a 403 against a dying sandbox would."""
            msg = "connection reset by peer"
            raise OSError(msg)

    processor = TailSamplingSpanProcessor(cast("Any", _RaisingExporter()), sample_ratio=1.0)
    otel.note_shutdown_signal("test")

    with caplog.at_level("WARNING", logger="webbpulse.otel"):
        assert not processor._tearing_down
        processor._export([cast("Any", object())])

    assert not [r for r in caplog.records if r.levelname == "ERROR"]
    warnings = [r for r in caplog.records if r.levelname == "WARNING" and "Dropping" in r.message]
    assert len(warnings) == 1
    assert "shutting down" in warnings[0].message


def test_the_lifespan_shutdown_opens_the_demotion_window_before_the_flush() -> None:
    """The flag has to be set by the time the shutdown flush reaches the exporter."""
    from fastapi.testclient import TestClient

    seen: list[bool] = []

    app, _ = _app_with_lifespan()

    assert otel._PROCESSOR is not None
    real_export = cast("Any", otel._PROCESSOR)._exporter.export

    def export(spans: Any) -> Any:
        """Record whether the demotion window was already open for this export."""
        seen.append(otel.shutdown_signalled())
        return real_export(spans)

    cast("Any", otel._PROCESSOR)._exporter.export = export

    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200
        assert not otel.shutdown_signalled(), "the window must stay shut while serving requests"

    assert seen, "the shutdown flush never reached the exporter"
    assert all(seen), "the shutdown flush exported before the demotion window opened"


def test_the_exporter_log_demotion_follows_the_shutdown_signal(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The exporter's own ERROR line is demoted once a signal is seen, whoever logs it."""
    exporter_log = logging.getLogger(otel._OTLP_EXPORTER_LOGGER)
    otel._install_exporter_log_demotion()

    with caplog.at_level(logging.WARNING, logger=otel._OTLP_EXPORTER_LOGGER):
        exporter_log.error("Failed to export span batch code: 403, reason: Forbidden")
        assert [r for r in caplog.records if r.levelno == logging.ERROR], "not signalled yet, so still an ERROR"
        caplog.clear()

        otel.note_shutdown_signal("test")
        exporter_log.error("Failed to export span batch code: 403, reason: Forbidden")

    records = [r for r in caplog.records if "403" in r.getMessage()]
    assert records
    assert all(r.levelno == logging.WARNING for r in records)
    assert all(r.levelname == "WARNING" for r in records)


def test_the_provider_is_not_shut_down_twice() -> None:
    """The SDK's atexit hook is off, so nothing shuts an already shut exporter down again."""
    shutdowns: list[str] = []

    class _CountingExporter:
        """An exporter that records every shutdown it is asked for."""

        def export(self, spans: Any) -> None:
            """Accept the batch."""

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Report success."""
            return True

        def shutdown(self) -> None:
            """Record the shutdown, as the real exporter's warning would."""
            shutdowns.append("shutdown")

    from opentelemetry import trace
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider

    processor = TailSamplingSpanProcessor(cast("Any", _CountingExporter()), sample_ratio=1.0)
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(cast("SpanProcessor", processor))
    trace.set_tracer_provider(provider)
    otel._PROCESSOR = processor
    otel._CONFIGURED = True

    shutdown_tracing(300)
    assert shutdowns == ["shutdown"]

    shutdown_tracing(300)
    assert shutdowns == ["shutdown"], "the second shutdown reached the exporter again"


def test_configure_tracing_turns_the_sdk_atexit_hook_off(monkeypatch: MonkeyPatch) -> None:
    """Owning the hook is what keeps the SDK from shutting the provider down a second time."""
    captured: dict[str, Any] = {}

    from opentelemetry.sdk.trace import TracerProvider

    real_init = TracerProvider.__init__

    def init(self: Any, *args: Any, **kwargs: Any) -> None:
        """Record the shutdown_on_exit the module asked for."""
        captured.update(kwargs)
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(TracerProvider, "__init__", init)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://localhost:4318/v1/traces")

    assert configure_tracing("svc") is True
    assert captured.get("shutdown_on_exit") is False
    shutdown_tracing()


def test_the_atexit_net_is_registered_once_and_is_idempotent(monkeypatch: MonkeyPatch) -> None:
    """A process that never ran a lifespan still flushes, and one that did is untouched."""
    registered: list[Any] = []

    import atexit

    def register(fn: Any) -> Any:
        """Record the hook instead of letting the interpreter hold it."""
        registered.append(fn)
        return fn

    monkeypatch.setattr(atexit, "register", register)
    monkeypatch.setattr(otel, "_ATEXIT_REGISTERED", False)

    otel._register_shutdown_atexit()
    otel._register_shutdown_atexit()
    assert len(registered) == 1

    shutdowns: list[str] = []
    monkeypatch.setattr(otel, "_PROCESSOR", None)
    monkeypatch.setattr(otel, "_CONFIGURED", False)
    monkeypatch.setattr(otel, "shutdown_tracing", lambda *a, **k: shutdowns.append("ran"))

    registered[0]()
    assert shutdowns == [], "tracing was already shut down, so the net must do nothing"


def test_a_rejected_export_logs_the_response_body_truncated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The body is the only place the endpoint explains a 403, so one line must carry it."""

    class _Response:
        """A rejected OTLP response carrying an over-long body and the AWS headers."""

        ok = False
        status_code = 403
        text = "x" * 1000
        headers: ClassVar[dict[str, str]] = {
            "x-amzn-requestid": "abc-123",
            "x-amzn-errortype": "AccessDeniedException",
        }

    class _Exporter:
        """An exporter whose private _export returns a rejected response."""

        def _export(self, data: Any, timeout_sec: Any = None) -> Any:
            """Answer the way the endpoint does when it refuses the batch."""
            return _Response()

    exporter = _Exporter()
    otel._log_export_response_bodies(exporter)

    with caplog.at_level(logging.WARNING, logger="webbpulse.otel"):
        exporter._export(b"")

    records = [r for r in caplog.records if "rejected an export" in r.message]
    assert len(records) == 1
    record = records[0]
    assert record.levelno == logging.ERROR
    assert record.http_response_status_code == 403  # type: ignore[attr-defined]
    body = record.otlp_response_body  # type: ignore[attr-defined]
    assert len(body) == 300
    assert body == "x" * 300
    assert record.x_amzn_requestid == "abc-123"  # type: ignore[attr-defined]
    assert record.x_amzn_errortype == "AccessDeniedException"  # type: ignore[attr-defined]


def test_the_rejected_response_log_is_demoted_on_the_way_out(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A 403 on the teardown path is the sandbox going away, not something to page for."""

    class _Response:
        """A rejected response with no diagnostic headers on it."""

        ok = False
        status_code = 403
        text = "Forbidden"
        headers: ClassVar[dict[str, str]] = {}

    class _Exporter:
        """An exporter whose private _export returns a rejected response."""

        def _export(self, data: Any, timeout_sec: Any = None) -> Any:
            """Answer with the rejection."""
            return _Response()

    exporter = _Exporter()
    otel._log_export_response_bodies(exporter)
    otel.note_shutdown_signal("test")

    with caplog.at_level(logging.WARNING, logger="webbpulse.otel"):
        exporter._export(b"")

    records = [r for r in caplog.records if "rejected an export" in r.message]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    assert not hasattr(records[0], "x_amzn_requestid")


def test_a_successful_export_logs_no_response_body(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The diagnostic stays in the release, so it must be silent on the happy path."""

    class _Response:
        """An accepted OTLP response."""

        ok = True
        status_code = 200
        text = "should never be logged"
        headers: ClassVar[dict[str, str]] = {}

    class _Exporter:
        """An exporter whose private _export succeeds."""

        def _export(self, data: Any, timeout_sec: Any = None) -> Any:
            """Answer with success."""
            return _Response()

    exporter = _Exporter()
    otel._log_export_response_bodies(exporter)

    with caplog.at_level(logging.DEBUG, logger="webbpulse.otel"):
        exporter._export(b"")

    assert not [r for r in caplog.records if "rejected an export" in r.message]


def test_the_body_logging_wrapper_is_installed_only_once() -> None:
    """Wrapping twice would log the same rejected batch twice."""

    class _Exporter:
        """An exporter whose private _export is wrappable."""

        def _export(self, data: Any, timeout_sec: Any = None) -> Any:
            """Answer with success."""
            return None

    exporter = _Exporter()
    otel._log_export_response_bodies(exporter)
    first = exporter._export
    otel._log_export_response_bodies(exporter)
    assert exporter._export is first


def test_the_built_exporter_logs_rejected_response_bodies(monkeypatch: MonkeyPatch) -> None:
    """The wiring matters as much as the wrapper, so check the real construction path."""
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raising=False)
    exporter = otel._build_span_exporter("http://localhost:4318/v1/traces", 1000)
    assert getattr(exporter, otel._BODY_LOGGING_ATTR, False) is True


def test_the_processor_shutdown_reaches_the_exporter_only_once() -> None:
    """`shutdown_tracing` shuts the processor down and then the provider walks to it again."""
    shutdowns: list[str] = []
    flushes: list[str] = []

    class _CountingExporter:
        """An exporter that records every flush and shutdown it is asked for."""

        def export(self, spans: Any) -> None:
            """Accept the batch."""

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            """Record the flush and report success."""
            flushes.append("flush")
            return True

        def shutdown(self) -> None:
            """Record the shutdown."""
            shutdowns.append("shutdown")

    processor = TailSamplingSpanProcessor(cast("Any", _CountingExporter()), sample_ratio=1.0)

    processor.shutdown(300)
    assert flushes == ["flush"], "the first shutdown must still flush"
    assert shutdowns == ["shutdown"]

    processor.shutdown(300)
    assert shutdowns == ["shutdown"], "the repeat shutdown reached the exporter"
    assert flushes == ["flush"], "the repeat shutdown flushed again"


_XRAY_ENDPOINT = "https://xray.us-west-2.amazonaws.com/v1/traces"

_EXPIRED_BODY = "Signature expired: 20261101T073418Z is now earlier than 20261101T073432Z"


class _EndpointResponse:
    """The parts of a `requests` response the exporter and its wrappers read."""

    def __init__(self, status_code: int, text: str = "") -> None:
        """Build a response with the given status and body."""
        self.status_code = status_code
        self.ok = status_code < 400
        self.reason = "OK" if self.ok else "Forbidden"
        self.text = text
        self.content = text.encode()
        self.headers: dict[str, str] = {}


def _endpoint_with_freezes(monkeypatch: MonkeyPatch, freezes: int) -> list[str]:
    """Stand in for X-Ray, freezing the sandbox after signing on the first `freezes` sends.

    Signing stays real and reads the fake clock. A freeze moves that clock six minutes between
    the signature and the endpoint's check, and the endpoint applies the five minute limit to
    the `X-Amz-Date` it receives. Returns the timestamp of every request that arrived.
    """
    import requests

    clock = [datetime(2026, 11, 1, 7, 34, 18)]
    arrived: list[str] = []

    def fake_request(self: Any, method: Any = None, url: Any = None, *args: Any, **kwargs: Any) -> Any:
        """Refuse a request whose signature is more than five minutes old on arrival."""
        stamp = dict(kwargs.get("headers") or {})["X-Amz-Date"]
        arrived.append(stamp)
        if len(arrived) <= freezes:
            clock[0] += timedelta(minutes=6)
        age = clock[0] - datetime.strptime(stamp, "%Y%m%dT%H%M%SZ")
        if age > timedelta(minutes=5):
            return _EndpointResponse(403, _EXPIRED_BODY)
        return _EndpointResponse(200)

    monkeypatch.setattr("botocore.auth.get_current_datetime", lambda *_a, **_k: clock[0])
    monkeypatch.setattr(requests.Session, "request", fake_request)
    return arrived


def test_a_signature_expired_by_a_freeze_is_signed_again_and_delivered(
    monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The batch survives, with a new signature, and the healthy sandbox logs no ERROR."""
    from opentelemetry.sdk.trace.export import SpanExportResult

    _lambda_style_env(monkeypatch, "AKIAFIRST")
    arrived = _endpoint_with_freezes(monkeypatch, freezes=1)
    exporter = otel._build_span_exporter(_XRAY_ENDPOINT, 1000)

    with caplog.at_level(logging.INFO):
        result = exporter.export([])

    assert result is SpanExportResult.SUCCESS
    assert arrived == ["20261101T073418Z", "20261101T074018Z"]
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert [r for r in caplog.records if r.getMessage().startswith("Re-signing a span export")]


def test_a_resend_that_also_expires_is_not_sent_a_third_time(
    monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """One resend is the limit, and a second rejection fails loudly as it always did."""
    from opentelemetry.sdk.trace.export import SpanExportResult

    _lambda_style_env(monkeypatch, "AKIAFIRST")
    arrived = _endpoint_with_freezes(monkeypatch, freezes=2)
    exporter = otel._build_span_exporter(_XRAY_ENDPOINT, 1000)

    with caplog.at_level(logging.INFO):
        result = exporter.export([])

    assert result is SpanExportResult.FAILURE
    assert len(arrived) == 2
    rejected = [r for r in caplog.records if r.getMessage() == "The OTLP span endpoint rejected an export."]
    assert [r.levelno for r in rejected] == [logging.ERROR]


def test_any_other_403_is_not_sent_again(monkeypatch: MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """A permissions or clock problem keeps today's single attempt and ERROR line."""
    import requests
    from opentelemetry.sdk.trace.export import SpanExportResult

    _lambda_style_env(monkeypatch, "AKIAFIRST")
    sends: list[Any] = []

    def fake_request(self: Any, method: Any = None, url: Any = None, *args: Any, **kwargs: Any) -> Any:
        """Refuse every request for a reason that re-signing cannot fix."""
        sends.append(method)
        return _EndpointResponse(403, "AccessDeniedException: not authorized")

    monkeypatch.setattr(requests.Session, "request", fake_request)
    exporter = otel._build_span_exporter(_XRAY_ENDPOINT, 1000)

    with caplog.at_level(logging.INFO):
        result = exporter.export([])

    assert result is SpanExportResult.FAILURE
    assert len(sends) == 1
    assert not [r for r in caplog.records if r.getMessage().startswith("Re-signing a span export")]
    assert [r for r in caplog.records if r.levelno >= logging.ERROR]


class _ScriptedSigningSession:
    """A signing session that answers from a script and records each call's snapshot and timeout."""

    def __init__(self, credentials: Any, responses: list[_EndpointResponse]) -> None:
        """Hold the credentials to read and the responses to give, in order."""
        self._credentials = credentials
        self._responses = responses
        self.timeouts: list[Any] = []
        self.snapshots: list[Any] = []

    def request(self, *args: Any, timeout: Any = None, **kwargs: Any) -> _EndpointResponse:
        """Record the call and give the next scripted response."""
        self.timeouts.append(timeout)
        self.snapshots.append(self._credentials.get_frozen_credentials())
        return self._responses.pop(0)

    def post(self, *args: Any, timeout: Any = None, **kwargs: Any) -> _EndpointResponse:
        """Answer exactly as `request` does."""
        return self.request(*args, timeout=timeout, **kwargs)


def _scripted_session() -> tuple[otel._PinnedCredentialSession, _ScriptedSigningSession]:
    """A pinned session over a script of one expired rejection and then a success."""
    credentials = otel._ReresolvingCredentials(_AlternatingCredentialSession())
    inner = _ScriptedSigningSession(credentials, [_EndpointResponse(403, _EXPIRED_BODY), _EndpointResponse(200)])
    return otel._PinnedCredentialSession(inner, credentials), inner


def test_the_older_post_path_resends_with_its_own_snapshot() -> None:
    """Exporter 1.44 sends through `post`, and each attempt pins its own credentials."""
    session, inner = _scripted_session()

    assert session.post(url="https://example.invalid", timeout=1).status_code == 200
    assert len(inner.snapshots) == 2
    assert all(_secret_for(s.access_key) == s.secret_key for s in inner.snapshots)


@pytest.mark.parametrize(
    ("timeout", "resent_with"),
    [(5, 0.3), (0.1, 0.1), (None, 0.3), ((1, 5), 0.3)],
)
def test_the_resend_stays_inside_the_shutdown_flush_budget(
    monkeypatch: MonkeyPatch, timeout: Any, resent_with: float
) -> None:
    """The lifespan flush waits behind a resend, so a resend cannot outlast that flush's budget."""
    monkeypatch.delenv(otel.SHUTDOWN_FLUSH_TIMEOUT_ENV, raising=False)
    session, inner = _scripted_session()

    assert session.request("POST", "https://example.invalid", timeout=timeout).status_code == 200
    assert inner.timeouts == [timeout, resent_with]


class _RecordingMeterProvider:
    """A meter provider that records each `force_flush` timeout."""

    def __init__(self) -> None:
        """Start with no flushes."""
        self.flushes: list[float] = []

    def force_flush(self, timeout_millis: float = 10000) -> bool:
        """Record the timeout and report success."""
        self.flushes.append(timeout_millis)
        return True


def test_flush_metrics_flushes_the_global_meter_provider(monkeypatch: MonkeyPatch) -> None:
    """An SDK meter provider's `force_flush` runs with the given timeout."""
    from opentelemetry import metrics

    provider = _RecordingMeterProvider()
    monkeypatch.setattr(metrics, "get_meter_provider", lambda: provider)

    assert flush_metrics(250) is True
    assert provider.flushes == [250]


def test_flush_metrics_is_a_no_op_without_an_sdk_provider(monkeypatch: MonkeyPatch) -> None:
    """The API's default provider has no `force_flush`, so nothing is flushed."""
    from opentelemetry import metrics

    monkeypatch.setattr(metrics, "get_meter_provider", lambda: object())

    assert flush_metrics() is False


def test_flush_metrics_drives_a_real_sdk_meter_provider(monkeypatch: MonkeyPatch) -> None:
    """A real SDK `MeterProvider` is flushed through its readers."""
    from opentelemetry import metrics
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader

    reader = InMemoryMetricReader()
    provider = MeterProvider(metric_readers=[reader])
    provider.get_meter("test").create_counter("requests").add(1)
    monkeypatch.setattr(metrics, "get_meter_provider", lambda: provider)

    try:
        assert flush_metrics(500) is True
    finally:
        provider.shutdown()


def _metrics_app() -> Any:
    """A plain FastAPI app with no tracing instrumentation."""
    from fastapi import FastAPI

    app = FastAPI()

    @app.get("/thing")
    def thing() -> dict[str, str]:
        """Return a trivial payload."""
        return {"ok": "yes"}

    return app


def test_instrumented_apps_flush_metrics_per_request_under_lambda(monkeypatch: MonkeyPatch) -> None:
    """`instrument_fastapi` on Lambda flushes the meter provider once per request too."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "webbpulse-staging-posts")
    monkeypatch.setattr(otel, "flush_tracing", lambda timeout_millis=30000: True)
    calls: list[int] = []
    monkeypatch.setattr(otel, "flush_metrics", _recording_flush(calls))

    app = _app_with_flush_middleware(flush_per_request=None)
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200
        assert client.get("/thing").status_code == 200

    assert calls == [otel._DEFAULT_FLUSH_BUDGET_MILLIS] * 2
    shutdown_tracing()


def test_a_metrics_flush_failure_does_not_change_the_response(monkeypatch: MonkeyPatch) -> None:
    """A meter provider that raises is logged, and the span flush and the 200 still happen."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    span_calls: list[int] = []
    monkeypatch.setattr(otel, "flush_tracing", _recording_flush(span_calls))

    def boom(timeout_millis: int = 30000) -> bool:
        """Raise instead of flushing."""
        msg = "collector is down"
        raise RuntimeError(msg)

    monkeypatch.setattr(otel, "flush_metrics", boom)

    app = _app_with_flush_middleware()
    with TestClient(app) as client:
        response = client.get("/thing")

    assert response.status_code == 200
    assert response.json() == {"ok": "yes"}
    assert span_calls == [otel._DEFAULT_FLUSH_BUDGET_MILLIS]
    shutdown_tracing()


def test_install_telemetry_flush_flushes_an_uninstrumented_app_under_lambda(monkeypatch: MonkeyPatch) -> None:
    """An app that exports only metrics still gets the per-request flush on Lambda."""
    from fastapi.testclient import TestClient

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "webbpulse-staging-posts")
    calls: list[int] = []
    monkeypatch.setattr(otel, "flush_metrics", _recording_flush(calls))
    monkeypatch.setattr(otel, "flush_tracing", lambda timeout_millis=30000: False)

    app = _metrics_app()
    install_telemetry_flush(app, timeout_millis=400)
    with TestClient(app) as client:
        assert client.get("/thing").json() == {"ok": "yes"}

    assert calls == [400]


def test_install_telemetry_flush_is_off_outside_lambda(monkeypatch: MonkeyPatch) -> None:
    """A long-lived server is left alone unless the flush is forced on."""
    from fastapi.testclient import TestClient

    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    calls: list[int] = []
    monkeypatch.setattr(otel, "flush_metrics", _recording_flush(calls))

    app = _metrics_app()
    install_telemetry_flush(app)
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200
    assert calls == []

    forced = _metrics_app()
    install_telemetry_flush(forced, enabled=True, timeout_millis=300)
    with TestClient(forced) as client:
        assert client.get("/thing").status_code == 200
    assert calls == [300]


def test_install_telemetry_flush_beside_instrument_fastapi_wraps_once(monkeypatch: MonkeyPatch) -> None:
    """Calling both never nests a second flush layer."""
    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    app = _app_with_flush_middleware(flush_per_request=True)
    install_telemetry_flush(app, enabled=True)

    node: Any = app.build_middleware_stack()
    layers = 0
    while isinstance(node, TelemetryFlushMiddleware):
        layers += 1
        node = node.app
    assert layers == 1
    shutdown_tracing()


def test_the_middleware_passes_through_when_disabled(monkeypatch: MonkeyPatch) -> None:
    """Off Lambda with no override, the middleware neither flushes nor holds the body."""
    import asyncio

    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    calls: list[int] = []
    monkeypatch.setattr(otel, "flush_metrics", _recording_flush(calls))
    monkeypatch.setattr(otel, "flush_tracing", _recording_flush(calls))
    sent: list[str] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        """Send one complete response."""
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(message: dict[str, Any]) -> None:
        """Record each message type."""
        sent.append(message["type"])

    middleware = TelemetryFlushMiddleware(app)
    assert middleware.enabled is False
    asyncio.run(middleware({"type": "http"}, _noop_receive, send))

    assert sent == ["http.response.start", "http.response.body"]
    assert calls == []


class _FakeClock:
    """A monotonic clock that only moves when a test advances it."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0

    def __call__(self) -> float:
        """Read the current time, in seconds.

        Returns:
            The current fake time.
        """
        return self.now


class _ChunkRecordingExporter:
    """An exporter that records each call's span count and charges it fake time."""

    def __init__(self, clock: _FakeClock | None = None, seconds_per_call: float = 0.0) -> None:
        """Record nothing yet.

        Args:
            clock: the fake clock each call advances, if any.
            seconds_per_call: how far each call advances it.
        """
        self.calls: list[int] = []
        self._clock = clock
        self._seconds_per_call = seconds_per_call

    def export(self, spans: Any) -> Any:
        """Record the batch size and spend the call's fake time.

        Args:
            spans: the batch handed over.

        Returns:
            `SpanExportResult.SUCCESS`.
        """
        from opentelemetry.sdk.trace.export import SpanExportResult

        self.calls.append(len(spans))
        if self._clock is not None:
            self._clock.now += self._seconds_per_call
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        """Do nothing."""


def _buffer_single_span_traces(tracer: Any, count: int) -> None:
    """End `count` parentless spans, each its own trace, as a cold start's seed would.

    Args:
        tracer: the tracer feeding the processor under test.
        count: how many single-span traces to buffer.
    """
    for index in range(count):
        with tracer.start_as_current_span(f"seed-{index}"):
            pass


def _chunk_harness(exporter: _ChunkRecordingExporter, **kwargs: Any) -> tuple[TailSamplingSpanProcessor, Any]:
    """A processor over `exporter` and a tracer feeding it, with an always-on head sampler.

    Args:
        exporter: the recording exporter.
        **kwargs: forwarded to `TailSamplingSpanProcessor`.

    Returns:
        The processor and the tracer.
    """
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased

    processor = TailSamplingSpanProcessor(cast("Any", exporter), sample_ratio=1.0, **kwargs)
    provider = TracerProvider(sampler=ParentBased(root=ALWAYS_ON))
    provider.add_span_processor(cast("SpanProcessor", processor))
    return processor, provider.get_tracer("test")


@pytest.mark.parametrize("chunk", [1000, 256, 100])
def test_a_thousand_buffered_traces_flush_in_at_most_ceil_n_over_chunk_calls(chunk: int) -> None:
    """The cold start backlog goes out in chunks, never one exporter call per trace."""
    exporter = _ChunkRecordingExporter()
    processor, tracer = _chunk_harness(
        exporter, max_export_batch_size=chunk, max_queue_size=2048, max_buffered_traces=2048
    )
    _buffer_single_span_traces(tracer, 1000)

    assert processor.force_flush() is True

    assert len(exporter.calls) <= math.ceil(1000 / chunk)
    assert sum(exporter.calls) == 1000
    assert max(exporter.calls) <= chunk
    assert processor.exported_traces == 1000
    assert processor.queued_spans == 0


@pytest.mark.parametrize("depth", [300, 1000, 2000])
def test_one_flush_is_bounded_by_its_deadline_whatever_the_queue_depth(depth: int) -> None:
    """No chunk starts past the deadline, so a deep queue costs the same flush time as a shallow one."""
    clock = _FakeClock()
    exporter = _ChunkRecordingExporter(clock, seconds_per_call=0.03)
    processor, tracer = _chunk_harness(
        exporter, max_export_batch_size=100, max_queue_size=4096, max_buffered_traces=4096, clock=clock
    )
    _buffer_single_span_traces(tracer, depth)

    assert processor.force_flush(50) is False

    assert exporter.calls == [100, 100]
    assert clock.now == pytest.approx(0.06)
    assert processor.queued_spans == depth - 200


def test_what_one_flush_leaves_queued_goes_out_on_the_next() -> None:
    """Spans past the deadline stay queued, and later flushes finish the backlog."""
    clock = _FakeClock()
    exporter = _ChunkRecordingExporter(clock, seconds_per_call=0.03)
    processor, tracer = _chunk_harness(
        exporter, max_export_batch_size=100, max_queue_size=4096, max_buffered_traces=4096, clock=clock
    )
    _buffer_single_span_traces(tracer, 450)

    results = [processor.force_flush(50)]
    while processor.queued_spans:
        results.append(processor.force_flush(50))

    assert results == [False, False, True]
    assert exporter.calls == [100, 100, 100, 100, 50]
    assert processor.dropped_spans == 0


def test_a_full_export_queue_drops_and_counts_further_spans(caplog: pytest.LogCaptureFixture) -> None:
    """The queue is bounded: once it is full, kept spans are dropped and counted, not buffered."""
    clock = _FakeClock()
    exporter = _ChunkRecordingExporter(clock, seconds_per_call=1.0)
    processor, tracer = _chunk_harness(
        exporter, max_export_batch_size=100, max_queue_size=300, max_buffered_traces=1024, clock=clock
    )
    _buffer_single_span_traces(tracer, 500)

    with caplog.at_level(logging.WARNING, logger="webbpulse.otel"):
        processor.force_flush(1)

    assert processor.dropped_spans == 200
    assert exporter.calls == [100]
    assert processor.queued_spans == 200
    drops = [r for r in caplog.records if "export queue was full" in r.getMessage()]
    assert len(drops) == 1
    assert getattr(drops[0], "dropped_span_count", None) == 200


def test_shutdown_reports_spans_its_deadline_left_unsent(caplog: pytest.LogCaptureFixture) -> None:
    """A shutdown that runs out of time says how many spans it lost and leaves nothing queued."""
    clock = _FakeClock()
    exporter = _ChunkRecordingExporter(clock, seconds_per_call=1.0)
    processor, tracer = _chunk_harness(
        exporter, max_export_batch_size=100, max_queue_size=1000, max_buffered_traces=1024, clock=clock
    )
    _buffer_single_span_traces(tracer, 250)

    with caplog.at_level(logging.WARNING, logger="webbpulse.otel"):
        processor.shutdown(300)

    assert exporter.calls == [100]
    assert processor.queued_spans == 0
    lost = [r for r in caplog.records if "no time left" in r.getMessage()]
    assert [getattr(r, "span_count", None) for r in lost] == [150]


def test_the_export_batch_size_and_queue_size_are_validated() -> None:
    """A zero batch, or a queue smaller than one batch, is refused at construction."""
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    with pytest.raises(ValueError, match="max_export_batch_size"):
        TailSamplingSpanProcessor(InMemorySpanExporter(), max_export_batch_size=0)
    with pytest.raises(ValueError, match="max_queue_size"):
        TailSamplingSpanProcessor(InMemorySpanExporter(), max_export_batch_size=100, max_queue_size=99)


def test_a_cold_start_backlog_does_not_hold_the_response_past_the_budget() -> None:
    """With a thousand traces queued and an exporter that hangs, the body still goes out on budget."""
    import asyncio

    from opentelemetry.sdk.trace.export import SpanExportResult

    release = threading.Event()
    calls: list[int] = []

    class HangingExporter:
        """An exporter that blocks until the test releases it."""

        def export(self, spans: Any) -> Any:
            """Record the call, then hang until released.

            Args:
                spans: the batch handed over.

            Returns:
                `SpanExportResult.SUCCESS`.
            """
            calls.append(len(spans))
            release.wait(timeout=10)
            return SpanExportResult.SUCCESS

        def shutdown(self) -> None:
            """Do nothing."""

    processor, tracer = _chunk_harness(
        cast("Any", HangingExporter()), max_export_batch_size=256, max_queue_size=2048, max_buffered_traces=2048
    )
    _buffer_single_span_traces(tracer, 1000)
    otel._PROCESSOR = processor

    async def app(scope: Any, receive: Any, send: Any) -> None:
        """Send a complete single-message response."""
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sent: list[str] = []

    async def send(message: dict[str, Any]) -> None:
        """Record each outgoing message type."""
        sent.append(message["type"])

    middleware = otel.TelemetryFlushMiddleware(app, 20, enabled=True)

    async def serve() -> float:
        """Serve one request and time it to the final body, not to the loop's teardown.

        Returns:
            Seconds from the request starting to the final body being sent.
        """
        started = time.monotonic()
        await middleware({"type": "http"}, _noop_receive, send)
        return time.monotonic() - started

    try:
        loop = asyncio.new_event_loop()
        try:
            elapsed = loop.run_until_complete(asyncio.wait_for(serve(), timeout=5))
        finally:
            loop.close()

        assert sent == ["http.response.start", "http.response.body"]
        assert not release.is_set(), "the response waited for the hung export"
        assert elapsed < 1.0, f"the response was held {elapsed:.3f}s against a 20 ms budget"
        assert calls == [256]
    finally:
        release.set()

    assert processor.force_flush(5000) is True, "the next flush must pick up what this one left queued"
    assert sum(calls) == 1000


def test_the_root_sampler_drops_a_parentless_aws_call_only_once_requests_own_the_traces() -> None:
    """A parentless AWS SDK span is dropped while the flag is on; one under a request never is."""
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.sampling import ParentBased

    provider = TracerProvider(sampler=ParentBased(root=otel._parentless_aws_call_sampler()))
    tracer = provider.get_tracer("test")
    aws = {"rpc.system": "aws-api", "rpc.service": "DynamoDB", "rpc.method": "PutItem"}

    with tracer.start_as_current_span("DynamoDB.PutItem", attributes=aws) as span:
        assert span.is_recording(), "dropping must stay off until instrument_fastapi turns it on"

    otel._DROP_PARENTLESS_AWS_CALLS.set()
    with tracer.start_as_current_span("DynamoDB.PutItem", attributes=aws) as span:
        assert not span.is_recording()
    with tracer.start_as_current_span("GET /thing") as request:
        assert request.is_recording()
        with tracer.start_as_current_span("DynamoDB.PutItem", attributes=aws) as span:
            assert span.is_recording()


def _dynamodb_app(*, record_parentless_aws_calls: bool = False) -> Any:
    """An instrumented app whose lifespan seeds DynamoDB and whose one route reads it.

    Args:
        record_parentless_aws_calls: passed through to `instrument_fastapi`.

    Returns:
        The FastAPI application.
    """
    from collections.abc import AsyncIterator
    from contextlib import asynccontextmanager

    import boto3
    from fastapi import FastAPI

    from webbpulse.otel import instrument_fastapi

    def client() -> Any:
        """A DynamoDB client against moto.

        Returns:
            The client.
        """
        return boto3.client("dynamodb", region_name="us-west-2")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        """Create and seed a table, the way a product's startup seed does."""
        dynamodb = client()
        dynamodb.create_table(
            TableName="cars",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        dynamodb.describe_table(TableName="cars")
        for index in range(25):
            dynamodb.put_item(TableName="cars", Item={"pk": {"S": f"car-{index}"}})
        await asyncio.to_thread(dynamodb.describe_table, TableName="cars")
        yield

    import asyncio

    app = FastAPI(lifespan=lifespan)

    @app.get("/thing")
    def thing() -> dict[str, int]:
        """Read the seeded table inside a request."""
        return {"count": client().scan(TableName="cars")["Count"]}

    instrument_fastapi(
        app,
        flush_per_request=False,
        flush_on_shutdown=False,
        record_parentless_aws_calls=record_parentless_aws_calls,
    )
    return app


@pytest.fixture
def _instrumented_botocore(monkeypatch: MonkeyPatch) -> Any:
    """Moto credentials and a botocore instrumentation bound to this test's provider.

    The instrumentor is a process-wide singleton that binds its tracer when it instruments, so
    it is taken off first and `configure_tracing` puts it back against the new provider.
    """
    from moto import mock_aws
    from opentelemetry.instrumentation.botocore import BotocoreInstrumentor

    monkeypatch.delenv(OTEL_DISABLED_ENV, raising=False)
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_DEFAULT_REGION", "us-west-2"),
    ):
        monkeypatch.setenv(name, value)
    instrumentor = BotocoreInstrumentor()  # type: ignore[no-untyped-call]
    if instrumentor.is_instrumented_by_opentelemetry:
        instrumentor.uninstrument()
    configure_tracing("cars", endpoint="http://localhost:4318/v1/traces")
    with mock_aws():
        yield
    if instrumentor.is_instrumented_by_opentelemetry:
        instrumentor.uninstrument()
    processor = otel._PROCESSOR
    if processor is not None:
        with processor._lock:
            processor._buffers.clear()
            processor._pending.clear()
    shutdown_tracing(1)


def _buffered_span_names(processor: TailSamplingSpanProcessor) -> list[list[str]]:
    """The span names of every buffered trace.

    Args:
        processor: the processor to read.

    Returns:
        One sorted name list per buffered trace.
    """
    with processor._lock:
        return [sorted(span.name for span in spans) for spans in processor._buffers.values()]


@pytest.mark.usefixtures("_instrumented_botocore")
def test_lifespan_aws_calls_produce_no_buffered_traces() -> None:
    """The seed's calls, on the loop and in a worker thread, leave nothing behind to flush."""
    from fastapi.testclient import TestClient

    app = _dynamodb_app()
    processor = otel._PROCESSOR
    assert processor is not None

    with TestClient(app) as client:
        assert _buffered_span_names(processor) == []
        assert processor.queued_spans == 0

        assert client.get("/thing").json() == {"count": 25}

    traces = _buffered_span_names(processor)
    assert len(traces) == 1, "the request's own trace must still be recorded"
    assert "DynamoDB.Scan" in traces[0]


@pytest.mark.usefixtures("_instrumented_botocore")
def test_parentless_aws_calls_can_still_be_recorded_on_request() -> None:
    """`record_parentless_aws_calls=True` keeps the old behaviour: one root trace per call."""
    from fastapi.testclient import TestClient

    app = _dynamodb_app(record_parentless_aws_calls=True)
    processor = otel._PROCESSOR
    assert processor is not None

    with TestClient(app):
        traces = _buffered_span_names(processor)

    assert len(traces) == 28
    assert all(len(names) == 1 for names in traces)


class _HungExporter:
    """An exporter that records each call and then hangs until the test releases it."""

    def __init__(self) -> None:
        """Record nothing yet and start unreleased."""
        self.calls: list[int] = []
        self.entered = threading.Event()
        self.release = threading.Event()

    def export(self, spans: Any) -> Any:
        """Record the batch size, then hang until released.

        Args:
            spans: the batch handed over.

        Returns:
            `SpanExportResult.SUCCESS`.
        """
        from opentelemetry.sdk.trace.export import SpanExportResult

        self.calls.append(len(spans))
        self.entered.set()
        self.release.wait(timeout=10)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        """Do nothing."""


def _run_bounded(target: Callable[[], None], seconds: float) -> bool:
    """Run `target` on a daemon thread and report whether it finished within `seconds`.

    Args:
        target: the work that must not block.
        seconds: how long to wait for it.

    Returns:
        Whether the thread finished in time.
    """
    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout=seconds)
    return not worker.is_alive()


def test_buffer_overflow_with_a_hung_exporter_never_calls_the_exporter_from_on_end() -> None:
    """Overflowing `max_buffered_traces` queues the evicted traces instead of exporting them inline."""
    exporter = _HungExporter()
    processor, tracer = _chunk_harness(
        cast("Any", exporter), max_export_batch_size=10, max_queue_size=100, max_buffered_traces=2
    )

    try:
        assert _run_bounded(lambda: _buffer_single_span_traces(tracer, 5), 2.0), "on_end blocked on the exporter"
        assert exporter.calls == []
        assert processor.evicted_traces == 3
        assert processor.queued_spans == 3
    finally:
        exporter.release.set()

    assert processor.force_flush(5000) is True
    assert sum(exporter.calls) == 5
    assert processor.dropped_spans == 0


def test_overflow_eviction_is_not_blocked_by_an_export_in_flight() -> None:
    """While a flush is stuck inside the exporter, other threads still overflow the buffer freely."""
    exporter = _HungExporter()
    processor, tracer = _chunk_harness(
        cast("Any", exporter), max_export_batch_size=10, max_queue_size=100, max_buffered_traces=2
    )
    _buffer_single_span_traces(tracer, 1)

    flusher = threading.Thread(target=lambda: processor.force_flush(10000), daemon=True)
    flusher.start()
    try:
        assert exporter.entered.wait(timeout=2), "the flush never reached the exporter"

        assert _run_bounded(lambda: _buffer_single_span_traces(tracer, 6), 2.0), (
            "on_end waited for the export in flight to finish"
        )
        assert processor.evicted_traces == 4
        assert processor.queued_spans == 4
        assert exporter.calls == [1]
    finally:
        exporter.release.set()
        flusher.join(timeout=5)

    assert processor.force_flush(5000) is True
    assert sum(exporter.calls) == 7


def test_concurrent_overflow_and_flushes_export_every_span_once_or_count_it_dropped() -> None:
    """Under contention every kept span is exported exactly once or counted in `dropped_spans`."""
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    processor, tracer = _chunk_harness(
        cast("Any", exporter), max_export_batch_size=8, max_queue_size=16, max_buffered_traces=4
    )
    writers = 8
    traces_per_writer = 50
    spans_per_trace = 2
    stop = threading.Event()

    def write() -> None:
        """End a stream of two-span traces, overflowing the trace buffer as it goes."""
        for index in range(traces_per_writer):
            with tracer.start_as_current_span(f"root-{index}"), tracer.start_as_current_span("child"):
                pass

    def flush() -> None:
        """Flush repeatedly until the writers finish."""
        while not stop.is_set():
            processor.force_flush(1000)

    flushers = [threading.Thread(target=flush) for _ in range(3)]
    threads = [threading.Thread(target=write) for _ in range(writers)]
    for thread in [*flushers, *threads]:
        thread.start()
    for thread in threads:
        thread.join()
    stop.set()
    for thread in flushers:
        thread.join()
    assert processor.force_flush(5000) is True

    exported = exporter.get_finished_spans()
    contexts = [span.get_span_context() for span in exported]
    span_ids = {context.span_id for context in contexts if context is not None}
    assert len(span_ids) == len(exported), "a span was exported twice"
    assert len(exported) + processor.dropped_spans == writers * traces_per_writer * spans_per_trace
    assert processor.evicted_traces > 0, "the test never overflowed the trace buffer"
    assert processor.queued_spans == 0
