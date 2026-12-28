"""OpenTelemetry tracing, exported to AWS X-Ray over the OTLP endpoint.

Builds the whole pipeline in process from `configure_tracing`: a SigV4-signed OTLP
exporter behind a tail sampling processor that always keeps error traces.

## Why there is no `BatchSpanProcessor`

The SDK's default pipeline is a `BatchSpanProcessor`, which hands spans to a background
thread that exports on a `schedule_delay_millis` timer. That is the wrong shape for Lambda.
Between invocations the sandbox is frozen, so the timer does not fire and the background
thread does not run; the batch sits in the queue until either the next invocation thaws the
sandbox, by which time the export deadline it was computed against has already passed, or
the sandbox is torn down and the batch is lost. Tuning the schedule delay down only narrows
the window, because the freeze can land anywhere inside it.

`SimpleSpanProcessor` is the usual Lambda answer: it exports on the thread that ended the
span, so nothing is ever queued across a freeze. This module takes the same synchronous
approach but keeps the tail decision, which `SimpleSpanProcessor` cannot make because it has
already exported a span before the trace's outcome is known. `TailSamplingSpanProcessor`
buffers a trace in memory only until the trace is complete, and
`TelemetryFlushMiddleware` then exports it synchronously, inside the invocation, before
the final response body is sent, since sending it ends the invocation. The cost is the same
as `SimpleSpanProcessor`'s, one blocking export per request rather than per span. The hold
does not always keep an export ahead of the freeze, which the section on expired signatures
covers.

## Why the flush is chunked and budgeted

A cold start can leave far more than one request's worth of spans behind. Kept spans go into
a bounded queue that `force_flush` drains one exporter call per `max_export_batch_size`
spans, never one call per trace, and starts no call past its deadline. The per-request
flush budget is tens of milliseconds, and `TelemetryFlushMiddleware` releases the response
when it runs out even if a call is still in flight; what was not reached stays queued for the
next invocation. Once the queue is full, further kept spans are dropped and counted, so
memory stays bounded across a run of short invocations.

Most of that backlog should never exist. Once `instrument_fastapi` has made every request a
server span, an AWS SDK call with no parent was made outside any request, typically a seed
or settings load in the lifespan, and each one would be its own single-span root trace. The
root sampler drops those. A process that never calls `instrument_fastapi`, such as an
uninstrumented event consumer, keeps them, because there they are the only trace it has.

Two paths remain where a buffered trace would otherwise outlive the process. A trace whose
spans are still open when the response returns stays buffered by design, and a background
task outliving the request is the normal way that happens. And an export that fails inside
the request leaves nothing behind to retry. Both are resolved on container shutdown:
`instrument_fastapi` wraps the app's lifespan so the ASGI shutdown event flushes and shuts
the provider down. `shutdown_flush_timeout_millis` bounds that flush well under the grace
period Lambda gives the runtime, because the alternative to a bounded flush is SIGKILL,
which loses the spans anyway and fails the container's shutdown.

## Why the export path is single-flight

Those two flush paths run on separate worker threads of the default executor, so on the way
out an in-flight request's flush overlaps the lifespan's. The SigV4 signing session under the
exporter is not safe to drive concurrently: it reads the credentials object attribute by
attribute per signature, so overlapping exports could emit a request whose access key id and
signing key came from different resolutions, which X-Ray rejects with 403. So
`TailSamplingSpanProcessor` serialises export, the exporter's `force_flush` and its
`shutdown` behind one lock, and `_ReresolvingCredentials` pins one frozen snapshot per
signature. See those classes for the detail.

## Why an expired signature gets one more attempt

`SigV4Session` signs each attempt immediately before sending it, so a signature only goes stale
when the thread stops between signing and the bytes leaving. The final body hold described
above does not rule that out. Behind a `BaseHTTPMiddleware`, which `RequestIdMiddleware` is,
the response body arrives with `more_body=True` and only the empty closing message is held, so
the client already has the whole body while the export runs. The sandbox can freeze mid-export
and thaw minutes later for shutdown, when X-Ray refuses the request with `Signature expired`.
The exporter does not retry a 403, so `_PinnedCredentialSession` signs and sends that one
rejection once more, inside the shutdown flush budget. Every other rejection is left to the
exporter.

## When an export failure stops being a fault

An export that fails because the process is going away says nothing about the application, so
it logs at WARNING rather than ERROR. The window that judgement depends on opens at the first
sign of shutdown, not at the provider's `shutdown`: under the Lambda Web Adapter the last
request's synchronous flush runs between uvicorn's `SIGTERM` handler and the ASGI lifespan
shutdown event, so a window opened inside `shutdown` is opened after the failure it exists to
explain. `_install_sigterm_hook` chains uvicorn's handler and the lifespan wrapper flips the
same flag, and `shutdown_signalled` is what the failure paths read. An entrypoint configures
tracing before `uvicorn.run`, and uvicorn then replaces the process's `SIGTERM` handler, so the
lifespan wrapper installs the hook again once uvicorn's handler is in place.

The provider is constructed with `shutdown_on_exit=False` because the SDK's `atexit` hook
cannot see that the lifespan already shut the provider down and calls it again, which the
exporter answers with `Exporter already shutdown, ignoring call`. `_register_shutdown_atexit`
replaces it with an idempotent one, so a process that never ran a lifespan still flushes.

`_log_export_response_bodies` wraps the exporter's `_export` to record a rejected batch's
status, response body and `x-amzn-*` diagnostic headers, which the stock exporter discards
before reporting the failure. Only response data is read, never request headers, so no
credential or signature can reach the logs.

## Plain OTLP collectors and log export

An endpoint that is not X-Ray, such as the Spanwake ingest, gets the plain OTLP/HTTP
exporter with gzip compression. When `WEBBPULSE_OTLP_API_KEY` resolves, from the
environment or through the settings' `resolve_secret`, it is sent as
`Authorization: Bearer <key>`; it is never logged, and only whether one was found is.

`configure_log_export` is opt-in behind `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`. It installs a
`LoggerProvider` with a `BatchLogRecordProcessor` and bridges the root logger into it with
`OtlpLoggingHandler`. The batch processor's timer cannot be trusted across a Lambda freeze
any more than the span one could, so `flush_logs` runs next to `flush_tracing` in the
per-request flush and in the shutdown paths. With the variable unset nothing is installed.
"""

from __future__ import annotations

import atexit
import logging
import os
import sys
import threading
import time
import traceback
import warnings
from collections import deque
from collections.abc import Mapping, MutableMapping
from contextlib import asynccontextmanager, contextmanager
from typing import TYPE_CHECKING, Any, Final, Literal, cast
from urllib.parse import urlsplit

from webbpulse.url_redaction import redact_path, redact_query, redact_route, redact_url, redact_urls_in_text

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import AsyncIterator, Callable, Iterator, Sequence

    from fastapi import FastAPI
    from opentelemetry.context import Context
    from opentelemetry.instrumentation.botocore import BotocoreInstrumentor
    from opentelemetry.logs import SeverityNumber
    from opentelemetry.sdk.logs import LoggerProvider
    from opentelemetry.sdk.logs.export import LogRecordExporter
    from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor
    from opentelemetry.sdk.trace.export import SpanExporter
    from opentelemetry.sdk.trace.sampling import Sampler, SamplingResult
    from opentelemetry.trace import Link, SpanKind
    from opentelemetry.trace import Span as TraceSpan
    from opentelemetry.trace.span import TraceState
    from opentelemetry.util.types import Attributes, AttributeValue

__all__ = [
    "LOGS_ENDPOINT_ENV",
    "OTEL_DISABLED_ENV",
    "OTLP_API_KEY_SECRET",
    "SAMPLE_RATIO_ENV",
    "SHUTDOWN_FLUSH_TIMEOUT_ENV",
    "OtlpLoggingHandler",
    "SecretResolver",
    "TailSamplingSpanProcessor",
    "TelemetryFlushMiddleware",
    "configure_log_export",
    "configure_tracing",
    "flush_logs",
    "flush_metrics",
    "flush_tracing",
    "install_telemetry_flush",
    "instrument_fastapi",
    "is_tracing_enabled",
    "note_shutdown_signal",
    "redact_server_span",
    "resolve_sample_ratio",
    "resolve_shutdown_flush_timeout",
    "shutdown_log_export",
    "shutdown_signalled",
    "shutdown_tracing",
    "xray_otlp_endpoint",
]

_log = logging.getLogger(__name__)

OTEL_DISABLED_ENV: Final = "WEBBPULSE_OTEL_DISABLED"

SAMPLE_RATIO_ENV: Final = "WEBBPULSE_OTEL_SAMPLE_RATIO"

SHUTDOWN_FLUSH_TIMEOUT_ENV: Final = "WEBBPULSE_OTEL_SHUTDOWN_FLUSH_TIMEOUT_MILLIS"

LOGS_ENDPOINT_ENV: Final = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"

OTLP_API_KEY_SECRET: Final = "WEBBPULSE_OTLP_API_KEY"

type SecretResolver = Callable[[str], str | None]

_OTEL_LOGGER_PREFIX: Final = "opentelemetry"

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"localhost", "127.0.0.1", "::1"})

_SEVERITY_FLOORS: Final[tuple[tuple[int, int], ...]] = (
    (logging.CRITICAL, 21),
    (logging.ERROR, 17),
    (logging.WARNING, 13),
    (logging.INFO, 9),
    (logging.DEBUG, 5),
)

_TRACE_SEVERITY: Final = 1

_STANDARD_RECORD_FIELDS: Final[frozenset[str]] = frozenset(
    {*vars(logging.LogRecord("", 0, "", 0, "", (), None)), "message", "asctime", "taskName"},
)

_LEGACY_LOGS_DEPRECATION: Final = r"The opentelemetry\._logs module is deprecated"

_TRUTHY: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})

_TRACE_ID_LIMIT: Final = (1 << 64) - 1

_EXCEPTION_EVENT_NAME: Final = "exception"

_DEFAULT_MAX_SPANS_PER_TRACE: Final = 2048

_DEFAULT_MAX_BUFFERED_TRACES: Final = 1024

_DEFAULT_MAX_TRACE_AGE_SECONDS: Final = 300.0

_DEFAULT_FLUSH_TIMEOUT_MILLIS: Final = 1000

_DEFAULT_SHUTDOWN_FLUSH_TIMEOUT_MILLIS: Final = 300

_MAX_SHUTDOWN_FLUSH_TIMEOUT_MILLIS: Final = 1500

_DEFAULT_MAX_EXPORT_BATCH_SIZE: Final = 256

_DEFAULT_MAX_EXPORT_QUEUE_SIZE: Final = 2048

_DEFAULT_FLUSH_BUDGET_MILLIS: Final = 50

_AWS_API_RPC_SYSTEM: Final = "aws-api"

_DROP_PARENTLESS_AWS_CALLS = threading.Event()

OverflowPolicy = Literal["export", "drop"]

_CONFIGURED = False

_PROCESSOR: TailSamplingSpanProcessor | None = None

_LOGGER_PROVIDER: LoggerProvider | None = None

_LOG_HANDLER: OtlpLoggingHandler | None = None

_EXPORT_TIMEOUT_MILLIS: int = _DEFAULT_FLUSH_TIMEOUT_MILLIS

_FLUSH_WRAPPED_ATTR: Final = "_webbpulse_flush_wrapped"

_SHUTDOWN_WRAPPED_ATTR: Final = "_webbpulse_shutdown_flush_wrapped"
_FLUSH_SCOPE_KEY: Final = "webbpulse.telemetry_flush"

_SHUTTING_DOWN = threading.Event()

_SIGTERM_HOOK: Any = None

_ATEXIT_REGISTERED = False


def shutdown_signalled() -> bool:
    """Whether a shutdown signal has been seen, from `SIGTERM` or an ASGI lifespan shutdown.

    Read by the export failure paths to decide whether a failure is a fault worth an ERROR or
    the expected outcome of a process already on its way out.
    """
    return _SHUTTING_DOWN.is_set()


def note_shutdown_signal(source: str) -> None:
    """Open the teardown window, so later export failures log at WARNING rather than ERROR.

    Idempotent, and safe from a signal handler: setting an `Event` and a logging call are all
    it does.

    Args:
        source: what observed the shutdown, recorded on the one log line this emits.
    """
    if _SHUTTING_DOWN.is_set():
        return
    _SHUTTING_DOWN.set()
    _log.info("Shutdown signalled; demoting later span export failures.", extra={"shutdown_source": source})


def _install_sigterm_hook() -> None:
    """Flip the teardown flag on `SIGTERM`, then run whatever handler was already installed.

    Lambda sends `SIGTERM` before the sandbox goes away, and uvicorn's own handler starts the
    ASGI shutdown from it. The last request's synchronous flush runs between that signal and
    the lifespan shutdown event, so waiting for the provider's `shutdown` to open the demotion
    window leaves that flush's `403` at ERROR. Chaining rather than replacing keeps uvicorn's
    graceful shutdown intact.

    Called from `configure_tracing`, for a process that never starts uvicorn, and again from
    the lifespan wrapper, because `uvicorn.run` replaces whatever `configure_tracing` installed.
    A no-op while the hook is already the current handler. uvicorn restores the earlier hook
    as it exits and raises the signal again, which ends the process.

    Only installable from the main thread, and a no-op anywhere else, which is what `signal`
    itself requires.
    """
    global _SIGTERM_HOOK

    import signal  # noqa: PLC0415

    if threading.current_thread() is not threading.main_thread():
        return

    try:
        previous = signal.getsignal(signal.SIGTERM)
    except (OSError, ValueError):  # pragma: no cover
        return
    if previous is _SIGTERM_HOOK:
        return

    def handler(signum: int, frame: Any) -> None:
        """Note the signal, then delegate to the handler that was installed before us."""
        try:
            note_shutdown_signal("sigterm")
        finally:
            if callable(previous):
                previous(signum, frame)
            elif previous is signal.SIG_DFL:
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                signal.raise_signal(signal.SIGTERM)

    try:
        signal.signal(signal.SIGTERM, handler)
    except (OSError, ValueError):  # pragma: no cover
        return
    _SIGTERM_HOOK = handler


def is_tracing_enabled() -> bool:
    """Whether tracing should be set up at all.

    Disabled explicitly by `WEBBPULSE_OTEL_DISABLED`, and by OpenTelemetry's own
    `OTEL_SDK_DISABLED`, which the specification defines and which tooling already honours.
    """
    if os.environ.get(OTEL_DISABLED_ENV, "").strip().lower() in _TRUTHY:
        return False
    return os.environ.get("OTEL_SDK_DISABLED", "").strip().lower() not in _TRUTHY


def _tracer_provider_installed() -> bool:
    """Whether spans started in this process have a real tracer provider to go to.

    True once `configure_tracing` installed one, or when something else already set an SDK
    provider globally, such as the ADOT Lambda layer's auto-instrumentation wrapper. Checking
    `sys.modules` first means a process that never imported the OpenTelemetry API pays no
    import to learn that nothing was configured.
    """
    if _CONFIGURED:
        return True
    if "opentelemetry.trace" not in sys.modules:
        return False
    from opentelemetry import trace  # noqa: PLC0415

    provider = trace.get_tracer_provider()
    return not isinstance(provider, (trace.ProxyTracerProvider, trace.NoOpTracerProvider))


def xray_otlp_endpoint(region: str | None = None) -> str:
    """The CloudWatch X-Ray OTLP trace endpoint for a region.

    Falls back to `AWS_REGION`, which Lambda always sets, and then to `us-west-2`, which is
    the only region this estate runs in.
    """
    resolved = region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-west-2"
    return f"https://xray.{resolved}.amazonaws.com/v1/traces"


def _coerce_ratio(raw: str, source: str) -> float | None:
    """Parse a ratio from an environment variable, refusing anything outside `[0.0, 1.0]`."""
    try:
        value = float(raw)
    except (TypeError, ValueError):
        _log.warning("Ignoring unparseable sampling ratio.", extra={"source": source, "value": raw})
        return None
    if not 0.0 <= value <= 1.0:
        _log.warning(
            "Ignoring out-of-range sampling ratio; it must be between 0.0 and 1.0.",
            extra={"source": source, "value": raw},
        )
        return None
    return value


def resolve_sample_ratio(explicit: float | None = None) -> float:
    """The tail sampling probability, from the argument or the environment.

    First match wins: `explicit`, then `WEBBPULSE_OTEL_SAMPLE_RATIO`, then
    `OTEL_TRACES_SAMPLER_ARG` under a ratio sampler, then `1.0`.
    """
    if explicit is not None:
        if not 0.0 <= explicit <= 1.0:
            msg = f"sample_ratio must be between 0.0 and 1.0, got {explicit!r}"
            raise ValueError(msg)
        return explicit

    candidates: list[tuple[str, str]] = []
    if raw := os.environ.get(SAMPLE_RATIO_ENV, "").strip():
        candidates.append((SAMPLE_RATIO_ENV, raw))

    sampler = os.environ.get("OTEL_TRACES_SAMPLER", "").strip().lower()
    is_ratio_sampler = sampler in ("traceidratio", "parentbased_traceidratio")
    if is_ratio_sampler and (raw := os.environ.get("OTEL_TRACES_SAMPLER_ARG", "").strip()):
        candidates.append(("OTEL_TRACES_SAMPLER_ARG", raw))

    for source, raw in candidates:
        if (value := _coerce_ratio(raw, source)) is not None:
            return value

    return 1.0


def resolve_shutdown_flush_timeout(explicit: int | None = None) -> int:
    """The ceiling on the shutdown flush, in milliseconds.

    First match wins: `explicit`, then `WEBBPULSE_OTEL_SHUTDOWN_FLUSH_TIMEOUT_MILLIS`, then
    300 ms. The default is deliberately small. Lambda reserves only a slice of the 2000 ms
    shutdown budget for the runtime process before `SIGKILL`, and a flush that outlasts it
    loses the spans anyway while also failing the container's shutdown, so a bounded flush
    that gives up is strictly better than an unbounded one that is killed.

    Anything above `_MAX_SHUTDOWN_FLUSH_TIMEOUT_MILLIS` is clamped rather than honoured, so
    no configuration can push the flush past the whole shutdown budget.
    """
    if explicit is not None:
        if explicit < 1:
            msg = f"shutdown_flush_timeout_millis must be at least 1, got {explicit!r}"
            raise ValueError(msg)
        return min(explicit, _MAX_SHUTDOWN_FLUSH_TIMEOUT_MILLIS)

    if raw := os.environ.get(SHUTDOWN_FLUSH_TIMEOUT_ENV, "").strip():
        try:
            value = int(raw)
        except ValueError:
            _log.warning(
                "Ignoring unparseable shutdown flush timeout.",
                extra={"source": SHUTDOWN_FLUSH_TIMEOUT_ENV, "value": raw},
            )
        else:
            if value < 1:
                _log.warning(
                    "Ignoring non-positive shutdown flush timeout.",
                    extra={"source": SHUTDOWN_FLUSH_TIMEOUT_ENV, "value": raw},
                )
            else:
                return min(value, _MAX_SHUTDOWN_FLUSH_TIMEOUT_MILLIS)

    return _DEFAULT_SHUTDOWN_FLUSH_TIMEOUT_MILLIS


def _ratio_bound(ratio: float) -> int:
    """The keep threshold for a ratio, identical to `TraceIdRatioBased.get_bound_for_rate`."""
    return round(ratio * (_TRACE_ID_LIMIT + 1))


def _trace_id_is_sampled(trace_id: int, bound: int) -> bool:
    """The SDK's `TraceIdRatioBased` decision, as a pure function of the trace id.

    Reimplemented rather than approximated so this service agrees with an upstream one
    running the stock sampler at the same ratio.
    """
    return (trace_id & _TRACE_ID_LIMIT) < bound


def _span_signals_error(span: ReadableSpan) -> bool:
    """Whether a span marks its trace as one that must be kept.

    Two signals, since instrumentations use both: `StatusCode.ERROR` and an `exception`
    event, which does not always set the status.
    """
    from opentelemetry.trace import StatusCode  # noqa: PLC0415

    if span.status.status_code is StatusCode.ERROR:
        return True
    return any(event.name == _EXCEPTION_EVENT_NAME for event in span.events or ())


_OTLP_EXPORTER_LOGGER: Final = "opentelemetry.exporter.otlp.proto.http.trace_exporter"


class _DemoteToWarning(logging.Filter):
    """Rewrites ERROR records to WARNING while the process is shutting down.

    The OTLP exporter reports a failed batch with its own `_logger.error`, which this package
    does not route. On the teardown path that is the `timeout, max retries or shutdown` line,
    any read timeout behind it, and the `403` a torn-down sandbox answers with, all of which
    are the expected outcome of a flush deliberately bounded well under Lambda's grace period
    rather than a fault. Left at ERROR they page someone for working as designed.

    The decision is made per record rather than by when the filter is attached, because the
    window that matters opens before any code in this module is reached. Under the Lambda Web
    Adapter the last request's synchronous flush runs between uvicorn's `SIGTERM` handler and
    the ASGI lifespan shutdown event, so a filter attached only inside the provider's
    `shutdown` is installed too late to catch it. `shutdown_signalled` is what both of those
    moments flip, and an explicit teardown flush sets `forced` for the flush it wraps.
    """

    def __init__(self) -> None:
        """Start out demoting only once a shutdown has been signalled."""
        super().__init__()
        self.forced = False

    def filter(self, record: logging.LogRecord) -> bool:
        """Demote one record, never dropping it."""
        if record.levelno == logging.ERROR and (self.forced or shutdown_signalled()):
            record.levelno = logging.WARNING
            record.levelname = "WARNING"
        return True


_EXPORTER_DEMOTE_FILTER: Final = _DemoteToWarning()


def _install_exporter_log_demotion() -> None:
    """Attach the demotion filter to the OTLP exporter's logger for the life of the process.

    Attached once and left in place. The filter is a no-op until a shutdown is signalled, so
    a steady-state export failure still gets its ERROR.
    """
    logger = logging.getLogger(_OTLP_EXPORTER_LOGGER)
    if _EXPORTER_DEMOTE_FILTER not in logger.filters:
        logger.addFilter(_EXPORTER_DEMOTE_FILTER)


@contextmanager
def _exporter_teardown_logging() -> Iterator[None]:
    """Demote the OTLP exporter's own ERROR lines for the duration of a teardown flush.

    Forces the demotion for the body even when no signal was seen, which covers a shutdown
    driven straight from `shutdown_tracing` rather than by a signal.
    """
    _install_exporter_log_demotion()
    previous = _EXPORTER_DEMOTE_FILTER.forced
    _EXPORTER_DEMOTE_FILTER.forced = True
    try:
        yield
    finally:
        _EXPORTER_DEMOTE_FILTER.forced = previous


def _is_non_positive_timeout_error(error: ValueError) -> bool:
    """Whether a `ValueError` is urllib3 rejecting a timeout that had already expired.

    Matched on the message because urllib3 raises a bare `ValueError` with nothing else to
    key on. Kept tight so an unrelated `ValueError` still gets its ERROR and traceback.
    """
    message = str(error).lower()
    return "timeout" in message and "less than or equal to 0" in message


class TailSamplingSpanProcessor:
    """Buffers spans per trace and decides at flush time whether to export the trace.

    Structurally a `SpanProcessor` but not a subclass, so this module still imports without
    the `otel` extra. It performs the export itself, so register no `BatchSpanProcessor`
    alongside it for the same exporter.

    Args:
        exporter: the `SpanExporter` a kept trace is handed to. Normally the OTLP HTTP
            exporter; an `InMemorySpanExporter` in tests.
        sample_ratio: probability in `[0.0, 1.0]` that a non-error trace is kept.
        always_sample_errors: keep a trace when any of its spans has `StatusCode.ERROR` or an
            `exception` event. Turning this off reduces the processor to a tail-side
            reimplementation of head ratio sampling, which is only useful for comparison.
        max_spans_per_trace: per-trace buffer ceiling.
        on_overflow: what to do with a trace that exceeds the ceiling. `"export"` keeps it
            and queues the rest of it for the next flush; `"drop"` discards it.
        max_buffered_traces: ceiling on the *number* of traces buffered at once, which is the
            other half of the memory bound. See `_evict_oldest`.
        max_trace_age_seconds: how long a trace may sit buffered before it is judged early.
        max_export_batch_size: most spans handed to the exporter in one call. `force_flush`
            exports kept traces in chunks of this size, never one call per trace.
        max_queue_size: most kept spans waiting for export. A span kept while the queue is
            full is dropped and counted in `dropped_spans`. Traces resolved early, by the
            per-trace cap or by eviction, join the same queue, so `on_end` never calls the
            exporter.
        clock: monotonic clock, in seconds, that `force_flush` measures its deadline against.
            `None` reads `time.monotonic`; tests inject a fake one.

    Raises:
        ValueError: when a limit is out of range.
    """

    def __init__(
        self,
        exporter: SpanExporter,
        *,
        sample_ratio: float = 1.0,
        always_sample_errors: bool = True,
        max_spans_per_trace: int = _DEFAULT_MAX_SPANS_PER_TRACE,
        on_overflow: OverflowPolicy = "export",
        max_buffered_traces: int = _DEFAULT_MAX_BUFFERED_TRACES,
        max_trace_age_seconds: float = _DEFAULT_MAX_TRACE_AGE_SECONDS,
        max_export_batch_size: int = _DEFAULT_MAX_EXPORT_BATCH_SIZE,
        max_queue_size: int = _DEFAULT_MAX_EXPORT_QUEUE_SIZE,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Validate the sampling and buffering limits and set up the per-trace buffers."""
        if not 0.0 <= sample_ratio <= 1.0:
            msg = f"sample_ratio must be between 0.0 and 1.0, got {sample_ratio!r}"
            raise ValueError(msg)
        if max_spans_per_trace < 1:
            msg = f"max_spans_per_trace must be at least 1, got {max_spans_per_trace!r}"
            raise ValueError(msg)
        if on_overflow not in ("export", "drop"):
            msg = f"on_overflow must be 'export' or 'drop', got {on_overflow!r}"
            raise ValueError(msg)
        if max_buffered_traces < 1:
            msg = f"max_buffered_traces must be at least 1, got {max_buffered_traces!r}"
            raise ValueError(msg)
        if max_trace_age_seconds <= 0:
            msg = f"max_trace_age_seconds must be positive, got {max_trace_age_seconds!r}"
            raise ValueError(msg)
        if max_export_batch_size < 1:
            msg = f"max_export_batch_size must be at least 1, got {max_export_batch_size!r}"
            raise ValueError(msg)
        if max_queue_size < max_export_batch_size:
            msg = (
                f"max_queue_size must be at least max_export_batch_size ({max_export_batch_size}), "
                f"got {max_queue_size!r}"
            )
            raise ValueError(msg)

        self._exporter = exporter
        self._sample_ratio = sample_ratio
        self._bound = _ratio_bound(sample_ratio)
        self._always_sample_errors = always_sample_errors
        self._max_spans_per_trace = max_spans_per_trace
        self._on_overflow: OverflowPolicy = on_overflow
        self._max_buffered_traces = max_buffered_traces
        self._max_trace_age_seconds = max_trace_age_seconds
        self._max_export_batch_size = max_export_batch_size
        self._max_queue_size = max_queue_size
        self._clock = clock

        self._lock = threading.Lock()
        self._export_lock = threading.Lock()
        self._buffers: dict[int, list[ReadableSpan]] = {}
        self._open_spans: dict[int, int] = {}
        self._started_at: dict[int, float] = {}
        self._overflowed_keep: set[int] = set()
        self._overflowed_drop: set[int] = set()
        self._pending: deque[ReadableSpan] = deque()
        self._reported_dropped_spans = 0
        self._shutdown = False
        self._tearing_down = False

        self.dropped_traces = 0
        self.sampled_out_traces = 0
        self.exported_traces = 0
        self.evicted_traces = 0
        self.dropped_spans = 0

    @property
    def sample_ratio(self) -> float:
        """The probability a non-error trace is kept."""
        return self._sample_ratio

    @property
    def queued_spans(self) -> int:
        """How many kept spans are waiting for a flush to export them."""
        with self._lock:
            return len(self._pending)

    def _now(self) -> float:
        """The current reading of the injected clock, or of `time.monotonic` without one."""
        return self._clock() if self._clock is not None else time.monotonic()

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        """Count the span as in flight, so a flush knows the trace is not complete yet.

        Only resolving a trace at zero open spans is what makes the decision per trace
        rather than per flush. The span is also made to redact the URLs in any exception
        event or error status it records, child spans included.
        """
        _redact_span_errors(span)
        context = span.get_span_context()
        if context is None:
            return
        with self._lock:
            self._open_spans[context.trace_id] = self._open_spans.get(context.trace_id, 0) + 1

    def _on_ending(self, span: Span) -> None:
        """Called by `Span.end` before `on_end`. Nothing to mutate before the buffer."""

    def on_end(self, span: ReadableSpan) -> None:
        """Buffer an ended span, or queue it for export if its trace already overflowed.

        Deliberately does not filter on `trace_flags.sampled`: that flag records a head
        decision, and this processor exists to make a later one.

        Never calls the exporter. Whatever this resolves is queued under `_lock` and goes
        out on the next `force_flush`, so a slow or hung export cannot stall the thread
        ending a span.
        """
        if self._shutdown:
            return
        context = span.get_span_context()
        if context is None:
            return
        trace_id = context.trace_id

        with self._lock:
            complete = self._close_span_locked(trace_id)

            if trace_id in self._overflowed_drop:
                if complete:
                    self._overflowed_drop.discard(trace_id)
                return
            if trace_id in self._overflowed_keep:
                self._enqueue_locked([span])
                if complete:
                    self._overflowed_keep.discard(trace_id)
            else:
                buffer = self._buffers.setdefault(trace_id, [])
                self._started_at.setdefault(trace_id, time.monotonic())
                if len(buffer) < self._max_spans_per_trace:
                    buffer.append(span)
                    self._evict_locked()
                else:
                    self._enqueue_locked(self._resolve_overflow_locked(trace_id, buffer, span))

    def _close_span_locked(self, trace_id: int) -> bool:
        """Decrement a trace's open-span count. Returns whether it just reached zero.

        An overflowed trace stays counted here even though its buffer is gone, because the
        count is what tells its overflow marker when it is safe to drop.
        """
        remaining = self._open_spans.get(trace_id)
        if remaining is None:
            return False
        if remaining <= 1:
            del self._open_spans[trace_id]
            return True
        self._open_spans[trace_id] = remaining - 1
        return False

    def _resolve_overflow_locked(
        self, trace_id: int, buffer: list[ReadableSpan], span: ReadableSpan
    ) -> list[ReadableSpan]:
        """Resolve a trace that hit the per-trace cap. Returns the spans to queue for export."""
        del self._buffers[trace_id]
        self._started_at.pop(trace_id, None)
        if self._on_overflow == "drop":
            self._overflowed_drop.add(trace_id)
            self.dropped_traces += 1
            _log.warning(
                "Dropped a trace that exceeded the tail sampling buffer cap.",
                extra={
                    "otel_trace_id": f"{trace_id:032x}",
                    "max_spans_per_trace": self._max_spans_per_trace,
                },
            )
            return []

        self._overflowed_keep.add(trace_id)
        _log.warning(
            "Exporting a trace that exceeded the tail sampling buffer cap without a sampling decision.",
            extra={
                "otel_trace_id": f"{trace_id:032x}",
                "max_spans_per_trace": self._max_spans_per_trace,
            },
        )
        return [*buffer, span]

    def _evict_locked(self) -> None:
        """Keep the buffer bounded in both count and age.

        Eviction judges the trace now rather than discarding it. The count bound only evicts
        a completed trace; the age bound is what reclaims one whose spans never end.
        """
        now = time.monotonic()
        deadline = now - self._max_trace_age_seconds
        for trace_id, started in list(self._started_at.items()):
            if started > deadline:
                break
            self._evict_one_locked(trace_id, reason="age")

        while len(self._buffers) > self._max_buffered_traces:
            evictable = next(
                (t for t in self._buffers if not self._open_spans.get(t)),
                None,
            )
            if evictable is None:
                return
            self._evict_one_locked(evictable, reason="count")

    def _evict_one_locked(self, trace_id: int, *, reason: str) -> None:
        """Resolve one trace early and account for it. Called with the lock held.

        A kept trace joins the export queue rather than being exported here, because the
        caller holds `_lock` and an inline export would block every other `on_end` for as
        long as the exporter takes. The queue being full drops and counts it like any other
        kept trace.
        """
        spans = self._buffers.pop(trace_id, None)
        self._started_at.pop(trace_id, None)
        if spans is None:
            return
        self.evicted_traces += 1
        _log.warning(
            "Evicting a buffered trace before its request flushed.",
            extra={
                "otel_trace_id": f"{trace_id:032x}",
                "eviction_reason": reason,
                "open_spans": self._open_spans.get(trace_id, 0),
                "max_buffered_traces": self._max_buffered_traces,
                "max_trace_age_seconds": self._max_trace_age_seconds,
            },
        )
        if self._should_keep(trace_id, spans):
            self.exported_traces += 1
            self._enqueue_locked(spans)
        else:
            self.sampled_out_traces += 1

    def _export(self, spans: list[ReadableSpan]) -> None:
        """Hand spans to the exporter, one batch at a time across all threads.

        `_export_lock` makes the export single-flight. The exporter itself is not safe to
        drive from several threads at once: the SigV4 signing session underneath it reads
        credentials attribute by attribute per signature, so two overlapping exports could
        emit a request whose access key id and signing key came from different resolutions,
        which the endpoint rejects with 403. Overlap is the normal case on the way out, where
        an in-flight request's flush and the lifespan's shutdown flush run on separate worker
        threads of the default executor.

        Serialising costs nothing in the steady state, where the per-request flush is already
        the only exporter caller, and at shutdown the flush is deadline-bounded anyway.

        Must not be called with `_lock` held.
        """
        if not spans:
            return
        with self._export_lock:
            self._send(spans)

    def _send(self, spans: list[ReadableSpan]) -> None:
        """Make one exporter call for `spans`, logging rather than raising a failure.

        The caller holds `_export_lock`.
        """
        try:
            self._exporter.export(spans)
        except ValueError as error:
            if _is_non_positive_timeout_error(error):
                _log.warning(
                    "Dropping a span batch: the exporter deadline had already passed. This is "
                    "expected when a frozen Lambda sandbox is thawed mid-export and does not "
                    "indicate an application fault.",
                    extra={"span_count": len(spans), "exporter_error": str(error)},
                )
                return
            self._log_export_failure(spans, error)
        except Exception as error:
            self._log_export_failure(spans, error)

    def _log_export_failure(self, spans: list[ReadableSpan], error: BaseException) -> None:
        """Report a failed export, quietly when the process is already going away.

        On the teardown path the export is racing the sandbox being torn down, so a failure
        says nothing about the application and a traceback at ERROR only pages someone. One
        WARNING naming the lost span count is the whole signal. Everywhere else the failure is
        real and keeps its ERROR and its traceback.
        """
        if self._tearing_down or shutdown_signalled():
            _log.warning(
                "Dropping a span batch while shutting down: the final export did not complete "
                "before the container went away. Expected on a Lambda sandbox teardown and not "
                "an application fault.",
                extra={"span_count": len(spans), "exporter_error": str(error)},
            )
            return
        _log.error(
            "The span exporter raised while exporting a sampled trace.",
            exc_info=error,
            extra={"span_count": len(spans)},
        )

    def _should_keep(self, trace_id: int, spans: list[ReadableSpan]) -> bool:
        """The tail decision for one buffered trace."""
        if self._always_sample_errors and any(_span_signals_error(span) for span in spans):
            return True
        return _trace_id_is_sampled(trace_id, self._bound)

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        """Resolve every completed buffered trace and export the kept spans in bounded chunks.

        This is where the tail decision happens, so a Lambda invocation must reach it before
        the process is frozen. A trace with spans still open is left buffered.

        Kept spans join a bounded export queue, which is drained one exporter call per
        `max_export_batch_size` spans. No chunk starts once `timeout_millis` has passed, and
        whatever is left stays queued for the next flush, so a cold start that buffered a
        thousand traces costs a few calls spread over a few invocations rather than a thousand
        serial calls on the first one.

        Args:
            timeout_millis: the flush deadline. No export starts after it; one already in
                flight finishes under the exporter's own timeout.

        Returns:
            Whether the queue was fully drained and the exporter's own flush succeeded.
        """
        deadline = self._now() + timeout_millis / 1000
        with self._lock:
            complete = [trace_id for trace_id in self._buffers if not self._open_spans.get(trace_id)]
            for trace_id in complete:
                spans = self._buffers.pop(trace_id)
                self._started_at.pop(trace_id, None)
                self._overflowed_keep.discard(trace_id)
                self._overflowed_drop.discard(trace_id)
                if self._should_keep(trace_id, spans):
                    self.exported_traces += 1
                    self._enqueue_locked(spans)
                else:
                    self.sampled_out_traces += 1

        drained = self._drain(deadline)
        self._report_dropped_spans()

        flush = getattr(self._exporter, "force_flush", None)
        if not callable(flush):
            return drained
        if not self._export_lock.acquire(timeout=max(deadline - self._now(), 0.0)):
            return False
        try:
            result = flush(timeout_millis)
        finally:
            self._export_lock.release()
        return drained and (bool(result) if result is not None else True)

    def _enqueue_locked(self, spans: list[ReadableSpan]) -> None:
        """Queue kept spans for export, dropping and counting what the queue has no room for."""
        room = self._max_queue_size - len(self._pending)
        if room >= len(spans):
            self._pending.extend(spans)
            return
        if room > 0:
            self._pending.extend(spans[:room])
        self.dropped_spans += len(spans) - max(room, 0)

    def _drain(self, deadline: float) -> bool:
        """Export queued spans one chunk per exporter call until the queue empties or time is up.

        The chunk is taken under `_lock` and exported under `_export_lock`, never both at once,
        so an export in flight never holds up `on_end`. A chunk whose export lock cannot be had
        before the deadline goes back to the front of the queue.

        Args:
            deadline: the `_now` reading after which no further chunk is started.

        Returns:
            Whether the queue is empty.
        """
        while True:
            remaining = deadline - self._now()
            with self._lock:
                if not self._pending:
                    return True
                if remaining <= 0:
                    return False
                size = min(self._max_export_batch_size, len(self._pending))
                chunk = [self._pending.popleft() for _ in range(size)]
            if not self._export_lock.acquire(timeout=remaining):
                with self._lock:
                    self._pending.extendleft(reversed(chunk))
                return False
            try:
                self._send(chunk)
            finally:
                self._export_lock.release()

    def _report_dropped_spans(self) -> None:
        """Log once per flush how many kept spans the full export queue has dropped since the last report."""
        with self._lock:
            dropped = self.dropped_spans - self._reported_dropped_spans
            self._reported_dropped_spans = self.dropped_spans
            queued = len(self._pending)
        if dropped:
            _log.warning(
                "Dropped kept spans because the export queue was full.",
                extra={
                    "dropped_span_count": dropped,
                    "queued_span_count": queued,
                    "max_queue_size": self._max_queue_size,
                },
            )

    def shutdown(self, timeout_millis: int | None = None) -> None:
        """Resolve everything still buffered, in flight or not, then shut the exporter down.

        Unlike `force_flush` there is no later, so an incomplete trace is judged on what it
        has rather than discarded silently.

        Never raises. This runs on a container's way out, where the only thing a raise can
        achieve is to turn a lost span batch into a failed shutdown.

        Idempotent, and it has to be: `shutdown_tracing` shuts this processor down for the
        bounded flush and then shuts the provider down, and the provider walks its processor
        list and calls this again. Without the guard the second call reaches the exporter, which
        answers `Exporter already shutdown, ignoring call` at WARNING.

        Args:
            timeout_millis: ceiling on the final flush. `None` keeps the exporter's own
                deadline, which is what a long-lived container wants; the Lambda shutdown path
                passes the much smaller `resolve_shutdown_flush_timeout` value.
        """
        if self._shutdown:
            return
        self._tearing_down = True
        try:
            with _exporter_teardown_logging():
                with self._lock:
                    self._open_spans.clear()
                if timeout_millis is None:
                    self.force_flush()
                else:
                    self.force_flush(timeout_millis)
        except Exception as error:
            _log.warning(
                "Flushing buffered spans during shutdown failed; the last traces are lost.",
                extra={"exporter_error": str(error)},
            )
        with self._lock:
            unsent = len(self._pending)
            self._pending.clear()
        if unsent:
            _log.warning(
                "Dropping queued spans the shutdown flush had no time left to export.",
                extra={"span_count": unsent},
            )
        self._shutdown = True
        try:
            with _exporter_teardown_logging(), self._export_lock:
                self._exporter.shutdown()
        except Exception as error:
            _log.warning(
                "Shutting the span exporter down failed.",
                extra={"exporter_error": str(error)},
            )


def _xray_region(endpoint: str) -> str | None:
    """The region an X-Ray OTLP endpoint signs for, or `None` if it is not one.

    Recognises the public, FIPS and interface VPC endpoint host shapes exactly, since a
    looser match would sign requests that should not be signed.
    """
    from urllib.parse import urlparse  # noqa: PLC0415

    parsed = urlparse(endpoint)
    if not parsed.path.startswith("/v1/traces"):
        return None
    labels = (parsed.hostname or "").lower().split(".")

    if len(labels) == 4 and labels[0] in ("xray", "xray-fips") and labels[2:] == ["amazonaws", "com"]:
        return labels[1]
    if len(labels) == 6 and labels[1] == "xray" and labels[3:] == ["vpce", "amazonaws", "com"]:
        return labels[2]
    return None


def _is_xray_endpoint(endpoint: str) -> bool:
    """Whether an endpoint is a CloudWatch X-Ray OTLP one, which requires SigV4."""
    return _xray_region(endpoint) is not None


def _region_for_endpoint(endpoint: str) -> str:
    """The region to sign for, taken from the endpoint host rather than guessed.

    Deriving it from the endpoint keeps the signature correct for an explicit cross-region
    endpoint. The environment is only the fallback for a host carrying no region.
    """
    region = _xray_region(endpoint)
    if region is not None:
        return region
    return os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-west-2"


class _ReresolvingCredentials:
    """Credentials that ask botocore for the current values on every signature.

    A plain `Credentials` object from botocore is not refreshable, which under Lambda's
    env-var provider would freeze the signing key at cold start and 403 once it expires.

    ## Why one signature has to pin one snapshot

    `SigV4Auth.add_auth` does not read a credentials object once. It reads `token` while
    rewriting headers, `secret_key` while deriving the signing key, and `access_key` while
    building `Credential=` in the `Authorization` header: four separate attribute reads per
    signature. Re-resolving on each of them made every read independent, and the
    non-refreshable branch re-resolves by nulling `session._credentials` so the next
    `get_credentials` rebuilds it, which mutates state shared by every thread.

    Two threads signing at once therefore interleaved, and a signature could derive its
    signing key from one resolution while stamping the access key id of another into the same
    header. The endpoint cannot verify that signature and answers 403. It is intermittent and
    concurrency-only, which is why steady-state exports kept working and the failures clustered
    on the shutdown path, where an in-flight request's flush overlaps the lifespan's flush.

    A time-bounded cache is not enough on its own, because the reads of a single signature can
    always straddle an expiry. So `pinned()` scopes one frozen snapshot to one signature: the
    signing path enters it once per request, every attribute read inside returns that same
    snapshot, and re-resolution happens under `_lock` so the session mutation is serialised.
    Outside a pinned scope each read resolves afresh, which preserves the refresh behaviour
    this class exists for.
    """

    def __init__(self, session: Any) -> None:
        """Hold the botocore session the credentials are re-resolved from."""
        self._session = session
        self._lock = threading.Lock()
        self._pinned = threading.local()

    def _current(self) -> Any:
        """The credentials to sign with right now, re-resolved if they cannot refresh.

        Called with `_lock` held, since the non-refreshable branch mutates session state.
        """
        from botocore.credentials import RefreshableCredentials  # noqa: PLC0415

        credentials = self._session.get_credentials()
        if isinstance(credentials, RefreshableCredentials):
            return credentials
        if getattr(self._session, "_credentials", None) is not None:
            self._session._credentials = None
            credentials = self._session.get_credentials()
        return credentials

    def _resolve_frozen(self) -> Any:
        """Re-resolve and freeze the credentials, serialised against other threads."""
        with self._lock:
            credentials = self._current()
            if credentials is None:
                from botocore.exceptions import NoCredentialsError  # noqa: PLC0415

                raise NoCredentialsError()
            return credentials.get_frozen_credentials()

    @contextmanager
    def pinned(self) -> Iterator[None]:
        """Hold one frozen snapshot for the body, so one signature stays self consistent.

        Reentrant and per thread: a nested scope keeps the outer snapshot, and concurrent
        threads each pin their own.
        """
        if getattr(self._pinned, "frozen", None) is not None:
            yield
            return
        self._pinned.frozen = self._resolve_frozen()
        try:
            yield
        finally:
            self._pinned.frozen = None

    def get_frozen_credentials(self) -> Any:
        """The frozen credentials for this signature, pinned if a scope is active."""
        frozen = getattr(self._pinned, "frozen", None)
        if frozen is not None:
            return frozen
        return self._resolve_frozen()

    @property
    def access_key(self) -> Any:
        """The current access key id."""
        return self.get_frozen_credentials().access_key

    @property
    def secret_key(self) -> Any:
        """The current secret access key."""
        return self.get_frozen_credentials().secret_key

    @property
    def token(self) -> Any:
        """The current session token."""
        return self.get_frozen_credentials().token


_EXPIRED_SIGNATURE_STATUS: Final = 403

_EXPIRED_SIGNATURE_MESSAGE: Final = "Signature expired"


def _is_expired_signature_rejection(response: Any) -> bool:
    """Whether the endpoint refused a request only because its signature had gone stale."""
    if getattr(response, "status_code", None) != _EXPIRED_SIGNATURE_STATUS:
        return False
    try:
        return _EXPIRED_SIGNATURE_MESSAGE in (getattr(response, "text", "") or "")
    except Exception:  # pragma: no cover
        return False


def _resend_timeout(timeout: Any) -> float:
    """The caller's timeout, held inside the shutdown flush budget.

    A resend usually runs as the sandbox shuts down, with the lifespan flush waiting behind
    it, so it must not take longer than that flush is allowed to.
    """
    ceiling = resolve_shutdown_flush_timeout() / 1000
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        return ceiling
    return min(timeout, ceiling)


class _PinnedCredentialSession:
    """A `requests` session that pins one credential snapshot per request.

    `SigV4Session` signs inside its own `request`, reading the credentials object several times.
    Entering `_ReresolvingCredentials.pinned` around that call is what makes all of those
    reads agree, so the access key id in `Credential=` always matches the secret the
    signature was derived from.

    A request refused with `Signature expired` is signed and sent once more, from a new
    snapshot, because the exporter would otherwise drop the batch.
    """

    def __init__(self, session: Any, credentials: _ReresolvingCredentials) -> None:
        """Wrap the signing session with the credentials whose snapshot to pin."""
        self._session = session
        self._credentials = credentials

    def post(self, *args: Any, **kwargs: Any) -> Any:
        """POST with one credential snapshot held for the whole signature."""
        return self._send_signed(self._session.post, *args, **kwargs)

    def request(self, *args: Any, **kwargs: Any) -> Any:
        """Make a request with one credential snapshot held for the whole signature."""
        return self._send_signed(self._session.request, *args, **kwargs)

    def _send_signed(self, send: Any, *args: Any, **kwargs: Any) -> Any:
        """Send once, and once more with a new signature if the first one expired in transit."""
        with self._credentials.pinned():
            response = send(*args, **kwargs)
        if not _is_expired_signature_rejection(response):
            return response

        _log.info(
            "Re-signing a span export whose signature expired before it was sent.",
            extra={"otlp_response_body": response.text[:_RESPONSE_BODY_LIMIT]},
        )
        kwargs["timeout"] = _resend_timeout(kwargs.get("timeout"))
        with self._credentials.pinned():
            return send(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        """Delegate everything else to the wrapped session."""
        return getattr(self._session, name)


_MIN_EXPORT_TIMEOUT_SECONDS: Final = 0.001


class _PositiveTimeoutSession:
    """A `requests` session that refuses to pass a non-positive timeout to urllib3.

    A frozen and thawed Lambda sandbox leaves the exporter computing a negative remaining
    deadline, which urllib3 rejects with a `ValueError` the retry loop does not catch.
    """

    def __init__(self, session: Any) -> None:
        """Wrap a real `requests` session whose timeouts need clamping."""
        self._session = session

    def post(self, *args: Any, timeout: Any = None, **kwargs: Any) -> Any:
        """POST through the wrapped session with the timeout clamped positive."""
        return self._session.post(*args, timeout=_clamp_timeout(timeout), **kwargs)

    def request(self, *args: Any, timeout: Any = None, **kwargs: Any) -> Any:
        """Make a request through the wrapped session with the timeout clamped positive."""
        return self._session.request(*args, timeout=_clamp_timeout(timeout), **kwargs)

    def __getattr__(self, name: str) -> Any:
        """Delegate everything else to the wrapped session."""
        return getattr(self._session, name)


def _clamp_timeout(timeout: Any) -> Any:
    """Raise a non-positive timeout to the floor, leaving anything else alone.

    A tuple is the `(connect, read)` form and both halves are clamped. Anything that is not
    a number, `None` included, is passed through unchanged.
    """
    if isinstance(timeout, tuple):
        return tuple(_clamp_timeout(part) for part in timeout)
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        return timeout
    return max(_MIN_EXPORT_TIMEOUT_SECONDS, timeout)


_RESPONSE_BODY_LIMIT: Final = 300

_DIAGNOSTIC_RESPONSE_HEADERS: Final = ("x-amzn-requestid", "x-amzn-errortype")

_BODY_LOGGING_ATTR: Final = "_webbpulse_body_logging_wrapped"


def _log_failed_export_response(response: Any) -> None:
    """Log one line describing a non-2xx export response, body included.

    The OTLP HTTP exporter reports only the status and `reason`, so the endpoint's own
    explanation of a `403` never reaches the logs. This records it once per failed response,
    at the level the teardown demotion decides, truncated to `_RESPONSE_BODY_LIMIT`.

    Only the status, the body and the two `x-amzn-*` diagnostic headers are read. Request
    headers, and so the `Authorization` header and the SigV4 signature in it, are never
    touched.
    """
    status = getattr(response, "status_code", None)
    body = ""
    try:
        text = getattr(response, "text", "") or ""
        body = text[:_RESPONSE_BODY_LIMIT]
    except Exception:  # pragma: no cover
        body = "<unreadable>"

    extra: dict[str, Any] = {"http_response_status_code": status, "otlp_response_body": body}
    headers = getattr(response, "headers", None)
    if headers is not None:
        for name in _DIAGNOSTIC_RESPONSE_HEADERS:
            try:
                value = headers.get(name)
            except Exception:  # pragma: no cover
                continue
            if value:
                extra[name.replace("-", "_")] = value

    level = logging.WARNING if shutdown_signalled() else logging.ERROR
    _log.log(
        level,
        "The OTLP span endpoint rejected an export.",
        extra=extra,
    )


def _export_transport(exporter: Any) -> Any:
    """The HTTP transport of an OTLP exporter, or `None` on an exporter that has none.

    From `opentelemetry-exporter-otlp-proto-http` 1.45 the exporter sends through
    `_client._transport`, and that transport holds the `requests` session. Before it, the
    session sat on the exporter itself. The `otel` extra still allows the older shape.
    """
    return getattr(getattr(exporter, "_client", None), "_transport", None)


def _log_export_response_bodies(exporter: Any) -> None:
    """Wrap the private send call so a non-2xx response's body is logged once.

    That call is the transport's `request`, or `_export` on an older exporter: the only place
    the response object exists before the exporter throws it away. Guarded by a sentinel and
    by `getattr`, so a future rename loses only the diagnostic rather than breaking exports.
    """
    if getattr(exporter, _BODY_LOGGING_ATTR, False):
        return
    transport = _export_transport(exporter)
    owner, name = (exporter, "_export") if transport is None else (transport, "request")
    inner = getattr(owner, name, None)
    if not callable(inner):  # pragma: no cover
        return
    setattr(exporter, _BODY_LOGGING_ATTR, True)

    def _send(*args: Any, **kwargs: Any) -> Any:
        """Send, then log the response body when the endpoint refused the batch."""
        outcome = inner(*args, **kwargs)
        response = getattr(outcome, "response", outcome)
        if getattr(response, "ok", True) is False:
            _log_failed_export_response(response)
        return outcome

    setattr(owner, name, _send)


def _resolve_api_key(api_key: str | None, secret_resolver: SecretResolver | None) -> str | None:
    """The key a plain OTLP collector is sent, or `None` when nothing supplies one.

    First match wins: `api_key`, then `secret_resolver` asked for `WEBBPULSE_OTLP_API_KEY`,
    then that environment variable when no resolver is given. A resolver that raises, such as
    one whose app secret the function has no grant to read, is logged by error type only and
    the export goes ahead without a key, because a missing key must never stop the process.

    Args:
        api_key: An explicit key, which wins over every other source.
        secret_resolver: Resolves a secret by name, such as `BaseServiceSettings.resolve_secret`.

    Returns:
        The stripped key, or `None`.
    """
    if api_key and api_key.strip():
        return api_key.strip()
    if secret_resolver is None:
        return os.environ.get(OTLP_API_KEY_SECRET, "").strip() or None
    try:
        resolved = secret_resolver(OTLP_API_KEY_SECRET)
    except Exception as error:
        _log.warning(
            "Resolving the OTLP API key failed; exporting without it.",
            extra={"error_type": type(error).__name__},
        )
        return None
    return (resolved or "").strip() or None


def _plain_export_headers(endpoint: str, api_key: str | None) -> dict[str, str] | None:
    """The request headers for a plain OTLP exporter: a bearer key, or `None` for the exporter's own.

    `None` leaves the exporter reading `OTEL_EXPORTER_OTLP_HEADERS` as it does by default. The
    key is attached only over `https`, or over `http` to a loopback host such as a local
    collector, so it never crosses a network in cleartext. Any other endpoint gets a warning
    naming its host, never the key, and the export goes ahead without auth.

    Args:
        endpoint: The collector URL the headers will be sent to.
        api_key: The collector's key, if any.

    Returns:
        The headers to pass, or `None`.
    """
    if api_key is None:
        return None
    parts = urlsplit(endpoint)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme == "https" or (scheme == "http" and host in _LOOPBACK_HOSTS):
        return {"authorization": f"Bearer {api_key}"}
    _log.warning(
        "Not sending the OTLP API key to a non-https endpoint; exporting without auth.",
        extra={"otlp_endpoint_host": host or None, "otlp_endpoint_scheme": scheme or None},
    )
    return None


def _export_timeout_seconds(timeout_millis: int) -> int:
    """An exporter timeout in whole seconds, never under one.

    Args:
        timeout_millis: The deadline in milliseconds.

    Returns:
        The deadline rounded to seconds, at least 1.
    """
    return max(1, round(timeout_millis / 1000))


def _build_span_exporter(endpoint: str, timeout_millis: int, *, api_key: str | None = None) -> SpanExporter:
    """The exporter for an endpoint: SigV4 signing for X-Ray, plain OTLP for anything else.

    Both are the OTLP/HTTP exporter; X-Ray's sends through `SigV4Session`, which needs
    botocore from the `aws-otel` extra. Without botocore this warns and falls back to the
    unsigned exporter. `timeout_millis` is the deadline that bounds an in-request flush.
    The plain exporter compresses with gzip and sends `api_key` as a bearer token.
    """
    from opentelemetry.exporter.otlp.proto.http import Compression  # noqa: PLC0415
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter  # noqa: PLC0415

    timeout_seconds = _export_timeout_seconds(timeout_millis)

    if not _is_xray_endpoint(endpoint):
        exporter = OTLPSpanExporter(
            endpoint=endpoint,
            timeout=timeout_seconds,
            headers=_plain_export_headers(endpoint, api_key),
            compression=Compression.Gzip,
        )
        _log_export_response_bodies(exporter)
        _guard_export_timeouts(exporter)
        return exporter

    try:
        import botocore.session  # noqa: PLC0415

        from webbpulse._otel_sigv4 import SigV4Session  # noqa: PLC0415
    except ImportError:
        _log.warning(
            "Exporting to the X-Ray OTLP endpoint without botocore installed. "
            "That endpoint requires SigV4 signing, so spans will be rejected with 403 and the "
            "exporter will retry silently, which looks exactly like having no traffic. "
            "Install it with the 'aws-otel' extra: pip install 'webbpulse[otel,aws-otel]'.",
            extra={"otlp_endpoint": endpoint},
        )
        exporter = OTLPSpanExporter(endpoint=endpoint, timeout=timeout_seconds)
        _log_export_response_bodies(exporter)
        _guard_export_timeouts(exporter)
        return exporter

    credentials = _ReresolvingCredentials(botocore.session.Session())
    signing_exporter = OTLPSpanExporter(
        endpoint=endpoint,
        timeout=timeout_seconds,
        session=SigV4Session(credentials, _region_for_endpoint(endpoint)),
    )
    _pin_credentials_per_request(signing_exporter, credentials)
    _log_export_response_bodies(signing_exporter)
    _guard_export_timeouts(signing_exporter)
    return signing_exporter


def _pin_credentials_per_request(exporter: Any, credentials: _ReresolvingCredentials) -> None:
    """Wrap the exporter's signing session so each request signs from one credential snapshot.

    Swaps the private `_session` after construction, on the transport when the exporter has
    one, guarded so a future rename loses only the pinning rather than breaking exports.
    """
    holder = _export_transport(exporter) or exporter
    session = getattr(holder, "_session", None)
    if session is None:  # pragma: no cover
        return
    holder._session = _PinnedCredentialSession(session, credentials)


def _guard_export_timeouts(exporter: Any) -> None:
    """Wrap an exporter's `requests` session so a clock jump cannot produce a `ValueError`.

    Swaps the private `_session` after construction, on the transport when the exporter has
    one, guarded so a future rename loses only the clamp rather than breaking exports.
    """
    holder = _export_transport(exporter) or exporter
    session = getattr(holder, "_session", None)
    if session is None:  # pragma: no cover
        return
    holder._session = _PositiveTimeoutSession(session)


def configure_tracing(
    service_name: str,
    *,
    environment: str | None = None,
    endpoint: str | None = None,
    resource_attributes: dict[str, str] | None = None,
    sample_ratio: float | None = None,
    always_sample_errors: bool = True,
    max_spans_per_trace: int = _DEFAULT_MAX_SPANS_PER_TRACE,
    on_overflow: OverflowPolicy = "export",
    max_buffered_traces: int = _DEFAULT_MAX_BUFFERED_TRACES,
    max_trace_age_seconds: float = _DEFAULT_MAX_TRACE_AGE_SECONDS,
    export_timeout_millis: int = _DEFAULT_FLUSH_TIMEOUT_MILLIS,
    force: bool = False,
    max_export_batch_size: int = _DEFAULT_MAX_EXPORT_BATCH_SIZE,
    max_queue_size: int = _DEFAULT_MAX_EXPORT_QUEUE_SIZE,
    api_key: str | None = None,
    secret_resolver: SecretResolver | None = None,
) -> bool:
    """Set up the tracer provider and the tail sampling span exporter. Returns whether it did.

    Safe to call without the `otel` extra, with tracing disabled, and more than once; each
    of those returns `False`. Call it from the composition root before creating the app.

    Args:
        service_name: `service.name` on every span from this process.
        environment: `deployment.environment.name`, and the superseded `deployment.environment`.
        endpoint: OTLP traces endpoint. Defaults to `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` and
            then to this region's X-Ray endpoint.
        resource_attributes: extra resource attributes, applied last so they win.
        sample_ratio: probability a non-error trace is kept. `None` reads the environment.
        always_sample_errors: keep a trace when any span in it has `StatusCode.ERROR` or an
            `exception` event, regardless of the ratio.
        max_spans_per_trace: per-trace buffer ceiling.
        on_overflow: `"export"` keeps a trace that exceeds the ceiling, `"drop"` discards it.
        max_buffered_traces: ceiling on how many traces are buffered at once.
        max_trace_age_seconds: how long a trace may sit buffered before it is judged early,
            which is what reclaims a trace whose spans never end.
        export_timeout_millis: deadline on one exporter call, retries included. It bounds a
            chunk already in flight; the per-request flush budget bounds how long the response
            waits for it.
        force: reconfigure even if a provider was already installed by an earlier call.
        max_export_batch_size: most spans sent in one exporter call.
        max_queue_size: most kept spans waiting for export; past it they are dropped and
            counted.
        api_key: bearer key for a plain OTLP collector. Ignored for X-Ray, which is signed.
        secret_resolver: resolves `WEBBPULSE_OTLP_API_KEY` when `api_key` is not given, such
            as `BaseServiceSettings.resolve_secret`. `None` reads the environment.

    Returns:
        Whether a provider was installed by this call.
    """
    global _CONFIGURED, _PROCESSOR
    if _CONFIGURED and not force:
        return False
    if not is_tracing_enabled():
        _log.debug("OpenTelemetry tracing disabled by environment; skipping setup.")
        return False

    try:
        from opentelemetry import trace  # noqa: PLC0415
        from opentelemetry.sdk.resources import Resource  # noqa: PLC0415
        from opentelemetry.sdk.trace import TracerProvider  # noqa: PLC0415
        from opentelemetry.sdk.trace.sampling import ParentBased  # noqa: PLC0415
    except ImportError:
        _log.debug("OpenTelemetry SDK not installed; install webbpulse[otel] to enable tracing.")
        return False

    resolved_endpoint = endpoint or os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or xray_otlp_endpoint()
    key = None if _is_xray_endpoint(resolved_endpoint) else _resolve_api_key(api_key, secret_resolver)

    ratio = resolve_sample_ratio(sample_ratio)

    provider = TracerProvider(
        sampler=ParentBased(root=_parentless_aws_call_sampler()),
        resource=Resource.create(_resource_attributes(service_name, environment, resource_attributes)),
        shutdown_on_exit=False,
    )
    processor = TailSamplingSpanProcessor(
        _build_span_exporter(resolved_endpoint, export_timeout_millis, api_key=key),
        sample_ratio=ratio,
        always_sample_errors=always_sample_errors,
        max_spans_per_trace=max_spans_per_trace,
        on_overflow=on_overflow,
        max_buffered_traces=max_buffered_traces,
        max_trace_age_seconds=max_trace_age_seconds,
        max_export_batch_size=max_export_batch_size,
        max_queue_size=max_queue_size,
    )
    global _EXPORT_TIMEOUT_MILLIS
    _EXPORT_TIMEOUT_MILLIS = export_timeout_millis
    provider.add_span_processor(cast("SpanProcessor", processor))
    trace.set_tracer_provider(provider)

    _instrument_botocore()
    _install_exporter_log_demotion()
    _install_sigterm_hook()
    _register_shutdown_atexit()
    _CONFIGURED = True
    _PROCESSOR = processor
    _log.info(
        "OpenTelemetry tracing configured.",
        extra={
            "otlp_endpoint": resolved_endpoint,
            "otel_service_name": service_name,
            "otel_sample_ratio": ratio,
            "otel_always_sample_errors": always_sample_errors,
            "otlp_authenticated": key is not None,
        },
    )
    return True


def _resource_attributes(
    service_name: str,
    environment: str | None,
    resource_attributes: dict[str, str] | None,
) -> dict[str, Any]:
    """The resource attributes every span and log record from this process carries.

    Args:
        service_name: `service.name`.
        environment: `deployment.environment.name`, and the superseded `deployment.environment`.
        resource_attributes: extra attributes, applied last so they win.

    Returns:
        The attributes to build the `Resource` from.
    """
    attributes: dict[str, Any] = {"service.name": service_name, "service.namespace": "webbpulse"}
    if environment:
        attributes["deployment.environment.name"] = environment
        attributes["deployment.environment"] = environment
    if function_name := os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
        attributes["faas.name"] = function_name
    if version := os.environ.get("AWS_LAMBDA_FUNCTION_VERSION"):
        attributes["faas.version"] = version
    if resource_attributes:
        attributes.update(resource_attributes)
    return attributes


def _severity_number(levelno: int) -> SeverityNumber:
    """The OpenTelemetry severity number for a `logging` level.

    Args:
        levelno: The record's numeric level.

    Returns:
        The base severity of the highest standard level at or below `levelno`, or TRACE below DEBUG.
    """
    from opentelemetry.logs import SeverityNumber  # noqa: PLC0415

    for floor, severity in _SEVERITY_FLOORS:
        if levelno >= floor:
            return SeverityNumber(severity)
    return SeverityNumber(_TRACE_SEVERITY)


def _record_attributes(record: logging.LogRecord) -> dict[str, str | bool | int | float]:
    """The log record attributes: where it was logged from, plus its scalar `extra` fields.

    Args:
        record: The standard library record.

    Returns:
        Code location and thread attributes, then every scalar `extra` field by its own name.
    """
    attributes: dict[str, str | bool | int | float] = {
        "code.file.path": record.pathname,
        "code.function.name": record.funcName,
        "code.line.number": record.lineno,
    }
    if record.threadName:
        attributes["thread.name"] = record.threadName
    if record.thread is not None:
        attributes["thread.id"] = record.thread
    for name, value in vars(record).items():
        if name in _STANDARD_RECORD_FIELDS or name.startswith("_"):
            continue
        if isinstance(value, str):
            attributes[name] = redact_urls_in_text(value)
        elif isinstance(value, bool | int | float):
            attributes[name] = value
    return attributes


def _redacted_exception_attributes(exception: BaseException) -> dict[str, str]:
    """The `exception.*` attributes of a log record, with every URL redacted.

    Built here because the SDK writes the raw message and stack trace when it is handed the
    exception itself.

    Args:
        exception: The exception the record carries.

    Returns:
        `exception.type`, `exception.message` and `exception.stacktrace`.
    """
    kind = type(exception)
    name = kind.__qualname__ if kind.__module__ == "builtins" else f"{kind.__module__}.{kind.__qualname__}"
    return {
        "exception.type": name,
        "exception.message": redact_urls_in_text(str(exception)),
        "exception.stacktrace": redact_urls_in_text("".join(traceback.format_exception(exception))),
    }


class OtlpLoggingHandler(logging.Handler):
    """Bridges standard library log records into an OpenTelemetry `LoggerProvider`.

    Each record is emitted through a logger named for the record's own logger, so the
    instrumentation scope is the module that logged. The active span's context is attached
    by the SDK. Records from `opentelemetry.*` loggers are dropped, because the exporter logs
    its own failures there and exporting those would feed back into the exporter.
    """

    def __init__(self, provider: LoggerProvider, level: int = logging.NOTSET) -> None:
        """Bridge records at or above `level` into `provider`.

        Args:
            provider: The SDK logger provider that owns the export pipeline.
            level: The lowest level this handler passes on.
        """
        super().__init__(level)
        self._provider = provider

    @staticmethod
    def _is_own_record(record: logging.LogRecord) -> bool:
        """Whether the record came from OpenTelemetry itself.

        Args:
            record: The record to check.

        Returns:
            Whether its logger is `opentelemetry` or under it.
        """
        return record.name == _OTEL_LOGGER_PREFIX or record.name.startswith(f"{_OTEL_LOGGER_PREFIX}.")

    def emit(self, record: logging.LogRecord) -> None:
        """Emit one record as an OpenTelemetry log record.

        Args:
            record: The standard library record.
        """
        if self._is_own_record(record):
            return
        try:
            attributes = _record_attributes(record)
            exception = record.exc_info[1] if record.exc_info else None
            if exception is not None:
                attributes.update(_redacted_exception_attributes(exception))
            self._provider.get_logger(record.name).emit(
                timestamp=int(record.created * 1_000_000_000),
                observed_timestamp=time.time_ns(),
                severity_number=_severity_number(record.levelno),
                severity_text=record.levelname,
                body=redact_urls_in_text(record.getMessage()),
                attributes=attributes,
            )
        except Exception:
            self.handleError(record)


def _build_log_exporter(endpoint: str, timeout_millis: int, api_key: str | None) -> LogRecordExporter | None:
    """The plain OTLP/HTTP log exporter for a collector, gzip compressed, or `None` without one installed.

    Args:
        endpoint: The collector's logs URL, such as `https://ingest.example/v1/logs`.
        timeout_millis: The deadline on one export.
        api_key: Bearer key for the collector, if any.

    Returns:
        The exporter, or `None` when `opentelemetry-exporter-otlp-proto-http` 1.46 or later is
        not installed.
    """
    try:
        from opentelemetry.exporter.otlp.proto.http import Compression  # noqa: PLC0415
        from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter  # noqa: PLC0415
    except ImportError:
        _log.warning(
            "OTLP log export needs opentelemetry-exporter-otlp-proto-http 1.46 or later; logs are not exported.",
        )
        return None
    exporter = OTLPLogExporter(
        endpoint=endpoint,
        timeout=_export_timeout_seconds(timeout_millis),
        headers=_plain_export_headers(endpoint, api_key),
        compression=Compression.Gzip,
    )
    _log_export_response_bodies(exporter)
    _guard_export_timeouts(exporter)
    return exporter


def configure_log_export(
    service_name: str,
    *,
    environment: str | None = None,
    endpoint: str | None = None,
    resource_attributes: dict[str, str] | None = None,
    level: int = logging.INFO,
    export_timeout_millis: int = _DEFAULT_FLUSH_TIMEOUT_MILLIS,
    api_key: str | None = None,
    secret_resolver: SecretResolver | None = None,
    exporter: LogRecordExporter | None = None,
    force: bool = False,
) -> bool:
    """Export the root logger's records over OTLP/HTTP. Returns whether it was set up.

    Opt-in: with neither `endpoint`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` nor `exporter` given,
    nothing is installed. Installs a `LoggerProvider` with a `BatchLogRecordProcessor` and adds
    an `OtlpLoggingHandler` to the root logger, leaving every existing handler in place. Safe
    without the `otel` extra, when OpenTelemetry is disabled, and more than once; each returns
    `False`.

    Args:
        service_name: `service.name` on every record.
        environment: `deployment.environment.name`, and the superseded `deployment.environment`.
        endpoint: OTLP logs endpoint. Defaults to `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`.
        resource_attributes: extra resource attributes, applied last so they win.
        level: the lowest level exported.
        export_timeout_millis: deadline on one exporter call.
        api_key: bearer key for the collector.
        secret_resolver: resolves `WEBBPULSE_OTLP_API_KEY` when `api_key` is not given.
            `None` reads the environment.
        exporter: the exporter to use instead of building the OTLP one.
        force: replace a pipeline an earlier call installed.

    Returns:
        Whether a logger provider was installed by this call.
    """
    global _LOGGER_PROVIDER, _LOG_HANDLER
    if _LOGGER_PROVIDER is not None and not force:
        return False
    if not is_tracing_enabled():
        _log.debug("OpenTelemetry disabled by environment; skipping log export.")
        return False
    resolved_endpoint = (endpoint or os.environ.get(LOGS_ENDPOINT_ENV, "")).strip()
    if exporter is None and not resolved_endpoint:
        _log.debug("Log export not configured: %s is unset.", LOGS_ENDPOINT_ENV)
        return False

    try:
        from opentelemetry.sdk.logs import LoggerProvider  # noqa: PLC0415
        from opentelemetry.sdk.logs.export import BatchLogRecordProcessor  # noqa: PLC0415
        from opentelemetry.sdk.resources import Resource  # noqa: PLC0415
    except ImportError:
        _log.warning("OTLP log export needs opentelemetry-sdk 1.46 or later; logs are not exported.")
        return False

    key: str | None = None
    if exporter is None:
        key = _resolve_api_key(api_key, secret_resolver)
        exporter = _build_log_exporter(resolved_endpoint, export_timeout_millis, key)
        if exporter is None:
            return False

    shutdown_log_export()
    provider = LoggerProvider(
        resource=Resource.create(_resource_attributes(service_name, environment, resource_attributes)),
        shutdown_on_exit=False,
    )
    provider.add_log_record_processor(BatchLogRecordProcessor(exporter))
    handler = OtlpLoggingHandler(provider, level)
    _log.info(
        "OpenTelemetry log export configured.",
        extra={
            "otlp_logs_endpoint": resolved_endpoint or None,
            "otel_service_name": service_name,
            "otlp_authenticated": key is not None,
        },
    )
    logging.getLogger().addHandler(handler)
    _LOGGER_PROVIDER = provider
    _LOG_HANDLER = handler
    _register_shutdown_atexit()
    return True


def flush_logs(timeout_millis: int = 30000) -> bool:
    """Export the log records batched so far. Returns whether a flush happened.

    A no-op until `configure_log_export` installs a pipeline. On Lambda it has to run before
    the execution environment is frozen, which `TelemetryFlushMiddleware` does per request.

    Args:
        timeout_millis: Ceiling on the flush.

    Returns:
        Whether a pipeline was installed and its flush completed.
    """
    provider = _LOGGER_PROVIDER
    if provider is None:
        return False
    return provider.force_flush(timeout_millis)


def shutdown_log_export(timeout_millis: int | None = None) -> None:
    """Detach the logging bridge, then flush and shut the logger provider down.

    Safe to call when nothing is installed and more than once.

    Args:
        timeout_millis: Ceiling on the final flush. `None` keeps the SDK's own deadline.
    """
    global _LOGGER_PROVIDER, _LOG_HANDLER
    handler, provider = _LOG_HANDLER, _LOGGER_PROVIDER
    _LOG_HANDLER = None
    _LOGGER_PROVIDER = None
    if handler is not None:
        logging.getLogger().removeHandler(handler)
    if provider is None:
        return
    if timeout_millis is None:
        provider.shutdown()
    else:
        provider.force_flush(timeout_millis)
        provider.shutdown(timeout_millis)


def _parentless_aws_call_sampler() -> Sampler:
    """The root sampler: keep every root span except an AWS SDK call once requests own the traces.

    Built here rather than at import so the module still imports without the `otel` extra.
    `ParentBased` only consults it for a span with no parent, so an AWS call made inside a
    request, under its server span, never reaches it.
    """
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON, Decision, Sampler, SamplingResult  # noqa: PLC0415

    class ParentlessAwsCallSampler(Sampler):
        """Drops a parentless AWS SDK span while `_DROP_PARENTLESS_AWS_CALLS` is set.

        In a process serving an app `instrument_fastapi` instrumented, every request is a server
        span, so an AWS call with no parent was made outside any request: in the lifespan, at
        import, or on a health check the server span middleware excludes. Each one would
        otherwise become its own single-span root trace, and a cold start that seeds or checks
        tables makes hundreds of them.
        """

        def should_sample(
            self,
            parent_context: Context | None,
            trace_id: int,
            name: str,
            kind: SpanKind | None = None,
            attributes: Attributes = None,
            links: Sequence[Link] | None = None,
            trace_state: TraceState | None = None,
        ) -> SamplingResult:
            """Drop the span when it is a parentless AWS SDK call and dropping is on.

            Args:
                parent_context: the context the span is started in.
                trace_id: the new trace's id.
                name: the span name.
                kind: the span kind.
                attributes: the attributes the span starts with, where botocore puts
                    `rpc.system`.
                links: the span's links.
                trace_state: the parent's trace state.

            Returns:
                `DROP` for a parentless AWS call while dropping is on, otherwise `ALWAYS_ON`'s
                decision.
            """
            if (
                _DROP_PARENTLESS_AWS_CALLS.is_set()
                and attributes is not None
                and attributes.get("rpc.system") == _AWS_API_RPC_SYSTEM
            ):
                return SamplingResult(Decision.DROP)
            return ALWAYS_ON.should_sample(parent_context, trace_id, name, kind, attributes, links, trace_state)

        def get_description(self) -> str:
            """Name the sampler in the provider's description.

            Returns:
                The sampler's name.
            """
            return "ParentlessAwsCallSampler"

    return ParentlessAwsCallSampler()


def _register_shutdown_atexit() -> None:
    """Shut tracing down at interpreter exit, once, if nothing else already did.

    `configure_tracing` passes `shutdown_on_exit=False` to `TracerProvider`, because the SDK's
    own `atexit` hook has no idea the lifespan wrapper already shut the provider down and calls
    it a second time, which the exporter answers with `Exporter already shutdown, ignoring
    call` at WARNING. Owning the hook here keeps the safety net for a process that never ran a
    lifespan, while `shutdown_tracing` clearing `_PROCESSOR` makes a second run a no-op.

    Registered once per process.
    """
    global _ATEXIT_REGISTERED
    if _ATEXIT_REGISTERED:
        return

    def run() -> None:
        """Shut tracing and log export down unless the app already did."""
        if _PROCESSOR is None and not _CONFIGURED and _LOGGER_PROVIDER is None:
            return
        note_shutdown_signal("atexit")
        try:
            shutdown_tracing()
        except Exception as error:  # pragma: no cover
            _log.warning(
                "Shutting tracing down at interpreter exit failed.",
                extra={"exporter_error": str(error)},
            )
        try:
            shutdown_log_export()
        except Exception as error:  # pragma: no cover
            _log.warning(
                "Shutting log export down at interpreter exit failed.",
                extra={"exporter_error": str(error)},
            )

    atexit.register(run)
    _ATEXIT_REGISTERED = True


def _botocore_instrumentor() -> BotocoreInstrumentor | None:
    """The process-wide botocore instrumentor, imported without its upstream deprecation warning.

    The botocore instrumentation still imports `opentelemetry._logs`, which warns on import from
    OpenTelemetry 1.46. Only that one warning is silenced, so a service whose tests turn warnings
    into errors can still configure tracing.

    Returns:
        The instrumentor, or None when the botocore instrumentation is not installed.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message=_LEGACY_LOGS_DEPRECATION, category=DeprecationWarning)
        try:
            from opentelemetry.instrumentation.botocore import (  # noqa: PLC0415
                BotocoreInstrumentor as Instrumentor,
            )
        except ImportError:
            return None
    return Instrumentor()  # type: ignore[no-untyped-call]


def _instrument_botocore() -> None:
    """Instrument boto3 and botocore so DynamoDB and Secrets Manager calls become spans."""
    instrumentor = _botocore_instrumentor()
    if instrumentor is not None and not instrumentor.is_instrumented_by_opentelemetry:
        instrumentor.instrument()


def _running_on_lambda() -> bool:
    """Whether this process is a Lambda execution environment.

    True under the Web Adapter too, since the runtime sets `AWS_LAMBDA_FUNCTION_NAME`.
    """
    return bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))


class TelemetryFlushMiddleware:
    """A pure ASGI wrapper that flushes spans and metrics before the response is complete.

    Under the Lambda Web Adapter uvicorn is long-lived and the sandbox can freeze between
    invocations, so telemetry is flushed at the end of each request rather than on `SIGTERM`.
    `flush_tracing`, `flush_metrics` and then `flush_logs` run once the inner app returns, each
    guarded so a telemetry failure never reaches the response.

    The final `http.response.body` message is held back until that flush has run, or until its
    budget runs out, whichever is first. Under the Lambda Web Adapter that message ends the
    invocation, and Lambda freezes the sandbox as soon as it does, so a flush still in flight
    at that point is frozen mid-export and later sent with an expired SigV4 signature. Earlier
    chunks of a streaming response pass through.

    The budget is a hard bound on the hold, tens of milliseconds by default. The flush starts
    no exporter call past it, and the response does not wait past it even for a call already
    in flight, which finishes in the background. Kept spans the flush did not reach stay
    queued for the next invocation's flush.

    It has to sit outside the OpenTelemetry server span middleware so the server span has
    ended by the time it flushes. `instrument_fastapi` and `install_telemetry_flush` put it
    there; `app.add_middleware` would land inside the span, which leaves each request's trace
    buffered until the next flush. An application that is not instrumented that way gets its
    server span from FastAPI's own telemetry instead, which opens outside the middleware stack
    altogether, so `webbpulse.lambda_entry.run_uvicorn` also wraps the whole application.

    Nested instances flush once: the outermost marks the request's scope, and any instance
    inside it passes the request straight through, since only the outermost runs after every
    span of the request has ended.
    """

    def __init__(self, app: Any, timeout_millis: int | None = None, *, enabled: bool | None = None) -> None:
        """Wrap an ASGI app with a bounded end-of-request flush.

        Args:
            app: The ASGI app to wrap.
            timeout_millis: The flush budget: the most the final body waits for the flush.
                `None` uses 50 ms.
            enabled: Force the flush on or off. `None` turns it on only on Lambda, since a
                long-lived server exports on its own schedule and should not pay per request.
        """
        self.app = app
        self._timeout_millis = _DEFAULT_FLUSH_BUDGET_MILLIS if timeout_millis is None else timeout_millis
        self.enabled = _running_on_lambda() if enabled is None else enabled

    def _flush(self) -> None:
        """Flush buffered spans, metrics and log records, never letting a telemetry failure reach the response."""
        try:
            flush_tracing(self._timeout_millis)
        except Exception:
            _log.warning(
                "Flushing spans at the end of the request failed; this request's trace may be lost.",
                exc_info=True,
            )
        try:
            flush_metrics(self._timeout_millis)
        except Exception:
            _log.warning(
                "Flushing metrics at the end of the request failed; this request's metrics may be lost.",
                exc_info=True,
            )
        try:
            flush_logs(self._timeout_millis)
        except Exception:
            _log.warning(
                "Flushing logs at the end of the request failed; this request's log records may be lost.",
                exc_info=True,
            )

    async def _flush_async(self) -> None:
        """Run the flush in a worker thread, waiting for it no longer than the budget.

        The flush exports synchronously over HTTP, so it runs off the event loop. A flush still
        running when the budget is spent is left to finish in its thread rather than cancelled,
        since a worker thread cannot be interrupted mid-call.
        """
        import asyncio  # noqa: PLC0415

        flush = asyncio.get_running_loop().run_in_executor(None, self._flush)
        try:
            await asyncio.wait_for(asyncio.shield(flush), self._timeout_millis / 1000)
        except TimeoutError:
            _log.debug(
                "The telemetry flush outran its budget; releasing the response and leaving the rest queued.",
                extra={"flush_budget_millis": self._timeout_millis},
            )

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        """Serve the request, flush its telemetry, then send the final body message.

        Args:
            scope: The ASGI connection scope.
            receive: The ASGI receive channel.
            send: The ASGI send channel.
        """
        if not self.enabled or scope.get("type") != "http" or scope.get(_FLUSH_SCOPE_KEY):
            await self.app(scope, receive, send)
            return
        scope[_FLUSH_SCOPE_KEY] = True

        held: list[Any] = []

        async def send_holding_final_body(message: Any) -> None:
            """Forward every message except the last body message, which is held."""
            if message.get("type") == "http.response.body" and not message.get("more_body", False):
                held.append(message)
                return
            await send(message)

        try:
            await self.app(scope, receive, send_holding_final_body)
        except Exception:
            await self._flush_async()
            for message in held:
                await send(message)
            raise
        await self._flush_async()
        for message in held:
            await send(message)


def install_telemetry_flush(
    app: FastAPI,
    *,
    timeout_millis: int | None = None,
    enabled: bool | None = None,
) -> None:
    """Flush spans, metrics and log records after every response, outside every other middleware.

    `instrument_fastapi` already does this on Lambda when tracing is enabled. Call this for
    an app that is not instrumented that way, such as one exporting only metrics. Safe to call
    more than once, and alongside `instrument_fastapi`; only the first call wraps the app.

    This wraps the middleware stack, which FastAPI's own server span encloses, so an
    uninstrumented app's request trace is still open when this flush runs.
    `webbpulse.lambda_entry.run_uvicorn` wraps the whole application on Lambda, which covers
    that case, and this flush then stands aside for it.

    Args:
        app: The FastAPI application.
        timeout_millis: The per-request flush budget. `None` uses 50 ms.
        enabled: Force the flush on or off. `None` turns it on only on Lambda.
    """
    if not (_running_on_lambda() if enabled is None else enabled):
        return
    _wrap_with_flush(app, _DEFAULT_FLUSH_BUDGET_MILLIS if timeout_millis is None else timeout_millis)


def instrument_fastapi(
    app: FastAPI,
    *,
    excluded_urls: str | None = None,
    flush_per_request: bool | None = None,
    flush_timeout_millis: int | None = None,
    flush_on_shutdown: bool = True,
    shutdown_flush_timeout_millis: int | None = None,
    record_parentless_aws_calls: bool = False,
) -> None:
    """Instrument one FastAPI app so each request becomes a server span.

    A no-op when the `otel` extra is absent, tracing is disabled, or no tracer provider was
    installed, by `configure_tracing` or by anything else that set a global SDK provider
    before this call. The last case is a function with no OTLP endpoint, whose spans would go
    nowhere, so it skips importing the instrumentation at all. On Lambda it also wraps
    the app in `TelemetryFlushMiddleware`, which flushes buffered spans and metrics once the
    response is complete,
    and it wraps the app's lifespan so the ASGI shutdown event flushes whatever the
    per-request flush left buffered and then shuts the provider down.

    Args:
        app: the FastAPI application to instrument.
        excluded_urls: comma separated path patterns to leave untraced.
        flush_per_request: force the flush middleware on or off. `None` means auto-detect.
        flush_timeout_millis: the per-request flush budget, in milliseconds: the most a
            response waits for its flush. `None` uses 50 ms. Spans the flush does not reach
            in time stay queued for the next request.
        flush_on_shutdown: wrap the lifespan so container shutdown flushes and shuts the
            provider down. On by default and on every platform, since a container being
            replaced loses buffered spans the same way a Lambda sandbox does. The same wrapper
            keeps the `SIGTERM` hook installed under uvicorn, so turning it off also leaves
            failures before the lifespan shutdown at ERROR.
        shutdown_flush_timeout_millis: ceiling on the shutdown flush. `None` reads
            `resolve_shutdown_flush_timeout`, which defaults to 300 ms so the flush finishes
            inside the grace period Lambda gives the runtime before `SIGKILL`.
        record_parentless_aws_calls: keep AWS SDK calls made outside any request, such as a
            lifespan seed or an import-time settings load, as their own root traces. Off by
            default: once requests are server spans, those calls are cold-start noise, and a
            seed of hundreds of them used to stall the first request's flush.
    """
    if not is_tracing_enabled() or not _tracer_provider_installed():
        return
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor  # noqa: PLC0415
    except ImportError:
        return

    if record_parentless_aws_calls:
        _DROP_PARENTLESS_AWS_CALLS.clear()
    else:
        _DROP_PARENTLESS_AWS_CALLS.set()

    if getattr(app, "middleware_stack", None) is not None:
        _log.warning(
            "instrument_fastapi was called on an application that has already started, so "
            "its middleware stack is built and the server span middleware cannot be "
            "installed. No request spans will be recorded. Call instrument_fastapi during "
            "application construction, before the app starts.",
        )

    from opentelemetry import trace  # noqa: PLC0415

    _redact_errors_on_every_span(trace.get_tracer_provider())
    FastAPIInstrumentor.instrument_app(
        app,
        excluded_urls=excluded_urls if excluded_urls is not None else "health,ready",
        server_request_hook=redact_server_span,
    )

    should_flush = _running_on_lambda() if flush_per_request is None else flush_per_request
    if should_flush:
        timeout = _DEFAULT_FLUSH_BUDGET_MILLIS if flush_timeout_millis is None else flush_timeout_millis
        _wrap_with_flush(app, timeout)

    if flush_on_shutdown:
        _wrap_lifespan_with_shutdown_flush(app, resolve_shutdown_flush_timeout(shutdown_flush_timeout_millis))


_URL_FULL: Final = "url.full"
_URL_PATH: Final = "url.path"
_URL_QUERY: Final = "url.query"
_HTTP_URL: Final = "http.url"
_HTTP_TARGET: Final = "http.target"
_FASTAPI_TELEMETRY: Final = "fastapi.telemetry"
_HTTP_ROUTE: Final = "http.route"
_ERRORS_REDACTED_ATTR: Final = "_webbpulse_errors_redacted"
_URL_ATTRIBUTE_REDACTORS: Final[Mapping[str, Callable[[str], str]]] = {
    _URL_FULL: redact_url,
    _HTTP_URL: redact_url,
    _HTTP_TARGET: redact_url,
    _URL_QUERY: redact_query,
    _URL_PATH: redact_path,
}
_KNOWN_METHODS: Final[frozenset[str]] = frozenset(
    {"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "QUERY", "TRACE"},
)


def _scope_text(scope: Mapping[str, Any], key: str) -> str:
    """One ASGI scope value as text, decoding bytes as UTF-8 and treating anything else as empty.

    Args:
        scope: The ASGI scope.
        key: The scope key to read.

    Returns:
        The value as a string, or `""`.
    """
    value = scope.get(key)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else ""


def _redacted_event_attributes(attributes: Attributes) -> Attributes:
    """A span event's attributes with every URL in a string value redacted.

    Args:
        attributes: The event attributes as the caller gave them.

    Returns:
        The same attributes, with string values through `redact_urls_in_text`.
    """
    if not attributes:
        return attributes
    return {key: redact_urls_in_text(value) if isinstance(value, str) else value for key, value in attributes.items()}


def _redacted_url_attribute(key: str, value: AttributeValue) -> AttributeValue:
    """One span attribute value, redacted when its key is one of the URL attributes.

    Args:
        key: The attribute key.
        value: The attribute value as the caller gave it.

    Returns:
        The value through the redactor for its key when it is a string under one of
        `_URL_ATTRIBUTE_REDACTORS`, and unchanged otherwise.
    """
    redactor = _URL_ATTRIBUTE_REDACTORS.get(key)
    if redactor is None or not isinstance(value, str):
        return value
    return redactor(value)


def _redact_url_attributes_present(span: TraceSpan) -> None:
    """Rewrite the URL attributes a span already carries, such as those passed to `start_span`.

    Args:
        span: The span that just started.
    """
    existing = getattr(span, "attributes", None)
    if not isinstance(existing, Mapping) or not span.is_recording():
        return
    for key, redactor in _URL_ATTRIBUTE_REDACTORS.items():
        value = existing.get(key)
        if isinstance(value, str) and (redacted := redactor(value)) != value:
            span.set_attribute(key, redacted)


def _redact_span_errors(span: TraceSpan) -> None:
    """Make one span redact URLs in its URL attributes, exception events and status.

    The instrumentation records an escaping exception on the server span after the request
    hook has run, as an `exception` event whose message and stack trace quote whatever the
    exception said, and as an error status whose description does too. An HTTP client's
    error names the URL it called, query and all. Wrapping this span's own `add_event` and
    `set_status` catches both, since `record_exception` goes through `add_event`.

    A client span from botocore, httpx or requests also writes the URL it called to
    `url.full` or `http.url`, and a presigned S3 URL carries its signature and session token
    in that query. The URL attributes in `_URL_ATTRIBUTE_REDACTORS` are rewritten when they
    are already on the span, and `set_attribute` and `set_attributes` are wrapped so a later
    write is redacted too. Only those keys are inspected, so other attributes cost a dict
    lookup. Wrapping a span a second time does nothing.

    Args:
        span: The span to wrap.
    """
    if getattr(span, _ERRORS_REDACTED_ATTR, None) is True:
        return
    setattr(span, _ERRORS_REDACTED_ATTR, True)
    from opentelemetry.trace import Status  # noqa: PLC0415

    _redact_url_attributes_present(span)
    add_event = span.add_event
    set_status = span.set_status
    set_attribute = span.set_attribute
    set_attributes = span.set_attributes

    def redacting_set_attribute(key: str, value: AttributeValue) -> None:
        """Set the attribute, redacting it first when it is a URL attribute."""
        set_attribute(key, _redacted_url_attribute(key, value))

    def redacting_set_attributes(attributes: Mapping[str, AttributeValue]) -> None:
        """Set the attributes, redacting the URL attributes among them first."""
        set_attributes({key: _redacted_url_attribute(key, value) for key, value in attributes.items()})

    def redacting_add_event(name: str, attributes: Attributes = None, timestamp: int | None = None) -> None:
        """Add the event with its string attributes' URLs redacted."""
        add_event(name, _redacted_event_attributes(attributes), timestamp)

    def redacting_set_status(status: Any, description: str | None = None) -> None:
        """Set the status with any URL in its description redacted."""
        if isinstance(status, Status) and status.description:
            status = Status(status.status_code, redact_urls_in_text(status.description))
        set_status(status, redact_urls_in_text(description) if description else description)

    span.add_event = redacting_add_event  # type: ignore[method-assign]
    span.set_status = redacting_set_status  # type: ignore[method-assign]
    span.set_attribute = redacting_set_attribute  # type: ignore[method-assign]
    span.set_attributes = redacting_set_attributes  # type: ignore[method-assign]


class _ErrorRedactingSpanProcessor:
    """Redacts URLs in the exception events and status of every span, child spans included.

    Structurally a `SpanProcessor` but not a subclass, so this module still imports without
    the `otel` extra. It exports nothing. `TailSamplingSpanProcessor` does the same itself, so
    this is for a provider something other than `configure_tracing` installed.
    """

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        """Wrap the span before the code it covers can fail.

        Args:
            span: The span that just started.
            parent_context: The context it started in, unused.
        """
        del parent_context
        _redact_span_errors(span)

    def _on_ending(self, span: Span) -> None:
        """Called by `Span.end` before `on_end`. Nothing to do."""

    def on_end(self, span: ReadableSpan) -> None:
        """Called once the span has ended. Nothing to do."""

    def shutdown(self) -> None:
        """Nothing is held, so there is nothing to release."""

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        """Report success, since nothing is buffered.

        Args:
            timeout_millis: The flush deadline, unused.

        Returns:
            Always `True`.
        """
        del timeout_millis
        return True


def _redact_errors_on_every_span(provider: object) -> None:
    """Register `_ErrorRedactingSpanProcessor` on a tracer provider, once.

    Args:
        provider: The tracer provider. One without `add_span_processor` is left alone.
    """
    add_span_processor = getattr(provider, "add_span_processor", None)
    if not callable(add_span_processor) or getattr(provider, _ERRORS_REDACTED_ATTR, None) is True:
        return
    setattr(provider, _ERRORS_REDACTED_ATTR, True)
    add_span_processor(cast("SpanProcessor", _ErrorRedactingSpanProcessor()))


def redact_server_span(span: TraceSpan, scope: MutableMapping[str, Any]) -> None:
    """Rewrite a server span's URL attributes and name so no secret in the URL is exported.

    `instrument_fastapi` installs this as the FastAPI instrumentation's server request hook,
    which runs right after the span starts with the raw URL on it. The upstream
    instrumentation only redacts four signature parameters; this replaces every URL
    attribute the span carries:

    - `http.route` is kept as the route template, with any secret-looking segment replaced,
      since the instrumentation falls back to the raw path for a host-routed match.
    - The span name becomes `<method> <route>`, or the bare method when no route matched,
      so a raw path never names a span.
    - `url.path` and `http.target` keep the raw path and query with token-like path
      segments and query values replaced, `url.query` the redacted query, and `url.full`
      and `http.url` the redacted origin and path followed by that same redacted query,
      rebuilt from the raw query string rather than the decoded one upstream wrote.

    Only attributes already on the span are rewritten, so the semantic convention mode the
    instrumentation chose is preserved. The span's later `exception` events and error status
    description have every URL in them redacted too.

    The scope is also marked so that a FastAPI application mounted under this one does not
    start a second server span through FastAPI's own tracing, which would carry the raw
    URL. That happens for an unsampled request as well.

    Args:
        span: The server span the instrumentation just started.
        scope: The ASGI scope of the request, which gains a `fastapi.telemetry` entry.
    """
    scope.setdefault(_FASTAPI_TELEMETRY, None)
    if not span.is_recording():
        return
    _redact_span_errors(span)
    existing = getattr(span, "attributes", None)
    present: Mapping[str, Any] = existing if isinstance(existing, Mapping) else {}
    path = redact_path(_scope_text(scope, "path"))
    query = redact_query(_scope_text(scope, "query_string"))
    target = f"{path}?{query}" if query else path

    route_value = present.get(_HTTP_ROUTE)
    route = redact_route(route_value) if isinstance(route_value, str) and route_value else None
    if route is not None:
        span.set_attribute(_HTTP_ROUTE, route)
    raw_method = _scope_text(scope, "method").strip().upper()
    method = raw_method if raw_method in _KNOWN_METHODS else "HTTP"
    span.update_name(f"{method} {route}" if route is not None else method)

    if _URL_PATH in present:
        span.set_attribute(_URL_PATH, path)
    if _URL_QUERY in present:
        span.set_attribute(_URL_QUERY, query)
    if _HTTP_TARGET in present:
        span.set_attribute(_HTTP_TARGET, target)
    for key in (_URL_FULL, _HTTP_URL):
        value = present.get(key)
        if isinstance(value, str):
            base = redact_url(value.partition("?")[0])
            span.set_attribute(key, f"{base}?{query}" if query else base)


def _wrap_with_flush(app: FastAPI, timeout_millis: int) -> None:
    """Put the flush wrapper outside everything, including the OTel server span middleware.

    Wraps `build_middleware_stack` rather than using `add_middleware`, which would land
    inside the OTel middleware. Guarded by a sentinel, since wrapping is not idempotent.
    """
    if getattr(app, _FLUSH_WRAPPED_ATTR, False):
        return
    setattr(app, _FLUSH_WRAPPED_ATTR, True)

    built = app.build_middleware_stack

    def build_middleware_stack() -> Any:
        """Build the app's stack and wrap it in the flush middleware."""
        return TelemetryFlushMiddleware(built(), timeout_millis, enabled=True)

    app.build_middleware_stack = build_middleware_stack  # type: ignore[method-assign]
    if getattr(app, "middleware_stack", None) is not None:
        app.middleware_stack = TelemetryFlushMiddleware(app.middleware_stack, timeout_millis, enabled=True)


def _wrap_lifespan_with_shutdown_flush(app: FastAPI, timeout_millis: int) -> None:
    """Flush and shut tracing down after the app's own lifespan shutdown has finished.

    Wraps `router.lifespan_context` rather than appending to `router.on_shutdown`, and that is
    the whole reason this function exists rather than one `append`. Starlette only runs
    `on_shutdown` under its default lifespan: passing `lifespan=` replaces `lifespan_context`
    outright and the handler lists are never consulted. Every service in this estate builds
    its app with an explicit `lifespan=`, so an `on_shutdown` hook would be silently dead in
    exactly the deployments that need it.

    Ordering matters too. The flush has to run after the application's own shutdown work, so a
    span recorded while closing a client is still in the buffer when the flush happens.
    Wrapping around the inner context manager's exit gives that for free.

    Guarded by a sentinel, since wrapping twice would flush twice.
    """
    if getattr(app, _SHUTDOWN_WRAPPED_ATTR, False):
        return
    setattr(app, _SHUTDOWN_WRAPPED_ATTR, True)

    inner = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan_context(scope: Any) -> AsyncIterator[Any]:
        """Run the app's own lifespan, then flush and shut tracing down on the way out.

        The demotion window opens as soon as the shutdown event is seen, before the app's own
        shutdown work runs, because an export failing anywhere past that point is the process
        going away rather than a fault. The hook goes back on here because uvicorn replaced
        it between `configure_tracing` and this lifespan starting.
        """
        _install_sigterm_hook()
        async with inner(scope) as state:
            try:
                yield state
            finally:
                note_shutdown_signal("lifespan-shutdown")
        await _shutdown_tracing_async(timeout_millis)

    app.router.lifespan_context = lifespan_context


async def _shutdown_tracing_async(timeout_millis: int) -> None:
    """Shut tracing down off the event loop, since the final export is synchronous HTTP."""
    import asyncio  # noqa: PLC0415

    def run() -> None:
        """Shut tracing and log export down, swallowing whatever the exporters do on the way out."""
        try:
            shutdown_tracing(timeout_millis)
        except Exception as error:
            _log.warning(
                "Shutting tracing down at container shutdown failed; the last traces are lost.",
                extra={"exporter_error": str(error)},
            )
        try:
            shutdown_log_export(timeout_millis)
        except Exception as error:
            _log.warning(
                "Shutting log export down at container shutdown failed; the last log records are lost.",
                extra={"exporter_error": str(error)},
            )

    await asyncio.get_running_loop().run_in_executor(None, run)


def flush_tracing(timeout_millis: int = 30000) -> bool:
    """Resolve and export the traces buffered so far. Returns whether a flush happened.

    On Lambda this has to run before the execution environment is frozen. Falls back to the
    provider's own `force_flush` when this module did not install the processor.
    """
    if _PROCESSOR is not None:
        return _PROCESSOR.force_flush(timeout_millis)
    try:
        from opentelemetry import trace  # noqa: PLC0415
    except ImportError:
        return False
    provider_flush = getattr(trace.get_tracer_provider(), "force_flush", None)
    if callable(provider_flush):
        provider_flush(timeout_millis)
        return True
    return False


def flush_metrics(timeout_millis: int = 30000) -> bool:
    """Export the metrics recorded so far through the global meter provider.

    The OpenTelemetry API's default provider has no `force_flush`, so this is a no-op until a
    product installs an SDK `MeterProvider`. On Lambda it has to run before the execution
    environment is frozen, which `TelemetryFlushMiddleware` does once per request.

    Args:
        timeout_millis: Ceiling on the flush.

    Returns:
        Whether a meter provider with `force_flush` was found and flushed.
    """
    try:
        from opentelemetry import metrics  # noqa: PLC0415
    except ImportError:
        return False
    provider_flush = getattr(metrics.get_meter_provider(), "force_flush", None)
    if not callable(provider_flush):
        return False
    provider_flush(timeout_millis)
    return True


def shutdown_tracing(timeout_millis: int | None = None) -> None:
    """Flush and shut down the tracer provider.

    Called for you from the lifespan wrapper `instrument_fastapi` installs, and safe to call
    directly from any other shutdown path: shutting the provider down flushes the tail
    buffers, so nothing recorded is lost.

    Clearing `_PROCESSOR` and `_CONFIGURED` on the way out is what makes a second call a no-op,
    which is what the `atexit` net this module registers relies on to avoid shutting an already
    shut provider down again.

    Args:
        timeout_millis: ceiling on the final flush. `None` leaves the exporter's own deadline
            in place. The provider's `shutdown` takes no timeout, so a bound is applied by
            flushing this module's own processor first and only then shutting the provider
            down, which finds the buffers already empty.
    """
    global _CONFIGURED, _PROCESSOR
    try:
        from opentelemetry import trace  # noqa: PLC0415
    except ImportError:
        return

    processor = _PROCESSOR
    if processor is not None:
        processor.shutdown(timeout_millis)

    provider = trace.get_tracer_provider()
    shutdown = getattr(provider, "shutdown", None)
    if callable(shutdown):
        shutdown()
    _CONFIGURED = False
    _PROCESSOR = None
