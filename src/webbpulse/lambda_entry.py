"""The per-domain entrypoint: run uvicorn under the Lambda Web Adapter.

There is no Lambda handler and no Mangum: the adapter turns each invoke into an HTTP
request against the local uvicorn, so the same image runs on Lambda or in any container.
The adapter is one pinned `COPY` in the image::

    COPY --from=public.ecr.aws/awsguru/aws-lambda-adapter:1.0.1 /lambda-adapter /opt/extensions/lambda-adapter
"""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import FastAPI

    from webbpulse.otel import TelemetryFlushMiddleware

__all__ = [
    "ADAPTER_IMAGE",
    "AWS_LWA_PORT_ENV",
    "DEFAULT_PORT",
    "is_lambda",
    "resolve_port",
    "run_uvicorn",
]

_log = logging.getLogger(__name__)

ADAPTER_IMAGE: Final = "public.ecr.aws/awsguru/aws-lambda-adapter:1.0.1"

AWS_LWA_PORT_ENV: Final = "AWS_LWA_PORT"
DEFAULT_PORT: Final = 8080


def is_lambda() -> bool:
    """Whether this process is running inside Lambda."""
    return bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))


def resolve_port(default: int = DEFAULT_PORT) -> int:
    """The port to bind, from `AWS_LWA_PORT`, then `PORT`, then the default.

    That precedence is the adapter's own, and binding any other port leaves its readiness
    check failing forever.
    """
    for name in (AWS_LWA_PORT_ENV, "PORT"):
        raw = os.environ.get(name, "").strip()
        if not raw:
            continue
        try:
            return int(raw)
        except ValueError:
            _log.warning("%s is set to %r, which is not an integer; ignoring it.", name, raw)
    return default


def run_uvicorn(
    app: FastAPI | str,
    *,
    port: int | None = None,
    host: str = "0.0.0.0",
    log_config: dict[str, Any] | None = None,
    **uvicorn_kwargs: Any,
) -> None:
    """Serve `app` with uvicorn on the port the Web Adapter expects.

    Blocks until the server stops, so it is the last call in an entrypoint. `log_config`
    stays `None` so uvicorn leaves the JSON logging configuration alone.

    On Lambda an application object is served inside `TelemetryFlushMiddleware`, so every
    request, a stream or queue batch on the adapter's pass-through route included, ends in a
    flush before its final body is sent. The wrap goes around the whole application rather
    than into its middleware stack because FastAPI's own telemetry opens the request's server
    span outside that stack and ends it only after the final body is sent: a flush inside the
    stack finds the trace still open and leaves it buffered, until a later batch's span evicts
    it by age. Outermost, the flush runs once that span has ended. A flush `instrument_fastapi`
    installed inside the stack stands aside for it, so a request is flushed once. An import
    string is served as given, since there is no application object to wrap.

    Args:
        app: The application, or an import string uvicorn resolves.
        port: The port to bind. `None` reads `resolve_port`.
        host: The interface to bind.
        log_config: uvicorn's logging configuration; `None` leaves logging alone.
        **uvicorn_kwargs: Passed through to `uvicorn.run`.
    """
    import uvicorn  # noqa: PLC0415

    served: FastAPI | TelemetryFlushMiddleware | str = app
    if is_lambda() and not isinstance(app, str):
        from webbpulse.otel import TelemetryFlushMiddleware  # noqa: PLC0415

        served = TelemetryFlushMiddleware(app, enabled=True)

    resolved_port = port if port is not None else resolve_port()
    _log.info(
        "Starting uvicorn.",
        extra={"port": resolved_port, "host": host, "on_lambda": is_lambda()},
    )
    uvicorn.run(
        served,
        host=host,
        port=resolved_port,
        log_config=log_config,
        access_log=uvicorn_kwargs.pop("access_log", False),
        **uvicorn_kwargs,
    )
