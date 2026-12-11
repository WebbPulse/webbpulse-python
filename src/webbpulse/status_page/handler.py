"""The Lambda handler: `webbpulse.status_page.handler.handler`.

It takes three kinds of event:

- an EventBridge `CloudWatch Alarm State Change` from `aws.cloudwatch`;
- the scheduled input `{"status_page": "refresh"}`;
- a Lambda Function URL request, payload format 2.0 with `AWS_IAM` auth, routed to
  `GET /incidents`, `POST /incidents` and `POST /incidents/{id}/updates`.

Every event regenerates the whole page, as the module's contract requires. A route answers
with JSON after regenerating; only the two that change an incident count as a change that
invalidates the distribution. A regeneration failure after a route's own work succeeded is
logged and reported as `page_regenerated: false`, not as a failed request, since the
incident is stored and the next scheduled refresh publishes it.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Any, Final, Literal, TypedDict, final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from webbpulse.log_context import bind_context
from webbpulse.logging import configure_logging, get_logger
from webbpulse.status_page.config import StatusPageConfig
from webbpulse.status_page.models import AddUpdateRequest, CreateIncidentRequest, Incident
from webbpulse.status_page.service import AlarmReader, StatusPage, UnknownComponents
from webbpulse.status_page.store import IncidentNotFound, IncidentResolved, IncidentWriteConflict, StatusPageStore

__all__ = [
    "FunctionUrlResponse",
    "RefreshResult",
    "UnsupportedEvent",
    "handler",
    "reset_runtime",
]

_log = get_logger(__name__)

ALARM_SOURCE: Final = "aws.cloudwatch"
ALARM_DETAIL_TYPE: Final = "CloudWatch Alarm State Change"
REFRESH_EVENT: Final = {"status_page": "refresh"}
INCIDENTS_PATH: Final = "/incidents"
WRITE_CONFLICT_RETRY_AFTER_SECONDS: Final = 1
"""The `Retry-After` a 503 for a conflicted incident write carries."""
_UPDATES_PATH: Final = re.compile(r"^/incidents/([0-9A-HJKMNP-TV-Z]{26})/updates$")


class UnsupportedEvent(ValueError):
    """The invoke is none of the three event kinds the handler serves."""


@final
class FunctionUrlResponse(TypedDict):
    """A Function URL payload 2.0 response."""

    statusCode: int
    headers: dict[str, str]
    body: str


@final
class RefreshResult(TypedDict):
    """What an alarm or scheduled regeneration published."""

    overall: str
    changed_components: list[str]
    invalidated: bool


class _Http(BaseModel):
    """The `requestContext.http` block of a Function URL event."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    method: str
    path: str


class _Iam(BaseModel):
    """The IAM caller of a Function URL with `AWS_IAM` auth."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    user_arn: Annotated[str | None, Field(alias="userArn")] = None


class _Authorizer(BaseModel):
    """The `requestContext.authorizer` block."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    iam: _Iam | None = None


class _RequestContext(BaseModel):
    """The `requestContext` block."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    http: _Http
    authorizer: _Authorizer | None = None
    request_id: Annotated[str | None, Field(alias="requestId")] = None


class _FunctionUrlEvent(BaseModel):
    """The parts of a Function URL payload 2.0 event the routes read."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    version: Literal["2.0"]
    request_context: Annotated[_RequestContext, Field(alias="requestContext")]
    body: str | None = None
    is_base64_encoded: Annotated[bool, Field(alias="isBase64Encoded")] = False

    @property
    def caller(self) -> str | None:
        """The signing principal's ARN, or `None` when the event carries none."""
        authorizer = self.request_context.authorizer
        if authorizer is None or authorizer.iam is None:
            return None
        return authorizer.iam.user_arn or None

    def raw_body(self) -> bytes:
        """The request body as bytes, decoding base64 when the event says it is encoded.

        Returns:
            The body, empty when there is none.

        Raises:
            ValueError: When a base64 body does not decode.
        """
        if self.body is None:
            return b""
        if self.is_base64_encoded:
            try:
                return base64.b64decode(self.body, validate=True)
            except binascii.Error as exc:
                msg = "The request body is not valid base64."
                raise ValueError(msg) from exc
        return self.body.encode("utf-8")


@lru_cache(maxsize=1)
def _runtime() -> StatusPage:
    """Build the page from the environment once per execution environment.

    Returns:
        The configured `StatusPage` with real boto3 clients.
    """
    import boto3

    configure_logging(service="status-page")
    config = StatusPageConfig.from_environ(os.environ)
    regional: dict[str, AlarmReader] = {}

    def cloudwatch(region: str) -> AlarmReader:
        """A CloudWatch client for `region`, built once.

        Args:
            region: The alarm's region.

        Returns:
            The client.
        """
        if region not in regional:
            regional[region] = boto3.client("cloudwatch", region_name=region)
        return regional[region]

    return StatusPage(
        config,
        store=StatusPageStore(config.table_name),
        s3=boto3.client("s3"),
        cloudfront=boto3.client("cloudfront"),
        cloudwatch=cloudwatch,
        clock=lambda: datetime.now(UTC),
    )


def reset_runtime() -> None:
    """Forget the cached page and clients, so the next invoke rereads the environment."""
    _runtime.cache_clear()


def handler(event: Mapping[str, Any], context: object) -> FunctionUrlResponse | RefreshResult:
    """Serve one invoke.

    Args:
        event: An alarm state change, the scheduled refresh input or a Function URL request.
        context: The Lambda context; its `aws_request_id` tags every log line, and its
            remaining time bounds how long a superseded publish keeps starting over.

    Returns:
        A Function URL response for a request, or what a regeneration published.

    Raises:
        UnsupportedEvent: When the event is none of the three kinds.
        PublishSuperseded: When an alarm or scheduled regeneration was superseded until it
            ran out of time, so Lambda's asynchronous retry republishes the page.
    """
    with bind_context(request_id=getattr(context, "aws_request_id", None)):
        request_context = event.get("requestContext")
        if isinstance(request_context, Mapping) and "http" in request_context:
            return _serve(event, _remaining_time(context))
        if _is_alarm_change(event) or dict(event) == REFRESH_EVENT:
            _log.info(
                "Regenerating the status page.",
                extra={"event": "status_page.regenerate", "trigger": event.get("detail-type", "refresh")},
            )
            result = _runtime().regenerate(remaining_ms=_remaining_time(context))
            return RefreshResult(
                overall=result.overall,
                changed_components=list(result.changed_components),
                invalidated=result.invalidated,
            )
        msg = "The status page handler serves alarm changes, refreshes and Function URL requests."
        raise UnsupportedEvent(msg)


def _remaining_time(context: object) -> Callable[[], int] | None:
    """The Lambda context's remaining-time reader, when the invoke has one.

    Args:
        context: The Lambda context, or whatever a caller passed in its place.

    Returns:
        A function answering the invocation's remaining milliseconds, or `None` without one.
    """
    getter = getattr(context, "get_remaining_time_in_millis", None)
    if not callable(getter):
        return None
    return lambda: int(getter())


def _is_alarm_change(event: Mapping[str, Any]) -> bool:
    """Whether the event is a CloudWatch alarm state change from EventBridge.

    Args:
        event: The invoke payload.

    Returns:
        True for an alarm state change.
    """
    return event.get("source") == ALARM_SOURCE and event.get("detail-type") == ALARM_DETAIL_TYPE


def _serve(event: Mapping[str, Any], remaining_ms: Callable[[], int] | None) -> FunctionUrlResponse:
    """Route one Function URL request.

    Args:
        event: The payload 2.0 event.
        remaining_ms: The invocation's remaining-time reader, if any.

    Returns:
        The JSON response.
    """
    try:
        request = _FunctionUrlEvent.model_validate(event)
    except ValidationError:
        return _respond(400, {"error": "bad_request", "message": "The event is not a Function URL 2.0 request."})
    caller = request.caller
    if caller is None:
        return _respond(403, {"error": "forbidden", "message": "The request carries no IAM caller."})
    method = request.request_context.http.method.upper()
    path = request.request_context.http.path.rstrip("/") or "/"
    with bind_context(user_id=caller):
        if path == INCIDENTS_PATH:
            if method == "GET":
                return _list_incidents(remaining_ms)
            if method == "POST":
                return _create_incident(request, caller, remaining_ms)
            return _method_not_allowed("GET, POST")
        match = _UPDATES_PATH.match(path)
        if match is not None:
            if method == "POST":
                return _add_update(match.group(1), request, caller, remaining_ms)
            return _method_not_allowed("POST")
        return _respond(404, {"error": "not_found", "message": f"No route for {method} {path}."})


def _list_incidents(remaining_ms: Callable[[], int] | None) -> FunctionUrlResponse:
    """Answer `GET /incidents`.

    Args:
        remaining_ms: The invocation's remaining-time reader, if any.

    Returns:
        Every open incident plus the newest 50 resolved within `history_days`, newest first,
        with their updates and authors, after regenerating the page without counting it as a
        change.
    """
    page = _runtime()
    incidents = page.list_incidents()
    regenerated = _regenerate(page, changed_incident=None, remaining_ms=remaining_ms)
    return _respond(
        200,
        {"incidents": [incident.model_dump(mode="json") for incident in incidents], "page_regenerated": regenerated},
    )


def _create_incident(
    request: _FunctionUrlEvent, caller: str, remaining_ms: Callable[[], int] | None
) -> FunctionUrlResponse:
    """Answer `POST /incidents`.

    Args:
        request: The parsed event.
        caller: The operator's IAM ARN.
        remaining_ms: The invocation's remaining-time reader, if any.

    Returns:
        201 with the incident, or the validation error.
    """
    body = _parse(request, CreateIncidentRequest)
    if not isinstance(body, CreateIncidentRequest):
        return body
    page = _runtime()
    try:
        incident = page.create_incident(body, author=caller)
    except IncidentWriteConflict:
        return _write_conflict()
    except UnknownComponents as exc:
        return _respond(
            422,
            {
                "error": "validation_error",
                "detail": [{"loc": ["component_keys"], "msg": str(exc), "type": "unknown_component"}],
            },
        )
    _log.info("Opened an incident.", extra={"event": "status_page.incident_opened", "incident_id": incident.id})
    return _after_write(page, 201, incident, remaining_ms)


def _add_update(
    incident_id: str, request: _FunctionUrlEvent, caller: str, remaining_ms: Callable[[], int] | None
) -> FunctionUrlResponse:
    """Answer `POST /incidents/{id}/updates`.

    Args:
        incident_id: The incident's ULID from the path.
        request: The parsed event.
        caller: The operator's IAM ARN.
        remaining_ms: The invocation's remaining-time reader, if any.

    Returns:
        200 with the incident, 404 when it does not exist, 409 when it is resolved, or the
        validation error.
    """
    body = _parse(request, AddUpdateRequest)
    if not isinstance(body, AddUpdateRequest):
        return body
    page = _runtime()
    try:
        incident = page.add_update(incident_id, body, author=caller)
    except IncidentNotFound:
        return _respond(404, {"error": "not_found", "message": f"No incident {incident_id}."})
    except IncidentResolved:
        return _respond(409, {"error": "conflict", "message": f"Incident {incident_id} is resolved."})
    except IncidentWriteConflict:
        return _write_conflict()
    _log.info(
        "Updated an incident.",
        extra={"event": "status_page.incident_updated", "incident_id": incident.id, "status": incident.status},
    )
    return _after_write(page, 200, incident, remaining_ms)


def _after_write(
    page: StatusPage, status: int, incident: Incident, remaining_ms: Callable[[], int] | None
) -> FunctionUrlResponse:
    """Regenerate the page after an incident changed, then answer.

    Args:
        page: The configured page.
        status: The success status code.
        incident: The incident as stored.
        remaining_ms: The invocation's remaining-time reader, if any.

    Returns:
        The response, with whether the page was regenerated.
    """
    regenerated = _regenerate(page, changed_incident=incident, remaining_ms=remaining_ms)
    return _respond(status, {"incident": incident.model_dump(mode="json"), "page_regenerated": regenerated})


def _regenerate(page: StatusPage, *, changed_incident: Incident | None, remaining_ms: Callable[[], int] | None) -> bool:
    """Regenerate the page after a route's own work, logging rather than raising a failure.

    A superseded publish counts as a failure here, since the page this request wrote may be
    the stale one; the next alarm, refresh or request republishes it.

    Args:
        page: The configured page.
        changed_incident: The incident the route created or updated, as it wrote it.
        remaining_ms: The invocation's remaining-time reader, if any.

    Returns:
        Whether the page was published.
    """
    try:
        page.regenerate(changed_incident=changed_incident, remaining_ms=remaining_ms)
    except Exception:
        _log.exception("Regenerating the status page failed after a Function URL request.")
        return False
    return True


def _parse[Body: BaseModel](request: _FunctionUrlEvent, model: type[Body]) -> Body | FunctionUrlResponse:
    """Validate a request body against `model`.

    Args:
        request: The parsed event.
        model: The body's model.

    Returns:
        The validated body, or a 400 for a body that is not JSON and a 422 for one that does
        not match the model.
    """
    try:
        raw = request.raw_body()
    except ValueError as exc:
        return _respond(400, {"error": "invalid_body", "message": str(exc)})
    try:
        return model.model_validate_json(raw)
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        if any(error["type"] == "json_invalid" for error in errors):
            return _respond(400, {"error": "invalid_json", "message": "The request body is not valid JSON."})
        detail = [{"loc": list(error["loc"]), "msg": error["msg"], "type": error["type"]} for error in errors]
        return _respond(422, {"error": "validation_error", "detail": detail})


def _method_not_allowed(allow: str) -> FunctionUrlResponse:
    """A 405 naming the methods the path accepts.

    Args:
        allow: The `Allow` header value.

    Returns:
        The response.
    """
    response = _respond(405, {"error": "method_not_allowed", "message": f"Allowed: {allow}."})
    response["headers"]["Allow"] = allow
    return response


def _write_conflict() -> FunctionUrlResponse:
    """A retryable 503 for an incident write that concurrent writes kept cancelling.

    Returns:
        The response, with a `Retry-After`; nothing was written, so a retry is safe.
    """
    return _respond(
        503,
        {"error": "write_conflict", "message": "A concurrent incident write conflicted; nothing was written. Retry."},
        headers={"Retry-After": str(WRITE_CONFLICT_RETRY_AFTER_SECONDS)},
    )


def _respond(
    status: int, payload: Mapping[str, object], *, headers: Mapping[str, str] | None = None
) -> FunctionUrlResponse:
    """A JSON response that no cache keeps.

    Args:
        status: The HTTP status code.
        payload: The JSON body.
        headers: Extra response headers.

    Returns:
        The Function URL response.
    """
    return FunctionUrlResponse(
        statusCode=status,
        headers={"Content-Type": "application/json", "Cache-Control": "no-store", **(headers or {})},
        body=json.dumps(payload),
    )
