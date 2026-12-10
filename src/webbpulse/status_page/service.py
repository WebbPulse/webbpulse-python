"""The status page's behaviour: derive component health, publish the page, manage incidents.

`StatusPage` takes its AWS clients rather than building them, so a test hands it moto clients
and the handler hands it real ones. Every regeneration reads the state of every configured
alarm rather than trusting the alarm named in the triggering event, so invocations that run
concurrently or arrive out of order converge on the same page.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, Protocol

from webbpulse.dynamodb import new_ulid
from webbpulse.status_page.config import StatusPageConfig, alarm_name, alarm_region
from webbpulse.status_page.models import (
    AddUpdateRequest,
    AlarmState,
    ComponentStatus,
    ComponentView,
    CreateIncidentRequest,
    Incident,
    PublicIncident,
    StatusDocument,
    worst,
)
from webbpulse.status_page.render import HTML_CONTENT_TYPE, JSON_CONTENT_TYPE, render_html, render_json
from webbpulse.status_page.store import StatusPageStore, iso

if TYPE_CHECKING:  # pragma: no cover
    from mypy_boto3_s3 import S3Client

_log = logging.getLogger(__name__)

HTML_KEY: Final = "index.html"
JSON_KEY: Final = "status.json"
INVALIDATION_PATHS: Final = ("/", "/index.html", "/status.json")
DESCRIBE_ALARMS_BATCH: Final = 100
"""The most names one `DescribeAlarms` call accepts, and the most records it returns."""
ALARM_TYPES: Final = ("MetricAlarm", "CompositeAlarm")
SECONDS_PER_DAY: Final = 86_400


class AlarmReader(Protocol):
    """The one CloudWatch call the page makes."""

    def describe_alarms(self, **kwargs: Any) -> Mapping[str, Any]:
        """Describe alarms by name, a page at a time."""
        ...


class Invalidator(Protocol):
    """The one CloudFront call the page makes."""

    def create_invalidation(self, **kwargs: Any) -> Any:
        """Invalidate paths on a distribution."""
        ...


class UnknownComponents(ValueError):
    """An incident named component keys the page is not configured with."""

    def __init__(self, keys: Sequence[str]) -> None:
        """Record the unknown keys.

        Args:
            keys: The keys that matched no configured component.
        """
        self.keys = sorted(set(keys))
        super().__init__(f"Unknown component keys: {', '.join(self.keys)}.")


@dataclass(frozen=True, slots=True)
class RegenerateResult:
    """What one regeneration published."""

    overall: ComponentStatus
    changed_components: tuple[str, ...]
    invalidated: bool


class StatusPage:
    """One configured status page and the clients it publishes through."""

    def __init__(
        self,
        config: StatusPageConfig,
        *,
        store: StatusPageStore,
        s3: S3Client,
        cloudfront: Invalidator,
        cloudwatch: Callable[[str], AlarmReader],
        clock: Callable[[], datetime],
    ) -> None:
        """Bind the page to its configuration and clients.

        Args:
            config: The deployment's configuration.
            store: The incident and transition table.
            s3: Writes the page objects; the function's role grants it only `s3:PutObject`.
            cloudfront: Invalidates the distribution.
            cloudwatch: Returns a CloudWatch client for a region, since an alarm ARN names
                its own region.
            clock: Returns the current aware time.
        """
        self.config = config
        self.store = store
        self._s3 = s3
        self._cloudfront = cloudfront
        self._cloudwatch = cloudwatch
        self._clock = clock

    def alarm_states(self) -> dict[str, AlarmState]:
        """The current state of every configured alarm, by ARN.

        An alarm CloudWatch does not return, deleted or misnamed, reads as
        `INSUFFICIENT_DATA`, which counts as operational, and is logged.

        Returns:
            Each configured ARN's state.
        """
        by_region: dict[str, dict[str, str]] = defaultdict(dict)
        for component in self.config.components:
            for arn in component.alarm_arns:
                by_region[alarm_region(arn)][alarm_name(arn)] = arn
        states: dict[str, AlarmState] = {}
        for region, names in by_region.items():
            client = self._cloudwatch(region)
            ordered = sorted(names)
            for start in range(0, len(ordered), DESCRIBE_ALARMS_BATCH):
                batch = ordered[start : start + DESCRIBE_ALARMS_BATCH]
                states.update(_describe(client, batch, names))
        missing = sorted(
            arn for component in self.config.components for arn in component.alarm_arns if arn not in states
        )
        if missing:
            _log.warning(
                "Configured alarms were not found.", extra={"event": "status_page.alarms_missing", "arns": missing}
            )
        for arn in missing:
            states[arn] = "INSUFFICIENT_DATA"
        return states

    def component_statuses(
        self, states: Mapping[str, AlarmState], incidents: Sequence[Incident]
    ) -> dict[str, ComponentStatus]:
        """Derive each component's status.

        A component is degraded when any of its alarms is in `ALARM`, and operational
        otherwise. An open incident that names the component overrides that with its impact,
        the worst one when several do.

        Args:
            states: Alarm states by ARN.
            incidents: Every known incident; resolved ones are ignored.

        Returns:
            Each component's status, by key, in display order.
        """
        overrides: dict[str, list[ComponentStatus]] = defaultdict(list)
        for incident in incidents:
            if incident.is_open:
                for key in incident.component_keys:
                    overrides[key].append(incident.impact)
        statuses: dict[str, ComponentStatus] = {}
        for component in self.config.components:
            if overrides[component.key]:
                statuses[component.key] = worst(overrides[component.key])
            elif any(states.get(arn) == "ALARM" for arn in component.alarm_arns):
                statuses[component.key] = "degraded"
            else:
                statuses[component.key] = "operational"
        return statuses

    def regenerate(self, *, incidents_changed: bool = False) -> RegenerateResult:
        """Publish the page from the current alarms and incidents.

        Both objects are written on every run. The distribution is invalidated only when a
        component's status changed or `incidents_changed` says an incident did, and only when
        invalidation is enabled. Transitions are recorded last, after the page and the
        invalidation, so a run that fails part way leaves the change unrecorded and the next
        run publishes and invalidates it again.

        Args:
            incidents_changed: Whether the caller just created or updated an incident.

        Returns:
            The overall status, the components whose status changed, and whether the
            distribution was invalidated.
        """
        now = self._clock()
        states = self.alarm_states()
        incidents = self.store.list_incidents()
        statuses = self.component_statuses(states, incidents)
        previous: dict[str, ComponentStatus] = {key: self.store.latest_status(key) or "operational" for key in statuses}
        changed = tuple(key for key, status in statuses.items() if previous[key] != status)

        document = StatusDocument(
            generated_at=iso(now),
            overall=worst(list(statuses.values())),
            components=[
                ComponentView(
                    key=component.key,
                    name=component.name,
                    description=component.description,
                    status=statuses[component.key],
                )
                for component in self.config.components
            ],
            incidents=[PublicIncident.from_incident(incident) for incident in self._published(incidents, now)],
        )
        self._put(JSON_KEY, render_json(document), JSON_CONTENT_TYPE)
        self._put(HTML_KEY, render_html(document, title=self.config.title, url=self.config.url), HTML_CONTENT_TYPE)

        invalidated = False
        if self.config.invalidates and (changed or incidents_changed):
            self._cloudfront.create_invalidation(
                DistributionId=self.config.distribution_id,
                InvalidationBatch={
                    "Paths": {"Quantity": len(INVALIDATION_PATHS), "Items": list(INVALIDATION_PATHS)},
                    "CallerReference": new_ulid(now),
                },
            )
            invalidated = True

        expires_at = now + timedelta(seconds=self.config.history_days * SECONDS_PER_DAY)
        for key in changed:
            self.store.record_transition(
                key, from_status=previous[key], to_status=statuses[key], at=now, expires_at=expires_at
            )
        _log.info(
            "Published the status page.",
            extra={
                "event": "status_page.published",
                "overall": document.overall,
                "changed_components": list(changed),
                "invalidated": invalidated,
            },
        )
        return RegenerateResult(overall=document.overall, changed_components=changed, invalidated=invalidated)

    def list_incidents(self) -> list[Incident]:
        """Every incident, newest first.

        Returns:
            The incidents with their updates and authors.
        """
        return self.store.list_incidents()

    def create_incident(self, request: CreateIncidentRequest, *, author: str) -> Incident:
        """Open an incident against configured components.

        Args:
            request: The validated request body.
            author: The caller's IAM ARN.

        Returns:
            The stored incident.

        Raises:
            UnknownComponents: When the request names a key the page does not have.
        """
        unknown = [key for key in request.component_keys if key not in self.config.component_keys]
        if unknown:
            raise UnknownComponents(unknown)
        now = self._clock()
        return self.store.create_incident(
            incident_id=new_ulid(now),
            title=request.title,
            impact=request.impact,
            component_keys=list(dict.fromkeys(request.component_keys)),
            message=request.message,
            author=author,
            at=now,
        )

    def add_update(self, incident_id: str, request: AddUpdateRequest, *, author: str) -> Incident:
        """Post an update to an incident.

        Args:
            incident_id: The incident's ULID.
            request: The validated request body.
            author: The caller's IAM ARN.

        Returns:
            The incident after the update.

        Raises:
            IncidentNotFound: When no incident has that id.
            IncidentResolved: When it is already resolved.
        """
        return self.store.add_update(
            incident_id, status=request.status, message=request.message, author=author, at=self._clock()
        )

    def _published(self, incidents: Sequence[Incident], now: datetime) -> list[Incident]:
        """The incidents the page shows: every open one, and those resolved inside the history window.

        Args:
            incidents: Every known incident, newest first.
            now: The time of this regeneration.

        Returns:
            The incidents to publish, newest first.
        """
        cutoff = iso(now - timedelta(days=self.config.history_days))
        return [
            incident
            for incident in incidents
            if incident.is_open or (incident.resolved_at is not None and incident.resolved_at >= cutoff)
        ]

    def _put(self, key: str, body: bytes, content_type: str) -> None:
        """Write one page object with the configured cache lifetime.

        Args:
            key: The object key.
            body: The rendered bytes.
            content_type: The object's `Content-Type`.
        """
        self._s3.put_object(
            Bucket=self.config.bucket,
            Key=key,
            Body=body,
            ContentType=content_type,
            CacheControl=self.config.cache_control,
        )


def _describe(client: AlarmReader, names: Sequence[str], arns_by_name: Mapping[str, str]) -> dict[str, AlarmState]:
    """Describe one batch of alarms by name, following pagination.

    Args:
        client: A CloudWatch client in the alarms' region.
        names: At most `DESCRIBE_ALARMS_BATCH` alarm names.
        arns_by_name: The configured ARN for each name, so a same-named alarm in another
            account cannot stand in for the configured one.

    Returns:
        The state of each configured alarm CloudWatch returned, by ARN.
    """
    states: dict[str, AlarmState] = {}
    kwargs: dict[str, Any] = {
        "AlarmNames": list(names),
        "AlarmTypes": list(ALARM_TYPES),
        "MaxRecords": DESCRIBE_ALARMS_BATCH,
    }
    while True:
        response = client.describe_alarms(**kwargs)
        for alarm in [*response.get("MetricAlarms", []), *response.get("CompositeAlarms", [])]:
            arn = alarm.get("AlarmArn")
            state = alarm.get("StateValue")
            if arn in arns_by_name.values() and state in ("OK", "ALARM", "INSUFFICIENT_DATA"):
                states[arn] = state
        token = response.get("NextToken")
        if not token:
            return states
        kwargs["NextToken"] = token
