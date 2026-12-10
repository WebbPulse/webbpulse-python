"""The status page's vocabulary: statuses, incidents and the operator request bodies.

The request bodies are the Function URL boundary, so they forbid unknown fields and bound
every string. The view models are what the handler answers with and what `status.json`
publishes.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

type AlarmState = Literal["OK", "ALARM", "INSUFFICIENT_DATA"]
"""A CloudWatch alarm's `StateValue`."""

type Impact = Literal["degraded", "partial_outage", "major_outage", "maintenance"]
"""What an operator says an incident does to the components it names."""

type ComponentStatus = Literal["operational", "degraded", "partial_outage", "major_outage", "maintenance"]
"""A component's published status: operational, or one of the impacts."""

type IncidentStatus = Literal["investigating", "identified", "monitoring", "resolved"]
"""Where an incident is in its lifecycle. Every status but `resolved` is open."""

SEVERITY: Final[dict[ComponentStatus, int]] = {
    "operational": 0,
    "maintenance": 1,
    "degraded": 2,
    "partial_outage": 3,
    "major_outage": 4,
}
"""How bad each status is, so the worst of several can be chosen."""

STATUS_LABELS: Final[dict[ComponentStatus, str]] = {
    "operational": "Operational",
    "maintenance": "Under maintenance",
    "degraded": "Degraded performance",
    "partial_outage": "Partial outage",
    "major_outage": "Major outage",
}
"""The words the HTML page shows for each status."""

COMPONENT_KEY_PATTERN: Final = r"^[a-z0-9][a-z0-9_-]{0,62}$"
"""A component key: lowercase, digits, hyphen and underscore, as the module's map keys are."""

type ComponentKey = Annotated[str, StringConstraints(pattern=COMPONENT_KEY_PATTERN)]
"""A component key, validated against `COMPONENT_KEY_PATTERN`."""

type Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
"""An incident title, trimmed and non-empty."""

type Message = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000)]
"""An incident update's text, trimmed and non-empty."""


def worst(statuses: list[ComponentStatus]) -> ComponentStatus:
    """The most severe of `statuses`, or `operational` when there are none.

    Args:
        statuses: The statuses to compare.

    Returns:
        The status with the highest `SEVERITY`.
    """
    return max(statuses, key=SEVERITY.__getitem__, default="operational")


class CreateIncidentRequest(BaseModel):
    """The body of `POST /incidents`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: Title
    impact: Impact
    component_keys: Annotated[list[ComponentKey], Field(min_length=1, max_length=50)]
    message: Message


class AddUpdateRequest(BaseModel):
    """The body of `POST /incidents/{id}/updates`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message: Message
    status: IncidentStatus


class IncidentUpdate(BaseModel):
    """One timestamped note on an incident."""

    model_config = ConfigDict(frozen=True)

    at: str
    status: IncidentStatus
    message: str
    author: str


class Incident(BaseModel):
    """An incident with its updates, newest update first."""

    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    impact: Impact
    status: IncidentStatus
    component_keys: list[str]
    started_at: str
    resolved_at: str | None
    created_by: str
    updates: list[IncidentUpdate]

    @property
    def is_open(self) -> bool:
        """Whether the incident is unresolved, and so still overrides its components."""
        return self.status != "resolved"


class PublicIncidentUpdate(BaseModel):
    """An incident update as `status.json` publishes it, without its author."""

    model_config = ConfigDict(frozen=True)

    at: str
    status: IncidentStatus
    message: str


class PublicIncident(BaseModel):
    """An incident as `status.json` publishes it.

    The operator's IAM ARN names the account, so it stays in the authenticated API only.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    impact: Impact
    status: IncidentStatus
    component_keys: list[str]
    started_at: str
    resolved_at: str | None
    updates: list[PublicIncidentUpdate]

    @classmethod
    def from_incident(cls, incident: Incident) -> PublicIncident:
        """Drop the operator identities from `incident`.

        Args:
            incident: The stored incident.

        Returns:
            The public view of it.
        """
        return cls(
            id=incident.id,
            title=incident.title,
            impact=incident.impact,
            status=incident.status,
            component_keys=incident.component_keys,
            started_at=incident.started_at,
            resolved_at=incident.resolved_at,
            updates=[PublicIncidentUpdate(at=u.at, status=u.status, message=u.message) for u in incident.updates],
        )


class ComponentView(BaseModel):
    """One component and its derived status."""

    model_config = ConfigDict(frozen=True)

    key: str
    name: str
    description: str | None
    status: ComponentStatus


class StatusDocument(BaseModel):
    """The whole of `status.json`."""

    model_config = ConfigDict(frozen=True)

    generated_at: str
    overall: ComponentStatus
    components: list[ComponentView]
    incidents: list[PublicIncident]
