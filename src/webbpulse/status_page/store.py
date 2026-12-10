"""The status page's DynamoDB table: incidents, their updates and component transitions.

One table, keyed `pk`/`sk`, with the `gsi1` index listing incidents and transitions by time:

- an incident is `INCIDENT#<ulid>`/`META`, indexed under `INCIDENT` by its start time;
- each update is `INCIDENT#<ulid>`/`UPDATE#<iso>`, so one query reads an incident whole;
- a transition is `COMPONENT#<key>`/`TRANSITION#<iso>`, indexed under `TRANSITION`, and
  expires through `expires_at` once it leaves the page's history window.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Final

from boto3.dynamodb.conditions import Attr, Key

from webbpulse.dynamodb import Item, Repository, TransactionCanceled, ttl_at
from webbpulse.status_page.models import (
    SEVERITY,
    ComponentStatus,
    Impact,
    Incident,
    IncidentStatus,
    IncidentUpdate,
)

INCIDENT_PREFIX: Final = "INCIDENT#"
COMPONENT_PREFIX: Final = "COMPONENT#"
UPDATE_PREFIX: Final = "UPDATE#"
TRANSITION_PREFIX: Final = "TRANSITION#"
META_SK: Final = "META"
GSI1: Final = "gsi1"
INCIDENT_INDEX_PK: Final = "INCIDENT"
TRANSITION_INDEX_PK: Final = "TRANSITION"
MAX_INCIDENTS: Final = 200
"""The most incidents one listing reads, newest first, so a long history costs bounded work."""


class IncidentNotFound(LookupError):
    """No incident has the requested id."""


class IncidentResolved(RuntimeError):
    """The incident is resolved and takes no further updates."""


def iso(moment: datetime) -> str:
    """An aware datetime as a millisecond ISO 8601 string with a `Z` suffix.

    Milliseconds keep two writes in one second from sharing a sort key.

    Args:
        moment: An aware datetime.

    Returns:
        The UTC timestamp, which sorts lexicographically by time.
    """
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class StatusPageStore(Repository):
    """Typed reads and writes over the status page table."""

    def __init__(self, table_name: str, *, region_name: str | None = None) -> None:
        """Bind the store to the table the module created, by its exact name.

        Args:
            table_name: The physical table name; no environment prefix is added.
            region_name: The region, defaulting to the Lambda's own.
        """
        super().__init__(table_name, prefix="", region_name=region_name)

    def create_incident(
        self,
        *,
        incident_id: str,
        title: str,
        impact: Impact,
        component_keys: Sequence[str],
        message: str,
        author: str,
        at: datetime,
    ) -> Incident:
        """Write a new incident and its first update, `investigating`, in one transaction.

        Args:
            incident_id: The new incident's ULID.
            title: The incident title.
            impact: What it does to the components it names.
            component_keys: The components it names.
            message: The first update's text.
            author: The operator's IAM ARN.
            at: When it started.

        Returns:
            The stored incident.
        """
        started_at = iso(at)
        pk = f"{INCIDENT_PREFIX}{incident_id}"
        meta: Item = {
            "pk": pk,
            "sk": META_SK,
            "gsi1pk": INCIDENT_INDEX_PK,
            "gsi1sk": started_at,
            "id": incident_id,
            "title": title,
            "impact": impact,
            "status": "investigating",
            "component_keys": list(component_keys),
            "started_at": started_at,
            "created_by": author,
            "updated_at": started_at,
        }
        update: Item = {
            "pk": pk,
            "sk": f"{UPDATE_PREFIX}{started_at}",
            "at": started_at,
            "status": "investigating",
            "message": message,
            "author": author,
        }
        self.transact_write(
            [
                self.put_action(meta, condition=Attr("pk").not_exists()),
                self.put_action(update),
            ]
        )
        return _incident(meta, [update])

    def add_update(
        self,
        incident_id: str,
        *,
        status: IncidentStatus,
        message: str,
        author: str,
        at: datetime,
    ) -> Incident:
        """Record an update and move the incident to its status, in one transaction.

        A `resolved` update also stamps `resolved_at`.

        Args:
            incident_id: The incident's ULID.
            status: The status the update moves it to.
            message: The update's text.
            author: The operator's IAM ARN.
            at: When the update was made.

        Returns:
            The incident as it stands after the update.

        Raises:
            IncidentNotFound: When no incident has that id.
            IncidentResolved: When the incident is already resolved.
        """
        if self.get_incident(incident_id) is None:
            raise IncidentNotFound(incident_id)
        stamp = iso(at)
        pk = f"{INCIDENT_PREFIX}{incident_id}"
        assignments = {"status": status, "updated_at": stamp}
        if status == "resolved":
            assignments["resolved_at"] = stamp
        names = {f"#a{index}": name for index, name in enumerate(assignments)}
        values = {f":a{index}": value for index, value in enumerate(assignments.values())}
        expression = ", ".join(f"#a{index} = :a{index}" for index in range(len(assignments)))
        update: Item = {
            "pk": pk,
            "sk": f"{UPDATE_PREFIX}{stamp}",
            "at": stamp,
            "status": status,
            "message": message,
            "author": author,
        }
        try:
            self.transact_write(
                [
                    self.update_action(
                        {"pk": pk, "sk": META_SK},
                        update_expression=f"SET {expression}",
                        expression_names=names,
                        expression_values=values,
                        condition=Attr("status").ne("resolved"),
                    ),
                    self.put_action(update),
                ]
            )
        except TransactionCanceled as exc:
            raise IncidentResolved(incident_id) from exc
        incident = self.get_incident(incident_id)
        if incident is None:
            raise IncidentNotFound(incident_id)
        return incident

    def get_incident(self, incident_id: str) -> Incident | None:
        """Read one incident and all of its updates with a single query.

        Args:
            incident_id: The incident's ULID.

        Returns:
            The incident, or `None` when there is none.
        """
        items = list(self.iter_query(Key("pk").eq(f"{INCIDENT_PREFIX}{incident_id}"), consistent=True))
        meta = next((item for item in items if item["sk"] == META_SK), None)
        if meta is None:
            return None
        updates = [item for item in items if str(item["sk"]).startswith(UPDATE_PREFIX)]
        return _incident(meta, updates)

    def list_incidents(self) -> list[Incident]:
        """Every incident, newest first, up to `MAX_INCIDENTS`.

        The index supplies the ids and each incident is then read from the table, so the
        listing holds whatever the index projects.

        Returns:
            The incidents with their updates.
        """
        index_items = self.iter_query(
            Key("gsi1pk").eq(INCIDENT_INDEX_PK),
            index_name=GSI1,
            ascending=False,
            max_items=MAX_INCIDENTS,
        )
        incident_ids = [str(item["pk"]).removeprefix(INCIDENT_PREFIX) for item in index_items]
        return [incident for incident_id in incident_ids if (incident := self.get_incident(incident_id)) is not None]

    def latest_status(self, component_key: str) -> ComponentStatus | None:
        """The status the component's most recent unexpired transition moved it to.

        Args:
            component_key: The component's key.

        Returns:
            That status, or `None` when the component has no recorded transition.
        """
        page = self.query(
            Key("pk").eq(f"{COMPONENT_PREFIX}{component_key}") & Key("sk").begins_with(TRANSITION_PREFIX),
            ascending=False,
            limit=1,
            consistent=True,
        )
        if not page.items:
            return None
        status = page.items[0].get("to_status")
        return status if status in SEVERITY else None

    def record_transition(
        self,
        component_key: str,
        *,
        from_status: ComponentStatus,
        to_status: ComponentStatus,
        at: datetime,
        expires_at: datetime,
    ) -> None:
        """Write one status change for a component.

        Args:
            component_key: The component's key.
            from_status: The status it had.
            to_status: The status it has now.
            at: When the change was observed.
            expires_at: When DynamoDB may delete the record.
        """
        stamp = iso(at)
        self.put(
            {
                "pk": f"{COMPONENT_PREFIX}{component_key}",
                "sk": f"{TRANSITION_PREFIX}{stamp}",
                "gsi1pk": TRANSITION_INDEX_PK,
                "gsi1sk": stamp,
                "component_key": component_key,
                "from_status": from_status,
                "to_status": to_status,
                "at": stamp,
                "expires_at": ttl_at(expires_at),
            }
        )


def _incident(meta: Item, updates: Sequence[Item]) -> Incident:
    """Build an `Incident` from its stored items, newest update first.

    Args:
        meta: The incident's `META` item.
        updates: Its `UPDATE#` items, in any order.

    Returns:
        The incident.
    """
    ordered = sorted(updates, key=lambda item: str(item["sk"]), reverse=True)
    fields: dict[str, Any] = {
        "id": meta["id"],
        "title": meta["title"],
        "impact": meta["impact"],
        "status": meta["status"],
        "component_keys": list(meta.get("component_keys", [])),
        "started_at": meta["started_at"],
        "resolved_at": meta.get("resolved_at"),
        "created_by": meta["created_by"],
        "updates": [
            IncidentUpdate(at=item["at"], status=item["status"], message=item["message"], author=item["author"])
            for item in ordered
        ],
    }
    return Incident.model_validate(fields)
