"""The status page's DynamoDB table: incidents, their updates, component status and transitions.

One table, keyed `pk`/`sk`, with the sparse `gsi1` index listing resolved incidents and
transitions by time:

- an incident is `INCIDENT#<ulid>`/`META`. While it is open its id sits in the string set of
  `PAGE`/`OPEN`, which is read consistently, so a run never misses an open incident however far
  the index lags; once resolved it leaves that set and is indexed under `INCIDENT` by its
  resolution time, so only resolved history inside the page's window is read;
- each update is `INCIDENT#<ulid>`/`UPDATE#<iso>#<ulid>`, so one query reads an incident
  whole and two updates in one millisecond keep distinct keys;
- a component's published status is `COMPONENT#<key>`/`CURRENT`, which never expires, so the
  previous status survives the expiry of every transition;
- a transition is `COMPONENT#<key>`/`TRANSITION#<iso>`, indexed under `TRANSITION`, and
  expires through `expires_at` once it leaves the page's history window;
- the publish pointer is `PAGE`/`META`, a counter every publish advances conditionally, so of
  two runs that read the same pointer only one records its changes and writes the page.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError

from webbpulse.dynamodb import ConditionFailed, Item, Repository, TransactionCanceled, new_ulid, ttl_at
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
CURRENT_SK: Final = "CURRENT"
OPEN_SK: Final = "OPEN"
PAGE_PK: Final = "PAGE"
GSI1: Final = "gsi1"
RESOLVED_INCIDENT_INDEX_PK: Final = "INCIDENT"
TRANSITION_INDEX_PK: Final = "TRANSITION"
MAX_RESOLVED_INCIDENTS: Final = 50
"""The most resolved incidents one listing reads, newest first; open incidents are never capped."""
LOST_CLAIM_CODES: Final = frozenset({"ConditionalCheckFailed", "TransactionConflict"})
"""Cancellation reasons that mean another run's write got to the pointer first."""
TRANSACTION_CONFLICT: Final = "TransactionConflict"
TRANSACTION_CONFLICT_EXCEPTION: Final = "TransactionConflictException"


class IncidentNotFound(LookupError):
    """No incident has the requested id."""


class IncidentResolved(RuntimeError):
    """The incident is resolved and takes no further updates."""


class IncidentWriteConflict(RuntimeError):
    """A concurrent transaction on the same items cancelled an incident write twice in a row.

    Nothing was written, so the caller can safely send the same request again.
    """


@dataclass(frozen=True, slots=True)
class PublishPointer:
    """The last publish the table recorded."""

    version: int
    invalidation_pending: bool


@dataclass(frozen=True, slots=True)
class StatusChange:
    """One component's move from its published status to a new one."""

    component_key: str
    from_status: ComponentStatus
    to_status: ComponentStatus
    recorded: bool
    """Whether `from_status` was read from the component's `CURRENT` item rather than defaulted."""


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
            "sk": _update_sk(at),
            "at": started_at,
            "status": "investigating",
            "message": message,
            "author": author,
        }
        actions = [
            self.put_action(meta, condition=Attr("pk").not_exists()),
            self.put_action(update),
            self.update_action(
                {"pk": PAGE_PK, "sk": OPEN_SK},
                update_expression="ADD #ids :id",
                expression_names={"#ids": "incident_ids"},
                expression_values={":id": {incident_id}},
            ),
        ]
        self._write_incident(lambda: self.transact_write(actions))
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

        A `resolved` update also stamps `resolved_at`, removes the incident from the open set
        and indexes it under `INCIDENT` by its resolution time, in the same transaction.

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
            IncidentWriteConflict: When concurrent transactions cancelled the write twice.
            TransactionCanceled: When DynamoDB cancelled the write for any other reason.
        """
        if self.get_incident(incident_id) is None:
            raise IncidentNotFound(incident_id)
        stamp = iso(at)
        pk = f"{INCIDENT_PREFIX}{incident_id}"
        assignments = {"status": status, "updated_at": stamp}
        if status == "resolved":
            assignments["resolved_at"] = stamp
            assignments["gsi1pk"] = RESOLVED_INCIDENT_INDEX_PK
            assignments["gsi1sk"] = stamp
        names = {f"#a{index}": name for index, name in enumerate(assignments)}
        values = {f":a{index}": value for index, value in enumerate(assignments.values())}
        expression = ", ".join(f"#a{index} = :a{index}" for index in range(len(assignments)))
        update: Item = {
            "pk": pk,
            "sk": _update_sk(at),
            "at": stamp,
            "status": status,
            "message": message,
            "author": author,
        }
        actions = [
            self.update_action(
                {"pk": pk, "sk": META_SK},
                update_expression=f"SET {expression}",
                expression_names=names,
                expression_values=values,
                condition=Attr("status").ne("resolved"),
            ),
            self.put_action(update),
        ]
        if status == "resolved":
            actions.append(
                self.update_action(
                    {"pk": PAGE_PK, "sk": OPEN_SK},
                    update_expression="DELETE #ids :id",
                    expression_names={"#ids": "incident_ids"},
                    expression_values={":id": {incident_id}},
                )
            )
        try:
            self._write_incident(lambda: self.transact_write(actions))
        except TransactionCanceled as exc:
            if exc.conditional_check_failed:
                raise IncidentResolved(incident_id) from exc
            raise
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

    def list_incidents(self, *, resolved_since: str) -> list[Incident]:
        """Every open incident and the newest incidents resolved since a cutoff, newest first.

        Open incidents come from the consistently read `PAGE`/`OPEN` set and are never capped,
        since each one can override a component's status. Resolved incidents come from the
        index, bounded by `resolved_since` and by `MAX_RESOLVED_INCIDENTS`, so only incidents
        the page would publish are read in full.

        Args:
            resolved_since: The earliest resolution time, as `iso` renders it, worth reading.

        Returns:
            The incidents with their updates.
        """
        incident_ids = dict.fromkeys([*self.open_incident_ids(), *self._resolved_incident_ids(resolved_since)])
        incidents = [
            incident for incident_id in incident_ids if (incident := self.get_incident(incident_id)) is not None
        ]
        return sorted(incidents, key=lambda incident: incident.started_at, reverse=True)

    def open_incident_ids(self) -> list[str]:
        """The ids of every open incident, read consistently from the `PAGE`/`OPEN` set.

        Returns:
            The ids, newest first, since a ULID sorts by creation time.
        """
        item = self.get({"pk": PAGE_PK, "sk": OPEN_SK}, consistent=True)
        ids = item.get("incident_ids", set()) if item is not None else set()
        return sorted((str(incident_id) for incident_id in ids), reverse=True)

    def read_pointer(self) -> PublishPointer:
        """The publish pointer, read consistently.

        Returns:
            The last recorded publish, or version 0 before the first one.
        """
        item = self.get({"pk": PAGE_PK, "sk": META_SK}, consistent=True)
        if item is None:
            return PublishPointer(version=0, invalidation_pending=False)
        return PublishPointer(
            version=int(item["version"]), invalidation_pending=bool(item.get("invalidation_pending", False))
        )

    def current_statuses(self, component_keys: Sequence[str]) -> dict[str, ComponentStatus]:
        """Each component's last published status, from its non-expiring `CURRENT` item.

        Args:
            component_keys: The configured component keys.

        Returns:
            The status of each component that has one; a component never published is absent.
        """
        items = self.batch_get(
            [{"pk": f"{COMPONENT_PREFIX}{key}", "sk": CURRENT_SK} for key in component_keys], consistent=True
        )
        statuses: dict[str, ComponentStatus] = {}
        for item in items:
            status = item.get("status")
            key = str(item["pk"]).removeprefix(COMPONENT_PREFIX)
            if status in SEVERITY:
                statuses[key] = status
        return statuses

    def commit_publish(
        self,
        *,
        expected_version: int,
        changes: Sequence[StatusChange],
        invalidation_pending: bool,
        at: datetime,
        expires_at: datetime,
    ) -> bool:
        """Claim the next publish and record its status changes, in one transaction.

        The pointer advances only from `expected_version`, so a run that read an older
        pointer than the last publish loses. Each `CURRENT` item moves only from the status
        the run diffed against, and each transition is written only where none exists, so two
        runs cannot record conflicting transitions.

        Args:
            expected_version: The pointer version the run read before it read any state.
            changes: The components whose status changed.
            invalidation_pending: Whether this publish still owes the distribution an
                invalidation, so a run that dies before invalidating leaves it to the next.
            at: When the run read its state.
            expires_at: When the transitions may expire.

        Returns:
            Whether the publish was claimed; `False` means another run's write to the pointer
            won, by a failed condition or a conflicting transaction.

        Raises:
            TransactionCanceled: When DynamoDB cancelled the write for a reason other than a
                failed condition.
        """
        stamp = iso(at)
        pointer_condition = Attr("version").eq(expected_version) if expected_version else Attr("pk").not_exists()
        actions = [
            self.update_action(
                {"pk": PAGE_PK, "sk": META_SK},
                update_expression="SET #version = :version, #generated_at = :at, #pending = :pending",
                expression_names={
                    "#version": "version",
                    "#generated_at": "generated_at",
                    "#pending": "invalidation_pending",
                },
                expression_values={":version": expected_version + 1, ":at": stamp, ":pending": invalidation_pending},
                condition=pointer_condition,
            )
        ]
        for change in changes:
            pk = f"{COMPONENT_PREFIX}{change.component_key}"
            actions.append(
                self.put_action(
                    {"pk": pk, "sk": CURRENT_SK, "status": change.to_status, "updated_at": stamp},
                    condition=Attr("status").eq(change.from_status) if change.recorded else Attr("pk").not_exists(),
                )
            )
            actions.append(
                self.put_action(
                    {
                        "pk": pk,
                        "sk": f"{TRANSITION_PREFIX}{stamp}",
                        "gsi1pk": TRANSITION_INDEX_PK,
                        "gsi1sk": stamp,
                        "component_key": change.component_key,
                        "from_status": change.from_status,
                        "to_status": change.to_status,
                        "at": stamp,
                        "expires_at": ttl_at(expires_at),
                    },
                    condition=Attr("sk").not_exists(),
                )
            )
        try:
            self.transact_write(actions)
        except TransactionCanceled as exc:
            if any(reason.get("Code") in LOST_CLAIM_CODES for reason in exc.reasons):
                return False
            raise
        return True

    def clear_invalidation_pending(self, version: int) -> None:
        """Record that the publish at `version` invalidated the distribution.

        A newer publish has already taken over the flag when the pointer moved on, so a failed
        condition is left alone. So is a `TransactionConflictException`: the only transaction
        that writes the pointer is a newer run's claim, which either takes the flag over or,
        if it is cancelled, leaves it set and costs one extra invalidation.

        Args:
            version: The version the run claimed.

        Raises:
            ClientError: When DynamoDB refused the write for any other reason.
        """
        try:
            self.update(
                {"pk": PAGE_PK, "sk": META_SK},
                update_expression="SET #pending = :pending",
                expression_names={"#pending": "invalidation_pending"},
                expression_values={":pending": False},
                condition=Attr("version").eq(version),
            )
        except ConditionFailed:
            return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != TRANSACTION_CONFLICT_EXCEPTION:
                raise

    def _write_incident(self, write: Callable[[], None]) -> None:
        """Run an incident transaction, retrying it once if another transaction conflicted.

        Incident writes share the `PAGE`/`OPEN` item, so two operators acting at once can
        cancel each other with `TransactionConflict`. A cancelled transaction wrote nothing, so
        one immediate retry is safe and almost always wins.

        Args:
            write: Sends the transaction.

        Raises:
            IncidentWriteConflict: When the retry conflicted too.
            TransactionCanceled: When DynamoDB cancelled the write for any other reason.
        """
        for attempt in range(2):
            try:
                write()
            except TransactionCanceled as exc:
                conflicted = any(reason.get("Code") == TRANSACTION_CONFLICT for reason in exc.reasons)
                if exc.conditional_check_failed or not conflicted:
                    raise
                if attempt == 1:
                    raise IncidentWriteConflict from exc
            else:
                return

    def _resolved_incident_ids(self, resolved_since: str) -> list[str]:
        """The ids of incidents resolved since a cutoff, newest resolution first.

        Args:
            resolved_since: The earliest resolution time to read.

        Returns:
            At most `MAX_RESOLVED_INCIDENTS` ids.
        """
        items = self.iter_query(
            Key("gsi1pk").eq(RESOLVED_INCIDENT_INDEX_PK) & Key("gsi1sk").gte(resolved_since),
            index_name=GSI1,
            ascending=False,
            max_items=MAX_RESOLVED_INCIDENTS,
        )
        return [str(item["pk"]).removeprefix(INCIDENT_PREFIX) for item in items]


def _update_sk(at: datetime) -> str:
    """An update's sort key: its time, then a ULID so two updates in one millisecond differ.

    Args:
        at: When the update was made.

    Returns:
        The sort key, which sorts by time.
    """
    return f"{UPDATE_PREFIX}{iso(at)}#{new_ulid(at)}"


def _incident(meta: Item, updates: Sequence[Item]) -> Incident:
    """Build an `Incident` from its stored items, newest update first.

    Args:
        meta: The incident's `META` item.
        updates: Its `UPDATE#` items, in any order.

    Returns:
        The incident.
    """
    ordered = sorted(updates, key=lambda item: str(item["sk"]), reverse=True)
    return Incident(
        id=meta["id"],
        title=meta["title"],
        impact=meta["impact"],
        status=meta["status"],
        component_keys=list(meta.get("component_keys", [])),
        started_at=meta["started_at"],
        resolved_at=meta.get("resolved_at"),
        created_by=meta["created_by"],
        updates=[
            IncidentUpdate(at=item["at"], status=item["status"], message=item["message"], author=item["author"])
            for item in ordered
        ],
    )
