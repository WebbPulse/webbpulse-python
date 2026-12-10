"""The one path every abuse detector and every operator takes to suspend or unsuspend an org.

`SuspensionService` moves the org between `active` and `suspended` in the org directory,
records an `abuse.*` event in `webbpulse.audit` with the reason, and emits an EMF count in
`ABUSE_METRICS_NAMESPACE` that an alarm watches. `screen` runs a product's detectors over an
org's `SignalWindow`, records and counts every flag, and suspends on the first verdict that
asks for it.

Each transition writes only while the org is still in the status it was read in, so a
concurrent deletion or billing change is never overwritten. A suspension records its cause on
the org in the same write, `abuse` for a detector and `operator` for an operator, and billing
never lifts either: only `unsuspend` does, and it clears the cause. Suspending an org billing
already suspended, or one suspended before causes were recorded, re-stamps its cause so billing
can no longer lift it. Any other suspend of a suspended org, or an unsuspend of an active one,
changes nothing and records nothing.

The product's `AuditCatalogue` must include `ABUSE_AUDIT_ACTIONS`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from webbpulse.abuse.core import Detector, SignalWindow, Verdict
from webbpulse.audit import SYSTEM_ACTOR, AuditAction, AuditActor, AuditEvent, AuditRecorder, AuditTarget
from webbpulse.metrics import emit, metrics_enabled_from_env
from webbpulse.tenancy.core import (
    Org,
    OrgId,
    OrgNotFound,
    OrgStatus,
    SuspensionCause,
    TenancyError,
    parse_org_id,
)

__all__ = [
    "ABUSE_AUDIT_ACTIONS",
    "ABUSE_METRICS_NAMESPACE",
    "MAX_REASON_LENGTH",
    "OPERATOR_DETECTOR",
    "ORG_FLAGGED_ACTION",
    "ORG_FLAGGED_METRIC",
    "ORG_SUSPENDED_ACTION",
    "ORG_SUSPENDED_METRIC",
    "ORG_UNSUSPENDED_ACTION",
    "ORG_UNSUSPENDED_METRIC",
    "ScreeningResult",
    "SuspensionChange",
    "SuspensionConflict",
    "SuspensionDirectory",
    "SuspensionService",
]

ABUSE_METRICS_NAMESPACE: Final = "WebbPulse/Abuse"
"""The CloudWatch namespace of the suspension and flag counts."""

ORG_SUSPENDED_METRIC: Final = "OrgSuspended"
"""The count emitted once per org suspended, dimensioned by `Detector`. Alarm on it."""

ORG_UNSUSPENDED_METRIC: Final = "OrgUnsuspended"
"""The count emitted once per org an operator unsuspends."""

ORG_FLAGGED_METRIC: Final = "OrgFlagged"
"""The count emitted once per flag verdict, dimensioned by `Detector`."""

ORG_SUSPENDED_ACTION: Final = "abuse.org_suspended"
"""The audit action of a suspension, by a detector or an operator."""

ORG_UNSUSPENDED_ACTION: Final = "abuse.org_unsuspended"
"""The audit action of an operator's unsuspension."""

ORG_FLAGGED_ACTION: Final = "abuse.org_flagged"
"""The audit action of a detector's flag."""

ABUSE_AUDIT_ACTIONS: Final[Mapping[str, AuditAction]] = {
    ORG_SUSPENDED_ACTION: AuditAction(label="Org suspended for abuse"),
    ORG_UNSUSPENDED_ACTION: AuditAction(label="Org unsuspended"),
    ORG_FLAGGED_ACTION: AuditAction(label="Org flagged for abuse"),
}
"""The actions `SuspensionService` records, to merge into the product's `AuditCatalogue`."""

OPERATOR_DETECTOR: Final = "operator"
"""The `Detector` dimension and audit detector of a suspension an operator made by hand."""

MAX_REASON_LENGTH: Final = 500
"""The longest reason a suspension or unsuspension accepts."""

_SUSPENDABLE: Final[frozenset[OrgStatus]] = frozenset({"pending", "active"})
_STICKY_CAUSES: Final[frozenset[SuspensionCause]] = frozenset({"abuse", "operator"})


class SuspensionConflict(TenancyError):
    """The org is in a status the requested transition cannot leave, such as `deleting`."""

    def __init__(self, org_id: OrgId, status: OrgStatus, target: OrgStatus) -> None:
        """Record the org, the status it is in, and the status that was asked for.

        Args:
            org_id: The org.
            status: Its current status.
            target: The status the caller asked for.
        """
        self.org_id = org_id
        self.status = status
        self.target = target
        super().__init__(f"Org {org_id} is {status} and cannot be moved to {target}.")


class SuspensionDirectory(Protocol):
    """The org directory reads and guarded writes a suspension needs; `DynamoOrgDirectory` satisfies it."""

    async def get_org(self, org_id: OrgId) -> Org | None:
        """The org, or `None` when absent.

        Args:
            org_id: The org.
        """
        ...

    async def set_status(
        self,
        org_id: OrgId,
        status: OrgStatus,
        *,
        expected: OrgStatus | None = None,
        cause: SuspensionCause | None = None,
    ) -> Org:
        """Move the org to `status`, only while it is still in `expected` when given.

        Moving to any status but `suspended` clears the suspension cause in the same write.

        Args:
            org_id: The org.
            status: The new status.
            expected: The status the org must still be in.
            cause: The suspension cause to record, only with `status` `suspended`.

        Raises:
            OrgNotFound: When the org is absent, deleted, or not in `expected`.
        """
        ...


@dataclass(frozen=True, slots=True)
class SuspensionChange:
    """The outcome of one suspend or unsuspend.

    Attributes:
        org: The org as it stands afterwards.
        previous_status: The status it was read in.
        changed: Whether this call moved it or re-stamped its suspension cause; `False` when
            it was already there.
        reason: The reason given.
        detector: The detector that asked, or `OPERATOR_DETECTOR`.
        audit_event: The audit event recorded, or `None` when nothing changed or the
            best-effort recorder dropped it.
    """

    org: Org
    previous_status: OrgStatus
    changed: bool
    reason: str
    detector: str
    audit_event: AuditEvent | None


@dataclass(frozen=True, slots=True)
class ScreeningResult:
    """What `SuspensionService.screen` found and did.

    Attributes:
        verdicts: Every detector's verdict, in detector order.
        suspension: The suspension the first `suspend` verdict made, or `None`.
    """

    verdicts: tuple[Verdict, ...]
    suspension: SuspensionChange | None


def _reason(value: str) -> str:
    """Normalise a reason, refusing a blank or overlong one.

    Raises:
        ValueError: When the reason is blank or longer than `MAX_REASON_LENGTH`.
    """
    reason = value.strip()
    if not reason:
        msg = "A suspension or unsuspension needs a reason."
        raise ValueError(msg)
    if len(reason) > MAX_REASON_LENGTH:
        msg = f"A reason is at most {MAX_REASON_LENGTH} characters."
        raise ValueError(msg)
    return reason


def _audited(org: Org) -> dict[str, str]:
    """The org's status, and its suspension cause when one is recorded, as an audit event shows them."""
    fields: dict[str, str] = {"status": org.status}
    if org.suspension_cause is not None:
        fields["suspension_cause"] = org.suspension_cause
    return fields


class SuspensionService:
    """Suspend and unsuspend orgs with an audit event and an alarm metric for each change."""

    def __init__(
        self,
        directory: SuspensionDirectory,
        audit: AuditRecorder,
        *,
        metrics_namespace: str = ABUSE_METRICS_NAMESPACE,
        metrics_enabled: bool | None = None,
    ) -> None:
        """Bind the service to the org directory and the audit recorder.

        Args:
            directory: The org directory, typically `DynamoOrgDirectory`.
            audit: The recorder, whose catalogue includes `ABUSE_AUDIT_ACTIONS`.
            metrics_namespace: Where the counts go.
            metrics_enabled: Whether to emit; `None` decides with `metrics_enabled_from_env()`
                at each emit.

        Raises:
            ValueError: When the recorder's catalogue lacks an `ABUSE_AUDIT_ACTIONS` action.
        """
        missing = sorted(action for action in ABUSE_AUDIT_ACTIONS if action not in audit.catalogue)
        if missing:
            msg = f"The audit catalogue lacks {', '.join(missing)}; merge in ABUSE_AUDIT_ACTIONS."
            raise ValueError(msg)
        self.directory = directory
        self.audit = audit
        self.metrics_namespace = metrics_namespace
        self.metrics_enabled = metrics_enabled

    async def screen(self, org_id: OrgId, window: SignalWindow, detectors: Sequence[Detector]) -> ScreeningResult:
        """Run `detectors` over the org's window, record every flag, and suspend on the first ask.

        Args:
            org_id: The org.
            window: Its signals.
            detectors: The detectors, run in order.

        Returns:
            The verdicts and the suspension, if one was made.

        Raises:
            InvalidOrgId: When `org_id` is not a canonical ULID.
            OrgNotFound: When a detector asks for suspension and the org is absent or deleted.
            SuspensionConflict: When a detector asks for suspension and the org is being deleted.
        """
        org_id = parse_org_id(org_id)
        verdicts = tuple([await detector.evaluate(org_id, window) for detector in detectors])
        for verdict in verdicts:
            if verdict.action == "flag":
                await self._flag(org_id, verdict)
        ask = next((verdict for verdict in verdicts if verdict.action == "suspend"), None)
        if ask is None:
            return ScreeningResult(verdicts=verdicts, suspension=None)
        change = await self.suspend(org_id, reason=ask.reason, detector=ask.detector)
        return ScreeningResult(verdicts=verdicts, suspension=change)

    async def suspend(
        self,
        org_id: OrgId,
        *,
        reason: str,
        actor: AuditActor = SYSTEM_ACTOR,
        detector: str = OPERATOR_DETECTOR,
    ) -> SuspensionChange:
        """Suspend a pending or active org, recording `abuse` or `operator` as its cause.

        An org already suspended by billing, or suspended before causes were recorded, keeps
        its status and has its cause re-stamped, so billing can no longer lift it.

        Args:
            org_id: The org.
            reason: Why, recorded in the audit event.
            actor: Who asked; the system for a detector, the operator otherwise.
            detector: The detector that asked, or `OPERATOR_DETECTOR`.

        Returns:
            The change; unchanged when the org was already suspended.

        Raises:
            ValueError: When `reason` is blank or too long.
            InvalidOrgId: When `org_id` is not a canonical ULID.
            OrgNotFound: When the org is absent or deleted.
            SuspensionConflict: When the org is being deleted.
        """
        return await self._transition(
            parse_org_id(org_id),
            target="suspended",
            allowed=_SUSPENDABLE,
            reason=_reason(reason),
            actor=actor,
            detector=detector,
            cause="operator" if detector == OPERATOR_DETECTOR else "abuse",
        )

    async def unsuspend(self, org_id: OrgId, *, reason: str, actor: AuditActor) -> SuspensionChange:
        """Return a suspended org to `active`, as an operator, clearing its suspension cause.

        This is the only path that lifts an `abuse` or `operator` suspension.

        Args:
            org_id: The org.
            reason: Why, recorded in the audit event.
            actor: The operator.

        Returns:
            The change; unchanged when the org was already active.

        Raises:
            ValueError: When `reason` is blank or too long.
            InvalidOrgId: When `org_id` is not a canonical ULID.
            OrgNotFound: When the org is absent or deleted.
            SuspensionConflict: When the org is pending or being deleted.
        """
        return await self._transition(
            parse_org_id(org_id),
            target="active",
            allowed=frozenset({"suspended"}),
            reason=_reason(reason),
            actor=actor,
            detector=OPERATOR_DETECTOR,
            cause=None,
        )

    async def _transition(
        self,
        org_id: OrgId,
        *,
        target: OrgStatus,
        allowed: frozenset[OrgStatus],
        reason: str,
        actor: AuditActor,
        detector: str,
        cause: SuspensionCause | None,
    ) -> SuspensionChange:
        """Move the org from one of `allowed` to `target`, guarded on the status read.

        A suspension whose `cause` the org does not already hold as sticky re-stamps it.

        Raises:
            OrgNotFound: When the org is absent or deleted.
            SuspensionConflict: When the org is in a status outside `allowed` and not `target`.
        """
        org = await self.directory.get_org(org_id)
        if org is None or org.status == "deleted":
            msg = f"No live org {org_id}."
            raise OrgNotFound(msg)
        restamp = target == "suspended" and org.status == target and org.suspension_cause not in _STICKY_CAUSES
        if org.status == target and not restamp:
            return SuspensionChange(
                org=org,
                previous_status=org.status,
                changed=False,
                reason=reason,
                detector=detector,
                audit_event=None,
            )
        if org.status not in allowed and not restamp:
            raise SuspensionConflict(org_id, org.status, target)
        try:
            updated = await self.directory.set_status(org_id, target, expected=org.status, cause=cause)
        except OrgNotFound:
            current = await self.directory.get_org(org_id)
            if current is None or current.status == "deleted":
                raise
            raise SuspensionConflict(org_id, current.status, target) from None
        suspending = target == "suspended"
        event = await asyncio.to_thread(
            self.audit.record,
            org_id,
            ORG_SUSPENDED_ACTION if suspending else ORG_UNSUSPENDED_ACTION,
            actor=actor,
            target=AuditTarget(type="org", id=org_id, label=org.slug),
            payload={"reason": reason, "detector": detector, **({"cause": cause} if cause is not None else {})},
            before=_audited(org),
            after=_audited(updated),
        )
        self._emit(ORG_SUSPENDED_METRIC if suspending else ORG_UNSUSPENDED_METRIC, org_id, detector, reason)
        return SuspensionChange(
            org=updated,
            previous_status=org.status,
            changed=True,
            reason=reason,
            detector=detector,
            audit_event=event,
        )

    async def _flag(self, org_id: OrgId, verdict: Verdict) -> None:
        """Record and count one flag verdict."""
        await asyncio.to_thread(
            self.audit.record,
            org_id,
            ORG_FLAGGED_ACTION,
            actor=SYSTEM_ACTOR,
            target=AuditTarget(type="org", id=org_id),
            payload={"reason": verdict.reason, "detector": verdict.detector},
        )
        self._emit(ORG_FLAGGED_METRIC, org_id, verdict.detector, verdict.reason)

    def _emit(self, metric: str, org_id: OrgId, detector: str, reason: str) -> None:
        """Emit one count, dimensioned by the bounded detector name, with the org in properties."""
        enabled = self.metrics_enabled if self.metrics_enabled is not None else metrics_enabled_from_env()
        emit(
            namespace=self.metrics_namespace,
            metrics={metric: 1},
            dimensions={"Detector": detector},
            properties={"org_id": org_id, "reason": reason},
            enabled=enabled,
        )
