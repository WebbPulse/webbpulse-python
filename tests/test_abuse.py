"""Tests for `webbpulse.abuse`: the detectors and `SuspensionService`, over moto."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from webbpulse.abuse import (
    ABUSE_AUDIT_ACTIONS,
    ABUSE_METRICS_NAMESPACE,
    IP_ATTRIBUTE,
    OPERATOR_DETECTOR,
    ORG_FLAGGED_ACTION,
    ORG_FLAGGED_METRIC,
    ORG_SUSPENDED_ACTION,
    ORG_SUSPENDED_METRIC,
    ORG_UNSUSPENDED_ACTION,
    ORG_UNSUSPENDED_METRIC,
    SIGNUP_SIGNAL,
    SIGNUP_VELOCITY_NAMESPACE,
    SOURCE_ATTRIBUTE,
    WEBHOOK_SIGNAL,
    Detector,
    Signal,
    SignalWindow,
    SignupVelocityDetector,
    SuspensionConflict,
    SuspensionService,
    Verdict,
    WebhookFloodDetector,
)
from webbpulse.audit import AuditActor, AuditCatalogue, AuditRecorder, InMemoryAuditLogStore
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.ratelimit import RateLimitDecision, RateLimiter
from webbpulse.tenancy.core import InvalidOrgId, Org, OrgId, OrgNotFound, OrgStatus, SuspensionCause, new_org_id
from webbpulse.tenancy.store import DynamoOrgDirectory, directory_table_spec, org_scoped_table_spec

if TYPE_CHECKING:
    from collections.abc import Coroutine

NOW = datetime(2026, 12, 9, 12, tzinfo=UTC)
MEMBERS_TABLE = "org-members"
OPERATOR = AuditActor(id="operator-1", kind="user", source="admin")


def run[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run one coroutine to completion."""
    return asyncio.run(coroutine)


def window(*signals: Signal) -> SignalWindow:
    """A one-hour window ending just after `NOW`, holding `signals`."""
    return SignalWindow(start=NOW - timedelta(hours=1), end=NOW + timedelta(seconds=1), signals=signals)


def signup(ip: str = "198.51.100.7", **attributes: str) -> Signal:
    """A sign-up signal at `NOW` from `ip`."""
    return Signal(kind=SIGNUP_SIGNAL, occurred_at=NOW, attributes={IP_ATTRIBUTE: ip, **attributes})


def webhooks(count: int, source: str = "repo-1") -> tuple[Signal, ...]:
    """`count` webhook deliveries from `source`, a second apart, ending at `NOW`."""
    return tuple(
        Signal(kind=WEBHOOK_SIGNAL, occurred_at=NOW - timedelta(seconds=i), attributes={SOURCE_ATTRIBUTE: source})
        for i in range(count)
    )


def metric_documents(out: str) -> list[dict[str, Any]]:
    """The EMF documents written to stdout."""
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


@dataclass
class Harness:
    """The directory, audit store and service a test drives."""

    directory: DynamoOrgDirectory
    audit: InMemoryAuditLogStore
    service: SuspensionService

    def org(self, slug: str, status: OrgStatus = "active") -> Org:
        """Create an org and move it to `status`."""
        org = run(self.directory.create_org(slug=slug, name=slug.title(), owner_user_id="owner-1"))
        if status == "pending":
            return org
        return run(self.directory.set_status(org.org_id, status))

    def status(self, org_id: OrgId) -> OrgStatus | None:
        """The org's stored status, or `None` when absent."""
        org = run(self.directory.get_org(org_id))
        return org.status if org is not None else None


@pytest.fixture
def harness(dynamodb_resource: Any) -> Harness:
    """A service over a moto-backed `DynamoOrgDirectory` and an in-memory audit store."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )
    directory = DynamoOrgDirectory(
        Repository(directory_table_spec().logical_name, prefix=""), Repository(MEMBERS_TABLE, prefix="")
    )
    store = InMemoryAuditLogStore()
    recorder = AuditRecorder(store, AuditCatalogue(ABUSE_AUDIT_ACTIONS), best_effort=False)
    return Harness(
        directory=directory, audit=store, service=SuspensionService(directory, recorder, metrics_enabled=True)
    )


@pytest.fixture
def limiter(rate_limit_table: Any) -> RateLimiter:
    """A sign-up velocity limiter on the moto-backed `rate-limits` table."""
    assert rate_limit_table is not None
    return RateLimiter(namespace=SIGNUP_VELOCITY_NAMESPACE, prefix="", region_name="us-west-2", metrics_enabled=False)


class FakeCounter:
    """A counter answering a fixed decision and remembering the identities it counted."""

    def __init__(self, decision: RateLimitDecision) -> None:
        """Answer `decision` to every check."""
        self.decision = decision
        self.identities: list[str] = []

    def check(self, identity: str, *, limit: int, window_seconds: int, now: float | None = None) -> RateLimitDecision:
        """Remember `identity` and answer the fixed decision."""
        self.identities.append(identity)
        return self.decision


class StaticDetector:
    """A detector that answers one fixed verdict."""

    def __init__(self, verdict: Verdict) -> None:
        """Answer `verdict` to every window."""
        self.verdict = verdict

    @property
    def name(self) -> str:
        """The verdict's detector name."""
        return self.verdict.detector

    async def evaluate(self, org_id: OrgId, window: SignalWindow) -> Verdict:
        """Answer the fixed verdict."""
        return self.verdict


def test_a_seeded_signup_burst_suspends_the_org_and_emits_the_alarm_metric(
    harness: Harness, limiter: RateLimiter, capsys: pytest.CaptureFixture[str]
) -> None:
    """The third sign-up from one IP over a limit of two suspends that org, audits it and emits `OrgSuspended`."""
    detector = SignupVelocityDetector(limiter, key="ip", limit=2, window_seconds=3600)
    orgs = [harness.org(f"org-{i}") for i in range(3)]
    results = [run(harness.service.screen(org.org_id, window(signup()), [detector])) for org in orgs]

    assert [r.suspension for r in results[:2]] == [None, None]
    assert [harness.status(org.org_id) for org in orgs] == ["active", "active", "suspended"]
    change = results[2].suspension
    assert change is not None
    assert change.changed
    assert change.detector == "signup_velocity_ip"
    assert "198.51.100.7" not in change.reason

    [event] = harness.audit.events
    assert event.action == ORG_SUSPENDED_ACTION
    assert event.tenant_id == orgs[2].org_id
    assert event.payload == {"reason": change.reason, "detector": "signup_velocity_ip", "cause": "abuse"}
    assert event.before == {"status": "active"}
    assert event.after == {"status": "suspended", "suspension_cause": "abuse"}

    [document] = metric_documents(capsys.readouterr().out)
    assert document[ORG_SUSPENDED_METRIC] == 1
    assert document["Detector"] == "signup_velocity_ip"
    assert document["org_id"] == orgs[2].org_id
    directive = document["_aws"]["CloudWatchMetrics"][0]
    assert directive["Namespace"] == ABUSE_METRICS_NAMESPACE
    assert directive["Dimensions"] == [["Detector"]]


def test_card_velocity_counts_by_fingerprint_and_skips_signups_without_one() -> None:
    """The card detector keys on the fingerprint and ignores a sign-up that carries none."""
    counter = FakeCounter(RateLimitDecision(allowed=False, limit=1, remaining=0, reset_after=1, window_seconds=60))
    detector = SignupVelocityDetector(counter, key="card_fingerprint", limit=1, window_seconds=60)
    org_id = new_org_id()

    assert run(detector.evaluate(org_id, window(signup()))).action == "allow"
    assert counter.identities == []
    verdict = run(detector.evaluate(org_id, window(signup(card_fingerprint="fp_123"))))
    assert verdict == Verdict(
        detector="signup_velocity_card_fingerprint",
        action="suspend",
        reason="More than 1 sign-ups from one card within 60s.",
    )
    assert counter.identities == ["card_fingerprint:fp_123"]


def test_signup_velocity_allows_when_the_counter_fails_open() -> None:
    """An unreachable counter never suspends anyone."""
    decision = RateLimitDecision(
        allowed=False, limit=1, remaining=0, reset_after=1, window_seconds=60, failed_open=True
    )
    detector = SignupVelocityDetector(FakeCounter(decision), key="ip", limit=1, window_seconds=60)
    assert run(detector.evaluate(new_org_id(), window(signup()))).action == "allow"


def test_signup_velocity_allows_when_a_closed_limiter_cannot_count(
    limiter: RateLimiter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default `RateLimiter` refuses on an outage, and that refusal never suspends an org."""

    def explode(*args: Any, **kwargs: Any) -> Any:
        """Raise in place of the DynamoDB update."""
        msg = "table gone"
        raise RuntimeError(msg)

    monkeypatch.setattr(limiter, "update", explode)
    detector = SignupVelocityDetector(limiter, key="ip", limit=1, window_seconds=60)

    assert run(detector.evaluate(new_org_id(), window(signup()))).action == "allow"


def test_signup_velocity_refuses_a_bad_threshold_or_an_allow_action() -> None:
    """A limit or window below one, or a trip that allows, is a programming error."""
    counter = FakeCounter(RateLimitDecision(allowed=True, limit=1, remaining=1, reset_after=1, window_seconds=60))
    with pytest.raises(ValueError):
        SignupVelocityDetector(counter, key="ip", limit=0, window_seconds=60)
    with pytest.raises(ValueError):
        SignupVelocityDetector(counter, key="ip", limit=1, window_seconds=60, action="allow")


def test_webhook_flood_trips_on_one_busy_source_only() -> None:
    """Deliveries are counted per source, so many quiet sources do not trip it."""
    detector = WebhookFloodDetector(limit=3)
    org_id = new_org_id()
    spread = window(*webhooks(3, "a"), *webhooks(3, "b"))
    assert run(detector.evaluate(org_id, spread)) == Verdict.allow("webhook_flood")

    verdict = run(detector.evaluate(org_id, window(*webhooks(4, "a"))))
    assert verdict.action == "suspend"
    assert verdict.reason == "4 webhook deliveries from one source within 3601s, over the limit of 3."


def test_a_flag_verdict_audits_and_counts_without_suspending(
    harness: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    """A `flag` verdict records `abuse.org_flagged` and emits `OrgFlagged`, and the org stays active."""
    org = harness.org("alpha")
    detector = WebhookFloodDetector(limit=1, action="flag")
    result = run(harness.service.screen(org.org_id, window(*webhooks(2)), [detector]))

    assert result.suspension is None
    assert harness.status(org.org_id) == "active"
    assert [event.action for event in harness.audit.events] == [ORG_FLAGGED_ACTION]
    [document] = metric_documents(capsys.readouterr().out)
    assert document[ORG_FLAGGED_METRIC] == 1
    assert document["Detector"] == "webhook_flood"


def test_screen_suspends_on_the_first_suspend_verdict_and_keeps_every_verdict(harness: Harness) -> None:
    """Every detector runs; the first one asking for suspension supplies the reason."""
    org = harness.org("alpha")
    detectors: list[Detector] = [
        StaticDetector(Verdict.allow("quiet")),
        StaticDetector(Verdict(detector="runner_egress", action="suspend", reason="Egress to a mining pool.")),
        StaticDetector(Verdict(detector="tracker_writes", action="suspend", reason="Repeated tracker writes.")),
    ]
    result = run(harness.service.screen(org.org_id, window(), detectors))

    assert [v.detector for v in result.verdicts] == ["quiet", "runner_egress", "tracker_writes"]
    assert result.suspension is not None
    assert result.suspension.detector == "runner_egress"
    assert result.suspension.reason == "Egress to a mining pool."


def test_operator_suspend_and_unsuspend_are_audited_under_the_operator(
    harness: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    """An operator's suspend and unsuspend each record the operator and emit their own count."""
    org = harness.org("alpha")
    suspended = run(harness.service.suspend(org.org_id, reason="  Chargeback fraud.  ", actor=OPERATOR))
    restored = run(harness.service.unsuspend(org.org_id, reason="Cleared on review.", actor=OPERATOR))

    assert suspended.org.status == "suspended"
    assert suspended.reason == "Chargeback fraud."
    assert suspended.detector == OPERATOR_DETECTOR
    assert restored.org.status == "active"
    assert restored.previous_status == "suspended"
    assert [(e.action, e.actor) for e in harness.audit.events] == [
        (ORG_SUSPENDED_ACTION, OPERATOR),
        (ORG_UNSUSPENDED_ACTION, OPERATOR),
    ]
    documents = metric_documents(capsys.readouterr().out)
    assert [ORG_SUSPENDED_METRIC in d for d in documents] == [True, False]
    assert documents[1][ORG_UNSUSPENDED_METRIC] == 1


def test_a_repeat_changes_nothing_and_records_nothing(harness: Harness, capsys: pytest.CaptureFixture[str]) -> None:
    """Suspending a suspended org, or unsuspending an active one, is a quiet no-op."""
    org = harness.org("alpha")
    assert not run(harness.service.unsuspend(org.org_id, reason="Already fine.", actor=OPERATOR)).changed
    run(harness.service.suspend(org.org_id, reason="Fraud."))
    capsys.readouterr()
    again = run(harness.service.suspend(org.org_id, reason="Fraud again."))

    assert not again.changed
    assert again.audit_event is None
    assert len(harness.audit.events) == 1
    assert metric_documents(capsys.readouterr().out) == []


def test_a_suspension_records_its_cause_and_an_unsuspend_clears_it(harness: Harness) -> None:
    """A detector records `abuse`, an operator `operator`, and unsuspend clears the cause it lifts."""
    detected, handled = harness.org("alpha"), harness.org("bravo")
    by_detector = run(harness.service.suspend(detected.org_id, reason="Burst.", detector="signup_velocity"))
    by_operator = run(harness.service.suspend(handled.org_id, reason="Fraud.", actor=OPERATOR))
    assert by_detector.org.suspension_cause == "abuse"
    assert by_operator.org.suspension_cause == "operator"
    assert harness.audit.events[0].after == {"status": "suspended", "suspension_cause": "abuse"}

    restored = run(harness.service.unsuspend(detected.org_id, reason="Cleared.", actor=OPERATOR))
    assert (restored.org.status, restored.org.suspension_cause) == ("active", None)
    stored = run(harness.directory.get_org(detected.org_id))
    assert stored is not None
    assert stored.suspension_cause is None


@pytest.mark.parametrize("cause", ["billing", None])
def test_suspending_an_org_billing_or_legacy_suspended_restamps_its_cause(
    harness: Harness, cause: SuspensionCause | None
) -> None:
    """An org suspended by billing, or with no cause recorded, takes the abuse cause and records the change."""
    org = harness.org("alpha", status="active")
    run(harness.directory.set_status(org.org_id, "suspended", cause=cause))
    change = run(harness.service.suspend(org.org_id, reason="Fraud.", detector="card_velocity"))
    assert change.changed
    assert (change.previous_status, change.org.status, change.org.suspension_cause) == (
        "suspended",
        "suspended",
        "abuse",
    )
    assert [e.action for e in harness.audit.events] == [ORG_SUSPENDED_ACTION]
    again = run(harness.service.suspend(org.org_id, reason="Fraud again.", actor=OPERATOR))
    assert not again.changed
    assert again.org.suspension_cause == "abuse"


def test_a_pending_org_can_be_suspended_but_not_unsuspended(harness: Harness) -> None:
    """A pending org is suspendable; an unsuspend of one is a conflict, not a silent activation."""
    pending = harness.org("pending-org", status="pending")
    with pytest.raises(SuspensionConflict):
        run(harness.service.unsuspend(pending.org_id, reason="No.", actor=OPERATOR))
    assert run(harness.service.suspend(pending.org_id, reason="Fraud.")).previous_status == "pending"


def test_an_org_being_deleted_or_gone_is_never_moved(harness: Harness) -> None:
    """A deleting org is a conflict; a deleted, absent or malformed one is not found."""
    deleting = harness.org("deleting-org", status="deleting")
    with pytest.raises(SuspensionConflict) as caught:
        run(harness.service.suspend(deleting.org_id, reason="Fraud."))
    assert caught.value.status == "deleting"
    assert harness.status(deleting.org_id) == "deleting"

    deleted = harness.org("deleted-org", status="deleted")
    with pytest.raises(OrgNotFound):
        run(harness.service.suspend(deleted.org_id, reason="Fraud."))
    with pytest.raises(OrgNotFound):
        run(harness.service.suspend(new_org_id(), reason="Fraud."))
    with pytest.raises(InvalidOrgId):
        run(harness.service.suspend(OrgId("not-an-org"), reason="Fraud."))
    assert harness.audit.events == []


def test_a_concurrent_status_change_is_not_overwritten(harness: Harness) -> None:
    """When the org leaves the status it was read in before the write, the suspension conflicts."""
    org = harness.org("alpha")
    directory = harness.directory

    class Racing:
        """A directory whose read is followed by a concurrent move to `deleting`."""

        async def get_org(self, org_id: OrgId) -> Org | None:
            """Read the org, then let a deletion start."""
            current = await directory.get_org(org_id)
            if current is not None and current.status == "active":
                await directory.set_status(org_id, "deleting")
            return current

        async def set_status(
            self,
            org_id: OrgId,
            status: OrgStatus,
            *,
            expected: OrgStatus | None = None,
            cause: SuspensionCause | None = None,
        ) -> Org:
            """Write through to the real directory."""
            return await directory.set_status(org_id, status, expected=expected, cause=cause)

    service = SuspensionService(Racing(), harness.service.audit, metrics_enabled=False)
    with pytest.raises(SuspensionConflict):
        run(service.suspend(org.org_id, reason="Fraud."))
    assert harness.status(org.org_id) == "deleting"


def test_reasons_are_required_and_bounded(harness: Harness) -> None:
    """A blank or overlong reason is refused before anything is written."""
    org = harness.org("alpha")
    with pytest.raises(ValueError):
        run(harness.service.suspend(org.org_id, reason="   "))
    with pytest.raises(ValueError):
        run(harness.service.suspend(org.org_id, reason="x" * 501))
    assert harness.status(org.org_id) == "active"


def test_the_service_refuses_a_catalogue_without_the_abuse_actions() -> None:
    """A recorder that could not record a suspension fails at construction, not mid-incident."""
    recorder = AuditRecorder(InMemoryAuditLogStore(), AuditCatalogue({"other.action": "Other"}))

    class NoDirectory:
        """A directory the constructor never reaches."""

        async def get_org(self, org_id: OrgId) -> Org | None:
            """Never called."""
            raise AssertionError

        async def set_status(
            self,
            org_id: OrgId,
            status: OrgStatus,
            *,
            expected: OrgStatus | None = None,
            cause: SuspensionCause | None = None,
        ) -> Org:
            """Never called."""
            raise AssertionError

    with pytest.raises(ValueError, match="ABUSE_AUDIT_ACTIONS"):
        SuspensionService(NoDirectory(), recorder)


def test_signals_windows_and_verdicts_validate_their_shape() -> None:
    """Naive times, inverted windows, stray signals and reasonless trips are refused."""
    with pytest.raises(ValueError):
        Signal(kind="signup", occurred_at=datetime(2026, 12, 9))
    with pytest.raises(ValueError):
        SignalWindow(start=NOW, end=NOW)
    with pytest.raises(ValueError):
        SignalWindow(
            start=NOW,
            end=NOW + timedelta(minutes=1),
            signals=(Signal(kind="x", occurred_at=NOW - timedelta(seconds=1)),),
        )
    with pytest.raises(ValueError):
        Verdict(detector="d", action="suspend")
    assert window(signup(), *webhooks(2)).of_kind(WEBHOOK_SIGNAL) == webhooks(2)
