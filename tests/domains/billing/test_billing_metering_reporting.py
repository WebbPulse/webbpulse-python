"""Tests for the Stripe usage reporters and reconciliation in `webbpulse.billing.metering`."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from webbpulse.billing.core import BillingState
from webbpulse.billing.metering import (
    Drift,
    DynamoUsageCounter,
    Meter,
    MeteringRuntime,
    UsageBatch,
    UsageReportIncomplete,
    reconcile_usage_handler,
    report_gauges_handler,
    report_usage_handler,
)
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.tenancy.core import OrgId
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    directory_table_spec,
    org_scoped_table_spec,
)

if TYPE_CHECKING:
    from collections.abc import Coroutine

USAGE_TABLE = "org-usage"
MEMBERS_TABLE = "org-members"
NOW = datetime(2026, 12, 9, 14, 15, tzinfo=UTC)
HOUR = datetime(2026, 12, 9, 13, tzinfo=UTC)
RUNS = Meter(name="tf.runs", stripe_event_name="tf_runs", aggregation="sum", ledgered=True)
MINUTES = Meter(name="tf.run_minutes", stripe_event_name="tf_run_minutes", aggregation="sum")
WORKSPACES = Meter(name="tf.workspaces", stripe_event_name="tf_workspaces", aggregation="last")
UNBILLED = Meter(name="tf.api_calls", stripe_event_name="tf_api_calls", aggregation="sum", billed=False)
UNBILLED_GAUGE = Meter(name="tf.agents", stripe_event_name="tf_agents", aggregation="last", billed=False)
METERS = (RUNS, MINUTES, WORKSPACES, UNBILLED, UNBILLED_GAUGE)


def run[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run one coroutine to completion."""
    return asyncio.run(coroutine)


@dataclass
class Clock:
    """A settable UTC clock."""

    now: datetime = NOW

    def __call__(self) -> datetime:
        """The current fake time."""
        return self.now


@dataclass(frozen=True)
class SentEvent:
    """One meter event the fake gateway received."""

    event_name: str
    customer_id: str
    value: int
    identifier: str
    timestamp: datetime


@dataclass
class FakeMeterGateway:
    """A Stripe meter gateway double: deduplicates identifiers and fails chosen customers."""

    sent: list[SentEvent] = field(default_factory=list)
    failing_customers: set[str] = field(default_factory=set)
    extra: dict[str, int] = field(default_factory=dict)
    summary_calls: list[str] = field(default_factory=list)

    def send_meter_event(
        self, *, event_name: str, customer_id: str, value: int, identifier: str, timestamp: datetime
    ) -> None:
        """Record an event unless the customer is failing."""
        if customer_id in self.failing_customers:
            msg = "Stripe is unavailable"
            raise RuntimeError(msg)
        if any(event.identifier == identifier for event in self.sent):
            return
        self.sent.append(SentEvent(event_name, customer_id, value, identifier, timestamp))

    def meter_event_total(self, *, event_name: str, customer_id: str, start: datetime, end: datetime) -> int:
        """Sum what was sent in the range, plus any injected drift."""
        self.summary_calls.append(customer_id)
        total = sum(
            event.value
            for event in self.sent
            if event.event_name == event_name and event.customer_id == customer_id and start <= event.timestamp < end
        )
        return total + self.extra.get(customer_id, 0)


@dataclass
class World:
    """The directory, the counter, the fake gateway and the runtime that binds them."""

    directory: DynamoOrgDirectory
    counter: DynamoUsageCounter
    gateway: FakeMeterGateway
    clock: Clock
    drifts: list[Drift]
    runtime: MeteringRuntime


@pytest.fixture
def world(dynamodb_resource: Any) -> World:
    """Every table inside the moto mock, with a fake Stripe gateway."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE), org_scoped_table_spec(USAGE_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )
    directory = DynamoOrgDirectory(Repository(DIRECTORY_TABLE_NAME, prefix=""), Repository(MEMBERS_TABLE, prefix=""))
    clock = Clock()
    counter = DynamoUsageCounter(Repository(USAGE_TABLE, prefix=""), METERS, clock=clock)
    gateway = FakeMeterGateway()
    drifts: list[Drift] = []
    runtime = MeteringRuntime(
        counter=counter,
        directory=directory,
        gateway=gateway,
        meters=METERS,
        clock=clock,
        alarm=drifts.append,
        metrics_enabled=False,
    )
    return World(directory, counter, gateway, clock, drifts, runtime)


def make_org(world: World, slug: str, *, metered: bool = True, customer: str | None = None) -> OrgId:
    """Create an org, give it a Stripe customer and add it to the metered list."""
    org = run(world.directory.create_org(slug=slug, name=slug.title(), owner_user_id="owner-1"))
    state = BillingState(org_id=org.org_id, stripe_customer_id=customer or f"cus_{slug}", metered=metered)
    run(world.directory.put_billing(org.org_id, state.to_item(), event_created=NOW))
    if metered:
        run(world.directory.set_metered(org.org_id, metered=True))
    return org.org_id


def count(world: World, org_id: OrgId, meter: Meter, value: int, window: datetime = HOUR, batch: str = "b") -> None:
    """Count usage in one hour."""
    run(
        world.counter.add(
            UsageBatch(org_id=org_id, meter=meter.name, batch_id=batch, value=value, event_count=1, window_start=window)
        )
    )


def test_reporter_sends_closed_hours_of_billed_sum_meters_for_metered_orgs(world: World) -> None:
    """Only metered orgs with non-zero billed sum counters are sent, one identifier per window."""
    paying = make_org(world, "paying")
    free = make_org(world, "free", metered=False)
    make_org(world, "idle")
    count(world, paying, RUNS, 3)
    count(world, paying, MINUTES, 0)
    count(world, paying, UNBILLED, 9)
    count(world, free, RUNS, 5)
    count(world, paying, RUNS, 7, window=datetime(2026, 12, 9, 14, tzinfo=UTC))
    summary = run(report_usage_handler({}, None, runtime=world.runtime))
    assert world.gateway.sent == [
        SentEvent("tf_runs", "cus_paying", 3, f"{paying}:tf.runs:2026-12-09T13:00:00Z", HOUR),
    ]
    assert summary.sent == 1
    assert summary.windows == ["2026-12-09T11:00:00Z", "2026-12-09T12:00:00Z", "2026-12-09T13:00:00Z"]
    assert summary.zero == 11


def test_reporting_is_idempotent_after_a_partial_failure(world: World) -> None:
    """A failed send leaves progress for the others, and the rerun sends only what is missing."""
    good = make_org(world, "good")
    bad = make_org(world, "bad")
    count(world, good, RUNS, 2)
    count(world, bad, RUNS, 4)
    world.gateway.failing_customers.add("cus_bad")
    with pytest.raises(UsageReportIncomplete) as incomplete:
        run(report_usage_handler({"window_start": "2026-12-09T13:00:00Z"}, None, runtime=world.runtime))
    assert incomplete.value.summary.failed == [f"{bad}:tf.runs:2026-12-09T13:00:00Z"]
    assert [event.customer_id for event in world.gateway.sent] == ["cus_good"]
    world.gateway.failing_customers.clear()
    summary = run(report_usage_handler({"window_start": "2026-12-09T13:00:00Z"}, None, runtime=world.runtime))
    assert summary.sent == 1
    assert summary.already_reported == 1
    assert sorted(event.customer_id for event in world.gateway.sent) == ["cus_bad", "cus_good"]
    progress = run(world.directory.get_usage_report(RUNS.name, HOUR))
    assert progress is not None
    assert progress["reported"] == {good: 2, bad: 4}
    again = run(report_usage_handler({}, None, runtime=world.runtime))
    assert again.sent == 0
    assert len(world.gateway.sent) == 2


def test_reporter_refuses_open_and_stale_windows(world: World) -> None:
    """The open hour and anything past the 20-hour identifier window are never sent."""
    with pytest.raises(ValueError):
        run(report_usage_handler({"window_start": "2026-12-09T14:00:00Z"}, None, runtime=world.runtime))
    with pytest.raises(ValueError):
        run(report_usage_handler({"window_start": "2026-12-08T17:00:00Z"}, None, runtime=world.runtime))
    assert world.gateway.sent == []


def test_orgs_without_a_customer_are_skipped(world: World) -> None:
    """A metered org whose billing has no Stripe customer is counted but not sent."""
    org = run(world.directory.create_org(slug="nocus", name="No Customer", owner_user_id="owner-1"))
    run(world.directory.set_metered(org.org_id, metered=True))
    count(world, org.org_id, RUNS, 1)
    summary = run(report_usage_handler({"window_start": "2026-12-09T13:00:00Z"}, None, runtime=world.runtime))
    assert summary.no_customer == 1
    assert world.gateway.sent == []


def test_gauges_are_reported_daily_for_billed_gauges_only(world: World) -> None:
    """One event per org per day; a rerun the same day sends nothing; unbilled gauges are never sent."""
    org_id = make_org(world, "gauged")
    unset = make_org(world, "unset")
    run(world.counter.set_gauge(org_id, WORKSPACES.name, 0))
    run(world.counter.set_gauge(org_id, UNBILLED_GAUGE.name, 5))
    count(world, org_id, RUNS, 3)
    summary = run(report_gauges_handler({}, None, runtime=world.runtime))
    midnight = datetime(2026, 12, 9, tzinfo=UTC)
    assert world.gateway.sent == [
        SentEvent("tf_workspaces", "cus_gauged", 0, f"{org_id}:tf.workspaces:2026-12-09", midnight)
    ]
    assert summary.zero == 1
    run(world.counter.set_gauge(org_id, WORKSPACES.name, 4))
    world.clock.now = NOW + timedelta(hours=5)
    run(report_gauges_handler({}, None, runtime=world.runtime))
    assert len(world.gateway.sent) == 1
    world.clock.now = NOW + timedelta(days=1)
    run(report_gauges_handler({}, None, runtime=world.runtime))
    assert world.gateway.sent[-1] == SentEvent(
        "tf_workspaces", "cus_gauged", 4, f"{org_id}:tf.workspaces:2026-12-10", midnight + timedelta(days=1)
    )
    assert unset not in {event.customer_id for event in world.gateway.sent}
    assert {event.event_name for event in world.gateway.sent} == {"tf_workspaces"}


def test_reconciliation_checks_only_orgs_with_deltas_and_alarms_on_drift(world: World) -> None:
    """Orgs the reporter sent nothing for are never summarised; a mismatch raises the alarm."""
    steady = make_org(world, "steady")
    drifting = make_org(world, "drifting")
    make_org(world, "quiet")
    world.clock.now = datetime(2026, 12, 9, 6, 15, tzinfo=UTC)
    for org_id in (steady, drifting):
        count(world, org_id, RUNS, 5, window=datetime(2026, 12, 9, 5, tzinfo=UTC))
    run(report_usage_handler({}, None, runtime=world.runtime))
    world.gateway.extra["cus_drifting"] = 2
    world.clock.now = datetime(2026, 12, 10, 2, tzinfo=UTC)
    summary = run(reconcile_usage_handler({}, None, runtime=world.runtime))
    assert summary.day == "2026-12-09"
    assert summary.checked == 2
    assert sorted(world.gateway.summary_calls) == ["cus_drifting", "cus_steady"]
    expected = Drift(org_id=drifting, meter=RUNS.name, day="2026-12-09", counted=5, reported=5, stripe=7)
    assert summary.drifts == [expected]
    assert world.drifts == [expected]


def test_reconciliation_flags_usage_counted_after_it_was_reported(world: World) -> None:
    """A late batch that landed after the hour was sent shows up as drift."""
    org_id = make_org(world, "late")
    world.clock.now = datetime(2026, 12, 9, 6, 15, tzinfo=UTC)
    window = datetime(2026, 12, 9, 5, tzinfo=UTC)
    count(world, org_id, MINUTES, 10, window=window)
    run(report_usage_handler({}, None, runtime=world.runtime))
    count(world, org_id, MINUTES, 1, window=window, batch="late")
    summary = run(reconcile_usage_handler({"day": "2026-12-09"}, None, runtime=world.runtime))
    assert [(drift.counted, drift.reported, drift.stripe) for drift in summary.drifts] == [(11, 10, 10)]
