"""Tests for scoped counters, quota periods, the 429 refusal and report divisors in `webbpulse.billing.metering`."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from boto3.dynamodb.conditions import Key

from webbpulse.billing.core import BillingState, Entitlements, Limit, Plan
from webbpulse.billing.metering import (
    METERING_EXCEPTION_MAP,
    DynamoUsageCounter,
    Meter,
    MeteringError,
    MeteringRuntime,
    QuotaExceeded,
    QuotaWindowExceeded,
    UsageAggregator,
    UsageBatch,
    quota_period_bounds,
    quota_status,
    reconcile_usage_handler,
    report_usage_handler,
    require_quota,
)
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.tenancy.core import Org, OrgContext, OrgId, new_org_id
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
NOW = datetime(2026, 12, 9, 13, 20, tzinfo=UTC)
MEGABYTE = 1_000_000
BYTES = Meter(name="obs.ingest_bytes", stripe_event_name="obs_ingest_mb", aggregation="sum", report_divisor=MEGABYTE)
CALLS = Meter(name="obs.queries", stripe_event_name="obs_queries", aggregation="sum")
SEATS = Meter(name="obs.seats", stripe_event_name="obs_seats", aggregation="last")
METERS = (BYTES, CALLS, SEATS)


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


@dataclass
class FakeMeterGateway:
    """A Stripe meter gateway double that records events and sums them for reconciliation."""

    sent: list[tuple[str, int, str]] = field(default_factory=list)
    events: list[tuple[str, datetime, int]] = field(default_factory=list)

    def send_meter_event(
        self, *, event_name: str, customer_id: str, value: int, identifier: str, timestamp: datetime
    ) -> None:
        """Record one event as (window, value, event name), ignoring a duplicate identifier."""
        del customer_id
        self.sent.append((timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"), value, event_name))
        self.events.append((event_name, timestamp, value))

    def meter_event_total(self, *, event_name: str, customer_id: str, start: datetime, end: datetime) -> int:
        """Sum the values of one event name sent in the range."""
        del customer_id
        return sum(value for name, at, value in self.events if name == event_name and start <= at < end)


@dataclass
class World:
    """The counter, the directory, the gateway and the runtime that binds them."""

    counter: DynamoUsageCounter
    repo: Repository
    directory: DynamoOrgDirectory
    gateway: FakeMeterGateway
    clock: Clock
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
    repo = Repository(USAGE_TABLE, prefix="")
    counter = DynamoUsageCounter(repo, METERS, clock=clock)
    gateway = FakeMeterGateway()
    runtime = MeteringRuntime(
        counter=counter, directory=directory, gateway=gateway, meters=METERS, clock=clock, metrics_enabled=False
    )
    return World(counter, repo, directory, gateway, clock, runtime)


def ctx_for(org_id: OrgId) -> OrgContext:
    """The context of a request in `org_id`."""
    org = Org(org_id=org_id, slug="acme", name="Acme", status="active", created_at=NOW)
    return OrgContext(org=org, user_id="owner-1", role="owner")


def count(
    world: World,
    org_id: OrgId,
    value: int,
    window: datetime,
    *,
    meter: Meter = BYTES,
    scope: str | None = None,
    batch: str = "b",
) -> bool:
    """Count usage in one hour, for the org or one scope."""
    return run(
        world.counter.add(
            UsageBatch(
                org_id=org_id,
                meter=meter.name,
                batch_id=batch,
                value=value,
                event_count=1,
                window_start=window,
                scope=scope,
            )
        )
    )


def entitlements(*limits: Limit) -> Entitlements:
    """Entitlements on a plan with `limits`, each allowing its `included` amount."""
    plan = Plan(lookup_key="obs_team_monthly", product="obs", limits=limits)
    return Entitlements(
        state="entitled",
        plan=plan,
        features=frozenset(),
        limits={limit.meter: limit.included for limit in limits},
        is_free=False,
    )


def test_period_bounds_cover_hour_day_and_month_with_the_year_turn() -> None:
    """Each period starts at its UTC boundary and ends, exclusively, at the next one."""
    assert quota_period_bounds("hour", NOW) == (
        datetime(2026, 12, 9, 13, tzinfo=UTC),
        datetime(2026, 12, 9, 14, tzinfo=UTC),
    )
    assert quota_period_bounds("day", NOW) == (datetime(2026, 12, 9, tzinfo=UTC), datetime(2026, 12, 10, tzinfo=UTC))
    assert quota_period_bounds("month", NOW) == (datetime(2026, 12, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
    assert quota_period_bounds("month", datetime(2026, 2, 28, 23, tzinfo=UTC))[1] == datetime(2026, 3, 1, tzinfo=UTC)
    with pytest.raises(ValueError):
        quota_period_bounds("day", datetime(2026, 12, 9))


def test_a_report_divisor_needs_a_sum_meter_and_a_positive_value() -> None:
    """Gauges cannot divide, a divisor is at least 1, and the default is 1."""
    assert CALLS.report_divisor == 1
    with pytest.raises(ValueError):
        Meter(name="obs.seats", stripe_event_name="x", aggregation="last", report_divisor=10)
    with pytest.raises(ValueError):
        Meter(name="obs.bytes", stripe_event_name="x", aggregation="sum", report_divisor=0)


def test_scopes_are_validated() -> None:
    """A scope is a short key-safe token; `#` and empty strings are refused."""
    org_id = new_org_id()
    for bad in ("", "a#b", "x" * 129, "has space"):
        with pytest.raises(ValueError):
            UsageBatch(org_id=org_id, meter=BYTES.name, batch_id="b", value=1, event_count=1, scope=bad)
    assert UsageBatch(org_id=org_id, meter=BYTES.name, batch_id="b", value=1, event_count=1, scope="01J:p-1.x_y").scope


def test_unscoped_keys_are_unchanged_and_scoped_counters_stand_apart(world: World) -> None:
    """The org's counter keeps `COUNT#<meter>#<hour>`; a scope gets its own item and never adds to the org."""
    org_id = new_org_id()
    hour = datetime(2026, 12, 9, 10, tzinfo=UTC)
    assert count(world, org_id, 5, hour)
    assert count(world, org_id, 3, hour, scope="proj-1")
    assert not count(world, org_id, 3, hour, scope="proj-1")
    assert count(world, org_id, 4, hour, scope="proj-2")
    items = list(world.repo.iter_query(Key("pk").eq(f"{org_id}#USAGE#2026-12"), consistent=True))
    assert sorted(item["sk"] for item in items) == [
        "COUNT#obs.ingest_bytes#2026-12-09T10:00:00Z",
        "COUNT#obs.ingest_bytes@proj-1#2026-12-09T10:00:00Z",
        "COUNT#obs.ingest_bytes@proj-2#2026-12-09T10:00:00Z",
    ]
    assert run(world.counter.total(org_id, BYTES.name, "2026-12")) == 5
    assert run(world.counter.window_total(org_id, BYTES.name, hour)) == 5
    assert run(world.counter.period_total(org_id, BYTES.name, period="month", at=NOW, scope="proj-1")) == 3
    assert run(world.counter.period_total(org_id, BYTES.name, period="month", at=NOW)) == 5


def test_period_totals_read_the_hour_the_day_and_the_month(world: World) -> None:
    """Day totals stop at UTC midnight, hour totals read one counter, and the open hour is included."""
    org_id = new_org_id()
    count(world, org_id, 7, datetime(2026, 12, 8, 23, tzinfo=UTC), scope="p")
    count(world, org_id, 2, datetime(2026, 12, 9, 0, tzinfo=UTC), scope="p")
    count(world, org_id, 5, datetime(2026, 12, 9, 12, tzinfo=UTC), scope="p")
    count(world, org_id, 11, datetime(2026, 12, 9, 13, tzinfo=UTC), scope="p")
    count(world, org_id, 100, datetime(2026, 12, 9, 13, tzinfo=UTC))

    def total(period: Any, scope: str | None = "p", at: datetime = NOW) -> int:
        """One period total."""
        return run(world.counter.period_total(org_id, BYTES.name, period=period, at=at, scope=scope))

    assert total("hour") == 11
    assert total("day") == 18
    assert total("month") == 25
    assert total("day", scope=None) == 100
    assert total("day", at=datetime(2026, 12, 8, 1, tzinfo=UTC)) == 7
    assert total("hour", at=datetime(2026, 12, 9, 12, 30, tzinfo=UTC)) == 5
    world.clock.now = NOW + timedelta(minutes=5)
    count(world, org_id, 1, datetime(2026, 12, 9, 13, tzinfo=UTC), scope="p", batch="later")
    assert total("day") == 19


def test_period_total_of_a_gauge_is_its_snapshot_and_refuses_a_scope(world: World) -> None:
    """A gauge has no period or scope; asking a scope of it is an error."""
    org_id = new_org_id()
    run(world.counter.set_gauge(org_id, SEATS.name, 4))
    assert run(world.counter.period_total(org_id, SEATS.name, period="day", at=NOW)) == 4
    with pytest.raises(MeteringError):
        run(world.counter.period_total(org_id, SEATS.name, period="day", at=NOW, scope="p"))


def test_hourly_totals_span_months_and_skip_empty_hours(world: World) -> None:
    """The range is start-inclusive and end-exclusive, and reads each month's partition."""
    org_id = new_org_id()
    count(world, org_id, 1, datetime(2026, 11, 30, 22, tzinfo=UTC))
    count(world, org_id, 2, datetime(2026, 11, 30, 23, tzinfo=UTC))
    count(world, org_id, 0, datetime(2026, 12, 1, 0, tzinfo=UTC))
    count(world, org_id, 3, datetime(2026, 12, 1, 1, tzinfo=UTC))
    count(world, org_id, 4, datetime(2026, 12, 1, 2, tzinfo=UTC))
    count(world, org_id, 9, datetime(2026, 12, 1, 1, tzinfo=UTC), scope="p")
    totals = run(
        world.counter.hourly_totals(
            org_id, BYTES.name, datetime(2026, 11, 30, 23, 30, tzinfo=UTC), datetime(2026, 12, 1, 2, tzinfo=UTC)
        )
    )
    assert totals == {datetime(2026, 11, 30, 23, tzinfo=UTC): 2, datetime(2026, 12, 1, 1, tzinfo=UTC): 3}
    scoped = run(
        world.counter.hourly_totals(
            org_id, BYTES.name, datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 2, tzinfo=UTC), scope="p"
        )
    )
    assert scoped == {datetime(2026, 12, 1, 1, tzinfo=UTC): 9}
    with pytest.raises(ValueError):
        run(world.counter.hourly_totals(org_id, BYTES.name, NOW, NOW))
    with pytest.raises(MeteringError):
        run(world.counter.hourly_totals(org_id, SEATS.name, NOW, NOW + timedelta(hours=1)))


@dataclass
class RecordingSink:
    """A batch sink double that records what it is given."""

    batches: list[UsageBatch] = field(default_factory=list)

    async def add(self, batch: UsageBatch) -> bool:
        """Record a batch."""
        self.batches.append(batch)
        return True


def test_the_aggregator_keeps_scoped_and_org_sums_apart() -> None:
    """One batch per (org, meter, scope), all with the flush's batch id."""
    sink = RecordingSink()
    aggregator = UsageAggregator(sink, source="req-1")
    org_id = new_org_id()
    aggregator.add(org_id, BYTES.name, 10)
    aggregator.add(org_id, BYTES.name, 10, scope="p1")
    aggregator.add(org_id, BYTES.name, 5)
    aggregator.add(org_id, BYTES.name, 5, scope="p2")
    with pytest.raises(ValueError):
        aggregator.add(org_id, BYTES.name, 1, scope="bad#scope")
    written = run(aggregator.flush())
    assert sorted((b.scope or "", b.value, b.event_count) for b in written) == [
        ("", 15, 2),
        ("p1", 10, 1),
        ("p2", 5, 1),
    ]
    assert {b.batch_id for b in written} == {"req-1:1"}


def test_default_quota_refusal_is_still_the_402_month_total(world: World) -> None:
    """Without the new arguments a hard limit refuses with QuotaExceeded on the month's org total."""
    org_id = new_org_id()
    ctx = ctx_for(org_id)
    ents = entitlements(Limit(meter=BYTES.name, kind="hard", included=10))
    count(world, org_id, 6, datetime(2026, 12, 2, tzinfo=UTC))
    count(world, org_id, 4, datetime(2026, 12, 9, 13, tzinfo=UTC), scope="p")
    run(require_quota(ctx, world.counter, ents, BYTES.name, 4, now=NOW))
    with pytest.raises(QuotaExceeded) as refused:
        run(require_quota(ctx, world.counter, ents, BYTES.name, 5, now=NOW))
    assert set(refused.value.payload()) == {"meter", "kind", "used", "limit", "remaining", "is_free"}
    assert refused.value.payload()["used"] == 6


def test_a_scoped_daily_allowance_refuses_with_429_and_the_reset(world: World) -> None:
    """An explicit allowance on a project's day refuses with the scope, the reset and Retry-After."""
    org_id = new_org_id()
    ctx = ctx_for(org_id)
    ents = entitlements(Limit(meter=BYTES.name, kind="overage", included=1))
    count(world, org_id, 50, datetime(2026, 12, 8, 20, tzinfo=UTC), scope="proj-1")
    count(world, org_id, 9, datetime(2026, 12, 9, 13, tzinfo=UTC), scope="proj-1")
    run(require_quota(ctx, world.counter, ents, BYTES.name, now=NOW, period="day", scope="proj-1", allowance=10))
    with pytest.raises(QuotaWindowExceeded) as refused:
        run(
            require_quota(
                ctx,
                world.counter,
                ents,
                BYTES.name,
                2,
                now=NOW,
                period="day",
                scope="proj-1",
                allowance=10,
                refusal="rate_limited",
            )
        )
    error = refused.value
    assert METERING_EXCEPTION_MAP[QuotaWindowExceeded] == 429
    assert error.scope == "proj-1"
    assert error.period == "day"
    assert error.resets_at == datetime(2026, 12, 10, tzinfo=UTC)
    assert error.retry_after_seconds == int(timedelta(hours=10, minutes=40).total_seconds())
    assert error.headers == {"Retry-After": "38400"}
    assert error.payload() == {
        "meter": BYTES.name,
        "kind": "hard",
        "used": 9,
        "limit": 10,
        "remaining": 1,
        "is_free": False,
        "period": "day",
        "scope": "proj-1",
        "resets_at": "2026-12-10T00:00:00Z",
        "retry_after": 38400,
    }
    with pytest.raises(QuotaExceeded):
        run(require_quota(ctx, world.counter, ents, BYTES.name, 2, now=NOW, period="day", scope="proj-1", allowance=10))
    with pytest.raises(ValueError):
        run(quota_status(ctx, world.counter, ents, BYTES.name, now=NOW, allowance=-1))


def test_an_org_hourly_plan_limit_names_no_scope(world: World) -> None:
    """A plan's hard limit can be read over an hour; the refusal's scope is None for the org."""
    org_id = new_org_id()
    ctx = ctx_for(org_id)
    ents = entitlements(Limit(meter=CALLS.name, kind="hard", included=3))
    count(world, org_id, 3, datetime(2026, 12, 9, 12, tzinfo=UTC), meter=CALLS)
    count(world, org_id, 3, datetime(2026, 12, 9, 13, tzinfo=UTC), meter=CALLS)
    status = run(quota_status(ctx, world.counter, ents, CALLS.name, now=NOW, period="hour"))
    assert status is not None
    assert status.used == 3
    with pytest.raises(QuotaWindowExceeded) as refused:
        run(require_quota(ctx, world.counter, ents, CALLS.name, now=NOW, period="hour", refusal="rate_limited"))
    assert refused.value.scope is None
    assert refused.value.headers == {"Retry-After": "2400"}
    run(require_quota(ctx, world.counter, ents, SEATS.name, 100, now=NOW, period="day"))


def make_org(world: World, slug: str) -> OrgId:
    """Create a metered org with a Stripe customer."""
    org = run(world.directory.create_org(slug=slug, name=slug.title(), owner_user_id="owner-1"))
    state = BillingState(org_id=org.org_id, stripe_customer_id=f"cus_{slug}", metered=True)
    run(world.directory.put_billing(org.org_id, state.to_item(), event_created=NOW))
    run(world.directory.set_metered(org.org_id, metered=True))
    return org.org_id


def test_a_divided_meter_reports_month_to_date_floor_differences(world: World) -> None:
    """Sub-megabyte remainders carry into later hours; undivided meters still send the raw hour."""
    org_id = make_org(world, "bytes")
    count(world, org_id, 700_000, datetime(2026, 12, 9, 10, tzinfo=UTC))
    count(world, org_id, 700_000, datetime(2026, 12, 9, 11, tzinfo=UTC))
    count(world, org_id, 2_650_000, datetime(2026, 12, 9, 12, tzinfo=UTC))
    count(world, org_id, 999_999, datetime(2026, 12, 9, 12, tzinfo=UTC), scope="p")
    count(world, org_id, 3, datetime(2026, 12, 9, 12, tzinfo=UTC), meter=CALLS)
    summary = run(report_usage_handler({}, None, runtime=world.runtime))
    assert [(window, value) for window, value, _ in world.gateway.sent] == [
        ("2026-12-09T11:00:00Z", 1),
        ("2026-12-09T12:00:00Z", 3),
        ("2026-12-09T12:00:00Z", 3),
    ]
    assert summary.zero == 3
    world.clock.now = datetime(2026, 12, 10, 1, tzinfo=UTC)
    reconciled = run(reconcile_usage_handler({"day": "2026-12-09"}, None, runtime=world.runtime))
    assert reconciled.checked == 2
    assert reconciled.drifts == []


def test_a_divided_meter_starts_each_month_from_zero(world: World) -> None:
    """The month's first hour reports only its own whole units; last month's remainder is not carried."""
    org_id = make_org(world, "turn")
    world.clock.now = datetime(2026, 12, 1, 1, 10, tzinfo=UTC)
    count(world, org_id, 900_000, datetime(2026, 11, 30, 23, tzinfo=UTC))
    count(world, org_id, 1_200_000, datetime(2026, 12, 1, 0, tzinfo=UTC))
    run(report_usage_handler({}, None, runtime=world.runtime))
    assert [(window, value) for window, value, _ in world.gateway.sent] == [("2026-12-01T00:00:00Z", 1)]
