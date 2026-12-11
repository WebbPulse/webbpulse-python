"""Tests for the usage counter, the aggregator and the quota helpers in `webbpulse.billing.metering`."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from boto3.dynamodb.conditions import Key

from webbpulse.billing.core import Entitlements, Limit, Plan
from webbpulse.billing.metering import (
    METERING_EXCEPTION_MAP,
    USAGE_TTL_DAYS,
    ConcurrencyLimited,
    DynamoUsageCounter,
    Meter,
    MeteringError,
    QuotaExceeded,
    QuotaStatus,
    UnknownMeter,
    UsageAggregator,
    UsageBatch,
    UsageEvent,
    meter_index,
    quota_status,
    require_quota,
    reserve_quota,
    usage_period,
)
from webbpulse.dynamodb import Repository, TransactionCanceled, create_tables, ttl_at
from webbpulse.tenancy.core import Org, OrgContext, OrgId, new_org_id
from webbpulse.tenancy.store import org_scoped_table_spec

if TYPE_CHECKING:
    from collections.abc import Coroutine

    from webbpulse.dynamodb import Item

TABLE = "org-usage"
NOW = datetime(2026, 12, 9, 13, 20, tzinfo=UTC)
RUNS = Meter(name="tf.runs", stripe_event_name="tf_runs", aggregation="sum", ledgered=True)
REQUESTS = Meter(name="flag.evaluations", stripe_event_name="flag_evaluations", aggregation="sum")
SEATS = Meter(name="stup.seats", stripe_event_name="stup_seats", aggregation="last")
INTERNAL = Meter(name="omni.tokens", stripe_event_name="omni_tokens", aggregation="sum", billed=False)
METERS = (RUNS, REQUESTS, SEATS, INTERNAL)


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
class Harness:
    """The counter under test, its clock, its repository and the DynamoDB operations it made."""

    counter: DynamoUsageCounter
    clock: Clock
    repo: Repository
    operations: list[str] = field(default_factory=list)

    def items(self, pk: str) -> list[Item]:
        """Every item in one partition."""
        return list(self.repo.iter_query(Key("pk").eq(pk), consistent=True))


@pytest.fixture
def harness(dynamodb_resource: Any) -> Harness:
    """A counter over a moto table, recording every DynamoDB operation name."""
    create_tables(dynamodb_resource.meta.client, [org_scoped_table_spec(TABLE)], "", wait=False, allow_aws=True)
    repo = Repository(TABLE, prefix="")
    clock = Clock()
    harness = Harness(counter=DynamoUsageCounter(repo, METERS, clock=clock), clock=clock, repo=repo)

    def record(model: Any, **_: Any) -> None:
        """Note one operation."""
        harness.operations.append(model.name)

    repo.table.meta.client.meta.events.register("before-call.dynamodb", record)
    return harness


def new_org() -> OrgId:
    """A fresh org id."""
    return new_org_id()


def ctx_for(org_id: OrgId) -> OrgContext:
    """The context of a request in `org_id`."""
    org = Org(org_id=org_id, slug="acme", name="Acme", status="active", created_at=NOW)
    return OrgContext(org=org, user_id="owner-1", role="owner")


def usage_pk(org_id: OrgId, moment: datetime = NOW) -> str:
    """The usage partition of an org's month."""
    return f"{org_id}#USAGE#{usage_period(moment)}"


def test_meter_names_and_ledgers_are_validated() -> None:
    """A meter is `<product>.<meter>`, only sum meters are ledgered, and names are unique."""
    with pytest.raises(ValueError):
        Meter(name="Runs", stripe_event_name="x", aggregation="sum")
    with pytest.raises(ValueError):
        Meter(name="tf.seats", stripe_event_name="x", aggregation="last", ledgered=True)
    with pytest.raises(ValueError):
        meter_index([RUNS, RUNS])
    with pytest.raises(ValueError):
        UsageBatch(org_id=new_org(), meter="tf.runs", batch_id="b", value=-1, event_count=1)
    with pytest.raises(ValueError):
        UsageEvent(org_id=new_org(), meter="tf.runs", value=1, idempotency_key="k", occurred_at=datetime(2026, 1, 1))


def test_a_retried_batch_counts_once(harness: Harness) -> None:
    """The second write of a batch id adds nothing; a new id adds again."""
    org_id = new_org()
    batch = UsageBatch(org_id=org_id, meter=REQUESTS.name, batch_id="req-1:1", value=5, event_count=3)
    assert run(harness.counter.add(batch)) is True
    assert run(harness.counter.add(batch)) is False
    assert run(harness.counter.add(batch.model_copy(update={"batch_id": "req-2:1", "value": 2}))) is True
    assert run(harness.counter.window_total(org_id, REQUESTS.name, NOW)) == 7
    assert run(harness.counter.total(org_id, REQUESTS.name, "2026-12")) == 7


def test_counters_are_hourly_items_with_a_ttl_and_no_per_event_items(harness: Harness) -> None:
    """A non-ledgered meter keeps one counter per hour, with a TTL, and nothing per event."""
    org_id = new_org()
    for index in range(4):
        batch = UsageBatch(org_id=org_id, meter=REQUESTS.name, batch_id=f"c:{index}", value=1, event_count=10)
        run(harness.counter.add(batch))
    items = harness.items(usage_pk(org_id))
    assert [item["sk"] for item in items] == [f"COUNT#{REQUESTS.name}#2026-12-09T13:00:00Z"]
    assert items[0]["value"] == 4
    assert items[0]["batch_ids"] == {"c:0", "c:1", "c:2", "c:3"}
    assert items[0]["expires_at"] == ttl_at(datetime(2026, 12, 9, 13, tzinfo=UTC) + timedelta(days=USAGE_TTL_DAYS))


def test_only_a_ledgered_record_is_transactional(harness: Harness) -> None:
    """Batches, gauges, reserving and settling never call TransactWriteItems; a ledgered record does."""
    org_id = new_org()
    run(harness.counter.add(UsageBatch(org_id=org_id, meter=REQUESTS.name, batch_id="b", value=1, event_count=1)))
    run(harness.counter.set_gauge(org_id, SEATS.name, 3))
    reservation = run(harness.counter.reserve(ctx_for(org_id), RUNS.name, 2, limit=10))
    run(harness.counter.settle(reservation, 1))
    assert "UpdateItem" in harness.operations
    assert "TransactWriteItems" not in harness.operations
    assert "TransactGetItems" not in harness.operations
    event = UsageEvent(org_id=org_id, meter=RUNS.name, value=1, idempotency_key="run-1:plan", occurred_at=NOW)
    harness.operations.clear()
    run(harness.counter.record(event))
    assert harness.operations == ["TransactWriteItems"]


def test_record_leaves_batch_ids_unchanged(harness: Harness) -> None:
    """Ledgered events add to the hourly counter without adding a batch id per event."""
    org_id = new_org()
    batch = UsageBatch(org_id=org_id, meter=RUNS.name, batch_id="flush-1", value=2, event_count=2)
    assert run(harness.counter.add(batch)) is True
    for index in range(3):
        event = UsageEvent(org_id=org_id, meter=RUNS.name, value=1, idempotency_key=f"run-{index}", occurred_at=NOW)
        assert run(harness.counter.record(event)) is True
    counter = harness.repo.get({"pk": usage_pk(org_id), "sk": f"COUNT#{RUNS.name}#2026-12-09T13:00:00Z"})
    assert counter is not None
    assert counter["value"] == 5
    assert counter["batch_ids"] == {"flush-1"}
    assert counter["expires_at"] == ttl_at(datetime(2026, 12, 9, 13, tzinfo=UTC) + timedelta(days=USAGE_TTL_DAYS))
    assert run(harness.counter.add(batch)) is False
    assert run(harness.counter.total(org_id, RUNS.name, "2026-12")) == 5


def test_a_retried_record_counts_once_after_a_failure_between_attempts(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A write conflict counts nothing and is re-raised; a lost answer after a commit counts once."""
    org_id = new_org()
    event = UsageEvent(org_id=org_id, meter=RUNS.name, value=4, idempotency_key="turn-1:1", occurred_at=NOW)
    commit = harness.repo.transact_write

    def conflicted(actions: Any, **_: Any) -> None:
        """Cancel like another request holding the counter."""
        raise TransactionCanceled([{"Code": "None"}, {"Code": "TransactionConflict"}])

    monkeypatch.setattr(harness.repo, "transact_write", conflicted)
    with pytest.raises(TransactionCanceled) as raised:
        run(harness.counter.record(event))
    assert raised.value.retryable
    assert harness.items(usage_pk(org_id)) == []

    def lost_answer(actions: Any, **kwargs: Any) -> None:
        """Commit, then fail before the caller hears back."""
        commit(actions, **kwargs)
        msg = "connection reset"
        raise ConnectionError(msg)

    monkeypatch.setattr(harness.repo, "transact_write", lost_answer)
    with pytest.raises(ConnectionError):
        run(harness.counter.record(event))
    monkeypatch.setattr(harness.repo, "transact_write", commit)
    assert run(harness.counter.record(event)) is False
    assert run(harness.counter.record(event)) is False
    assert run(harness.counter.total(org_id, RUNS.name, "2026-12")) == 4


def test_a_duplicate_ledgered_event_counts_once_even_in_a_later_hour(harness: Harness) -> None:
    """The ledger line pins the counted hour, so a retry an hour later adds nothing."""
    org_id = new_org()
    event = UsageEvent(
        org_id=org_id,
        meter=RUNS.name,
        value=3,
        idempotency_key="run-1:apply",
        occurred_at=NOW,
        dimensions={"workspace": "ws-1"},
    )
    assert run(harness.counter.record(event)) is True
    harness.clock.now = NOW + timedelta(hours=1)
    assert run(harness.counter.record(event)) is False
    assert run(harness.counter.total(org_id, RUNS.name, "2026-12")) == 3
    items = {item["sk"]: item for item in harness.items(usage_pk(org_id))}
    ledger = items[f"LEDGER#{RUNS.name}#run-1:apply"]
    assert ledger["dimensions"] == {"workspace": "ws-1"}
    assert ledger["expires_at"] == ttl_at(NOW + timedelta(days=RUNS.ledger_ttl_days))
    assert sorted(items) == [f"COUNT#{RUNS.name}#2026-12-09T13:00:00Z", f"LEDGER#{RUNS.name}#run-1:apply"]


def test_record_refuses_a_meter_without_a_ledger(harness: Harness) -> None:
    """Only ledgered meters take single events; unknown meters and gauges are refused."""
    org_id = new_org()
    event = UsageEvent(org_id=org_id, meter=REQUESTS.name, value=1, idempotency_key="k", occurred_at=NOW)
    with pytest.raises(MeteringError):
        run(harness.counter.record(event))
    with pytest.raises(UnknownMeter):
        run(harness.counter.add(UsageBatch(org_id=org_id, meter="tf.nope", batch_id="b", value=1, event_count=1)))
    with pytest.raises(MeteringError):
        run(harness.counter.add(UsageBatch(org_id=org_id, meter=SEATS.name, batch_id="b", value=1, event_count=1)))
    with pytest.raises(MeteringError):
        run(harness.counter.set_gauge(org_id, REQUESTS.name, 1))


def test_gauges_keep_the_latest_value_and_carry_into_the_next_month(harness: Harness) -> None:
    """A gauge is overwritten in place, and a new month starts from the last snapshot."""
    org_id = new_org()
    assert run(harness.counter.gauge(org_id, SEATS.name, "2026-12")) is None
    assert run(harness.counter.total(org_id, SEATS.name, "2026-12")) == 0
    run(harness.counter.set_gauge(org_id, SEATS.name, 4))
    run(harness.counter.set_gauge(org_id, SEATS.name, 6))
    assert run(harness.counter.total(org_id, SEATS.name, "2026-12")) == 6
    harness.clock.now = datetime(2027, 1, 2, tzinfo=UTC)
    assert run(harness.counter.gauge(org_id, SEATS.name, "2027-01")) == 6
    january = harness.items(f"{org_id}#USAGE#2027-01")
    assert [item["sk"] for item in january] == [f"GAUGE#{SEATS.name}"]
    assert "expires_at" in january[0]


def test_total_sums_every_hour_of_the_month_and_caches_closed_hours(harness: Harness) -> None:
    """Closed hours are read once per hour; the open hour is re-read once its cache lapses."""
    org_id = new_org()
    for hour in (1, 2, 13):
        batch = UsageBatch(
            org_id=org_id,
            meter=REQUESTS.name,
            batch_id=f"h{hour}",
            value=hour,
            event_count=1,
            window_start=datetime(2026, 12, 9, hour, tzinfo=UTC),
        )
        run(harness.counter.add(batch))
    assert run(harness.counter.total(org_id, REQUESTS.name, "2026-12")) == 16
    harness.operations.clear()
    assert run(harness.counter.total(org_id, REQUESTS.name, "2026-12")) == 16
    assert harness.operations == []
    run(harness.counter.add(UsageBatch(org_id=org_id, meter=REQUESTS.name, batch_id="x", value=4, event_count=1)))
    assert run(harness.counter.total(org_id, REQUESTS.name, "2026-12")) == 20
    assert run(harness.counter.total(org_id, REQUESTS.name, "2026-11")) == 0


def test_reserve_holds_budget_and_refuses_past_the_limit(harness: Harness) -> None:
    """Holds count against the limit until settled; settling counts actual usage once."""
    org_id = new_org()
    ctx = ctx_for(org_id)
    first = run(harness.counter.reserve(ctx, RUNS.name, 6, limit=10))
    with pytest.raises(QuotaExceeded) as refused:
        run(harness.counter.reserve(ctx, RUNS.name, 5, limit=10, is_free=True))
    assert refused.value.status.is_free is True
    assert refused.value.status.used == 6
    run(harness.counter.settle(first, 3))
    run(harness.counter.settle(first, 3))
    assert run(harness.counter.total(org_id, RUNS.name, "2026-12")) == 3
    second = run(harness.counter.reserve(ctx, RUNS.name, 7, limit=10))
    with pytest.raises(QuotaExceeded):
        run(harness.counter.reserve(ctx, RUNS.name, 1, limit=10))
    run(harness.counter.settle(second, 7))
    with pytest.raises(QuotaExceeded):
        run(harness.counter.reserve(ctx, RUNS.name, 1, limit=10))
    rows = harness.items(f"{org_id}#RESERVE#{RUNS.name}")
    assert [(row["sk"], row["held"]) for row in rows] == [("HELD#2026-12", 0)]
    assert "expires_at" in rows[0]


def test_reservations_carry_a_ttl_and_expired_holds_are_released(harness: Harness) -> None:
    """An unsettled hold lapses at its expiry; a late settle still counts once without double release."""
    org_id = new_org()
    ctx = ctx_for(org_id)
    held = run(harness.counter.reserve(ctx, RUNS.name, 8, limit=10, ttl_seconds=60))
    row = next(item for item in harness.items(f"{org_id}#RESERVE#{RUNS.name}") if item["sk"] == held.reservation_id)
    assert row["expires_at"] == ttl_at(NOW + timedelta(seconds=60) + timedelta(days=2))
    with pytest.raises(QuotaExceeded):
        run(harness.counter.reserve(ctx, RUNS.name, 5, limit=10))
    harness.clock.now = NOW + timedelta(seconds=61)
    replacement = run(harness.counter.reserve(ctx, RUNS.name, 5, limit=10))
    run(harness.counter.settle(held, 2))
    rows = {item["sk"]: item for item in harness.items(f"{org_id}#RESERVE#{RUNS.name}")}
    assert rows["HELD#2026-12"]["held"] == 5
    assert held.reservation_id not in rows
    run(harness.counter.settle(replacement, 5))
    assert run(harness.counter.total(org_id, RUNS.name, "2026-12")) == 7
    rows = {item["sk"]: item for item in harness.items(f"{org_id}#RESERVE#{RUNS.name}")}
    assert rows["HELD#2026-12"]["held"] == 0


def test_reserve_without_a_limit_never_refuses(harness: Harness) -> None:
    """A None limit holds without a cap; bad amounts are refused."""
    ctx = ctx_for(new_org())
    reservation = run(harness.counter.reserve(ctx, RUNS.name, 1_000_000, limit=None))
    assert reservation.amount == 1_000_000
    with pytest.raises(ValueError):
        run(harness.counter.reserve(ctx, RUNS.name, -1, limit=None))
    with pytest.raises(ValueError):
        run(harness.counter.settle(reservation, -1))


@dataclass
class RecordingCounter:
    """A counter double for the aggregator: records batches and fails on demand."""

    batches: list[UsageBatch] = field(default_factory=list)
    fail_next: int = 0

    async def add(self, batch: UsageBatch) -> bool:
        """Record a batch, or fail while `fail_next` is positive."""
        if self.fail_next:
            self.fail_next -= 1
            msg = "throttled"
            raise RuntimeError(msg)
        self.batches.append(batch)
        return True


def test_aggregator_flushes_one_batch_per_org_and_meter() -> None:
    """Events are summed per (org, meter) and written with deterministic batch ids."""
    counter = RecordingCounter()
    ticks = [0.0]
    aggregator = UsageAggregator(counter, source="req-9", max_window_seconds=60, clock=lambda: ticks[0])
    org_a, org_b = new_org(), new_org()
    assert aggregator.due is False
    aggregator.add(org_a, REQUESTS.name)
    aggregator.add(org_a, REQUESTS.name, 4)
    aggregator.add(org_b, REQUESTS.name, 2)
    aggregator.add(org_b, INTERNAL.name, 0)
    assert aggregator.due is False
    ticks[0] = 60.0
    assert aggregator.due is True
    written = run(aggregator.flush())
    assert sorted((b.org_id, b.value, b.event_count) for b in written) == sorted([(org_a, 5, 2), (org_b, 2, 1)])
    assert {b.batch_id for b in written} == {"req-9:1"}
    assert all(b.window_start is not None for b in written)
    assert aggregator.due is False
    assert run(aggregator.flush()) == []
    with pytest.raises(ValueError):
        aggregator.add(org_a, REQUESTS.name, -1)
    with pytest.raises(ValueError):
        UsageAggregator(counter, source="")


def test_a_failed_flush_resends_the_same_batches() -> None:
    """Unwritten batches stay pending and are retried with the same ids and window."""
    counter = RecordingCounter(fail_next=1)
    aggregator = UsageAggregator(counter, source="c-1")
    org_id = new_org()
    aggregator.add(org_id, REQUESTS.name, 3)
    with pytest.raises(RuntimeError):
        run(aggregator.flush())
    assert aggregator.due is True
    aggregator.add(org_id, REQUESTS.name, 1)
    first = run(aggregator.flush())
    assert [(b.batch_id, b.value) for b in first] == [("c-1:1", 3)]
    second = run(aggregator.flush())
    assert [(b.batch_id, b.value) for b in second] == [("c-1:2", 1)]


def entitlements(*limits: Limit, is_free: bool = False) -> Entitlements:
    """Entitlements on a plan with `limits`, each allowing its `included` amount."""
    plan = Plan(lookup_key="tf_team_monthly", product="tf", limits=limits, is_free=is_free)
    return Entitlements(
        state="entitled",
        plan=plan,
        features=frozenset(),
        limits={limit.meter: limit.included for limit in limits},
        is_free=is_free,
    )


def test_require_quota_refuses_hard_limits_with_402(harness: Harness) -> None:
    """A hard limit refuses past its allowance, and the payload carries is_free."""
    org_id = new_org()
    ctx = ctx_for(org_id)
    ents = entitlements(Limit(meter=REQUESTS.name, kind="hard", included=5), is_free=True)
    run(harness.counter.add(UsageBatch(org_id=org_id, meter=REQUESTS.name, batch_id="b", value=4, event_count=4)))
    run(require_quota(ctx, harness.counter, ents, REQUESTS.name, now=NOW))
    with pytest.raises(QuotaExceeded) as refused:
        run(require_quota(ctx, harness.counter, ents, REQUESTS.name, 2, now=NOW))
    assert METERING_EXCEPTION_MAP[QuotaExceeded] == 402
    assert refused.value.payload() == {
        "meter": REQUESTS.name,
        "kind": "hard",
        "used": 4,
        "limit": 5,
        "remaining": 1,
        "is_free": True,
    }


def test_require_quota_refuses_queue_limits_with_429(harness: Harness) -> None:
    """A queue limit compares current concurrency, the gauge, against its ceiling."""
    org_id = new_org()
    ctx = ctx_for(org_id)
    ents = entitlements(Limit(meter=SEATS.name, kind="queue", included=2))
    run(harness.counter.set_gauge(org_id, SEATS.name, 1))
    run(require_quota(ctx, harness.counter, ents, SEATS.name, now=NOW))
    run(harness.counter.set_gauge(org_id, SEATS.name, 2))
    with pytest.raises(ConcurrencyLimited) as limited:
        run(require_quota(ctx, harness.counter, ents, SEATS.name, now=NOW))
    assert METERING_EXCEPTION_MAP[ConcurrencyLimited] == 429
    assert limited.value.payload()["is_free"] is False


def test_overage_and_unlimited_meters_never_refuse(harness: Harness) -> None:
    """Overage limits and meters the plan does not limit always pass."""
    org_id = new_org()
    ctx = ctx_for(org_id)
    ents = entitlements(Limit(meter=REQUESTS.name, kind="overage", included=1))
    run(harness.counter.add(UsageBatch(org_id=org_id, meter=REQUESTS.name, batch_id="b", value=50, event_count=1)))
    run(require_quota(ctx, harness.counter, ents, REQUESTS.name, 100, now=NOW))
    run(require_quota(ctx, harness.counter, ents, RUNS.name, 100, now=NOW))
    assert run(quota_status(ctx, harness.counter, ents, RUNS.name, now=NOW)) is None
    reservation = run(reserve_quota(ctx, harness.counter, ents, REQUESTS.name, 1_000))
    assert reservation.amount == 1_000


def test_quota_status_payload_carries_is_free(harness: Harness) -> None:
    """Every quota payload the frontend sees names whether the org is on the free plan."""
    org_id = new_org()
    ctx = ctx_for(org_id)
    ents = entitlements(Limit(meter=RUNS.name, kind="hard", included=3), is_free=True)
    status = run(quota_status(ctx, harness.counter, ents, RUNS.name, now=NOW))
    assert status == QuotaStatus(meter=RUNS.name, kind="hard", used=0, limit=3, remaining=3, is_free=True)
    assert status.model_dump(mode="json")["is_free"] is True
    run(reserve_quota(ctx, harness.counter, ents, RUNS.name, 3))
    with pytest.raises(QuotaExceeded) as refused:
        run(reserve_quota(ctx, harness.counter, ents, RUNS.name, 1))
    assert refused.value.payload()["is_free"] is True
