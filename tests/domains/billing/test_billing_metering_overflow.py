"""Tests for how `DynamoUsageCounter` bounds the batch ids one hourly counter item holds."""

from __future__ import annotations

import asyncio
import threading
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from boto3.dynamodb.conditions import Key
from moto.dynamodb.responses import DynamoHandler

from webbpulse.billing import metering
from webbpulse.billing.metering import USAGE_TTL_DAYS, DynamoUsageCounter, Meter, UsageBatch
from webbpulse.dynamodb import Repository, create_tables, ttl_at
from webbpulse.tenancy.core import OrgId, new_org_id
from webbpulse.tenancy.store import org_scoped_table_spec

if TYPE_CHECKING:
    from collections.abc import Coroutine

    from webbpulse.dynamodb import Item

TABLE = "org-usage-overflow"
NOW = datetime(2026, 12, 9, 13, 20, tzinfo=UTC)
HOUR = NOW.replace(minute=0)
HOUR_SK = "COUNT#obs.bytes#2026-12-09T13:00:00Z"
BYTES = Meter(name="obs.bytes", stripe_event_name="obs_bytes", aggregation="sum")
LIMIT = 3
BATCHES = 80


def run[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run one coroutine to completion."""
    return asyncio.run(coroutine)


@pytest.fixture
def repo(dynamodb_resource: Any) -> Repository:
    """An org-scoped moto table."""
    create_tables(dynamodb_resource.meta.client, [org_scoped_table_spec(TABLE)], "", wait=False, allow_aws=True)
    return Repository(TABLE, prefix="")


@pytest.fixture
def small_items(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let one counter item hold only `LIMIT` batch ids, so a few batches overflow deeply."""
    monkeypatch.setattr(metering, "_MAX_BATCH_IDS", LIMIT)


@pytest.fixture
def atomic_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make moto answer one DynamoDB request at a time, so each write is atomic as DynamoDB's is.

    Moto checks a condition and then writes without a lock, so racing threads can all pass
    the condition before any of them writes. The lock covers only moto's side: boto3 has
    already built the request, so a request built wrongly under concurrency still fails.
    """
    lock = threading.Lock()
    call_action = DynamoHandler.call_action

    def locked_call_action(handler: DynamoHandler) -> Any:
        """Answer one request with no other request in between."""
        with lock:
            return call_action(handler)

    monkeypatch.setattr(DynamoHandler, "call_action", locked_call_action)


def new_counter(repo: Repository) -> DynamoUsageCounter:
    """A counter with nothing remembered, as a fresh container has."""
    return DynamoUsageCounter(repo, (BYTES,), clock=lambda: NOW)


def batch(org_id: OrgId, index: int, *, at: datetime | None = None, scope: str | None = None) -> UsageBatch:
    """The batch numbered `index`, worth one unit."""
    return UsageBatch(
        org_id=org_id,
        meter=BYTES.name,
        batch_id=f"request-{index}",
        value=1,
        event_count=1,
        window_start=at,
        scope=scope,
    )


def stored(repo: Repository, org_id: OrgId) -> list[Item]:
    """Every usage item of the org's month."""
    return list(repo.iter_query(Key("pk").eq(f"{org_id}#USAGE#2026-12"), consistent=True))


def fill(counter: DynamoUsageCounter, org_id: OrgId, count: int = BATCHES, **kwargs: Any) -> list[bool]:
    """Add `count` different batches in turn."""

    async def add_all() -> list[bool]:
        """Add them on one event loop."""
        return [await counter.add(batch(org_id, index, **kwargs)) for index in range(count)]

    return run(add_all())


@pytest.mark.usefixtures("small_items")
def test_no_counter_item_grows_past_its_limit_of_batch_ids(repo: Repository) -> None:
    """Every batch is counted, and no item holds more ids than the limit."""
    org_id = new_org_id()
    assert all(fill(new_counter(repo), org_id))
    items = stored(repo, org_id)
    assert max(len(item["batch_ids"]) for item in items) == LIMIT
    assert sum(len(item["batch_ids"]) for item in items) == BATCHES
    assert max(len(str(item["sk"])) for item in items) > len(f"{HOUR_SK}#0")
    assert {item["expires_at"] for item in items} == {ttl_at(HOUR + timedelta(days=USAGE_TTL_DAYS))}


@pytest.mark.usefixtures("small_items")
@pytest.mark.parametrize("fresh_container", [True, False])
def test_a_retry_counts_once_at_every_overflow_depth(repo: Repository, fresh_container: bool) -> None:
    """Retrying every batch counts nothing, whether or not the container remembers full items."""
    org_id = new_org_id()
    counter = new_counter(repo)
    fill(counter, org_id)
    retrier = new_counter(repo) if fresh_container else counter
    assert not any(fill(retrier, org_id))
    assert run(retrier.window_total(org_id, BYTES.name, NOW)) == BATCHES


@pytest.mark.usefixtures("small_items", "atomic_requests")
def test_concurrent_copies_of_a_batch_count_once(repo: Repository) -> None:
    """Containers racing on the same overflowing batch count it exactly once between them."""
    org_id = new_org_id()
    fill(new_counter(repo), org_id, LIMIT)

    async def race() -> list[bool]:
        """Send one new batch from several containers at once."""
        return await asyncio.gather(*(new_counter(repo).add(batch(org_id, 999)) for _ in range(5)))

    assert sorted(run(race())) == [False, False, False, False, True]
    assert run(new_counter(repo).window_total(org_id, BYTES.name, NOW)) == LIMIT + 1


@pytest.mark.usefixtures("small_items")
def test_every_read_includes_overflow_items(repo: Repository) -> None:
    """Open and closed hours, days, months and hourly series all sum an hour's overflow."""
    org_id = new_org_id()
    counter = new_counter(repo)
    earlier = HOUR - timedelta(hours=1)
    fill(counter, org_id)
    fill(counter, org_id, 10, at=earlier)
    fill(counter, org_id, 7, scope="project-1")
    name = BYTES.name
    assert run(counter.total(org_id, name, "2026-12")) == BATCHES + 10
    assert run(counter.period_total(org_id, name, period="day", at=NOW)) == BATCHES + 10
    assert run(counter.period_total(org_id, name, period="hour", at=NOW)) == BATCHES
    assert run(counter.period_total(org_id, name, period="hour", at=earlier)) == 10
    assert run(counter.period_total(org_id, name, period="hour", at=NOW, scope="project-1")) == 7
    assert run(counter.window_total(org_id, name, earlier)) == 10
    assert run(counter.hourly_totals(org_id, name, earlier, NOW)) == {earlier: 10, HOUR: BATCHES}
    assert run(counter.hourly_totals(org_id, name, earlier, HOUR)) == {earlier: 10}


@pytest.mark.usefixtures("small_items")
def test_an_overflowing_batch_refreshes_the_cached_total(repo: Repository) -> None:
    """A batch counted on an overflow item is seen by the next total from the same counter."""
    org_id = new_org_id()
    counter = new_counter(repo)
    fill(counter, org_id, LIMIT)
    assert run(counter.total(org_id, BYTES.name, "2026-12")) == LIMIT
    assert run(counter.add(batch(org_id, 999))) is True
    assert run(counter.total(org_id, BYTES.name, "2026-12")) == LIMIT + 1


@pytest.mark.usefixtures("small_items")
def test_remembered_full_items_cost_no_request(repo: Repository) -> None:
    """Once the hourly item is known to be full, a new batch goes straight to its overflow item."""
    org_id = new_org_id()
    counter = new_counter(repo)
    fill(counter, org_id, LIMIT + 1)
    operations: list[str] = []

    def record(model: Any, **_: Any) -> None:
        """Note one operation."""
        operations.append(model.name)

    repo.table.meta.client.meta.events.register("before-call.dynamodb", record)
    assert run(counter.add(batch(org_id, 999))) is True
    assert operations == ["UpdateItem"]


def test_an_item_filled_before_the_limit_existed_still_deduplicates(repo: Repository) -> None:
    """An hourly item already past the limit keeps its ids and value, and takes no more."""
    org_id = new_org_id()
    ids = {f"request-{index}" for index in range(1000)}
    repo.put({"pk": f"{org_id}#USAGE#2026-12", "sk": HOUR_SK, "value": 1000, "batch_ids": ids})
    counter = new_counter(repo)
    assert run(counter.add(batch(org_id, 5))) is False
    assert run(counter.add(batch(org_id, 1000))) is True
    assert run(counter.add(batch(org_id, 1000))) is False
    hourly = repo.get({"pk": f"{org_id}#USAGE#2026-12", "sk": HOUR_SK})
    assert hourly is not None
    assert hourly["batch_ids"] == ids
    assert run(counter.window_total(org_id, BYTES.name, NOW)) == 1001
