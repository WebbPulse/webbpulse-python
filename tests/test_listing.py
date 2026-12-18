"""Tests for `webbpulse.listing`: paged totals, maintained counter rows and the bounded COUNT.

The DynamoDB tests run against moto with a `counters` table keyed the way a product chooses,
`workspace_id` and `counter_key`, and an `issues` table keyed `pk` and `sk`. Every DynamoDB
test records its reads and asserts that none of them was a Scan.
"""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING, Annotated, Any

import pytest
from boto3.dynamodb.conditions import Attr, Key
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field, ValidationError

import webbpulse.listing
from webbpulse.dynamodb import ConditionFailed, Repository, TransactionCanceled
from webbpulse.listing import (
    BackfillRow,
    CounterChange,
    CounterTable,
    DedupClaim,
    ListTotal,
    PagedResponse,
    count_within_budget,
    include_total_query,
    recount,
)
from webbpulse.pagination import FullFetchReason, PageResult
from webbpulse.testing import count_dynamodb_reads, create_table

if TYPE_CHECKING:
    from collections.abc import Iterator

    from webbpulse.testing import DynamoDBReads

WORKSPACE = "w1"
COUNTER = {"workspace_id": WORKSPACE, "counter_key": "count#t1#team"}


class IssueOut(BaseModel):
    """A list item, as a product's response model would be."""

    id: str


class IssuesPage(PagedResponse[IssueOut]):
    """A product's page that adds a field of its own."""

    per_status: dict[str, int] = Field(default_factory=dict[str, int])


@pytest.fixture
def tables(dynamodb_resource: Any) -> tuple[Repository, Repository]:
    """The `issues` and `counters` tables in moto, as repositories.

    Returns:
        The issues repository and the counters repository.
    """
    create_table(dynamodb_resource, "issues", hash_key="pk", range_key="sk")
    create_table(dynamodb_resource, "counters", hash_key="workspace_id", range_key="counter_key")
    create_table(dynamodb_resource, "claims", hash_key="pk")
    return Repository("issues", prefix=""), Repository("counters", prefix="")


@pytest.fixture
def reads(tables: tuple[Repository, Repository]) -> Iterator[DynamoDBReads]:
    """Record every read the test makes after its tables exist, and refuse any Scan.

    Yields:
        The recorded reads.
    """
    del tables
    with count_dynamodb_reads() as recorded:
        yield recorded
    recorded.assert_operations({"Scan": 0})


def issue(number: int) -> dict[str, str]:
    """One issue item in the workspace.

    Args:
        number: The issue's number.

    Returns:
        The item.
    """
    return {"pk": WORKSPACE, "sk": f"issue#{number:04d}"}


def seed(counters: Repository, **values: int) -> None:
    """Write the counter row directly, as a backfill would have.

    Args:
        counters: The counters repository.
        **values: The row's number attributes.
    """
    counters.put({**COUNTER, **values, "version": 1})


def test_the_json_is_exactly_the_agreed_wire_shape() -> None:
    """Exact, partial and unknown totals render the four agreed fields and nothing else."""
    exact = PagedResponse[IssueOut](items=[IssueOut(id="a")], next_cursor="c", total=7)
    partial = PagedResponse[IssueOut](items=[], total=5, total_is_lower_bound=True)
    unknown = PagedResponse[IssueOut](items=[])

    assert exact.model_dump(mode="json") == {
        "items": [{"id": "a"}],
        "next_cursor": "c",
        "total": 7,
        "total_is_lower_bound": False,
    }
    assert partial.model_dump(mode="json") == {
        "items": [],
        "next_cursor": None,
        "total": 5,
        "total_is_lower_bound": True,
    }
    assert unknown.model_dump(mode="json") == {
        "items": [],
        "next_cursor": None,
        "total": None,
        "total_is_lower_bound": False,
    }
    assert exact.has_more
    assert not unknown.has_more


def test_a_lower_bound_without_a_total_or_a_negative_total_is_refused() -> None:
    """The wire shape has no lower bound on an unknown total, and no negative total."""
    with pytest.raises(ValidationError, match="total_is_lower_bound needs a total"):
        PagedResponse[IssueOut](items=[], total_is_lower_bound=True)
    with pytest.raises(ValidationError):
        PagedResponse[IssueOut](items=[], total=-1)


def test_the_total_is_computed_on_the_first_page_only() -> None:
    """A request with a cursor never calls the total and answers null and false."""
    calls: list[str] = []

    def total() -> ListTotal:
        calls.append("counted")
        return ListTotal.at_least(40)

    result = PageResult(items=[IssueOut(id="a")], next_cursor="next")
    first = PagedResponse[IssueOut].from_result(result, request_cursor=None, total=total)
    later = PagedResponse[IssueOut].from_result(result, request_cursor="next", total=total)

    assert (first.total, first.total_is_lower_bound) == (40, True)
    assert (later.total, later.total_is_lower_bound) == (None, False)
    assert calls == ["counted"]


def test_include_total_false_skips_the_count_on_the_first_page() -> None:
    """A caller that declines the total pays for no count."""
    result: PageResult[IssueOut, str] = PageResult(items=[IssueOut(id="a")], next_cursor=None)

    def refuse() -> ListTotal:
        raise AssertionError

    page = PagedResponse[IssueOut].from_result(result, request_cursor=None, total=refuse, include_total=False)

    assert page.total is None


def test_a_dict_cursor_is_encoded_and_needs_an_encoder() -> None:
    """A DynamoDB key cursor goes through `encode_cursor`; without one the builder refuses it."""
    result = PageResult(items=[IssueOut(id="a")], next_cursor={"pk": "w1", "sk": "issue#0001"})

    page = PagedResponse[IssueOut].from_result(result, request_cursor=None, encode_cursor=lambda key: key["sk"])

    assert page.next_cursor == "issue#0001"
    with pytest.raises(TypeError, match="encode_cursor"):
        PagedResponse[IssueOut].from_result(result, request_cursor=None)  # type: ignore[arg-type]


def test_a_subclass_adds_fields_and_from_result_returns_it() -> None:
    """A product's subclass keeps the four fields, adds its own and is what the builder builds."""
    page = IssuesPage.from_result(
        PageResult(items=[IssueOut(id="a")], next_cursor=None),
        request_cursor=None,
        total=lambda: ListTotal.exact(1),
    )
    page.per_status = {"todo": 1}

    assert isinstance(page, IssuesPage)
    assert page.model_dump(mode="json") == {
        "items": [{"id": "a"}],
        "next_cursor": None,
        "total": 1,
        "total_is_lower_bound": False,
        "per_status": {"todo": 1},
    }


def test_include_total_query_reads_the_query_parameter() -> None:
    """The dependency defaults to true and reads `?include_total=false`."""
    app = FastAPI()

    @app.get("/issues")
    def list_issues(include_total: Annotated[bool, Depends(include_total_query)]) -> dict[str, bool]:
        return {"include_total": include_total}

    client = TestClient(app)

    assert client.get("/issues").json() == {"include_total": True}
    assert client.get("/issues?include_total=false").json() == {"include_total": False}


def test_from_loaded_is_exact_only_at_the_end_of_the_list() -> None:
    """The loaded count is exact when no cursor remains, and a lower bound otherwise."""
    assert ListTotal.from_loaded(50, has_more=True) == ListTotal(50, is_lower_bound=True)
    assert ListTotal.from_loaded(12, has_more=False) == ListTotal(12, is_lower_bound=False)
    with pytest.raises(ValueError, match="negative"):
        ListTotal(-1)


def test_an_increment_commits_with_the_item_put(tables: tuple[Repository, Repository], reads: DynamoDBReads) -> None:
    """A seeded row's numbers, version and changed_at move in the same transaction as the put."""
    issues, counters = tables
    seed(counters, total=3, triage=1)

    result = CounterTable(counters).apply(
        [issues.put_action(issue(1), condition=Attr("pk").not_exists())],
        [CounterChange(COUNTER, {"total": 1, "status#todo": 1})],
    )

    row = CounterTable(counters).read(COUNTER)
    assert result.duplicate is False
    assert result.skipped == ()
    assert issues.get(issue(1)) is not None
    assert row is not None
    assert row.values == {"total": 4, "triage": 1, "status#todo": 1}
    assert row.version == 2
    assert row.changed_at is not None
    del reads


def test_a_decrement_commits_with_the_item_delete(tables: tuple[Repository, Repository], reads: DynamoDBReads) -> None:
    """Deleting an item takes one from its counter in the same transaction."""
    issues, counters = tables
    issues.put(issue(1))
    seed(counters, total=1)

    CounterTable(counters).apply(
        [issues.delete_action(issue(1), condition=Attr("pk").exists())],
        [CounterChange(COUNTER, {"total": -1})],
    )

    assert issues.get(issue(1)) is None
    assert CounterTable(counters).read_total(COUNTER) == ListTotal.exact(0)
    del reads


def test_a_failed_item_condition_rolls_back_the_counter_too(
    tables: tuple[Repository, Repository], reads: DynamoDBReads
) -> None:
    """When the item's own condition fails, neither the item nor the counter changes."""
    issues, counters = tables
    issues.put({**issue(1), "title": "kept"})
    seed(counters, total=1)

    with pytest.raises(TransactionCanceled) as raised:
        CounterTable(counters).apply(
            [issues.put_action({**issue(1), "title": "replaced"}, condition=Attr("pk").not_exists())],
            [CounterChange(COUNTER, {"total": 1})],
        )

    row = CounterTable(counters).read(COUNTER)
    assert raised.value.conditional_check_failed
    assert issues.get(issue(1)) == {**issue(1), "title": "kept"}
    assert row is not None
    assert (row.value("total"), row.version) == (1, 1)
    del reads


def test_a_missing_counter_row_stays_unknown_and_the_item_is_still_written(
    tables: tuple[Repository, Repository], reads: DynamoDBReads
) -> None:
    """An unseeded collection gets no phantom row; the write goes ahead and reads fall back."""
    issues, counters = tables
    change = CounterChange(COUNTER, {"total": 1})

    result = CounterTable(counters).apply([issues.put_action(issue(1))], [change])

    assert result.skipped == (change,)
    assert issues.get(issue(1)) is not None
    assert counters.get(COUNTER) is None
    assert CounterTable(counters).read_total(COUNTER) is None
    assert CounterTable(counters).read_total(
        COUNTER, fallback=lambda: ListTotal.from_loaded(1, has_more=True)
    ) == ListTotal.at_least(1)
    del reads


def test_a_duplicate_claim_drops_the_whole_transaction(
    tables: tuple[Repository, Repository], reads: DynamoDBReads
) -> None:
    """A second delivery of the same event fails its claim and changes nothing."""
    issues, counters = tables
    seed(counters, total=0)
    claim = DedupClaim("claims", {"pk": "event#1"}, {"expires_at": 1})
    table = CounterTable(counters)

    first = table.apply([issues.put_action(issue(1))], [CounterChange(COUNTER, {"total": 1})], dedup=claim)
    second = table.apply([issues.put_action(issue(2))], [CounterChange(COUNTER, {"total": 1})], dedup=claim)

    assert (first.duplicate, second.duplicate) == (False, True)
    assert issues.get(issue(2)) is None
    assert table.read_total(COUNTER) == ListTotal.exact(1)
    del reads


def test_a_change_refuses_zero_and_bookkeeping_attributes(tables: tuple[Repository, Repository]) -> None:
    """A delta of zero, or one naming the key, version or changed_at, is a caller error."""
    _, counters = tables
    table = CounterTable(counters)

    with pytest.raises(ValueError, match="zero"):
        table.change_action(CounterChange(COUNTER, {"total": 0}))
    with pytest.raises(ValueError, match="version"):
        table.change_action(CounterChange(COUNTER, {"version": 1}))
    with pytest.raises(ValueError, match="at least one"):
        table.change_action(CounterChange(COUNTER, {}))


def test_read_total_is_one_get_item(tables: tuple[Repository, Repository]) -> None:
    """A total read from a seeded row costs exactly one GetItem and no query."""
    _, counters = tables
    seed(counters, total=9, triage=2)
    table = CounterTable(counters)

    with count_dynamodb_reads() as recorded:
        total = table.read_total(COUNTER)
    recorded.assert_operations({"GetItem": 1, "Query": 0, "Scan": 0})

    triage = table.read_total(COUNTER, attribute="triage")
    assert total == ListTotal.exact(9)
    assert triage == ListTotal.exact(2)


def test_read_many_is_one_batch_get_in_key_order(tables: tuple[Repository, Repository]) -> None:
    """Several rows come back from one BatchGetItem, aligned with the keys, `None` where missing."""
    _, counters = tables
    seed(counters, total=4)
    other = {"workspace_id": WORKSPACE, "counter_key": "count#t2#team"}
    counters.put({**other, "total": 6, "version": 3})
    missing = {"workspace_id": WORKSPACE, "counter_key": "count#t3#team"}

    with count_dynamodb_reads() as recorded:
        rows = CounterTable(counters).read_many([other, missing, COUNTER])
    recorded.assert_operations({"BatchGetItem": 1, "GetItem": 0, "Scan": 0})

    assert [row.value("total") if row else None for row in rows] == [6, None, 4]
    assert rows[0] is not None
    assert rows[0].version == 3


def test_count_within_budget_is_exact_when_the_budget_suffices(
    tables: tuple[Repository, Repository], reads: DynamoDBReads
) -> None:
    """A bounded COUNT that reaches the last page is exact and reads no item."""
    issues, _ = tables
    issues.put_many([issue(number) for number in range(5)])

    total = count_within_budget(issues.count_pages(Key("pk").eq(WORKSPACE), page_size=2), max_pages=5)

    assert total == ListTotal.exact(5)
    reads.assert_operations({"Query": 3})


def test_count_within_budget_answers_a_lower_bound_when_the_budget_runs_out(
    tables: tuple[Repository, Repository], reads: DynamoDBReads
) -> None:
    """A bounded COUNT that spends its pages answers the partial count as a lower bound."""
    issues, _ = tables
    issues.put_many([issue(number) for number in range(5)])

    total = count_within_budget(issues.count_pages(Key("pk").eq(WORKSPACE), page_size=2), max_pages=2)

    assert total == ListTotal.at_least(4)
    reads.assert_operations({"Query": 2})


def test_count_within_budget_refuses_an_empty_budget() -> None:
    """A budget of no pages could never answer anything."""
    with pytest.raises(ValueError, match="max_pages"):
        count_within_budget(lambda _cursor: PageResult(items=[1], next_cursor=None), max_pages=0)


def test_backfill_creates_and_repairs_rows_in_the_order_given(
    tables: tuple[Repository, Repository], reads: DynamoDBReads
) -> None:
    """A backfill recounts each row with iter_all and writes it, bumping the version."""
    issues, counters = tables
    issues.put_many([issue(number) for number in range(3)])
    marker = {"workspace_id": WORKSPACE, "counter_key": "count#marker"}
    counters.put({**COUNTER, "total": 99, "status#gone": 4, "version": 5})
    written: list[str] = []

    def count_issues() -> dict[str, int]:
        written.append("issues")
        return {"total": recount(issues.query_pages(Key("pk").eq(WORKSPACE)), reason="completeness-check")}

    def mark() -> dict[str, int]:
        written.append("marker")
        return {"seeded": 1}

    rows = CounterTable(counters).backfill([BackfillRow(COUNTER, count_issues), BackfillRow(marker, mark)])

    stored = CounterTable(counters).read(COUNTER)
    assert written == ["issues", "marker"]
    assert [row.version for row in rows] == [6, 1]
    assert stored is not None
    assert stored.values == {"total": 3}
    assert stored.version == 6
    assert CounterTable(counters).read_total(marker, attribute="seeded") == ListTotal.exact(1)


def test_backfill_retries_when_a_change_lands_between_read_and_write(
    tables: tuple[Repository, Repository], reads: DynamoDBReads
) -> None:
    """A concurrent change fails the version check, and the row is recounted and written again."""
    issues, counters = tables
    seed(counters, total=0)
    table = CounterTable(counters)
    attempts: list[int] = []

    def racing_count() -> dict[str, int]:
        attempts.append(1)
        if len(attempts) == 1:
            table.apply([issues.put_action(issue(1))], [CounterChange(COUNTER, {"total": 1})])
        return {"total": recount(issues.query_pages(Key("pk").eq(WORKSPACE)), reason="completeness-check")}

    rows = table.backfill([BackfillRow(COUNTER, racing_count)])

    assert len(attempts) == 2
    assert rows[0].version == 3
    assert table.read_total(COUNTER) == ListTotal.exact(1)


def test_backfill_raises_the_conflict_after_its_last_attempt(tables: tuple[Repository, Repository]) -> None:
    """A row that conflicts on every attempt raises rather than looping."""
    issues, counters = tables
    seed(counters, total=0)
    table = CounterTable(counters)

    def always_racing() -> dict[str, int]:
        table.apply(
            [issues.put_action(issue(len(issues.query(Key("pk").eq(WORKSPACE)).items)))],
            [CounterChange(COUNTER, {"total": 1})],
        )
        return {"total": 0}

    with pytest.raises(ConditionFailed):
        table.backfill([BackfillRow(COUNTER, always_racing)], max_attempts=2)


def test_recount_needs_a_full_fetch_reason(tables: tuple[Repository, Repository]) -> None:
    """A recount without a known reason fails before it reads a page."""
    issues, _ = tables
    bogus: Any = "because"
    reason: FullFetchReason = bogus

    with count_dynamodb_reads() as recorded, pytest.raises(ValueError, match="FullFetchReason"):
        recount(issues.query_pages(Key("pk").eq(WORKSPACE)), reason=reason)
    assert recorded.count == 0


def test_the_listing_module_never_scans() -> None:
    """No code path in the module reaches a Scan: it names neither `scan` nor `scan_pages`."""
    source = inspect.getsource(webbpulse.listing)

    assert ".scan(" not in source
    assert "scan_pages" not in source
