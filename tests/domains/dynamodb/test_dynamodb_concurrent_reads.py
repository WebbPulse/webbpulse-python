"""Tests for the bounded-concurrency reads in `webbpulse.dynamodb`: `gather_reads` and `query_many`.

The bound is proven with a barrier the size of the bound: the reads can only pass it if that
many run at once, and the set of worker threads shows no more ever did.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from decimal import Decimal
from functools import partial
from typing import Any, Final

import pytest
from boto3.dynamodb.conditions import Attr

from webbpulse.dynamodb import (
    DEFAULT_READ_CONCURRENCY,
    MAX_READ_CONCURRENCY,
    Repository,
    gather_reads,
)
from webbpulse.testing import create_table

BARRIER_TIMEOUT: Final = 10.0

REQUEST_ID: ContextVar[str] = ContextVar("request_id", default="unset")


class ReadFailedError(RuntimeError):
    """A read that failed on purpose, carrying which read it was."""


def _barrier_read(barrier: threading.Barrier, threads: set[int], lock: threading.Lock, index: int) -> int:
    """Record the running thread, wait at `barrier`, and answer `index`.

    Args:
        barrier: The barrier every read waits at.
        threads: The set the running thread's id is added to.
        lock: Guards `threads`.
        index: The value to answer.

    Returns:
        `index`.
    """
    with lock:
        threads.add(threading.get_ident())
    barrier.wait()
    return index


def _sleep_then(seconds: float, value: int) -> int:
    """Sleep and then answer `value`.

    Args:
        seconds: How long to sleep.
        value: The value to answer.

    Returns:
        `value`.
    """
    time.sleep(seconds)
    return value


def _fail(message: str) -> int:
    """Raise `ReadFailedError` with `message`.

    Args:
        message: The error message.

    Raises:
        ReadFailedError: Always.
    """
    raise ReadFailedError(message)


def test_gather_reads_returns_results_in_input_order() -> None:
    """Results come back at each call's input position, not in completion order."""
    calls = [partial(_sleep_then, (10 - index) * 0.005, index) for index in range(10)]

    assert gather_reads(calls) == list(range(10)), "the later calls finish first but must stay in place"


def test_gather_reads_runs_no_more_than_the_bound_at_once() -> None:
    """With a bound of 3, reads run three at a time on three threads."""
    bound = 3
    barrier = threading.Barrier(bound, timeout=BARRIER_TIMEOUT)
    threads: set[int] = set()
    lock = threading.Lock()
    calls = [partial(_barrier_read, barrier, threads, lock, index) for index in range(bound * 3)]

    assert gather_reads(calls, max_concurrency=bound) == list(range(bound * 3))
    assert len(threads) == bound, f"exactly {bound} worker threads must run the reads, saw {len(threads)}"


def test_gather_reads_caps_the_bound() -> None:
    """A bound above `MAX_READ_CONCURRENCY` is capped to it."""
    barrier = threading.Barrier(MAX_READ_CONCURRENCY, timeout=BARRIER_TIMEOUT)
    threads: set[int] = set()
    lock = threading.Lock()
    calls = [partial(_barrier_read, barrier, threads, lock, index) for index in range(MAX_READ_CONCURRENCY * 2)]

    gather_reads(calls, max_concurrency=MAX_READ_CONCURRENCY * 4)

    assert len(threads) == MAX_READ_CONCURRENCY, f"the pool must stop at {MAX_READ_CONCURRENCY} threads"


def test_gather_reads_defaults_to_eight_at_once() -> None:
    """The default bound is `DEFAULT_READ_CONCURRENCY`, which is 8."""
    assert DEFAULT_READ_CONCURRENCY == 8
    barrier = threading.Barrier(DEFAULT_READ_CONCURRENCY, timeout=BARRIER_TIMEOUT)
    threads: set[int] = set()
    lock = threading.Lock()
    calls = [partial(_barrier_read, barrier, threads, lock, index) for index in range(DEFAULT_READ_CONCURRENCY * 2)]

    gather_reads(calls)

    assert len(threads) == DEFAULT_READ_CONCURRENCY


def test_gather_reads_raises_the_first_failure_in_input_order_and_cancels_nothing() -> None:
    """The earliest failing call's error is raised, and every other call still runs."""
    finished = threading.Event()

    def slow_read() -> int:
        """Finish after the failures, and record that it did.

        Returns:
            Zero.
        """
        time.sleep(0.05)
        finished.set()
        return 0

    calls: list[Callable[[], int]] = [
        partial(_sleep_then, 0.0, 1),
        partial(_fail, "first"),
        partial(_fail, "second"),
        slow_read,
    ]

    with pytest.raises(ReadFailedError, match=r"^first$"):
        gather_reads(calls, max_concurrency=2)
    assert finished.is_set(), "a call queued behind the failures must still run to completion"


def test_gather_reads_raises_a_single_calls_failure() -> None:
    """One call runs inline, and its failure propagates."""
    with pytest.raises(ReadFailedError, match="only"):
        gather_reads([partial(_fail, "only")])


def test_gather_reads_with_no_calls_returns_an_empty_list() -> None:
    """No calls is no work and no pool."""
    assert gather_reads([]) == []


@pytest.mark.parametrize("bound", [0, -1])
def test_gather_reads_rejects_a_bound_below_one(bound: int) -> None:
    """A bound below one is a caller error, raised before any read runs."""
    ran: list[int] = []
    with pytest.raises(ValueError, match="max_concurrency"):
        gather_reads([partial(ran.append, 1), partial(ran.append, 2)], max_concurrency=bound)
    assert ran == [], "no read may run when the bound is rejected"


def test_gather_reads_carries_the_callers_context_into_each_read() -> None:
    """Context variables set by the caller, such as log context, are visible in every read."""
    token = REQUEST_ID.set("req-123")
    try:
        seen = gather_reads([REQUEST_ID.get for _ in range(4)])
    finally:
        REQUEST_ID.reset(token)

    assert seen == ["req-123"] * 4


@pytest.fixture
def reactions(dynamodb_resource: Any) -> Repository:
    """A repository over a `reactions` table keyed by `pk` and `sk`, with an index on `owner`."""
    create_table(
        dynamodb_resource,
        "reactions",
        range_key="sk",
        attribute_definitions=[
            {"AttributeName": "owner", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        global_secondary_indexes=[
            {
                "IndexName": "owner-index",
                "KeySchema": [
                    {"AttributeName": "owner", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
    )
    repository = Repository("reactions", prefix="", region_name="us-west-2")
    for target, count in (("t-1", 5), ("t-2", 3), ("t-3", 1)):
        for index in range(count):
            repository.put(
                {
                    "pk": target,
                    "sk": f"r-{index:02d}",
                    "owner": f"o-{target}",
                    "n": index,
                    "kind": "even" if index % 2 == 0 else "odd",
                }
            )
    return repository


def test_query_many_reads_every_page_of_each_partition(reactions: Repository) -> None:
    """With one item per page, every partition is still read whole and in sort key order."""
    result = reactions.query_many(
        ["t-1", "t-2", "t-3"], partition_key="pk", reason="client-side-aggregate", page_size=1
    )

    assert {target: [item["sk"] for item in items] for target, items in result.items()} == {
        "t-1": ["r-00", "r-01", "r-02", "r-03", "r-04"],
        "t-2": ["r-00", "r-01", "r-02"],
        "t-3": ["r-00"],
    }


def test_query_many_keys_results_in_input_order_and_collapses_duplicates(reactions: Repository) -> None:
    """The result follows the order values were first given, each value once."""
    result = reactions.query_many(
        ["t-3", "t-1", "t-3", "t-2", "t-1"], partition_key="pk", reason="client-side-aggregate"
    )

    assert list(result) == ["t-3", "t-1", "t-2"]


def test_query_many_maps_an_empty_partition_to_an_empty_list(reactions: Repository) -> None:
    """A value with no items is present with no items, so the caller need not check membership."""
    assert reactions.query_many(["t-9", "t-3"], partition_key="pk", reason="client-side-aggregate") == {
        "t-9": [],
        "t-3": [{"pk": "t-3", "sk": "r-00", "owner": "o-t-3", "n": Decimal(0), "kind": "even"}],
    }


def test_query_many_drops_blank_values_and_answers_nothing_for_no_values(reactions: Repository) -> None:
    """Empty strings are never sent, and no values means no queries and an empty dict."""
    assert reactions.query_many([], partition_key="pk", reason="client-side-aggregate") == {}
    assert reactions.query_many(["", ""], partition_key="pk", reason="client-side-aggregate") == {}
    assert list(reactions.query_many(["", "t-2"], partition_key="pk", reason="client-side-aggregate")) == ["t-2"]


def test_query_many_applies_the_query_options_to_every_partition(reactions: Repository) -> None:
    """The index, filter, bound, order and projection apply to each partition's query."""
    result = reactions.query_many(
        ["o-t-1", "o-t-2"],
        partition_key="owner",
        reason="client-side-aggregate",
        index_name="owner-index",
        filter_expression=Attr("kind").eq("even"),
        max_items=2,
        ascending=False,
        projection="sk",
        page_size=1,
    )

    assert result == {
        "o-t-1": [{"sk": "r-04"}, {"sk": "r-02"}],
        "o-t-2": [{"sk": "r-02"}, {"sk": "r-00"}],
    }


def test_query_many_rejects_a_negative_max_items(reactions: Repository) -> None:
    """A negative per-partition bound is a caller error."""
    with pytest.raises(ValueError, match="max_items"):
        reactions.query_many(["t-1"], partition_key="pk", reason="client-side-aggregate", max_items=-1)


def test_query_many_propagates_a_failed_query(reactions: Repository) -> None:
    """A query DynamoDB rejects raises out of `query_many`."""
    from botocore.exceptions import ClientError  # noqa: PLC0415

    with pytest.raises(ClientError):
        reactions.query_many(
            ["t-1", "t-2"], partition_key="pk", reason="client-side-aggregate", index_name="missing-index"
        )


def test_query_many_renders_compound_filters_for_each_concurrent_query(reactions: Repository) -> None:
    """Concurrent queries with a compound filter each get a correct expression and answer."""
    for _ in range(5):
        result = reactions.query_many(
            ["t-1", "t-2", "t-3"],
            partition_key="pk",
            reason="client-side-aggregate",
            filter_expression=Attr("kind").eq("odd") & Attr("n").gte(1),
            max_concurrency=MAX_READ_CONCURRENCY,
        )
        assert {key: [item["sk"] for item in items] for key, items in result.items()} == {
            "t-1": ["r-01", "r-03"],
            "t-2": ["r-01"],
            "t-3": [],
        }


def test_query_many_works_on_a_read_only_repository(reactions: Repository) -> None:
    """`query_many` is a read, so a repository built with `read_only=True` serves it."""
    read_only = Repository("reactions", prefix="", region_name="us-west-2", read_only=True)

    assert [
        item["sk"] for item in read_only.query_many(["t-2"], partition_key="pk", reason="client-side-aggregate")["t-2"]
    ] == ["r-00", "r-01", "r-02"]


def test_query_many_needs_a_reason_because_it_reads_every_page(reactions: Repository) -> None:
    """`query_many` walks every page, so it refuses to run without a known reason."""
    with pytest.raises(TypeError, match="reason"):
        reactions.query_many(["t-1"], partition_key="pk")  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="FullFetchReason"):
        reactions.query_many(["t-1"], partition_key="pk", reason="just-because")  # type: ignore[arg-type]
