"""Tests for `webbpulse.testing.count_dynamodb_reads` and the `dynamodb_reads` fixture.

Each read operation is driven against a moto table, and a FastAPI endpoint that reads once
per item is held to a budget its batched twin meets.
"""

from __future__ import annotations

import functools
from collections import Counter
from collections.abc import Sequence
from typing import Any

import boto3
import pytest
from fastapi import FastAPI

from webbpulse.dynamodb import Repository, gather_reads
from webbpulse.testing import (
    DynamoDBRead,
    DynamoDBReads,
    assert_reads_constant,
    count_dynamodb_reads,
    create_table,
)

_TABLE = "items"
_OTHER = "others"
_IDS = [f"i{number}" for number in range(5)]


@pytest.fixture
def client(dynamodb_resource: Any) -> Any:
    """A low-level client over two hash-keyed moto tables, `items` holding five rows with a GSI on `owner`."""
    create_table(
        dynamodb_resource,
        _TABLE,
        hash_key="id",
        attribute_definitions=[{"AttributeName": "owner", "AttributeType": "S"}],
        global_secondary_indexes=[
            {
                "IndexName": "by-owner",
                "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
    )
    create_table(dynamodb_resource, _OTHER, hash_key="id")
    low_level = boto3.client("dynamodb", region_name="us-west-2")
    for item_id in _IDS:
        low_level.put_item(TableName=_TABLE, Item={"id": {"S": item_id}, "owner": {"S": "o"}})
    low_level.put_item(TableName=_OTHER, Item={"id": {"S": "x"}})
    return low_level


def _key(item_id: str) -> dict[str, Any]:
    """The low-level key of one `items` row."""
    return {"id": {"S": item_id}}


def test_get_item_counts_one_read_of_one_key(client: Any) -> None:
    """A `GetItem` records one read naming its table and one key."""
    with count_dynamodb_reads() as reads:
        client.get_item(TableName=_TABLE, Key=_key("i0"))
    assert reads.calls == [DynamoDBRead("GetItem", (_TABLE,), 1)]
    assert reads.count == 1
    assert reads.keys == 1


def test_batch_get_item_counts_the_call_and_every_key_across_tables(client: Any) -> None:
    """A `BatchGetItem` is one read whose key count spans every table it names."""
    with count_dynamodb_reads() as reads:
        client.batch_get_item(
            RequestItems={
                _TABLE: {"Keys": [_key(item_id) for item_id in _IDS[:3]]},
                _OTHER: {"Keys": [{"id": {"S": "x"}}]},
            }
        )
    assert reads.calls == [DynamoDBRead("BatchGetItem", (_TABLE, _OTHER), 4)]
    assert reads.keys == 4


def test_query_counts_one_read_per_page(client: Any) -> None:
    """A paginated `Query` records one read for each page it fetches, with its index."""
    paginator = client.get_paginator("query")
    pages = paginator.paginate(
        TableName=_TABLE,
        IndexName="by-owner",
        KeyConditionExpression="#o = :o",
        ExpressionAttributeNames={"#o": "owner"},
        ExpressionAttributeValues={":o": {"S": "o"}},
        Limit=2,
    )
    with count_dynamodb_reads() as reads:
        fetched = sum(len(page["Items"]) for page in pages)
    assert fetched == len(_IDS)
    assert reads.by_operation() == {"Query": 3}
    assert all(call == DynamoDBRead("Query", (_TABLE,), 0, "by-owner") for call in reads.calls)


def test_scan_counts_one_read_per_page(client: Any) -> None:
    """A paginated `Scan` records one read for each page, on the base table."""
    pages = client.get_paginator("scan").paginate(TableName=_TABLE, Limit=3)
    with count_dynamodb_reads() as reads:
        list(pages)
    assert reads.by_operation() == {"Scan": 2}
    assert reads.of("Scan")[0] == DynamoDBRead("Scan", (_TABLE,), 0)


def test_transact_get_items_counts_one_read_of_every_key(client: Any) -> None:
    """A `TransactGetItems` is one read naming each table once and counting every key."""
    with count_dynamodb_reads() as reads:
        client.transact_get_items(
            TransactItems=[
                {"Get": {"TableName": _TABLE, "Key": _key("i0")}},
                {"Get": {"TableName": _TABLE, "Key": _key("i1")}},
                {"Get": {"TableName": _OTHER, "Key": {"id": {"S": "x"}}}},
            ]
        )
    assert reads.calls == [DynamoDBRead("TransactGetItems", (_TABLE, _OTHER), 3)]


def test_writes_and_describes_are_not_reads(client: Any) -> None:
    """Only read operations are recorded."""
    with count_dynamodb_reads() as reads:
        client.put_item(TableName=_TABLE, Item={"id": {"S": "new"}})
        client.delete_item(TableName=_TABLE, Key=_key("new"))
        client.describe_table(TableName=_TABLE)
    assert reads.calls == []
    assert reads.describe() == "no DynamoDB reads"
    reads.assert_at_most(0)


def test_repository_and_table_resource_reads_are_counted(client: Any) -> None:
    """Reads through a `Repository` and a boto3 `Table` are seen like bare client calls."""
    assert client is not None
    repository = Repository(_TABLE, prefix="")
    with count_dynamodb_reads() as reads:
        repository.get({"id": "i0"})
        found = repository.get_many(_IDS)
    assert set(found) == set(_IDS)
    reads.assert_operations({"GetItem": 1, "BatchGetItem": 1})
    assert reads.keys == 1 + len(_IDS)


def test_blocks_nest_and_stop_recording_on_exit(client: Any) -> None:
    """An outer block sees the inner block's reads, and neither records after it exits."""
    with count_dynamodb_reads() as outer:
        client.get_item(TableName=_TABLE, Key=_key("i0"))
        with count_dynamodb_reads() as inner:
            client.get_item(TableName=_TABLE, Key=_key("i1"))
    client.get_item(TableName=_TABLE, Key=_key("i2"))
    assert outer.count == 2
    assert inner.count == 1


def test_the_fixture_counts_the_test(client: Any, dynamodb_reads: DynamoDBReads) -> None:
    """The `dynamodb_reads` fixture records reads made in the test body."""
    before = dynamodb_reads.count
    client.get_item(TableName=_TABLE, Key=_key("i0"))
    assert dynamodb_reads.count == before + 1


def _items_app(*, batched: bool, ids: Sequence[str] = _IDS) -> FastAPI:
    """An app whose `/items` endpoint loads every row by id, one by one or in one batch."""
    app = FastAPI()
    repository = Repository(_TABLE, prefix="")

    @app.get("/items")
    def list_items() -> list[str]:
        """Return the ids of the rows the endpoint found."""
        if batched:
            return sorted(repository.get_many(ids))
        return sorted(item["id"] for item_id in ids if (item := repository.get({"id": item_id})) is not None)

    return app


def test_an_n_plus_one_endpoint_fails_with_every_read_listed(client: Any, test_client: Any) -> None:
    """An endpoint that reads once per item breaks its budget with a readable list of calls."""
    assert client is not None
    http = test_client(_items_app(batched=False))
    with count_dynamodb_reads() as reads:
        assert http.get("/items").json() == _IDS
    with pytest.raises(AssertionError) as failure:
        reads.assert_at_most(1)
    message = str(failure.value)
    assert message.startswith("made 5 DynamoDB reads, over the budget of 1:\n")
    assert "  1. GetItem items\n" in message
    assert "  5. GetItem items\n" in message
    assert message.endswith("Repeated reads, a possible N+1:\n  GetItem items x5")
    with pytest.raises(AssertionError, match="made 5 DynamoDB GetItem calls, over the budget of 0"):
        reads.assert_at_most(0, operation="GetItem")
    with pytest.raises(AssertionError, match=r"GetItem: expected 0, got 5; BatchGetItem: expected 1, got 0"):
        reads.assert_operations({"GetItem": 0, "BatchGetItem": 1})


def test_the_batched_endpoint_meets_the_budget(client: Any, test_client: Any) -> None:
    """The same endpoint reading in one `BatchGetItem` passes the budget the N+1 one broke."""
    assert client is not None
    http = test_client(_items_app(batched=True))
    with count_dynamodb_reads() as reads:
        assert http.get("/items").json() == _IDS
    reads.assert_at_most(1)
    reads.assert_operations({"GetItem": 0, "BatchGetItem": 1})
    assert reads.describe() == "  1. BatchGetItem items (5 keys)"


def test_describe_names_the_index() -> None:
    """A read's line names its index when it has one."""
    reads = DynamoDBReads([DynamoDBRead("Query", ("items",), 0, "by-owner")])
    assert reads.describe() == "  1. Query items index by-owner"


def test_bad_arguments_are_refused() -> None:
    """A negative budget or a non-read operation is a mistake in the test, not a pass."""
    reads = DynamoDBReads()
    with pytest.raises(ValueError, match="budget must be zero or more"):
        reads.assert_at_most(-1)
    with pytest.raises(ValueError, match="'PutItem' is not a DynamoDB read operation"):
        reads.assert_at_most(1, operation="PutItem")
    with pytest.raises(ValueError, match="'PutItem' is not a DynamoDB read operation"):
        reads.assert_operations({"PutItem": 0})


def _seeded_request(client: Any, test_client: Any, *, batched: bool) -> Any:
    """A `run(size)` for `assert_reads_constant` that seeds `size` rows and requests `/items`."""

    def run(size: int) -> None:
        """Seed `size` rows and load them all through the endpoint."""
        ids = [f"s{number}" for number in range(size)]
        for item_id in ids:
            client.put_item(TableName=_TABLE, Item={"id": {"S": item_id}, "owner": {"S": "o"}})
        assert test_client(_items_app(batched=batched, ids=ids)).get("/items").json() == sorted(ids)

    return run


def test_reads_that_grow_with_the_fixture_fail_the_scaling_check(client: Any, test_client: Any) -> None:
    """An N+1 endpoint makes more `GetItem` calls over a larger fixture, and that fails."""
    with pytest.raises(AssertionError) as failure:
        assert_reads_constant(_seeded_request(client, test_client, batched=False), sizes=(2, 6))
    message = str(failure.value)
    assert message.startswith("DynamoDB reads grew with the fixture size (GetItem: 2 -> 6):\n")
    assert message.endswith("Repeated reads, a possible N+1:\n  GetItem items x6")


def test_batched_reads_pass_the_scaling_check(client: Any, test_client: Any) -> None:
    """A batched endpoint makes one `BatchGetItem` at every size and passes."""
    runs = assert_reads_constant(_seeded_request(client, test_client, batched=True), sizes=(1, 4, 9))
    assert [run.by_operation() for run in runs] == [{"BatchGetItem": 1}] * 3
    assert [run.keys for run in runs] == [1, 4, 9]


def test_the_scaling_check_refuses_sizes_that_do_not_grow() -> None:
    """Fewer than two sizes, or sizes that do not increase, cannot show growth."""
    for sizes in [(4,), (4, 4), (8, 2)]:
        with pytest.raises(ValueError, match="sizes must be at least two strictly increasing counts"):
            assert_reads_constant(lambda _size: None, sizes=sizes)


def test_a_budget_can_be_held_per_table() -> None:
    """`table` counts only the reads naming that table."""
    reads = DynamoDBReads(
        [
            DynamoDBRead("GetItem", ("items",), 1),
            DynamoDBRead("GetItem", ("items",), 1),
            DynamoDBRead("BatchGetItem", ("items", "others"), 2),
        ]
    )
    reads.assert_at_most(1, table="others")
    with pytest.raises(AssertionError, match="made 3 DynamoDB reads of items, over the budget of 2"):
        reads.assert_at_most(2, table="items")
    with pytest.raises(AssertionError, match="made 2 DynamoDB GetItem calls of items, over the budget of 1"):
        reads.assert_at_most(1, operation="GetItem", table="items")


def test_the_stup_counter_names_read_the_same_record(client: Any) -> None:
    """`total`, `operations` and `snapshot()` match the names STUP-1009's own counter used."""
    with count_dynamodb_reads() as reads:
        client.get_item(TableName=_TABLE, Key=_key("i0"))
        client.get_item(TableName=_TABLE, Key=_key("i1"))
        client.scan(TableName=_TABLE)
    assert reads.total == reads.count == 3
    assert reads.operations == Counter({"GetItem": 2, "Scan": 1})
    assert reads.snapshot() == {"GetItem": 2, "Scan": 1}


def test_reads_on_worker_threads_are_counted(client: Any) -> None:
    """Reads fanned out by `gather_reads` on its thread pool land in the block's record."""
    repository = Repository(_TABLE, prefix="")
    with count_dynamodb_reads() as reads:
        found = gather_reads([functools.partial(repository.get, {"id": item_id}) for item_id in _IDS])
    assert client is not None
    assert all(item is not None for item in found)
    assert reads.snapshot() == {"GetItem": len(_IDS)}
