"""Tests for `Repository.update_attributes`, its transaction form, `count`, and unlimited pages.

These cover what CarModPicker's repository still built by hand (PLAT-342): one update that
sets some attributes and removes others atomically, a `Select=COUNT` query across pages,
and a single page with no `Limit`.
"""

from __future__ import annotations

from typing import Any

import pytest
from boto3.dynamodb.conditions import Attr, Key

from webbpulse.dynamodb import ConditionFailed, ReadOnlyTable, Repository, TransactionCanceled
from webbpulse.testing import create_table

TABLE = "threads"


@pytest.fixture
def threads(dynamodb_resource: Any) -> Repository:
    """A repository over a composite-key table inside the moto mock."""
    create_table(dynamodb_resource, TABLE, range_key="sk")
    return Repository(TABLE, prefix="")


def seed(repo: Repository, count: int, *, pk: str = "t1") -> None:
    """Write `count` rows under one partition, each with a body and a sparse `unread` marker."""
    repo.put_many([{"pk": pk, "sk": f"{index:04d}", "body": "x" * 100, "unread": "1"} for index in range(count)])


def test_update_attributes_sets_and_removes_in_one_write(threads: Repository) -> None:
    """The set attributes are stored, the removed ones are gone, and the stored item is returned."""
    threads.put({"pk": "t1", "sk": "a", "name": "old", "unread": "1", "note": "n"})

    stored = threads.update_attributes(
        {"pk": "t1", "sk": "a"}, set_values={"name": "new", "status": "open"}, remove_names=["unread", "note"]
    )

    assert stored == {"pk": "t1", "sk": "a", "name": "new", "status": "open"}
    assert threads.get({"pk": "t1", "sk": "a"}) == stored


def test_update_attributes_with_only_one_side(threads: Repository) -> None:
    """Only setting or only removing is a valid update on its own."""
    threads.put({"pk": "t1", "sk": "a", "unread": "1"})
    assert threads.update_attributes({"pk": "t1", "sk": "a"}, set_values={"size": 2}) == {
        "pk": "t1",
        "sk": "a",
        "unread": "1",
        "size": 2,
    }
    assert threads.update_attributes({"pk": "t1", "sk": "a"}, remove_names=["unread", "unread"]) == {
        "pk": "t1",
        "sk": "a",
        "size": 2,
    }


def test_update_attributes_with_nothing_to_do_is_not_a_call(threads: Repository) -> None:
    """An empty update returns None and writes nothing, so a missing item is not created."""
    assert threads.update_attributes({"pk": "t1", "sk": "a"}) is None
    assert threads.get({"pk": "t1", "sk": "a"}) is None


def test_setting_and_removing_one_name_is_refused(threads: Repository) -> None:
    """DynamoDB rejects two operations on one path, so the call refuses before sending."""
    with pytest.raises(ValueError, match="name"):
        threads.update_attributes({"pk": "t1", "sk": "a"}, set_values={"name": "x"}, remove_names=["name"])


def test_update_attributes_condition_cannot_collide_with_the_aliases(threads: Repository) -> None:
    """An `Attr` condition's generated placeholders sit beside the update's own aliases."""
    threads.put({"pk": "t1", "sk": "a", "name": "old", "unread": "1"})
    with pytest.raises(ConditionFailed):
        threads.update_attributes(
            {"pk": "t1", "sk": "a"}, set_values={"name": "new"}, condition=Attr("name").eq("something else")
        )
    threads.update_attributes(
        {"pk": "t1", "sk": "a"},
        set_values={"name": "new"},
        remove_names=["unread"],
        condition=Attr("pk").exists() & Attr("name").eq("old"),
    )
    assert threads.get({"pk": "t1", "sk": "a"}) == {"pk": "t1", "sk": "a", "name": "new"}


def test_update_attributes_action_applies_inside_a_transaction(threads: Repository) -> None:
    """The action form sets and removes atomically and honours its condition."""
    threads.put({"pk": "t1", "sk": "a", "name": "old", "unread": "1"})

    threads.transact_write(
        [
            threads.update_attributes_action(
                {"pk": "t1", "sk": "a"},
                set_values={"name": "new"},
                remove_names=["unread"],
                condition=Attr("pk").exists(),
            )
        ]
    )
    assert threads.get({"pk": "t1", "sk": "a"}) == {"pk": "t1", "sk": "a", "name": "new"}

    with pytest.raises(TransactionCanceled) as caught:
        threads.transact_write(
            [
                threads.update_attributes_action(
                    {"pk": "t1", "sk": "missing"}, set_values={"name": "x"}, condition=Attr("pk").exists()
                )
            ]
        )
    assert caught.value.conditional_check_failed


def test_an_empty_update_action_is_refused(threads: Repository) -> None:
    """A transaction cannot carry an empty update, so building one is an error."""
    with pytest.raises(ValueError):
        threads.update_attributes_action({"pk": "t1", "sk": "a"})


def test_a_read_only_repository_refuses_the_new_writes(dynamodb_resource: Any) -> None:
    """Both new writes are guarded like every other write."""
    create_table(dynamodb_resource, TABLE, range_key="sk")
    repo = Repository(TABLE, prefix="", read_only=True)
    with pytest.raises(ReadOnlyTable):
        repo.update_attributes({"pk": "t1", "sk": "a"}, set_values={"name": "x"})
    with pytest.raises(ReadOnlyTable):
        repo.update_attributes_action({"pk": "t1", "sk": "a"}, set_values={"name": "x"})


def test_count_covers_only_the_asked_partition(threads: Repository) -> None:
    """The count includes every row of the asked partition and nothing from another."""
    seed(threads, 30, pk="t1")
    seed(threads, 4, pk="t2")
    assert threads.count(Key("pk").eq("t1")) == 30
    assert threads.count(Key("pk").eq("t2") & Key("sk").begins_with("000")) == 4
    assert threads.count(Key("pk").eq("none")) == 0


def test_count_applies_a_filter(threads: Repository) -> None:
    """A filter narrows the count to the items it keeps."""
    seed(threads, 5)
    threads.remove_attributes({"pk": "t1", "sk": "0001"}, ["unread"])
    assert threads.count(Key("pk").eq("t1"), filter_expression=Attr("unread").exists()) == 4


def test_count_follows_last_evaluated_key(threads: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each page's count is summed and the walk resumes from each LastEvaluatedKey."""
    responses: list[dict[str, Any]] = [
        {"Count": 2, "LastEvaluatedKey": {"pk": "t1", "sk": "0001"}},
        {"Count": 3},
    ]
    calls: list[dict[str, Any]] = []

    def fake_query(**kwargs: Any) -> dict[str, Any]:
        """Answer the scripted pages in order, recording each request."""
        calls.append(dict(kwargs))
        return responses[len(calls) - 1]

    monkeypatch.setattr(threads.table, "query", fake_query)
    assert threads.count(Key("pk").eq("t1"), index_name="by-x") == 5
    assert [call.get("ExclusiveStartKey") for call in calls] == [None, {"pk": "t1", "sk": "0001"}]
    assert all(call["Select"] == "COUNT" and call["IndexName"] == "by-x" for call in calls)


def test_a_query_with_no_limit_sends_no_limit(threads: Repository) -> None:
    """`limit=None` omits `Limit`, while the default still sends the default page size."""
    seed(threads, 120)
    page = threads.query(Key("pk").eq("t1"), limit=None)
    assert len(page.items) == 120
    assert not page.has_more
    assert len(threads.query(Key("pk").eq("t1")).items) == 100


def test_a_scan_with_no_limit_sends_no_limit(threads: Repository) -> None:
    """`limit=None` on a scan reads up to DynamoDB's own page cap."""
    seed(threads, 120)
    page = threads.scan(limit=None)
    assert len(page.items) == 120
    assert not page.has_more


def test_iterators_accept_an_unlimited_page_size(threads: Repository) -> None:
    """`page_size=None` walks with unlimited pages and still yields every item."""
    seed(threads, 120)
    assert len(list(threads.iter_query(Key("pk").eq("t1"), page_size=None))) == 120
    assert len(list(threads.iter_scan(page_size=None))) == 120


def test_count_stops_at_up_to(threads: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
    """`up_to` caps the result and each page asks for no more than the items still needed."""
    seed(threads, 30)
    limits: list[int] = []
    real_query = threads.table.query

    def recording_query(**kwargs: Any) -> dict[str, Any]:
        """Record each page's Limit and pass the call through."""
        limits.append(kwargs["Limit"])
        return dict(real_query(**kwargs))

    monkeypatch.setattr(threads.table, "query", recording_query)
    assert threads.count(Key("pk").eq("t1"), up_to=10) == 10
    assert limits == [10]
    assert threads.count(Key("pk").eq("t1"), up_to=50) == 30


def test_count_up_to_keeps_paging_past_filtered_pages(threads: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
    """A filter can leave a bounded page short, so the walk continues with a smaller Limit each page."""
    seed(threads, 10)
    for index in range(0, 10, 2):
        threads.remove_attributes({"pk": "t1", "sk": f"{index:04d}"}, ["unread"])
    limits: list[int] = []
    real_query = threads.table.query

    def recording_query(**kwargs: Any) -> dict[str, Any]:
        """Record each page's Limit and pass the call through."""
        limits.append(kwargs["Limit"])
        return dict(real_query(**kwargs))

    monkeypatch.setattr(threads.table, "query", recording_query)
    assert threads.count(Key("pk").eq("t1"), filter_expression=Attr("unread").exists(), up_to=3) == 3
    assert limits == [3, 2, 1]
    assert threads.count(Key("pk").eq("t1"), filter_expression=Attr("unread").exists(), up_to=9) == 5


def test_count_refuses_a_non_positive_up_to(threads: Repository) -> None:
    """An `up_to` below one has no useful meaning and is refused."""
    with pytest.raises(ValueError):
        threads.count(Key("pk").eq("t1"), up_to=0)


def test_count_sends_consistent_read_only_on_the_table(threads: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
    """`consistent` becomes ConsistentRead on the table and is left out on an index."""
    calls: list[dict[str, Any]] = []

    def fake_query(**kwargs: Any) -> dict[str, Any]:
        """Record the request and answer an empty last page."""
        calls.append(dict(kwargs))
        return {"Count": 0}

    monkeypatch.setattr(threads.table, "query", fake_query)
    threads.count(Key("pk").eq("t1"), consistent=True)
    threads.count(Key("pk").eq("t1"), index_name="by-x", consistent=True)
    assert calls[0]["ConsistentRead"] is True
    assert "ConsistentRead" not in calls[1]


def test_an_empty_conditional_update_is_refused(threads: Repository) -> None:
    """A condition with nothing to change would skip its check silently, so it is an error."""
    with pytest.raises(ValueError):
        threads.update_attributes({"pk": "t1", "sk": "a"}, condition=Attr("pk").exists())


def test_max_items_bounds_unlimited_pages(threads: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
    """With `page_size=None`, each page's Limit is what `max_items` still allows."""
    seed(threads, 30)
    limits: list[Any] = []
    real_query = threads.table.query
    real_scan = threads.table.scan

    def recording_query(**kwargs: Any) -> dict[str, Any]:
        """Record the query's Limit and pass the call through."""
        limits.append(kwargs.get("Limit"))
        return dict(real_query(**kwargs))

    def recording_scan(**kwargs: Any) -> dict[str, Any]:
        """Record the scan's Limit and pass the call through."""
        limits.append(kwargs.get("Limit"))
        return dict(real_scan(**kwargs))

    monkeypatch.setattr(threads.table, "query", recording_query)
    monkeypatch.setattr(threads.table, "scan", recording_scan)
    assert len(list(threads.iter_query(Key("pk").eq("t1"), page_size=None, max_items=7))) == 7
    assert len(list(threads.iter_scan(page_size=None, max_items=4))) == 4
    assert len(list(threads.iter_scan(page_size=None))) == 30
    assert limits == [7, 4, None]


@pytest.mark.parametrize("page_size", [None, 5])
def test_max_items_zero_sends_no_request(
    threads: Repository, monkeypatch: pytest.MonkeyPatch, page_size: int | None
) -> None:
    """`max_items=0` yields nothing and never calls DynamoDB, whatever the page size."""
    seed(threads, 3)

    def refuse(**kwargs: Any) -> dict[str, Any]:
        """Fail the test if any request is sent."""
        msg = f"unexpected request {kwargs}"
        raise AssertionError(msg)

    monkeypatch.setattr(threads.table, "query", refuse)
    monkeypatch.setattr(threads.table, "scan", refuse)
    assert list(threads.iter_query(Key("pk").eq("t1"), page_size=page_size, max_items=0)) == []
    assert list(threads.iter_scan(page_size=page_size, max_items=0)) == []


def test_a_negative_max_items_is_refused(threads: Repository) -> None:
    """A negative `max_items` raises instead of sending a negative Limit."""
    with pytest.raises(ValueError):
        list(threads.iter_query(Key("pk").eq("t1"), page_size=None, max_items=-1))
    with pytest.raises(ValueError):
        list(threads.iter_scan(page_size=None, max_items=-1))
