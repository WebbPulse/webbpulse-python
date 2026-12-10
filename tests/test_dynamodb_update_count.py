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


def test_count_covers_every_page_of_a_partition(threads: Repository) -> None:
    """The count spans more rows than one response returns, and only the asked partition."""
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


def test_a_query_with_no_limit_sends_no_limit(threads: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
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
