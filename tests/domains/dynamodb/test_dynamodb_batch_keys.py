"""Tests for key de-duplication in `Repository.batch_get` and for `Repository.get_many_by_keys`.

`BatchGetItem` rejects a request naming the same key twice, so these record what is actually
sent through the moto client as well as what comes back.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

import pytest

import webbpulse.dynamodb as module
from webbpulse.dynamodb import BATCH_GET_LIMIT, Repository
from webbpulse.testing import create_table

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.client import DynamoDBClient
    from mypy_boto3_dynamodb.type_defs import BatchGetItemOutputTypeDef, KeysAndAttributesUnionTypeDef

ROWS = "team-rows"


class RecordingClient:
    """A client that records every `batch_get_item` request and passes it to the real client."""

    def __init__(self, client: DynamoDBClient) -> None:
        """Wrap `client`.

        Args:
            client: The moto-backed DynamoDB client to delegate to.
        """
        self._client = client
        self.requests: list[list[Mapping[str, object]]] = []

    def batch_get_item(self, *, RequestItems: Mapping[str, KeysAndAttributesUnionTypeDef]) -> BatchGetItemOutputTypeDef:
        """Record the keys of the request and send it.

        Args:
            RequestItems: The `BatchGetItem` request, one entry per table.

        Returns:
            The real client's response.
        """
        self.requests.append(list(RequestItems[ROWS]["Keys"]))
        return self._client.batch_get_item(RequestItems=RequestItems)


@pytest.fixture
def rows(dynamodb_resource: Any) -> Repository:
    """A composite-key table of per-team rows: `workspace_id` and a numeric `team`."""
    create_table(
        dynamodb_resource,
        ROWS,
        hash_key="workspace_id",
        range_key="team",
        attribute_definitions=[
            {"AttributeName": "workspace_id", "AttributeType": "S"},
            {"AttributeName": "team", "AttributeType": "N"},
        ],
    )
    repository = Repository(ROWS, prefix="", region_name="us-west-2")
    repository.put_many(
        [
            {"workspace_id": workspace, "team": team, "label": f"{workspace}/{team}"}
            for workspace in ("w-1", "w-2")
            for team in range(150)
        ]
    )
    return repository


@pytest.fixture
def recorder(rows: Repository, monkeypatch: pytest.MonkeyPatch) -> RecordingClient:
    """Route the repository's batch reads through a `RecordingClient` over the moto client."""
    resource = module._resource(None, None)
    recording = RecordingClient(resource.meta.client)

    class RecordingResource:
        """Just enough of the service resource to hand back the recorder as `meta.client`."""

        meta = type("Meta", (), {"client": recording})()

    monkeypatch.setattr(module, "_resource", lambda *args, **kwargs: RecordingResource())
    return recording


def test_batch_get_sends_a_repeated_key_once(rows: Repository, recorder: RecordingClient) -> None:
    """A key named twice, in any attribute order, is sent once and its item returned once."""
    found = rows.batch_get(
        [
            {"workspace_id": "w-1", "team": 1},
            {"team": 1, "workspace_id": "w-1"},
            {"workspace_id": "w-1", "team": 2},
            {"workspace_id": "w-1", "team": 1},
        ]
    )

    assert sorted(item["label"] for item in found) == ["w-1/1", "w-1/2"]
    assert recorder.requests == [[{"workspace_id": "w-1", "team": 1}, {"workspace_id": "w-1", "team": 2}]]


def test_batch_get_de_duplicates_before_chunking(rows: Repository, recorder: RecordingClient) -> None:
    """Past the hundred-key limit, duplicates in different chunks are still sent once."""
    keys = [{"workspace_id": "w-1", "team": team} for team in range(150)] * 2

    found = rows.batch_get(keys)

    assert len(found) == 150
    assert [len(request) for request in recorder.requests] == [BATCH_GET_LIMIT, 50]


def test_batch_get_omits_a_missing_key(rows: Repository) -> None:
    """A key with no item is absent from the result."""
    found = rows.batch_get([{"workspace_id": "w-1", "team": 0}, {"workspace_id": "w-9", "team": 0}])

    assert [item["label"] for item in found] == ["w-1/0"]


def test_get_many_by_keys_maps_each_item_to_its_key_tuple(rows: Repository) -> None:
    """Each item comes back under the tuple that asked for it, in the order asked."""
    result = rows.get_many_by_keys([("w-2", 7), ("w-1", 3)], key_attributes=("workspace_id", "team"))

    assert list(result) == [("w-2", 7), ("w-1", 3)]
    assert result[("w-2", 7)]["label"] == "w-2/7"
    assert result[("w-1", 3)]["label"] == "w-1/3"


def test_get_many_by_keys_collapses_duplicates_and_omits_missing_keys(
    rows: Repository, recorder: RecordingClient
) -> None:
    """A repeated tuple is fetched once and a tuple with no item is absent."""
    result = rows.get_many_by_keys(
        [("w-1", 1), ("w-1", 1), ("w-9", 1), ("w-1", 999)], key_attributes=("workspace_id", "team")
    )

    assert {key: item["label"] for key, item in result.items()} == {("w-1", 1): "w-1/1"}
    assert len(recorder.requests) == 1
    assert len(recorder.requests[0]) == 3, "the duplicate tuple must be sent once"


def test_get_many_by_keys_reads_past_the_hundred_key_limit(rows: Repository) -> None:
    """More than `BATCH_GET_LIMIT` tuples are all fetched and mapped."""
    keys = [(workspace, team) for workspace in ("w-1", "w-2") for team in range(150)]

    result = rows.get_many_by_keys(keys, key_attributes=("workspace_id", "team"))

    assert list(result) == keys
    assert all(item["label"] == f"{key[0]}/{key[1]}" for key, item in result.items())


def test_get_many_by_keys_drops_blank_values_and_answers_nothing_for_no_keys(
    rows: Repository, recorder: RecordingClient
) -> None:
    """Tuples with an empty string are never sent, and no tuples is no request."""
    assert rows.get_many_by_keys([], key_attributes=("workspace_id", "team")) == {}
    assert rows.get_many_by_keys([("", 1)], key_attributes=("workspace_id", "team")) == {}
    assert recorder.requests == []


def test_get_many_by_keys_skips_items_a_projection_stripped_of_their_key(rows: Repository) -> None:
    """An item returned without its key attributes cannot be matched and is left out."""
    assert rows.get_many_by_keys([("w-1", 1)], key_attributes=("workspace_id", "team"), projection="label") == {}


def test_get_many_by_keys_rejects_a_tuple_of_the_wrong_length(rows: Repository) -> None:
    """A tuple that does not match `key_attributes` is a caller error."""
    with pytest.raises(ValueError, match="2 values, but key_attributes names 1"):
        rows.get_many_by_keys([("w-1", 1)], key_attributes=("workspace_id",))


def test_get_many_by_keys_rejects_no_key_attributes(rows: Repository) -> None:
    """An empty `key_attributes` is a caller error."""
    with pytest.raises(ValueError, match="key_attributes"):
        rows.get_many_by_keys([("w-1",)], key_attributes=())
