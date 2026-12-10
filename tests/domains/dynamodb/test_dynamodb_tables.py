"""Tests for the table declarations in `webbpulse.dynamodb`: `TableSpec`, `create_tables`, `TableResolver`.

The request-shape tests read `create_table_request` directly. The `create_tables` tests run
against moto, which intercepts the AWS endpoint and so needs `allow_aws=True`, and against
a botocore `Stubber` on a client pointed at a DynamoDB Local address, which is the path a
product's local bootstrap takes and the one the endpoint guard lets through.
"""

from __future__ import annotations

from typing import Any

import boto3
import pytest
from botocore.stub import Stubber

from webbpulse.dynamodb import (
    TABLE_PREFIX_ENV,
    IndexSpec,
    KeyAttribute,
    ProvisionedCapacity,
    RealAwsRefused,
    Repository,
    TableResolver,
    TableSpec,
    create_tables,
    ensure_time_to_live,
    is_aws_endpoint,
)
from webbpulse.identity import DEVICE_GRANT_TABLES, OAUTH_SERVER_TABLES
from webbpulse.identity import storage as identity_storage

LOCAL_ENDPOINT = "http://dynamodb-local:8000"

EVENTS = TableSpec(
    logical_name="events",
    partition_key=KeyAttribute("tenant_id"),
    sort_key=KeyAttribute("sequence", "N"),
    gsis=(
        IndexSpec(name="actor-index", hash_key=KeyAttribute("actor_id"), range_key=KeyAttribute("sequence", "N")),
        IndexSpec(
            name="kind-index",
            hash_key=KeyAttribute("kind"),
            projection="INCLUDE",
            non_key_attributes=("summary",),
        ),
    ),
    ttl_attribute="expires_at",
    stream_view_type="NEW_AND_OLD_IMAGES",
)

WIDGETS = TableSpec(logical_name="widgets")


@pytest.fixture
def local_client() -> Any:
    """A DynamoDB client aimed at a DynamoDB Local address, for a `Stubber` to answer."""
    return boto3.client(
        "dynamodb",
        region_name="us-west-2",
        endpoint_url=LOCAL_ENDPOINT,
        aws_access_key_id="local",
        aws_secret_access_key="local",
    )


def test_a_default_spec_is_hash_only_on_a_string_id_and_on_demand() -> None:
    """The defaults are the estate's common case: `id` of type `S`, no indexes, `PAY_PER_REQUEST`."""
    assert WIDGETS.create_table_request("staging") == {
        "TableName": "staging-widgets",
        "BillingMode": "PAY_PER_REQUEST",
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
    }


def test_an_empty_prefix_leaves_the_logical_name() -> None:
    """DynamoDB Local and moto run unprefixed, so an empty prefix must not add a dash."""
    assert WIDGETS.create_table_request()["TableName"] == "widgets"
    assert WIDGETS.table_name("") == "widgets"


def test_the_full_request_carries_keys_indexes_projection_and_stream() -> None:
    """Every part of a rich spec lands in the `CreateTable` shape, with attributes deduplicated."""
    request = EVENTS.create_table_request("prod")

    assert request["TableName"] == "prod-events"
    assert request.get("KeySchema") == [
        {"AttributeName": "tenant_id", "KeyType": "HASH"},
        {"AttributeName": "sequence", "KeyType": "RANGE"},
    ]
    assert request.get("AttributeDefinitions") == [
        {"AttributeName": "tenant_id", "AttributeType": "S"},
        {"AttributeName": "sequence", "AttributeType": "N"},
        {"AttributeName": "actor_id", "AttributeType": "S"},
        {"AttributeName": "kind", "AttributeType": "S"},
    ]
    assert request.get("GlobalSecondaryIndexes") == [
        {
            "IndexName": "actor-index",
            "KeySchema": [
                {"AttributeName": "actor_id", "KeyType": "HASH"},
                {"AttributeName": "sequence", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "ALL"},
        },
        {
            "IndexName": "kind-index",
            "KeySchema": [{"AttributeName": "kind", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["summary"]},
        },
    ]
    assert request.get("StreamSpecification") == {"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"}
    assert "ProvisionedThroughput" not in request


def test_no_stream_means_no_stream_specification() -> None:
    """A table without `stream_view_type` must not ask for a stream at all."""
    assert "StreamSpecification" not in WIDGETS.create_table_request("p")


def test_provisioned_billing_repeats_the_capacity_on_every_index() -> None:
    """DynamoDB rejects a provisioned table whose indexes carry no throughput of their own."""
    spec = TableSpec(
        logical_name="hot",
        gsis=(IndexSpec(name="by-owner", hash_key=KeyAttribute("owner")),),
        billing_mode="PROVISIONED",
        provisioned_capacity=ProvisionedCapacity(5, 2),
    )
    request = spec.create_table_request("p")
    throughput = {"ReadCapacityUnits": 5, "WriteCapacityUnits": 2}

    assert request.get("BillingMode") == "PROVISIONED"
    assert request.get("ProvisionedThroughput") == throughput
    assert [index.get("ProvisionedThroughput") for index in request.get("GlobalSecondaryIndexes", [])] == [throughput]


def test_the_ttl_request_names_the_declared_attribute() -> None:
    """TTL is a separate `UpdateTimeToLive` call, built only when the table declares one."""
    assert EVENTS.time_to_live_request("p") == {
        "TableName": "p-events",
        "TimeToLiveSpecification": {"Enabled": True, "AttributeName": "expires_at"},
    }
    assert WIDGETS.time_to_live_request("p") is None


@pytest.mark.parametrize(
    ("build", "message"),
    [
        (lambda: TableSpec(logical_name=""), "logical_name"),
        (
            lambda: TableSpec(
                logical_name="t",
                gsis=(IndexSpec(name="i", hash_key=KeyAttribute("id", "N")),),
            ),
            "declared as both S and N",
        ),
        (
            lambda: TableSpec(
                logical_name="t",
                gsis=(
                    IndexSpec(name="i", hash_key=KeyAttribute("a")),
                    IndexSpec(name="i", hash_key=KeyAttribute("b")),
                ),
            ),
            "unique",
        ),
        (lambda: TableSpec(logical_name="t", billing_mode="PROVISIONED"), "provisioned_capacity"),
        (
            lambda: TableSpec(logical_name="t", provisioned_capacity=ProvisionedCapacity(1, 1)),
            "provisioned_capacity",
        ),
        (lambda: IndexSpec(name="i", hash_key=KeyAttribute("a"), projection="INCLUDE"), "INCLUDE"),
        (lambda: IndexSpec(name="i", hash_key=KeyAttribute("a"), non_key_attributes=("b",)), "INCLUDE"),
        (lambda: ProvisionedCapacity(0, 1), "at least 1"),
    ],
)
def test_a_spec_dynamodb_would_reject_fails_at_construction(build: Any, message: str) -> None:
    """Each mistake `CreateTable` would refuse is caught where the spec is declared."""
    with pytest.raises(ValueError, match=message):
        build()


def test_index_lookup_and_key_names() -> None:
    """`index` finds a declared index by name, and `key_attribute_names` lists the table keys."""
    assert EVENTS.index("kind-index").projection == "INCLUDE"
    assert EVENTS.key_attribute_names == ("tenant_id", "sequence")
    assert WIDGETS.key_attribute_names == ("id",)
    with pytest.raises(KeyError, match="no-such-index"):
        EVENTS.index("no-such-index")


def test_the_identity_names_are_the_same_types() -> None:
    """One `TableSpec` type serves the identity tables and every product's own."""
    assert identity_storage.TableSpec is TableSpec
    assert identity_storage.TableIndex is IndexSpec
    assert identity_storage.TableAttribute is KeyAttribute
    assert all(isinstance(spec, TableSpec) for spec in identity_storage.TABLES)


@pytest.mark.parametrize(
    ("endpoint", "aws"),
    [
        ("https://dynamodb.us-west-2.amazonaws.com", True),
        ("https://dynamodb-fips.us-gov-west-1.amazonaws.com", True),
        ("https://dynamodb.cn-north-1.amazonaws.com.cn", True),
        ("https://dynamodb.us-east-1.api.aws", True),
        ("https://DYNAMODB.US-WEST-2.AMAZONAWS.COM.", True),
        ("http://localhost:8000", False),
        ("http://dynamodb-local:8000", False),
        ("http://127.0.0.1:8001", False),
        ("http://amazonaws.com.example.test:8000", False),
    ],
)
def test_is_aws_endpoint(endpoint: str, aws: bool) -> None:
    """AWS hosts in every partition count as AWS; local and look-alike hosts do not."""
    assert is_aws_endpoint(endpoint) is aws


def test_create_tables_refuses_the_aws_endpoint_by_default() -> None:
    """A bootstrap that lost its endpoint override fails before sending anything to AWS."""
    client = boto3.client("dynamodb", region_name="us-west-2", aws_access_key_id="x", aws_secret_access_key="x")
    with Stubber(client) as stubber, pytest.raises(RealAwsRefused, match=r"amazonaws\.com"):
        create_tables(client, [WIDGETS], "p")
    stubber.assert_no_pending_responses()


def test_create_tables_against_a_local_endpoint_creates_then_enables_ttl(local_client: Any) -> None:
    """The local path needs no opt-in: list, create what is missing, then converge the TTL."""
    with Stubber(local_client) as stubber:
        stubber.add_response("list_tables", {"TableNames": ["p-widgets"]}, {})
        stubber.add_response(
            "create_table",
            {"TableDescription": {"TableName": "p-events"}},
            dict(EVENTS.create_table_request("p")),
        )
        stubber.add_response(
            "describe_time_to_live",
            {"TimeToLiveDescription": {"TimeToLiveStatus": "DISABLED"}},
            {"TableName": "p-events"},
        )
        stubber.add_response(
            "update_time_to_live",
            {"TimeToLiveSpecification": {"Enabled": True, "AttributeName": "expires_at"}},
            {"TableName": "p-events", "TimeToLiveSpecification": {"Enabled": True, "AttributeName": "expires_at"}},
        )

        created = create_tables(local_client, [WIDGETS, EVENTS], "p", wait=False)

        stubber.assert_no_pending_responses()
    assert created == ["p-events"]


def test_create_tables_creates_streams_and_ttl_under_moto(dynamodb_resource: Any) -> None:
    """The created table has the declared keys, indexes, stream and TTL."""
    client = dynamodb_resource.meta.client

    created = create_tables(client, [EVENTS, WIDGETS], "test", allow_aws=True)

    assert created == ["test-events", "test-widgets"]
    table = client.describe_table(TableName="test-events")["Table"]
    assert {index["IndexName"] for index in table["GlobalSecondaryIndexes"]} == {"actor-index", "kind-index"}
    assert table["StreamSpecification"] == {"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"}
    ttl = client.describe_time_to_live(TableName="test-events")["TimeToLiveDescription"]
    assert (ttl["TimeToLiveStatus"], ttl["AttributeName"]) == ("ENABLED", "expires_at")
    assert client.describe_time_to_live(TableName="test-widgets")["TimeToLiveDescription"]["TimeToLiveStatus"] == (
        "DISABLED"
    )


def test_a_rerun_creates_nothing_and_turns_on_a_missing_ttl(dynamodb_resource: Any) -> None:
    """Re-running is safe, and it converges a table that was created before its TTL was declared."""
    client = dynamodb_resource.meta.client
    without_ttl = TableSpec(logical_name="sessions")
    with_ttl = TableSpec(logical_name="sessions", ttl_attribute="expires_at")

    assert create_tables(client, [without_ttl], "", allow_aws=True) == ["sessions"]
    assert create_tables(client, [with_ttl], "", allow_aws=True) == []
    assert create_tables(client, [with_ttl], "", allow_aws=True) == []

    ttl = client.describe_time_to_live(TableName="sessions")["TimeToLiveDescription"]
    assert (ttl["TimeToLiveStatus"], ttl["AttributeName"]) == ("ENABLED", "expires_at")
    assert client.list_tables()["TableNames"] == ["sessions"]


def test_ensure_time_to_live_reports_whether_it_enabled_ttl(dynamodb_resource: Any) -> None:
    """It sends `UpdateTimeToLive` once, and not for a table with no declared TTL."""
    client = dynamodb_resource.meta.client
    with_ttl = TableSpec(logical_name="sessions", ttl_attribute="expires_at")
    client.create_table(**with_ttl.create_table_request("p"))

    assert ensure_time_to_live(client, with_ttl, "p") is True
    assert ensure_time_to_live(client, with_ttl, "p") is False
    assert ensure_time_to_live(client, TableSpec(logical_name="sessions"), "p") is False

    ttl = client.describe_time_to_live(TableName="p-sessions")["TimeToLiveDescription"]
    assert (ttl["TimeToLiveStatus"], ttl["AttributeName"]) == ("ENABLED", "expires_at")


def test_create_tables_enables_ttl_on_every_identity_table_that_declares_one(dynamodb_resource: Any) -> None:
    """Local creation of the identity tables through the library leaves every declared TTL on."""
    client = dynamodb_resource.meta.client
    specs = (*identity_storage.TABLES, *OAUTH_SERVER_TABLES, *DEVICE_GRANT_TABLES)

    create_tables(client, specs, "local", allow_aws=True)

    expiring = [spec for spec in specs if spec.ttl_attribute is not None]
    assert len(expiring) == 10
    for spec in expiring:
        ttl = client.describe_time_to_live(TableName=spec.table_name("local"))["TimeToLiveDescription"]
        assert (ttl["TimeToLiveStatus"], ttl["AttributeName"]) == ("ENABLED", spec.ttl_attribute), spec.logical_name


def test_the_resolver_names_tables_by_its_prefix_or_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """An explicit prefix wins; `None` reads `DYNAMODB_TABLE_PREFIX` on every call."""
    assert TableResolver("staging").name("widgets") == "staging-widgets"
    assert TableResolver("staging").name(EVENTS) == "staging-events"
    assert TableResolver("").name("widgets") == "widgets"

    from_env = TableResolver()
    monkeypatch.setenv(TABLE_PREFIX_ENV, "prod")
    assert from_env.name("widgets") == "prod-widgets"
    monkeypatch.delenv(TABLE_PREFIX_ENV)
    assert from_env.name("widgets") == "widgets"


def test_the_resolver_shares_the_repository_resource(dynamodb_resource: Any) -> None:
    """A resolver and a repository on the same region and endpoint use one cached resource."""
    resolver = TableResolver("test", region_name="us-west-2")
    repository = Repository("widgets", prefix="test", region_name="us-west-2")

    assert resolver.table(WIDGETS).meta.client is repository.table.meta.client
    assert resolver.table("widgets").name == "test-widgets"


def test_check_ready_reports_whether_every_table_exists(dynamodb_resource: Any) -> None:
    """Ready only when each named table answers `DescribeTable`."""
    resolver = TableResolver("test", region_name="us-west-2")
    create_tables(resolver.client, [WIDGETS], "test", allow_aws=True)

    assert resolver.check_ready(WIDGETS)
    assert resolver.check_ready("widgets")
    assert not resolver.check_ready("widgets", EVENTS)


def test_check_ready_is_false_on_a_dynamodb_error() -> None:
    """A DynamoDB error reads as not ready rather than raising out of `/ready`."""
    resolver = TableResolver("test", region_name="us-west-2", endpoint_url="http://127.0.0.1:9")
    with Stubber(resolver.client) as stubber:
        stubber.add_client_error("describe_table", service_error_code="ResourceNotFoundException")
        assert not resolver.check_ready("widgets")


def test_check_ready_needs_a_table() -> None:
    """With nothing to describe there is nothing to report, so the call is refused."""
    with pytest.raises(ValueError, match="at least one"):
        TableResolver("test").check_ready()
