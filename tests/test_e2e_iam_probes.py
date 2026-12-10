"""Tests for the IAM-layer isolation probes in `webbpulse.e2e.iam_probes`.

Moto does not evaluate session-tag conditions, so each client is a real botocore client
under a `Stubber`: the stub checks every request against the service model, then answers
with the denial or the success the test scripts.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import boto3
import pytest
from botocore.stub import ANY, Stubber

from webbpulse.e2e.iam_probes import (
    ORG_ID_TAG,
    PROBE_PURPOSE,
    BucketTarget,
    IamProbe,
    KeyTarget,
    SessionTag,
    TableTarget,
    assert_access_denied,
    assume_org_session,
    probe_wrong_org,
)
from webbpulse.tenancy.core import new_org_id

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.client import DynamoDBClient
    from mypy_boto3_kms.client import KMSClient
    from mypy_boto3_s3.client import S3Client

REGION = "us-east-1"
FOREIGN = new_org_id()


@dataclass
class Clients:
    """One stubbed client per service, sharing an exit stack."""

    dynamodb: DynamoDBClient
    s3: S3Client
    kms: KMSClient
    stubs: dict[str, Stubber] = field(default_factory=dict)


@pytest.fixture
def clients(aws_credentials: None) -> Iterator[Clients]:
    """Stubbed DynamoDB, S3 and KMS clients, each checked for unused responses afterwards."""
    made = Clients(
        dynamodb=boto3.client("dynamodb", region_name=REGION),
        s3=boto3.client("s3", region_name=REGION),
        kms=boto3.client("kms", region_name=REGION),
    )
    with ExitStack() as stack:
        for name, client in (("dynamodb", made.dynamodb), ("s3", made.s3), ("kms", made.kms)):
            made.stubs[name] = stack.enter_context(Stubber(client))
        yield made
        for stub in made.stubs.values():
            stub.assert_no_pending_responses()


def targets(clients: Clients) -> tuple[TableTarget, BucketTarget, KeyTarget]:
    """One target of each kind."""
    return (
        TableTarget(client=clients.dynamodb, table_name="product-items"),
        BucketTarget(client=clients.s3, bucket="product-objects"),
        KeyTarget(client=clients.kms, key_id="alias/product-tenant", product="product"),
    )


def deny_everything(clients: Clients) -> None:
    """Script an AccessDenied answer for every probe call, checking the exact request each makes."""
    clients.stubs["dynamodb"].add_client_error(
        "query",
        service_error_code="AccessDeniedException",
        expected_params={
            "TableName": "product-items",
            "KeyConditionExpression": "#pk = :pk",
            "ExpressionAttributeNames": {"#pk": "pk"},
            "ExpressionAttributeValues": {":pk": {"S": f"{FOREIGN}#ISOLATION_PROBE"}},
            "Limit": 1,
        },
    )
    clients.stubs["s3"].add_client_error(
        "list_objects_v2",
        service_error_code="AccessDenied",
        expected_params={"Bucket": "product-objects", "Prefix": f"orgs/{FOREIGN}/", "MaxKeys": 1},
    )
    clients.stubs["s3"].add_client_error(
        "get_object",
        service_error_code="AccessDenied",
        expected_params={"Bucket": "product-objects", "Key": f"orgs/{FOREIGN}/isolation_probe"},
    )
    clients.stubs["kms"].add_client_error(
        "generate_data_key",
        service_error_code="AccessDeniedException",
        expected_params={
            "KeyId": "alias/product-tenant",
            "KeySpec": "AES_256",
            "EncryptionContext": {"org_id": FOREIGN, "product": "product", "purpose": PROBE_PURPOSE},
        },
    )


def test_every_probe_denied_passes(clients: Clients) -> None:
    """A fenced session is denied the foreign key, prefix, object and encryption context."""
    deny_everything(clients)
    probes = probe_wrong_org(FOREIGN, *targets(clients))
    assert [probe.action for probe in probes] == [
        "dynamodb:Query",
        "s3:ListBucket",
        "s3:GetObject",
        "kms:GenerateDataKey",
    ]
    assert all(probe.denied for probe in probes)
    assert_access_denied(probes)


def test_a_probe_that_gets_through_fails_naming_it(clients: Clients) -> None:
    """An S3 read answering NoSuchKey means IAM allowed it, and an allowed query is a success."""
    clients.stubs["dynamodb"].add_response(
        "query",
        {"Items": [], "Count": 0, "ScannedCount": 0},
        {
            "TableName": "product-items",
            "KeyConditionExpression": ANY,
            "ExpressionAttributeNames": ANY,
            "ExpressionAttributeValues": ANY,
            "Limit": 1,
        },
    )
    clients.stubs["s3"].add_client_error("list_objects_v2", service_error_code="AccessDenied")
    clients.stubs["s3"].add_client_error("get_object", service_error_code="NoSuchKey", http_status_code=404)
    table, bucket, _ = targets(clients)
    probes = probe_wrong_org(FOREIGN, table, bucket)
    assert [probe.error_code for probe in probes] == [None, "AccessDenied", "NoSuchKey"]
    with pytest.raises(AssertionError) as raised:
        assert_access_denied(probes)
    message = str(raised.value)
    assert f"dynamodb:Query on product-items/{FOREIGN}#ISOLATION_PROBE was not denied (success)" in message
    assert f"s3:GetObject on s3://product-objects/orgs/{FOREIGN}/isolation_probe was not denied (NoSuchKey)" in message
    assert "ListBucket" not in message


def test_a_custom_partition_attribute_and_purpose_are_used(clients: Clients) -> None:
    """The table's key name and the key's purpose come from the target."""
    clients.stubs["dynamodb"].add_client_error(
        "query",
        service_error_code="AccessDeniedException",
        expected_params={
            "TableName": "t",
            "KeyConditionExpression": "#pk = :pk",
            "ExpressionAttributeNames": {"#pk": "PK"},
            "ExpressionAttributeValues": ANY,
            "Limit": 1,
        },
    )
    clients.stubs["kms"].add_client_error(
        "generate_data_key",
        service_error_code="AccessDeniedException",
        expected_params={
            "KeyId": "k",
            "KeySpec": "AES_256",
            "EncryptionContext": {"org_id": FOREIGN, "product": "p", "purpose": "monitor_headers"},
        },
    )
    probes = probe_wrong_org(
        FOREIGN,
        TableTarget(client=clients.dynamodb, table_name="t", partition_attribute="PK"),
        KeyTarget(client=clients.kms, key_id="k", product="p", purpose="monitor_headers"),
    )
    assert_access_denied(probes)


def test_no_probes_is_not_a_pass() -> None:
    """Asserting over nothing fails, so a suite with no targets cannot go green."""
    with pytest.raises(AssertionError, match="No IAM isolation probe ran"):
        assert_access_denied(())


def test_a_probe_with_no_error_code_reads_as_unknown_and_not_denied() -> None:
    """An IamProbe is denied only for the two AccessDenied codes."""
    assert IamProbe("a", "r", "AccessDeniedException").denied
    assert IamProbe("a", "r", "AccessDenied").denied
    assert not IamProbe("a", "r", "Unknown").denied
    assert not IamProbe("a", "r", None).denied


@dataclass
class FakeSts:
    """Records the AssumeRole call and answers with fixed credentials."""

    calls: list[dict[str, object]] = field(default_factory=list)
    credentials: object = field(
        default_factory=lambda: {"AccessKeyId": "AKIDEXAMPLE", "SecretAccessKey": "s", "SessionToken": "t"}
    )

    def assume_role(
        self, *, RoleArn: str, RoleSessionName: str, DurationSeconds: int, Tags: Sequence[SessionTag]
    ) -> Mapping[str, object]:
        """Record the call and return the credentials."""
        self.calls.append(
            {"RoleArn": RoleArn, "RoleSessionName": RoleSessionName, "DurationSeconds": DurationSeconds, "Tags": Tags}
        )
        return {"Credentials": self.credentials}


def test_assume_org_session_tags_the_session_with_the_org() -> None:
    """The role is assumed with the `org_id` session tag, and the session carries the credentials."""
    sts = FakeSts()
    org_id = new_org_id()
    session = assume_org_session(sts, role_arn="arn:aws:iam::1:role/tenant", org_id=org_id, region_name=REGION)
    assert sts.calls == [
        {
            "RoleArn": "arn:aws:iam::1:role/tenant",
            "RoleSessionName": f"isolation-{org_id}",
            "DurationSeconds": 900,
            "Tags": [{"Key": ORG_ID_TAG, "Value": org_id}],
        }
    ]
    credentials = session.get_credentials()
    assert credentials is not None
    assert credentials.access_key == "AKIDEXAMPLE"
    assert session.region_name == REGION


def test_assume_org_session_refuses_a_response_without_credentials() -> None:
    """A response whose Credentials is not a mapping is an error, not an unauthenticated session."""
    with pytest.raises(TypeError, match="Credentials"):
        assume_org_session(FakeSts(credentials=None), role_arn="r", org_id=new_org_id())
