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
from botocore.stub import Stubber

from webbpulse.e2e.iam_probes import (
    ORG_ID_TAG,
    BucketTarget,
    IamProbe,
    IsolationProbe,
    KeyTarget,
    SessionTag,
    TableTarget,
    assert_isolated,
    assume_org_session,
    probe_org_isolation,
    read_wrapped_kek,
)
from webbpulse.tenancy.core import OrgId, new_org_id

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.client import DynamoDBClient
    from mypy_boto3_kms.client import KMSClient
    from mypy_boto3_s3.client import S3Client

REGION = "us-east-1"
OWN = OrgId("01K0000000000000000000000A")
FOREIGN = OrgId("01K0000000000000000000000B")
WRAPPED = b"wrapped-kek"
DENIED = "AccessDeniedException"
OWN_KEY = f"snapshots/v1/{OWN}/demo/latest.json"
FOREIGN_KEY = f"snapshots/v1/{FOREIGN}/demo/latest.json"


@dataclass
class Clients:
    """One stubbed client per service, plus the foreign org's own S3 client."""

    dynamodb: DynamoDBClient
    s3: S3Client
    foreign_s3: S3Client
    kms: KMSClient
    stubs: dict[str, Stubber] = field(default_factory=dict)

    def answer(self, stub: str, method: str, params: Mapping[str, object], error: str | None) -> None:
        """Script one call: `error` as its error code, or a success when `None`.

        Args:
            stub: The client's name.
            method: The client method.
            params: The exact request expected.
            error: The error code to answer with, or `None`.
        """
        if error is None:
            self.stubs[stub].add_response(method, {}, dict(params))
        else:
            self.stubs[stub].add_client_error(method, service_error_code=error, expected_params=dict(params))


@pytest.fixture
def clients(aws_credentials: None) -> Iterator[Clients]:
    """Stubbed clients, each checked for unused responses afterwards."""
    made = Clients(
        dynamodb=boto3.client("dynamodb", region_name=REGION),
        s3=boto3.client("s3", region_name=REGION),
        foreign_s3=boto3.client("s3", region_name=REGION),
        kms=boto3.client("kms", region_name=REGION),
    )
    named = (("dynamodb", made.dynamodb), ("s3", made.s3), ("foreign_s3", made.foreign_s3), ("kms", made.kms))
    with ExitStack() as stack:
        for name, client in named:
            made.stubs[name] = stack.enter_context(Stubber(client))
        yield made
        for stub in made.stubs.values():
            stub.assert_no_pending_responses()


def query_params(org_id: OrgId, attribute: str = "pk") -> dict[str, object]:
    """The query a table probe makes for one org."""
    return {
        "TableName": "product-items",
        "KeyConditionExpression": "#pk = :pk",
        "ExpressionAttributeNames": {"#pk": attribute},
        "ExpressionAttributeValues": {":pk": {"S": f"{org_id}#ISOLATION_PROBE"}},
        "Limit": 1,
    }


def decrypt_params(org_id: OrgId) -> dict[str, object]:
    """The Decrypt a key probe makes for one org."""
    return {
        "KeyId": "alias/product/tenant",
        "CiphertextBlob": WRAPPED,
        "EncryptionContext": {"org_id": org_id, "product": "product", "purpose": "kek"},
    }


def script(clients: Clients, *, own: str | None, foreign: str | None, foreign_decrypt: str | None) -> None:
    """Script every call `targets` makes.

    Args:
        clients: The stubbed clients.
        own: The answer to every call for the session's own org.
        foreign: The answer to every cross-org DynamoDB and S3 call.
        foreign_decrypt: The answer to the cross-org Decrypt.
    """
    clients.answer("dynamodb", "query", query_params(OWN), own)
    clients.answer("dynamodb", "query", query_params(FOREIGN), foreign)
    for org_id, error in ((OWN, own), (FOREIGN, foreign)):
        listing = {"Bucket": "product-objects", "Prefix": f"snapshots/v1/{org_id}/", "MaxKeys": 1}
        clients.answer("s3", "list_objects_v2", listing, error)
    clients.answer("s3", "get_object", {"Bucket": "product-objects", "Key": OWN_KEY}, own)
    clients.answer("foreign_s3", "get_object", {"Bucket": "product-objects", "Key": FOREIGN_KEY}, own)
    clients.answer("s3", "get_object", {"Bucket": "product-objects", "Key": FOREIGN_KEY}, foreign)
    clients.answer("kms", "decrypt", decrypt_params(OWN), own)
    clients.answer("kms", "decrypt", decrypt_params(FOREIGN), foreign_decrypt)


def bucket_target(clients: Clients, *, own_key: str = OWN_KEY, foreign_key: str = FOREIGN_KEY) -> BucketTarget:
    """A bucket whose per-org objects live under `snapshots/v1/`."""
    return BucketTarget(
        client=clients.s3,
        foreign_client=clients.foreign_s3,
        bucket="product-objects",
        own_key=own_key,
        foreign_key=foreign_key,
        prefix="snapshots/v1/",
    )


def targets(clients: Clients) -> tuple[TableTarget, BucketTarget, KeyTarget]:
    """One target of each kind."""
    return (
        TableTarget(client=clients.dynamodb, table_name="product-items"),
        bucket_target(clients),
        KeyTarget(client=clients.kms, key_id="alias/product/tenant", product="product", ciphertext=WRAPPED),
    )


def test_a_fenced_role_passes(clients: Clients) -> None:
    """Every same-org call succeeds and every cross-org call is denied."""
    script(clients, own=None, foreign="AccessDenied", foreign_decrypt=DENIED)
    probes = probe_org_isolation(OWN, FOREIGN, *targets(clients))
    assert [probe.foreign.action for probe in probes] == [
        "dynamodb:Query",
        "s3:ListBucket",
        "s3:GetObject",
        "kms:Decrypt",
    ]
    assert_isolated(probes)


def test_a_role_that_denies_everything_fails(clients: Clients) -> None:
    """Every cross-org call is denied, and the denied same-org calls still fail each probe."""
    script(clients, own=DENIED, foreign=DENIED, foreign_decrypt=DENIED)
    probes = probe_org_isolation(OWN, FOREIGN, *targets(clients))
    assert all(probe.foreign.denied and probe.failures() for probe in probes)
    with pytest.raises(AssertionError) as raised:
        assert_isolated(probes)
    message = str(raised.value)
    own_denied = f"must succeed for the session's own org ({DENIED})"
    assert f"dynamodb:Query on product-items/{OWN}#ISOLATION_PROBE {own_denied}" in message
    assert f"kms:Decrypt on alias/product/tenant org_id={OWN} {own_denied}" in message
    assert "was not denied" not in message


def test_an_over_broad_role_fails(clients: Clients) -> None:
    """A cross-org read that succeeds fails, and so does a Decrypt refused by the ciphertext alone."""
    script(clients, own=None, foreign=None, foreign_decrypt="InvalidCiphertextException")
    probes = probe_org_isolation(OWN, FOREIGN, *targets(clients))
    assert all(probe.failures() for probe in probes)
    with pytest.raises(AssertionError) as raised:
        assert_isolated(probes)
    message = str(raised.value)
    assert f"dynamodb:Query on product-items/{FOREIGN}#ISOLATION_PROBE was not denied (success)" in message
    assert f"s3:GetObject on s3://product-objects/{FOREIGN_KEY} was not denied (success)" in message
    assert "was not denied (InvalidCiphertextException)" in message
    assert "must succeed" not in message


def test_a_missing_foreign_object_fails_the_read_probe(clients: Clients) -> None:
    """S3 can deny a read because the object is missing, so the foreign org must be able to read it."""
    for org_id, error in ((OWN, None), (FOREIGN, "AccessDenied")):
        listing = {"Bucket": "product-objects", "Prefix": f"snapshots/v1/{org_id}/", "MaxKeys": 1}
        clients.answer("s3", "list_objects_v2", listing, error)
    clients.answer("s3", "get_object", {"Bucket": "product-objects", "Key": OWN_KEY}, None)
    clients.answer("foreign_s3", "get_object", {"Bucket": "product-objects", "Key": FOREIGN_KEY}, "AccessDenied")
    clients.answer("s3", "get_object", {"Bucket": "product-objects", "Key": FOREIGN_KEY}, "AccessDenied")
    listed, read = probe_org_isolation(OWN, FOREIGN, bucket_target(clients))
    assert not listed.failures()
    assert read.failures() == (
        f"s3:GetObject on s3://product-objects/{FOREIGN_KEY} must succeed for the session's own org (AccessDenied)",
    )


@pytest.mark.parametrize(
    ("own_key", "foreign_key"),
    [
        (FOREIGN_KEY, FOREIGN_KEY),
        (OWN_KEY, OWN_KEY),
        (f"orgs/{OWN}/a", FOREIGN_KEY),
        (f"snapshots/v1/{OWN}/", FOREIGN_KEY),
    ],
)
def test_an_object_outside_its_org_prefix_is_refused(clients: Clients, own_key: str, foreign_key: str) -> None:
    """A key under the wrong org or prefix raises before any call is made."""
    with pytest.raises(ValueError, match="is not under"):
        probe_org_isolation(OWN, FOREIGN, bucket_target(clients, own_key=own_key, foreign_key=foreign_key))


def test_the_bucket_prefix_defaults_to_orgs(clients: Clients) -> None:
    """Without a prefix, objects are probed under `orgs/<org_id>/`."""
    keys = {org_id: f"orgs/{org_id}/a" for org_id in (OWN, FOREIGN)}
    for org_id, error in ((OWN, None), (FOREIGN, "AccessDenied")):
        listing = {"Bucket": "b", "Prefix": f"orgs/{org_id}/", "MaxKeys": 1}
        clients.answer("s3", "list_objects_v2", listing, error)
    for org_id, error in ((OWN, None), (FOREIGN, "AccessDenied")):
        clients.answer("s3", "get_object", {"Bucket": "b", "Key": keys[org_id]}, error)
    clients.answer("foreign_s3", "get_object", {"Bucket": "b", "Key": keys[FOREIGN]}, None)
    target = BucketTarget(clients.s3, clients.foreign_s3, "b", own_key=keys[OWN], foreign_key=keys[FOREIGN])
    assert_isolated(probe_org_isolation(OWN, FOREIGN, target))


def test_the_kms_action_purpose_and_partition_attribute_are_configurable(clients: Clients) -> None:
    """A role that grants GenerateDataKey is probed with it, under the target's purpose."""
    for org_id, error in ((OWN, None), (FOREIGN, DENIED)):
        clients.answer("dynamodb", "query", query_params(org_id, "PK"), error)
        context = {"org_id": org_id, "product": "p", "purpose": "monitor_headers"}
        data_key = {"KeyId": "k", "KeySpec": "AES_256", "EncryptionContext": context}
        clients.answer("kms", "generate_data_key", data_key, error)
    probes = probe_org_isolation(
        OWN,
        FOREIGN,
        TableTarget(client=clients.dynamodb, table_name="product-items", partition_attribute="PK"),
        KeyTarget(clients.kms, "k", "p", action="kms:GenerateDataKey", purpose="monitor_headers"),
    )
    assert probes[1].foreign.action == "kms:GenerateDataKey"
    assert_isolated(probes)


def test_a_decrypt_probe_without_a_ciphertext_is_refused(clients: Clients) -> None:
    """There is nothing to prove without a blob the own org can open."""
    with pytest.raises(ValueError, match="needs a ciphertext"):
        KeyTarget(client=clients.kms, key_id="k", product="p")


def test_probing_an_org_against_itself_is_refused(clients: Clients) -> None:
    """The own and foreign orgs must differ."""
    with pytest.raises(ValueError, match="must differ"):
        probe_org_isolation(OWN, OWN, *targets(clients))


def test_no_probes_is_not_a_pass() -> None:
    """Asserting over nothing fails, so a suite with no targets cannot go green."""
    with pytest.raises(AssertionError, match="No IAM isolation probe ran"):
        assert_isolated(())


def test_a_denial_without_a_control_is_not_a_pass() -> None:
    """A hand-built probe with no same-org call fails even when the cross-org call was denied."""
    with pytest.raises(AssertionError, match="no same-org call"):
        assert_isolated([IsolationProbe(controls=(), foreign=IamProbe("a", "r", "AccessDenied"))])


def test_only_the_access_denied_codes_read_as_denied() -> None:
    """An unknown error is neither a denial nor a success."""
    assert IamProbe("a", "r", "AccessDeniedException").denied
    assert IamProbe("a", "r", "AccessDenied").denied
    unknown = IamProbe("a", "r", "Unknown")
    assert not unknown.denied
    assert not unknown.succeeded


def test_read_wrapped_kek_skips_items_without_one(clients: Clients) -> None:
    """The org's key-store partition is read and the first wrapped KEK returned."""
    clients.stubs["dynamodb"].add_response(
        "query",
        {"Items": [{"sk": {"S": "0000"}}, {"sk": {"S": "0001"}, "wrapped": {"B": WRAPPED}}]},
        {
            "TableName": "tenant-keys",
            "KeyConditionExpression": "#pk = :pk",
            "ExpressionAttributeNames": {"#pk": "pk"},
            "ExpressionAttributeValues": {":pk": {"S": f"{OWN}#KEK"}},
        },
    )
    assert read_wrapped_kek(clients.dynamodb, "tenant-keys", OWN) == WRAPPED


def test_read_wrapped_kek_names_an_org_without_one(clients: Clients) -> None:
    """An org that was never given a KEK is an error, not an empty ciphertext."""
    clients.stubs["dynamodb"].add_response("query", {"Items": []})
    with pytest.raises(LookupError, match=OWN):
        read_wrapped_kek(clients.dynamodb, "tenant-keys", OWN)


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
