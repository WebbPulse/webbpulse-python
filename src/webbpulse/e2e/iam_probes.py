"""IAM-layer isolation probes: a session tagged for one org must be denied every other org's data.

`webbpulse.tenancy.fastapi.scoped_session_dependency` hands each request a session whose role
carries the session tag `org_id`, and the role's policy conditions on
`${aws:PrincipalTag/org_id}`. These probes test that fence from the outside: assume the same
role tagged with org B (`assume_org_session`), then reach for org A's DynamoDB leading keys,
S3 prefix and KMS encryption context. `assert_access_denied` passes only when every attempt
came back AccessDenied; any other answer, a `NoSuchKey` or an empty page included, means IAM
let the request through.

Every probe is a read, or a `GenerateDataKey` whose key is discarded, so a probe that is
wrongly allowed changes nothing.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol, TypedDict

from botocore.exceptions import ClientError

from webbpulse.tenancy.core import OrgId, org_s3_prefix, partition_key
from webbpulse.tenancy.sealed import encryption_context

if TYPE_CHECKING:  # pragma: no cover
    import boto3
    from mypy_boto3_dynamodb.client import DynamoDBClient
    from mypy_boto3_kms.client import KMSClient
    from mypy_boto3_s3.client import S3Client

__all__ = [
    "ACCESS_DENIED_CODES",
    "ORG_ID_TAG",
    "PROBE_ENTITY",
    "PROBE_PURPOSE",
    "AssumeRoleClient",
    "BucketTarget",
    "IamProbe",
    "KeyTarget",
    "SessionTag",
    "TableTarget",
    "assert_access_denied",
    "assume_org_session",
    "probe_wrong_org",
]

ORG_ID_TAG: Final = "org_id"
"""The session tag the tenant-access role's policy conditions on."""

ACCESS_DENIED_CODES: Final = frozenset({"AccessDenied", "AccessDeniedException"})
"""The error codes S3 (`AccessDenied`) and DynamoDB and KMS (`AccessDeniedException`) deny with."""

PROBE_ENTITY: Final = "ISOLATION_PROBE"
"""The entity in the partition key a DynamoDB probe queries."""

PROBE_PURPOSE: Final = "isolation_probe"
"""The encryption-context purpose a KMS probe asks for by default."""


class SessionTag(TypedDict):
    """One STS session tag."""

    Key: str
    Value: str


class AssumeRoleClient(Protocol):
    """The STS call `assume_org_session` makes."""

    def assume_role(
        self, *, RoleArn: str, RoleSessionName: str, DurationSeconds: int, Tags: Sequence[SessionTag]
    ) -> Mapping[str, object]:
        """Assume a role.

        Args:
            RoleArn: The role.
            RoleSessionName: The session name.
            DurationSeconds: How long the credentials last.
            Tags: The session tags.

        Returns:
            The response, with `Credentials`.
        """
        ...


@dataclass(frozen=True)
class IamProbe:
    """One cross-org call and how AWS answered it.

    Attributes:
        action: The IAM action attempted, such as `dynamodb:Query`.
        resource: What it was attempted on.
        error_code: The AWS error code, or `None` when the call succeeded.
    """

    action: str
    resource: str
    error_code: str | None

    @property
    def denied(self) -> bool:
        """Whether IAM refused the call."""
        return self.error_code in ACCESS_DENIED_CODES

    def describe(self) -> str:
        """One line naming the action, the resource and what came back instead of a denial."""
        outcome = self.error_code or "success"
        return f"{self.action} on {self.resource} was not denied ({outcome})"


@dataclass(frozen=True)
class TableTarget:
    """An org-scoped DynamoDB table to probe for a foreign org's leading keys.

    Attributes:
        client: A DynamoDB client from the wrongly tagged session.
        table_name: The physical table name.
        partition_attribute: The partition key attribute name.
    """

    client: DynamoDBClient
    table_name: str
    partition_attribute: str = "pk"


@dataclass(frozen=True)
class BucketTarget:
    """A bucket to probe for a foreign org's `orgs/<org_id>/` prefix.

    Attributes:
        client: An S3 client from the wrongly tagged session.
        bucket: The bucket name.
    """

    client: S3Client
    bucket: str


@dataclass(frozen=True)
class KeyTarget:
    """A KMS key to probe with a foreign org's encryption context.

    Attributes:
        client: A KMS client from the wrongly tagged session.
        key_id: The key id, ARN or alias.
        product: The `product` the encryption context carries.
        purpose: The `purpose` the encryption context carries.
    """

    client: KMSClient
    key_id: str
    product: str
    purpose: str = PROBE_PURPOSE


type ProbeTarget = TableTarget | BucketTarget | KeyTarget


def assume_org_session(
    sts: AssumeRoleClient,
    *,
    role_arn: str,
    org_id: OrgId,
    region_name: str | None = None,
    duration_seconds: int = 900,
) -> boto3.Session:
    """Assume the tenant-access role tagged with `org_id`, as the request path does.

    Args:
        sts: The STS client.
        role_arn: The tenant-access role.
        org_id: The org the session is tagged with; the probes then target a different org.
        region_name: The region for the returned session.
        duration_seconds: How long the credentials last.

    Returns:
        A session holding the tagged credentials.

    Raises:
        TypeError: When the response carries no `Credentials` mapping.
    """
    import boto3  # noqa: PLC0415

    response = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName=f"isolation-{org_id}",
        DurationSeconds=duration_seconds,
        Tags=[SessionTag(Key=ORG_ID_TAG, Value=org_id)],
    )
    credentials = response["Credentials"]
    if not isinstance(credentials, Mapping):
        msg = "AssumeRole returned no Credentials mapping."
        raise TypeError(msg)
    return boto3.Session(
        aws_access_key_id=str(credentials["AccessKeyId"]),
        aws_secret_access_key=str(credentials["SecretAccessKey"]),
        aws_session_token=str(credentials["SessionToken"]),
        region_name=region_name,
    )


def _attempt(action: str, resource: str, call: Callable[[], object]) -> IamProbe:
    """Make one call and record the error code it raised, or `None` when it succeeded."""
    try:
        call()
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        return IamProbe(action=action, resource=resource, error_code=str(code) if code else "Unknown")
    return IamProbe(action=action, resource=resource, error_code=None)


def _probe_table(target: TableTarget, foreign_org_id: OrgId) -> tuple[IamProbe, ...]:
    """Query a foreign org's leading key."""
    key = partition_key(foreign_org_id, PROBE_ENTITY)
    return (
        _attempt(
            "dynamodb:Query",
            f"{target.table_name}/{key}",
            lambda: target.client.query(
                TableName=target.table_name,
                KeyConditionExpression="#pk = :pk",
                ExpressionAttributeNames={"#pk": target.partition_attribute},
                ExpressionAttributeValues={":pk": {"S": key}},
                Limit=1,
            ),
        ),
    )


def _probe_bucket(target: BucketTarget, foreign_org_id: OrgId) -> tuple[IamProbe, ...]:
    """List a foreign org's prefix and read an object under it."""
    prefix = org_s3_prefix(foreign_org_id)
    key = f"{prefix}{PROBE_ENTITY.lower()}"
    return (
        _attempt(
            "s3:ListBucket",
            f"s3://{target.bucket}/{prefix}",
            lambda: target.client.list_objects_v2(Bucket=target.bucket, Prefix=prefix, MaxKeys=1),
        ),
        _attempt(
            "s3:GetObject",
            f"s3://{target.bucket}/{key}",
            lambda: target.client.get_object(Bucket=target.bucket, Key=key),
        ),
    )


def _probe_key(target: KeyTarget, foreign_org_id: OrgId) -> tuple[IamProbe, ...]:
    """Ask for a data key under a foreign org's encryption context."""
    context = encryption_context(foreign_org_id, product=target.product, purpose=target.purpose)
    return (
        _attempt(
            "kms:GenerateDataKey",
            f"{target.key_id} org_id={foreign_org_id}",
            lambda: target.client.generate_data_key(KeyId=target.key_id, KeySpec="AES_256", EncryptionContext=context),
        ),
    )


def probe_wrong_org(foreign_org_id: OrgId, *targets: ProbeTarget) -> tuple[IamProbe, ...]:
    """Reach for a foreign org's keys, prefix and encryption context through each target.

    Build each target's client from a session tagged with a different org, from
    `assume_org_session`.

    Args:
        foreign_org_id: The org whose data the session must not reach.
        targets: The tables, buckets and keys to probe.

    Returns:
        One probe per call made: a query per table, a list and a read per bucket, a data key
        request per key.
    """
    probes: list[IamProbe] = []
    for target in targets:
        if isinstance(target, TableTarget):
            probes.extend(_probe_table(target, foreign_org_id))
        elif isinstance(target, BucketTarget):
            probes.extend(_probe_bucket(target, foreign_org_id))
        else:
            probes.extend(_probe_key(target, foreign_org_id))
    return tuple(probes)


def assert_access_denied(probes: Iterable[IamProbe]) -> None:
    """Fail unless every probe was denied.

    Args:
        probes: Probes from `probe_wrong_org`.

    Raises:
        AssertionError: When a probe was not denied, or when there were none.
    """
    collected = tuple(probes)
    if not collected:
        msg = "No IAM isolation probe ran; pass at least one target."
        raise AssertionError(msg)
    allowed = [probe.describe() for probe in collected if not probe.denied]
    if allowed:
        raise AssertionError("Cross-tenant IAM isolation broken:\n" + "\n".join(allowed))
