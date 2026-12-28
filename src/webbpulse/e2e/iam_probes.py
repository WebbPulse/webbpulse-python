"""IAM-layer isolation probes: a session tagged for one org reaches its own data and no other org's.

`webbpulse.tenancy.fastapi.scoped_session_dependency` hands each request a session whose role
carries the session tag `org_id`, and the role's policy conditions on
`${aws:PrincipalTag/org_id}`. These probes test that fence from the outside: assume the same
role tagged with one org (`assume_org_session`), then make each call twice, once for that org
and once for another. `assert_isolated` passes only when every call for the session's own org
succeeded and every call for the other org came back AccessDenied.

Both halves matter. A denial alone is also what a role that grants nothing answers, or a probe
aimed at an action, prefix or key the role never had. An answer other than AccessDenied for the
other org, a `NoSuchKey` or an empty page included, means IAM let the request through.

The actions match the tenant-access role the `tenant-foundation` Terraform module creates:
`dynamodb:Query`, `s3:ListBucket`, `s3:GetObject` and `kms:Decrypt`. A product whose role grants
something else sets `KeyTarget.action` and `BucketTarget.prefix`. Every probe is a read, or a
`GenerateDataKey` whose key is discarded, so a probe that is wrongly allowed changes nothing.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, Protocol, TypedDict

from botocore.exceptions import ClientError

from webbpulse.tenancy.core import OrgId, parse_org_id, partition_key
from webbpulse.tenancy.sealed import KEK_PURPOSE, encryption_context
from webbpulse.tenancy.store import KEK_ENTITY

if TYPE_CHECKING:  # pragma: no cover
    import boto3
    from mypy_boto3_dynamodb.client import DynamoDBClient
    from mypy_boto3_kms.client import KMSClient
    from mypy_boto3_s3.client import S3Client

__all__ = [
    "ACCESS_DENIED_CODES",
    "DEFAULT_OBJECT_PREFIX",
    "ORG_ID_TAG",
    "PROBE_ENTITY",
    "AssumeRoleClient",
    "BucketTarget",
    "IamProbe",
    "IsolationProbe",
    "KeyTarget",
    "KmsAction",
    "SessionTag",
    "TableTarget",
    "assert_isolated",
    "assume_org_session",
    "probe_org_isolation",
    "read_wrapped_kek",
]

type KmsAction = Literal["kms:Decrypt", "kms:GenerateDataKey"]
"""The KMS actions a `KeyTarget` can probe."""

ORG_ID_TAG: Final = "org_id"
"""The session tag the tenant-access role's policy conditions on."""

ACCESS_DENIED_CODES: Final = frozenset({"AccessDenied", "AccessDeniedException"})
"""The error codes S3 (`AccessDenied`) and DynamoDB and KMS (`AccessDeniedException`) deny with."""

PROBE_ENTITY: Final = "ISOLATION_PROBE"
"""The entity in the partition key a DynamoDB probe queries."""

DEFAULT_OBJECT_PREFIX: Final = "orgs/"
"""What comes before `<org_id>/` in an object key, unless a `BucketTarget` says otherwise."""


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
    """One call and how AWS answered it.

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

    @property
    def succeeded(self) -> bool:
        """Whether the call went through without any error."""
        return self.error_code is None


@dataclass(frozen=True)
class IsolationProbe:
    """One cross-org call, with the same-org calls that prove its denial means something.

    Attributes:
        controls: Calls each made by a session for its own org, which must all succeed.
        foreign: The same call reaching for another org, which must be denied.
    """

    controls: tuple[IamProbe, ...]
    foreign: IamProbe

    def failures(self) -> tuple[str, ...]:
        """One line per call that did not answer as an isolated role would, empty when isolated."""
        lines = [
            f"{probe.action} on {probe.resource} must succeed for the session's own org ({probe.error_code})"
            for probe in self.controls
            if not probe.succeeded
        ]
        if not self.controls:
            lines.append(f"{self.foreign.action} on {self.foreign.resource} has no same-org call to compare with")
        if not self.foreign.denied:
            outcome = self.foreign.error_code or "success"
            lines.append(f"{self.foreign.action} on {self.foreign.resource} was not denied ({outcome})")
        return tuple(lines)


@dataclass(frozen=True)
class TableTarget:
    """An org-scoped DynamoDB table to probe by leading key.

    Attributes:
        client: A DynamoDB client from the session under test.
        table_name: The physical table name.
        partition_attribute: The partition key attribute name.
    """

    client: DynamoDBClient
    table_name: str
    partition_attribute: str = "pk"


@dataclass(frozen=True)
class BucketTarget:
    """A bucket to probe by per-org prefix, `<prefix><org_id>/`.

    Both objects must exist. S3 answers a missing object with AccessDenied when the caller may
    not list the bucket, so a role that can read every org's objects would look fenced if the
    foreign object were missing. `foreign_client` reads `foreign_key` first to rule that out.

    Attributes:
        client: An S3 client from the session under test.
        foreign_client: An S3 client from a session tagged with the foreign org.
        bucket: The bucket name.
        own_key: The full key of an existing object of the session's own org.
        foreign_key: The full key of an existing object of the foreign org.
        prefix: What comes before `<org_id>/` in every key, with its trailing slash.
    """

    client: S3Client
    foreign_client: S3Client
    bucket: str
    own_key: str
    foreign_key: str
    prefix: str = DEFAULT_OBJECT_PREFIX


@dataclass(frozen=True)
class KeyTarget:
    """A KMS key to probe by encryption context.

    A `kms:Decrypt` probe opens the own org's `ciphertext` under its own context, then sends the
    same ciphertext under the foreign org's. KMS checks IAM first, so a fenced role is answered
    AccessDenied and an over-broad one InvalidCiphertextException, which fails the probe.

    Attributes:
        client: A KMS client from the session under test.
        key_id: The key id, ARN or alias.
        product: The `product` the encryption context carries.
        action: The action to probe, one the role grants.
        ciphertext: What `kms:Decrypt` opens: a blob wrapped under the own org's context, such
            as its KEK from `read_wrapped_kek`. Unused by `kms:GenerateDataKey`.
        purpose: The `purpose` the encryption context carries, which for `kms:Decrypt` is the
            one `ciphertext` was wrapped under.
    """

    client: KMSClient
    key_id: str
    product: str
    action: KmsAction = "kms:Decrypt"
    ciphertext: bytes | None = None
    purpose: str = KEK_PURPOSE

    def __post_init__(self) -> None:
        """Refuse a Decrypt probe with nothing to decrypt.

        Raises:
            ValueError: When `action` is `kms:Decrypt` and `ciphertext` is missing or empty.
        """
        if self.action == "kms:Decrypt" and not self.ciphertext:
            msg = "A kms:Decrypt probe needs a ciphertext wrapped for the session's own org."
            raise ValueError(msg)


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
        org_id: The org the session is tagged with, the own org of the probes it makes.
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


def _query_org(target: TableTarget, org_id: OrgId) -> IamProbe:
    """Query one org's leading key; an empty partition still answers success."""
    key = partition_key(org_id, PROBE_ENTITY)
    return _attempt(
        "dynamodb:Query",
        f"{target.table_name}/{key}",
        lambda: target.client.query(
            TableName=target.table_name,
            KeyConditionExpression="#pk = :pk",
            ExpressionAttributeNames={"#pk": target.partition_attribute},
            ExpressionAttributeValues={":pk": {"S": key}},
            Limit=1,
        ),
    )


def _list_prefix(target: BucketTarget, prefix: str) -> IamProbe:
    """List one org's prefix with the session under test."""
    return _attempt(
        "s3:ListBucket",
        f"s3://{target.bucket}/{prefix}",
        lambda: target.client.list_objects_v2(Bucket=target.bucket, Prefix=prefix, MaxKeys=1),
    )


def _read_object(client: S3Client, bucket: str, key: str) -> IamProbe:
    """Read one object."""
    return _attempt("s3:GetObject", f"s3://{bucket}/{key}", lambda: client.get_object(Bucket=bucket, Key=key))


def _probe_bucket(target: BucketTarget, own_org_id: OrgId, foreign_org_id: OrgId) -> tuple[IsolationProbe, ...]:
    """List both orgs' prefixes and read an object of each."""
    own_prefix = f"{target.prefix}{own_org_id}/"
    foreign_prefix = f"{target.prefix}{foreign_org_id}/"
    for key, prefix in ((target.own_key, own_prefix), (target.foreign_key, foreign_prefix)):
        if not key.startswith(prefix) or key == prefix:
            msg = f"The object key {key!r} is not under {prefix!r}."
            raise ValueError(msg)
    return (
        IsolationProbe(controls=(_list_prefix(target, own_prefix),), foreign=_list_prefix(target, foreign_prefix)),
        IsolationProbe(
            controls=(
                _read_object(target.client, target.bucket, target.own_key),
                _read_object(target.foreign_client, target.bucket, target.foreign_key),
            ),
            foreign=_read_object(target.client, target.bucket, target.foreign_key),
        ),
    )


def _use_key(target: KeyTarget, org_id: OrgId) -> IamProbe:
    """Use the key under one org's encryption context."""
    context = encryption_context(org_id, product=target.product, purpose=target.purpose)

    def call() -> object:
        """Make the configured KMS call."""
        if target.action == "kms:Decrypt":
            return target.client.decrypt(
                KeyId=target.key_id, CiphertextBlob=target.ciphertext or b"", EncryptionContext=context
            )
        return target.client.generate_data_key(KeyId=target.key_id, KeySpec="AES_256", EncryptionContext=context)

    return _attempt(target.action, f"{target.key_id} org_id={org_id}", call)


def read_wrapped_kek(client: DynamoDBClient, table_name: str, org_id: OrgId) -> bytes:
    """Read an org's wrapped KEK from the key store, to give a `KeyTarget` as its ciphertext.

    Args:
        client: A DynamoDB client from a session tagged with `org_id`.
        table_name: The key-store table.
        org_id: The org whose KEK to read.

    Returns:
        The KMS ciphertext of the org's oldest KEK version still stored.

    Raises:
        LookupError: When the org has no wrapped KEK.
    """
    page = client.query(
        TableName=table_name,
        KeyConditionExpression="#pk = :pk",
        ExpressionAttributeNames={"#pk": "pk"},
        ExpressionAttributeValues={":pk": {"S": partition_key(org_id, KEK_ENTITY)}},
    )
    for item in page["Items"]:
        wrapped = item.get("wrapped", {}).get("B")
        if isinstance(wrapped, bytes) and wrapped:
            return wrapped
    msg = f"Org {org_id} has no wrapped KEK in {table_name}."
    raise LookupError(msg)


def probe_org_isolation(own_org_id: OrgId, foreign_org_id: OrgId, *targets: ProbeTarget) -> tuple[IsolationProbe, ...]:
    """Make each target's calls for the session's own org and for a foreign one.

    Build each target's client from a session tagged with `own_org_id`, from
    `assume_org_session`.

    Args:
        own_org_id: The org the session is tagged with, whose data it must reach.
        foreign_org_id: The org whose data the session must not reach.
        targets: The tables, buckets and keys to probe.

    Returns:
        One probe per table and key, and a list probe and a read probe per bucket.

    Raises:
        InvalidOrgId: When either org id is not a canonical ULID.
        ValueError: When both orgs are the same, or a bucket's object is not under its org's
            prefix.
    """
    if parse_org_id(own_org_id) == parse_org_id(foreign_org_id):
        msg = "The own org and the foreign org must differ."
        raise ValueError(msg)
    probes: list[IsolationProbe] = []
    for target in targets:
        if isinstance(target, TableTarget):
            own, foreign = _query_org(target, own_org_id), _query_org(target, foreign_org_id)
            probes.append(IsolationProbe(controls=(own,), foreign=foreign))
        elif isinstance(target, BucketTarget):
            probes.extend(_probe_bucket(target, own_org_id, foreign_org_id))
        else:
            own, foreign = _use_key(target, own_org_id), _use_key(target, foreign_org_id)
            probes.append(IsolationProbe(controls=(own,), foreign=foreign))
    return tuple(probes)


def assert_isolated(probes: Iterable[IsolationProbe]) -> None:
    """Fail unless every same-org call succeeded and every cross-org call was denied.

    Args:
        probes: Probes from `probe_org_isolation`.

    Raises:
        AssertionError: When a same-org call failed, a cross-org call was not denied, or no
            probe ran.
    """
    collected = tuple(probes)
    if not collected:
        msg = "No IAM isolation probe ran; pass at least one target."
        raise AssertionError(msg)
    failures = [line for probe in collected for line in probe.failures()]
    if failures:
        raise AssertionError("Cross-tenant IAM isolation not proven:\n" + "\n".join(failures))
