"""Pytest fixtures for services built on this package.

Enable them with `pytest_plugins = ["webbpulse.testing"]`. They cover a moto-backed
DynamoDB table, a `TestClient` whose requests carry a realistic API Gateway request
context, and a locally signing KMS stand-in. `primary_keys_only` holds moto to DynamoDB's
rule that a key names exactly the table's primary key, and `count_dynamodb_reads` (or the
`dynamodb_reads` fixture) counts the DynamoDB reads a block makes so a test can hold one
request to a read budget. `FakeIdempotencyStore`, `FakePresigner`,
`FakeQueue`, `FakeStripeGateway` and `FakeWebhookSender` are the doubles for the seams a
handler reaches the outside world through, so a test needs neither moto nor a socket, and
`sign_stripe_payload` signs a Stripe webhook body the way Stripe does. `assert_entrypoint_isolation`
is the composition-layer check: it builds every domain's entrypoint in its own interpreter
and holds that each one imports its own domain package and no other. Import only from tests;
it needs the `testing` extra, and `FakeKms` additionally needs `cryptography`, which the
`identity` extra brings in.

Loading the plugin also installs an autouse fixture that runs `clear_fastapi_caches` after
every test. FastAPI memoises callable classification with `functools.lru_cache`, so each
`app.dependency_overrides[dep] = lambda: ...` would otherwise stay pinned, closure and all,
for the life of a pytest-xdist worker. The fixture only touches FastAPI modules that are
already imported and does nothing when FastAPI is absent.

A second autouse fixture applies `serve_current_secret_version`, so a moto Secrets Manager
read that names no version or stage returns the version labelled AWSCURRENT after
`UpdateSecretVersionStage` moves that label, as AWS does. Without it a `SecretStore` write
reads back as if it never happened. It does nothing when moto is absent.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import hmac
import itertools
import json
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import boto3
import botocore.session
import pytest
from botocore.exceptions import BotoCoreError, ClientError
from botocore.handlers import BUILTIN_HANDLERS
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from mypy_boto3_dynamodb.service_resource import Table

    from webbpulse.integrations.stripe import CheckoutLineItem, PaymentMethodCollection, StripeEvent

__all__ = [
    "CheckedKey",
    "DynamoDBRead",
    "DynamoDBReads",
    "EntrypointImports",
    "FakeIdempotencyStore",
    "FakeKms",
    "FakePresigner",
    "FakeQueue",
    "FakeStripeGateway",
    "FakeWebhookSender",
    "assert_api_key_store_contract",
    "assert_audit_log_contract",
    "assert_entrypoint_isolation",
    "assert_reads_constant",
    "assert_share_token_store_contract",
    "assert_users_repository_contract",
    "aws_credentials",
    "clear_fastapi_caches",
    "count_dynamodb_reads",
    "create_table",
    "dynamodb_reads",
    "dynamodb_reset_hooks",
    "dynamodb_resource",
    "enforce_primary_keys",
    "entrypoint_imports",
    "fake_kms",
    "identity_tables",
    "make_request_context_headers",
    "primary_keys_only",
    "rate_limit_table",
    "rsa_key",
    "serve_current_secret_version",
    "sign_stripe_payload",
    "test_client",
]

_RATE_LIMIT_TABLE = "rate-limits"
_CURRENT_STAGE = "AWSCURRENT"


def clear_fastapi_caches() -> int:
    """Clear every `functools` cache defined in an already-imported FastAPI module.

    Walks `fastapi` and each `fastapi.*` module in `sys.modules` and calls `cache_clear()`
    on the callables FastAPI defines that expose both `cache_clear` and `cache_info`. It
    never imports FastAPI, so it is a no-op when FastAPI is absent or not yet loaded.
    Returns the number of distinct caches cleared.
    """
    cleared: set[int] = set()
    for name, module in list(sys.modules.items()):
        if not (name == "fastapi" or name.startswith("fastapi.")) or module is None:
            continue
        for value in list(vars(module).values()):
            if id(value) in cleared or isinstance(value, type) or not callable(value):
                continue
            if not (hasattr(value, "cache_clear") and hasattr(value, "cache_info")):
                continue
            if not str(getattr(value, "__module__", "")).startswith("fastapi"):
                continue
            value.cache_clear()
            cleared.add(id(value))
    return len(cleared)


@pytest.fixture(autouse=True)
def _clear_fastapi_caches() -> Iterator[None]:
    """Clear FastAPI's `lru_cache` memos after each test so overridden callables can be freed."""
    yield
    clear_fastapi_caches()


def serve_current_secret_version(monkeypatch: pytest.MonkeyPatch) -> bool:
    """Make moto serve the AWSCURRENT version to a secret read that names no version or stage.

    moto moves the AWSCURRENT label on `UpdateSecretVersionStage` but keeps serving the version
    it last made current itself, so a compare-and-swap write such as `SecretStore.set_many`
    reads back stale. This wraps moto's backend method so that, after AWSCURRENT moves, the
    version now holding it is the one served. When moto already serves that version the
    wrapper changes nothing, so a fixed moto upgrades safely.

    Args:
        monkeypatch: The patcher that owns the wrap and undoes it.

    Returns:
        Whether the wrap was installed, which it is not when moto cannot be imported.
    """
    try:
        from moto.secretsmanager.models import FakeSecret, SecretsManagerBackend  # noqa: PLC0415
    except ImportError:
        return False

    move_label = SecretsManagerBackend.update_secret_version_stage

    def update_secret_version_stage(
        backend: SecretsManagerBackend,
        secret_id: str,
        version_stage: str,
        remove_from_version_id: str,
        move_to_version_id: str,
    ) -> tuple[str, str]:
        """Move the label as moto does, then serve whichever version holds AWSCURRENT."""
        moved = move_label(backend, secret_id, version_stage, remove_from_version_id, move_to_version_id)
        secret = backend.secrets[secret_id]
        if version_stage == _CURRENT_STAGE and isinstance(secret, FakeSecret):
            current = next(
                (vid for vid, version in secret.versions.items() if _CURRENT_STAGE in version["version_stages"]),
                None,
            )
            if current is not None:
                secret.set_default_version_id(current)
        return moved

    monkeypatch.setattr(SecretsManagerBackend, "update_secret_version_stage", update_secret_version_stage)
    return True


@pytest.fixture(autouse=True)
def _serve_current_secret_version() -> Iterator[None]:
    """Apply `serve_current_secret_version` to every test, undone when the test ends.

    It uses a patcher of its own rather than the `monkeypatch` fixture, so it does not
    change when a test's own patches are undone relative to the fixtures it requests.
    """
    patcher = pytest.MonkeyPatch()
    serve_current_secret_version(patcher)
    try:
        yield
    finally:
        patcher.undo()


@pytest.fixture
def aws_credentials() -> Iterator[None]:
    """Install fake AWS credentials and region for the duration of a test.

    botocore resolves credentials before moto intercepts anything, so setting them keeps
    the suite reproducible and stops a mis-scoped mock from reaching a real account.
    """
    previous = dict(os.environ)
    os.environ.update(
        {
            "AWS_ACCESS_KEY_ID": "testing",
            "AWS_SECRET_ACCESS_KEY": "testing",
            "AWS_SECURITY_TOKEN": "testing",
            "AWS_SESSION_TOKEN": "testing",
            "AWS_DEFAULT_REGION": "us-west-2",
            "AWS_REGION": "us-west-2",
        }
    )
    os.environ.pop("AWS_PROFILE", None)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(previous)


@pytest.fixture
def dynamodb_reset_hooks() -> list[Callable[[], None]]:
    """The cache-clearing callables `dynamodb_resource` runs on setup and teardown.

    The package's own `reset_resource_cache` is always run and is not in this list. A product
    that memoises its own boto3 resource overrides this fixture to add its reset, so its
    conftest drops the wrapper fixture it would otherwise have needed:

    ```python
    @pytest.fixture
    def dynamodb_reset_hooks() -> list[Callable[[], None]]:
        from app.db.client import reset_clients

        return [reset_clients]
    ```

    Each hook runs once before the mock opens and once after it closes, in the order given.
    """
    return []


@pytest.fixture
def dynamodb_resource(aws_credentials: None, dynamodb_reset_hooks: list[Callable[[], None]]) -> Iterator[Any]:
    """A moto-mocked DynamoDB service resource.

    The cached resource in `webbpulse.dynamodb` is cleared on both sides, along with every
    callable `dynamodb_reset_hooks` yields, so no client leaks into or out of the mock.
    """
    from moto import mock_aws  # noqa: PLC0415

    from webbpulse.dynamodb import reset_resource_cache  # noqa: PLC0415

    def reset() -> None:
        """Clear the package's cached resource and then every caller-supplied cache."""
        reset_resource_cache()
        for hook in dynamodb_reset_hooks:
            hook()

    reset()
    with mock_aws():
        yield boto3.resource("dynamodb", region_name="us-west-2")
    reset()


def create_table(
    resource: Any,
    name: str,
    *,
    hash_key: str = "pk",
    range_key: str | None = None,
    ttl_attribute: str | None = None,
    attribute_definitions: Collection[Mapping[str, str]] = (),
    global_secondary_indexes: Collection[Mapping[str, Any]] = (),
    stream_specification: Mapping[str, Any] | None = None,
    request: Mapping[str, Any] | None = None,
) -> Table:
    """Create one on-demand table, wait for it to exist and apply its TTL.

    The keyword arguments shape the common case. `request` is the escape hatch for anything
    they do not cover: a product holding a whole `CreateTable` keyword mapping, such as the
    one `webbpulse.identity.storage.TableSpec.create_table_request` builds, passes it whole
    and still gets the waiting and the TTL this helper does. Its keys win over the ones built
    here, so `request={"BillingMode": "PROVISIONED", ...}` overrides the default billing mode,
    and `TableName` is always `name`.

    Args:
        resource: A DynamoDB service resource, usually the `dynamodb_resource` fixture.
        name: The table name, which overrides any `TableName` in `request`.
        hash_key: The partition key attribute, typed `S`.
        range_key: The sort key attribute, typed `S`, or `None` for a hash-only table.
        ttl_attribute: Enables time to live on this attribute after the table exists. TTL is
            not part of `CreateTable`, so it is a second call either way.
        attribute_definitions: Extra `AttributeDefinitions` entries, for attributes an index
            keys on. They are merged with the key attributes, later entries winning, since
            DynamoDB rejects a name defined twice.
        global_secondary_indexes: `GlobalSecondaryIndexes` entries, passed through as given.
        stream_specification: The `StreamSpecification`, for a table a consumer test reads a
            stream from.
        request: Any further `CreateTable` keyword arguments, merged over everything above.

    Returns:
        The created `Table`, ready to use.
    """
    attributes: dict[str, dict[str, str]] = {hash_key: {"AttributeName": hash_key, "AttributeType": "S"}}
    schema: list[dict[str, str]] = [{"AttributeName": hash_key, "KeyType": "HASH"}]
    if range_key:
        attributes[range_key] = {"AttributeName": range_key, "AttributeType": "S"}
        schema.append({"AttributeName": range_key, "KeyType": "RANGE"})
    for definition in attribute_definitions:
        attributes[definition["AttributeName"]] = dict(definition)

    kwargs: dict[str, Any] = {
        "KeySchema": schema,
        "AttributeDefinitions": list(attributes.values()),
        "BillingMode": "PAY_PER_REQUEST",
    }
    if global_secondary_indexes:
        kwargs["GlobalSecondaryIndexes"] = [dict(index) for index in global_secondary_indexes]
    if stream_specification is not None:
        kwargs["StreamSpecification"] = dict(stream_specification)
    if request:
        kwargs.update(request)
    kwargs["TableName"] = name

    table = resource.create_table(**kwargs)
    table.wait_until_exists()
    if ttl_attribute:
        resource.meta.client.update_time_to_live(
            TableName=name,
            TimeToLiveSpecification={"Enabled": True, "AttributeName": ttl_attribute},
        )
    typed_table: Table = table
    return typed_table


@pytest.fixture
def rate_limit_table(dynamodb_resource: Any) -> Table:
    """The `rate-limits` table, shaped as the Terraform module creates it.

    Neither moto nor DynamoDB expires items promptly, so assert on the window key changing
    rather than on an old item having gone.
    """
    from webbpulse.ratelimit import TTL_ATTRIBUTE  # noqa: PLC0415

    return create_table(dynamodb_resource, _RATE_LIMIT_TABLE, ttl_attribute=TTL_ATTRIBUTE)


@pytest.fixture
def identity_tables(dynamodb_resource: Any) -> Any:
    """Every identity table plus `users`, created under no prefix in the moto mock.

    The tables `webbpulse.identity.glue.create_identity_tables` builds, so a test drives the
    same schema a deployed service does. Yields the DynamoDB client they were created with,
    for a test that needs a second call against it.
    """
    from webbpulse.identity.glue import create_identity_tables  # noqa: PLC0415

    client = dynamodb_resource.meta.client
    create_identity_tables(client, "")
    return client


@dataclass(frozen=True)
class CheckedKey:
    """One DynamoDB key the primary key guard checked, recorded whether it passed or not."""

    operation: str
    table: str
    names: frozenset[str]


_KEY_MISMATCH = "The provided key element does not match the schema"
_GUARD_EVENT = "before-parameter-build.dynamodb"
_GUARD_ID = "webbpulse-primary-key-guard"
_guard_recorders: list[list[CheckedKey]] = []
_guard_schemas: dict[tuple[str, str], frozenset[str]] = {}
_guard_clients: dict[str, Any] = {}


def _keys_in_request(operation: str, params: Mapping[str, Any]) -> Iterator[tuple[str, Any]]:
    """Yield every `(table name, key)` pair a DynamoDB request addresses by primary key."""
    if operation in {"GetItem", "UpdateItem", "DeleteItem"}:
        yield params.get("TableName", ""), params.get("Key")
    elif operation == "BatchGetItem":
        for table, spec in (params.get("RequestItems") or {}).items():
            for key in (spec or {}).get("Keys") or ():
                yield table, key
    elif operation == "BatchWriteItem":
        for table, requests in (params.get("RequestItems") or {}).items():
            for request in requests or ():
                if "DeleteRequest" in request:
                    yield table, request["DeleteRequest"].get("Key")
    elif operation in {"TransactWriteItems", "TransactGetItems"}:
        for item in params.get("TransactItems") or ():
            for kind in ("Get", "Update", "Delete", "ConditionCheck"):
                if kind in item:
                    yield item[kind].get("TableName", ""), item[kind].get("Key")


def _moto_is_mocking() -> bool:
    """Whether a moto mock is intercepting botocore requests right now."""
    from moto.core.models import botocore_stubber  # noqa: PLC0415

    return bool(getattr(botocore_stubber, "enabled", False))


def _table_key_names(region: str, table: str, *, refresh: bool = False) -> frozenset[str] | None:
    """The attribute names of `table`'s primary key, or `None` when it cannot be described."""
    cached = (region, table)
    if refresh or cached not in _guard_schemas:
        client: Any = _guard_clients.get(region)
        if client is None:
            client = botocore.session.get_session().create_client("dynamodb", region_name=region)
            _guard_clients[region] = client
        try:
            schema = client.describe_table(TableName=table)["Table"]["KeySchema"]
        except (BotoCoreError, ClientError):
            return None
        _guard_schemas[cached] = frozenset(part["AttributeName"] for part in schema)
    return _guard_schemas[cached]


def _check_primary_keys(params: Mapping[str, Any], model: Any, context: Mapping[str, Any], **_: Any) -> None:
    """The botocore handler that refuses a key which is not exactly its table's primary key."""
    if not _guard_recorders or not _moto_is_mocking():
        return

    operation = model.name
    region = context.get("client_region") or os.environ.get("AWS_DEFAULT_REGION", "us-west-2")
    for table, key in _keys_in_request(operation, params):
        if not table or not isinstance(key, Mapping):
            continue
        names = frozenset(key)
        for recorder in _guard_recorders:
            recorder.append(CheckedKey(operation, table, names))
        expected = _table_key_names(region, table)
        if expected is None or names == expected:
            continue
        if names == _table_key_names(region, table, refresh=True):
            continue
        raise ClientError(
            {"Error": {"Code": "ValidationException", "Message": _KEY_MISMATCH}},
            operation,
        )


def _install_handler(handler: Callable[..., None], unique_id: str) -> None:
    """Register an inert DynamoDB handler on every botocore session, present and future."""
    if (_GUARD_EVENT, handler) not in BUILTIN_HANDLERS:
        BUILTIN_HANDLERS.append((_GUARD_EVENT, handler))
    if boto3.DEFAULT_SESSION is not None:
        boto3.DEFAULT_SESSION.events.register(_GUARD_EVENT, handler, unique_id=unique_id)


_install_handler(_check_primary_keys, _GUARD_ID)


@contextmanager
def enforce_primary_keys() -> Iterator[list[CheckedKey]]:
    """Make moto refuse a DynamoDB key that is not exactly its table's primary key.

    moto validates a key against the key attributes of the table and of its indexes, so a
    `GetItem` naming a GSI key beside the primary one succeeds there and fails in DynamoDB
    with `ValidationException: The provided key element does not match the schema`. Inside
    this block a botocore handler raises that same `ClientError` first. It checks `GetItem`,
    `UpdateItem` and `DeleteItem`, the keys of `BatchGetItem`, the deletes of
    `BatchWriteItem`, and every keyed entry of `TransactGetItems` and `TransactWriteItems`,
    whether the call comes from a `Repository`, a boto3 `Table` or a bare client.

    The key schema is read with `DescribeTable` against the mock and cached per table for
    the block. It acts only while a moto mock is active and leaves a table it cannot describe
    to moto. The handler is registered, inert, when this module is imported, on boto3's
    default session and every session made afterwards, so only a client built on another
    session before that import is missed.

    Yields:
        The `CheckedKey` of every key checked in the block, in call order, passed or not.
    """
    recorder: list[CheckedKey] = []
    _guard_schemas.clear()
    _guard_recorders.append(recorder)
    try:
        yield recorder
    finally:
        _guard_recorders.remove(recorder)
        _guard_schemas.clear()


@pytest.fixture
def primary_keys_only() -> Iterator[list[CheckedKey]]:
    """Run the test under `enforce_primary_keys`, yielding the keys it checked.

    Opt in. The recommended adoption is autouse from a product's `conftest.py`, so every
    moto test holds keys to the real DynamoDB rule:

    ```python
    @pytest.fixture(autouse=True)
    def _primary_keys_only(primary_keys_only: list[CheckedKey]) -> list[CheckedKey]:
        return primary_keys_only
    ```
    """
    with enforce_primary_keys() as checked:
        yield checked


_READ_OPERATIONS = frozenset({"GetItem", "BatchGetItem", "Query", "Scan", "TransactGetItems"})
_READ_ID = "webbpulse-dynamodb-read-counter"
_read_recorders: list[DynamoDBReads] = []
_read_lock = threading.Lock()


@dataclass(frozen=True)
class DynamoDBRead:
    """One DynamoDB read request, as `count_dynamodb_reads` recorded it.

    Attributes:
        operation: The API operation, one of `GetItem`, `BatchGetItem`, `Query`, `Scan`
            and `TransactGetItems`. A paginated `Query` or `Scan` records one read per page.
        tables: The tables the request names, in request order and without repeats.
        keys: The primary keys the request addresses: one for `GetItem`, every key of a
            `BatchGetItem` or `TransactGetItems`, and none for `Query` and `Scan`.
        index: The index a `Query` or `Scan` reads, or `None` for the base table.
    """

    operation: str
    tables: tuple[str, ...]
    keys: int
    index: str | None = None

    def describe(self) -> str:
        """Render the read as one line naming its operation, tables, index and key count.

        Returns:
            Such as `BatchGetItem issues (25 keys)` or `Query issues index by-team`.
        """
        parts = [self.operation, ", ".join(self.tables) or "?"]
        if self.index:
            parts.append(f"index {self.index}")
        if self.operation in {"BatchGetItem", "TransactGetItems"}:
            parts.append(f"({self.keys} keys)")
        return " ".join(parts)


@dataclass
class DynamoDBReads:
    """The DynamoDB reads made inside one `count_dynamodb_reads` block, in call order.

    Attributes:
        calls: Every read request recorded so far. The list keeps growing until the block
            exits, so an assertion made inside the block sees the reads up to that point.
    """

    calls: list[DynamoDBRead] = dataclasses.field(default_factory=list)

    @property
    def count(self) -> int:
        """The number of read requests, each `Query` or `Scan` page counted once."""
        return len(self.calls)

    @property
    def keys(self) -> int:
        """The number of primary keys the `GetItem`, `BatchGetItem` and `TransactGetItems` calls addressed."""
        return sum(call.keys for call in self.calls)

    @property
    def total(self) -> int:
        """The number of read requests; the same as `count`, under the name STUP-1009's counter used."""
        return self.count

    @property
    def operations(self) -> Counter[str]:
        """The read requests counted per operation, as a `Counter`."""
        return Counter(self.snapshot())

    def snapshot(self) -> dict[str, int]:
        """Copy the per-operation counts, safely while other threads are still reading.

        Returns:
            Each operation called so far mapped to its number of requests, for a message.
        """
        with _read_lock:
            return self.by_operation()

    def by_operation(self) -> dict[str, int]:
        """Count the read requests per operation.

        Returns:
            Each operation that was called mapped to its number of requests, in the order
            each was first called.
        """
        counts: dict[str, int] = {}
        for call in self.calls:
            counts[call.operation] = counts.get(call.operation, 0) + 1
        return counts

    def of(self, operation: str) -> list[DynamoDBRead]:
        """The recorded read requests of one operation.

        Args:
            operation: An operation name such as `GetItem`.

        Returns:
            Those reads, in call order.

        Raises:
            ValueError: `operation` is not a DynamoDB read operation.
        """
        if operation not in _READ_OPERATIONS:
            msg = f"{operation!r} is not a DynamoDB read operation; expected one of {sorted(_READ_OPERATIONS)}"
            raise ValueError(msg)
        return [call for call in self.calls if call.operation == operation]

    def describe(self) -> str:
        """Render every recorded read, numbered, one per line, then any repeated reads.

        A read repeated with the same operation, tables and index is the shape of an N+1, so
        each one made more than once is summarised after the list.

        Returns:
            The listing, or `no DynamoDB reads` when nothing was read.
        """
        if not self.calls:
            return "no DynamoDB reads"
        lines = [f"  {number}. {call.describe()}" for number, call in enumerate(self.calls, start=1)]
        repeats: dict[tuple[str, tuple[str, ...], str | None], int] = {}
        for call in self.calls:
            shape = (call.operation, call.tables, call.index)
            repeats[shape] = repeats.get(shape, 0) + 1
        repeated = [
            f"  {operation} {', '.join(tables) or '?'}{f' index {index}' if index else ''} x{times}"
            for (operation, tables, index), times in repeats.items()
            if times > 1
        ]
        if repeated:
            lines.extend(["Repeated reads, a possible N+1:", *repeated])
        return "\n".join(lines)

    def assert_at_most(self, budget: int, *, operation: str | None = None, table: str | None = None) -> None:
        """Fail when more read requests were made than the budget allows.

        Args:
            budget: The most read requests allowed. Zero asserts there were none.
            operation: Count only this operation's requests, such as `GetItem`; `None`
                counts every read.
            table: Count only requests naming this table; `None` counts every table.

        Raises:
            AssertionError: The count is over the budget. The message lists every read.
            ValueError: `budget` is negative, or `operation` is not a read operation.
        """
        if budget < 0:
            msg = f"budget must be zero or more, got {budget}"
            raise ValueError(msg)
        counted = self.calls if operation is None else self.of(operation)
        if table is not None:
            counted = [call for call in counted if table in call.tables]
        if len(counted) <= budget:
            return
        what = "DynamoDB reads" if operation is None else f"DynamoDB {operation} calls"
        where = "" if table is None else f" of {table}"
        message = f"made {len(counted)} {what}{where}, over the budget of {budget}:\n{self.describe()}"
        raise AssertionError(message)

    def assert_no_growth_over(self, baseline: DynamoDBReads) -> None:
        """Fail when any operation was called more often here than in a smaller baseline run.

        Run the same request over a small fixture and a larger one; a handler whose reads do
        not depend on the number of items makes as many of each operation both times, and an
        N+1 makes more. Comparing the two catches that without a hand-tuned absolute budget.

        Args:
            baseline: The reads of the same request over the smaller fixture.

        Raises:
            AssertionError: An operation grew. The message names each growth and lists every
                read of this, the larger, run.
        """
        before = baseline.by_operation()
        grown = [
            f"{operation}: {before.get(operation, 0)} -> {times}"
            for operation, times in self.by_operation().items()
            if times > before.get(operation, 0)
        ]
        if grown:
            message = f"DynamoDB reads grew with the fixture size ({'; '.join(grown)}):\n{self.describe()}"
            raise AssertionError(message)

    def assert_operations(self, expected: Mapping[str, int]) -> None:
        """Fail unless each named operation was called exactly the given number of times.

        Operations left out of `expected` are not checked, so `{"BatchGetItem": 1,
        "GetItem": 0}` pins one batch and no single gets whatever else was read.

        Args:
            expected: Each read operation mapped to its exact number of requests.

        Raises:
            AssertionError: A count differs. The message names each difference and lists
                every read.
            ValueError: A key is not a DynamoDB read operation.
        """
        differences = [
            f"{operation}: expected {times}, got {len(self.of(operation))}"
            for operation, times in expected.items()
            if len(self.of(operation)) != times
        ]
        if differences:
            message = f"DynamoDB read counts differ ({'; '.join(differences)}):\n{self.describe()}"
            raise AssertionError(message)


def _read_from_request(operation: str, params: Mapping[str, Any]) -> DynamoDBRead:
    """Describe one read request from its API parameters."""
    if operation == "BatchGetItem":
        items: Mapping[str, Any] = params.get("RequestItems") or {}
        keys = sum(len((spec or {}).get("Keys") or ()) for spec in items.values())
        return DynamoDBRead(operation, tuple(items), keys)
    if operation == "TransactGetItems":
        tables: dict[str, None] = {}
        entries = [item.get("Get") or {} for item in params.get("TransactItems") or ()]
        for entry in entries:
            tables.setdefault(entry.get("TableName", ""), None)
        return DynamoDBRead(operation, tuple(tables), len(entries))
    table = (params.get("TableName", ""),)
    if operation == "GetItem":
        return DynamoDBRead(operation, table, 1)
    return DynamoDBRead(operation, table, 0, params.get("IndexName"))


def _record_read(params: Mapping[str, Any], model: Any, **_: Any) -> None:
    """The botocore handler that records a DynamoDB read with every open read counter."""
    if not _read_recorders or model.name not in _READ_OPERATIONS:
        return
    read = _read_from_request(model.name, params)
    with _read_lock:
        for recorder in _read_recorders:
            recorder.calls.append(read)


_install_handler(_record_read, _READ_ID)


@contextmanager
def count_dynamodb_reads() -> Iterator[DynamoDBReads]:
    """Record every DynamoDB read request made inside the block.

    The gate for N+1 reads: wrap one request through a `TestClient` and hold its reads to a
    budget, so a handler that reads once per item fails in CI rather than on a page load.

    ```python
    with count_dynamodb_reads() as reads:
        client.get("/home")
    reads.assert_at_most(4)
    reads.assert_operations({"GetItem": 0})
    ```

    It records `GetItem`, `BatchGetItem`, `Query`, `Scan` and `TransactGetItems`, one entry
    per request, so a paginated `Query` counts once per page and a `BatchGetItem` retried
    for its unprocessed keys counts once per attempt. Each entry carries its tables, index
    and key count. It hooks botocore's `before-parameter-build` event, so it sees a call from
    a `Repository`, a boto3 `Table` or a bare client, made on any thread, mocked by moto or
    not. The handler is registered, inert, when this module is imported, on boto3's default
    session and every session made afterwards, so only a client built on another session
    before that import is missed. Blocks nest, and each records every read inside it.

    Yields:
        The `DynamoDBReads` the block's reads are appended to.
    """
    reads = DynamoDBReads()
    with _read_lock:
        _read_recorders.append(reads)
    try:
        yield reads
    finally:
        with _read_lock:
            _read_recorders.remove(reads)


def assert_reads_constant(run: Callable[[int], object], *, sizes: Sequence[int] = (2, 8)) -> list[DynamoDBReads]:
    """Fail when a request's DynamoDB reads grow with the size of its fixture.

    `run(size)` seeds `size` items and makes the request; only reads it makes are counted, so
    seeding with writes costs nothing. Each run after the first is held to the one before by
    `DynamoDBReads.assert_no_growth_over`, so an N+1 fails with every read listed whatever
    the absolute count.

    ```python
    def load_home(size: int) -> None:
        seed_issues(size)
        assert client.get("/home").status_code == 200

    assert_reads_constant(load_home, sizes=(2, 8))
    ```

    Args:
        run: Seeds the given number of items and makes the request under test.
        sizes: The fixture sizes to run, smallest first; at least two, strictly increasing.

    Returns:
        The reads of each run, in the order of `sizes`.

    Raises:
        AssertionError: A larger run made more of some operation than the run before it.
        ValueError: `sizes` has fewer than two entries or is not strictly increasing.
    """
    if len(sizes) < 2 or any(later <= earlier for earlier, later in itertools.pairwise(sizes)):
        msg = f"sizes must be at least two strictly increasing counts, got {list(sizes)}"
        raise ValueError(msg)
    runs: list[DynamoDBReads] = []
    for size in sizes:
        with count_dynamodb_reads() as reads:
            run(size)
        if runs:
            reads.assert_no_growth_over(runs[-1])
        runs.append(reads)
    return runs


@pytest.fixture
def dynamodb_reads() -> Iterator[DynamoDBReads]:
    """Run the test under `count_dynamodb_reads`, yielding the reads it made.

    It counts the whole test, setup included, so for one request prefer the context manager
    around just that call.
    """
    with count_dynamodb_reads() as reads:
        yield reads


def assert_users_repository_contract(repository: Any, *, email: str = "Someone@Example.COM") -> None:
    """Assert one users repository satisfies the shared contract, or raise `AssertionError`.

    The behaviour every product's `users` table owes the identity hooks: a row that round
    trips, a case-insensitive address lookup, an update that keeps the lookup index in step,
    a `KeyError` for an absent row, a batch read that skips what is gone, and a delete that
    is idempotent. A product with its own repository calls this from one test rather than
    restating the six.

    `repository` is anything with `webbpulse.identity.DynamoUsersRepository`'s methods, so a
    product's own class qualifies without importing this package's model.
    """
    from webbpulse.identity.users import User  # noqa: PLC0415

    stored = repository.create(User(id="contract-1", email=email, display_name="Someone"))
    assert stored.id == "contract-1"

    found = repository.get("contract-1")
    assert found is not None, "A created user must be readable by id."
    assert found.display_name == "Someone"
    assert found.email_verified is False

    assert repository.get_by_email(email.lower()) is not None, "The address lookup must ignore case."
    assert repository.get_by_email(email.upper()) is not None, "The address lookup must ignore case."
    assert repository.get_by_email(f"  {email}  ") is not None, "The address lookup must ignore space."
    assert repository.get_by_email("nobody@example.com") is None
    assert repository.get_by_email("") is None

    verified = repository.update("contract-1", email_verified=True)
    assert verified.email_verified is True

    moved = repository.update("contract-1", email="Moved@Example.COM")
    assert moved.email_lower == "moved@example.com"
    assert repository.get_by_email("moved@example.com") is not None
    assert repository.get_by_email(email) is None, "The index must not still carry the old address."

    try:
        repository.update("missing", display_name="Nobody")
    except KeyError:
        pass
    else:  # pragma: no cover
        msg = "update must raise KeyError for a row that is not there."
        raise AssertionError(msg)

    many = repository.get_many(["contract-1", "missing"])
    assert set(many) == {"contract-1"}, "get_many must skip an id that is gone."

    assert repository.get("") is None
    assert repository.delete("contract-1") is True
    assert repository.delete("contract-1") is False, "delete must be idempotent."
    assert repository.get("contract-1") is None


def assert_api_key_store_contract(store: Any, *, tenant_id: str = "contract-tenant") -> None:
    """Assert one `ApiKeyStore` satisfies the shared contract, or raise `AssertionError`.

    The behaviour the identity package's verification and a settings page owe every store: a
    minted key that round trips with its id, kind, creator and metadata intact, a tenant
    listing, a count cheap enough to gate a create on, a revoke by id that needs no secret,
    a row written before `key_id` existed staying revocable through its hash, and a tenant
    purge that deletes every row of one tenant and none of another's.

    `store` is anything with `webbpulse.identity.ApiKeyStore`'s methods, so a product's own
    class qualifies without subclassing this package's base.

    The store must be empty of `tenant_id` and of `<tenant_id>-other` when this is called,
    because the contract asserts exact counts. It leaves both empty.
    """
    from webbpulse.identity.api_keys import ApiKeyRecord, hash_key, mint, verify  # noqa: PLC0415

    assert store.count_for_tenant(tenant_id) == 0, "A tenant with no keys must count zero."
    assert store.list_for_tenant(tenant_id) == [], "A tenant with no keys must list empty."

    minted = mint(
        user_id="contract-user",
        tenant_id=tenant_id,
        scopes=["issues:read"],
        name="Contract key",
        store=store,
        kind="service",
        created_by="contract-admin",
        metadata={"label": "ci", "nested": {"team": "platform"}},
        created_at="2026-01-01T00:00:00Z",
    )
    record = minted.record
    assert record.key_id, "mint must allocate a key_id."
    assert record.revoke_handle == record.key_id

    stored = store.get(record.key_hash)
    assert stored is not None, "A minted key must be readable by its hash."
    assert stored.key_id == record.key_id, "key_id must round trip."
    assert stored.kind == "service", "kind must round trip."
    assert stored.created_by == "contract-admin", "created_by must round trip."
    assert stored.metadata == {"label": "ci", "nested": {"team": "platform"}}, "metadata must round trip untouched."

    assert store.count_for_tenant(tenant_id) == 1
    assert [row.key_id for row in store.list_for_tenant(tenant_id)] == [record.key_id]
    assert store.count_for_tenant("") == 0, "An empty tenant must never count another tenant's keys."

    found = store.get_by_id(tenant_id, record.key_id)
    assert found is not None, "get_by_id must find a key by its id."
    assert found.key_hash == record.key_hash
    assert store.get_by_id("other-tenant", record.key_id) is None, "A key id must not resolve in another tenant."
    assert store.get_by_id(tenant_id, "missing") is None
    assert store.get_by_id(tenant_id, "") is None

    assert verify(minted.plaintext, store) is not None, "A fresh key must verify."
    revoked = store.revoke_by_id(tenant_id, record.key_id)
    assert revoked is not None, "revoke_by_id must revoke a live key."
    assert store.revoke_by_id(tenant_id, record.key_id) is None, "A second revoke must report nothing to do."
    assert verify(minted.plaintext, store) is None, "A revoked key must stop verifying."

    legacy_plaintext = "wpk_contract-legacy"
    legacy = ApiKeyRecord(
        key_hash=hash_key(legacy_plaintext),
        user_id="contract-user",
        tenant_id=tenant_id,
        prefix="wpk_contract",
        created_at="2026-01-02T00:00:00Z",
    )
    assert legacy.key_id == "", "A record built without a key_id must have none."
    assert legacy.revoke_handle == legacy.key_hash, "revoke_handle must fall back to the hash."
    store.put(legacy)

    reloaded = store.get(legacy.key_hash)
    assert reloaded is not None, "A row with no key_id must still load."
    assert reloaded.key_id == ""
    assert reloaded.kind == "user", "A row with no kind must default to the user kind."
    assert reloaded.created_by is None, "An unrecorded creator must be None, not an empty string."
    assert reloaded.metadata == {}

    assert store.count_for_tenant(tenant_id) == 2
    by_hash = store.get_by_id(tenant_id, legacy.key_hash)
    assert by_hash is not None, "A row with no key_id must be reachable by its hash."
    assert store.revoke_by_id(tenant_id, legacy.key_hash) is not None, "A legacy row must be revocable by its hash."
    assert verify(legacy_plaintext, store) is None

    adopted = dataclasses.replace(legacy, key_hash=hash_key("wpk_contract-adopted"), key_id="adopted-id")
    assert adopted.revoke_handle == "adopted-id"

    other_tenant = f"{tenant_id}-other"
    survivor = mint(user_id="contract-user", tenant_id=other_tenant, scopes=[], store=store).record
    assert store.delete_all_for_tenant("") == 0, "An empty tenant must never delete another tenant's keys."
    assert store.delete_all_for_tenant(tenant_id) == 2, "delete_all_for_tenant must delete revoked keys too."
    assert store.list_for_tenant(tenant_id) == [], "A purged tenant must list empty."
    assert store.count_for_tenant(tenant_id) == 0, "A purged tenant must count zero."
    assert store.get(record.key_hash) is None, "A purged key must be gone, not revoked."
    assert store.delete_all_for_tenant(tenant_id) == 0, "A second purge must report nothing to do."
    assert store.get(survivor.key_hash) is not None, "A purge must not reach another tenant's keys."
    assert store.delete_all_for_tenant(other_tenant) == 1


def assert_share_token_store_contract(store: Any, *, tenant_id: str = "contract-tenant") -> None:
    """Assert one `ShareTokenStore` satisfies the shared contract, or raise `AssertionError`.

    The behaviour a product's share listing owes every store: a token that round trips with
    its target, a per-target listing that returns that target's rows and no other's, a revoke
    that clears every link onto one resource, and a token minted with no target staying
    resolvable while never appearing in a target listing.

    `store` is anything with `webbpulse.identity.ShareTokenStore`'s methods.

    The store must be empty of `tenant_id` when this is called, because the contract asserts
    exact listings.
    """
    from webbpulse.identity.share_tokens import ShareTarget, mint_share_token, verify_share_token  # noqa: PLC0415

    issue = ShareTarget(type="issue", id="i1")
    other = ShareTarget(type="issue", id="i2")
    view = ShareTarget(type="view", id="i1")

    assert store.list_for_target(tenant_id, issue) == [], "A target with no links must list empty."

    first = mint_share_token(
        tenant_id=tenant_id,
        capability={"project_id": "p1", "title": "One"},
        target=issue,
        store=store,
        created_at="2026-01-01T00:00:00Z",
    )
    second = mint_share_token(
        tenant_id=tenant_id,
        capability={"project_id": "p1", "title": "Two"},
        target=("issue", "i1"),
        store=store,
        created_at="2026-01-02T00:00:00Z",
    )
    mint_share_token(tenant_id=tenant_id, target=other, store=store, created_at="2026-01-03T00:00:00Z")
    mint_share_token(tenant_id=tenant_id, target=view, store=store, created_at="2026-01-04T00:00:00Z")
    untargeted = mint_share_token(tenant_id=tenant_id, store=store, created_at="2026-01-05T00:00:00Z")

    stored = store.get(first.record.token_hash)
    assert stored is not None
    assert stored.target == issue, "The target must round trip."
    assert stored.target_key == "issue#i1"
    assert stored.capability == {"project_id": "p1", "title": "One"}, "capability must round trip beside the target."

    hashes = [row.token_hash for row in store.list_for_target(tenant_id, issue)]
    assert hashes == [first.record.token_hash, second.record.token_hash], "A target listing is oldest first."

    assert [row.token_hash for row in store.list_for_target(tenant_id, other)] == [
        row.token_hash for row in store.list_for_target(tenant_id, ("issue", "i2"))
    ], "A pair and a ShareTarget must name the same target."

    view_rows = store.list_for_target(tenant_id, view)
    assert len(view_rows) == 1, "A type and an id must be matched together, not either alone."
    assert view_rows[0].target_type == "view"

    assert store.list_for_target("other-tenant", issue) == [], "A target must not resolve in another tenant."
    assert store.list_for_target("", issue) == [], "An empty tenant must never span tenants."
    assert store.list_for_target(tenant_id, ("issue", "")) == [], "An incomplete target must list empty."

    assert untargeted.record.target_key == "", "A token with no target carries no target key."
    assert verify_share_token(untargeted.plaintext, store) is not None, "A token with no target still resolves."
    assert all(row.token_hash != untargeted.record.token_hash for row in store.list_for_target(tenant_id, issue)), (
        "A token with no target must not appear in a target listing."
    )

    assert store.revoke_all_for_target(tenant_id, issue) == 2, "Revoking a target clears every link onto it."
    assert store.revoke_all_for_target(tenant_id, issue) == 0, "A second revoke must report nothing to do."
    assert verify_share_token(first.plaintext, store) is None
    assert verify_share_token(second.plaintext, store) is None
    assert len(store.list_for_target(tenant_id, issue)) == 2, "A revoked link stays listed."
    assert store.revoke_all_for_target(tenant_id, other) == 1, "Another target must be untouched."


def assert_audit_log_contract(store: Any, *, tenant_id: str = "contract-tenant") -> None:
    """Assert one `AuditLogStore` satisfies the shared contract, or raise `AssertionError`.

    The behaviour an admin audit page owes every store: an append that round trips and
    refuses a duplicate, a listing newest first that never reaches another tenant, cursors
    that resume only the listing they came from, a time range with `since` inclusive and
    `until` exclusive, target, actor and action narrowing, and a purge that removes one
    tenant's log and no other's. A recorded API key display prefix and a label-only target
    read back unchanged, while a full API key is scrubbed before it is stored.

    `store` is anything with `webbpulse.audit.AuditLogStore`'s methods. The store must hold
    nothing for `tenant_id` or `<tenant_id>-other` when this is called, because the contract
    asserts exact listings.
    """
    from webbpulse.audit import (  # noqa: PLC0415
        REDACTED,
        AuditActor,
        AuditCatalogue,
        AuditEvent,
        AuditEventExists,
        AuditQuery,
        AuditRecorder,
        AuditTarget,
        iter_events,
    )
    from webbpulse.dynamodb import InvalidStartKey  # noqa: PLC0415
    from webbpulse.identity.api_keys import display_prefix, new_key  # noqa: PLC0415

    other_tenant = f"{tenant_id}-other"
    start = datetime(2026, 1, 1, tzinfo=UTC)
    alice = AuditActor(id="alice", kind="user", source="web", ip="203.0.113.1", amr=("pwd", "otp"))
    bob = AuditActor(id="bob", kind="api_key", source="api")
    workspace = AuditTarget(type="workspace", id="w1", label="Main")
    token = AuditTarget(type="token", id="t1", label="CI token")

    assert store.list_events(tenant_id).events == [], "A tenant with no events must list empty."

    specs = [
        (alice, "workspace.updated", workspace),
        (bob, "token.created", token),
        (alice, "token.revoked", token),
        (bob, "workspace.updated", workspace),
        (alice, "variable.updated", AuditTarget()),
    ]
    written = [
        store.append(
            AuditEvent(
                tenant_id=tenant_id,
                action=action,
                actor=actor,
                target=target,
                payload={"step": index, "nested": {"ok": True}},
                occurred_at=start + timedelta(minutes=index),
            )
        )
        for index, (actor, action, target) in enumerate(specs)
    ]
    elsewhere = AuditEvent(tenant_id=other_tenant, action="workspace.updated", actor=alice, target=workspace)
    store.append(elsewhere)
    ids = [event.event_id for event in written]

    def listed(query: AuditQuery | None = None) -> list[str]:
        """Every matching event id, newest first, following cursors."""
        return [event.event_id for event in iter_events(store, tenant_id, query, page_size=2)]

    page = store.list_events(tenant_id, limit=10)
    assert [event.event_id for event in page.events] == ids[::-1], "A listing is newest first."
    assert page.next_cursor is None, "A listing that read everything carries no cursor."
    newest = page.events[0]
    assert newest.action == "variable.updated", "The action must round trip."
    assert newest.actor == alice, "The actor must round trip with its amr."
    assert not newest.target, "An event with no target must come back with none."
    assert newest.payload == {"step": 4, "nested": {"ok": True}}, "The payload must round trip as plain JSON."
    assert newest.occurred_at == start + timedelta(minutes=4), "occurred_at must round trip, aware."
    assert page.events[1].target == workspace, "The target must round trip with its label."

    try:
        store.append(written[0])
    except AuditEventExists:
        pass
    else:
        msg = "Appending an existing event id must raise AuditEventExists."
        raise AssertionError(msg)

    first = store.list_events(tenant_id, limit=2)
    assert [event.event_id for event in first.events] == ids[:2:-1]
    assert first.next_cursor is not None, "A short page must carry a cursor."
    second = store.list_events(tenant_id, limit=2, cursor=first.next_cursor)
    assert [event.event_id for event in second.events] == ids[2:0:-1], "A cursor resumes after its page."
    assert listed() == ids[::-1], "Following cursors must reach every event once."
    for refused_tenant, refused_cursor in ((other_tenant, first.next_cursor), (tenant_id, "not-a-cursor")):
        try:
            store.list_events(refused_tenant, limit=2, cursor=refused_cursor)
        except InvalidStartKey:
            pass
        else:
            msg = "A cursor from another listing or a malformed one must raise InvalidStartKey."
            raise AssertionError(msg)
    try:
        store.list_events(tenant_id, AuditQuery(target=token), limit=2, cursor=first.next_cursor)
    except InvalidStartKey:
        pass
    else:
        msg = "A tenant cursor must not resume a target listing."
        raise AssertionError(msg)

    ranged = listed(AuditQuery(since=start + timedelta(minutes=1), until=start + timedelta(minutes=3)))
    assert ranged == [ids[2], ids[1]], "since is inclusive and until exclusive."
    assert listed(AuditQuery(since=start + timedelta(minutes=3))) == [ids[4], ids[3]]
    assert listed(AuditQuery(until=start + timedelta(minutes=1))) == [ids[0]]
    assert listed(AuditQuery(since=start + timedelta(minutes=3), until=start + timedelta(minutes=3))) == []
    try:
        store.list_events(tenant_id, AuditQuery(until=start + timedelta(minutes=2)), limit=2, cursor=first.next_cursor)
    except InvalidStartKey:
        pass
    else:
        msg = "A cursor outside the query's time range must raise InvalidStartKey."
        raise AssertionError(msg)

    assert listed(AuditQuery(target=token)) == [ids[2], ids[1]], "A target listing holds that target's events."
    assert listed(AuditQuery(target=workspace)) == [ids[3], ids[0]], "A target listing never reaches another tenant."
    assert listed(AuditQuery(target=AuditTarget(type="token", id="w1"))) == [], "Type and id match together."
    assert listed(AuditQuery(actor_id="bob")) == [ids[3], ids[1]]
    assert listed(AuditQuery(action="workspace.updated")) == [ids[3], ids[0]]
    assert listed(AuditQuery(actor_id="bob", action="workspace.updated")) == [ids[3]]
    assert listed(AuditQuery(actor_id="alice", target=token, since=start + timedelta(minutes=2))) == [ids[2]]

    for bad_tenant, bad_limit in (("", 10), (tenant_id, 0)):
        try:
            store.list_events(bad_tenant, limit=bad_limit)
        except ValueError:
            pass
        else:
            msg = "An empty tenant or a limit below one must raise ValueError."
            raise AssertionError(msg)

    assert store.purge_tenant(tenant_id) == len(written), "A purge answers how many rows went."
    assert store.list_events(tenant_id).events == [], "A purged tenant must list empty."
    assert store.purge_tenant(tenant_id) == 0, "A second purge has nothing to do."

    key = new_key()
    labelled = AuditTarget(label="Deleted key")
    recorder = AuditRecorder(
        store,
        AuditCatalogue({"api_key.created": "API key created", "api_key.revoked": "API key revoked"}),
        best_effort=False,
    )
    created = recorder.record(
        tenant_id,
        "api_key.created",
        actor=alice,
        target=AuditTarget(type="api_key", id="k1", label="CI"),
        payload={"prefix": display_prefix(key), "key": key},
        occurred_at=start,
    )
    revoked = recorder.record(
        tenant_id, "api_key.revoked", actor=bob, target=labelled, occurred_at=start + timedelta(minutes=1)
    )
    assert created is not None and revoked is not None
    assert created.payload == {"prefix": display_prefix(key), "key": REDACTED}, "A full API key is scrubbed."
    assert revoked.target == labelled, "The recorder keeps a target that has only a label."
    assert revoked.target_key == "", "A target without a type and an id joins no target index."
    stored = {event.event_id: event for event in store.list_events(tenant_id).events}
    assert stored[created.event_id].payload == created.payload, "The display prefix must read back unchanged."
    assert stored[revoked.event_id].target == labelled, "A label-only target must round trip."
    assert listed(AuditQuery(target=AuditTarget(type="api_key", id="k1"))) == [created.event_id]
    assert store.purge_tenant(tenant_id) == 2
    assert len(store.list_events(other_tenant).events) == 1, "A purge must leave other tenants alone."
    store.purge_tenant(other_tenant)


def make_request_context_headers(
    source_ip: str = "203.0.113.10",
    *,
    payload_format: str = "2.0",
    extra: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Build the `x-amzn-request-context` header the Web Adapter injects.

    `payload_format="2.0"` produces the HTTP API shape and `"1.0"` the REST shape, and both
    are worth exercising.
    """
    if payload_format == "2.0":
        context: dict[str, Any] = {
            "requestId": "test-request-id",
            "http": {"method": "GET", "path": "/", "sourceIp": source_ip},
        }
    elif payload_format == "1.0":
        context = {"requestId": "test-request-id", "identity": {"sourceIp": source_ip}}
    else:
        msg = f"payload_format must be '1.0' or '2.0', got {payload_format!r}."
        raise ValueError(msg)
    if extra:
        context.update(extra)

    from webbpulse.http import REQUEST_CONTEXT_HEADER  # noqa: PLC0415

    return {REQUEST_CONTEXT_HEADER: json.dumps(context)}


@pytest.fixture
def test_client() -> Iterator[Any]:
    """A factory returning a `TestClient` for an app, with an API Gateway context header.

    The default headers make `client_ip` return the given `source_ip` rather than falling
    back to the testserver peer. Every client the factory builds is closed at teardown.
    """
    from fastapi.testclient import TestClient  # noqa: PLC0415

    clients: list[TestClient] = []

    def factory(
        app: FastAPI,
        *,
        source_ip: str = "203.0.113.10",
        payload_format: str = "2.0",
        raise_server_exceptions: bool = False,
        **kwargs: Any,
    ) -> TestClient:
        """Build a client for `app` whose requests carry the API Gateway context header.

        `raise_server_exceptions` is off by default so the 500 envelope is rendered and
        can be asserted on.
        """
        client = TestClient(
            app,
            headers=make_request_context_headers(source_ip, payload_format=payload_format),
            raise_server_exceptions=raise_server_exceptions,
            **kwargs,
        )
        clients.append(client)
        return client

    yield factory
    for client in clients:
        client.close()


class FakeKms:
    """A stand-in for the KMS client the identity token service signs with.

    It signs for real with private keys held in the process, so a token it mints verifies
    against the JWKs built from the same keys and a test can assert on the whole chain
    rather than on a stubbed signature. It implements the two calls the token service makes,
    `get_public_key` and `sign`, with KMS's own keyword-only argument spelling.

    Signing is over the digest the caller passes, without re-hashing it, which is what
    `MessageType="DIGEST"` means in the KMS contract, and the signature is the raw PKCS #1
    v1.5 octet string KMS returns.
    """

    def __init__(
        self,
        keys: Any,
        der: bytes | None = None,
        *,
        key_spec: str = "RSA_2048",
        failing: Collection[str] = (),
    ) -> None:
        """Hold the signing keys and what to report about them.

        Args:
            keys: One `RSAPrivateKey`, or a mapping of key id to `RSAPrivateKey` for a test
                that rotates or serves several. A single key answers for every key id asked
                for, which is what a single-key test wants.
            der: The DER SubjectPublicKeyInfo to report for a single key. Derived from the
                key when omitted; pass it only to report a public key that does not match
                what the fake signs with.
            key_spec: The `KeySpec` to report. `RSA_2048` matches `KMS_KEY_SPEC`.
            failing: Key ids whose `get_public_key` raises, for exercising the token
                service's handling of a signing key that has gone away.

        Raises:
            ValueError: When `der` is passed alongside a mapping of keys, where it could
                only apply to one of them.
        """
        if isinstance(keys, Mapping):
            if der is not None:
                msg = "der applies to a single key; with a key mapping the DER is derived per key."
                raise ValueError(msg)
            self._keys: dict[str, Any] = dict(keys)
            self._single: Any | None = None
        else:
            self._keys = {}
            self._single = keys
        self._der = der
        self._key_spec = key_spec
        self._failing = frozenset(failing)
        self.get_public_key_calls: list[str] = []
        self.sign_calls: list[dict[str, Any]] = []

    def _key_for(self, key_id: str) -> Any:
        """The private key serving `key_id`, or raise `KeyError` for an unknown one."""
        if self._single is not None:
            return self._single
        return self._keys[key_id]

    def der_for(self, key_id: str) -> bytes:
        """The DER SubjectPublicKeyInfo this fake reports for `key_id`.

        Useful for asserting on a `kid`, which `kid_for_der` derives from exactly these
        bytes.
        """
        if self._single is not None and self._der is not None:
            return self._der

        public_bytes: bytes = (
            self._key_for(key_id)
            .public_key()
            .public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        return public_bytes

    def get_public_key(self, *, KeyId: str) -> dict[str, Any]:
        """Answer the `kms:GetPublicKey` shape for one key, recording the call.

        Raises `RuntimeError` naming the key when it is in `failing`, standing in for the
        `NotFoundException` a deleted key produces.
        """
        self.get_public_key_calls.append(KeyId)
        if KeyId in self._failing:
            msg = f"NotFoundException: key {KeyId} does not exist"
            raise RuntimeError(msg)

        from webbpulse.identity import KMS_SIGNING_ALGORITHM  # noqa: PLC0415

        return {
            "KeyId": KeyId,
            "PublicKey": self.der_for(KeyId),
            "KeySpec": self._key_spec,
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": [KMS_SIGNING_ALGORITHM],
        }

    def sign(self, *, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
        """Sign the prehashed message the way KMS would, recording the call.

        The arguments are recorded on `sign_calls` before signing, so a test can assert the
        token service asked for `DIGEST` and `RSASSA_PKCS1_V1_5_SHA_256` rather than
        trusting that it did.
        """
        self.sign_calls.append(
            {
                "KeyId": KeyId,
                "Message": Message,
                "MessageType": MessageType,
                "SigningAlgorithm": SigningAlgorithm,
            }
        )
        signature = self._key_for(KeyId).sign(Message, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        return {"KeyId": KeyId, "Signature": signature, "SigningAlgorithm": SigningAlgorithm}


@pytest.fixture
def fake_kms(rsa_key: Any) -> FakeKms:
    """A locally signing KMS stand-in for one test, over the module's shared RSA key.

    Depends on `rsa_key`, so a module wanting several keys builds `FakeKms` directly with a
    mapping rather than through this fixture.
    """
    return FakeKms(rsa_key)


@pytest.fixture(scope="module")
def rsa_key() -> Any:
    """One 2048-bit RSA key for the module. Generation is slow enough to be worth sharing."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeIdempotencyStore:
    """An in-process stand-in for `webbpulse.dynamodb.IdempotencyStore`, without a table.

    It answers `claim` and `release` with the same signatures, so a handler typed against the
    real store takes this one with no adapter. Claims are held in a dict with the monotonic
    deadline each was taken under, and expiry is evaluated on read: unlike DynamoDB's TTL,
    which deletes on its own schedule, this one forgets a key the moment its window passes, so
    a test asserting that a replay after expiry wins need not sleep on a background sweeper.

    `claims` records every key `claim` was called with, winners and losers alike, which is what
    a test asserting that a handler claimed before doing the work reads.
    """

    def __init__(self, *, now: Any | None = None) -> None:
        """Start with nothing claimed, optionally over a caller-supplied clock.

        Args:
            now: A zero-argument callable returning seconds as a float, defaulting to
                `time.monotonic`. Pass one to drive expiry forward without sleeping.
        """
        self._now = now if now is not None else time.monotonic
        self._deadlines: dict[str, float] = {}
        self.claims: list[str] = []

    def claim(self, key: str, ttl_seconds: float) -> bool:
        """Claim `key`, answering whether this caller won, exactly as the real store does.

        Raises:
            ValueError: When `ttl_seconds` is not positive, matching the real store.
        """
        if ttl_seconds <= 0:
            msg = f"claim needs a positive ttl_seconds, got {ttl_seconds}."
            raise ValueError(msg)
        self.claims.append(key)
        moment = self._now()
        deadline = self._deadlines.get(key)
        if deadline is not None and deadline > moment:
            return False
        self._deadlines[key] = moment + ttl_seconds
        return True

    def release(self, key: str) -> None:
        """Drop a claim. Releasing a key nobody claimed is not an error."""
        self._deadlines.pop(key, None)


def sign_stripe_payload(payload: bytes, secret: str, *, timestamp: int | None = None) -> str:
    """A `Stripe-Signature` header value that signs `payload` with `secret`, as Stripe does.

    It answers `t=<timestamp>,v1=<hex HMAC-SHA256 of "<timestamp>.<payload>">`, so a test can
    drive a product's webhook receiver through `verify_webhook_event` without the network or
    the `stripe` package. `timestamp` defaults to now; pass an old one to exercise the
    tolerance check.
    """
    moment = int(time.time()) if timestamp is None else int(timestamp)
    digest = hmac.new(secret.encode("utf-8"), f"{moment}.".encode() + bytes(payload), hashlib.sha256).hexdigest()
    return f"t={moment},v1={digest}"


class FakeStripeGateway:
    """An in-memory `webbpulse.integrations.stripe.BillingGateway`, without the network or the `stripe` package.

    It keeps customers, subscriptions and the sessions it was asked for in dicts and lists a
    test reads back, and holds the same guarantees as `StripeGateway`: `ensure_customer`
    answers one customer per owner however many threads race it, `cancel_subscriptions`
    skips ended subscriptions so a replay cancels nothing, and `verify_webhook` checks a
    `sign_stripe_payload` header against `webhook_secret` with Stripe's five minute
    tolerance. `customer_creates` counts the customers actually created. Seed prices with
    `prices`, a lookup key to price id map, and subscriptions with `add_subscription`.
    """

    def __init__(self, *, prices: Mapping[str, str] | None = None, webhook_secret: str | None = None) -> None:
        """Start with the given prices and nothing else."""
        self.prices = dict(prices or {})
        self.webhook_secret = webhook_secret
        self.customers: dict[str, dict[str, Any]] = {}
        self.subscriptions: dict[str, dict[str, Any]] = {}
        self.checkout_sessions: list[dict[str, Any]] = []
        self.portal_sessions: list[dict[str, Any]] = []
        self.customer_creates = 0
        self._lock = threading.Lock()
        self._sequence = 0

    def __repr__(self) -> str:
        """Name the class only, since `webhook_secret` may be set."""
        return "FakeStripeGateway()"

    def _next(self, prefix: str) -> str:
        """A fresh id under `prefix`, such as `cus_fake_1`."""
        self._sequence += 1
        return f"{prefix}_fake_{self._sequence}"

    def find_price_id(self, lookup_key: str) -> str | None:
        """The price seeded under `lookup_key`, or None."""
        return self.prices.get(lookup_key)

    def find_customer_ids(self, owner_key: str, owner_id: str) -> list[str]:
        """The ids of every customer whose metadata names the owner, oldest first."""
        from webbpulse.integrations.stripe import customer_search_query  # noqa: PLC0415

        customer_search_query(owner_key, owner_id)
        with self._lock:
            return [
                customer["id"]
                for customer in self.customers.values()
                if customer["metadata"].get(owner_key) == owner_id
            ]

    def ensure_customer(
        self,
        *,
        owner_key: str,
        owner_id: str,
        email: str | None = None,
        name: str | None = None,
        metadata: Mapping[str, str] | None = None,
        customer_id: str | None = None,
    ) -> str:
        """The owner's one customer id, created at most once."""
        if customer_id:
            return customer_id
        existing = self.find_customer_ids(owner_key, owner_id)
        if existing:
            return existing[0]
        with self._lock:
            for customer in self.customers.values():
                if customer["metadata"].get(owner_key) == owner_id:
                    return str(customer["id"])
            new_id = self._next("cus")
            self.customers[new_id] = {
                "id": new_id,
                "object": "customer",
                "created": self._sequence,
                "email": email,
                "name": name,
                "metadata": {**(metadata or {}), owner_key: owner_id},
            }
            self.customer_creates += 1
            return new_id

    def create_checkout_session(
        self,
        *,
        customer_id: str,
        price_id: str | None = None,
        reference_id: str,
        success_url: str,
        cancel_url: str,
        quantity: int = 1,
        metadata: Mapping[str, str] | None = None,
        line_items: Sequence[CheckoutLineItem] | None = None,
        trial_period_days: int | None = None,
        payment_method_collection: PaymentMethodCollection | None = None,
    ) -> str:
        """Record the session and answer a fake Checkout URL.

        The recorded session's `price` and `quantity` are its first line item's, so a
        single-price test reads them as before, and `line_items` lists every price in
        Stripe's request shape, with no quantity on a metered price.

        Args:
            customer_id: The customer the subscription bills.
            price_id: The one price of a single-price Checkout.
            reference_id: The owner, recorded as `client_reference_id`.
            success_url: Where Checkout would send the customer after paying.
            cancel_url: Where Checkout would send the customer on cancel.
            quantity: The single price's quantity.
            metadata: Tags recorded on the session.
            line_items: Every price of a multi-price Checkout, in place of `price_id`.
            trial_period_days: Days of free trial, recorded as given.
            payment_method_collection: The payment method collection mode, recorded as given.

        Returns:
            A fake Checkout URL naming the recorded session.

        Raises:
            ValueError: When the prices are not exactly one of `price_id` or `line_items`, or
                `trial_period_days` is below 1.
        """
        from webbpulse.integrations.stripe import checkout_line_items  # noqa: PLC0415

        items = checkout_line_items(price_id=price_id, quantity=quantity, line_items=line_items)
        if trial_period_days is not None and trial_period_days < 1:
            msg = "trial_period_days must be at least 1"
            raise ValueError(msg)
        with self._lock:
            session_id = self._next("cs")
            self.checkout_sessions.append(
                {
                    "id": session_id,
                    "customer": customer_id,
                    "price": items[0].price_id,
                    "quantity": items[0].quantity,
                    "line_items": [
                        {"price": item.price_id}
                        if item.quantity is None
                        else {"price": item.price_id, "quantity": item.quantity}
                        for item in items
                    ],
                    "client_reference_id": reference_id,
                    "success_url": success_url,
                    "cancel_url": cancel_url,
                    "metadata": dict(metadata or {}),
                    "trial_period_days": trial_period_days,
                    "payment_method_collection": payment_method_collection,
                }
            )
        return f"https://checkout.stripe.test/{session_id}"

    def create_portal_session(self, *, customer_id: str, return_url: str) -> str:
        """Record the session and answer a fake portal URL."""
        with self._lock:
            session_id = self._next("bps")
            self.portal_sessions.append({"id": session_id, "customer": customer_id, "return_url": return_url})
        return f"https://billing.stripe.test/{session_id}"

    def add_subscription(
        self,
        customer_id: str,
        *,
        status: str = "active",
        quantity: int = 1,
        lookup_key: str | None = None,
        metadata: Mapping[str, str] | None = None,
        current_period_end: int | None = None,
    ) -> dict[str, Any]:
        """Seed a one-item subscription for `customer_id` and answer it."""
        with self._lock:
            subscription_id = self._next("sub")
            item_id = self._next("si")
            subscription: dict[str, Any] = {
                "id": subscription_id,
                "object": "subscription",
                "customer": customer_id,
                "status": status,
                "cancel_at_period_end": False,
                "metadata": dict(metadata or {}),
                "items": {
                    "object": "list",
                    "data": [
                        {
                            "id": item_id,
                            "quantity": quantity,
                            "current_period_end": current_period_end,
                            "price": {"id": self.prices.get(lookup_key or ""), "lookup_key": lookup_key},
                        }
                    ],
                },
            }
            self.subscriptions[subscription_id] = subscription
        return copy.deepcopy(subscription)

    def retrieve_subscription(self, subscription_id: str) -> dict[str, Any]:
        """A copy of the subscription, raising `KeyError` for an unknown id."""
        with self._lock:
            return copy.deepcopy(self.subscriptions[subscription_id])

    def set_quantity(self, subscription_id: str, item_id: str, quantity: int) -> dict[str, Any]:
        """Set the item's quantity and answer the subscription."""
        if quantity < 1:
            msg = "quantity must be at least 1"
            raise ValueError(msg)
        with self._lock:
            subscription = self.subscriptions[subscription_id]
            for item in subscription["items"]["data"]:
                if item["id"] == item_id:
                    item["quantity"] = quantity
        return self.retrieve_subscription(subscription_id)

    def cancel_subscriptions(self, customer_id: str) -> list[str]:
        """Cancel the customer's live subscriptions, answering the ids cancelled."""
        from webbpulse.integrations.stripe import ENDED_SUBSCRIPTION_STATUSES  # noqa: PLC0415

        cancelled: list[str] = []
        with self._lock:
            for subscription in self.subscriptions.values():
                if subscription["customer"] != customer_id:
                    continue
                if subscription["status"] in ENDED_SUBSCRIPTION_STATUSES:
                    continue
                subscription["status"] = "canceled"
                cancelled.append(subscription["id"])
        return cancelled

    def cancel_owner_subscriptions(self, owner_key: str, owner_id: str) -> list[str]:
        """Cancel the live subscriptions of every customer the owner holds."""
        cancelled: list[str] = []
        for customer_id in self.find_customer_ids(owner_key, owner_id):
            cancelled.extend(self.cancel_subscriptions(customer_id))
        return cancelled

    def verify_webhook(self, payload: bytes, signature_header: str | None) -> StripeEvent:
        """Check a `sign_stripe_payload` header and parse the body into a `StripeEvent`.

        Raises `StripeNotConfigured` without a `webhook_secret` and `StripeSignatureError`
        for a missing, wrong or stale signature or a body that is not an event, as
        `StripeGateway.verify_webhook` does.
        """
        from webbpulse.integrations.stripe import (  # noqa: PLC0415
            DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            StripeEvent,
            StripeNotConfigured,
            StripeSignatureError,
        )

        if not isinstance(payload, bytes | bytearray):
            msg = "payload must be the raw request body as bytes"
            raise TypeError(msg)
        if not self.webhook_secret:
            msg = "the Stripe configuration is missing STRIPE_WEBHOOK_SECRET"
            raise StripeNotConfigured(msg)
        if not signature_header:
            msg = "the webhook delivery carries no Stripe-Signature header"
            raise StripeSignatureError(msg)
        parts = [part.split("=", 1) for part in signature_header.split(",") if "=" in part]
        stamps = [value for name, value in parts if name == "t"]
        signatures = [value for name, value in parts if name == "v1"]
        if len(stamps) != 1 or not stamps[0].isdigit() or not signatures:
            msg = "the webhook signature did not verify"
            raise StripeSignatureError(msg)
        moment = int(stamps[0])
        expected = hmac.new(
            self.webhook_secret.encode("utf-8"), f"{moment}.".encode() + bytes(payload), hashlib.sha256
        ).hexdigest()
        if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
            msg = "the webhook signature did not verify"
            raise StripeSignatureError(msg)
        if moment < time.time() - DEFAULT_WEBHOOK_TOLERANCE_SECONDS:
            msg = "the webhook signature did not verify"
            raise StripeSignatureError(msg)
        try:
            body = json.loads(bytes(payload))
        except ValueError:
            msg = "the webhook body is not a Stripe event"
            raise StripeSignatureError(msg) from None
        if not isinstance(body, Mapping):
            msg = "the webhook body is not a Stripe event"
            raise StripeSignatureError(msg)
        return StripeEvent.from_payload(body)


class FakePresigner:
    """A stand-in for the S3 client `webbpulse.storage.presigned_put` signs with.

    It returns a deterministic URL rather than a signed one and records the arguments it was
    asked to sign, which is the assertion worth making: a presigned PUT's guard lives entirely
    in the `Params` that go into the signature, so a test proves the content type and the
    length were signed in rather than merely returned as headers.
    """

    def __init__(self, base_url: str = "https://s3.example.invalid") -> None:
        """Hold the host the generated URLs are built under and start with no calls."""
        self.base_url = base_url
        self.calls: list[dict[str, Any]] = []

    def generate_presigned_url(
        self,
        ClientMethod: str,
        Params: dict[str, Any],
        ExpiresIn: int,
        HttpMethod: str | None = None,
    ) -> str:
        """Record the request and answer a URL naming the bucket and key it authorises."""
        self.calls.append(
            {
                "ClientMethod": ClientMethod,
                "Params": dict(Params),
                "ExpiresIn": ExpiresIn,
                "HttpMethod": HttpMethod,
            }
        )
        return f"{self.base_url}/{Params['Bucket']}/{Params['Key']}?X-Amz-Expires={ExpiresIn}"


class FakeQueue:
    """A stand-in for the SQS client `webbpulse.events.enqueue` sends through.

    It records every `send_message` request whole, so a test asserts on the body that was
    sent, on the FIFO group and deduplication ids, and on the order of the sends, rather
    than on a mock's call object. It satisfies `webbpulse.events.QueueClient` structurally,
    so no inheritance and no moto.

    `failing` makes the next sends raise, which is how a test exercises a producer's own
    error handling: pass the number of sends that should fail before one succeeds.
    """

    def __init__(self, *, failing: int = 0) -> None:
        """Start with an empty log and `failing` sends set to raise."""
        self.requests: list[dict[str, Any]] = []
        self._failing = failing
        self._sent = 0

    def send_message(self, **kwargs: Any) -> dict[str, Any]:
        """Record one send and answer the `MessageId` shape SQS returns.

        Raises `RuntimeError` while the failure budget lasts, standing in for the
        `ClientError` a throttled or missing queue produces.
        """
        self.requests.append(dict(kwargs))
        if self._failing > 0:
            self._failing -= 1
            msg = "ServiceUnavailable: the queue did not accept the message"
            raise RuntimeError(msg)
        self._sent += 1
        return {"MessageId": f"msg-{self._sent}", "MD5OfMessageBody": "0" * 32}

    @property
    def bodies(self) -> list[Any]:
        """Every sent `MessageBody`, parsed from JSON, in the order it was sent."""
        return [json.loads(request["MessageBody"]) for request in self.requests]

    @property
    def last_body(self) -> Any:
        """The most recent parsed `MessageBody`, or `None` when nothing was sent."""
        return self.bodies[-1] if self.requests else None


class FakeWebhookSender:
    """A stand-in for the transport `webbpulse.events.webhooks.WebhookDispatcher` posts through.

    Every call is recorded on `calls` with the url, the body and the headers, so a test can
    verify the signature the dispatcher produced by re-deriving it, and the responses are
    scripted: `responses` is consumed one per attempt, and once it runs out `default`
    answers the rest. That is what makes a retry test deterministic, with no sleeping and no
    socket.

    It satisfies `WebhookSender` structurally, so it needs neither `httpx` nor inheritance.
    """

    def __init__(
        self,
        responses: Collection[Any] = (),
        *,
        default: Any = None,
    ) -> None:
        """Hold the scripted responses and the one to answer with after they run out.

        Args:
            responses: The `WebhookResponse` values to answer with, one per attempt, in
                order. An `int` is accepted as shorthand for a response with that status.
            default: What to answer once `responses` is exhausted. A 200 when omitted, so a
                fake with no script always delivers.
        """
        from webbpulse.events.webhooks import WebhookResponse  # noqa: PLC0415

        self.calls: list[dict[str, Any]] = []
        self._scripted = [_as_webhook_response(item) for item in responses]
        self._default = _as_webhook_response(default) if default is not None else WebhookResponse(status_code=200)

    def post(self, url: str, *, body: bytes, headers: Mapping[str, str], timeout: float) -> Any:
        """Record the attempt and answer the next scripted response."""
        self.calls.append({"url": url, "body": body, "headers": dict(headers), "timeout": timeout})
        if self._scripted:
            return self._scripted.pop(0)
        return self._default

    @property
    def attempts(self) -> int:
        """How many times the dispatcher posted."""
        return len(self.calls)

    @property
    def last_call(self) -> dict[str, Any] | None:
        """The most recent recorded attempt, or `None` when nothing was posted."""
        return self.calls[-1] if self.calls else None


def _as_webhook_response(item: Any) -> Any:
    """Read a scripted entry as a `WebhookResponse`, accepting a bare status code."""
    from webbpulse.events.webhooks import WebhookResponse  # noqa: PLC0415

    return WebhookResponse(status_code=item) if isinstance(item, int) else item


@dataclass(frozen=True)
class EntrypointImports:
    """What one domain's entrypoint imported in a fresh interpreter.

    `foreign` is the assertion that matters: the modules under `package_root` that belong to
    some other domain. An empty `foreign` is the claim that makes N images smaller than N
    copies of one image.
    """

    domain: str
    module: str
    imported: frozenset[str]
    foreign: frozenset[str]

    def __bool__(self) -> bool:
        """Whether this entrypoint imported only its own domain."""
        return not self.foreign


def entrypoint_imports(
    domain: str,
    *,
    module: str,
    package: str,
    package_root: str = "app.domains.",
    allowed_foreign: Collection[str] = (),
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = 180.0,
) -> EntrypointImports:
    """Build one domain's entrypoint in a subprocess and report what it imported.

    A subprocess because the suite calling this has already imported every domain, so an
    in-process check would read the suite's imports rather than the image's. The child runs
    with a stripped environment, so an entrypoint that needed credentials to build would
    fail here rather than in a cold start.

    `module` is the entrypoint module to import, `package` the domain's own package under
    `package_root`, and `package_root` the prefix every domain package shares, defaulting to
    `"app.domains."` as `assert_entrypoint_isolation` does.

    `allowed_foreign` names module paths every domain may import although they live under
    another domain, for the case a product's shared middleware legitimately needs one
    domain's glue: an authorizer every domain mounts, built from the identity domain's
    `package_glue`, is the shape this is for. A listed module and its submodules are not
    reported as foreign; everything else still is. Raises `AssertionError` when the child
    fails, with its stderr.
    """
    program = _ENTRYPOINT_PROBE.format(module=module, root=package_root)
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": str(cwd) if cwd is not None else os.environ.get("PYTHONPATH", ""),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    environment.update(env or {})
    result = subprocess.run(  # nosec B603
        [sys.executable, "-c", program],
        cwd=str(cwd) if cwd is not None else None,
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    assert result.returncode == 0, f"building the {domain} entrypoint in a fresh interpreter failed:\n{result.stderr}"

    imported = frozenset(name for name in json.loads(result.stdout.strip().splitlines()[-1]) if name)
    own = f"{package_root}{package}"
    allowed = tuple(allowed_foreign)
    ancestors = _allowed_ancestors(allowed, package_root)
    foreign = frozenset(
        name
        for name in imported
        if name != package_root.rstrip(".")
        and name != own
        and not name.startswith(f"{own}.")
        and name not in ancestors
        and not any(name == permitted or name.startswith(f"{permitted}.") for permitted in allowed)
    )
    return EntrypointImports(domain=domain, module=module, imported=imported, foreign=foreign)


def _allowed_ancestors(allowed_foreign: Collection[str], package_root: str) -> frozenset[str]:
    """The packages between each allowed module and `package_root`, exactly and no further.

    Importing `app.domains.identity.package_glue` imports `app.domains.identity` as well,
    because Python cannot reach a submodule without its parents, and reporting that parent
    as foreign would defeat the allowance. These are matched exactly rather than by prefix,
    so allowing one module of a domain never opens the rest of it: the glue lands in every
    image and that domain's endpoints must not follow it there.
    """
    root = package_root.rstrip(".")
    ancestors: set[str] = set()
    for permitted in allowed_foreign:
        parts = permitted.split(".")
        for index in range(len(parts) - 1, 0, -1):
            ancestor = ".".join(parts[:index])
            if ancestor == root or not ancestor.startswith(f"{root}."):
                break
            ancestors.add(ancestor)
    return frozenset(ancestors)


_ENTRYPOINT_PROBE = (
    "import json, sys\n"
    "import importlib\n"
    "entrypoint = importlib.import_module({module!r})\n"
    "entrypoint.build_app()\n"
    "print(json.dumps(sorted(m for m in sys.modules if m.startswith({root!r}))))\n"
)


def assert_entrypoint_isolation(
    registry: Mapping[str, Any],
    *,
    entrypoint_module: Callable[[str], str] | None = None,
    package_root: str = "app.domains.",
    module_template: str = "{root}{package}.entrypoint",
    allowed_foreign: Mapping[str, Collection[str]] | Collection[str] = (),
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    domains: Collection[str] | None = None,
) -> dict[str, EntrypointImports]:
    """Every domain's entrypoint imports its own domain package and no other.

    The whole-registry form of `entrypoint_imports`, and what a product's
    `tests/entrypoints/test_entrypoint_isolation.py` becomes: one call, parameterised by
    the registry, asserting the same thing both adopting products assert today. Raises
    `AssertionError` naming every domain that reached into another, and returns the probe
    results so a caller can assert something further about them.

    `entrypoint_module` maps a domain name to its package name, defaulting to the registry's
    own method when it has one and to a hyphen-to-underscore translation otherwise.

    `allowed_foreign` is the exception list for a foreign module every domain legitimately
    imports, such as the identity glue a product's shared local authorizer is built from.
    A collection of module paths applies to every domain; a mapping of domain name to
    collection applies per domain, and a domain the mapping does not name allows none.
    Anything outside it is refused exactly as before.
    """
    resolve = entrypoint_module
    if resolve is None:
        registry_resolver = getattr(registry, "entrypoint_module", None)
        resolve = registry_resolver if callable(registry_resolver) else (lambda name: name.replace("-", "_"))

    results: dict[str, EntrypointImports] = {}
    for domain in domains if domains is not None else registry:
        package = resolve(domain)
        results[domain] = entrypoint_imports(
            domain,
            module=module_template.format(root=package_root, package=package),
            package=package,
            package_root=package_root,
            allowed_foreign=_allowed_foreign_for(allowed_foreign, domain),
            cwd=cwd,
            env=env,
        )

    leaked = {domain: sorted(result.foreign) for domain, result in results.items() if result.foreign}
    assert not leaked, "\n".join(f"the {domain} image also imported {modules}" for domain, modules in leaked.items())
    return results


def _allowed_foreign_for(
    allowed_foreign: Mapping[str, Collection[str]] | Collection[str],
    domain: str,
) -> Collection[str]:
    """The foreign modules one domain may import, from either shape of the argument.

    A mapping is read per domain and names nothing for a domain it omits; any other
    collection applies to every domain alike.
    """
    if isinstance(allowed_foreign, Mapping):
        return allowed_foreign.get(domain, ())
    return allowed_foreign
