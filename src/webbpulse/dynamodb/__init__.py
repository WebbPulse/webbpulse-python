"""A thin repository base over a DynamoDB table. No ORM.

`Repository` wraps one table with pagination, float-to-Decimal encoding and TTL helpers,
and callers keep passing DynamoDB's own vocabulary. `TableSpec` declares a table once for
every environment, `create_tables` builds the declared tables on DynamoDB Local, and
`TableResolver` turns logical names into prefixed tables. Nothing opens a connection at import.

`query` and `scan` answer one page, the default list read. `query_pages`, `scan_pages` and
`page_source` turn a read into a `webbpulse.pagination.PageSource`, and
`webbpulse.pagination.iter_all` is the one way to read every page; it needs a reason.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import time
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from functools import lru_cache, partial, wraps
from typing import TYPE_CHECKING, Any, Final, Literal
from urllib.parse import urlsplit
from warnings import deprecated

from webbpulse.pagination import FULL_FETCH_REASONS, FullFetchReason, PageResult, PageSource, iter_all

if TYPE_CHECKING:  # pragma: no cover
    from boto3.dynamodb.conditions import ConditionBase
    from mypy_boto3_dynamodb.client import DynamoDBClient
    from mypy_boto3_dynamodb.service_resource import DynamoDBServiceResource, Table
    from mypy_boto3_dynamodb.type_defs import (
        AttributeDefinitionTypeDef,
        CreateTableInputTypeDef,
        GlobalSecondaryIndexTypeDef,
        KeySchemaElementTypeDef,
        ProjectionTypeDef,
        ProvisionedThroughputTypeDef,
        UpdateTimeToLiveInputTypeDef,
        WriteRequestOutputTypeDef,
        WriteRequestTypeDef,
    )

    type WriteRequest = WriteRequestTypeDef | WriteRequestOutputTypeDef

__all__ = [
    "BATCH_GET_LIMIT",
    "BATCH_WRITE_LIMIT",
    "DEFAULT_BILLING_MODE",
    "DEFAULT_READ_CONCURRENCY",
    "MAX_READ_CONCURRENCY",
    "MAX_START_KEY_LENGTH",
    "TABLE_PREFIX_ENV",
    "TRANSACTION_RETRY_ATTEMPTS",
    "TRANSACTION_RETRY_BASE_DELAY",
    "TRANSACT_WRITE_LIMIT",
    "ULID_LENGTH",
    "UNPROCESSED_RETRY_ATTEMPTS",
    "UNPROCESSED_RETRY_BASE_DELAY",
    "WRITE_METHODS",
    "BillingMode",
    "ConditionFailed",
    "DynamoError",
    "IdempotencyStore",
    "IndexSpec",
    "InvalidStartKey",
    "ItemNotFound",
    "KeyAttribute",
    "KeyType",
    "Page",
    "PageCall",
    "PrefixedTableNameWarning",
    "ProjectionType",
    "ProvisionedCapacity",
    "ReadOnlyTable",
    "RealAwsRefused",
    "Repository",
    "StreamViewType",
    "TableResolver",
    "TableSpec",
    "TransactionCanceled",
    "UnprocessedItems",
    "create_tables",
    "decode_start_key",
    "encode_numbers",
    "encode_start_key",
    "ensure_time_to_live",
    "gather_reads",
    "is_aws_endpoint",
    "new_ulid",
    "now_iso",
    "page_source",
    "reset_resource_cache",
    "retry_transaction",
    "table_name",
    "transact_write",
    "ttl_at",
    "ttl_in",
]


class DynamoError(Exception):
    """Base class for every error the repository layer raises.

    A service's own hierarchy can subclass this so one `exception_map` entry or one call to
    `install_dynamodb_error_handlers` covers every type under it.
    """


class ItemNotFound(DynamoError):
    """No item exists in `table` under `key`.

    The table name and the key are recorded for the log, never for the response body, because
    a key can be a user id or an email address.
    """

    def __init__(self, table: str, key: Mapping[str, Any] | None = None) -> None:
        """Record the table and the key that had no item."""
        self.table = table
        self.key = dict(key) if key is not None else None
        super().__init__(f"{table}: no item with key {self.key}")


class UnprocessedItems(DynamoError):
    """A batch left keys or items unprocessed after the retry cap was reached.

    Raised rather than looping forever or silently returning a short result: sustained
    throttling can leave the same keys unprocessed on every attempt, so the caller has to
    learn that the read or write was incomplete.
    """

    def __init__(
        self,
        table: str,
        count: int,
        attempts: int,
        unprocessed: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Record the table, what was left over, and how many attempts ran.

        Args:
            table: The physical table name.
            count: How many keys or items were still unprocessed.
            attempts: How many attempts ran before the call gave up.
            unprocessed: The keys or items left over, so a caller can retry or report exactly
                those. Kept off the message, because a key can be a user id or an email.
        """
        self.table = table
        self.count = count
        self.attempts = attempts
        self.unprocessed: tuple[dict[str, Any], ...] = tuple(dict(entry) for entry in unprocessed)
        super().__init__(f"{table}: {count} item(s) still unprocessed after {attempts} attempts")


class ConditionFailed(DynamoError):
    """A conditional write was rejected because its condition did not hold.

    The ordinary outcome of losing a race on an optimistic create or an optimistic update, so
    it renders as a 409 rather than a fault.
    """

    def __init__(self, table: str, condition: str = "", key: Mapping[str, Any] | None = None) -> None:
        """Record the table, the condition expression, and the key it guarded."""
        self.table = table
        self.condition = condition
        self.key = dict(key) if key is not None else None
        super().__init__(f"{table}: condition failed ({condition}) for key {self.key}")


class InvalidStartKey(DynamoError, ValueError):
    """A start-key token was malformed, tampered with, or minted under another scope.

    Also a `ValueError`, so a handler that already maps bad input to a 400 covers it. One
    error and one message for every cause, since a client learns nothing useful from which
    check refused its token, and none of the token is echoed back.
    """

    def __init__(self) -> None:
        """Carry the one fixed message every refusal uses."""
        super().__init__("The pagination cursor is not valid.")


class TransactionCanceled(DynamoError):
    """A transactional write was cancelled, carrying DynamoDB's per-item reasons.

    A cancellation has three kinds of cause, and the properties tell them apart from the
    reasons rather than by assumption:

    - `conditional_check_failed`: a condition refused an item. The caller lost a race on
      state, and retrying the same transaction will fail the same way.
    - `retryable`: contention or throttling only, such as another transaction holding one of
      the items (`transaction_conflict`). The same transaction can succeed on a retry with
      backoff.
    - Anything else, such as a `ValidationError` or `ItemCollectionSizeLimitExceeded`, is a
      real fault.
    """

    def __init__(self, reasons: Sequence[Mapping[str, Any]] | None = None) -> None:
        """Record DynamoDB's cancellation reasons, one per item in the transaction."""
        self.reasons = [dict(reason) for reason in reasons or ()]
        super().__init__(f"transaction canceled: {self.reasons}")

    @property
    def conditional_check_failed(self) -> bool:
        """True when any item was cancelled by a failed conditional check."""
        return any(reason.get("Code") == "ConditionalCheckFailed" for reason in self.reasons)

    @property
    def transaction_conflict(self) -> bool:
        """True when any item was cancelled because another request was operating on it."""
        return any(reason.get("Code") == "TransactionConflict" for reason in self.reasons)

    @property
    def retryable(self) -> bool:
        """True when retrying the same transaction with backoff can succeed.

        That holds when at least one reason is transient contention (`TransactionConflict`,
        `ThrottlingError` or `ProvisionedThroughputExceeded`) and every other reason is
        `None`, the code DynamoDB gives an item that was not at fault, or absent. A failed
        condition anywhere makes it false, since the retry would fail the same check, as does
        any other code, and so does an empty reason list, which carries no evidence of
        contention.
        """
        codes = [reason.get("Code") for reason in self.reasons]
        if not any(code in _RETRYABLE_CANCELLATION_CODES for code in codes):
            return False
        return all(code in _RETRYABLE_CANCELLATION_CODES or code in (None, "None") for code in codes)


TABLE_PREFIX_ENV: Final = "DYNAMODB_TABLE_PREFIX"

DEFAULT_PAGE_SIZE: Final = 100

BATCH_GET_LIMIT: Final = 100
"""DynamoDB's hard cap on the keys one `BatchGetItem` accepts."""

BATCH_WRITE_LIMIT: Final = 25
"""DynamoDB's hard cap on the put and delete requests one `BatchWriteItem` accepts."""

TRANSACT_WRITE_LIMIT: Final = 100
"""DynamoDB's hard cap on the actions one `TransactWriteItems` accepts."""

DEFAULT_READ_CONCURRENCY: Final = 8
"""How many reads `gather_reads` and `Repository.query_many` run at once unless told otherwise."""

MAX_READ_CONCURRENCY: Final = 32
"""The most reads `gather_reads` runs at once, whatever it is asked for.

A Lambda has few vCPUs and botocore's default connection pool holds ten connections, so
past this a wider fan-out only queues on the pool while it costs a thread each.
"""

UNPROCESSED_RETRY_ATTEMPTS: Final = 5
"""How many times an unprocessed batch is retried before the call gives up.

Bounded on purpose: DynamoDB can return the same keys unprocessed indefinitely under
sustained throttling, so an unbounded loop is a hang rather than a retry.
"""

UNPROCESSED_RETRY_BASE_DELAY: Final = 0.05
"""The first backoff pause, in seconds. Each attempt doubles it."""

TRANSACTION_RETRY_ATTEMPTS: Final = 4
"""How many times `retry_transaction` sends a transaction before it gives up.

Bounded for the same reason as `UNPROCESSED_RETRY_ATTEMPTS`: contention that outlasts a few
backoffs is better surfaced to the caller, as a 503 with `Retry-After`, than waited out.
"""

TRANSACTION_RETRY_BASE_DELAY: Final = 0.05
"""The first pause `retry_transaction` takes, in seconds. Each attempt doubles it."""

ULID_LENGTH: Final = 26
"""How many characters a ULID renders as, fixed so string ordering is time ordering.

Twenty-six base32 digits hold 130 bits for a 128-bit value, so the leading digit carries only
the top two bits and never exceeds `7`. Encoding from 125 bits instead would drop the low
three and break ordering inside a millisecond.
"""

_CROCKFORD_BASE32: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
"""Crockford's alphabet, which drops I, L, O and U so a transcribed id cannot be misread."""

_ULID_RANDOM_BITS: Final = 80

_ULID_RANDOM_BYTES: Final = _ULID_RANDOM_BITS // 8

_ULID_MAX_TIMESTAMP: Final = 1 << 48

_CONDITIONAL_CHECK_FAILED: Final = "ConditionalCheckFailed"

_CONDITIONAL_CHECK_FAILED_EXCEPTION: Final = "ConditionalCheckFailedException"

_TRANSACTION_CANCELED: Final = "TransactionCanceledException"

_RETRYABLE_CANCELLATION_CODES: Final = frozenset(
    {"TransactionConflict", "ThrottlingError", "ProvisionedThroughputExceeded"}
)

MAX_START_KEY_LENGTH: Final = 4096
"""The longest token `decode_start_key` reads, so a hostile cursor costs bounded work."""

_START_KEY_VERSION: Final = 1

_START_KEY_MAX_ATTRIBUTES: Final = 4
"""A `LastEvaluatedKey` holds the table's key and, on an index, the index's key too."""

type Item = dict[str, Any]
type Key = Mapping[str, Any]


def now_iso() -> str:
    """The current UTC time as an ISO 8601 string normalised to a `Z` suffix."""
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def ttl_at(moment: datetime) -> int:
    """Convert an aware datetime to the integer epoch seconds a DynamoDB TTL wants.

    A naive datetime is rejected, since its offset is ambiguous.
    """
    if moment.tzinfo is None:
        msg = "ttl_at requires an aware datetime; a naive one is ambiguous."
        raise ValueError(msg)
    return int(moment.timestamp())


def ttl_in(seconds: float) -> int:
    """Epoch seconds `seconds` from now, for a TTL attribute.

    DynamoDB deletes expired items on its own schedule, so a TTL reclaims storage and is
    never an access control.
    """
    return ttl_at(datetime.now(UTC) + timedelta(seconds=seconds))


def new_ulid(moment: datetime | None = None) -> str:
    """A ULID: 26 Crockford base32 characters that sort lexicographically by time.

    The first 48 bits are the millisecond timestamp and the remaining 80 are random, so
    string ordering is time ordering and two ids minted in the same millisecond still differ.
    That is what a UUID4 range key cannot do, and it is why a sort key built from a ULID needs
    no separate timestamp attribute.

    Implemented here rather than taken from a `ulid` package, since the whole encoding is
    twelve lines and the package deliberately carries no dependency it does not need. Crockford
    base32 excludes I, L, O and U, so a transcribed id cannot be misread.

    Args:
        moment: The aware datetime the id records, defaulting to now. A naive one is rejected,
            the way `ttl_at` rejects one, since its offset is ambiguous.

    Raises:
        ValueError: When `moment` is naive, or falls outside the 48 bits the format holds.
    """
    when = moment if moment is not None else datetime.now(UTC)
    if when.tzinfo is None:
        msg = "new_ulid requires an aware datetime; a naive one is ambiguous."
        raise ValueError(msg)
    milliseconds = int(when.timestamp() * 1000)
    if not 0 <= milliseconds < _ULID_MAX_TIMESTAMP:
        msg = f"new_ulid takes a moment inside the 48-bit ULID epoch, got {when.isoformat()}."
        raise ValueError(msg)
    value = (milliseconds << _ULID_RANDOM_BITS) | int.from_bytes(os.urandom(_ULID_RANDOM_BYTES), "big")
    shifts = range((ULID_LENGTH - 1) * 5, -1, -5)
    digits = [_CROCKFORD_BASE32[(value >> shift) & 0x1F] for shift in shifts]
    return "".join(digits)


def table_name(logical_name: str, prefix: str | None = None) -> str:
    """Build the physical table name from the logical one and the environment prefix.

    An empty prefix returns the logical name unchanged, which is what local development
    and moto want. A logical name that already starts with `<prefix>-` is still prefixed,
    and a `PrefixedTableNameWarning` is raised once, because it is usually a physical name passed by mistake.

    Args:
        logical_name: The table name without the environment prefix.
        prefix: The environment prefix, or `None` to read `DYNAMODB_TABLE_PREFIX`.

    Returns:
        `<prefix>-<logical_name>`, or `logical_name` when the prefix is empty.
    """
    resolved = prefix if prefix is not None else os.environ.get(TABLE_PREFIX_ENV, "")
    if not resolved:
        return logical_name
    if logical_name.startswith(f"{resolved}-"):
        _warn_already_prefixed(resolved, logical_name)
    return f"{resolved}-{logical_name}"


class PrefixedTableNameWarning(UserWarning):
    """A logical table name already starts with the environment prefix it is about to take.

    Usually a physical table name passed where a logical one belongs while
    `DYNAMODB_TABLE_PREFIX` is set, which otherwise surfaces only as a DynamoDB AccessDenied
    on a doubled name. A test suite that runs with `filterwarnings = error` fails on it.
    """


@lru_cache(maxsize=256)
def _warn_already_prefixed(prefix: str, logical_name: str) -> None:
    """Warn, once per process for each pair, that a logical name already carries the prefix.

    The name still resolves to `<prefix>-<logical>`: a logical name may legitimately begin
    with the prefix, so the resolver never guesses.

    Args:
        prefix: The environment prefix being applied.
        logical_name: The logical name that already starts with `<prefix>-`.
    """
    doubled = f"{prefix}-{logical_name}"
    warnings.warn(
        f"DynamoDB table name {logical_name!r} already starts with the prefix {prefix!r}, "
        f"so it resolves to {doubled!r}. If {logical_name!r} is the physical "
        'name, pass its logical name or prefix="" instead.',
        PrefixedTableNameWarning,
        stacklevel=2,
    )


def encode_numbers(value: Any) -> Any:
    """Recursively convert `float` to `Decimal` so an item is writable.

    boto3's DynamoDB resource refuses `float` outright. The conversion goes via `str`, so
    0.1 stays 0.1 rather than picking up binary float error.
    """
    if isinstance(value, float):
        return Decimal(str(value))
    if isinstance(value, Mapping):
        return {k: encode_numbers(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [encode_numbers(v) for v in value]
    return value


class ReadOnlyTable(PermissionError):
    """A write reached a repository built with `read_only=True`.

    Raised in tests and local runs, so a code path that writes to a table the function only
    holds a read grant on fails the suite instead of returning an AccessDenied in staging.
    The message names the table, the method, and whatever hint the caller registered. It is
    a `PermissionError` and deliberately not a `DynamoError`, so a broad data-layer handler
    cannot swallow the mistake it exists to expose.
    """

    def __init__(self, table: str, method: str, hint: str | None = None) -> None:
        """Name the table and the refused write, with the caller's hint when there is one."""
        message = f"{method}() on the {table!r} table, which this caller only reads."
        if hint:
            message = f"{message} {hint}"
        super().__init__(message)
        self.table = table
        self.method = method
        self.hint = hint


class Page:
    """One page of query or scan results plus the cursor for the next one.

    `last_evaluated_key` is `None` exactly when the result set is exhausted; an empty
    `items` list with a cursor still set is normal after a `FilterExpression`.
    """

    __slots__ = ("count", "items", "last_evaluated_key", "scanned_count")

    def __init__(
        self,
        items: list[Item],
        last_evaluated_key: Item | None,
        count: int,
        scanned_count: int,
    ) -> None:
        """Store one page of results and its cursor."""
        self.items = items
        self.last_evaluated_key = last_evaluated_key
        self.count = count
        self.scanned_count = scanned_count

    @property
    def has_more(self) -> bool:
        """Whether another page exists, which an empty page can still report as true."""
        return self.last_evaluated_key is not None

    def __repr__(self) -> str:
        """Summarise the page sizes without dumping every item."""
        return (
            f"Page(items={len(self.items)}, has_more={self.has_more}, "
            f"count={self.count}, scanned_count={self.scanned_count})"
        )


def _encode_key_value(value: Any) -> dict[str, str]:
    """One key attribute value in DynamoDB's typed form, the only types a key can hold."""
    if isinstance(value, str):
        return {"S": value}
    if isinstance(value, bool):
        msg = "A start key cannot hold a boolean; key attributes are S, N or B."
        raise TypeError(msg)
    if isinstance(value, (int, Decimal)):
        return {"N": str(value)}
    if isinstance(value, (bytes, bytearray)):
        return {"B": base64.b64encode(bytes(value)).decode("ascii")}

    from boto3.dynamodb.types import Binary  # noqa: PLC0415

    if isinstance(value, Binary):
        raw: Any = value.__bytes__()
        return {"B": base64.b64encode(raw).decode("ascii")}
    msg = f"A start key cannot hold {type(value).__name__}; key attributes are S, N or B."
    raise TypeError(msg)


def _decode_key_value(typed: Any) -> Any:
    """One typed key attribute value back as what the boto3 resource layer returns."""
    if not isinstance(typed, dict) or len(typed) != 1:
        raise InvalidStartKey
    ((tag, raw),) = typed.items()
    if not isinstance(raw, str):
        raise InvalidStartKey
    if tag == "S":
        return raw
    if tag == "N":
        try:
            number = Decimal(raw)
        except InvalidOperation as exc:
            raise InvalidStartKey from exc
        if not number.is_finite():
            raise InvalidStartKey
        return number
    if tag == "B":
        try:
            return base64.b64decode(raw.encode("ascii"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise InvalidStartKey from exc
    raise InvalidStartKey


def encode_start_key(key: Mapping[str, Any] | None, *, scope: str | None = None) -> str | None:
    """A `LastEvaluatedKey` as an opaque, URL-safe cursor, or `None` when there is no next page.

    Each value is stored in DynamoDB's typed form, so a `Decimal` keeps its precision and a
    binary key stays binary through the round trip. `scope` stamps the read the key came
    from, a workspace or a feed, and `decode_start_key` refuses the token under any other
    scope, so a client cannot resume one tenant's cursor against another's partition.

    The token is encoded, not signed: a client can read the key in it, so it carries nothing
    the caller may not already see. Reach for `webbpulse.http.encode_cursor` when the cursor
    must be tamper-evident under an application key.

    Raises:
        TypeError: When a value is not a type a DynamoDB key can hold.
    """
    if not key:
        return None
    payload: dict[str, Any] = {
        "v": _START_KEY_VERSION,
        "k": {str(name): _encode_key_value(value) for name, value in key.items()},
    }
    if scope is not None:
        payload["s"] = scope
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_start_key(token: str | None, *, scope: str | None = None) -> Item | None:
    """A cursor from `encode_start_key` back as an `ExclusiveStartKey`, `None` when absent.

    `None` and the empty string mean the first page. Anything else is held to the exact
    shape the encoder writes: urlsafe base64 of a JSON object with a known version, one to
    four attributes each holding one S, N or B value, and the same `scope` it was minted
    under. Numbers come back as `Decimal` and binaries as `bytes`, which is what the boto3
    resource layer accepts.

    Raises:
        InvalidStartKey: When the token is too long, not base64, not JSON, not that shape, or
            minted under a different scope.
    """
    if not token:
        return None
    if len(token) > MAX_START_KEY_LENGTH:
        raise InvalidStartKey
    try:
        raw = base64.urlsafe_b64decode((token + "=" * (-len(token) % 4)).encode("ascii"))
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeError) as exc:
        raise InvalidStartKey from exc
    if not isinstance(payload, dict) or payload.get("v") != _START_KEY_VERSION:
        raise InvalidStartKey
    if set(payload) - {"v", "k", "s"} or payload.get("s") != scope:
        raise InvalidStartKey
    attributes = payload.get("k")
    if not isinstance(attributes, dict) or not 0 < len(attributes) <= _START_KEY_MAX_ATTRIBUTES:
        raise InvalidStartKey
    if not all(isinstance(name, str) and name for name in attributes):
        raise InvalidStartKey
    return {name: _decode_key_value(typed) for name, typed in attributes.items()}


type PageCall = Callable[..., Mapping[str, Any]]
"""A raw paged read, such as `table.query` or `table.scan`, taking DynamoDB's own arguments."""


def page_source(call: PageCall, **kwargs: Any) -> PageSource[Item, Item]:
    """A raw paged read as a `PageSource`, so `iter_all` can walk it or a caller can read one page.

    `call` is the raw operation, a boto3 `Table.query` or `Table.scan` or anything with that
    shape, and `kwargs` are its arguments verbatim; `Limit` in `kwargs` is the page size. The
    cursor is the `LastEvaluatedKey`, sent back as `ExclusiveStartKey`. An empty page that
    still carries a cursor is normal after a `FilterExpression`, so only a missing
    `LastEvaluatedKey` ends the list:

    ```python
    first = page_source(table.query, KeyConditionExpression=condition, Limit=50)(None)
    every = list(iter_all(page_source(table.scan), reason="export"))
    ```

    `Repository.query_pages` and `scan_pages` are the same source over a repository.

    Args:
        call: The raw paged read.
        **kwargs: Its arguments, sent with every page.

    Returns:
        A source that reads the page after the cursor it is given, or the first page from
        `None` or from an `ExclusiveStartKey` in `kwargs`.
    """
    request = dict(kwargs)

    def read_page(cursor: Item | None) -> PageResult[Item, Item]:
        """One page after `cursor`.

        Args:
            cursor: The `LastEvaluatedKey` to resume after, or `None` for the first page.

        Returns:
            The page's items and its `LastEvaluatedKey`, `None` at the end.
        """
        response = call(**request) if cursor is None else call(**{**request, "ExclusiveStartKey": cursor})
        last_key = response.get("LastEvaluatedKey")
        return PageResult(
            items=[dict(item) for item in response.get("Items", [])],
            next_cursor=dict(last_key) if last_key else None,
        )

    return read_page


def gather_reads[T](calls: Sequence[Callable[[], T]], *, max_concurrency: int = DEFAULT_READ_CONCURRENCY) -> list[T]:
    """Run independent reads concurrently on a bounded thread pool, results in input order.

    For an endpoint that makes several reads that do not depend on one another, such as the
    sections of a dashboard, which otherwise pay the sum of their latencies rather than the
    longest one. boto3 is synchronous, so the reads run on threads, each in a copy of the
    caller's context, so log context and the active trace span follow every read.

    Every call runs to completion, even after one has failed, so nothing is left half done
    behind the caller's back. A single call runs inline without a pool.

    Args:
        calls: The reads, each a callable taking no arguments.
        max_concurrency: The most reads in flight at once. Values above
            `MAX_READ_CONCURRENCY` are capped to it.

    Returns:
        Each call's result, at the call's position in `calls`.

    Raises:
        ValueError: When `max_concurrency` is below one.
        Exception: The exception of the first call, in input order, that failed. Later
            failures are not raised.
    """
    if max_concurrency < 1:
        msg = f"max_concurrency must be at least 1, got {max_concurrency}."
        raise ValueError(msg)
    if not calls:
        return []
    if len(calls) == 1:
        return [calls[0]()]

    import contextvars  # noqa: PLC0415
    from concurrent.futures import ThreadPoolExecutor  # noqa: PLC0415

    workers = min(max_concurrency, MAX_READ_CONCURRENCY, len(calls))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="webbpulse-read") as pool:
        futures = [pool.submit(contextvars.copy_context().run, call) for call in calls]
    return [future.result() for future in futures]


def _chunks(values: Sequence[Any], size: int) -> Iterator[list[Any]]:
    """Split `values` into consecutive lists of at most `size`."""
    for start in range(0, len(values), size):
        yield list(values[start : start + size])


def _write_target(request: WriteRequest) -> dict[str, Any]:
    """The item of a `PutRequest` or the key of a `DeleteRequest` in a batch write.

    Args:
        request: One `BatchWriteItem` write request.

    Returns:
        The item a put would write or the key a delete would remove, or an empty dict for a
        request that carries neither.
    """
    put = request.get("PutRequest")
    if put is not None:
        return dict(put["Item"])
    delete = request.get("DeleteRequest")
    return dict(delete["Key"]) if delete is not None else {}


def _apply_condition(action: dict[str, Any], condition: Any) -> None:
    """Render `condition` into `action` as an expression plus its placeholder maps.

    A `boto3.dynamodb.conditions` object is translated by the resource layer, which for a
    transaction action hoists its placeholders to the top of the request where the API
    rejects them. For a single write it numbers them from one counter every thread on the
    client shares and resets, so two values in one condition can be given the same
    placeholder and the write is checked against the wrong one. Building the expression here,
    with a builder of its own, keeps the names and values inside the action they belong to
    and distinct from each other. A condition that is already a string is used as it stands.
    """
    if isinstance(condition, str):
        action["ConditionExpression"] = condition
        return

    from boto3.dynamodb.conditions import ConditionExpressionBuilder  # noqa: PLC0415

    built = ConditionExpressionBuilder().build_expression(condition, is_key_condition=False)
    action["ConditionExpression"] = built.condition_expression
    if built.attribute_name_placeholders:
        names = dict(action.get("ExpressionAttributeNames", {}))
        names.update(built.attribute_name_placeholders)
        action["ExpressionAttributeNames"] = names
    if built.attribute_value_placeholders:
        values = dict(action.get("ExpressionAttributeValues", {}))
        values.update(encode_numbers(built.attribute_value_placeholders))
        action["ExpressionAttributeValues"] = values


def _describe_condition(condition: Any) -> str:
    """Render `condition` as a short string for a `ConditionFailed` message and log.

    A `boto3.dynamodb.conditions` object has no useful `str`, so it is built into its
    expression text. Building it can only be best effort, since a caller may pass anything
    the resource layer accepts, and a failure to describe a condition must never replace the
    conflict the caller actually needs to see.
    """
    if isinstance(condition, str):
        return condition
    try:
        from boto3.dynamodb.conditions import ConditionExpressionBuilder  # noqa: PLC0415

        built = ConditionExpressionBuilder().build_expression(condition, is_key_condition=False)
    except Exception:
        return repr(condition)
    return str(built.condition_expression)


def transact_write(
    actions: Sequence[Mapping[str, Any]],
    *,
    region_name: str | None = None,
    endpoint_url: str | None = None,
    client_request_token: str | None = None,
) -> None:
    """Apply `actions` as one all-or-nothing `TransactWriteItems`.

    Each action is DynamoDB's own shape, a single-key mapping of `Put`, `Update`, `Delete`
    or `ConditionCheck` to its arguments; `Repository.put_action` and its siblings build
    them. An empty sequence is a no-op rather than an error, so a caller that assembled
    actions conditionally need not check.

    Args:
        actions: The transaction's actions, at most `TRANSACT_WRITE_LIMIT` of them.
        region_name: Region for the client, defaulting to the ambient configuration.
        endpoint_url: Endpoint for the client, for DynamoDB Local.
        client_request_token: An idempotency token. DynamoDB treats a repeat of the same
            token within ten minutes as the same transaction, which makes a retry after an
            ambiguous network failure safe.

    Raises:
        ValueError: When more actions are given than DynamoDB accepts. Raised before the
            call, since the service would reject the whole transaction anyway.
        TransactionCanceled: When DynamoDB cancelled the transaction, carrying the
            per-action reasons. Check `conditional_check_failed` for a lost race on state
            and `retryable` for contention or throttling that a retry with backoff can
            clear; anything else is a real fault.
    """
    if not actions:
        return
    if len(actions) > TRANSACT_WRITE_LIMIT:
        msg = f"transact_write accepts at most {TRANSACT_WRITE_LIMIT} actions, got {len(actions)}."
        raise ValueError(msg)

    from botocore.exceptions import ClientError  # noqa: PLC0415

    kwargs: dict[str, Any] = {"TransactItems": [dict(action) for action in actions]}
    if client_request_token is not None:
        kwargs["ClientRequestToken"] = client_request_token

    client = _resource(region_name, endpoint_url).meta.client
    try:
        client.transact_write_items(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != _TRANSACTION_CANCELED:
            raise
        reasons = exc.response.get("CancellationReasons", [])
        raise TransactionCanceled(reasons) from exc


def retry_transaction[T](operation: Callable[[], T], *, max_attempts: int = TRANSACTION_RETRY_ATTEMPTS) -> T:
    """Run `operation`, retrying it with backoff while its transaction is cancelled by contention.

    Only a `TransactionCanceled` that is `retryable` is retried: a cancelled transaction wrote
    nothing, so sending it again is safe, and contention or throttling clears with time. A
    failed condition or a real fault is raised at once, as is the last retryable cancellation
    once `max_attempts` are spent, so the caller still decides what an exhausted retry means.

    Args:
        operation: Sends the transaction, typically a `transact_write` call.
        max_attempts: How many times to send it, at least one.

    Returns:
        Whatever `operation` returns.

    Raises:
        ValueError: When `max_attempts` is below one.
        TransactionCanceled: When the transaction was cancelled for a reason that is not
            retryable, or was still cancelled by contention on the last attempt.
    """
    if max_attempts < 1:
        msg = f"max_attempts must be at least 1, got {max_attempts}."
        raise ValueError(msg)

    attempt = 0
    while True:
        try:
            return operation()
        except TransactionCanceled as exc:
            attempt += 1
            if not exc.retryable or attempt >= max_attempts:
                raise
            time.sleep(TRANSACTION_RETRY_BASE_DELAY * (2 ** (attempt - 1)))


@lru_cache(maxsize=4)
def _resource(region_name: str | None, endpoint_url: str | None) -> DynamoDBServiceResource:
    """Create the DynamoDB service resource once per process, per region and endpoint.

    `endpoint_url` is here for DynamoDB Local during local development.
    """
    import boto3  # noqa: PLC0415

    resource: DynamoDBServiceResource = boto3.resource("dynamodb", region_name=region_name, endpoint_url=endpoint_url)
    return resource


def reset_resource_cache() -> None:
    """Clear the cached resource. Tests need this between moto contexts."""
    _resource.cache_clear()


type KeyType = Literal["S", "N", "B"]
"""A DynamoDB key attribute's scalar type: string, number or binary."""

type ProjectionType = Literal["ALL", "KEYS_ONLY", "INCLUDE"]
"""Which attributes a global secondary index copies from the table."""

type StreamViewType = Literal["KEYS_ONLY", "NEW_IMAGE", "OLD_IMAGE", "NEW_AND_OLD_IMAGES"]
"""What a DynamoDB stream record carries for each changed item."""

type BillingMode = Literal["PAY_PER_REQUEST", "PROVISIONED"]
"""How a table is billed. The estate default is `PAY_PER_REQUEST`, which costs nothing at rest."""

DEFAULT_BILLING_MODE: Final[BillingMode] = "PAY_PER_REQUEST"

type ReturnValues = Literal["NONE", "ALL_OLD", "UPDATED_OLD", "ALL_NEW", "UPDATED_NEW"]
"""Which attributes an `UpdateItem` returns: none, or the old or new image, whole or changed."""

_TTL_ACTIVE_STATUSES: Final = frozenset({"ENABLED", "ENABLING"})

_AWS_HOST_SUFFIXES: Final = (
    ".amazonaws.com",
    ".amazonaws.com.cn",
    ".amazonaws.eu",
    ".api.aws",
    ".c2s.ic.gov",
    ".sc2s.sgov.gov",
)
"""Host suffixes of AWS's own endpoints, in every partition, including dual-stack and FIPS."""


class RealAwsRefused(PermissionError):
    """`create_tables` was pointed at a real AWS endpoint without `allow_aws=True`.

    Deployed tables belong to Terraform, so a local bootstrap that resolved the default
    endpoint because an override was missing must fail loudly instead of creating tables in
    whichever account the ambient credentials reach. It is a `PermissionError` and not a
    `DynamoError`, the way `ReadOnlyTable` is, so a broad data-layer handler cannot hide it.
    """

    def __init__(self, endpoint_url: str) -> None:
        """Name the endpoint that was refused.

        Args:
            endpoint_url: The endpoint the DynamoDB client would have sent `CreateTable` to.
        """
        super().__init__(
            f"create_tables refuses the AWS endpoint {endpoint_url!r}: set an endpoint override "
            "such as DynamoDB Local, or pass allow_aws=True when creating real tables is intended."
        )
        self.endpoint_url = endpoint_url


@dataclass(frozen=True, slots=True)
class KeyAttribute:
    """One key attribute of a table or index: its name and its DynamoDB scalar type.

    Attributes:
        name: The attribute name.
        type: The scalar type, `S` unless the key is a number or binary.
    """

    name: str
    type: KeyType = "S"

    def definition(self) -> AttributeDefinitionTypeDef:
        """The `AttributeDefinitions` entry for this attribute.

        Returns:
            The attribute's name and type in the `CreateTable` shape.
        """
        return {"AttributeName": self.name, "AttributeType": self.type}


@dataclass(frozen=True, slots=True)
class ProvisionedCapacity:
    """Read and write capacity units for a `PROVISIONED` table and each of its indexes.

    Attributes:
        read_capacity_units: Read capacity units, at least one.
        write_capacity_units: Write capacity units, at least one.
    """

    read_capacity_units: int
    write_capacity_units: int

    def __post_init__(self) -> None:
        """Reject a capacity DynamoDB would refuse at create time.

        Raises:
            ValueError: When either value is below one.
        """
        if self.read_capacity_units < 1 or self.write_capacity_units < 1:
            msg = "Provisioned capacity units must each be at least 1."
            raise ValueError(msg)

    def request(self) -> ProvisionedThroughputTypeDef:
        """The `ProvisionedThroughput` entry for this capacity.

        Returns:
            The capacity in the `CreateTable` shape.
        """
        return {"ReadCapacityUnits": self.read_capacity_units, "WriteCapacityUnits": self.write_capacity_units}


@dataclass(frozen=True, slots=True)
class IndexSpec:
    """One global secondary index: its name, its keys and its projection.

    Attributes:
        name: The index name, as queries pass it in `IndexName`.
        hash_key: The index partition key.
        range_key: The index sort key, or `None` for a hash-only index.
        projection: Which attributes the index copies.
        non_key_attributes: The extra attributes an `INCLUDE` projection copies.
    """

    name: str
    hash_key: KeyAttribute
    range_key: KeyAttribute | None = None
    projection: ProjectionType = "ALL"
    non_key_attributes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Reject a projection DynamoDB would refuse at create time.

        Raises:
            ValueError: When an `INCLUDE` projection names no attributes, or another
                projection names some.
        """
        if (self.projection == "INCLUDE") != bool(self.non_key_attributes):
            msg = f"Index {self.name!r}: non_key_attributes go with an INCLUDE projection, and only with one."
            raise ValueError(msg)

    @property
    def key_attributes(self) -> tuple[KeyAttribute, ...]:
        """The index's key attributes, partition first."""
        return (self.hash_key,) if self.range_key is None else (self.hash_key, self.range_key)

    def request(self, capacity: ProvisionedCapacity | None = None) -> GlobalSecondaryIndexTypeDef:
        """The `GlobalSecondaryIndexes` entry for this index.

        Args:
            capacity: The table's provisioned capacity, which each index of a `PROVISIONED`
                table repeats, or `None` for an on-demand table.

        Returns:
            The index in the `CreateTable` shape.
        """
        projection: ProjectionTypeDef = {"ProjectionType": self.projection}
        if self.non_key_attributes:
            projection["NonKeyAttributes"] = list(self.non_key_attributes)
        request: GlobalSecondaryIndexTypeDef = {
            "IndexName": self.name,
            "KeySchema": _key_schema(self.hash_key, self.range_key),
            "Projection": projection,
        }
        if capacity is not None:
            request["ProvisionedThroughput"] = capacity.request()
        return request


@dataclass(frozen=True, slots=True)
class TableSpec:
    """One table's keys, indexes, TTL, stream and billing, independent of its environment.

    The spec names the table logically. The physical name is `table_name(logical_name,
    prefix)`, so one declaration serves DynamoDB Local, moto, staging and production, and the
    `CreateTable` request it builds is the one a deployed table must match.

    Attributes:
        logical_name: The table name without the environment prefix.
        partition_key: The table partition key, `id` of type `S` unless given.
        sort_key: The table sort key, or `None` for a hash-only table.
        gsis: The global secondary indexes.
        ttl_attribute: The epoch-seconds attribute DynamoDB expires items by, or `None`.
        stream_view_type: What a stream record carries, or `None` for no stream.
        billing_mode: `PAY_PER_REQUEST` unless the table is deliberately provisioned.
        provisioned_capacity: The capacity a `PROVISIONED` table and its indexes get.
    """

    logical_name: str
    partition_key: KeyAttribute = KeyAttribute("id")
    sort_key: KeyAttribute | None = None
    gsis: tuple[IndexSpec, ...] = ()
    ttl_attribute: str | None = None
    stream_view_type: StreamViewType | None = None
    billing_mode: BillingMode = DEFAULT_BILLING_MODE
    provisioned_capacity: ProvisionedCapacity | None = None

    def __post_init__(self) -> None:
        """Reject a spec DynamoDB would refuse at create time, at import instead.

        Raises:
            ValueError: When the logical name is empty, one attribute is declared with two
                types, two indexes share a name, or the capacity does not match the billing mode.
        """
        if not self.logical_name:
            msg = "A TableSpec needs a logical_name."
            raise ValueError(msg)
        self.attribute_definitions()
        names = [index.name for index in self.gsis]
        if len(names) != len(set(names)):
            msg = f"{self.logical_name}: index names must be unique, got {names}."
            raise ValueError(msg)
        if (self.billing_mode == "PROVISIONED") != (self.provisioned_capacity is not None):
            msg = f"{self.logical_name}: provisioned_capacity goes with PROVISIONED billing, and only with it."
            raise ValueError(msg)

    @property
    def key_attribute_names(self) -> tuple[str, ...]:
        """The table's own key attribute names, partition first."""
        if self.sort_key is None:
            return (self.partition_key.name,)
        return (self.partition_key.name, self.sort_key.name)

    def index(self, name: str) -> IndexSpec:
        """The index declared under `name`.

        Args:
            name: The index name.

        Returns:
            The matching index spec.

        Raises:
            KeyError: When the table declares no index of that name.
        """
        for index in self.gsis:
            if index.name == name:
                return index
        msg = f"{self.logical_name} has no index {name!r}"
        raise KeyError(msg)

    def table_name(self, prefix: str = "") -> str:
        """The physical table name under `prefix`, by the estate's `<prefix>-<logical>` rule.

        Args:
            prefix: The environment prefix. Empty leaves the logical name unchanged.

        Returns:
            The physical table name.
        """
        return table_name(self.logical_name, prefix)

    def key_schema(self) -> list[KeySchemaElementTypeDef]:
        """The table's own `KeySchema`, partition first.

        Returns:
            The key schema in the `CreateTable` shape.
        """
        return _key_schema(self.partition_key, self.sort_key)

    def attribute_definitions(self) -> list[AttributeDefinitionTypeDef]:
        """Every key attribute of the table and its indexes, once each, in declaration order.

        Returns:
            The attribute definitions in the `CreateTable` shape.

        Raises:
            ValueError: When one attribute name is declared with two different types.
        """
        seen: dict[str, KeyAttribute] = {}
        table_keys = (self.partition_key,) if self.sort_key is None else (self.partition_key, self.sort_key)
        index_keys = [attribute for index in self.gsis for attribute in index.key_attributes]
        for attribute in (*table_keys, *index_keys):
            existing = seen.setdefault(attribute.name, attribute)
            if existing.type != attribute.type:
                msg = (
                    f"{self.logical_name}: attribute {attribute.name!r} declared as both "
                    f"{existing.type} and {attribute.type}."
                )
                raise ValueError(msg)
        return [attribute.definition() for attribute in seen.values()]

    def global_secondary_indexes(self) -> list[GlobalSecondaryIndexTypeDef]:
        """Every global secondary index, in the `CreateTable` shape.

        Returns:
            One entry per index, carrying the table's capacity when it is provisioned.
        """
        return [index.request(self.provisioned_capacity) for index in self.gsis]

    def create_table_request(self, prefix: str = "") -> CreateTableInputTypeDef:
        """The `dynamodb:CreateTable` keyword arguments for this table under `prefix`.

        The TTL is not part of `CreateTable`; `time_to_live_request` builds it separately.

        Args:
            prefix: The environment prefix. Empty leaves the logical name unchanged.

        Returns:
            The request, ready for `client.create_table(**request)`.
        """
        request: CreateTableInputTypeDef = {
            "TableName": self.table_name(prefix),
            "BillingMode": self.billing_mode,
            "KeySchema": self.key_schema(),
            "AttributeDefinitions": self.attribute_definitions(),
        }
        if self.provisioned_capacity is not None:
            request["ProvisionedThroughput"] = self.provisioned_capacity.request()
        if self.gsis:
            request["GlobalSecondaryIndexes"] = self.global_secondary_indexes()
        if self.stream_view_type is not None:
            request["StreamSpecification"] = {"StreamEnabled": True, "StreamViewType": self.stream_view_type}
        return request

    def time_to_live_request(self, prefix: str = "") -> UpdateTimeToLiveInputTypeDef | None:
        """The `dynamodb:UpdateTimeToLive` keyword arguments, or `None` when the table has no TTL.

        Args:
            prefix: The environment prefix. Empty leaves the logical name unchanged.

        Returns:
            The request enabling TTL on `ttl_attribute`, or `None`.
        """
        if self.ttl_attribute is None:
            return None
        return {
            "TableName": self.table_name(prefix),
            "TimeToLiveSpecification": {"Enabled": True, "AttributeName": self.ttl_attribute},
        }


def _key_schema(hash_key: KeyAttribute, range_key: KeyAttribute | None) -> list[KeySchemaElementTypeDef]:
    """A `KeySchema` from a partition key and an optional sort key.

    Args:
        hash_key: The partition key.
        range_key: The sort key, or `None`.

    Returns:
        The key schema, partition first.
    """
    schema: list[KeySchemaElementTypeDef] = [{"AttributeName": hash_key.name, "KeyType": "HASH"}]
    if range_key is not None:
        schema.append({"AttributeName": range_key.name, "KeyType": "RANGE"})
    return schema


def is_aws_endpoint(endpoint_url: str) -> bool:
    """Whether `endpoint_url` is one of AWS's own endpoints rather than an override.

    Args:
        endpoint_url: The endpoint a client sends requests to.

    Returns:
        True for an AWS host in any partition, False for anything else, such as DynamoDB Local.
    """
    host = (urlsplit(endpoint_url).hostname or "").lower().rstrip(".")
    return host.endswith(_AWS_HOST_SUFFIXES)


def create_tables(
    client: DynamoDBClient,
    specs: Iterable[TableSpec],
    prefix: str,
    *,
    wait: bool = True,
    allow_aws: bool = False,
) -> list[str]:
    """Create every table in `specs` that does not exist yet, then make sure its TTL is on.

    Re-running is safe: an existing table is left as it is, and its TTL is only enabled when
    DynamoDB does not already report it enabled on the declared attribute. A table that
    exists with different keys is not detected; that drift is Terraform's to report.

    Args:
        client: A DynamoDB client, normally pointed at DynamoDB Local.
        specs: The tables to create.
        prefix: The environment prefix the physical names take.
        wait: Wait for each created table to become active before enabling its TTL. DynamoDB
            Local and moto create tables active at once, so `False` only saves the polling.
        allow_aws: Permit an AWS endpoint. Without it a client that reached the default
            endpoint, because no override was set, is refused. Tests under moto, which
            intercepts the AWS endpoint, pass `True`.

    Returns:
        The physical names of the tables this call created, in `specs` order.

    Raises:
        RealAwsRefused: When the client targets AWS and `allow_aws` is False.
    """
    endpoint_url = client.meta.endpoint_url
    if not allow_aws and is_aws_endpoint(endpoint_url):
        raise RealAwsRefused(endpoint_url)
    spec_list = list(specs)
    existing = {name for page in client.get_paginator("list_tables").paginate() for name in page["TableNames"]}
    created: list[str] = []
    for spec in spec_list:
        name = spec.table_name(prefix)
        if name in existing:
            continue
        client.create_table(**spec.create_table_request(prefix))
        existing.add(name)
        created.append(name)
    if wait:
        waiter = client.get_waiter("table_exists")
        for name in created:
            waiter.wait(TableName=name)
    for spec in spec_list:
        ensure_time_to_live(client, spec, prefix)
    return created


def ensure_time_to_live(client: DynamoDBClient, spec: TableSpec, prefix: str = "") -> bool:
    """Enable the spec's TTL unless DynamoDB already reports it on the declared attribute.

    `CreateTable` cannot carry TTL, so a local script that builds its tables from specs calls
    this for each one after creating it, and again for a table it skipped because it already
    existed, so a table created before its TTL was applied converges too.

    Args:
        client: The DynamoDB client.
        spec: The table whose TTL to converge. A spec with no `ttl_attribute` is a no-op.
        prefix: The environment prefix the physical name takes.

    Returns:
        True when this call sent `UpdateTimeToLive`, False when there was nothing to do.
    """
    request = spec.time_to_live_request(prefix)
    if request is None:
        return False
    current = client.describe_time_to_live(TableName=request["TableName"]).get("TimeToLiveDescription", {})
    if (
        current.get("TimeToLiveStatus") in _TTL_ACTIVE_STATUSES
        and current.get("AttributeName") == request["TimeToLiveSpecification"]["AttributeName"]
    ):
        return False
    client.update_time_to_live(**request)
    return True


class TableResolver:
    """Physical table names, `Table` resources and readiness for one environment.

    It replaces the per-product client modules: the resource is the package's cached one, keyed
    by region and endpoint, so every resolver and `Repository` in a process shares it, and
    `reset_resource_cache` resets them all.
    """

    def __init__(
        self,
        prefix: str | None = None,
        *,
        region_name: str | None = None,
        endpoint_url: str | None = None,
    ) -> None:
        """Remember the environment; nothing connects until a table is used.

        Args:
            prefix: The environment prefix. `None` reads `DYNAMODB_TABLE_PREFIX` on every call,
                the way `table_name` does.
            region_name: The AWS region, or `None` for boto3's own resolution.
            endpoint_url: An endpoint override such as DynamoDB Local, or `None` for AWS.
        """
        self.prefix = prefix
        self.region_name = region_name
        self.endpoint_url = endpoint_url

    @property
    def resource(self) -> DynamoDBServiceResource:
        """The cached DynamoDB service resource for this region and endpoint."""
        return _resource(self.region_name, self.endpoint_url)

    @property
    def client(self) -> DynamoDBClient:
        """The low-level client behind `resource`."""
        return self.resource.meta.client

    def name(self, table: str | TableSpec) -> str:
        """The physical name of a table in this environment.

        Args:
            table: A logical table name or the table's spec.

        Returns:
            The prefixed physical name.
        """
        logical = table.logical_name if isinstance(table, TableSpec) else table
        return table_name(logical, self.prefix)

    def table(self, table: str | TableSpec) -> Table:
        """The boto3 `Table` resource for a table in this environment.

        Args:
            table: A logical table name or the table's spec.

        Returns:
            The `Table`, which makes no request until it is used.
        """
        return self.resource.Table(self.name(table))

    def check_ready(self, *tables: str | TableSpec) -> bool:
        """Whether every named table answers `DescribeTable`, which is what `/ready` reports.

        Args:
            *tables: The logical names or specs to check, at least one.

        Returns:
            True when each table exists and DynamoDB is reachable, False otherwise.

        Raises:
            ValueError: When no table is named.
        """
        if not tables:
            msg = "check_ready needs at least one table to describe."
            raise ValueError(msg)
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415

        try:
            for table in tables:
                self.client.describe_table(TableName=self.name(table))
        except (BotoCoreError, ClientError):
            return False
        return True


def _page_limit(page_size: int | None, max_items: int | None, yielded: int) -> int | None:
    """The `Limit` for the next page of an `iter_query` or `iter_scan` walk.

    Args:
        page_size: The caller's page size, or `None` for DynamoDB's 1 MB page.
        max_items: The most items the walk will yield, or `None` for no bound.
        yielded: How many items the walk has yielded so far.

    Returns:
        `page_size` when one was given; otherwise the items still wanted when `max_items`
        bounds the walk, so an unlimited page cannot read past it; otherwise `None`.
    """
    if page_size is not None or max_items is None:
        return page_size
    return max_items - yielded


def _render_conditions(request: dict[str, Any]) -> dict[str, Any]:
    """Render the condition objects in a query or scan request to expression strings.

    boto3's resource layer renders conditions with one builder per client, reset at the start
    of every request, so two threads sending conditions through the shared client can be
    handed the same placeholder twice in one request. Rendering here, with a builder of this
    request's own, keeps reads safe to run concurrently, as `gather_reads` does.

    Args:
        request: The keyword arguments for `Table.query` or `Table.scan`.

    Returns:
        A copy of `request` with `KeyConditionExpression` and `FilterExpression` as strings,
        and the placeholders they use merged into `ExpressionAttributeNames` and
        `ExpressionAttributeValues`. Expressions that are already strings pass through.
    """
    from boto3.dynamodb.conditions import ConditionBase, ConditionExpressionBuilder  # noqa: PLC0415

    rendered = dict(request)
    builder = ConditionExpressionBuilder()
    names: dict[str, str] = {}
    values: dict[str, Any] = {}
    for parameter, is_key_condition in (("KeyConditionExpression", True), ("FilterExpression", False)):
        condition = rendered.get(parameter)
        if not isinstance(condition, ConditionBase):
            continue
        built = builder.build_expression(condition, is_key_condition=is_key_condition)
        rendered[parameter] = built.condition_expression
        names.update(built.attribute_name_placeholders)
        values.update(built.attribute_value_placeholders)
    if names:
        rendered["ExpressionAttributeNames"] = {**rendered.get("ExpressionAttributeNames", {}), **names}
    if values:
        rendered["ExpressionAttributeValues"] = {**rendered.get("ExpressionAttributeValues", {}), **values}
    return rendered


def _is_blank_key_value(value: str | int | Decimal | bytes) -> bool:
    """Whether `value` is an empty string or bytes, which DynamoDB rejects as a key value.

    Args:
        value: A partition key value.

    Returns:
        `True` for `""` and `b""`, `False` for anything else, zero included.
    """
    return isinstance(value, str | bytes) and not value


def _key_identity(key: Key) -> tuple[tuple[str, Any], ...]:
    """A hashable identity for a primary key, equal for keys naming the same item.

    Args:
        key: A primary key, attribute name to value.

    Returns:
        The key's attribute name and value pairs, sorted by name.
    """
    return tuple(sorted(key.items()))


def _set_remove_expression(
    set_values: Mapping[str, Any] | None,
    remove_names: Sequence[str] | None,
) -> tuple[str, dict[str, str], dict[str, Any]] | None:
    """Build a `SET ... REMOVE ...` expression with every name aliased.

    Args:
        set_values: The attribute names and values to set.
        remove_names: The attribute names to remove.

    Returns:
        The update expression, its name aliases and its value placeholders, or `None` when
        there is nothing to set or remove.

    Raises:
        ValueError: When one name is both set and removed, which DynamoDB rejects as two
            operations on one path.
    """
    to_set = dict(set_values or {})
    to_remove = list(dict.fromkeys(remove_names or ()))
    overlap = sorted(set(to_set).intersection(to_remove))
    if overlap:
        msg = f"Cannot both set and remove {', '.join(overlap)} in one update."
        raise ValueError(msg)
    if not to_set and not to_remove:
        return None
    names: dict[str, str] = {}
    values: dict[str, Any] = {}
    clauses: list[str] = []
    if to_set:
        assignments: list[str] = []
        for index, (name, value) in enumerate(to_set.items()):
            names[f"#set{index}"] = name
            values[f":set{index}"] = value
            assignments.append(f"#set{index} = :set{index}")
        clauses.append("SET " + ", ".join(assignments))
    if to_remove:
        for index, name in enumerate(to_remove):
            names[f"#rm{index}"] = name
        clauses.append("REMOVE " + ", ".join(f"#rm{index}" for index in range(len(to_remove))))
    return " ".join(clauses), names, values


class Repository:
    """Typed helpers over one DynamoDB table.

    Subclass it per domain and add the queries that domain needs. The table resource is
    resolved on first access, so constructing a repository at module scope stays free.

    `read_only=True` mirrors a function whose IAM policy grants only reads on the table:
    reads go through untouched and every write in `WRITE_METHODS` raises `ReadOnlyTable`
    before a client is built, so the mismatch fails a unit test rather than surfacing as a
    DynamoDB AccessDenied in staging.
    """

    logical_name: str = ""

    def __init__(
        self,
        logical_name: str | None = None,
        *,
        prefix: str | None = None,
        region_name: str | None = None,
        endpoint_url: str | None = None,
        read_only: bool = False,
        read_only_hint: str | None = None,
    ) -> None:
        """Resolve the physical table name and defer creating the table resource.

        `read_only_hint` is appended to the `ReadOnlyTable` message, so the product can say
        which registry entry and which Terraform grant have to move together.
        """
        resolved = logical_name or self.logical_name
        if not resolved:
            msg = "A Repository needs a logical table name, as a class attribute or an argument."
            raise ValueError(msg)
        self.logical_name = resolved
        self.table_name = table_name(resolved, prefix)
        self._region_name = region_name
        self._endpoint_url = endpoint_url
        self._read_only = read_only
        self._read_only_hint = read_only_hint
        self._table: Table | None = None

    @property
    def read_only(self) -> bool:
        """Whether this repository refuses writes."""
        return self._read_only

    @property
    def table(self) -> Table:
        """The boto3 `Table` resource, created on first use."""
        if self._table is None:
            self._table = _resource(self._region_name, self._endpoint_url).Table(self.table_name)
        return self._table

    def get(self, key: Key, *, consistent: bool = False) -> Item | None:
        """Fetch one item by its full primary key, or `None` when it is absent.

        `consistent=True` doubles the read cost and is rejected against a secondary index.
        """
        response = self.table.get_item(Key=dict(key), ConsistentRead=consistent)
        item = response.get("Item")
        return dict(item) if item is not None else None

    def query(
        self,
        key_condition: Any,
        *,
        index_name: str | None = None,
        filter_expression: Any | None = None,
        limit: int | None = DEFAULT_PAGE_SIZE,
        start_key: Item | None = None,
        ascending: bool = True,
        consistent: bool = False,
        projection: str | None = None,
    ) -> Page:
        """Run one query and return a single `Page`, the default list read.

        `limit` bounds the items DynamoDB reads, not the items left after a filter, so a
        filtered page can hold fewer items, even none, and still carry a cursor. `None` sends
        no `Limit`, so the page ends at DynamoDB's 1 MB response cap instead. To read every
        page, walk `query_pages` with `webbpulse.pagination.iter_all` and name the reason.
        """
        kwargs: dict[str, Any] = {
            "KeyConditionExpression": key_condition,
            "ScanIndexForward": ascending,
        }
        if limit is not None:
            kwargs["Limit"] = limit
        if index_name is not None:
            kwargs["IndexName"] = index_name
        else:
            kwargs["ConsistentRead"] = consistent
        if filter_expression is not None:
            kwargs["FilterExpression"] = filter_expression
        if start_key is not None:
            kwargs["ExclusiveStartKey"] = start_key
        if projection is not None:
            kwargs["ProjectionExpression"] = projection

        response = self.table.query(**_render_conditions(kwargs))
        return Page(
            items=[dict(item) for item in response.get("Items", [])],
            last_evaluated_key=response.get("LastEvaluatedKey"),
            count=int(response.get("Count", 0)),
            scanned_count=int(response.get("ScannedCount", 0)),
        )

    def query_pages(
        self,
        key_condition: Any,
        *,
        page_size: int | None = DEFAULT_PAGE_SIZE,
        **kwargs: Any,
    ) -> PageSource[Item, Item]:
        """A `PageSource` over one query, for `iter_all` or for reading one page at a time.

        ```python
        items = list(repo.iter_all(repo.query_pages(Key("pk").eq(pk)), reason="export"))
        ```

        Args:
            key_condition: The key condition, as for `query`.
            page_size: The `Limit` of each page, or `None` for DynamoDB's 1 MB page.
            **kwargs: Any other `query` argument except `limit` and `start_key`.

        Returns:
            A source whose cursor is the page's `last_evaluated_key`.
        """

        def read_page(cursor: Item | None) -> PageResult[Item, Item]:
            """One query page after `cursor`.

            Args:
                cursor: The `LastEvaluatedKey` to resume after, or `None` for the first page.

            Returns:
                The page's items and its `LastEvaluatedKey`.
            """
            page = self.query(key_condition, limit=page_size, start_key=cursor, **kwargs)
            return PageResult(items=page.items, next_cursor=page.last_evaluated_key)

        return read_page

    def scan_pages(self, *, page_size: int | None = DEFAULT_PAGE_SIZE, **kwargs: Any) -> PageSource[Item, Item]:
        """A `PageSource` over a scan of the table or an index, for `iter_all` or one page at a time.

        Args:
            page_size: The `Limit` of each page, or `None` for DynamoDB's 1 MB page.
            **kwargs: Any other `scan` argument except `limit` and `start_key`.

        Returns:
            A source whose cursor is the page's `last_evaluated_key`.
        """

        def read_page(cursor: Item | None) -> PageResult[Item, Item]:
            """One scan page after `cursor`.

            Args:
                cursor: The `LastEvaluatedKey` to resume after, or `None` for the first page.

            Returns:
                The page's items and its `LastEvaluatedKey`.
            """
            page = self.scan(limit=page_size, start_key=cursor, **kwargs)
            return PageResult(items=page.items, next_cursor=page.last_evaluated_key)

        return read_page

    @staticmethod
    def iter_all(
        source: PageSource[Item, Item],
        *,
        reason: FullFetchReason,
        max_items: int | None = None,
        start: Item | None = None,
    ) -> Iterator[Item]:
        """Yield every item of `source`, as `webbpulse.pagination.iter_all` does.

        Here so a repository caller reaches the walk without a second import.

        Args:
            source: A `query_pages` or `scan_pages` source.
            reason: Why every page is needed, one of `FullFetchReason`.
            max_items: Stop once this many items have been yielded, or `None` for no bound.
            start: The `LastEvaluatedKey` to resume after, or `None` for the first page.

        Returns:
            The items, page by page.

        Raises:
            ValueError: On the first iteration, when `reason` is not a `FullFetchReason` or
                `max_items` is negative.
        """
        return iter_all(source, reason=reason, max_items=max_items, start=start)

    @deprecated(
        "iter_query fetches every page without naming why. Read one page with query, or walk "
        "query_pages with iter_all(..., reason=...).",
        category=None,
    )
    def iter_query(
        self,
        key_condition: Any,
        *,
        max_items: int | None = None,
        page_size: int | None = DEFAULT_PAGE_SIZE,
        **kwargs: Any,
    ) -> Iterator[Item]:
        """Yield every matching item, following `LastEvaluatedKey` across pages.

        Deprecated for new code: it fetches every page without naming why. Read one page
        with `query`, or walk `query_pages` with `iter_all` and a `reason`. It keeps working,
        with no runtime warning, until its remaining callers move. `max_items` bounds the
        work, and with `page_size=None` each page asks for no more than the items still
        wanted. A `max_items` of 0 yields nothing and sends no request.

        Raises:
            ValueError: When `max_items` is negative.
        """
        if max_items is not None and max_items < 0:
            msg = f"max_items cannot be negative, got {max_items}."
            raise ValueError(msg)
        if max_items == 0:
            return
        yielded = 0
        start_key: Item | None = kwargs.pop("start_key", None)
        while True:
            page = self.query(
                key_condition, limit=_page_limit(page_size, max_items, yielded), start_key=start_key, **kwargs
            )
            for item in page.items:
                yield item
                yielded += 1
                if max_items is not None and yielded >= max_items:
                    return
            if not page.has_more:
                return
            start_key = page.last_evaluated_key

    def query_many[V: str | int | Decimal | bytes](
        self,
        partition_values: Iterable[V],
        *,
        partition_key: str,
        reason: FullFetchReason,
        index_name: str | None = None,
        filter_expression: ConditionBase | None = None,
        max_items: int | None = None,
        page_size: int | None = DEFAULT_PAGE_SIZE,
        ascending: bool = True,
        consistent: bool = False,
        projection: str | None = None,
        max_concurrency: int = DEFAULT_READ_CONCURRENCY,
    ) -> dict[V, list[Item]]:
        """Read every item of several partitions, one query per partition, run concurrently.

        The read behind "the reactions on each of these comments" or "the parts of each of
        these build lists", where the partition is the parent, which a caller otherwise
        writes as a loop of queries whose latency grows with the list. Each partition is
        walked across every page with `iter_all`, so the caller names why in `reason`, and
        the queries run through `gather_reads`.

        Values are de-duplicated, and empty strings and bytes are dropped rather than sent,
        since DynamoDB rejects an empty key value.

        Args:
            partition_values: The partition key values to read.
            partition_key: The partition key attribute of the table, or of `index_name`.
            reason: Why every page of each partition is needed, one of `FullFetchReason`.
            index_name: A secondary index to query instead of the table.
            filter_expression: A filter applied to each partition's items.
            max_items: The most items read from each partition, or `None` for all of them.
            page_size: The `Limit` of each page, as for `query_pages`.
            ascending: Return each partition's items in ascending sort key order.
            consistent: Use strongly consistent reads. Ignored on an index.
            projection: A `ProjectionExpression` naming the attributes to return.
            max_concurrency: The most queries in flight at once, as for `gather_reads`.

        Returns:
            Each value's items in sort key order, keyed by value in the order the values
            were first given. A value whose partition is empty maps to an empty list.

        Raises:
            ValueError: When `max_concurrency` is below one, `max_items` is negative, or
                `reason` is not a `FullFetchReason`.
        """
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        if reason not in FULL_FETCH_REASONS:
            msg = f"query_many needs a reason from FullFetchReason, got {reason!r}."
            raise ValueError(msg)
        if max_items is not None and max_items < 0:
            msg = f"max_items cannot be negative, got {max_items}."
            raise ValueError(msg)
        wanted = [value for value in dict.fromkeys(partition_values) if not _is_blank_key_value(value)]
        if not wanted:
            return {}
        _ = self.table

        def read_partition(value: V) -> list[Item]:
            """Every item of one partition.

            Args:
                value: The partition key value.

            Returns:
                The partition's items in sort key order.
            """
            source = self.query_pages(
                KeyCondition(partition_key).eq(value),
                page_size=page_size,
                index_name=index_name,
                filter_expression=filter_expression,
                ascending=ascending,
                consistent=consistent,
                projection=projection,
            )
            return list(iter_all(source, reason=reason, max_items=max_items))

        results = gather_reads([partial(read_partition, value) for value in wanted], max_concurrency=max_concurrency)
        return dict(zip(wanted, results, strict=True))

    def count(
        self,
        key_condition: Any,
        *,
        index_name: str | None = None,
        filter_expression: Any | None = None,
        up_to: int | None = None,
        consistent: bool = False,
    ) -> int:
        """How many items match `key_condition`, counted by DynamoDB without returning them.

        A `Select=COUNT` query followed across every page, so a partition larger than one
        1 MB response is counted whole. With a `filter_expression` the count is of the items
        left after the filter, though every item read is still charged. `up_to` bounds the
        work for callers that only need to know whether a threshold is reached: each page
        reads at most the items still needed, and the walk stops once the total gets there.

        Args:
            key_condition: The key condition, as for `query`.
            index_name: A secondary index to count on instead of the table.
            filter_expression: An optional filter applied before counting.
            up_to: Stop counting at this many, or `None` to count every match.
            consistent: Use a strongly consistent read. Ignored on an index, which DynamoDB
                only reads eventually consistently.

        Returns:
            The number of matching items, no more than `up_to` when it is given.

        Raises:
            ValueError: When `up_to` is less than one.
        """
        if up_to is not None and up_to < 1:
            msg = "up_to must be at least 1."
            raise ValueError(msg)
        kwargs: dict[str, Any] = {"KeyConditionExpression": key_condition, "Select": "COUNT"}
        if index_name is not None:
            kwargs["IndexName"] = index_name
        else:
            kwargs["ConsistentRead"] = consistent
        if filter_expression is not None:
            kwargs["FilterExpression"] = filter_expression
        total = 0
        while True:
            if up_to is not None:
                kwargs["Limit"] = up_to - total
            response = self.table.query(**_render_conditions(kwargs))
            total += int(response.get("Count", 0))
            if up_to is not None and total >= up_to:
                return up_to
            last_key = response.get("LastEvaluatedKey")
            if not last_key:
                return total
            kwargs["ExclusiveStartKey"] = last_key

    def count_pages(
        self,
        key_condition: Any,
        *,
        page_size: int | None = None,
        index_name: str | None = None,
        filter_expression: Any | None = None,
        consistent: bool = False,
    ) -> PageSource[int, Item]:
        """A `PageSource` of `Select=COUNT` query pages, one count per page, read one page at a time.

        The counting form of `query_pages`: the same key condition, index and filter, but
        DynamoDB returns each page's `Count` instead of its items. Each `PageResult` holds one
        item, that page's count, and the page's `LastEvaluatedKey` as its cursor, so a caller
        can stop after a page budget and still know whether more remain, which `count` cannot
        say. `webbpulse.listing.count_within_budget` walks it under a budget.

        Args:
            key_condition: The key condition, as for `query`.
            page_size: The `Limit` of each page, or `None` for DynamoDB's 1 MB page.
            index_name: A secondary index to count on instead of the table.
            filter_expression: An optional filter applied before counting.
            consistent: Use a strongly consistent read. Ignored on an index.

        Returns:
            A source whose pages each hold one count and whose cursor is the page's
            `LastEvaluatedKey`.
        """
        request: dict[str, Any] = {"KeyConditionExpression": key_condition, "Select": "COUNT"}
        if page_size is not None:
            request["Limit"] = page_size
        if index_name is not None:
            request["IndexName"] = index_name
        else:
            request["ConsistentRead"] = consistent
        if filter_expression is not None:
            request["FilterExpression"] = filter_expression

        def read_page(cursor: Item | None) -> PageResult[int, Item]:
            """One counted query page after `cursor`.

            Args:
                cursor: The `LastEvaluatedKey` to resume after, or `None` for the first page.

            Returns:
                The page's count as its only item, and its `LastEvaluatedKey`.
            """
            kwargs = request if cursor is None else {**request, "ExclusiveStartKey": cursor}
            response = self.table.query(**_render_conditions(kwargs))
            last_key = response.get("LastEvaluatedKey")
            return PageResult(items=[int(response.get("Count", 0))], next_cursor=dict(last_key) if last_key else None)

        return read_page

    @contextmanager
    def _conditional(self, condition: Any, key: Key | None) -> Iterator[None]:
        """Turn a rejected condition inside the block into `ConditionFailed`.

        Every conditional write goes through here so a lost race is one exception type rather
        than a raw `ClientError` each caller has to decode. Only
        `ConditionalCheckFailedException` is translated; every other code is re-raised
        untouched, since a throttle or an access denial is a fault, not a conflict. The
        `ClientError` stays as `__cause__`, so nothing about the original failure is lost.
        """
        from botocore.exceptions import ClientError  # noqa: PLC0415

        try:
            yield
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != _CONDITIONAL_CHECK_FAILED_EXCEPTION:
                raise
            raise ConditionFailed(self.table_name, _describe_condition(condition), key) from exc

    def put(self, item: Item, *, condition: Any | None = None) -> None:
        """Write one item, converting any `float` to `Decimal` on the way.

        Pass a `condition` such as `Attr("pk").not_exists()` to make the write a create
        rather than an upsert.

        Raises:
            ConditionFailed: When a `condition` was given and did not hold, which is the
                ordinary outcome of losing an optimistic create rather than a fault.
        """
        encoded = encode_numbers(item)
        kwargs: dict[str, Any] = {"Item": encoded}
        if condition is None:
            self.table.put_item(**kwargs)
            return
        _apply_condition(kwargs, condition)
        with self._conditional(condition, None):
            self.table.put_item(**kwargs)

    def update(
        self,
        key: Key,
        *,
        update_expression: str,
        expression_values: Mapping[str, Any] | None = None,
        expression_names: Mapping[str, str] | None = None,
        condition: Any | None = None,
        return_values: ReturnValues = "NONE",
    ) -> Item | None:
        """Apply an `UpdateExpression` to one item and optionally return the result.

        `expression_names` exists for DynamoDB reserved words such as `name` or `status`.

        Raises:
            ConditionFailed: When a `condition` was given and did not hold.
        """
        kwargs: dict[str, Any] = {
            "Key": dict(key),
            "UpdateExpression": update_expression,
            "ReturnValues": return_values,
        }
        if expression_values:
            kwargs["ExpressionAttributeValues"] = encode_numbers(dict(expression_values))
        if expression_names:
            kwargs["ExpressionAttributeNames"] = dict(expression_names)
        if condition is not None:
            _apply_condition(kwargs, condition)

        if condition is None:
            response = self.table.update_item(**kwargs)
        else:
            with self._conditional(condition, key):
                response = self.table.update_item(**kwargs)
        attributes = response.get("Attributes")
        if attributes is None:
            return None
        return dict(attributes)

    def set_attributes(
        self,
        key: Key,
        attributes: Mapping[str, Any],
        *,
        condition: Any | None = None,
        return_values: ReturnValues = "ALL_NEW",
    ) -> Item | None:
        """`SET` each of `attributes` on one item, aliasing every name.

        The update a product otherwise hand-rolls for a partial write, and hand-rolls
        wrongly twice over. Every attribute name is aliased whether or not it looks
        reserved, because DynamoDB's reserved word list runs to hundreds of ordinary words
        such as `name`, `status` and `size`, and an expression naming one directly is
        rejected at runtime rather than caught in review.

        The aliases are minted in the `#set{index}` namespace on purpose. A caller that
        numbers its own aliases `#n0`, `#n1` collides with boto3: rendering an `Attr`
        condition mints placeholders from the same `#n0` counter, and the two maps are
        merged into one request where the later definition silently wins and the update
        writes to the condition's attribute. `#set{index}` cannot collide with a generated
        name, so a conditional partial update is safe to express.

        Args:
            key: The item's full primary key.
            attributes: The attribute names and values to set. An empty mapping is a no-op
                returning `None`, since DynamoDB rejects an empty `UpdateExpression`.
            condition: An optional condition guarding the write.
            return_values: DynamoDB's `ReturnValues`, defaulting to `ALL_NEW` so the caller
                sees the stored item rather than issuing a second read.

        Raises:
            ConditionFailed: When a `condition` was given and did not hold.
        """
        values = dict(attributes)
        if not values:
            return None
        names = {f"#set{index}": name for index, name in enumerate(values)}
        expression_values = {f":set{index}": value for index, value in enumerate(values.values())}
        assignments = ", ".join(f"#set{index} = :set{index}" for index in range(len(values)))
        return self.update(
            key,
            update_expression=f"SET {assignments}",
            expression_values=expression_values,
            expression_names=names,
            condition=condition,
            return_values=return_values,
        )

    def remove_attributes(
        self,
        key: Key,
        names: Sequence[str],
        *,
        condition: Any | None = None,
        return_values: ReturnValues = "ALL_NEW",
    ) -> Item | None:
        """`REMOVE` each of `names` from one item, aliasing every name.

        The counterpart to `set_attributes`, and the update a sparse global secondary index
        needs. DynamoDB indexes only the items that carry the index's key attribute, so an
        item leaves a sparse index by having that attribute deleted and not by having it set
        to null or to an empty string, either of which keeps the item in the index and keeps
        it in every query that reads it. Writing a marker where a `REMOVE` belongs is the
        mistake this exists to stop: an "unread" index that a read never empties.

        Aliasing follows `set_attributes` for the same reason, in its own `#rm{index}`
        namespace, so a conditional removal cannot collide with the `#n{index}` placeholders
        boto3 mints while rendering an `Attr` condition.

        Removing an attribute the item does not have is not an error, since `REMOVE` on an
        absent attribute is a no-op to DynamoDB, which makes the call idempotent and a second
        delivery of the same message harmless.

        Args:
            key: The item's full primary key.
            names: The attribute names to remove. An empty sequence is a no-op returning
                `None`, since DynamoDB rejects an empty `UpdateExpression`. A name repeated
                is sent once, because DynamoDB refuses an expression naming one path twice.
            condition: An optional condition guarding the write.
            return_values: DynamoDB's `ReturnValues`, defaulting to `ALL_NEW` so the caller
                sees what the item now holds rather than issuing a second read.

        Raises:
            ConditionFailed: When a `condition` was given and did not hold.
        """
        wanted = list(dict.fromkeys(names))
        if not wanted:
            return None
        aliases = {f"#rm{index}": name for index, name in enumerate(wanted)}
        removals = ", ".join(f"#rm{index}" for index in range(len(wanted)))
        return self.update(
            key,
            update_expression=f"REMOVE {removals}",
            expression_names=aliases,
            condition=condition,
            return_values=return_values,
        )

    def update_attributes(
        self,
        key: Key,
        *,
        set_values: Mapping[str, Any] | None = None,
        remove_names: Sequence[str] | None = None,
        condition: Any | None = None,
        return_values: ReturnValues = "ALL_NEW",
    ) -> Item | None:
        """`SET` some attributes and `REMOVE` others on one item in a single atomic update.

        The partial write a model update needs when some fields change and others are
        cleared: clearing has to be a `REMOVE` so the item leaves any sparse index, and doing
        it as a second call after `set_attributes` would let a reader see half the change
        and lose the second half to a crash. Aliasing follows `set_attributes` and
        `remove_attributes`, in their `#set{index}` and `#rm{index}` namespaces, so an `Attr`
        condition's generated placeholders cannot collide.

        Args:
            key: The item's full primary key.
            set_values: The attribute names and values to set.
            remove_names: The attribute names to remove. A name repeated is sent once.
            condition: An optional condition guarding the write. Pass an `Attr` condition:
                a string condition cannot add placeholders of its own, since the update's
                names and values are the only ones sent.
            return_values: DynamoDB's `ReturnValues`, defaulting to `ALL_NEW`.

        Returns:
            The attributes `return_values` asked for, or `None` when there was nothing to
            change, since DynamoDB rejects an empty `UpdateExpression`.

        Raises:
            ValueError: When one name is both set and removed, or when a `condition` is
                given with nothing to change, which would otherwise skip the check silently.
            ConditionFailed: When a `condition` was given and did not hold.
        """
        expression = _set_remove_expression(set_values, remove_names)
        if expression is None:
            if condition is not None:
                msg = "A conditional update_attributes needs something to set or remove."
                raise ValueError(msg)
            return None
        update_expression, names, values = expression
        return self.update(
            key,
            update_expression=update_expression,
            expression_values=values,
            expression_names=names,
            condition=condition,
            return_values=return_values,
        )

    def increment(self, key: Key, attribute: str, by: int = 1) -> int:
        """Atomically add `by` to a numeric attribute and return what it now holds.

        One `update_item` with `ADD`, which creates the item and treats an absent attribute as
        zero, so a counter needs no seeding and two concurrent callers cannot both read 9 and
        write 10. The read-modify-write a caller would otherwise hand-roll loses increments
        under any concurrency at all.

        The returned value is the counter after this call, which makes the helper an allocator:
        the number it hands back belongs to this caller alone. Nothing rolls it back, so a
        caller that fails after allocating leaves a gap, and the sequence is
        gap-tolerant rather than gap-free. A gap-free sequence costs a lock.

        `by` may be negative, which decrements. Zero is refused, since it reads as an increment
        and does nothing.

        Raises:
            ValueError: When `by` is zero.
        """
        if by == 0:
            msg = "increment needs a non-zero amount; zero would be a no-op that reads as a counter bump."
            raise ValueError(msg)
        attributes = self.update(
            key,
            update_expression="ADD #attribute :by",
            expression_names={"#attribute": attribute},
            expression_values={":by": by},
            return_values="UPDATED_NEW",
        )
        if attributes is None:
            msg = f"{self.table_name}: update_item returned no attributes for {attribute}"
            raise DynamoError(msg)
        return int(attributes[attribute])

    def delete(self, key: Key, *, condition: Any | None = None) -> None:
        """Delete one item by primary key. Deleting an absent item is not an error.

        Raises:
            ConditionFailed: When a `condition` was given and did not hold.
        """
        kwargs: dict[str, Any] = {"Key": dict(key)}
        if condition is None:
            self.table.delete_item(**kwargs)
            return
        _apply_condition(kwargs, condition)
        with self._conditional(condition, key):
            self.table.delete_item(**kwargs)

    def put_many(self, items: Sequence[Item], *, max_attempts: int = UNPROCESSED_RETRY_ATTEMPTS) -> None:
        """Write many items in `BatchWriteItem` chunks, retried with backoff, and capped.

        BatchWriteItem has no conditional form, so this is an unconditional upsert. Items
        DynamoDB leaves unprocessed are retried the way `batch_get` retries keys.

        Args:
            items: The items to write.
            max_attempts: How many requests each chunk may take before the call gives up.

        Raises:
            ValueError: When `max_attempts` is below one.
            UnprocessedItems: When items were still unprocessed after the last attempt; its
                `unprocessed` holds every item not yet written, including later chunks that
                were never sent.
        """
        self._batch_write([{"PutRequest": {"Item": encode_numbers(item)}} for item in items], max_attempts)

    def delete_many(self, keys: Sequence[Key], *, max_attempts: int = UNPROCESSED_RETRY_ATTEMPTS) -> int:
        """Delete many items in `BatchWriteItem` chunks, returning how many were requested.

        BatchWriteItem has no conditional form and reports nothing about what existed, so the
        count is the number of keys sent rather than the number of rows that were there. Keys
        DynamoDB leaves unprocessed are retried the way `batch_get` retries them.

        Args:
            keys: The primary keys to delete.
            max_attempts: How many requests each chunk may take before the call gives up.

        Returns:
            The number of keys sent.

        Raises:
            ValueError: When `max_attempts` is below one.
            UnprocessedItems: When keys were still unprocessed after the last attempt; its
                `unprocessed` holds every key not yet deleted, including later chunks that
                were never sent.
        """
        self._batch_write([{"DeleteRequest": {"Key": dict(key)}} for key in keys], max_attempts)
        return len(keys)

    def _batch_write(self, requests: Sequence[WriteRequest], max_attempts: int) -> None:
        """Send `BatchWriteItem` requests in chunks, retrying unprocessed ones up to a cap.

        `BatchWriteItem` may answer with some requests under `UnprocessedItems` rather than
        failing, which is DynamoDB shedding load. Those are resent with exponential backoff,
        and after `max_attempts` the call raises rather than looping: under sustained
        throttling the same requests can come back forever, so an uncapped loop is a hang.

        Args:
            requests: `PutRequest` or `DeleteRequest` entries for this table.
            max_attempts: How many requests each chunk may take before the call gives up.

        Raises:
            ValueError: When `max_attempts` is below one.
            UnprocessedItems: When requests were still unprocessed after the last attempt. Its
                `unprocessed` covers the failed chunk's leftovers and every later chunk, which
                was never sent, so retrying exactly those finishes the write.
        """
        if max_attempts < 1:
            msg = f"max_attempts must be at least 1, got {max_attempts}."
            raise ValueError(msg)
        if not requests:
            return

        client = _resource(self._region_name, self._endpoint_url).meta.client
        for start in range(0, len(requests), BATCH_WRITE_LIMIT):
            pending: Sequence[WriteRequest] = list(requests[start : start + BATCH_WRITE_LIMIT])
            for attempt in range(max_attempts):
                response = client.batch_write_item(RequestItems={self.table_name: pending})
                pending = list(response.get("UnprocessedItems", {}).get(self.table_name, []))
                if not pending:
                    break
                if attempt == max_attempts - 1:
                    leftover = [*pending, *requests[start + BATCH_WRITE_LIMIT :]]
                    raise UnprocessedItems(
                        self.table_name, len(leftover), max_attempts, [_write_target(entry) for entry in leftover]
                    )
                time.sleep(UNPROCESSED_RETRY_BASE_DELAY * (2**attempt))

    def scan(
        self,
        *,
        filter_expression: Any | None = None,
        limit: int | None = DEFAULT_PAGE_SIZE,
        start_key: Item | None = None,
        index_name: str | None = None,
        consistent: bool = False,
        projection: str | None = None,
        segment: int | None = None,
        total_segments: int | None = None,
    ) -> Page:
        """Read one page of a full table or index scan.

        A scan reads every item and charges for every item read, filtered or not, so reach
        for `query` whenever a key condition can express the same thing. `segment` and
        `total_segments` together run one worker of a parallel scan. A `limit` of `None`
        sends no `Limit`, so the page ends at DynamoDB's 1 MB response cap instead.

        Raises:
            ValueError: When only one of `segment` and `total_segments` is given, which
                DynamoDB rejects.
        """
        if (segment is None) != (total_segments is None):
            msg = "A parallel scan needs both segment and total_segments, or neither."
            raise ValueError(msg)

        kwargs: dict[str, Any] = {}
        if limit is not None:
            kwargs["Limit"] = limit
        if index_name is not None:
            kwargs["IndexName"] = index_name
        else:
            kwargs["ConsistentRead"] = consistent
        if filter_expression is not None:
            kwargs["FilterExpression"] = filter_expression
        if start_key is not None:
            kwargs["ExclusiveStartKey"] = start_key
        if projection is not None:
            kwargs["ProjectionExpression"] = projection
        if segment is not None:
            kwargs["Segment"] = segment
            kwargs["TotalSegments"] = total_segments

        response = self.table.scan(**_render_conditions(kwargs))
        return Page(
            items=[dict(item) for item in response.get("Items", [])],
            last_evaluated_key=response.get("LastEvaluatedKey"),
            count=int(response.get("Count", 0)),
            scanned_count=int(response.get("ScannedCount", 0)),
        )

    @deprecated(
        "iter_scan fetches every page without naming why. Read one page with scan, or walk "
        "scan_pages with iter_all(..., reason=...).",
        category=None,
    )
    def iter_scan(
        self,
        *,
        max_items: int | None = None,
        page_size: int | None = DEFAULT_PAGE_SIZE,
        **kwargs: Any,
    ) -> Iterator[Item]:
        """Yield every item in the table or index, following `LastEvaluatedKey` across pages.

        Deprecated for new code, as `iter_query` is: read one page with `scan`, or walk
        `scan_pages` with `iter_all` and a `reason`. It keeps working, with no runtime
        warning, until its remaining callers move. `max_items` bounds the work, since an
        unbounded scan of a large table is rarely what was wanted, and with `page_size=None`
        each page asks for no more than the items still wanted. A `max_items` of 0 yields
        nothing and sends no request.

        Raises:
            ValueError: When `max_items` is negative.
        """
        if max_items is not None and max_items < 0:
            msg = f"max_items cannot be negative, got {max_items}."
            raise ValueError(msg)
        if max_items == 0:
            return
        yielded = 0
        start_key: Item | None = kwargs.pop("start_key", None)
        while True:
            page = self.scan(limit=_page_limit(page_size, max_items, yielded), start_key=start_key, **kwargs)
            for item in page.items:
                yield item
                yielded += 1
                if max_items is not None and yielded >= max_items:
                    return
            if not page.has_more:
                return
            start_key = page.last_evaluated_key

    def batch_get(
        self,
        keys: Sequence[Key],
        *,
        consistent: bool = False,
        projection: str | None = None,
        max_attempts: int = UNPROCESSED_RETRY_ATTEMPTS,
    ) -> list[Item]:
        """Fetch many items by primary key, chunked, retried with backoff, and capped.

        `BatchGetItem` takes at most `BATCH_GET_LIMIT` keys and may return some of them
        under `UnprocessedKeys` rather than failing, which is DynamoDB shedding load. Those
        keys are retried with exponential backoff, and after `max_attempts` the call raises
        `UnprocessedItems` rather than looping: under sustained throttling the same keys can
        come back unprocessed forever, so an uncapped loop is a hang, not a retry.

        Order is not preserved and a key with no item is simply absent from the result, the
        same way `get` answers `None`. A key named more than once is sent once, since
        `BatchGetItem` rejects a request naming the same key twice, so its item comes back
        once.

        Raises:
            ValueError: When `max_attempts` is below one.
            UnprocessedItems: When keys were still unprocessed after the last attempt. Its
                `unprocessed` covers only the chunk that failed, since a read leaves nothing
                half-written and the caller retries the whole call.
        """
        if max_attempts < 1:
            msg = f"max_attempts must be at least 1, got {max_attempts}."
            raise ValueError(msg)
        if not keys:
            return []

        unique: dict[tuple[tuple[str, Any], ...], dict[str, Any]] = {}
        for key in keys:
            unique.setdefault(_key_identity(key), dict(key))

        client = _resource(self._region_name, self._endpoint_url).meta.client
        found: list[Item] = []
        for chunk in _chunks(list(unique.values()), BATCH_GET_LIMIT):
            request: dict[str, Any] = {self.table_name: {"Keys": chunk, "ConsistentRead": consistent}}
            if projection is not None:
                request[self.table_name]["ProjectionExpression"] = projection

            for attempt in range(max_attempts):
                response = client.batch_get_item(RequestItems=request)
                found.extend(dict(item) for item in response.get("Responses", {}).get(self.table_name, []))

                unprocessed: dict[str, Any] = dict(response.get("UnprocessedKeys", {}))
                pending = list(unprocessed.get(self.table_name, {}).get("Keys", []))
                if not pending:
                    break
                if attempt == max_attempts - 1:
                    raise UnprocessedItems(self.table_name, len(pending), max_attempts, pending)
                time.sleep(UNPROCESSED_RETRY_BASE_DELAY * (2**attempt))
                request = dict(unprocessed)
        return found

    def get_many(
        self,
        ids: Sequence[str],
        *,
        key_attribute: str = "id",
        consistent: bool = False,
        projection: str | None = None,
        max_attempts: int = UNPROCESSED_RETRY_ATTEMPTS,
    ) -> dict[str, Item]:
        """Fetch many items by a single-attribute key and return them keyed by that id.

        The read behind any "render these people" or "name these workspaces" screen, which
        a caller otherwise writes as a loop of `get` calls: one round trip per row, and a
        latency that grows with the list. `batch_get` already chunks at `BATCH_GET_LIMIT`
        and retries unprocessed keys, and this adds the two things a caller then has to do
        by hand every time: de-duplicating the ids, since `BatchGetItem` rejects a request
        naming the same key twice, and pairing each item back to the id that asked for it,
        since a batch response comes back in no particular order.

        A missing id is simply absent from the result, the way `get` answers `None`, so the
        caller decides whether a gap is an error. Blank ids are dropped rather than sent,
        since DynamoDB rejects an empty key attribute.

        Only for a table whose primary key is one attribute. A composite key has no single
        id to key the result by, so use `get_many_by_keys` there.

        Raises:
            UnprocessedItems: When keys were still unprocessed after the last attempt.
        """
        wanted = [value for value in dict.fromkeys(ids) if value]
        if not wanted:
            return {}
        items = self.batch_get(
            [{key_attribute: value} for value in wanted],
            consistent=consistent,
            projection=projection,
            max_attempts=max_attempts,
        )
        return {str(item[key_attribute]): item for item in items if key_attribute in item}

    def get_many_by_keys[K: tuple[str | int | Decimal | bytes, ...]](
        self,
        keys: Iterable[K],
        *,
        key_attributes: Sequence[str],
        consistent: bool = False,
        projection: str | None = None,
        max_attempts: int = UNPROCESSED_RETRY_ATTEMPTS,
    ) -> dict[K, Item]:
        """Fetch many items by a composite key and return them keyed by the key tuple asked for.

        `get_many` for a table whose primary key is a partition key and a sort key, such as
        a per-team row under a workspace: `keys` are tuples of key values, in the order
        `key_attributes` names the attributes, and each item comes back under the very
        tuple that asked for it. Tuples are de-duplicated, and a tuple with an empty string
        or bytes value is dropped rather than sent, since DynamoDB rejects an empty key value.
        Chunking at `BATCH_GET_LIMIT` and the retry of unprocessed keys are `batch_get`'s.

        Args:
            keys: The key tuples to fetch.
            key_attributes: The key attribute names, in the order each tuple holds the values.
            consistent: Use strongly consistent reads.
            projection: A `ProjectionExpression`. It must name every key attribute, since an
                item that comes back without them cannot be matched to its key and is left out.
            max_attempts: How many times unprocessed keys are sent, as for `batch_get`.

        Returns:
            Each found item under its key tuple, in the order the tuples were first given. A
            key with no item is absent, the way `get` answers `None`.

        Raises:
            ValueError: When `key_attributes` is empty or a tuple's length differs from it.
            UnprocessedItems: When keys were still unprocessed after the last attempt.
        """
        names = tuple(key_attributes)
        if not names:
            msg = "key_attributes must name at least one attribute."
            raise ValueError(msg)
        wanted: dict[K, None] = {}
        for key in keys:
            if len(key) != len(names):
                msg = f"Key {key!r} has {len(key)} values, but key_attributes names {len(names)}."
                raise ValueError(msg)
            if not any(_is_blank_key_value(value) for value in key):
                wanted.setdefault(key)
        if not wanted:
            return {}

        items = self.batch_get(
            [dict(zip(names, key, strict=True)) for key in wanted],
            consistent=consistent,
            projection=projection,
            max_attempts=max_attempts,
        )
        found: dict[tuple[str | int | Decimal | bytes, ...], Item] = {}
        for item in items:
            if all(name in item for name in names):
                found[tuple(item[name] for name in names)] = item
        return {key: found[key] for key in wanted if key in found}

    def put_action(self, item: Item, *, condition: Any | None = None) -> dict[str, Any]:
        """A `TransactWriteItems` Put action for `item`, for `transact_write`."""
        action: dict[str, Any] = {"TableName": self.table_name, "Item": encode_numbers(item)}
        if condition is not None:
            _apply_condition(action, condition)
        return {"Put": action}

    def delete_action(self, key: Key, *, condition: Any | None = None) -> dict[str, Any]:
        """A `TransactWriteItems` Delete action for `key`, for `transact_write`."""
        action: dict[str, Any] = {"TableName": self.table_name, "Key": dict(key)}
        if condition is not None:
            _apply_condition(action, condition)
        return {"Delete": action}

    def update_action(
        self,
        key: Key,
        *,
        update_expression: str,
        expression_values: Mapping[str, Any] | None = None,
        expression_names: Mapping[str, str] | None = None,
        condition: Any | None = None,
    ) -> dict[str, Any]:
        """A `TransactWriteItems` Update action for `key`, for `transact_write`."""
        action: dict[str, Any] = {
            "TableName": self.table_name,
            "Key": dict(key),
            "UpdateExpression": update_expression,
        }
        if expression_values:
            action["ExpressionAttributeValues"] = encode_numbers(dict(expression_values))
        if expression_names:
            action["ExpressionAttributeNames"] = dict(expression_names)
        if condition is not None:
            _apply_condition(action, condition)
        return {"Update": action}

    def update_attributes_action(
        self,
        key: Key,
        *,
        set_values: Mapping[str, Any] | None = None,
        remove_names: Sequence[str] | None = None,
        condition: Any | None = None,
    ) -> dict[str, Any]:
        """A `TransactWriteItems` Update that sets and removes attributes, for `transact_write`.

        The transaction form of `update_attributes`, with the same aliasing.

        Args:
            key: The item's full primary key.
            set_values: The attribute names and values to set.
            remove_names: The attribute names to remove.
            condition: An optional condition the transaction requires of the item. Pass an
                `Attr` condition: a string condition cannot add placeholders of its own.

        Returns:
            The Update action.

        Raises:
            ValueError: When there is nothing to set or remove, since a transaction cannot
                carry an empty update, or when one name is both set and removed.
        """
        expression = _set_remove_expression(set_values, remove_names)
        if expression is None:
            msg = "update_attributes_action needs at least one attribute to set or remove."
            raise ValueError(msg)
        update_expression, names, values = expression
        return self.update_action(
            key,
            update_expression=update_expression,
            expression_values=values,
            expression_names=names,
            condition=condition,
        )

    def condition_check(self, key: Key, *, condition: Any) -> dict[str, Any]:
        """A `TransactWriteItems` ConditionCheck on `key`, for `transact_write`.

        The action that asserts something about an item the transaction does not write,
        which is how a uniqueness reservation is held across a multi-item write.
        """
        action: dict[str, Any] = {"TableName": self.table_name, "Key": dict(key)}
        _apply_condition(action, condition)
        return {"ConditionCheck": action}

    def transact_write(
        self,
        actions: Sequence[Mapping[str, Any]],
        *,
        client_request_token: str | None = None,
    ) -> None:
        """Run `actions` as one transaction against this repository's client configuration.

        The same call as the module-level `transact_write`, reached from a repository so the
        region and endpoint match the table's. Actions may name other tables.
        """
        transact_write(
            actions,
            region_name=self._region_name,
            endpoint_url=self._endpoint_url,
            client_request_token=client_request_token,
        )


WRITE_METHODS: Final[tuple[str, ...]] = (
    "condition_check",
    "delete",
    "delete_action",
    "delete_many",
    "increment",
    "put",
    "put_action",
    "put_many",
    "remove_attributes",
    "set_attributes",
    "transact_write",
    "update",
    "update_action",
    "update_attributes",
    "update_attributes_action",
)


def _install_write_guards() -> None:
    """Wrap every name in `WRITE_METHODS` so a read-only repository refuses it.

    The guard lives on `Repository` itself rather than on a subclass, so a repository a
    product subclasses inherits it without having to be rebuilt read only, and the check
    is one attribute test on the normal path.
    """
    for method in WRITE_METHODS:
        original = getattr(Repository, method)
        setattr(Repository, method, _guarded(original, method))


def _guarded(original: Any, method: str) -> Any:
    """`original`, refusing to run when the repository was built read only."""

    @wraps(original)
    def guard(self: Repository, *args: Any, **kwargs: Any) -> Any:
        """Raise `ReadOnlyTable` on a read-only repository, else call through."""
        if self._read_only:
            raise ReadOnlyTable(self.table_name, method, self._read_only_hint)
        return original(self, *args, **kwargs)

    return guard


_install_write_guards()


class IdempotencyStore:
    """One-shot claims on a key, so a retried delivery does the work exactly once.

    `claim` is a conditional put on the key's absence: the first caller wins and every later
    one is told it lost, which is the whole decision a handler needs when SQS, EventBridge or
    a payment webhook delivers the same message twice. The claim carries a TTL, so the table
    forgets a key once replays are no longer plausible rather than growing forever.

    The window is the honest limit. A TTL is reclaimed on DynamoDB's own schedule, so a
    delivery arriving after expiry is processed again; size `ttl_seconds` past the longest
    retry the producer will make. A winner that then crashes has still claimed the key, so
    this makes a duplicate a no-op, not a job a second worker picks up.
    """

    def __init__(
        self,
        repository: Repository,
        *,
        key_attribute: str = "pk",
        ttl_attribute: str = "expires_at",
        claimed_at_attribute: str = "claimed_at",
    ) -> None:
        """Wrap one repository, naming the key, TTL and timestamp attributes it writes."""
        self.repository = repository
        self.key_attribute = key_attribute
        self.ttl_attribute = ttl_attribute
        self.claimed_at_attribute = claimed_at_attribute

    def claim(self, key: str, ttl_seconds: float) -> bool:
        """Claim `key` for this caller, answering whether it won.

        True means nobody had claimed it and the caller owns the work. False means a live
        claim already exists and this delivery is a duplicate to drop. A claim whose TTL has
        passed may still be present, since DynamoDB deletes on its own schedule, and it holds
        the key until it goes: expiry is the reclaim, never a guarantee of promptness.

        Raises:
            ValueError: When `ttl_seconds` is not positive, which would claim nothing.
        """
        if ttl_seconds <= 0:
            msg = f"claim needs a positive ttl_seconds, got {ttl_seconds}."
            raise ValueError(msg)

        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        item: Item = {
            self.key_attribute: key,
            self.ttl_attribute: ttl_in(ttl_seconds),
            self.claimed_at_attribute: now_iso(),
        }
        try:
            self.repository.put(item, condition=Attr(self.key_attribute).not_exists())
        except ConditionFailed:
            return False
        return True

    def release(self, key: str) -> None:
        """Drop a claim, letting the next delivery of `key` win.

        For a handler that failed after claiming and wants the retry to do the work rather
        than wait out the TTL. Releasing a key nobody claimed is not an error.
        """
        self.repository.delete({self.key_attribute: key})
