"""Real list totals: how many items a paged list holds, exact or a lower bound, never by a Scan.

A paged list response is a `PagedResponse[T]`, whose JSON is exactly
`{items, next_cursor, total, total_is_lower_bound}`:

| State | `total` | `total_is_lower_bound` | A UI shows |
| --- | --- | --- | --- |
| Exact total known | N | false | N |
| Partial count | N | true | N+ |
| Nothing known | null | false | the loaded count, with "+" while more pages exist |

The total is computed on the first page only, the request with no cursor. Every later page
answers `total=None` and `total_is_lower_bound=False`, and the client keeps the first page's
total. `PagedResponse.from_result` enforces that, and `?include_total=false` skips the count
on the first page too, for an endpoint where counting costs an extra read.

A total comes from one of three places, cheapest first:

- A maintained counter row that `CounterTable` changes with `ADD` inside the same
  `TransactWriteItems` as the item's put or delete, and reads with one `GetItem`, or many
  rows with one `BatchGetItem`. The caller chooses the table, the key and the number
  attributes, so one row can hold a total and per-status counts. A missing row means
  unknown, never zero.
- A bounded `Select=COUNT` query on the list's own key condition, `count_within_budget` over
  `webbpulse.dynamodb.Repository.count_pages`. It reads at most a page budget and answers a
  lower bound when the budget runs out.
- What the caller has loaded, `ListTotal.from_loaded`.

`CounterTable.backfill` rewrites rows from a recount, such as `recount` over
`webbpulse.pagination.iter_all`, under a version check, for a migration or a scheduled job,
never on the request path. Nothing in this
module calls Scan.

The module imports only the standard library, pydantic and `webbpulse.pagination` at import
time, so it is safe on any import path; the DynamoDB pieces need the `dynamodb` extra only
when they run.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Final, NotRequired, Self, TypedDict, overload

from pydantic import BaseModel, Field, model_validator

from webbpulse.pagination import FullFetchReason, PageResult, PageSource, iter_all

if TYPE_CHECKING:  # pragma: no cover
    from boto3.dynamodb.conditions import ConditionBase

    from webbpulse.dynamodb import Repository

__all__ = [
    "BACKFILL_ATTEMPTS",
    "DEFAULT_COUNT_PAGE_BUDGET",
    "ApplyResult",
    "BackfillRow",
    "ClaimPut",
    "ClaimPutAction",
    "CounterChange",
    "CounterKey",
    "CounterRow",
    "CounterTable",
    "CounterUpdate",
    "CounterUpdateAction",
    "DedupClaim",
    "ListTotal",
    "PagedResponse",
    "count_within_budget",
    "include_total_query",
    "recount",
]

DEFAULT_COUNT_PAGE_BUDGET: Final = 3
"""How many `Select=COUNT` pages `count_within_budget` reads unless told otherwise.

Each page reads up to 1 MB of items, so three pages bound a fallback count to a few read
units per request while still counting most partitions exactly.
"""


BACKFILL_ATTEMPTS: Final = 3
"""How many times `CounterTable.backfill` tries a row before raising its conflict."""

_CONDITION_FAILED: Final = "ConditionalCheckFailed"


@dataclass(frozen=True, slots=True)
class ListTotal:
    """How many items a list holds: an exact count, or a lower bound on it.

    Attributes:
        count: The number of items, never negative.
        is_lower_bound: Whether the list may hold more than `count`.
    """

    count: int
    is_lower_bound: bool = False

    def __post_init__(self) -> None:
        """Refuse a negative count, which no list can hold.

        Raises:
            ValueError: When `count` is negative.
        """
        if self.count < 0:
            msg = f"A list total cannot be negative, got {self.count}."
            raise ValueError(msg)

    @classmethod
    def exact(cls, count: int) -> Self:
        """An exact total of `count`.

        Args:
            count: The number of items.

        Returns:
            The total, not a lower bound.
        """
        return cls(count=count, is_lower_bound=False)

    @classmethod
    def at_least(cls, count: int) -> Self:
        """A lower bound of `count`: the list holds `count` items or more.

        Args:
            count: The number of items known to exist.

        Returns:
            The total, as a lower bound.
        """
        return cls(count=count, is_lower_bound=True)

    @classmethod
    def from_loaded(cls, loaded: int, *, has_more: bool) -> Self:
        """The total that the loaded items alone prove.

        When no further page exists, the loaded items are the whole list and the count is
        exact. Otherwise it is a lower bound, since a cursor promises nothing about how many
        items follow it, not even one.

        Args:
            loaded: How many items have been loaded, from the start of the list.
            has_more: Whether the last loaded page carried a cursor.

        Returns:
            `loaded`, exact when the list is exhausted and a lower bound otherwise.
        """
        return cls(count=loaded, is_lower_bound=has_more)


class PagedResponse[ItemT](BaseModel):
    """One page of a list as a response body, with the list's total on the first page.

    The JSON is exactly `items`, `next_cursor`, `total` and `total_is_lower_bound`.

    The total is computed on the first page only, the request that sent no cursor. Every
    later page answers `total=None` and `total_is_lower_bound=False`, with no repeat, and the
    client keeps the first page's total. `total=None` with `total_is_lower_bound=False` also
    means the first page did not count; a lower bound with no total is refused.

    `next_cursor` is `None` exactly when the list is exhausted, and `has_more` is derived from
    it. Build a page with `from_result`, which applies the first-page rule.
    """

    items: list[ItemT]
    next_cursor: str | None = None
    total: int | None = Field(default=None, ge=0)
    total_is_lower_bound: bool = False

    @model_validator(mode="after")
    def _lower_bound_needs_a_total(self) -> Self:
        """Refuse a lower bound with no total, a state the wire shape does not have.

        Returns:
            The model, unchanged.

        Raises:
            ValueError: When `total_is_lower_bound` is true and `total` is `None`.
        """
        if self.total is None and self.total_is_lower_bound:
            msg = "total_is_lower_bound needs a total; an unknown total is total=None with total_is_lower_bound=False."
            raise ValueError(msg)
        return self

    @property
    def has_more(self) -> bool:
        """Whether another page exists, which is exactly whether a cursor was issued."""
        return self.next_cursor is not None

    @overload
    @classmethod
    def from_result(
        cls,
        result: PageResult[ItemT, str],
        *,
        request_cursor: str | None,
        total: Callable[[], ListTotal | None] | None = None,
        include_total: bool = True,
    ) -> Self: ...

    @overload
    @classmethod
    def from_result[CursorT](
        cls,
        result: PageResult[ItemT, CursorT],
        *,
        request_cursor: str | None,
        encode_cursor: Callable[[CursorT], str],
        total: Callable[[], ListTotal | None] | None = None,
        include_total: bool = True,
    ) -> Self: ...

    @classmethod
    def from_result(
        cls,
        result: PageResult[ItemT, Any],
        *,
        request_cursor: str | None,
        encode_cursor: Callable[[Any], str] | None = None,
        total: Callable[[], ListTotal | None] | None = None,
        include_total: bool = True,
    ) -> Self:
        """Build a response from a `webbpulse.pagination.PageResult` and, on the first page, its total.

        `total` is called only on the first page, when `request_cursor` is `None`, and only
        when `include_total` is true, so a later page or a caller that declined the total
        pays for no count. Pass `CounterTable.read_total` bound to its arguments, a
        `count_within_budget` call, or `ListTotal.from_loaded`.

        Args:
            result: The page's items and the source's cursor for the next page.
            request_cursor: The cursor the request sent, `None` for the first page.
            encode_cursor: Turns the source's cursor into the opaque wire string, such as
                `webbpulse.http.encode_cursor` with its key. Needed unless the source's
                cursor is already a string.
            total: Computes the list's total, or answers `None` when it is not known.
            include_total: Whether the request asked for the total, `?include_total`.

        Returns:
            The page, with a total on the first page when one was asked for and known, and
            `total=None` with `total_is_lower_bound=False` on every other page.

        Raises:
            TypeError: When the source's cursor is not a string and no `encode_cursor` was
                given.
        """
        next_cursor: str | None = None
        if result.next_cursor is not None:
            if encode_cursor is not None:
                next_cursor = encode_cursor(result.next_cursor)
            elif isinstance(result.next_cursor, str):
                next_cursor = result.next_cursor
            else:
                msg = f"from_result needs encode_cursor for a {type(result.next_cursor).__name__} cursor."
                raise TypeError(msg)
        known = total() if total is not None and include_total and request_cursor is None else None
        return cls(
            items=list(result.items),
            next_cursor=next_cursor,
            total=known.count if known is not None else None,
            total_is_lower_bound=known.is_lower_bound if known is not None else False,
        )


def include_total_query(include_total: bool = True) -> bool:
    """A FastAPI dependency reading the `?include_total=` query parameter.

    Use it as `include_total: Annotated[bool, Depends(include_total_query)]` on a list route
    whose count costs an extra read, and pass the value to `PagedResponse.from_result`.
    FastAPI reads the parameter name as the query name and parses `true`, `false`, `1`, `0`,
    `yes` and `no`. It defaults to true, so a client that never sends it still gets a total.

    Args:
        include_total: The parsed query parameter.

    Returns:
        Whether the request asked for the total.
    """
    return include_total


def count_within_budget[CursorT](
    source: PageSource[int, CursorT],
    *,
    max_pages: int = DEFAULT_COUNT_PAGE_BUDGET,
) -> ListTotal:
    """Sum a source of per-page counts, reading at most `max_pages` pages.

    `source` is `webbpulse.dynamodb.Repository.count_pages` on the list's own key condition,
    so the count is of exactly the items the list query returns. A walk that reaches a page
    without a cursor is exact; one that spends its budget first answers the partial sum as a
    lower bound. It is the bounded fallback for the request path, not a full fetch, so it
    does not go through `iter_all`.

    Args:
        source: Reads one page and answers its count as the page's items.
        max_pages: The most pages to read, at least one.

    Returns:
        The count, exact when the source was exhausted within the budget and a lower bound
        otherwise.

    Raises:
        ValueError: When `max_pages` is below one.
    """
    if max_pages < 1:
        msg = f"max_pages must be at least 1, got {max_pages}."
        raise ValueError(msg)
    counted = 0
    cursor: CursorT | None = None
    for _ in range(max_pages):
        page = source(cursor)
        counted += sum(page.items)
        if page.next_cursor is None or page.next_cursor == cursor:
            return ListTotal.exact(counted)
        cursor = page.next_cursor
    return ListTotal.at_least(counted)


def recount[ItemT, CursorT](source: PageSource[ItemT, CursorT], *, reason: FullFetchReason) -> int:
    """Count every item `source` returns, for a backfill's `compute`, never the request path.

    Args:
        source: Reads the collection one page at a time, such as `query_pages` on the list's
            own key condition.
        reason: Why every page is read, one of `FullFetchReason`; `"completeness-check"`
            fits a reconciliation.

    Returns:
        How many items the collection holds.

    Raises:
        ValueError: When `reason` is not a `FullFetchReason`, before any page is read.
    """
    return sum(1 for _ in iter_all(source, reason=reason))


type CounterKey = Mapping[str, str]
"""A counter row's full primary key, attribute names and values both chosen by the caller."""


class CounterUpdate(TypedDict):
    """The `Update` arguments of a counter change in `TransactWriteItems`."""

    TableName: str
    Key: dict[str, str]
    UpdateExpression: str
    ConditionExpression: NotRequired[str]
    ExpressionAttributeNames: dict[str, str]
    ExpressionAttributeValues: dict[str, int | str]


class CounterUpdateAction(TypedDict):
    """One `TransactWriteItems` action that applies a `CounterChange`."""

    Update: CounterUpdate


class ClaimPut(TypedDict):
    """The `Put` arguments of a de-duplication claim in `TransactWriteItems`."""

    TableName: str
    Item: dict[str, str | int]
    ConditionExpression: str
    ExpressionAttributeNames: dict[str, str]


class ClaimPutAction(TypedDict):
    """One `TransactWriteItems` action that writes a `DedupClaim`."""

    Put: ClaimPut


@dataclass(frozen=True, slots=True)
class CounterChange:
    """Numbers to add to one counter row, alongside an item's write.

    Attributes:
        key: The counter row's full primary key.
        deltas: Each number attribute mapped to what to add to it, negative to take away,
            such as `{"total": 1, "status#todo": 1}`. None may be zero.
    """

    key: CounterKey
    deltas: Mapping[str, int]


@dataclass(frozen=True, slots=True)
class DedupClaim:
    """A claim that makes a transaction apply at most once, such as per stream event.

    Written with `attribute_not_exists` in the same transaction as the change it guards, so
    a second delivery of the same event fails the claim and changes nothing.

    Attributes:
        table_name: The physical table the claim is written to.
        key: The claim's full primary key, unique per event.
        attributes: Extra attributes to write with it, such as a TTL.
    """

    table_name: str
    key: CounterKey
    attributes: Mapping[str, str | int] = field(default_factory=dict[str, str | int])

    def action(self) -> ClaimPutAction:
        """The `TransactWriteItems` Put action for this claim.

        Returns:
            A Put that fails when the claim already exists.

        Raises:
            ValueError: When the key is empty.
        """
        first = _first_key_attribute(self.key)
        return {
            "Put": {
                "TableName": self.table_name,
                "Item": {**self.attributes, **self.key},
                "ConditionExpression": "attribute_not_exists(#claim)",
                "ExpressionAttributeNames": {"#claim": first},
            }
        }


@dataclass(frozen=True, slots=True)
class CounterRow:
    """One counter row as read back.

    Attributes:
        key: The row's full primary key.
        values: Every number attribute on the row except the version, such as `total`.
        version: How many changes have been applied, `0` for a row that never carried one.
        changed_at: When the row last changed, as an ISO 8601 string, if it says.
    """

    key: dict[str, str]
    values: dict[str, int]
    version: int
    changed_at: str | None

    def value(self, attribute: str) -> int:
        """One number attribute, `0` when the row has never counted anything under it.

        Args:
            attribute: The attribute's name.

        Returns:
            Its value, or `0` when absent, since every change adds to a row that exists.
        """
        return self.values.get(attribute, 0)


@dataclass(frozen=True, slots=True)
class ApplyResult:
    """What `CounterTable.apply` did.

    Attributes:
        duplicate: Whether the de-duplication claim already existed, so nothing was written.
        skipped: The counter changes left out because their row does not exist yet; the
            item's write went ahead without them and those totals stay unknown.
    """

    duplicate: bool
    skipped: tuple[CounterChange, ...] = ()


@dataclass(frozen=True, slots=True)
class BackfillRow:
    """One counter row for `CounterTable.backfill` to rewrite.

    Attributes:
        key: The counter row's full primary key.
        compute: Recounts the row's number attributes from the source of truth, called
            once per attempt, typically with `recount`.
    """

    key: CounterKey
    compute: Callable[[], Mapping[str, int]]


class CounterTable:
    """Maintained counts on a table of counter rows, whose keys and attributes the caller chooses.

    A counter row is any item: its key is whatever the caller passes, such as
    `{"workspace_id": w, "counter_key": f"count#{team}#team"}`, and it carries any number
    attributes, such as `total`, `triage` and `status#<id>`, plus `version` and `changed_at`.

    A missing row means unknown, never zero. `apply` changes only rows that exist, so a
    collection that was never backfilled stays unknown instead of counting from zero, and
    `read_total` then answers the caller's fallback. `backfill` creates and repairs rows
    under a version check.

    ```python
    counters = CounterTable(repositories().counters)
    counters.apply(
        [issues.put_action(item, condition=Attr("pk").not_exists())],
        [CounterChange({"workspace_id": w, "counter_key": key}, {"total": 1, "status#todo": 1})],
        dedup=DedupClaim(table, {"pk": f"event#{event_id}"}),
    )
    ```
    """

    def __init__(
        self,
        repository: Repository,
        *,
        version_attribute: str = "version",
        changed_at_attribute: str = "changed_at",
    ) -> None:
        """Bind the counters to the table `repository` writes.

        Args:
            repository: The repository over the table holding the counter rows.
            version_attribute: The attribute every applied change adds one to.
            changed_at_attribute: The attribute every applied change sets to now.
        """
        self._repository = repository
        self._version = version_attribute
        self._changed_at = changed_at_attribute

    def change_action(self, change: CounterChange, *, require_existing: bool = True) -> CounterUpdateAction:
        """The `TransactWriteItems` action that applies `change`, for a caller's own transaction.

        It `ADD`s each delta, adds one to the version and sets `changed_at`. With
        `require_existing` the update is conditioned on the row existing, so a missing row
        fails the transaction rather than appearing with partial counts. DynamoDB refuses a
        transaction naming one item twice, so the condition sits on the update itself rather
        than in a separate ConditionCheck.

        Args:
            change: The row and what to add to it.
            require_existing: Whether a missing row fails the transaction.

        Returns:
            The Update action.

        Raises:
            ValueError: When the key is empty, there are no deltas, a delta is zero, or a
                delta names a key attribute, the version or `changed_at`.
        """
        key = dict(change.key)
        first = _first_key_attribute(key)
        if not change.deltas:
            msg = "A counter change needs at least one attribute to add to."
            raise ValueError(msg)
        reserved = {*key, self._version, self._changed_at}
        names: dict[str, str] = {"#version": self._version, "#changed_at": self._changed_at}
        values: dict[str, int | str] = {":one": 1, ":now": _now_iso()}
        adds: list[str] = []
        for index, (attribute, delta) in enumerate(change.deltas.items()):
            if attribute in reserved:
                msg = f"A counter change cannot add to {attribute!r}, a key or bookkeeping attribute."
                raise ValueError(msg)
            if delta == 0:
                msg = f"A counter change cannot add zero to {attribute!r}."
                raise ValueError(msg)
            names[f"#d{index}"] = attribute
            values[f":d{index}"] = delta
            adds.append(f"#d{index} :d{index}")
        update: CounterUpdate = {
            "TableName": self._repository.table_name,
            "Key": key,
            "UpdateExpression": f"ADD {', '.join(adds)}, #version :one SET #changed_at = :now",
            "ExpressionAttributeNames": names,
            "ExpressionAttributeValues": values,
        }
        if require_existing:
            names["#exists"] = first
            update["ConditionExpression"] = "attribute_exists(#exists)"
        return {"Update": update}

    def apply(
        self,
        item_actions: Sequence[Mapping[str, object]],
        changes: Sequence[CounterChange],
        *,
        dedup: DedupClaim | None = None,
    ) -> ApplyResult:
        """Write the item and change its counters in one transaction.

        The transaction holds the claim first when there is one, then `item_actions`, then
        one action per change, each conditioned on its row existing. When it is cancelled:

        - a failed claim means this event was applied before, so nothing is written and the
          result says `duplicate`;
        - a counter row that does not exist is left out and the transaction is sent again,
          so the item is still written and that total stays unknown;
        - anything else, such as the item's own condition failing, raises.

        Contention is raised too; wrap the call in `webbpulse.dynamodb.retry_transaction`.

        Args:
            item_actions: The item's own transaction actions, such as `put_action`.
            changes: The counter changes the write implies.
            dedup: A claim that makes the transaction apply at most once.

        Returns:
            Whether it was a duplicate, and which changes were left out.

        Raises:
            TransactionCanceled: When the transaction failed for any other reason.
        """
        from webbpulse.dynamodb import TransactionCanceled  # noqa: PLC0415

        pending = list(changes)
        skipped: list[CounterChange] = []
        lead: list[Mapping[str, object]] = [dedup.action()] if dedup is not None else []
        while True:
            actions = [*lead, *item_actions, *(self.change_action(change) for change in pending)]
            try:
                self._repository.transact_write(actions)
            except TransactionCanceled as exc:
                failed = {index for index, reason in enumerate(exc.reasons) if reason.get("Code") == _CONDITION_FAILED}
                if dedup is not None and 0 in failed:
                    return ApplyResult(duplicate=True)
                offset = len(lead) + len(item_actions)
                if not failed or min(failed) < offset:
                    raise
                skipped.extend(change for index, change in enumerate(pending) if index + offset in failed)
                pending = [change for index, change in enumerate(pending) if index + offset not in failed]
                continue
            return ApplyResult(duplicate=False, skipped=tuple(skipped))

    def read(self, key: CounterKey, *, consistent: bool = False) -> CounterRow | None:
        """One counter row, with one `GetItem`.

        Args:
            key: The row's full primary key.
            consistent: Read strongly consistently.

        Returns:
            The row, or `None` when it does not exist.
        """
        item = self._repository.get(key, consistent=consistent)
        return self._row(key, item) if item is not None else None

    def read_many(self, keys: Sequence[CounterKey], *, consistent: bool = False) -> list[CounterRow | None]:
        """Several counter rows with `BatchGetItem`, in the order of `keys`.

        Args:
            keys: The rows' full primary keys.
            consistent: Read strongly consistently.

        Returns:
            One entry per key, `None` where the row does not exist.
        """
        items = self._repository.batch_get(keys, consistent=consistent)
        by_key: dict[tuple[tuple[str, str], ...], Mapping[str, object]] = {}
        for item in items:
            for key in keys:
                if all(item.get(name) == value for name, value in key.items()):
                    by_key[_identity(key)] = item
        return [self._row(key, by_key[_identity(key)]) if _identity(key) in by_key else None for key in keys]

    def read_total(
        self,
        key: CounterKey,
        *,
        attribute: str = "total",
        fallback: Callable[[], ListTotal | None] | None = None,
        consistent: bool = False,
    ) -> ListTotal | None:
        """One total from its counter row, with one `GetItem`, never a query of the collection.

        A missing row is unknown, not zero, and so is a value that has drifted below zero:
        `fallback` answers instead, typically `count_within_budget` over the list's
        `count_pages` or `ListTotal.from_loaded`.

        Args:
            key: The counter row's full primary key.
            attribute: The number attribute holding the total.
            fallback: Answers the total when the row cannot, or `None` to answer `None`.
            consistent: Read strongly consistently.

        Returns:
            The exact total from the row, otherwise what `fallback` answers, otherwise `None`.
        """
        row = self.read(key, consistent=consistent)
        if row is not None and row.value(attribute) >= 0:
            return ListTotal.exact(row.value(attribute))
        return fallback() if fallback is not None else None

    def backfill(self, rows: Sequence[BackfillRow], *, max_attempts: int = BACKFILL_ATTEMPTS) -> list[CounterRow]:
        """Rewrite each row from a recount, in the order given, under a version check.

        For a migration or a scheduled reconcile, never the request path. Each row is read,
        recounted with its `compute`, and written whole with the version one higher, on the
        condition that the version is still the one read, or that the row still does not
        exist. A change applied in between fails the condition and the row is read and
        recounted again, up to `max_attempts`. Rows are written in order, so a marker row a
        reader relies on goes last.

        Args:
            rows: The rows to rewrite, in the order to write them.
            max_attempts: How many times to try each row, at least one.

        Returns:
            The rows as written.

        Raises:
            ValueError: When `max_attempts` is below one.
            ConditionFailed: When a row still conflicted on its last attempt.
        """
        if max_attempts < 1:
            msg = f"max_attempts must be at least 1, got {max_attempts}."
            raise ValueError(msg)
        return [self._backfill_row(row, max_attempts) for row in rows]

    def _backfill_row(self, row: BackfillRow, max_attempts: int) -> CounterRow:
        """Write one backfill row, retrying on a version conflict."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        from webbpulse.dynamodb import ConditionFailed  # noqa: PLC0415

        key = dict(row.key)
        first = _first_key_attribute(key)
        for attempt in range(max_attempts):
            current = self._repository.get(key, consistent=True)
            condition: ConditionBase
            if current is None:
                condition = Attr(first).not_exists()
                version = 0
            elif self._version in current:
                version = _as_int(current[self._version])
                condition = Attr(self._version).eq(version)
            else:
                version = 0
                condition = Attr(first).exists() & Attr(self._version).not_exists()
            values = dict(row.compute())
            item: dict[str, object] = {**values, **key, self._version: version + 1, self._changed_at: _now_iso()}
            try:
                self._repository.put(item, condition=condition)
            except ConditionFailed:
                if attempt == max_attempts - 1:
                    raise
                continue
            return self._row(key, item)
        msg = "backfill made no attempt."
        raise AssertionError(msg)

    def _row(self, key: CounterKey, item: Mapping[str, object]) -> CounterRow:
        """Read a stored item into a `CounterRow`."""
        skip = {*key, self._version, self._changed_at}
        values = {
            name: _as_int(value)
            for name, value in item.items()
            if name not in skip and isinstance(value, int | Decimal) and not isinstance(value, bool)
        }
        version = item.get(self._version)
        changed_at = item.get(self._changed_at)
        return CounterRow(
            key=dict(key),
            values=values,
            version=_as_int(version) if isinstance(version, int | Decimal) else 0,
            changed_at=changed_at if isinstance(changed_at, str) else None,
        )


def _first_key_attribute(key: Mapping[str, str]) -> str:
    """The first attribute of a full primary key, used for existence conditions.

    Raises:
        ValueError: When the key is empty.
    """
    for name in key:
        return name
    msg = "A counter key needs at least one attribute."
    raise ValueError(msg)


def _identity(key: CounterKey) -> tuple[tuple[str, str], ...]:
    """A hashable form of a key, independent of attribute order."""
    return tuple(sorted(key.items()))


def _as_int(value: object) -> int:
    """A stored DynamoDB number as an `int`.

    Raises:
        TypeError: When the value is not a number.
    """
    if isinstance(value, int | Decimal) and not isinstance(value, bool):
        return int(value)
    msg = f"Expected a number, got {type(value).__name__}."
    raise TypeError(msg)


def _now_iso() -> str:
    """The current UTC time as an ISO 8601 string, as `webbpulse.dynamodb.now_iso` writes it."""
    from webbpulse.dynamodb import now_iso  # noqa: PLC0415

    return now_iso()
