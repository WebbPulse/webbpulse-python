"""First page first: one page by default, and a named, explicit walk to fetch every page.

A list read answers one page and the cursor for the next, so a caller draws what it has as
soon as it arrives. Fetching every page before doing anything is the exception, and
`iter_all` is the one way to do it. Its `reason` is a `FullFetchReason`, so a full fetch
without one fails the type check, an unknown one raises, and every full fetch in a codebase
is found by searching for `iter_all(`. `aiter_all` is the same walk over an async source,
with the same reason check, so an async full fetch is found by searching for `aiter_all(`.

`PageResult` is the typed page: its items and the cursor for the next page. A page source
is any callable that takes the cursor to resume from, `None` for the first page, and
answers a `PageResult`. `webbpulse.dynamodb` builds one from a table or a repository; an
HTTP or AWS client wraps its own call in a few lines. An async page source is the same
callable returning an awaitable `PageResult`; the package has no async DynamoDB layer, so a
product wraps its own async reader.

The module imports only the standard library, so it is safe on any import path.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import Final, Literal, get_args

__all__ = [
    "FULL_FETCH_REASONS",
    "AsyncPageSource",
    "FullFetchReason",
    "PageResult",
    "PageSource",
    "aiter_all",
    "iter_all",
]

type FullFetchReason = Literal[
    "export",
    "bulk-edit",
    "client-side-aggregate",
    "lookup-without-index",
    "completeness-check",
    "operator-listing",
    "cleanup-sweep",
]
"""Why a caller needs every page before it can act, rather than the first one.

- `export`: the whole result set leaves the system, as a download or a backup.
- `bulk-edit`: every matching item is about to be changed.
- `client-side-aggregate`: a count, sum or grouping is computed over every item.
- `lookup-without-index`: an item is found by a field no key or index serves.
- `completeness-check`: a partial list would make a check or assertion wrong, such as an
  e2e suite comparing every route or a reconciliation that must see everything.
- `operator-listing`: a CLI or admin tool shows an operator the complete list.
- `cleanup-sweep`: every matching item is removed or expired.

A new reason is a change to this union, reviewed like any other API change.
"""

FULL_FETCH_REASONS: Final[frozenset[str]] = frozenset(get_args(FullFetchReason.__value__))
"""Every `FullFetchReason`, for a caller that checks one at runtime."""


@dataclass(frozen=True, slots=True)
class PageResult[ItemT, CursorT]:
    """One page of items and the cursor that continues after it.

    `next_cursor` is `None` exactly when there is no next page. A page can hold no items
    and still carry a cursor, which is normal after a filter, so only the cursor says
    whether the list is exhausted.

    Attributes:
        items: The page's items, in the order the source returned them.
        next_cursor: The cursor for the next page, or `None` at the end.
    """

    items: Sequence[ItemT]
    next_cursor: CursorT | None

    @property
    def has_more(self) -> bool:
        """Whether another page exists, which is exactly whether a cursor was returned."""
        return self.next_cursor is not None


type PageSource[ItemT, CursorT] = Callable[[CursorT | None], PageResult[ItemT, CursorT]]
"""Reads one page: given the cursor to resume from, or `None` for the first page."""

type AsyncPageSource[ItemT, CursorT] = Callable[[CursorT | None], Awaitable[PageResult[ItemT, CursorT]]]
"""Reads one page asynchronously: given the cursor to resume from, or `None` for the first."""


def _check_walk(walk: str, reason: str, max_items: int | None) -> None:
    """Refuse a full-fetch walk whose reason is unknown or whose cap is negative.

    Args:
        walk: The walk's name, for the error message.
        reason: The reason the caller named.
        max_items: The caller's cap, or `None` for no bound.

    Raises:
        ValueError: When `reason` is not a `FullFetchReason`, or `max_items` is negative.
    """
    if reason not in FULL_FETCH_REASONS:
        msg = f"{walk} needs a reason from FullFetchReason, got {reason!r}."
        raise ValueError(msg)
    if max_items is not None and max_items < 0:
        msg = f"max_items cannot be negative, got {max_items}."
        raise ValueError(msg)


def iter_all[ItemT, CursorT](
    source: PageSource[ItemT, CursorT],
    *,
    reason: FullFetchReason,
    max_items: int | None = None,
    start: CursorT | None = None,
) -> Iterator[ItemT]:
    """Yield every item `source` returns, following each page's cursor to the end.

    The package's full-fetch walk, with `aiter_all` its async twin. Reach for it only when the caller cannot act
    until it has every page, and name why in `reason`. Pages are read one after another,
    lazily, so a caller that stops iterating reads no further page.

    The walk ends at a page without a cursor, or at a page whose cursor is the one it was
    asked for, since following that cursor would read the same page forever.

    Args:
        source: Reads one page from a cursor, or the first page from `None`.
        reason: Why every page is needed, one of `FullFetchReason`.
        max_items: Stop once this many items have been yielded, without reading another
            page, or `None` for no bound.
        start: The cursor to resume from, or `None` to start at the first page.

    Yields:
        Each item, page by page, in the order the source returned them.

    Raises:
        ValueError: When `reason` is not a `FullFetchReason`, or `max_items` is negative.
            Both are raised on the first iteration, before any page is read.
    """
    _check_walk("iter_all", reason, max_items)
    if max_items == 0:
        return
    yielded = 0
    cursor = start
    while True:
        page = source(cursor)
        for item in page.items:
            yield item
            yielded += 1
            if max_items is not None and yielded >= max_items:
                return
        if page.next_cursor is None or page.next_cursor == cursor:
            return
        cursor = page.next_cursor


async def aiter_all[ItemT, CursorT](
    source: AsyncPageSource[ItemT, CursorT],
    *,
    reason: FullFetchReason,
    max_items: int | None = None,
    start: CursorT | None = None,
) -> AsyncIterator[ItemT]:
    """Yield every item an async `source` returns, following each page's cursor to the end.

    The async twin of `iter_all`, with the same rules: name why every page is needed in
    `reason`, and pages are awaited one after another, lazily, so a caller that stops
    iterating reads no further page. An empty page that still carries a cursor does not end
    the walk; a page without a cursor, or whose cursor is the one it was asked for, does.

    Args:
        source: Reads one page from a cursor, or the first page from `None`, and answers an
            awaitable `PageResult`.
        reason: Why every page is needed, one of `FullFetchReason`.
        max_items: Stop once this many items have been yielded, without reading another
            page, or `None` for no bound.
        start: The cursor to resume from, or `None` to start at the first page.

    Yields:
        Each item, page by page, in the order the source returned them.

    Raises:
        ValueError: When `reason` is not a `FullFetchReason`, or `max_items` is negative.
            Both are raised on the first iteration, before any page is read.
    """
    _check_walk("aiter_all", reason, max_items)
    if max_items == 0:
        return
    yielded = 0
    cursor = start
    while True:
        page = await source(cursor)
        for item in page.items:
            yield item
            yielded += 1
            if max_items is not None and yielded >= max_items:
                return
        if page.next_cursor is None or page.next_cursor == cursor:
            return
        cursor = page.next_cursor
