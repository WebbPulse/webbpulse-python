"""Tests for `webbpulse.pagination.aiter_all`: the async full-fetch walk, only with a reason.

The source is a scripted list of pages behind a coroutine that records every cursor it is
asked for, so each test can say exactly how many pages a call read.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest

from webbpulse.pagination import AsyncPageSource, PageResult, aiter_all


class AsyncScriptedSource:
    """An async page source over fixed pages, keyed by string cursors, that records reads."""

    def __init__(self, pages: dict[str | None, PageResult[int, str]]) -> None:
        """Hold the page each cursor answers.

        Args:
            pages: The page for each cursor, `None` being the first page.
        """
        self.pages = pages
        self.reads: list[str | None] = []

    async def __call__(self, cursor: str | None) -> PageResult[int, str]:
        """Record the cursor and answer its page.

        Args:
            cursor: The cursor to resume from, or `None` for the first page.

        Returns:
            The scripted page.
        """
        self.reads.append(cursor)
        await asyncio.sleep(0)
        return self.pages[cursor]


def three_pages() -> AsyncScriptedSource:
    """A source of three pages, the middle one empty as a filtered page can be.

    Returns:
        The scripted source.
    """
    return AsyncScriptedSource(
        {
            None: PageResult(items=[1, 2], next_cursor="a"),
            "a": PageResult(items=[], next_cursor="b"),
            "b": PageResult(items=[3], next_cursor=None),
        }
    )


async def _collect(walk: AsyncIterator[int]) -> list[int]:
    """Drain an async walk into a list.

    Args:
        walk: The walk to drain.

    Returns:
        Every item the walk yielded, in order.
    """
    return [item async for item in walk]


def drain(walk: AsyncIterator[int]) -> list[int]:
    """Run an async walk to the end on a fresh event loop.

    Args:
        walk: The walk to drain.

    Returns:
        Every item the walk yielded, in order.
    """
    return asyncio.run(_collect(walk))


def test_a_scripted_source_is_an_async_page_source() -> None:
    """An async callable answering a `PageResult` fits `AsyncPageSource`."""
    source: AsyncPageSource[int, str] = three_pages()
    assert drain(aiter_all(source, reason="export")) == [1, 2, 3]


def test_aiter_all_walks_every_page_including_an_empty_one() -> None:
    """An empty page that still carries a cursor does not end the walk."""
    source = three_pages()
    assert drain(aiter_all(source, reason="export")) == [1, 2, 3]
    assert source.reads == [None, "a", "b"]


def test_aiter_all_is_lazy_and_reads_no_page_until_iterated() -> None:
    """Building the walk reads nothing, and stopping early reads no further page."""
    source = three_pages()

    async def first() -> int:
        """Take the first item and stop.

        Returns:
            The first item.
        """
        walk = aiter_all(source, reason="client-side-aggregate")
        assert source.reads == []
        return await anext(walk)

    assert asyncio.run(first()) == 1
    assert source.reads == [None]


def test_aiter_all_resumes_from_a_start_cursor() -> None:
    """A start cursor is the first page read."""
    source = three_pages()
    assert drain(aiter_all(source, reason="export", start="b")) == [3]
    assert source.reads == ["b"]


def test_max_items_stops_without_reading_another_page() -> None:
    """The cap ends the walk mid-list, and a zero cap reads nothing."""
    source = three_pages()
    assert drain(aiter_all(source, reason="export", max_items=2)) == [1, 2]
    assert source.reads == [None]
    assert drain(aiter_all(source, reason="export", max_items=0)) == []
    assert source.reads == [None]


def test_a_repeated_cursor_ends_the_walk() -> None:
    """A source that answers the cursor it was given would loop forever, so the walk stops."""
    source = AsyncScriptedSource(
        {
            None: PageResult(items=[1], next_cursor="a"),
            "a": PageResult(items=[2], next_cursor="a"),
        }
    )
    assert drain(aiter_all(source, reason="operator-listing")) == [1, 2]
    assert source.reads == [None, "a"]


def test_aiter_all_refuses_an_unknown_reason_before_reading() -> None:
    """A reason outside `FullFetchReason` raises on first iteration, before any page is read."""
    source = three_pages()
    with pytest.raises(ValueError, match="aiter_all needs a reason from FullFetchReason"):
        drain(aiter_all(source, reason="i-just-want-everything"))  # type: ignore[arg-type]
    assert source.reads == []


def test_aiter_all_refuses_a_missing_reason() -> None:
    """`reason` has no default, so leaving it out fails before anything is read."""
    source = three_pages()
    with pytest.raises(TypeError, match="reason"):
        aiter_all(source)  # type: ignore[call-arg]
    assert source.reads == []


def test_a_negative_cap_is_refused_before_reading() -> None:
    """A negative cap is a caller bug, refused before any page is read."""
    source = three_pages()
    with pytest.raises(ValueError, match="negative"):
        drain(aiter_all(source, reason="export", max_items=-1))
    assert source.reads == []
