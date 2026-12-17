"""Tests for `webbpulse.pagination`: one page by default, and `iter_all` only with a reason.

The source is a scripted list of pages that records every cursor it is asked for, so each
test can say exactly how many pages a call read.
"""

from __future__ import annotations

from typing import get_args

import pytest

from webbpulse.pagination import FULL_FETCH_REASONS, FullFetchReason, PageResult, iter_all


class ScriptedSource:
    """A page source over fixed pages, keyed by string cursors, that records each read."""

    def __init__(self, pages: dict[str | None, PageResult[int, str]]) -> None:
        """Hold the page each cursor answers.

        Args:
            pages: The page for each cursor, `None` being the first page.
        """
        self.pages = pages
        self.reads: list[str | None] = []

    def __call__(self, cursor: str | None) -> PageResult[int, str]:
        """Record the cursor and answer its page.

        Args:
            cursor: The cursor to resume from, or `None` for the first page.

        Returns:
            The scripted page.
        """
        self.reads.append(cursor)
        return self.pages[cursor]


def three_pages() -> ScriptedSource:
    """A source of three pages, the middle one empty as a filtered page can be.

    Returns:
        The scripted source.
    """
    return ScriptedSource(
        {
            None: PageResult(items=[1, 2], next_cursor="a"),
            "a": PageResult(items=[], next_cursor="b"),
            "b": PageResult(items=[3], next_cursor=None),
        }
    )


def test_a_source_reads_only_the_first_page_by_default() -> None:
    """Reading a source once is one request: the first page and the cursor after it."""
    source = three_pages()
    page = source(None)
    assert list(page.items) == [1, 2]
    assert page.next_cursor == "a"
    assert page.has_more
    assert source.reads == [None]


def test_the_last_page_has_no_cursor() -> None:
    """A page without a cursor reports no more pages."""
    assert not PageResult(items=[3], next_cursor=None).has_more


def test_iter_all_walks_every_page_including_an_empty_one() -> None:
    """An empty page that still carries a cursor does not end the walk."""
    source = three_pages()
    assert list(iter_all(source, reason="export")) == [1, 2, 3]
    assert source.reads == [None, "a", "b"]


def test_iter_all_is_lazy_and_reads_no_page_until_iterated() -> None:
    """Building the iterator reads nothing, and stopping early reads no further page."""
    source = three_pages()
    walk = iter_all(source, reason="client-side-aggregate")
    assert source.reads == []
    assert next(walk) == 1
    assert source.reads == [None]


def test_iter_all_resumes_from_a_start_cursor() -> None:
    """A start cursor is the first page read."""
    source = three_pages()
    assert list(iter_all(source, reason="export", start="b")) == [3]
    assert source.reads == ["b"]


def test_max_items_stops_without_reading_another_page() -> None:
    """The cap ends the walk mid-list, and a zero cap reads nothing."""
    source = three_pages()
    assert list(iter_all(source, reason="export", max_items=2)) == [1, 2]
    assert source.reads == [None]
    assert list(iter_all(source, reason="export", max_items=0)) == []
    assert source.reads == [None]


def test_a_repeated_cursor_ends_the_walk() -> None:
    """A source that answers the cursor it was given would loop forever, so the walk stops."""
    source = ScriptedSource(
        {
            None: PageResult(items=[1], next_cursor="a"),
            "a": PageResult(items=[2], next_cursor="a"),
        }
    )
    assert list(iter_all(source, reason="operator-listing")) == [1, 2]
    assert source.reads == [None, "a"]


def test_iter_all_refuses_an_unknown_reason_before_reading() -> None:
    """A reason outside `FullFetchReason` raises on first iteration, before any page is read."""
    source = three_pages()
    with pytest.raises(ValueError, match="FullFetchReason"):
        list(iter_all(source, reason="i-just-want-everything"))  # type: ignore[arg-type]
    assert source.reads == []


def test_iter_all_refuses_a_missing_reason() -> None:
    """`reason` has no default, so leaving it out fails before anything is read."""
    source = three_pages()
    with pytest.raises(TypeError, match="reason"):
        iter_all(source)  # type: ignore[call-arg]
    assert source.reads == []


def test_a_negative_cap_is_refused() -> None:
    """A negative cap is a caller bug."""
    with pytest.raises(ValueError, match="negative"):
        list(iter_all(three_pages(), reason="export", max_items=-1))


def test_the_runtime_reasons_match_the_type() -> None:
    """`FULL_FETCH_REASONS` is exactly the members of `FullFetchReason`."""
    assert frozenset(get_args(FullFetchReason.__value__)) == FULL_FETCH_REASONS
    assert "export" in FULL_FETCH_REASONS
