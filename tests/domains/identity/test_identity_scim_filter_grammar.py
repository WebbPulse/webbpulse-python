"""Tests for the SCIM filter and PATCH path grammar: what it refuses, and how it compares values."""

from __future__ import annotations

from typing import Any

import pytest

from webbpulse.identity.scim import ScimError, parse_filter
from webbpulse.identity.scim.filters import MAX_FILTER_DEPTH, MAX_FILTER_LENGTH, parse_attr_path, parse_patch_path
from webbpulse.identity.scim.schema import USER_RESOURCE_TYPE

RESOURCE: dict[str, Any] = {
    "userName": "alice",
    "age": 7,
    "nickName": "m",
    "emails": {"type": "work", "value": "alice@example.com"},
}


@pytest.mark.parametrize(
    ("text", "detail"),
    [
        ("not (userName pr]", "Expected ')'"),
        ('"userName" eq "alice"', "Expected an attribute name"),
        ("age gt true", "cannot compare a boolean or null"),
        ("age lt null", "cannot compare a boolean or null"),
        ('userName eq "\\q"', "Invalid string literal"),
        ("x" * (MAX_FILTER_LENGTH + 1), "too long"),
        ("(" * (MAX_FILTER_DEPTH + 1) + "userName pr" + ")" * (MAX_FILTER_DEPTH + 1), "nested too deeply"),
        ("urn: pr", "Invalid attribute path"),
        ("1userName pr", "Invalid attribute path"),
    ],
)
def test_a_malformed_filter_is_refused_as_invalid_filter(text: str, detail: str) -> None:
    """Each syntax error is a 400 `invalidFilter` naming what was wrong.

    Args:
        text: The malformed filter.
        detail: A fragment of the expected error detail.
    """
    with pytest.raises(ScimError) as caught:
        parse_filter(text)
    assert caught.value.scim_type == "invalidFilter"
    assert detail in caught.value.detail


def test_an_extension_attribute_path_keeps_its_urn() -> None:
    """A path under a schema URN renders back with that URN and its sub-attribute."""
    path = parse_attr_path("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value")
    assert str(path) == "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("age ge 7", True),
        ("age ge 8", False),
        ("age lt 8", True),
        ("age le 6", False),
        ("age gt 6.5", True),
        ('nickName ge "a"', True),
        ('nickName lt "a"', False),
        ("userName eq null", False),
        ('emails[type eq "work"]', True),
        ("userName gt 3", False),
    ],
)
def test_ordering_and_literal_comparisons(text: str, expected: bool) -> None:
    """Numbers, strings and null compare the way RFC 7644 orders them, and mismatched types never match.

    Args:
        text: The filter.
        expected: Whether `RESOURCE` should match it.
    """
    assert parse_filter(text).matches(RESOURCE) is expected


@pytest.mark.parametrize(
    ("text", "detail"),
    [
        ("  ", "The PATCH path is empty"),
        ("urn:example:unknown:1.0:Thing:attr", "Unknown schema in PATCH path"),
        ('emails[type eq "work"', "Unclosed filter in PATCH path"),
        ('emails[type eq "work"]value', "Invalid PATCH path"),
        ("emails!", "Invalid PATCH path"),
    ],
)
def test_a_malformed_patch_path_is_refused_as_invalid_path(text: str, detail: str) -> None:
    """Each malformed PATCH path is a 400 `invalidPath` naming what was wrong.

    Args:
        text: The malformed path.
        detail: A fragment of the expected error detail.
    """
    with pytest.raises(ScimError) as caught:
        parse_patch_path(text, USER_RESOURCE_TYPE)
    assert caught.value.scim_type == "invalidPath"
    assert detail in caught.value.detail
