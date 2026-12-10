"""Tests for the step-up freshness predicate and its `amr` and `auth_time` claim readers."""

from __future__ import annotations

from typing import Any

import pytest

from webbpulse.identity import (
    SECOND_FACTOR_METHODS,
    amr_of,
    auth_time_of,
    is_recently_authenticated,
)

NOW = 1_800_000_000
WINDOW = 600


def recent(amr: tuple[str, ...], auth_time: int, **kwargs: Any) -> bool:
    """`is_recently_authenticated` against the suite's clock and window."""
    kwargs.setdefault("max_age", WINDOW)
    return is_recently_authenticated(amr, auth_time, now=NOW, **kwargs)


def test_the_second_factor_set_is_otp_recovery_passkey_and_hardware_key() -> None:
    """`mfa` and first factors are left out, since an OAuth sign-in can carry `mfa` alone."""
    assert frozenset({"otp", "recovery", "swk", "hwk"}) == SECOND_FACTOR_METHODS


@pytest.mark.parametrize(
    ("amr", "expected"),
    [
        (("pwd", "otp", "mfa"), True),
        (("pwd", "recovery", "mfa"), True),
        (("swk",), True),
        (("pwd", "hwk", "mfa"), True),
        (("oauth", "google", "mfa"), False),
        (("pwd", "mfa"), False),
        (("pwd",), False),
        ((), False),
    ],
)
def test_only_a_second_factor_counts_by_default(amr: tuple[str, ...], expected: bool) -> None:
    """A fresh sign-in is a step-up only when its `amr` holds a second factor."""
    assert recent(amr, NOW - 10) is expected


def test_the_window_includes_its_edge_second() -> None:
    """Exactly `max_age` old is recent; one second more is not."""
    assert recent(("otp",), NOW - WINDOW) is True
    assert recent(("otp",), NOW - WINDOW - 1) is False


@pytest.mark.parametrize("auth_time", [0, -5])
def test_a_missing_auth_time_is_never_recent(auth_time: int) -> None:
    """Zero is what the reader answers for an absent claim, and it never passes."""
    assert recent(("otp",), auth_time) is False
    assert recent(("pwd",), auth_time, methods=None) is False


def test_no_method_set_checks_freshness_alone() -> None:
    """`methods=None` passes any fresh sign-in, with or without an `amr`."""
    assert recent(("pwd",), NOW - 10, methods=None) is True
    assert recent((), NOW - 10, methods=None) is True
    assert recent(("pwd",), NOW - WINDOW - 1, methods=None) is False


def test_a_custom_method_set_replaces_the_default() -> None:
    """A caller may narrow the set, such as to passkeys only."""
    assert recent(("pwd", "otp"), NOW - 10, methods=frozenset({"swk"})) is False
    assert recent(("swk",), NOW - 10, methods=frozenset({"swk"})) is True


def test_now_defaults_to_the_wall_clock() -> None:
    """Without `now`, a sign-in stamped at the epoch is long past any window."""
    assert is_recently_authenticated(("otp",), 1, max_age=WINDOW) is False


@pytest.mark.parametrize("max_age", [0, -1, True, 1.5])
def test_a_non_positive_or_non_integer_window_is_refused(max_age: Any) -> None:
    """A window that is not a positive integer is a programming error."""
    with pytest.raises(ValueError, match="max_age"):
        is_recently_authenticated(("otp",), NOW, max_age=max_age, now=NOW)


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"amr": ["pwd", "otp"]}, ("pwd", "otp")),
        ({"amr": ("pwd", "", "otp")}, ("pwd", "otp")),
        ({"amr": "[pwd otp]"}, ("pwd", "otp")),
        ({"amr": '["pwd","otp"]'}, ("pwd", "otp")),
        ({"amr": "pwd otp"}, ("pwd", "otp")),
        ({"amr": ""}, ()),
        ({"amr": 7}, ()),
        ({}, ()),
        (None, ()),
    ],
)
def test_amr_of_reads_every_spelling_the_gateway_forwards(
    claims: dict[str, Any] | None, expected: tuple[str, ...]
) -> None:
    """A list, a flattened bracketed array or a space separated string all read the same."""
    assert amr_of(claims) == expected


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"auth_time": NOW}, NOW),
        ({"auth_time": str(NOW)}, NOW),
        ({"auth_time": float(NOW) + 0.5}, NOW),
        ({"auth_time": "soon"}, 0),
        ({"auth_time": ""}, 0),
        ({"auth_time": True}, 0),
        ({"auth_time": None}, 0),
        ({"auth_time": [NOW]}, 0),
        ({}, 0),
        (None, 0),
    ],
)
def test_auth_time_of_reads_a_number_or_answers_zero(claims: dict[str, Any] | None, expected: int) -> None:
    """A number or numeric string reads as epoch seconds; anything else is 0, which is never recent."""
    assert auth_time_of(claims) == expected


def test_the_readers_feed_the_predicate() -> None:
    """Claims as the gateway forwards them decide a step-up end to end."""
    claims = {"amr": "[pwd otp mfa]", "auth_time": str(NOW - 30)}

    assert recent(amr_of(claims), auth_time_of(claims)) is True
