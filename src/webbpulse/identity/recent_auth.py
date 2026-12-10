"""Whether a session proved who it is recently enough, as a pure predicate over its claims.

The one statement of the step-up rule every product shares: a factor from a known set, shown in
the token's `amr`, with an `auth_time` no older than the product's window. `require_recent_auth`
enforces it as a FastAPI dependency; a product that records rather than enforces calls
`is_recently_authenticated` directly. Each product chooses its window; the set of methods that
count as a second factor is this module's.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Final

from webbpulse.identity.mfa import AMR_HARDWARE_KEY, AMR_OTP, AMR_RECOVERY
from webbpulse.identity.passkeys import AMR_PASSKEY

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Iterable, Mapping

__all__ = [
    "SECOND_FACTOR_METHODS",
    "amr_of",
    "auth_time_of",
    "is_recently_authenticated",
]

SECOND_FACTOR_METHODS: Final[frozenset[str]] = frozenset({AMR_OTP, AMR_RECOVERY, AMR_PASSKEY, AMR_HARDWARE_KEY})
"""The `amr` values only a TOTP code, a recovery code, a passkey or a hardware key put on a token.

`mfa` is not one of them: an OAuth sign-in can carry `mfa` with no second factor behind it.
"""


def amr_of(claims: Mapping[str, object] | None) -> tuple[str, ...]:
    """Read the token's `amr` as a tuple, whichever spelling the gateway forwarded it in.

    A list or tuple passes through. A string is either the bracketed array API Gateway flattens
    a list claim into, such as `[pwd otp]` or `["pwd","otp"]`, or a space separated list.

    Args:
        claims: The verified claims, or `None` when the request carries none.

    Returns:
        The methods in token order, without empty entries; empty when there is no `amr`.
    """
    raw = claims.get("amr") if claims is not None else None
    if isinstance(raw, (list, tuple)):
        return tuple(text for text in (str(part) for part in raw) if text)
    if not isinstance(raw, str):
        return ()
    text = raw.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].replace(",", " ")
    parts = (part.strip("\"'") for part in text.split())
    return tuple(part for part in parts if part)


def auth_time_of(claims: Mapping[str, object] | None) -> int:
    """Read the token's `auth_time` as epoch seconds.

    Accepts an integer, a float or the string API Gateway forwards a number as. A boolean is
    not a time and reads as absent.

    Args:
        claims: The verified claims, or `None` when the request carries none.

    Returns:
        When the session's sign-in happened, or 0 when the claim is absent or unreadable.
    """
    value = claims.get("auth_time") if claims is not None else None
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return 0
    try:
        return int(value)
    except ValueError:
        return 0


def is_recently_authenticated(
    amr: Iterable[str],
    auth_time: int,
    *,
    max_age: int,
    methods: frozenset[str] | None = SECOND_FACTOR_METHODS,
    now: float | None = None,
) -> bool:
    """Whether a session proved one of `methods` within the last `max_age` seconds.

    A refreshed token keeps its sign-in's `amr` and `auth_time`, so a counted method beside a
    recent `auth_time` means the person proved that factor recently, at sign-in or in a step-up.
    The window includes its edge: a sign-in exactly `max_age` seconds old is recent.

    Args:
        amr: The session's authentication methods, as `amr_of` reads them.
        auth_time: The sign-in time in epoch seconds, as `auth_time_of` reads it. Zero or less
            means the token did not say, which is never recent.
        max_age: The oldest sign-in accepted, in seconds. Must be a positive integer.
        methods: The `amr` values of which at least one must be present. `None` counts any
            sign-in and checks freshness alone, which is what `require_recent_auth` does by
            default.
        now: The current epoch seconds, defaulting to the wall clock.

    Returns:
        True when `auth_time` is within the window and, unless `methods` is `None`, `amr`
        holds one of `methods`.

    Raises:
        ValueError: When `max_age` is not a positive integer.
    """
    if type(max_age) is not int or max_age <= 0:
        msg = "max_age must be a positive integer."
        raise ValueError(msg)
    if auth_time <= 0:
        return False
    moment = time.time() if now is None else now
    if moment - auth_time > max_age:
        return False
    return methods is None or not methods.isdisjoint(amr)
