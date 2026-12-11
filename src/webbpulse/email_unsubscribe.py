"""Signed one-click unsubscribe links, bound to an audience no session token carries.

An unsubscribe link is a bearer credential in a mail footer: whoever holds it can take one
recipient off one list without signing in. That makes it the token most likely to leak and
the one that must open the least, so it is signed with a fixed audience,
`UNSUBSCRIBE_AUDIENCE`, that no access or session token in the estate uses. PyJWT refuses a
token carrying an audience the decoder did not ask for, so an unsubscribe token presented as an
access token fails to decode, and an access token presented here fails the audience check. The
separation lives in the signature, not in a claim a handler has to remember to test.

The list the link removes the recipient from travels as the `lst` claim. A product that needs
more on the link, such as a workspace or an undo payload, passes it as `claims`; the registered
claims and `lst` cannot be overridden that way.

`list_unsubscribe_headers` builds the RFC 2369 `List-Unsubscribe` header with the RFC 8058
`List-Unsubscribe-Post` one-click marker beside it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final
from urllib.parse import urlsplit

from webbpulse.security import (
    DEFAULT_ALGORITHM,
    ExpiredToken,
    InvalidToken,
    TokenError,
    create_token,
    decode_token,
)

__all__ = [
    "LIST_ID_CLAIM",
    "LIST_UNSUBSCRIBE_HEADER",
    "LIST_UNSUBSCRIBE_POST_HEADER",
    "ONE_CLICK_POST",
    "RESERVED_CLAIMS",
    "UNSUBSCRIBE_AUDIENCE",
    "ClaimValue",
    "UnsubscribeGrant",
    "UnsubscribeTokenError",
    "UnsubscribeTokenExpired",
    "UnsubscribeTokenInvalid",
    "list_unsubscribe_headers",
    "mint_unsubscribe_token",
    "read_unsubscribe_token",
]

UNSUBSCRIBE_AUDIENCE: Final = "webbpulse:unsubscribe"
"""The `aud` every unsubscribe token carries and every read demands.

Fixed rather than per product, because what it has to differ from is every session and access
token, and those never carry it.
"""

LIST_ID_CLAIM: Final = "lst"
"""The claim naming the mailing list the link removes its subject from."""

RESERVED_CLAIMS: Final[frozenset[str]] = frozenset({"aud", "exp", "iat", "iss", "jti", "nbf", "sub", LIST_ID_CLAIM})
"""Claim names a product's extra `claims` may not set, since the token's meaning rests on them."""

LIST_UNSUBSCRIBE_HEADER: Final = "List-Unsubscribe"
"""The RFC 2369 header carrying the unsubscribe URI."""

LIST_UNSUBSCRIBE_POST_HEADER: Final = "List-Unsubscribe-Post"
"""The RFC 8058 header that marks the `List-Unsubscribe` URI as one-click."""

ONE_CLICK_POST: Final = "List-Unsubscribe=One-Click"
"""The only value RFC 8058 allows in `List-Unsubscribe-Post`."""

_REQUIRED_CLAIMS: Final = ("aud", "exp", "iat", "sub", LIST_ID_CLAIM)

_FORBIDDEN_URL_CHARACTERS: Final[frozenset[str]] = frozenset("<>,\r\n\t ")

type ClaimValue = str | int | float | bool | list[ClaimValue] | dict[str, ClaimValue] | None
"""A JSON value a product may carry on an unsubscribe token as an extra claim."""


class UnsubscribeTokenError(TokenError):
    """An unsubscribe token could not be trusted.

    A `TokenError`, so a handler already catching the security module's errors catches this too.
    """


class UnsubscribeTokenExpired(UnsubscribeTokenError, ExpiredToken):
    """The signature and audience verified, but the token's `exp` has passed."""


class UnsubscribeTokenInvalid(UnsubscribeTokenError, InvalidToken):
    """The token was malformed, tampered with, signed with another key or bound to another audience.

    The specific reason stays off the message, as with `InvalidToken`.
    """


@dataclass(frozen=True, slots=True)
class UnsubscribeGrant:
    """What a verified unsubscribe token authorizes.

    Attributes:
        subject: The recipient the link was minted for, usually a user id.
        list_id: The mailing list to remove the subject from.
        expires_at: When the token stops being honoured, in UTC.
        claims: The product's extra claims, exactly as minted, without the reserved ones.
    """

    subject: str
    list_id: str
    expires_at: datetime
    claims: Mapping[str, ClaimValue] = field(default_factory=dict)


def mint_unsubscribe_token(
    subject: str,
    list_id: str,
    *,
    secret: str,
    ttl: timedelta,
    claims: Mapping[str, ClaimValue] | None = None,
    now: datetime | None = None,
) -> str:
    """Sign an unsubscribe token for one subject on one list.

    Args:
        subject: The recipient the link removes, carried as `sub`.
        list_id: The mailing list it removes them from, carried as `lst`.
        secret: The HMAC key. A product's session key is safe to reuse, since the audience is
            what keeps the two token kinds apart.
        ttl: How long the link is honoured. Must be positive.
        claims: Extra product claims to carry. None of `RESERVED_CLAIMS` may appear.
        now: The issue time, for tests. Defaults to the current UTC time.

    Returns:
        The signed compact JWT, safe to place in a URL query.

    Raises:
        ValueError: `subject` or `list_id` is empty, `ttl` is not positive, or `claims` names a
            reserved claim.
    """
    if not subject:
        msg = "An unsubscribe token needs a subject."
        raise ValueError(msg)
    if not list_id:
        msg = "An unsubscribe token needs a list id."
        raise ValueError(msg)
    if ttl <= timedelta(0):
        msg = "An unsubscribe token needs a positive ttl."
        raise ValueError(msg)
    extra = dict(claims) if claims is not None else {}
    clashing = sorted(RESERVED_CLAIMS.intersection(extra))
    if clashing:
        msg = f"Reserved claims cannot be overridden: {', '.join(clashing)}."
        raise ValueError(msg)
    payload: dict[str, ClaimValue] = {**extra, "sub": subject, LIST_ID_CLAIM: list_id}
    return create_token(
        payload,
        secret,
        expires_in=ttl,
        algorithm=DEFAULT_ALGORITHM,
        audience=UNSUBSCRIBE_AUDIENCE,
        now=now if now is not None else datetime.now(UTC),
    )


def read_unsubscribe_token(token: str, *, secret: str) -> UnsubscribeGrant:
    """Verify an unsubscribe token and return the grant it carries.

    Args:
        token: The token from the link.
        secret: The HMAC key it was minted with.

    Returns:
        The subject, list, expiry and extra claims the token was minted with.

    Raises:
        UnsubscribeTokenExpired: The token verified but has expired.
        UnsubscribeTokenInvalid: The token is malformed, tampered with, signed with another key,
            lacks a required claim, or is not bound to `UNSUBSCRIBE_AUDIENCE`. An access or
            session token always lands here.
    """
    try:
        decoded = decode_token(
            token,
            secret,
            algorithms=[DEFAULT_ALGORITHM],
            audience=UNSUBSCRIBE_AUDIENCE,
            require=_REQUIRED_CLAIMS,
        )
    except ExpiredToken as exc:
        msg = "The unsubscribe link has expired."
        raise UnsubscribeTokenExpired(msg) from exc
    except TokenError as exc:
        msg = "The unsubscribe link is not valid."
        raise UnsubscribeTokenInvalid(msg) from exc
    subject = decoded.get("sub")
    list_id = decoded.get(LIST_ID_CLAIM)
    expires = decoded.get("exp")
    if not isinstance(subject, str) or not subject:
        msg = "The unsubscribe link is not valid."
        raise UnsubscribeTokenInvalid(msg)
    if not isinstance(list_id, str) or not list_id:
        msg = "The unsubscribe link is not valid."
        raise UnsubscribeTokenInvalid(msg)
    if not isinstance(expires, int | float) or isinstance(expires, bool):
        msg = "The unsubscribe link is not valid."
        raise UnsubscribeTokenInvalid(msg)
    extra: dict[str, ClaimValue] = {name: value for name, value in decoded.items() if name not in RESERVED_CLAIMS}
    return UnsubscribeGrant(
        subject=subject,
        list_id=list_id,
        expires_at=datetime.fromtimestamp(expires, UTC),
        claims=extra,
    )


def list_unsubscribe_headers(url: str) -> dict[str, str]:
    """The RFC 8058 one-click unsubscribe headers for one HTTPS link.

    Args:
        url: The absolute HTTPS URL a mail client POSTs `List-Unsubscribe=One-Click` to.

    Returns:
        `List-Unsubscribe` with the bracketed URL, and `List-Unsubscribe-Post` with
        `ONE_CLICK_POST`.

    Raises:
        ValueError: The URL is not absolute HTTPS, or contains a character that would break
            out of the header's angle brackets.
    """
    if any(character in _FORBIDDEN_URL_CHARACTERS for character in url):
        msg = "The unsubscribe URL contains a character a header cannot carry."
        raise ValueError(msg)
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.netloc:
        msg = "RFC 8058 one-click unsubscribe needs an absolute HTTPS URL."
        raise ValueError(msg)
    return {LIST_UNSUBSCRIBE_HEADER: f"<{url}>", LIST_UNSUBSCRIBE_POST_HEADER: ONE_CLICK_POST}
