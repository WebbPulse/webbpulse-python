"""Scrub secrets out of URLs before they reach a log line or a span.

A request URL carries whatever the caller put in it: an OAuth `code` and `state`, a signed
link's `X-Amz-Signature`, a magic-link `token`, a `return_to` whose own query holds one of
those. Anything that records a URL goes through here first.

- `redact_query` replaces the value of every parameter whose name is on the deny-list, and
  of every value that looks like a secret on its own. A value that is itself a URL is
  decoded, redacted recursively and re-encoded, so a token inside a nested `return_to` or
  `redirect_uri` is caught too.
- `redact_path` replaces each path segment that looks like a secret. Prefer the route
  template where one is known; this is for a path that has none, such as a 404.
- `redact_url` does both, drops any userinfo, and treats a fragment holding `name=value`
  pairs as a query, since an OAuth implicit grant puts `access_token` there.
- `redact_urls_in_text` applies `redact_url` to every absolute URL in free text, such as an
  exception message.

Every replacement is the same marker, `REDACTED` (`[redacted]`), which `webbpulse.logging`
re-exports and uses for its own masking. This module needs nothing beyond the standard library.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Final
from urllib.parse import quote, unquote, unquote_plus, urlsplit, urlunsplit

__all__ = [
    "REDACTED",
    "SENSITIVE_QUERY_NAMES",
    "is_sensitive_name",
    "looks_like_secret",
    "redact_path",
    "redact_query",
    "redact_route",
    "redact_url",
    "redact_urls_in_text",
]

REDACTED: Final = "[redacted]"

SENSITIVE_QUERY_NAMES: Final[frozenset[str]] = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "assertion",
        "auth",
        "authorization",
        "awsaccesskeyid",
        "client_secret",
        "code",
        "code_verifier",
        "credential",
        "id_token",
        "jwt",
        "key",
        "otp",
        "passwd",
        "password",
        "refresh_token",
        "samlresponse",
        "secret",
        "sentry_key",
        "session",
        "sessionid",
        "session_id",
        "sig",
        "signature",
        "state",
        "ticket",
        "token",
        "x-goog-signature",
    }
)

_SENSITIVE_NAME_PREFIXES: Final[tuple[str, ...]] = ("x-amz-", "x-goog-")
_SENSITIVE_NAME_PARTS: Final[tuple[str, ...]] = ("token", "secret", "password", "signature", "api_key", "apikey")

_MIN_SECRET_LENGTH: Final = 16
_LONG_SECRET_LENGTH: Final = 32
_MIN_SECRET_ENTROPY_BITS: Final = 3.0
_MAX_NESTING: Final = 4
_TOKEN_CHARACTERS: Final = re.compile(r"[A-Za-z0-9_\-.~+/=]+")
_PAIR_SEPARATOR: Final = re.compile(r"([&;])")
_LETTER: Final = re.compile(r"[A-Za-z]")
_DIGIT: Final = re.compile(r"[0-9]")
_ABSOLUTE_URL: Final = re.compile(r"""https?://[^\s'"<>`]+""", re.IGNORECASE)
_PLACEHOLDER: Final = re.compile(r"\{[A-Za-z_]\w*(?::\w+)?\}")
_NESTED_SAFE: Final = "[]"


def is_sensitive_name(name: str) -> bool:
    """Whether a query parameter name says its value is a secret.

    Args:
        name: The decoded parameter name, in any case.

    Returns:
        Whether the name is on `SENSITIVE_QUERY_NAMES`, starts with `X-Amz-` or `X-Goog-`,
        or contains `token`, `secret`, `password`, `signature` or `api_key`.
    """
    lowered = name.strip().lower()
    if lowered in SENSITIVE_QUERY_NAMES:
        return True
    if lowered.startswith(_SENSITIVE_NAME_PREFIXES):
        return True
    return any(part in lowered for part in _SENSITIVE_NAME_PARTS)


def _entropy_bits(value: str) -> float:
    """The Shannon entropy of `value`, in bits per character.

    Args:
        value: A non-empty string.

    Returns:
        The entropy of its character distribution.
    """
    counts = Counter(value)
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _is_secret_run(run: str) -> bool:
    """Whether one unbroken run of token characters is long and random enough to be a secret.

    Args:
        run: Text made only of token characters.

    Returns:
        Whether it passes the length, letter, digit and entropy tests.
    """
    if len(run) < _MIN_SECRET_LENGTH or not _LETTER.search(run) or not _DIGIT.search(run):
        return False
    return len(run) >= _LONG_SECRET_LENGTH or _entropy_bits(run) >= _MIN_SECRET_ENTROPY_BITS


def looks_like_secret(value: str) -> bool:
    """Whether a value with no telling name still looks like a token or a key.

    The heuristic is deliberately broad: any run of at least 16 token characters, holding
    both a letter and a digit, that is either 32 characters long or spread across at least 3
    bits of entropy per character. That catches API keys, JWTs, signed blobs and opaque ids
    alike; losing an id from a log line is the price of never losing a token to one. Runs are
    searched for rather than the whole value matched, so a token beside a space, a colon or
    a comma, as in `Bearer <token>`, is still found.

    Args:
        value: The decoded value or path segment.

    Returns:
        Whether it should be replaced with `REDACTED`.
    """
    return any(_is_secret_run(run) for run in _TOKEN_CHARACTERS.findall(value))


def _looks_like_url(value: str) -> bool:
    """Whether a decoded query value is itself a URL worth redacting recursively.

    Args:
        value: The decoded value.

    Returns:
        Whether it is an absolute http(s) URL, or a relative path carrying a query or a
        fragment.
    """
    if value.startswith("/") and ("?" in value or "#" in value):
        return True
    lowered = value[:8].lower()
    return lowered.startswith(("http://", "https://"))


def redact_path(path: str) -> str:
    """Replace each path segment that looks like a secret.

    Args:
        path: A URL path, percent-encoded or not.

    Returns:
        The path with every secret-looking segment replaced by `REDACTED`, and the rest
        left exactly as given.
    """
    segments = path.split("/")
    return "/".join(REDACTED if looks_like_secret(unquote(segment)) else segment for segment in segments)


def redact_route(route: str) -> str:
    """Redact a route template, leaving its `{name}` placeholders alone.

    A parameter name such as `oauth2_credential_id` can read like a token, and replacing it
    would lose the template. Text outside a placeholder is still checked, since a route can
    carry the raw path when the framework has no template for the match.

    Args:
        route: A route template, such as `/runs/{run_id}/log`.

    Returns:
        The template with every segment whose literal text looks like a secret replaced by
        `REDACTED`.
    """
    return "/".join(
        REDACTED if looks_like_secret(unquote(_PLACEHOLDER.sub(" ", segment))) else segment
        for segment in route.split("/")
    )


def _redact_pair(part: str, depth: int) -> str:
    """Redact one `name=value` pair of a query string.

    Args:
        part: The raw pair, still percent-encoded.
        depth: How many URLs this query is nested inside.

    Returns:
        The pair with its value replaced or recursively redacted, or the pair unchanged.
    """
    raw_name, separator, raw_value = part.partition("=")
    if not separator:
        return REDACTED if looks_like_secret(unquote_plus(raw_name)) else part
    if is_sensitive_name(unquote_plus(raw_name)):
        return f"{raw_name}={REDACTED}" if raw_value else part
    value = unquote_plus(raw_value)
    if _looks_like_url(value):
        if depth >= _MAX_NESTING:
            return f"{raw_name}={REDACTED}"
        redacted = _redact_url(value, depth + 1)
        return part if redacted == value else f"{raw_name}={quote(redacted, safe=_NESTED_SAFE)}"
    if looks_like_secret(value):
        return f"{raw_name}={REDACTED}"
    return part


def _redact_query(query: str, depth: int) -> str:
    """Redact a query string at a given nesting depth.

    Args:
        query: The raw query string, without its leading `?`.
        depth: How many URLs this query is nested inside.

    Returns:
        The query with every pair, whether separated by `&` or `;`, redacted as
        `_redact_pair` decides and every separator kept.
    """
    if not query:
        return query
    parts = _PAIR_SEPARATOR.split(query)
    return "".join(part if part in {"&", ";"} else _redact_pair(part, depth) for part in parts)


def redact_query(query: str) -> str:
    """Redact the secret values of a raw query string.

    Args:
        query: The query string as received, without its leading `?`, still percent-encoded.

    Returns:
        The same query with each sensitive or secret-looking value replaced by `REDACTED`,
        each nested URL value redacted and re-encoded, and every other pair untouched.
    """
    return _redact_query(query, 0)


def _redact_url(url: str, depth: int) -> str:
    """Redact a URL at a given nesting depth.

    Args:
        url: An absolute or relative URL.
        depth: How many URLs this one is nested inside.

    Returns:
        The redacted URL.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    netloc = parts.netloc
    if "@" in netloc:
        netloc = f"{REDACTED}@{netloc.rpartition('@')[2]}"
    fragment = parts.fragment
    if "=" in fragment:
        fragment = _redact_query(fragment, depth)
    elif fragment:
        fragment = redact_path(fragment)
    return urlunsplit(
        (parts.scheme, netloc, redact_path(parts.path), _redact_query(parts.query, depth), fragment),
    )


def redact_url(url: str) -> str:
    """Redact the secrets anywhere in a URL.

    Args:
        url: An absolute URL or a path with an optional query and fragment.

    Returns:
        The URL with its userinfo, secret-looking path segments, sensitive query values and
        nested URLs' secrets replaced by `REDACTED`. A URL too malformed to parse is
        replaced whole.
    """
    return _redact_url(url, 0)


def redact_urls_in_text(text: str) -> str:
    """Redact every absolute http(s) URL that appears in free text.

    Args:
        text: Any text, such as a log message or an exception's message.

    Returns:
        The text with each URL in it passed through `redact_url`, and everything else
        unchanged.
    """
    if "://" not in text:
        return text
    return _ABSOLUTE_URL.sub(lambda match: redact_url(match.group(0)), text)
