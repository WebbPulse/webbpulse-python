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
- `redact_urls_in_text` finds the URLs in free text, such as an exception message, and
  redacts each: absolute URLs of any scheme, relative ones carrying a query or a fragment,
  and a bare path introduced as a URL, such as urllib3's `with url: /reset/<token>`.
- `redact_urls_in_data` does the same for every string inside nested dicts and lists.
- `redact_secrets_in_data` does that too, and also replaces the whole value under any
  mapping key that `is_sensitive_name` flags, at any depth, so a structured log field
  named for a credential is masked whatever its value looks like.

Every replacement is the same marker, `REDACTED` (`[redacted]`), which `webbpulse.logging`
re-exports and uses for its own masking. This module needs nothing beyond the standard library.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping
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
    "redact_secrets_in_data",
    "redact_url",
    "redact_urls_in_data",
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
        "credentials",
        "device_code",
        "id_token",
        "jwt",
        "key",
        "nonce",
        "otp",
        "passcode",
        "passwd",
        "password",
        "pin",
        "pwd",
        "refresh_token",
        "samlrequest",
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
        "user_code",
        "x-goog-signature",
    }
)

_SENSITIVE_NAME_PREFIXES: Final[tuple[str, ...]] = ("x-amz-", "x-goog-")
_SENSITIVE_NAME_PARTS: Final[tuple[str, ...]] = ("token", "secret", "password", "signature", "api_key", "apikey")

_MIN_SECRET_LENGTH: Final = 16
_LONG_SECRET_LENGTH: Final = 32
_MIN_SECRET_ENTROPY_BITS: Final = 3.0
_MAX_NESTING: Final = 4
_MAX_NAME_DECODES: Final = 5
_MAX_WORD_FRAGMENT: Final = 2
_MIN_FRAGMENT_SHARE: Final = 0.4
_TOKEN_CHARACTERS: Final = re.compile(r"[A-Za-z0-9_\-.~+/=]+")
_PAIR_SEPARATOR: Final = re.compile(r"([&;])")
_LETTER: Final = re.compile(r"[A-Za-z]")
_DIGIT: Final = re.compile(r"[0-9]")
_LOWER: Final = re.compile(r"[a-z]")
_UPPER: Final = re.compile(r"[A-Z]")
_VOWEL: Final = re.compile(r"[aeiouy]", re.IGNORECASE)
_WORD_PIECE: Final = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_SCHEME: Final = re.compile(r"[a-z][a-z0-9+.\-]{0,30}://", re.IGNORECASE)
_QUERY_OR_FRAGMENT: Final = re.compile(r"[?#]")
_UNQUOTED_RUN: Final = re.compile(r"""[^\s'"<>`]+""")
_LABELLED_PATH: Final = re.compile(r"""(url[\s:='"]{1,4})(/[^\s'"<>`?#]+)""", re.IGNORECASE)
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


def _reads_as_random_letters(run: str) -> bool:
    """Whether a run with no digit has the letter case of random text rather than of words.

    About 3% of `secrets.token_urlsafe(16)` values hold no digit. Splitting at the case
    changes and symbols tells them from an identifier: `getUserAccount` splits into words,
    while random letters split mostly into pieces of one or two letters or with no vowel.

    Args:
        run: Text made only of token characters, with no digit in it.

    Returns:
        Whether it mixes cases and at least 40% of its pieces cannot be words.
    """
    if not _LOWER.search(run) or not _UPPER.search(run):
        return False
    pieces = _WORD_PIECE.findall(run)
    fragments = sum(1 for piece in pieces if len(piece) <= _MAX_WORD_FRAGMENT or not _VOWEL.search(piece))
    return fragments / len(pieces) >= _MIN_FRAGMENT_SHARE


def _is_secret_run(run: str) -> bool:
    """Whether one unbroken run of token characters is long and random enough to be a secret.

    Args:
        run: Text made only of token characters.

    Returns:
        Whether it passes the length and letter tests, and then the entropy test when it
        holds a digit or the letter case test when it does not.
    """
    if len(run) < _MIN_SECRET_LENGTH or not _LETTER.search(run):
        return False
    if not _DIGIT.search(run):
        return _reads_as_random_letters(run)
    return len(run) >= _LONG_SECRET_LENGTH or _entropy_bits(run) >= _MIN_SECRET_ENTROPY_BITS


def looks_like_secret(value: str) -> bool:
    """Whether a value with no telling name still looks like a token or a key.

    The heuristic is deliberately broad: any run of at least 16 token characters, holding
    both a letter and a digit, that is either 32 characters long or spread across at least 3
    bits of entropy per character. A run with no digit counts too when its mixed case reads as
    random letters rather than as words. That catches API keys, JWTs, signed blobs and opaque ids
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
        Whether it is an absolute URL of any scheme, or a relative path carrying a query or
        a fragment.
    """
    if value.startswith("/") and ("?" in value or "#" in value):
        return True
    return _SCHEME.match(value) is not None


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


def _decoded_name(raw_name: str) -> str:
    """A parameter name with every layer of percent-encoding removed.

    Args:
        raw_name: The name as it appears in the query, such as `%2574oken`.

    Returns:
        The decoded name, without anything up to its last `?`, which a client-side route in a
        fragment such as `#/callback?code=...` leaves in front of its first name.
    """
    name = raw_name
    for _ in range(_MAX_NAME_DECODES):
        decoded = unquote_plus(name)
        if decoded == name:
            break
        name = decoded
    return name.rpartition("?")[2]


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
    if is_sensitive_name(_decoded_name(raw_name)):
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


def _redact_fragment(fragment: str, depth: int) -> str:
    """Redact a URL fragment, as a query when it holds `name=value` pairs and as a path otherwise.

    Args:
        fragment: The raw fragment, without its leading `#`.
        depth: How many URLs this one is nested inside.

    Returns:
        The redacted fragment.
    """
    return _redact_query(fragment, depth) if "=" in fragment else redact_path(fragment)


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
    return urlunsplit(
        (
            parts.scheme,
            netloc,
            redact_path(parts.path),
            _redact_query(parts.query, depth),
            _redact_fragment(parts.fragment, depth),
        ),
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


def _redact_relative(reference: str) -> str:
    """Redact a relative reference without parsing it, so ordinary text comes back unchanged.

    Args:
        reference: Text such as `/callback?token=...`, or prose that happens to hold a `?`.

    Returns:
        The reference with its path, query and fragment redacted and its separators kept.
    """
    before, hash_mark, fragment = reference.partition("#")
    path, question_mark, query = before.partition("?")
    return "".join(
        (redact_path(path), question_mark, redact_query(query), hash_mark, _redact_fragment(fragment, 0)),
    )


def _redact_run(match: re.Match[str]) -> str:
    """Redact the URL in one run of text that has no space or quote in it, if there is one.

    Args:
        match: A match of `_UNQUOTED_RUN`.

    Returns:
        The run with its absolute or relative URL redacted, or the run unchanged.
    """
    run = match.group(0)
    scheme = _SCHEME.search(run)
    tail = _QUERY_OR_FRAGMENT.search(run)
    if scheme is None or (tail is not None and tail.start() < scheme.start()):
        return run if tail is None else _redact_relative(run)
    rest = run[scheme.end() :]
    if not rest or rest.startswith("/"):
        return f"{run[: scheme.end()]}{_redact_relative(rest)}"
    return f"{run[: scheme.start()]}{redact_url(run[scheme.start() :])}"


def redact_urls_in_text(text: str) -> str:
    """Redact every URL that appears in free text.

    Covers an absolute URL of any scheme, a relative one with a query or a fragment, and a
    bare path that directly follows the word `url`. Any other path is left alone, so the file
    names in a stack trace stay readable.

    Args:
        text: Any text, such as a log message or an exception's message.

    Returns:
        The text with each URL in it redacted as `redact_url` does, and everything else
        unchanged.
    """
    labelled = _LABELLED_PATH.sub(lambda match: f"{match.group(1)}{redact_path(match.group(2))}", text)
    if "://" not in labelled and "?" not in labelled and "#" not in labelled:
        return labelled
    return _UNQUOTED_RUN.sub(_redact_run, labelled)


def redact_urls_in_data(value: object) -> object:
    """Redact every URL in a string, or in the strings nested inside dicts, lists and tuples.

    Args:
        value: Any value, such as a structured log field.

    Returns:
        A redacted copy, with mapping keys redacted too and tuples as lists. A value of any
        other type is returned as is.
    """
    if isinstance(value, str):
        return redact_urls_in_text(value)
    if isinstance(value, Mapping):
        return {
            redact_urls_in_text(key) if isinstance(key, str) else key: redact_urls_in_data(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_urls_in_data(item) for item in value]
    return value


def redact_secrets_in_data(value: object) -> object:
    """Redact every URL in a value and mask every value stored under a credential-named key.

    Args:
        value: Any value, such as a structured log field.

    Returns:
        A redacted copy, as `redact_urls_in_data` makes, in which the value under each
        string mapping key that `is_sensitive_name` flags is `REDACTED`, at any nesting depth
        and whatever its type.
    """
    if isinstance(value, Mapping):
        return {
            redact_urls_in_text(key) if isinstance(key, str) else key: REDACTED
            if isinstance(key, str) and is_sensitive_name(key)
            else redact_secrets_in_data(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_secrets_in_data(item) for item in value]
    return redact_urls_in_data(value)
