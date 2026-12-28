"""Scrub every credential out of a Playwright trace by its shape, and refuse a trace that cannot be.

A known-value scrub only removes what the suite knows it typed. A signed-in case's trace
also holds what the server handed back: the access token in the login response body, the
refresh cookie in `Set-Cookie`, the `Authorization` header on every later request, and the
cookie jar any `cookies()` call recorded. None of those is known before the trace is read,
so this module reads the trace's structure and replaces every value in a place that carries
a credential, whatever the value is:

- request and response headers named `Authorization`, `Proxy-Authorization`, `Cookie`,
  `Set-Cookie`, `X-Origin-Verify` or `X-Api-Key`, and any header whose name says token,
  secret, auth, session, key, signature, verify, password or credential;
- every cookie value, wherever a `cookies` list appears, which covers the network log, the
  context's cookie calls and a storage state;
- every `localStorage` and `sessionStorage` value in a storage state;
- every JSON field whose key names a credential, such as `access_token`, `refreshToken`,
  `id_token`, `token`, `password`, `client_secret` or `mfa_ticket`, matched
  case-insensitively at any depth, and a `key` field whose value looks like a minted key,
  in the trace events, in inline bodies and in the JSON or form bodies saved as resources;
- the value of a password input in a DOM snapshot;
- the value of every URL query or fragment parameter that names a credential, such as
  `token`, `access_token`, `code` (and `state` beside it), `password`, `signature`, `sig`,
  `key`, `X-Amz-Signature` or `X-Amz-Credential`, in every URL the trace's JSON holds:
  request and page URLs, `Referer`, a network entry's `queryString`, and `Location` and
  `Content-Location` headers even when relative. Magic-link, password-reset and OAuth
  callback URLs carry their token this way. Form bodies follow the same names;
- a bare query or fragment piece with no `=`, such as the token in `/invites#<token>` or
  `/invites?<token>`, unless it is shaped like a name: an in-page anchor such as
  `#comment-3` or a flag such as `?debug` is kept;
- a path segment that follows a token route such as `invites`, `reset-password`,
  `verify-email`, `magic-link` or `shared`, as in `/invites/<token>`, unless it is shaped like a name,
  so `/invites/accept/<token>` keeps `accept`. A hash route such as `#/invites/<token>` is
  read the same way.

The URL rules also run over HTML and plain text bodies, inline or saved as resources, where
a path counts wherever it opens a quoted attribute, a tag's text or a word. Character
references in HTML are read as the characters they stand for. An HTML body is also parsed:
the value of a form field or meta tag whose name or id names a credential, and of a
password input, is replaced; every URL attribute is read with the URL rules, relative ones
included; and an inline script, JSON or a JavaScript object literal, has its credential
fields and URLs read with the JSON rules. A tag or script whose credential is too short to
scrub everywhere, or spelled in a form the known-value pass does not match, is rewritten in
place, and a body cut short inside a tag has that tail replaced by the marker.

Each value found that way is then also scrubbed wherever else it appears, beside the known
secrets the caller passes in, including inside bodies inlined as base64, which are decoded
for it whatever their content type. Each is matched in every spelling `secret_spellings`
names, JSON-escaped, HTML-escaped and percent-encoded in either hex case, so a URL or form
body that encoded it does not hide it. Cookie attributes such as `Domain` and `Path`, and
HTTP/2 pseudo-headers such as `:authority`, are never treated as found values, so the host
stays readable. The result is checked before it is returned: if any secret
is still present, or any entry could not be read as the format its name promises, the
scrub raises `TraceScrubError` and writes nothing, and the caller drops the trace rather
than keep an unscrubbed one.

JSON entries are parsed and written back, so a replacement can never break their syntax
and `playwright show-trace` still opens the result.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import html
import json
import pathlib
import re
import zipfile
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Final
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urlencode

__all__ = [
    "CREDENTIAL_HEADERS",
    "MIN_DISCOVERED_LENGTH",
    "SCRUB_MARKER",
    "TraceScrubError",
    "is_credential_header",
    "is_credential_key",
    "is_credential_query_param",
    "scrub_trace",
    "secret_spellings",
]

SCRUB_MARKER: Final = "[redacted]"
MIN_DISCOVERED_LENGTH: Final = 8
CREDENTIAL_HEADERS: Final = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-origin-verify", "x-api-key"}
)

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None

_HEADER_HINT: Final = re.compile(r"token|secret|auth|session|api-?key|signature|verify|password|credential", re.I)
_CREDENTIAL_KEYS: Final = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passcode",
        "secret",
        "token",
        "authorization",
        "cookie",
        "setcookie",
        "apikey",
        "devicecode",
        "usercode",
        "jwt",
        "credential",
        "credentials",
        "sessionid",
        "privatekey",
        "signature",
        "otp",
    }
)
_COOKIE_ATTRIBUTES: Final = frozenset(
    {"domain", "path", "expires", "maxage", "samesite", "priority", "partitioned", "secure", "httponly"}
)
_CREDENTIAL_SUFFIXES: Final = ("token", "secret", "password", "passwd", "apikey", "cookie", "mfaticket")
_KEY_FIELD: Final = "key"
_MIN_MINTED_KEY_LENGTH: Final = 16
_STORAGE_KEYS: Final = frozenset({"localstorage", "sessionstorage"})
_SNAPSHOT_VALUE_KEYS: Final = ("value", "__playwright_value_")
_JSON_LINES_SUFFIXES: Final = (".trace", ".network")
_JSON_SUFFIXES: Final = (".json", ".stacks")
_FORM_MIME: Final = "application/x-www-form-urlencoded"
_HTML_MIMES: Final = ("text/html", "application/xhtml+xml")
_PLAIN_TEXT_MIME: Final = "text/plain"
_NON_ALNUM: Final = re.compile(r"[^a-z0-9]")
_QUERY_CREDENTIAL_KEYS: Final = frozenset(
    {"code", "codeverifier", "key", "sig", "signature", "xamzsignature", "xamzcredential"}
)
_PAIRED_WITH_CODE: Final = "state"
_LOCATION_HEADERS: Final = frozenset({"location", "content-location"})
_QUERY_STRING_KEY: Final = "querystring"
_URL_IN_TEXT: Final = re.compile(r"(?:(?<![a-z0-9+.\-])[a-z0-9+.\-]+://|(?<![^\s(=\"'>])/)[^\s\"'<>]+", re.IGNORECASE)
_HTML_DELIMITER_REFERENCE: Final = re.compile(
    r"(&(?:quot|apos|lt|gt|nbsp|#0*(?:9|10|13|32|34|39|60|62)|#x0*(?:9|a|d|20|22|27|3c|3e));)", re.IGNORECASE
)
_NAME_SHAPE: Final = re.compile(r"[A-Za-z][a-z]{0,23}(?:[-_.](?:[a-z]{1,24}|[0-9]{1,20}))*")
_TOKEN_ROUTES: Final = frozenset(
    {
        "invite",
        "invites",
        "invitation",
        "invitations",
        "accept",
        "join",
        "reset",
        "resetpassword",
        "passwordreset",
        "verify",
        "verifyemail",
        "verification",
        "confirm",
        "confirmemail",
        "confirmation",
        "activate",
        "activation",
        "magic",
        "magiclink",
        "share",
        "shared",
        "unsubscribe",
        "token",
        "tokens",
    }
)
_HASH_ROUTE_PREFIXES: Final = ("/", "!/")
_TRAILING_PUNCTUATION: Final = ".,;:!?)]}"

_BASE64_ENCODING: Final = "base64"
_URL_SAFE_SETS: Final = ("", "-_.!~*'()")
_PERCENT_ESCAPE: Final = re.compile(r"%[0-9A-F]{2}")
_URL_ATTRIBUTES: Final = frozenset(
    {"href", "src", "action", "formaction", "data", "poster", "cite", "ping", "background"}
)
_SRCSET_ATTRIBUTES: Final = frozenset({"srcset", "imagesrcset"})
_FIELD_NAME_ATTRIBUTES: Final = ("name", "id")
_FIELD_VALUE_ATTRIBUTES: Final = ("value", "content")
_REFRESH_URL: Final = re.compile(r"url\s*=\s*['\"]?([^'\"]+)", re.IGNORECASE)
_SCRIPT_STRING_PAIRS: Final = (
    re.compile(r"""["']?([A-Za-z_$][\w$-]*)["']?\s*:\s*"((?:[^"\\]|\\.)*)["]"""),
    re.compile(r"""["']?([A-Za-z_$][\w$-]*)["']?\s*:\s*'((?:[^'\\]|\\.)*)[']"""),
)
_SCRIPT_ESCAPE: Final = re.compile(r"\\(.)")


class TraceScrubError(Exception):
    """A trace could not be scrubbed with certainty, so it must not be kept.

    The message names the entry and the reason, never a value from the trace.
    """


def _normalised(name: str) -> str:
    """A key or header name lowercased with everything but letters and digits removed."""
    return _NON_ALNUM.sub("", name.lower())


def is_credential_key(name: str) -> bool:
    """Whether a JSON field, query or form parameter of this name carries a credential.

    Args:
        name: The key, in any case and with any separators, such as `refresh_token`.

    Returns:
        True for a credential name such as `password`, `token` or `client_secret`, and any
        name ending in token, secret, password, apikey, cookie or mfaticket, such as
        `mfa_ticket`.
    """
    key = _normalised(name)
    return key in _CREDENTIAL_KEYS or key.endswith(_CREDENTIAL_SUFFIXES)


def is_credential_query_param(name: str, *, beside_code: bool = False) -> bool:
    """Whether a URL query, fragment or form parameter of this name carries a credential.

    Args:
        name: The decoded parameter name, in any case, such as `X-Amz-Signature`.
        beside_code: Whether the same query also carries a `code`, which makes `state` part
            of an OAuth callback's credential.

    Returns:
        True for every name `is_credential_key` accepts, for `code`, `code_verifier`, `key`,
        `sig`, `signature`, `X-Amz-Signature` and `X-Amz-Credential`, and for `state` beside
        a `code`.
    """
    key = _normalised(name)
    if beside_code and key == _PAIRED_WITH_CODE:
        return True
    return key in _QUERY_CREDENTIAL_KEYS or is_credential_key(name)


def _looks_like_minted_key(value: JsonValue) -> bool:
    """Whether a `key` field's value is shaped like a minted API key rather than a name or an issue key.

    A minted key is at least `_MIN_MINTED_KEY_LENGTH` characters with no whitespace and both
    letters and digits, so `PLAT-1028`, `created_at` or `theme` stay readable.
    """
    if not isinstance(value, str) or len(value) < _MIN_MINTED_KEY_LENGTH:
        return False
    if any(char.isspace() for char in value):
        return False
    return any(char.isalpha() for char in value) and any(char.isdigit() for char in value)


def is_credential_header(name: str) -> bool:
    """Whether an HTTP header of this name carries a credential.

    Args:
        name: The header name, in any case.

    Returns:
        True for the named credential headers and any whose name says it holds one. An
        HTTP/2 pseudo-header such as `:authority` never is: it names the host, and scrubbing
        it would blank the host across the whole trace.
    """
    lowered = name.strip().lower()
    if lowered.startswith(":"):
        return False
    return lowered in CREDENTIAL_HEADERS or bool(_HEADER_HINT.search(lowered)) or is_credential_key(lowered)


def _is_structured_mime(mime: str) -> bool:
    """Whether a body of this content type is JSON or a form, and so must decode as UTF-8."""
    lowered = mime.lower()
    return "json" in lowered or _FORM_MIME in lowered


def _is_scrubbed_mime(mime: str) -> bool:
    """Whether a body of this content type is scrubbed by its content, not only for known values."""
    lowered = mime.lower()
    return _is_structured_mime(mime) or any(kind in lowered for kind in (*_HTML_MIMES, _PLAIN_TEXT_MIME))


def _is_credential_field(name: str) -> bool:
    """Whether a form field, meta tag or script key with this name carries a credential."""
    return is_credential_key(name) or is_credential_query_param(name)


def _script_string(raw: str) -> str:
    """A JavaScript string literal's body with its backslash escapes read."""
    try:
        decoded = json.loads(f'"{raw}"')
    except ValueError:
        return _SCRIPT_ESCAPE.sub(lambda match: match.group(1), raw)
    return decoded if isinstance(decoded, str) else raw


def _left_for_the_known_pass(raw: str, values: Iterable[str]) -> bool:
    """Whether the known-value pass will replace every value where `raw` holds it.

    It will when each value is long enough to be remembered and `raw` spells it in one of
    the forms that pass matches. A short value, or one written with references or escapes
    that pass does not know, must be replaced in place instead.
    """
    return all(
        len(value) >= MIN_DISCOVERED_LENGTH and any(spelling in raw for spelling in secret_spellings(value))
        for value in values
    )


class _HtmlCredentialFinder(HTMLParser):
    """Reads an HTML body as a browser would and remembers every credential it carries.

    It finds the value of a form field or meta tag whose name or id names a credential, or
    of a password input; every credential in a URL attribute, relative ones included; and
    every credential field or URL in an inline script, whether the script is JSON or a
    JavaScript object literal. What it finds is remembered on the scrubber, so the
    known-value pass replaces it wherever the trace holds it. A tag or script whose
    credential that pass could not replace is queued in `rewrites` to be replaced in place.
    """

    def __init__(self, scrubber: _Scrubber) -> None:
        """Start a finder that remembers credentials on `scrubber`.

        Args:
            scrubber: The scrubber whose found values collect what this reads.
        """
        super().__init__(convert_charrefs=True)
        self._scrubber = scrubber
        self._in_script = False
        self._script: list[str] = []
        self.rewrites: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Remember the credentials one tag's attributes carry.

        Args:
            tag: The tag name, lower-cased.
            attrs: Its attributes, names lower-cased and values with references read.
        """
        self._read_tag(tag, attrs, closing=">")
        if tag == "script":
            self._in_script = True
            self._script = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Read a self-closing tag's attributes like any other tag's.

        Args:
            tag: The tag name, lower-cased.
            attrs: Its attributes.
        """
        self._read_tag(tag, attrs, closing=" />")

    def handle_data(self, data: str) -> None:
        """Collect an inline script's text, which is read whole when the script ends.

        Args:
            data: A run of text between tags.
        """
        if self._in_script:
            self._script.append(data)

    def handle_endtag(self, tag: str) -> None:
        """Read the script that just ended.

        Args:
            tag: The tag name, lower-cased.
        """
        if tag == "script" and self._in_script:
            self._in_script = False
            self._read_script("".join(self._script))

    def close(self) -> None:
        """Finish the body, reading a script that the end of the body cut short."""
        super().close()
        if self._in_script:
            self.handle_endtag("script")

    def _read_tag(self, tag: str, attrs: list[tuple[str, str | None]], *, closing: str) -> None:
        """Remember one tag's credentials, queueing it to be rebuilt when they need it.

        A rebuilt tag keeps every attribute, with each credential replaced by the marker.
        """
        values = {name: value for name, value in attrs if value is not None}
        credential_field = values.get("type", "").lower() == "password" or any(
            _is_credential_field(values.get(attribute, "")) for attribute in _FIELD_NAME_ATTRIBUTES
        )
        refresh = values.get("http-equiv", "").lower() == "refresh"
        noted: list[str] = []
        rebuilt: list[str] = []
        for name, value in attrs:
            if value is None:
                rebuilt.append(f" {name}")
                continue
            with self._scrubber.noting() as pieces:
                scrubbed = self._scrub_attribute(name, value, credential_field=credential_field, refresh=refresh)
            noted.extend(pieces)
            rebuilt.append(f' {name}="{html.escape(scrubbed)}"')
        raw = self.get_starttag_text() or ""
        if noted and not _left_for_the_known_pass(raw, noted):
            self.rewrites[raw] = f"<{tag}{''.join(rebuilt)}{closing}"

    def _scrub_attribute(self, name: str, value: str, *, credential_field: bool, refresh: bool) -> str:
        """One attribute's value with its credentials replaced, remembering each of them."""
        if credential_field and name in _FIELD_VALUE_ATTRIBUTES and value:
            return str(self._scrubber.redact(value))
        if name in _URL_ATTRIBUTES:
            return self._scrubber.scrub_url(value.strip())
        if name in _SRCSET_ATTRIBUTES:
            return ", ".join(
                " ".join([self._scrubber.scrub_url(url), *rest])
                for url, *rest in (candidate.split() or [""] for candidate in value.split(","))
            )
        found = _REFRESH_URL.search(value) if refresh and name == "content" else None
        if found:
            return value.replace(found.group(1), self._scrubber.scrub_url(found.group(1).strip()))
        return value

    def _read_script(self, script: str) -> None:
        """Remember every credential field and URL in one inline script, queueing it when it needs replacing."""
        if not script.strip():
            return
        with self._scrubber.noting() as noted:
            start, end = script.find("{"), script.rfind("}")
            for candidate in (script.strip(), script[start : end + 1] if 0 <= start < end else ""):
                try:
                    parsed: JsonValue = json.loads(candidate)
                except ValueError:
                    continue
                self._scrubber.walk(parsed)
                break
            for pattern in _SCRIPT_STRING_PAIRS:
                for match in pattern.finditer(script):
                    value = _script_string(match.group(2))
                    if _is_credential_field(match.group(1)) and value:
                        self._scrubber.redact(value)
                    else:
                        self._scrubber.walk(value)
        if noted and not _left_for_the_known_pass(script, noted):
            self.rewrites[script] = self._scrubber.marker


@dataclass
class _Scrubber:
    """Walks parsed trace content, replacing credentials and remembering what it replaced."""

    marker: str = SCRUB_MARKER
    found: set[str] = field(default_factory=set)
    mimes: dict[str, str] = field(default_factory=dict)
    _noted: list[str] | None = field(default=None, init=False, repr=False)

    def remember(self, value: str) -> None:
        """Keep a replaced value long enough to be worth scrubbing everywhere else too."""
        if self._noted is not None and value and value != self.marker:
            self._noted.append(value)
        if len(value) >= MIN_DISCOVERED_LENGTH and value != self.marker:
            self.found.add(value)

    @contextlib.contextmanager
    def noting(self) -> Iterator[list[str]]:
        """Collect every value remembered inside the block, whatever its length.

        Yields:
            The list the values are added to, filled once the block ends.
        """
        outer, self._noted = self._noted, []
        try:
            yield self._noted
        finally:
            noted, self._noted = self._noted, outer
            if outer is not None:
                outer.extend(noted)

    def redact(self, value: JsonValue) -> JsonValue:
        """The marker in place of a scalar credential, or a container walked for its own.

        Args:
            value: What sat in a credential position.

        Returns:
            The marker for a string or number, a container with every such leaf replaced,
            and the value unchanged for null and booleans. Only strings are remembered for
            replacement elsewhere: a number long enough to remember is usually a timestamp,
            and replacing it everywhere would only break the trace.
        """
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        if isinstance(value, dict):
            return {key: self.redact(item) for key, item in value.items()}
        if isinstance(value, str):
            self.remember(value)
        return self.marker

    def redact_header(self, value: JsonValue) -> JsonValue:
        """Replace one credential header's value, remembering the credential inside it.

        Args:
            value: The header value, such as `Bearer <token>` or a cookie list.

        Returns:
            The marker.
        """
        if isinstance(value, str):
            for piece in _header_credentials(value):
                self.remember(piece)
        return self.redact(value)

    def walk(self, node: JsonValue) -> JsonValue:
        """Scrub one parsed JSON value, returning the scrubbed copy.

        Args:
            node: Any parsed JSON value.

        Returns:
            The value with every credential position replaced.
        """
        if isinstance(node, list):
            return [self.walk(item) for item in node]
        if isinstance(node, dict):
            return self._walk_object(node)
        if isinstance(node, str):
            return self._scrub_urls_in_text(node)
        return node

    def _scrub_urls_in_text(self, text: str) -> str:
        """Scrub every absolute URL and every path a string holds, wherever in it they sit."""
        if "/" not in text:
            return text
        return _URL_IN_TEXT.sub(lambda match: self.scrub_url(match.group(0)), text)

    def _scrub_html(self, text: str) -> str:
        """Scrub every URL an HTML body holds, reading character references as a browser would.

        The markup is kept as it was apart from the URLs that change. A URL whose own slashes
        are written as references is not rewritten here, but its credential is remembered, so
        the known-value pass replaces it.
        """
        text = self._read_html(text)
        self._scrub_urls_in_text(html.unescape(text))
        pieces = _HTML_DELIMITER_REFERENCE.split(text)
        pieces[::2] = [_URL_IN_TEXT.sub(self._scrub_html_url, piece) for piece in pieces[::2]]
        return "".join(pieces)

    def _read_html(self, text: str) -> str:
        """Remember every credential an HTML body carries, and cut off markup it cannot read.

        A body cut short inside a tag leaves that tag unparsed, so its attributes could hold
        a credential no rule saw. That tail is replaced by the marker rather than kept.

        Returns:
            The body, with an unreadable tail replaced.

        Raises:
            TraceScrubError: The parser could not read the body.
        """
        finder = _HtmlCredentialFinder(self)
        try:
            finder.feed(text)
            tail = finder.rawdata
            finder.close()
        except (AssertionError, ValueError) as error:
            msg = "an HTML body could not be parsed"
            raise TraceScrubError(msg) from error
        for raw, replacement in finder.rewrites.items():
            text = text.replace(raw, replacement)
        if not tail.startswith("<"):
            return text
        if not text.endswith(tail):
            msg = "an HTML body could not be parsed to its end"
            raise TraceScrubError(msg)
        return text[: len(text) - len(tail)] + self.marker

    def _scrub_html_url(self, match: re.Match[str]) -> str:
        """Scrub one URL as HTML writes it, keeping it byte for byte when it holds no credential."""
        url = html.unescape(match.group(0))
        scrubbed = self.scrub_url(url)
        return match.group(0) if scrubbed == url else html.escape(scrubbed)

    def scrub_url(self, url: str) -> str:
        """Replace every credential a URL carries in its path, query and fragment.

        Everything else in the URL is kept byte for byte, so a scrubbed page URL still names
        the same route and still matches the same URL elsewhere in the trace.

        Args:
            url: An absolute or relative URL.

        Returns:
            The URL with each credential parameter's value, each bare token in its query or
            fragment and each token segment of its path replaced by the encoded marker.
        """
        base, hash_mark, fragment = url.partition("#")
        path, question_mark, query = base.partition("?")
        path = self._scrub_path(path)
        if question_mark:
            query = self._scrub_query(query)
        if hash_mark:
            fragment = self._scrub_fragment(fragment)
        return f"{path}{question_mark}{query}{hash_mark}{fragment}"

    def _redact_url_piece(self, piece: str, *, plus_is_space: bool) -> str:
        """Remember one credential piece of a URL in every shape it may take, returning the encoded marker."""
        decoded = unquote_plus(piece) if plus_is_space else unquote(piece)
        if decoded == self.marker:
            return piece
        for shape in (piece, decoded):
            self.remember(shape)
            self.remember(shape.rstrip(_TRAILING_PUNCTUATION))
        return quote(self.marker, safe="")

    def _scrub_path(self, path: str) -> str:
        """Replace each segment of a URL path that follows a token route and is not shaped like a name."""
        start = 0
        scheme_end = path.find("://")
        if scheme_end != -1:
            start = path.find("/", scheme_end + 3)
            if start == -1:
                return path
        kept: list[str] = []
        previous = ""
        for segment in path[start:].split("/"):
            after_token_route = _normalised(unquote(previous)) in _TOKEN_ROUTES
            if after_token_route and segment and not _NAME_SHAPE.fullmatch(segment):
                kept.append(self._redact_url_piece(segment, plus_is_space=False))
            else:
                kept.append(segment)
            previous = segment
        return path[:start] + "/".join(kept)

    def _scrub_fragment(self, fragment: str) -> str:
        """Scrub a URL fragment as a hash route when it is one, and as a query otherwise."""
        prefix = "!" if fragment.startswith("!/") else ""
        if not fragment.startswith(_HASH_ROUTE_PREFIXES):
            return self._scrub_query(fragment)
        route, question_mark, query = fragment.removeprefix(prefix).partition("?")
        if question_mark:
            query = self._scrub_query(query)
        return f"{prefix}{self._scrub_path(route)}{question_mark}{query}"

    def _scrub_query(self, query: str) -> str:
        """Replace the credentials in one `name=value&...` string, keeping its encoding.

        A piece with no `=` is a bare value, such as an invite token carried as the whole
        fragment, and is replaced unless it is shaped like a name.
        """
        pairs = [segment.partition("=") for segment in query.split("&")]
        beside_code = any(_normalised(unquote_plus(name)) == "code" for name, _, _ in pairs)
        kept: list[str] = []
        for name, equals, value in pairs:
            if equals and value and is_credential_query_param(unquote_plus(name), beside_code=beside_code):
                kept.append(f"{name}{equals}{self._redact_url_piece(value, plus_is_space=True)}")
            elif not equals and name and not _NAME_SHAPE.fullmatch(name):
                kept.append(self._redact_url_piece(name, plus_is_space=True))
            else:
                kept.append(f"{name}{equals}{value}")
        return "&".join(kept)

    def _scrub_query_string(self, entries: list[JsonValue]) -> list[JsonValue]:
        """Scrub a network entry's `queryString` list of `{name, value}` parameters."""
        names = [entry.get("name") for entry in entries if isinstance(entry, dict)]
        beside_code = any(isinstance(name, str) and _normalised(name) == "code" for name in names)
        scrubbed: list[JsonValue] = []
        for entry in entries:
            if not isinstance(entry, dict):
                scrubbed.append(self.walk(entry))
                continue
            walked = self._walk_object(entry)
            name = entry.get("name")
            if isinstance(name, str) and "value" in entry and is_credential_query_param(name, beside_code=beside_code):
                walked["value"] = self.redact(entry["value"])
            scrubbed.append(walked)
        return scrubbed

    def _scrub_header(self, name: str, value: JsonValue) -> JsonValue:
        """Scrub one header's value by its name: a credential replaced, a location's URL scrubbed."""
        if is_credential_header(name):
            return self.redact_header(value)
        if name.strip().lower() in _LOCATION_HEADERS and isinstance(value, str):
            return self.scrub_url(value)
        return self.walk(value)

    def _walk_object(self, node: dict[str, JsonValue]) -> dict[str, JsonValue]:
        """Scrub one JSON object by the rules its keys and shape call for."""
        scrubbed: dict[str, JsonValue] = {}
        for key, value in node.items():
            scrubbed[key] = self._walk_member(key, value)
        name = node.get("name")
        if isinstance(name, str) and "value" in node:
            if is_credential_header(name) or is_credential_key(name):
                scrubbed["value"] = self.redact_header(node["value"])
            elif name.strip().lower() in _LOCATION_HEADERS:
                scrubbed["value"] = self._scrub_header(name, node["value"])
        kind = node.get("type")
        if isinstance(kind, str) and kind.lower() == "password":
            for key in _SNAPSHOT_VALUE_KEYS:
                if key in node:
                    scrubbed[key] = self.redact(node[key])
        text, mime = node.get("text"), node.get("mimeType")
        if isinstance(text, str) and isinstance(mime, str):
            scrubbed["text"] = self._scrub_inline_body(text, mime, base64_encoded=node.get("encoding") == "base64")
        self._note_resource(node)
        return scrubbed

    def _walk_member(self, key: str, value: JsonValue) -> JsonValue:
        """Scrub one member of an object, by its key."""
        lowered = _normalised(key)
        if lowered == "cookies" and isinstance(value, list):
            return [self._redact_entry_value(item) for item in value]
        if lowered in _STORAGE_KEYS and isinstance(value, list):
            return [self._redact_entry_value(item) for item in value]
        if lowered == "headers" and isinstance(value, dict):
            return {name: self._scrub_header(name, item) for name, item in value.items()}
        if lowered == _QUERY_STRING_KEY and isinstance(value, list):
            return self._scrub_query_string(value)
        if is_credential_key(key) or (lowered == _KEY_FIELD and _looks_like_minted_key(value)):
            return self.redact(value)
        return self.walk(value)

    def _redact_entry_value(self, item: JsonValue) -> JsonValue:
        """Replace the `value` of a cookie or storage entry, walking the rest of it."""
        if not isinstance(item, dict):
            return self.walk(item)
        scrubbed = self._walk_object(item)
        if "value" in item:
            scrubbed["value"] = self.redact(item["value"])
        return scrubbed

    def _note_resource(self, node: Mapping[str, JsonValue]) -> None:
        """Record the MIME type of a body Playwright saved as a resource, by its file name."""
        mime = node.get("mimeType")
        if not isinstance(mime, str):
            return
        for key in ("_sha1", "_file"):
            name = node.get(key)
            if isinstance(name, str) and name:
                self.mimes[name.removeprefix("resources/")] = mime

    def _scrub_inline_body(self, text: str, mime: str, *, base64_encoded: bool) -> str:
        """Scrub a body carried inline in a network entry, decoding it first if it is base64.

        Raises:
            TraceScrubError: The body is base64 that does not decode, or a JSON or form body
                that is not text or does not parse.
        """
        if not base64_encoded:
            return self.scrub_body_text(text, mime)
        if not _is_scrubbed_mime(mime):
            return text
        try:
            decoded = base64.b64decode(text, validate=True)
            scrubbed = self.scrub_body_bytes(decoded, mime)
        except (binascii.Error, UnicodeDecodeError) as error:
            msg = f"a base64 body declared as {mime} does not decode to text"
            raise TraceScrubError(msg) from error
        if scrubbed == decoded:
            return text
        return base64.b64encode(scrubbed).decode()

    def scrub_body_bytes(self, raw: bytes, mime: str) -> bytes:
        """Scrub one body as it was sent, by its content type.

        An HTML or plain text body that is not UTF-8 is read as Latin-1, which maps every byte
        to one character, so a page in an older encoding is scrubbed rather than refused.

        Args:
            raw: The body's bytes.
            mime: Its content type.

        Returns:
            The scrubbed body in the encoding it was read in.

        Raises:
            UnicodeDecodeError: A body of any other type is not UTF-8.
            TraceScrubError: The body says it is JSON and does not parse.
        """
        encoding = "utf-8"
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            if _is_structured_mime(mime):
                raise
            encoding = "latin-1"
            text = raw.decode(encoding)
        return self.scrub_body_text(text, mime).encode(encoding, "xmlcharrefreplace")

    def scrub_body_text(self, text: str, mime: str) -> str:
        """Scrub one request or response body by its content type.

        Args:
            text: The body.
            mime: Its content type.

        Returns:
            The body with every credential field replaced. A JSON body is parsed and written
            back, a form body is parsed and encoded back, and an HTML or plain text body has
            the credentials in its URLs replaced in place.

        Raises:
            TraceScrubError: The body says it is JSON and does not parse.
        """
        lowered = mime.lower()
        if "json" in lowered:
            if not text.strip():
                return text
            try:
                parsed: JsonValue = json.loads(text)
            except ValueError as error:
                msg = f"a body declared as {mime} is not JSON"
                raise TraceScrubError(msg) from error
            return json.dumps(self.walk(parsed), ensure_ascii=False)
        if _FORM_MIME in lowered:
            pairs = parse_qsl(text, keep_blank_values=True)
            beside_code = any(_normalised(key) == "code" for key, _ in pairs)
            return urlencode([(key, self._form_value(key, value, beside_code=beside_code)) for key, value in pairs])
        if any(html_mime in lowered for html_mime in _HTML_MIMES):
            return self._scrub_html(text)
        if _PLAIN_TEXT_MIME in lowered:
            return self._scrub_urls_in_text(text)
        return text

    def _form_value(self, key: str, value: str, *, beside_code: bool) -> str:
        """One form field's value, replaced when its name carries a credential."""
        if not is_credential_query_param(key, beside_code=beside_code):
            return value
        self.remember(value)
        return self.marker


def _header_credentials(value: str) -> list[str]:
    """The credentials inside a credential header's value, beside the whole value.

    Args:
        value: The header value: a scheme and token, a `Cookie` list or `Set-Cookie` lines.

    Returns:
        The whole value, the token after an auth scheme, and every cookie value, but not a
        `Set-Cookie` attribute such as `Domain` or `Path`, whose value is no secret and
        appears all over the trace.
    """
    pieces = [value]
    for line in value.splitlines():
        words = line.split()
        if len(words) == 2:
            pieces.append(words[1])
        for segment in line.split(";"):
            name, separator, cookie_value = segment.partition("=")
            if separator and _normalised(name) not in _COOKIE_ATTRIBUTES:
                pieces.append(cookie_value.strip().strip('"'))
    return pieces


def _hex_escaped(character: str) -> str:
    """The character's UTF-8 bytes, each written as an upper-case percent escape."""
    return "".join(f"%{byte:02X}" for byte in character.encode())


def _percent_encoded_everywhere(value: str) -> str:
    """The value with every character but an ASCII letter or digit percent-encoded, as UTF-8."""
    return "".join(
        character if character.isascii() and character.isalnum() else _hex_escaped(character) for character in value
    )


def _url_spellings(value: str) -> set[str]:
    """The value as URL and form encoders write it, in upper- and lower-case hex."""
    upper = {quote(value, safe=safe) for safe in _URL_SAFE_SETS}
    upper |= {quote_plus(value, safe=safe) for safe in _URL_SAFE_SETS}
    everywhere = _percent_encoded_everywhere(value)
    upper |= {everywhere, everywhere.replace("%20", "+")}
    lower = {_PERCENT_ESCAPE.sub(lambda match: match.group().lower(), spelling) for spelling in upper}
    return upper | lower


def secret_spellings(value: str) -> frozenset[str]:
    """Every spelling of one secret that a trace can carry.

    The forms match the org's e2e artifact scrub, so the two scrubbers agree on what a
    secret looks like.

    Args:
        value: The secret. An empty one has no spellings.

    Returns:
        The value as typed; as JSON escapes it, with and without ASCII escapes; as HTML and
        XML escape it; and percent-encoded the ways URL and form encoders write it: with
        `+` or `%20` for a space, with `~` and the other unreserved marks left alone or
        encoded, and in upper- or lower-case hex.
    """
    if not value:
        return frozenset()
    escaped = html.escape(value)
    spellings = {
        value,
        json.dumps(value)[1:-1],
        json.dumps(value, ensure_ascii=False)[1:-1],
        html.escape(value, quote=False),
        escaped,
        escaped.replace("&#x27;", "&#39;"),
        html.escape(value, quote=False).replace('"', "&quot;"),
    }
    return frozenset(spellings | _url_spellings(value))


def _known_shapes(secrets: Iterable[str]) -> list[str]:
    """Every spelling of the secrets in parsed text, longest first, so none leaves a fragment."""
    shapes = {shape for secret in secrets for shape in secret_spellings(secret)}
    return sorted(shapes, key=lambda shape: (-len(shape), shape))


def _byte_needles(secrets: Iterable[str]) -> list[bytes]:
    """Every spelling of the secrets as UTF-8 bytes, longest first."""
    return [shape.encode() for shape in _known_shapes(secrets)]


def _decoded_body(node: Mapping[str, JsonValue]) -> bytes | None:
    """The bytes of a body inlined as base64, or None when the object carries no such body.

    Raises:
        TraceScrubError: The object says its `text` is base64 and it does not decode.
    """
    text = node.get("text")
    if node.get("encoding") != _BASE64_ENCODING or not isinstance(text, str):
        return None
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error as error:
        msg = "an inline body declared as base64 does not decode"
        raise TraceScrubError(msg) from error


def _replace_known(node: JsonValue, shapes: Collection[str], needles: Collection[bytes], marker: str) -> JsonValue:
    """Replace every known secret inside every string, key and base64 body of a parsed value.

    A body Playwright inlined as base64 is decoded, replaced byte for byte and encoded again,
    whatever its content type, so a secret in an HTML or binary body cannot hide behind the
    encoding.

    Raises:
        TraceScrubError: A body declared as base64 does not decode.
    """
    if isinstance(node, str):
        for shape in shapes:
            node = node.replace(shape, marker)
        return node
    if isinstance(node, list):
        return [_replace_known(item, shapes, needles, marker) for item in node]
    if not isinstance(node, dict):
        return node
    replaced: dict[str, JsonValue] = {
        str(_replace_known(key, shapes, needles, marker)): _replace_known(value, shapes, needles, marker)
        for key, value in node.items()
    }
    body = _decoded_body(node)
    if body is not None:
        scrubbed = body
        for needle in needles:
            scrubbed = scrubbed.replace(needle, marker.encode())
        replaced["text"] = node["text"] if scrubbed == body else base64.b64encode(scrubbed).decode()
    return replaced


def _decoded_bodies(node: JsonValue) -> Iterable[bytes]:
    """Every body inlined as base64 anywhere in a parsed value, decoded.

    Yields:
        Each decoded body, so the leftover check sees through the encoding.

    Raises:
        TraceScrubError: A body declared as base64 does not decode.
    """
    if isinstance(node, list):
        for item in node:
            yield from _decoded_bodies(item)
    elif isinstance(node, dict):
        body = _decoded_body(node)
        if body is not None:
            yield body
        for value in node.values():
            yield from _decoded_bodies(value)


@dataclass
class _Entry:
    """One zip entry, parsed where its name says it is JSON."""

    info: zipfile.ZipInfo
    raw: bytes
    documents: list[JsonValue] | None = None
    single: bool = False


def _parse(info: zipfile.ZipInfo, raw: bytes) -> _Entry:
    """Read one entry, as JSON lines, one JSON document, or opaque bytes by its name.

    Raises:
        TraceScrubError: The name promises JSON and the content does not parse.
    """
    name = info.filename
    try:
        if name.endswith(_JSON_LINES_SUFFIXES):
            lines = [line for line in raw.decode("utf-8").splitlines() if line.strip()]
            return _Entry(info, raw, [json.loads(line) for line in lines])
        if name.endswith(_JSON_SUFFIXES):
            if not raw.strip():
                return _Entry(info, raw)
            return _Entry(info, raw, [json.loads(raw.decode("utf-8"))], single=True)
    except (UnicodeDecodeError, ValueError) as error:
        msg = f"the trace entry {name} is not the JSON its name promises"
        raise TraceScrubError(msg) from error
    return _Entry(info, raw)


def _serialise(entry: _Entry) -> bytes:
    """Write a parsed entry back in the shape it was read in."""
    if entry.documents is None:
        return entry.raw
    if entry.single:
        return json.dumps(entry.documents[0], ensure_ascii=False).encode()
    lines = (json.dumps(line, ensure_ascii=False, separators=(",", ":")) for line in entry.documents)
    return "".join(f"{line}\n" for line in lines).encode()


def _scrub_resource(entry: _Entry, scrubber: _Scrubber) -> None:
    """Scrub a body saved as a resource, by the MIME type the network log gave it."""
    if entry.documents is not None or not entry.info.filename.startswith("resources/"):
        return
    mime = scrubber.mimes.get(entry.info.filename.removeprefix("resources/"), "")
    if not _is_scrubbed_mime(mime):
        return
    try:
        entry.raw = scrubber.scrub_body_bytes(entry.raw, mime)
    except UnicodeDecodeError as error:
        msg = f"the trace entry {entry.info.filename} is declared as {mime} and is not text"
        raise TraceScrubError(msg) from error
    except TraceScrubError as error:
        msg = f"the trace entry {entry.info.filename} is declared as {mime} and does not parse"
        raise TraceScrubError(msg) from error


def _copied_info(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    """A `ZipInfo` carrying the original entry's name, timestamp and mode, sized afresh."""
    copied = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    copied.compress_type = zipfile.ZIP_DEFLATED
    copied.external_attr = info.external_attr
    copied.internal_attr = info.internal_attr
    copied.create_system = info.create_system
    return copied


def scrub_trace(
    source: str | pathlib.Path,
    destination: str | pathlib.Path,
    secrets: Collection[str] = (),
    marker: str = SCRUB_MARKER,
) -> frozenset[str]:
    """Copy a Playwright trace zip to `destination` with every credential replaced.

    Args:
        source: The raw trace zip.
        destination: Where the scrubbed copy is written. Nothing is written there unless the
            whole scrub succeeds.
        secrets: Values known to be secret, such as typed passwords and gate cookies, which
            are replaced wherever they appear. Empty ones are ignored.
        marker: What each credential is replaced with.

    Returns:
        Every value that was found in a credential position, so a caller can mask or assert
        on them. The known secrets are not repeated in it.

    Raises:
        TraceScrubError: An entry could not be read as the format its name promises, or a
            secret was still present after the scrub.
    """
    scrubber = _Scrubber(marker=marker)
    with zipfile.ZipFile(source) as reader:
        entries = [_parse(info, reader.read(info.filename)) for info in reader.infolist()]
    for entry in entries:
        if entry.documents is not None:
            entry.documents = [scrubber.walk(document) for document in entry.documents]
    for entry in entries:
        _scrub_resource(entry, scrubber)

    everything = {*secrets, *scrubber.found}
    shapes = _known_shapes(everything)
    needles = _byte_needles(everything)
    encoded = marker.encode()
    written: list[tuple[zipfile.ZipInfo, bytes]] = []
    for entry in entries:
        if entry.documents is not None:
            entry.documents = [_replace_known(document, shapes, needles, marker) for document in entry.documents]
            data = _serialise(entry)
            bodies = [body for document in entry.documents for body in _decoded_bodies(document)]
            if any(needle in body for body in bodies for needle in needles):
                msg = f"a secret is still present in a base64 body in the trace entry {entry.info.filename}"
                raise TraceScrubError(msg)
        else:
            data = entry.raw
            for needle in needles:
                data = data.replace(needle, encoded)
        if any(needle in data for needle in needles):
            msg = f"a secret is still present in the trace entry {entry.info.filename} after scrubbing"
            raise TraceScrubError(msg)
        written.append((entry.info, data))

    target = pathlib.Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as writer:
        for info, data in written:
            writer.writestr(_copied_info(info), data)
    return frozenset(scrubber.found - set(secrets))
