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
  `id_token`, `token`, `password` or `client_secret`, matched case-insensitively at any
  depth, in the trace events, in inline bodies and in the JSON or form bodies saved as
  resources;
- the value of a password input in a DOM snapshot.

Each value found that way is then also scrubbed wherever else it appears, beside the known
secrets the caller passes in. The result is checked before it is returned: if any secret
is still present, or any entry could not be read as the format its name promises, the
scrub raises `TraceScrubError` and writes nothing, and the caller drops the trace rather
than keep an unscrubbed one.

JSON entries are parsed and written back, so a replacement can never break their syntax
and `playwright show-trace` still opens the result.
"""

from __future__ import annotations

import base64
import binascii
import json
import pathlib
import re
import zipfile
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Final
from urllib.parse import parse_qsl, urlencode

__all__ = [
    "CREDENTIAL_HEADERS",
    "MIN_DISCOVERED_LENGTH",
    "SCRUB_MARKER",
    "TraceScrubError",
    "is_credential_header",
    "is_credential_key",
    "scrub_trace",
]

SCRUB_MARKER: Final = "[redacted]"
MIN_DISCOVERED_LENGTH: Final = 8
CREDENTIAL_HEADERS: Final = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-origin-verify", "x-api-key"}
)

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None

_HEADER_HINT: Final = re.compile(r"token|secret|auth|session|api-?key|signature|verify|password|credential", re.I)
_CREDENTIAL_KEYS: Final = frozenset(
    {"password", "passwd", "pwd", "passcode", "secret", "token", "authorization", "cookie", "setcookie", "apikey"}
)
_CREDENTIAL_SUFFIXES: Final = ("token", "secret", "password", "passwd", "apikey", "cookie")
_STORAGE_KEYS: Final = frozenset({"localstorage", "sessionstorage"})
_SNAPSHOT_VALUE_KEYS: Final = ("value", "__playwright_value_")
_JSON_LINES_SUFFIXES: Final = (".trace", ".network")
_JSON_SUFFIXES: Final = (".json", ".stacks")
_FORM_MIME: Final = "application/x-www-form-urlencoded"
_NON_ALNUM: Final = re.compile(r"[^a-z0-9]")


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
        name ending in token, secret, password, apikey or cookie.
    """
    key = _normalised(name)
    return key in _CREDENTIAL_KEYS or key.endswith(_CREDENTIAL_SUFFIXES)


def is_credential_header(name: str) -> bool:
    """Whether an HTTP header of this name carries a credential.

    Args:
        name: The header name, in any case.

    Returns:
        True for the named credential headers and any whose name says it holds one.
    """
    lowered = name.strip().lower()
    return lowered in CREDENTIAL_HEADERS or bool(_HEADER_HINT.search(lowered)) or is_credential_key(lowered)


@dataclass
class _Scrubber:
    """Walks parsed trace content, replacing credentials and remembering what it replaced."""

    marker: str = SCRUB_MARKER
    found: set[str] = field(default_factory=set)
    mimes: dict[str, str] = field(default_factory=dict)

    def remember(self, value: str) -> None:
        """Keep a replaced value long enough to be worth scrubbing everywhere else too."""
        if len(value) >= MIN_DISCOVERED_LENGTH and value != self.marker:
            self.found.add(value)

    def redact(self, value: JsonValue) -> JsonValue:
        """The marker in place of a scalar credential, or a container walked for its own.

        Args:
            value: What sat in a credential position.

        Returns:
            The marker for a string or number, the walked container for a list or object,
            and the value unchanged for null and booleans.
        """
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, (dict, list)):
            return self.walk(value)
        self.remember(str(value))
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
        return node

    def _walk_object(self, node: dict[str, JsonValue]) -> dict[str, JsonValue]:
        """Scrub one JSON object by the rules its keys and shape call for."""
        scrubbed: dict[str, JsonValue] = {}
        for key, value in node.items():
            scrubbed[key] = self._walk_member(key, value)
        name = node.get("name")
        if isinstance(name, str) and "value" in node and (is_credential_header(name) or is_credential_key(name)):
            scrubbed["value"] = self.redact_header(node["value"])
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
            return {
                name: self.redact_header(item) if is_credential_header(name) else self.walk(item)
                for name, item in value.items()
            }
        if is_credential_key(key):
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
            TraceScrubError: The body is base64 that does not decode to text, or a JSON body
                that does not parse.
        """
        if not base64_encoded:
            return self.scrub_body_text(text, mime)
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError) as error:
            if "json" in mime.lower() or _FORM_MIME in mime.lower():
                msg = f"a base64 body declared as {mime} does not decode to text"
                raise TraceScrubError(msg) from error
            return text
        scrubbed = self.scrub_body_text(decoded, mime)
        if scrubbed == decoded:
            return text
        return base64.b64encode(scrubbed.encode()).decode()

    def scrub_body_text(self, text: str, mime: str) -> str:
        """Scrub one request or response body by its content type.

        Args:
            text: The body.
            mime: Its content type.

        Returns:
            The body with every credential field replaced. A JSON body is parsed and written
            back, and a form body is parsed and encoded back.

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
            return urlencode([(key, self._form_value(key, value)) for key, value in pairs])
        return text

    def _form_value(self, key: str, value: str) -> str:
        """One form field's value, replaced when its name carries a credential."""
        if not is_credential_key(key):
            return value
        self.remember(value)
        return self.marker


def _header_credentials(value: str) -> list[str]:
    """The credentials inside a credential header's value, beside the whole value.

    Args:
        value: The header value: a scheme and token, a `Cookie` list or `Set-Cookie` lines.

    Returns:
        The whole value, the token after an auth scheme, and every cookie value.
    """
    pieces = [value]
    for line in value.splitlines():
        words = line.split()
        if len(words) == 2:
            pieces.append(words[1])
        for segment in line.split(";"):
            _, separator, cookie_value = segment.partition("=")
            if separator:
                pieces.append(cookie_value.strip().strip('"'))
    return pieces


def _known_shapes(secrets: Iterable[str]) -> list[str]:
    """The secrets as they would appear in parsed text, longest first, so none leaves a fragment."""
    return sorted({secret for secret in secrets if secret}, key=lambda secret: (-len(secret), secret))


def _byte_needles(secrets: Iterable[str]) -> list[bytes]:
    """Each secret as raw text and as JSON escapes it, longest first."""
    shapes = {
        shape.encode()
        for value in secrets
        if value
        for shape in (value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1])
    }
    return sorted(shapes, key=lambda shape: (-len(shape), shape))


def _replace_known(node: JsonValue, shapes: Collection[str], marker: str) -> JsonValue:
    """Replace every known secret inside every string and key of a parsed value."""
    if isinstance(node, str):
        for shape in shapes:
            node = node.replace(shape, marker)
        return node
    if isinstance(node, list):
        return [_replace_known(item, shapes, marker) for item in node]
    if isinstance(node, dict):
        return {
            str(_replace_known(key, shapes, marker)): _replace_known(value, shapes, marker)
            for key, value in node.items()
        }
    return node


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
    if _FORM_MIME not in mime.lower() and "json" not in mime.lower():
        return
    try:
        text = entry.raw.decode("utf-8")
    except UnicodeDecodeError as error:
        msg = f"the trace entry {entry.info.filename} is declared as {mime} and is not text"
        raise TraceScrubError(msg) from error
    try:
        entry.raw = scrubber.scrub_body_text(text, mime).encode()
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
            entry.documents = [_replace_known(document, shapes, marker) for document in entry.documents]
            data = _serialise(entry)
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
