"""Tests for `scrub_trace`, which copies a Playwright trace with every credential replaced.

The traces here are built by hand in the shapes Playwright writes: `trace.trace` and
`trace.network` as JSON lines, request and response bodies as `resources/` files named in
the network entries, and snapshots carrying input values. Every value is made up. One case
at the end records a real trace from a local page with Chromium and loads the scrubbed copy
in Playwright's own trace viewer; it skips where no Chromium is installed.
"""

from __future__ import annotations

import base64
import functools
import http.server
import json
import pathlib
import shutil
import threading
import zipfile
from collections.abc import Iterator, Mapping
from typing import Any

import pytest

from webbpulse.e2e.trace_scrub import (
    SCRUB_MARKER,
    TraceScrubError,
    is_credential_header,
    is_credential_key,
    is_credential_query_param,
    scrub_trace,
    secret_spellings,
)

ACCESS = "synthetic-access-token-value"
REFRESH = "synthetic-refresh-token-value"
COOKIE = "synthetic-cookie-value-123"
GATE = "synthetic-gate-header-value"
PASSWORD = "synthetic-Password-1!"
REQUEST_BODY = "req0000000000000000000000000000000000000.json"
RESPONSE_BODY = "res0000000000000000000000000000000000000.json"


def jsonl(*documents: Any) -> bytes:
    """Encode documents as JSON lines, the way Playwright writes its event files."""
    return "".join(json.dumps(document) + "\n" for document in documents).encode()


def write_trace(path: pathlib.Path, entries: Mapping[str, bytes]) -> pathlib.Path:
    """Write a trace zip holding `entries` and return its path."""
    with zipfile.ZipFile(path, "w") as writer:
        for name, data in entries.items():
            writer.writestr(name, data)
    return path


def read_trace(path: pathlib.Path) -> dict[str, bytes]:
    """Every entry of a trace zip, by name."""
    with zipfile.ZipFile(path) as reader:
        return {name: reader.read(name) for name in reader.namelist()}


def login_exchange() -> dict[str, bytes]:
    """A trace of one sign-in: the request, the token response and the cookie it set."""
    network = {
        "type": "resource-snapshot",
        "snapshot": {
            "request": {
                "method": "POST",
                "url": "https://app.example.invalid/api/auth/login",
                "headers": [
                    {"name": "Authorization", "value": f"Bearer {ACCESS}"},
                    {"name": "Cookie", "value": f"refresh={COOKIE}; theme=dark"},
                    {"name": "Proxy-Authorization", "value": f"Basic {GATE}x"},
                    {"name": "X-Origin-Verify", "value": GATE},
                    {"name": "Accept", "value": "application/json"},
                ],
                "cookies": [{"name": "refresh", "value": COOKIE}],
                "postData": {"mimeType": "application/json", "_file": f"resources/{REQUEST_BODY}"},
            },
            "response": {
                "status": 200,
                "headers": [
                    {"name": "Set-Cookie", "value": f"refresh={COOKIE}; Path=/; HttpOnly"},
                    {"name": "Content-Type", "value": "application/json"},
                ],
                "cookies": [{"name": "refresh", "value": COOKIE, "httpOnly": True}],
                "content": {"mimeType": "application/json", "_file": f"resources/{RESPONSE_BODY}"},
            },
        },
    }
    return {
        "trace.trace": jsonl({"type": "context-options", "title": "sign in"}),
        "trace.network": jsonl(network),
        f"resources/{REQUEST_BODY}": json.dumps({"email": "e2e@example.invalid", "Password": PASSWORD}).encode(),
        f"resources/{RESPONSE_BODY}": json.dumps(
            {"data": {"session": {"Access_Token": ACCESS, "refreshToken": REFRESH}}, "user": {"id": "u1"}}
        ).encode(),
    }


@pytest.fixture
def scrubbed(tmp_path: pathlib.Path) -> dict[str, bytes]:
    """The sign-in trace after a scrub with no known secrets."""
    source = write_trace(tmp_path / "raw.zip", login_exchange())
    scrub_trace(source, tmp_path / "out.zip")
    return read_trace(tmp_path / "out.zip")


class TestCredentialNames:
    """Which names count as credentials."""

    @pytest.mark.parametrize(
        "name",
        [
            "access_token",
            "Refresh-Token",
            "id_token",
            "token",
            "PASSWORD",
            "client_secret",
            "apiKey",
            "set_cookie",
            "device_code",
            "userCode",
            "jwt",
            "credential",
            "Credentials",
            "session_id",
            "private_key",
            "signature",
            "OTP",
        ],
    )
    def test_token_and_password_keys_are_credentials(self, name: str) -> None:
        """A key is matched however it is cased or punctuated."""
        assert is_credential_key(name)

    @pytest.mark.parametrize("name", ["email", "user", "token_type", "expires_in", "id"])
    def test_ordinary_keys_are_not(self, name: str) -> None:
        """Fields a debugger needs stay readable."""
        assert not is_credential_key(name)

    @pytest.mark.parametrize(
        "name", ["Authorization", "cookie", "Set-Cookie", "proxy-authorization", "X-Origin-Verify", "X-Session-Id"]
    )
    def test_credential_headers(self, name: str) -> None:
        """The credential headers and the gate-style headers are matched."""
        assert is_credential_header(name)

    @pytest.mark.parametrize("name", ["Accept", "Content-Type", "User-Agent"])
    def test_ordinary_headers_are_not(self, name: str) -> None:
        """Headers that carry no credential stay readable."""
        assert not is_credential_header(name)


class TestStructuralScrub:
    """Credentials are found by where they sit, with no value known in advance."""

    def test_no_credential_survives_anywhere(self, scrubbed: dict[str, bytes]) -> None:
        """Not one of the session's values is left in any entry."""
        for data in scrubbed.values():
            for value in (ACCESS, REFRESH, COOKIE, GATE, PASSWORD):
                assert value.encode() not in data

    def test_credential_headers_are_replaced_and_others_kept(self, scrubbed: dict[str, bytes]) -> None:
        """Each credential header reads as the marker, and Accept is untouched."""
        (line,) = scrubbed["trace.network"].splitlines()
        snapshot = json.loads(line)["snapshot"]
        request = {header["name"]: header["value"] for header in snapshot["request"]["headers"]}
        response = {header["name"]: header["value"] for header in snapshot["response"]["headers"]}
        for name in ("Authorization", "Cookie", "Proxy-Authorization", "X-Origin-Verify"):
            assert request[name] == SCRUB_MARKER
        assert request["Accept"] == "application/json"
        assert response["Set-Cookie"] == SCRUB_MARKER
        assert response["Content-Type"] == "application/json"
        assert snapshot["request"]["cookies"] == [{"name": "refresh", "value": SCRUB_MARKER}]
        assert snapshot["response"]["cookies"][0]["value"] == SCRUB_MARKER

    def test_token_fields_are_replaced_at_any_depth(self, scrubbed: dict[str, bytes]) -> None:
        """Nested, oddly cased token keys are replaced and the rest of the body kept."""
        body = json.loads(scrubbed[f"resources/{RESPONSE_BODY}"])
        assert body == {
            "data": {"session": {"Access_Token": SCRUB_MARKER, "refreshToken": SCRUB_MARKER}},
            "user": {"id": "u1"},
        }
        request = json.loads(scrubbed[f"resources/{REQUEST_BODY}"])
        assert request == {"email": "e2e@example.invalid", "Password": SCRUB_MARKER}

    def test_found_credentials_are_returned(self, tmp_path: pathlib.Path) -> None:
        """The caller learns which values were scrubbed, to mask them or assert on them."""
        source = write_trace(tmp_path / "raw.zip", login_exchange())
        found = scrub_trace(source, tmp_path / "out.zip")
        assert {ACCESS, REFRESH, COOKIE, GATE, PASSWORD} <= found

    def test_a_discovered_value_is_scrubbed_where_nothing_marks_it(self, tmp_path: pathlib.Path) -> None:
        """A token found in a header is also replaced in a log line and a page snapshot."""
        entries = login_exchange()
        entries["trace.trace"] = jsonl({"type": "log", "message": f"fetched with {ACCESS}"})
        entries["resources/page.html"] = f"<p>{REFRESH}</p>".encode()
        source = write_trace(tmp_path / "raw.zip", entries)
        scrub_trace(source, tmp_path / "out.zip")
        out = read_trace(tmp_path / "out.zip")
        assert json.loads(out["trace.trace"]) == {"type": "log", "message": f"fetched with {SCRUB_MARKER}"}
        assert out["resources/page.html"] == f"<p>{SCRUB_MARKER}</p>".encode()

    def test_a_form_body_has_its_credential_fields_replaced(self, tmp_path: pathlib.Path) -> None:
        """An inline form-encoded post keeps its other fields."""
        network = {
            "snapshot": {
                "request": {
                    "postData": {
                        "mimeType": "application/x-www-form-urlencoded",
                        "text": f"username=e2e&password={PASSWORD}",
                    }
                }
            }
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl(network)})
        scrub_trace(source, tmp_path / "out.zip")
        post = json.loads(read_trace(tmp_path / "out.zip")["trace.network"])["snapshot"]["request"]["postData"]
        assert post["text"] == "username=e2e&password=%5Bredacted%5D"

    def test_a_base64_inline_json_body_is_decoded_and_scrubbed(self, tmp_path: pathlib.Path) -> None:
        """A body Playwright inlined as base64 is scrubbed and re-encoded."""
        body = base64.b64encode(json.dumps({"id_token": ACCESS}).encode()).decode()
        network = {
            "snapshot": {"response": {"content": {"mimeType": "application/json", "encoding": "base64", "text": body}}}
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl(network)})
        scrub_trace(source, tmp_path / "out.zip")
        content = json.loads(read_trace(tmp_path / "out.zip")["trace.network"])["snapshot"]["response"]["content"]
        assert json.loads(base64.b64decode(content["text"])) == {"id_token": SCRUB_MARKER}

    def test_storage_state_and_context_cookies_are_replaced(self, tmp_path: pathlib.Path) -> None:
        """A context snapshot's cookies and storage hold no values afterwards."""
        state = {
            "type": "after",
            "result": {
                "cookies": [{"name": "theme", "value": "dark-mode-value"}],
                "origins": [
                    {"origin": "https://app.example.invalid", "localStorage": [{"name": "session", "value": REFRESH}]}
                ],
            },
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": jsonl(state)})
        scrub_trace(source, tmp_path / "out.zip")
        result = json.loads(read_trace(tmp_path / "out.zip")["trace.trace"])["result"]
        assert result["cookies"][0]["value"] == SCRUB_MARKER
        assert result["origins"][0]["localStorage"][0]["value"] == SCRUB_MARKER

    def test_a_password_input_in_a_snapshot_is_replaced(self, tmp_path: pathlib.Path) -> None:
        """The value Playwright records on a password input is gone."""
        node = {"type": "password", "__playwright_value_": PASSWORD, "id": "pw"}
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": jsonl({"type": "frame-snapshot", "node": node})})
        scrub_trace(source, tmp_path / "out.zip")
        out = json.loads(read_trace(tmp_path / "out.zip")["trace.trace"])["node"]
        assert out == {"type": "password", "__playwright_value_": SCRUB_MARKER, "id": "pw"}


class TestKnownValues:
    """Values the caller names are replaced wherever they appear."""

    def test_a_known_value_is_replaced_in_text_and_binary_entries(self, tmp_path: pathlib.Path) -> None:
        """A typed password in a step's parameters and in an opaque file is replaced."""
        typed = "hand-typed-secret-99"
        entries = {
            "trace.trace": jsonl({"type": "before", "params": {"selector": "#pw", "value": typed}}),
            "screencast/frame.bin": b"\x00\x01" + typed.encode() + b"\x02",
        }
        source = write_trace(tmp_path / "raw.zip", entries)
        scrub_trace(source, tmp_path / "out.zip", {typed})
        out = read_trace(tmp_path / "out.zip")
        assert json.loads(out["trace.trace"])["params"]["value"] == SCRUB_MARKER
        assert out["screencast/frame.bin"] == b"\x00\x01" + SCRUB_MARKER.encode() + b"\x02"

    def test_an_empty_known_value_is_ignored(self, tmp_path: pathlib.Path) -> None:
        """An unset password does not replace every gap between characters."""
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": jsonl({"type": "log", "message": "hello"})})
        scrub_trace(source, tmp_path / "out.zip", {""})
        assert json.loads(read_trace(tmp_path / "out.zip")["trace.trace"]) == {"type": "log", "message": "hello"}


class TestEncodedSpellings:
    """A known value is replaced in every spelling a URL, a form body or markup gives it."""

    TILDE = "synthetic~cloudfront~value"
    RESERVED = "synthetic P@ss/w0rd&more=1?#"

    @pytest.mark.parametrize("spelling", ["synthetic%7Ecloudfront%7Evalue", "synthetic%7ecloudfront%7evalue"])
    def test_a_tilde_written_as_an_escape_is_scrubbed_from_events_and_opaque_entries(
        self, tmp_path: pathlib.Path, spelling: str
    ) -> None:
        """The `%7E` form of a CloudFront value is gone from parsed text and from raw bytes."""
        entries = {
            "trace.trace": jsonl({"type": "before", "params": {"url": f"https://app.example.invalid/p?x={spelling}"}}),
            "screencast/frame.bin": b"\x00" + spelling.encode() + b"\x01",
        }
        source = write_trace(tmp_path / "raw.zip", entries)
        scrub_trace(source, tmp_path / "out.zip", {self.TILDE})
        out = read_trace(tmp_path / "out.zip")
        assert json.loads(out["trace.trace"])["params"]["url"] == f"https://app.example.invalid/p?x={SCRUB_MARKER}"
        assert out["screencast/frame.bin"] == b"\x00" + SCRUB_MARKER.encode() + b"\x01"

    @pytest.mark.parametrize(
        "spelling",
        [
            "synthetic%20P%40ss%2Fw0rd%26more%3D1%3F%23",
            "synthetic+P%40ss%2Fw0rd%26more%3D1%3F%23",
            "synthetic+p%40ss%2fw0rd%26more%3d1%3f%23",
        ],
    )
    def test_a_password_with_reserved_characters_is_scrubbed_from_a_url_and_a_form_body(
        self, tmp_path: pathlib.Path, spelling: str
    ) -> None:
        """A password percent-encoded in a URL and in a saved form body is replaced in both."""
        network = {
            "type": "resource-snapshot",
            "snapshot": {
                "request": {
                    "method": "POST",
                    "url": f"https://app.example.invalid/next?p={spelling}",
                    "headers": [],
                    "postData": {"mimeType": "application/x-www-form-urlencoded", "_file": "resources/form.bin"},
                },
                "response": {"status": 200, "headers": [], "content": {"mimeType": "text/plain"}},
            },
        }
        entries = {
            "trace.network": jsonl(network),
            "resources/form.bin": f"user=someone&secret={spelling}".encode(),
        }
        source = write_trace(tmp_path / "raw.zip", entries)
        scrub_trace(source, tmp_path / "out.zip", {self.RESERVED})
        out = read_trace(tmp_path / "out.zip")
        url = json.loads(out["trace.network"])["snapshot"]["request"]["url"]
        assert url == f"https://app.example.invalid/next?p={SCRUB_MARKER}"
        assert spelling.encode() not in out["resources/form.bin"]
        assert b"user=someone" in out["resources/form.bin"]

    def test_the_spellings_cover_escapes_in_both_cases_and_markup(self) -> None:
        """Upper- and lower-case hex, a `+` for a space, and HTML escapes are all named."""
        spellings = secret_spellings('synthetic "a b"~&')
        assert {
            'synthetic "a b"~&',
            "synthetic%20%22a%20b%22~%26",
            "synthetic+%22a+b%22~%26",
            "synthetic%20%22a%20b%22%7E%26",
            "synthetic%20%22a%20b%22%7e%26",
            "synthetic &quot;a b&quot;~&amp;",
            'synthetic \\"a b\\"~&',
        } <= spellings
        assert secret_spellings("") == frozenset()


class TestFailsClosed:
    """A trace that cannot be scrubbed with certainty is never written."""

    @pytest.mark.parametrize(
        "entries",
        [
            pytest.param({"trace.trace": b'{"type": "log"}\n{not json\n'}, id="unparsable-event-line"),
            pytest.param({"trace.network": b"\xff\xfe"}, id="undecodable-network-log"),
            pytest.param(
                {
                    "trace.network": jsonl(
                        {
                            "snapshot": {
                                "response": {"content": {"mimeType": "application/json", "_file": "resources/r.json"}}
                            }
                        }
                    ),
                    "resources/r.json": b"{truncated",
                },
                id="unparsable-json-resource",
            ),
            pytest.param(
                {
                    "trace.network": jsonl(
                        {
                            "snapshot": {
                                "response": {
                                    "content": {
                                        "mimeType": "application/json",
                                        "encoding": "base64",
                                        "text": "@@not-base64@@",
                                    }
                                }
                            }
                        }
                    )
                },
                id="undecodable-base64-json-body",
            ),
        ],
    )
    def test_an_entry_that_does_not_parse_writes_nothing(
        self, tmp_path: pathlib.Path, entries: dict[str, bytes]
    ) -> None:
        """The scrub raises and leaves no file at the destination."""
        source = write_trace(tmp_path / "raw.zip", entries)
        destination = tmp_path / "out.zip"
        with pytest.raises(TraceScrubError):
            scrub_trace(source, destination)
        assert not destination.exists()

    def test_the_error_names_the_entry_and_not_the_value(self, tmp_path: pathlib.Path) -> None:
        """A failure is safe to print in a CI log."""
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": f"{{{PASSWORD}".encode()})
        with pytest.raises(TraceScrubError) as caught:
            scrub_trace(source, tmp_path / "out.zip", {PASSWORD})
        assert "trace.trace" in str(caught.value)
        assert PASSWORD not in str(caught.value)

    def test_a_source_that_is_not_a_zip_raises(self, tmp_path: pathlib.Path) -> None:
        """A truncated trace is refused rather than copied."""
        source = tmp_path / "raw.zip"
        source.write_bytes(b"PK\x03\x04 truncated")
        with pytest.raises(zipfile.BadZipFile):
            scrub_trace(source, tmp_path / "out.zip")
        assert not (tmp_path / "out.zip").exists()


URL_SECRET = "synthetic-url-credential-1"


def scrub_one_url(tmp_path: pathlib.Path, url: str, secrets: frozenset[str] = frozenset()) -> str:
    """Scrub a trace whose only event navigates to `url`, and return the URL as written."""
    source = write_trace(tmp_path / "raw.zip", {"trace.trace": jsonl({"type": "frame-snapshot", "frameUrl": url})})
    scrub_trace(source, tmp_path / "out.zip", secrets)
    return str(json.loads(read_trace(tmp_path / "out.zip")["trace.trace"])["frameUrl"])


class TestUrlCredentials:
    """Credentials carried in a URL's query or fragment are replaced and the URL kept."""

    @pytest.mark.parametrize(
        "name",
        [
            "token",
            "access_token",
            "refresh_token",
            "id_token",
            "code",
            "password",
            "secret",
            "signature",
            "X-Amz-Signature",
            "X-Amz-Credential",
            "key",
            "sig",
            "Signature",
            "device_code",
        ],
    )
    def test_each_credential_parameter_in_a_query_is_replaced(self, tmp_path: pathlib.Path, name: str) -> None:
        """The value goes and the route and other parameters stay byte for byte."""
        written = scrub_one_url(tmp_path, f"https://app.example.invalid/cb?next=%2Fhome&{name}={URL_SECRET}&lang=en")
        assert written == "https://app.example.invalid/cb?next=%2Fhome&" + name + "=%5Bredacted%5D&lang=en"

    @pytest.mark.parametrize(
        "name", ["token", "access_token", "refresh_token", "id_token", "code", "password", "secret", "key", "sig"]
    )
    def test_query_names_match_whatever_their_case(self, name: str) -> None:
        """A parameter name is matched case-insensitively."""
        assert is_credential_query_param(name.upper())

    @pytest.mark.parametrize("name", ["next", "lang", "page", "redirect_uri", "state", "scope"])
    def test_ordinary_parameters_are_not_credentials(self, name: str) -> None:
        """Routing parameters, and `state` on its own, are kept."""
        assert not is_credential_query_param(name)

    def test_state_is_replaced_beside_a_code_and_kept_alone(self, tmp_path: pathlib.Path) -> None:
        """An OAuth callback's state is part of the credential; a lone state is not."""
        callback = scrub_one_url(tmp_path, f"https://app.example.invalid/oauth/callback?code={URL_SECRET}&state=s-1")
        assert callback == "https://app.example.invalid/oauth/callback?code=%5Bredacted%5D&state=%5Bredacted%5D"
        alone = scrub_one_url(tmp_path, "https://app.example.invalid/list?state=open")
        assert alone == "https://app.example.invalid/list?state=open"

    def test_a_magic_link_fragment_token_is_replaced(self, tmp_path: pathlib.Path) -> None:
        """A share or magic-link token in the fragment is scrubbed and the path kept."""
        written = scrub_one_url(tmp_path, f"https://app.example.invalid/share/abc#token={URL_SECRET}&view=board")
        assert written == "https://app.example.invalid/share/abc#token=%5Bredacted%5D&view=board"

    def test_a_password_reset_link_is_scrubbed_wherever_it_appears(self, tmp_path: pathlib.Path) -> None:
        """The token found in one URL is replaced in every other place, such as page text."""
        link = f"https://app.example.invalid/reset?token={URL_SECRET}"
        events = jsonl(
            {"type": "before", "params": {"url": link}},
            {"type": "log", "message": f"opened {link} and kept {URL_SECRET}"},
        )
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": events})
        found = scrub_trace(source, tmp_path / "out.zip")
        out = read_trace(tmp_path / "out.zip")["trace.trace"]
        assert URL_SECRET.encode() not in out
        assert b"https://app.example.invalid/reset?token=%5Bredacted%5D" in out
        assert URL_SECRET in found

    def test_a_percent_encoded_value_is_replaced_in_its_decoded_form_too(self, tmp_path: pathlib.Path) -> None:
        """A value encoded in the URL is also found where it appears decoded."""
        events = jsonl(
            {"type": "before", "params": {"url": "https://app.example.invalid/v?token=synthetic%2Bencoded%2Fvalue"}},
            {"type": "log", "message": "synthetic+encoded/value"},
        )
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": events})
        scrub_trace(source, tmp_path / "out.zip")
        assert b"synthetic+encoded/value" not in read_trace(tmp_path / "out.zip")["trace.trace"]

    def test_request_url_referer_location_and_query_string_are_scrubbed(self, tmp_path: pathlib.Path) -> None:
        """Every URL a network entry records loses its credential parameters."""
        network = {
            "snapshot": {
                "request": {
                    "url": f"https://cdn.example.invalid/f.png?X-Amz-Credential={URL_SECRET}a&X-Amz-Date=20261227",
                    "headers": [{"name": "Referer", "value": f"https://app.example.invalid/verify?code={URL_SECRET}b"}],
                    "queryString": [
                        {"name": "X-Amz-Credential", "value": f"{URL_SECRET}a"},
                        {"name": "X-Amz-Date", "value": "20261227"},
                    ],
                },
                "response": {
                    "status": 302,
                    "headers": [
                        {"name": "Location", "value": f"/invite/accept?token={URL_SECRET}c"},
                        {"name": "Content-Location", "value": f"/reset?password={URL_SECRET}d"},
                    ],
                },
            }
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl(network)})
        scrub_trace(source, tmp_path / "out.zip")
        raw = read_trace(tmp_path / "out.zip")["trace.network"]
        assert URL_SECRET.encode() not in raw
        snapshot = json.loads(raw)["snapshot"]
        request, response = snapshot["request"], snapshot["response"]
        assert request["url"] == "https://cdn.example.invalid/f.png?X-Amz-Credential=%5Bredacted%5D&X-Amz-Date=20261227"
        assert request["headers"][0]["value"] == "https://app.example.invalid/verify?code=%5Bredacted%5D"
        assert request["queryString"] == [
            {"name": "X-Amz-Credential", "value": SCRUB_MARKER},
            {"name": "X-Amz-Date", "value": "20261227"},
        ]
        assert [header["value"] for header in response["headers"]] == [
            "/invite/accept?token=%5Bredacted%5D",
            "/reset?password=%5Bredacted%5D",
        ]

    def test_a_page_url_inside_a_snapshot_is_scrubbed(self, tmp_path: pathlib.Path) -> None:
        """A frame snapshot's document URL and a link inside its text both lose the token."""
        snapshot = {
            "type": "frame-snapshot",
            "snapshot": {
                "frameUrl": f"https://app.example.invalid/verify-email?token={URL_SECRET}",
                "html": ["A", {"href": f"/magic?token={URL_SECRET}x"}, "continue"],
            },
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": jsonl(snapshot)})
        scrub_trace(source, tmp_path / "out.zip")
        out = read_trace(tmp_path / "out.zip")["trace.trace"]
        assert URL_SECRET.encode() not in out

    def test_a_url_without_credentials_is_kept_exactly(self, tmp_path: pathlib.Path) -> None:
        """Nothing about an ordinary URL changes."""
        url = "https://app.example.invalid/issues?team=PLAT&sort=-updated#comment-3"
        assert scrub_one_url(tmp_path, url) == url


BARE_TOKEN = "FAKEINVITE1234synthetic"
SEGMENT_TOKEN = "FAKEPATHTOKEN5678synthetic"


class TestBareUrlTokens:
    """A token carried bare in a fragment, query or path segment is replaced, not only `name=value` ones."""

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            (f"https://app.example.invalid/invites#{BARE_TOKEN}", "https://app.example.invalid/invites#%5Bredacted%5D"),
            (f"/invites#{BARE_TOKEN}", "/invites#%5Bredacted%5D"),
            (f"https://app.example.invalid/join?{BARE_TOKEN}", "https://app.example.invalid/join?%5Bredacted%5D"),
            (
                f"https://app.example.invalid/invites/{SEGMENT_TOKEN}",
                "https://app.example.invalid/invites/%5Bredacted%5D",
            ),
            (
                f"https://app.example.invalid/invites/accept/{SEGMENT_TOKEN}?lang=en",
                "https://app.example.invalid/invites/accept/%5Bredacted%5D?lang=en",
            ),
            (f"/reset-password/{SEGMENT_TOKEN}", "/reset-password/%5Bredacted%5D"),
            (
                "https://app.example.invalid/share/Synth3ticShareTok3nAbc12",
                "https://app.example.invalid/share/%5Bredacted%5D",
            ),
            (
                "https://app.example.invalid/shared/Synth3ticShareTok3nAbc12",
                "https://app.example.invalid/shared/%5Bredacted%5D",
            ),
            ("/api/shared/Synth3ticShareTok3nAbc12/issue", "/api/shared/%5Bredacted%5D/issue"),
            (
                f"https://app.example.invalid/#/magic-link/{SEGMENT_TOKEN}",
                "https://app.example.invalid/#/magic-link/%5Bredacted%5D",
            ),
        ],
    )
    def test_a_bare_token_is_replaced_and_the_route_kept(self, tmp_path: pathlib.Path, url: str, expected: str) -> None:
        """The token goes, the fragment marker and the rest of the URL stay."""
        assert scrub_one_url(tmp_path, url) == expected

    @pytest.mark.parametrize(
        "url",
        [
            "https://app.example.invalid/docs#comment-3",
            "https://app.example.invalid/docs#Getting-started",
            "https://app.example.invalid/list?debug",
            "https://app.example.invalid/invites/pending",
            "https://app.example.invalid/teams/01MAWY5TXMNF7FMCF1WKSH8G5R/issues",
            "https://app.example.invalid/#/settings/profile",
        ],
    )
    def test_anchors_flags_and_ordinary_routes_are_kept(self, tmp_path: pathlib.Path, url: str) -> None:
        """A name-shaped fragment or query piece, and a segment after no token route, are not tokens."""
        assert scrub_one_url(tmp_path, url) == url

    def test_a_bare_token_is_scrubbed_everywhere_a_trace_carries_it(self, tmp_path: pathlib.Path) -> None:
        """Referrer headers, console messages and nested JSON all lose the token, and it is reported."""
        fragment_link = f"https://app.example.invalid/invites#{BARE_TOKEN}"
        segment_link = f"https://app.example.invalid/invites/{SEGMENT_TOKEN}"
        events = jsonl(
            {"type": "before", "method": "goto", "params": {"url": fragment_link}},
            {
                "type": "console",
                "messageType": "log",
                "text": f"opened {fragment_link} then /invites/{SEGMENT_TOKEN}",
                "args": [{"preview": f"{segment_link}", "value": f"/invites#{BARE_TOKEN}"}],
                "location": {"url": fragment_link, "lineNumber": 1},
            },
            {"type": "log", "message": f"the invite {BARE_TOKEN} and {SEGMENT_TOKEN} were accepted"},
        )
        network = {
            "type": "resource-snapshot",
            "snapshot": {
                "request": {
                    "url": "https://api.example.invalid/v1/invites/accept",
                    "headers": [
                        {"name": "Referer", "value": fragment_link},
                        {"name": "Referer", "value": segment_link},
                    ],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Location", "value": f"/invites#{BARE_TOKEN}"}],
                    "content": {"mimeType": "text/plain", "text": "ok"},
                    "_meta": {"links": [{"next": {"href": f"/invites/{SEGMENT_TOKEN}"}}, {"self": fragment_link}]},
                },
            },
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": events, "trace.network": jsonl(network)})
        found = scrub_trace(source, tmp_path / "out.zip")
        out = read_trace(tmp_path / "out.zip")
        for raw in out.values():
            assert BARE_TOKEN.encode() not in raw
            assert SEGMENT_TOKEN.encode() not in raw
        assert {BARE_TOKEN, SEGMENT_TOKEN} <= found
        snapshot = json.loads(out["trace.network"])["snapshot"]
        assert [header["value"] for header in snapshot["request"]["headers"]] == [
            "https://app.example.invalid/invites#%5Bredacted%5D",
            "https://app.example.invalid/invites/%5Bredacted%5D",
        ]
        assert snapshot["request"]["url"] == "https://api.example.invalid/v1/invites/accept"
        console = [json.loads(line) for line in out["trace.trace"].splitlines()][1]
        assert console["location"]["url"] == "https://app.example.invalid/invites#%5Bredacted%5D"
        assert console["text"] == (
            "opened https://app.example.invalid/invites#%5Bredacted%5D then /invites/%5Bredacted%5D"
        )


MFA_TICKET = "synthetic-mfa-ticket-value-1"
MINTED_KEY = "wptf_synthetic0123456789abcdef"


class TestChallengeTicketsAndMintedKeys:
    """A second-factor ticket and a minted API key in a JSON body are replaced by their field name."""

    @pytest.mark.parametrize("name", ["mfa_ticket", "mfaTicket", "MFA-Ticket", "pending_mfa_ticket"])
    def test_an_mfa_ticket_field_is_a_credential(self, name: str) -> None:
        """The login challenge's ticket is matched in any case and with any separators."""
        assert is_credential_key(name)

    def test_a_ticket_and_a_minted_key_are_scrubbed_and_ordinary_keys_kept(self, tmp_path: pathlib.Path) -> None:
        """Bodies lose the ticket and the key; an issue key and a sort key stay readable."""
        challenge = json.dumps({"mfa_required": True, "mfa_ticket": MFA_TICKET}).encode()
        created = json.dumps(
            {"id": "key-1", "key": MINTED_KEY, "issue": {"key": "PLAT-1028"}, "sort": {"key": "created_at"}}
        )
        events = jsonl({"type": "log", "message": f"ticket {MFA_TICKET} key {MINTED_KEY}"})
        network = {
            "snapshot": {
                "request": {"url": "https://api.example.invalid/auth/login"},
                "response": {"content": {"mimeType": "application/json", "_sha1": RESPONSE_BODY}},
            }
        }
        inline = {
            "snapshot": {
                "request": {"url": "https://api.example.invalid/api-keys"},
                "response": {"content": {"mimeType": "application/json", "text": created}},
            }
        }
        source = write_trace(
            tmp_path / "raw.zip",
            {"trace.trace": events, "trace.network": jsonl(network, inline), f"resources/{RESPONSE_BODY}": challenge},
        )
        found = scrub_trace(source, tmp_path / "out.zip")
        out = read_trace(tmp_path / "out.zip")
        for raw in out.values():
            assert MFA_TICKET.encode() not in raw
            assert MINTED_KEY.encode() not in raw
        assert {MFA_TICKET, MINTED_KEY} <= found
        body = json.loads(json.loads(out["trace.network"].splitlines()[1])["snapshot"]["response"]["content"]["text"])
        assert body == {
            "id": "key-1",
            "key": SCRUB_MARKER,
            "issue": {"key": "PLAT-1028"},
            "sort": {"key": "created_at"},
        }


class TestNonJsonBodies:
    """Bodies that are neither JSON nor a form still lose every known and found value."""

    def test_a_base64_html_body_has_a_known_value_replaced(self, tmp_path: pathlib.Path) -> None:
        """An HTML body inlined as base64 is decoded, scrubbed and encoded again."""
        html = f"<html><body><p>Your code is {PASSWORD}</p></body></html>".encode()
        network = {
            "snapshot": {
                "response": {
                    "content": {"mimeType": "text/html", "encoding": "base64", "text": base64.b64encode(html).decode()}
                }
            }
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl(network)})
        scrub_trace(source, tmp_path / "out.zip", {PASSWORD})
        content = json.loads(read_trace(tmp_path / "out.zip")["trace.network"])["snapshot"]["response"]["content"]
        assert base64.b64decode(content["text"]) == b"<html><body><p>Your code is [redacted]</p></body></html>"

    def test_a_base64_text_body_loses_a_found_value(self, tmp_path: pathlib.Path) -> None:
        """A value found in a header is also replaced inside an encoded plain-text body."""
        network = {
            "snapshot": {
                "request": {"headers": [{"name": "Authorization", "value": f"Bearer {ACCESS}"}]},
                "response": {
                    "content": {
                        "mimeType": "text/plain",
                        "encoding": "base64",
                        "text": base64.b64encode(f"echo {ACCESS}".encode()).decode(),
                    }
                },
            }
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl(network)})
        scrub_trace(source, tmp_path / "out.zip")
        content = json.loads(read_trace(tmp_path / "out.zip")["trace.network"])["snapshot"]["response"]["content"]
        assert base64.b64decode(content["text"]) == b"echo [redacted]"


PATH_TOKEN = "Zz9-synthetic-path-token"


def scrub_resource_body(tmp_path: pathlib.Path, body: bytes, mime: str) -> bytes:
    """Scrub a trace whose only secret-bearing entry is a saved response body, and return that body."""
    name = "resources/page0000000000000000000000000000000000000"
    network = {"snapshot": {"response": {"content": {"mimeType": mime, "_file": name}}}}
    source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl(network), name: body})
    scrub_trace(source, tmp_path / "out.zip")
    return read_trace(tmp_path / "out.zip")[name]


class TestTextBodies:
    """A token that appears only in an HTML or plain text body is found there and replaced."""

    @pytest.mark.parametrize(
        ("before", "after"),
        [
            pytest.param(
                f'<a href="https://app.example.invalid/invites/{PATH_TOKEN}">Join</a>',
                '<a href="https://app.example.invalid/invites/%5Bredacted%5D">Join</a>',
                id="absolute",
            ),
            pytest.param(
                f'<a href="/invites/{PATH_TOKEN}">Join</a>', '<a href="/invites/%5Bredacted%5D">Join</a>', id="double"
            ),
            pytest.param(
                f"<a href='/invites/{PATH_TOKEN}'>Join</a>", "<a href='/invites/%5Bredacted%5D'>Join</a>", id="single"
            ),
            pytest.param(f"<p>/invites/{PATH_TOKEN}</p>", "<p>/invites/%5Bredacted%5D</p>", id="tag-text"),
            pytest.param(
                '<a href="/cb?next=1&amp;code=Zz9&amp;state=Yy8">Go</a>',
                '<a href="/cb?next=1&amp;code=%5Bredacted%5D&amp;state=%5Bredacted%5D">Go</a>',
                id="escaped-ampersands",
            ),
            pytest.param(
                f'<div data-props="{{&quot;url&quot;:&quot;/invites/{PATH_TOKEN}&quot;,&quot;n&quot;:1}}"></div>',
                '<div data-props="{&quot;url&quot;:&quot;/invites/%5Bredacted%5D&quot;,&quot;n&quot;:1}"></div>',
                id="escaped-quotes",
            ),
            pytest.param(
                f'<a href="&#x2F;invites&#x2F;{PATH_TOKEN}">Join</a>',
                '<a href="&#x2F;invites&#x2F;[redacted]">Join</a>',
                id="escaped-slashes",
            ),
        ],
    )
    def test_an_html_resource_loses_the_token_and_keeps_its_markup(
        self, tmp_path: pathlib.Path, before: str, after: str
    ) -> None:
        """Only the credential changes, however the page wrote the URL around it."""
        assert scrub_resource_body(tmp_path, before.encode(), "text/html; charset=utf-8") == after.encode()

    def test_a_plain_text_resource_is_scrubbed(self, tmp_path: pathlib.Path) -> None:
        """A text body's links are scrubbed too."""
        body = f"Join at https://app.example.invalid/invites/{PATH_TOKEN} today".encode()
        expected = b"Join at https://app.example.invalid/invites/%5Bredacted%5D today"
        assert scrub_resource_body(tmp_path, body, "text/plain") == expected

    def test_a_page_without_credentials_is_kept_byte_for_byte(self, tmp_path: pathlib.Path) -> None:
        """Ordinary links, references and closing tags are untouched."""
        body = b'<a href="/invites/accept?a=1&amp;b=2#top">A &lt; B &copy;</a><br/><img src="/logo.svg">'
        assert scrub_resource_body(tmp_path, body, "text/html") == body

    def test_a_page_that_is_not_utf8_is_scrubbed_and_not_refused(self, tmp_path: pathlib.Path) -> None:
        """An older encoding keeps its bytes and still loses the token."""
        body = b'<p>caf\xe9</p><a href="/invites/' + PATH_TOKEN.encode() + b'">Join</a>'
        expected = b'<p>caf\xe9</p><a href="/invites/%5Bredacted%5D">Join</a>'
        assert scrub_resource_body(tmp_path, body, "text/html") == expected

    @pytest.mark.parametrize("encoded", [False, True])
    def test_an_inline_html_body_is_scrubbed(self, tmp_path: pathlib.Path, encoded: bool) -> None:
        """A body carried in the network log is scrubbed as text and as base64."""
        page = f'<a href="/invites/{PATH_TOKEN}">Join</a>'
        content = {"mimeType": "text/html", "text": page}
        if encoded:
            content |= {"encoding": "base64", "text": base64.b64encode(page.encode()).decode()}
        source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl({"content": content})})
        scrub_trace(source, tmp_path / "out.zip")
        text = json.loads(read_trace(tmp_path / "out.zip")["trace.network"])["content"]["text"]
        written = base64.b64decode(text).decode() if encoded else text
        assert written == '<a href="/invites/%5Bredacted%5D">Join</a>'

    @pytest.mark.parametrize("quote", ['"', "'"])
    def test_a_quoted_path_in_an_event_string_is_replaced(self, tmp_path: pathlib.Path, quote: str) -> None:
        """A quoted attribute inside free text is read as a path."""
        written = scrub_one_url(tmp_path, f"found a[href={quote}/invites/{PATH_TOKEN}{quote}]")
        assert written == f"found a[href={quote}/invites/%5Bredacted%5D{quote}]"


class TestHtmlCredentials:
    """A credential an HTML body carries only in a form field, a relative link or a script is replaced."""

    FAKE = "FAKE-value-123"

    @pytest.mark.parametrize(
        "page",
        [
            pytest.param(f'<input type="hidden" name="csrf_token" value="{FAKE}">', id="hidden-field"),
            pytest.param(f'<a href="invites/{FAKE}">Join</a>', id="relative-route"),
            pytest.param(f'<a href="?token={FAKE}">Go</a>', id="relative-query"),
            pytest.param(f'<script>{{"url":"\\/invites\\/{FAKE}"}}</script>', id="script-url"),
            pytest.param(f'<script>{{"access_token":"{FAKE}"}}</script>', id="script-field"),
            pytest.param(f"<script>window.__STATE__ = {{accessToken: '{FAKE}', n: 1}};</script>", id="script-js"),
            pytest.param(f'<meta name="csrf-token" content="{FAKE}">', id="meta"),
            pytest.param(f'<input type="password" value="{FAKE}">', id="password-input"),
            pytest.param('<input name="api_key" value="FAKE&#45;value&#45;123">', id="character-references"),
            pytest.param(f'<img srcset="/a.png 1x, /invites/{FAKE} 2x">', id="srcset"),
        ],
    )
    def test_each_form_is_scrubbed(self, tmp_path: pathlib.Path, page: str) -> None:
        """The value is gone from the page, which keeps the rest of its markup."""
        body = f"<html><body><p>Hello</p>{page}</body></html>".encode()
        written = scrub_resource_body(tmp_path, body, "text/html")
        assert self.FAKE.encode() not in written
        assert b"FAKE&#45;value" not in written
        assert written.startswith(b"<html><body><p>Hello</p>")
        assert b"[redacted]" in written or b"%5Bredacted%5D" in written

    @pytest.mark.parametrize(
        "page",
        [
            pytest.param(f'<p>x</p><input name="csrf_token" value="{FAKE}', id="open-quote"),
            pytest.param(f"<p>x</p><input name=csrf_token value={FAKE}", id="open-tag"),
            pytest.param(f'<p>x</p><input name="csrf_token" value="{FAKE}>rest', id="quote-swallows-close"),
            pytest.param(f'<p>x</p><script>{{"access_token":"{FAKE}"', id="open-script"),
        ],
    )
    def test_a_truncated_body_is_never_left_unscrubbed(self, tmp_path: pathlib.Path, page: str) -> None:
        """A body cut short inside a tag or a script still loses the value, and the text before it is kept."""
        written = scrub_resource_body(tmp_path, page.encode(), "text/html")
        assert self.FAKE.encode() not in written
        assert written.startswith(b"<p>x</p>")

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            pytest.param(
                "<input name='csrf_token' value='Ab1' required>",
                '<input name="csrf_token" value="[redacted]" required>',
                id="short-field",
            ),
            pytest.param(
                '<a href="invites/Zz9">Join</a>', '<a href="invites/%5Bredacted%5D">Join</a>', id="short-route"
            ),
            pytest.param(
                '<script>{"access_token":"FAKE\\u002dvalue\\u002d123"}</script>',
                "<script>[redacted]</script>",
                id="escaped-script",
            ),
        ],
    )
    def test_a_value_the_known_pass_cannot_match_is_replaced_in_place(
        self, tmp_path: pathlib.Path, page: str, expected: str
    ) -> None:
        """A short value, or one spelled with escapes, is replaced where it sits."""
        assert scrub_resource_body(tmp_path, page.encode(), "text/html") == expected.encode()

    def test_ordinary_fields_links_and_scripts_are_kept_byte_for_byte(self, tmp_path: pathlib.Path) -> None:
        """A page without credentials comes back exactly as it was."""
        body = (
            b'<form action="/search"><input name="q" value="synthetic query text">'
            b'<input type="hidden" name="page" value="2"></form>'
            b'<a href="docs/getting-started?lang=en#install">Docs</a>'
            b'<meta name="description" content="An ordinary page description">'
            b'<script>{"title":"Ordinary title value","path":"\\/docs\\/intro"}</script>'
            b"<script>window.config = {theme: 'dark-mode-theme', retries: 3};</script>"
        )
        assert scrub_resource_body(tmp_path, body, "text/html") == body


class TestHostKept:
    """Values that are no secret are never remembered, so the host stays readable."""

    def test_set_cookie_attributes_and_the_authority_pseudo_header_are_kept(self, tmp_path: pathlib.Path) -> None:
        """Domain and Path are not credentials and `:authority` is the host, not a key."""
        network = {
            "snapshot": {
                "request": {
                    "url": "https://app.example.invalid/api/me",
                    "headers": [{"name": ":authority", "value": "app.example.invalid"}],
                },
                "response": {
                    "headers": [
                        {
                            "name": "Set-Cookie",
                            "value": f"refresh={COOKIE}; Domain=app.example.invalid; Path=/api/auth/refresh",
                        }
                    ]
                },
            }
        }
        source = write_trace(tmp_path / "raw.zip", {"trace.network": jsonl(network)})
        found = scrub_trace(source, tmp_path / "out.zip")
        request = json.loads(read_trace(tmp_path / "out.zip")["trace.network"])["snapshot"]["request"]
        assert COOKIE in found
        assert found.isdisjoint({"app.example.invalid", "/api/auth/refresh"})
        assert request["url"] == "https://app.example.invalid/api/me"
        assert request["headers"] == [{"name": ":authority", "value": "app.example.invalid"}]


class TestLeftoverCheck:
    """The last check before writing refuses a trace any secret survived."""

    def test_a_secret_no_pass_can_replace_drops_the_trace(self, tmp_path: pathlib.Path) -> None:
        """A known value held as a JSON number survives every replacement, so the scrub fails."""
        source = write_trace(tmp_path / "raw.zip", {"trace.trace": jsonl({"type": "log", "n": 12345678})})
        destination = tmp_path / "out.zip"
        with pytest.raises(TraceScrubError, match=r"still present in the trace entry trace\.trace"):
            scrub_trace(source, destination, {"12345678"})
        assert not destination.exists()


PAGE = (
    b"<html><body><input id=pw type=password><button id=go>go</button><script>"
    b"document.getElementById('go').onclick=async()=>{"
    b"const t=document.cookie.split('gate=')[1];"
    b"const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json',"
    b"'Authorization':'Bearer '+t},body:JSON.stringify({email:'e2e@example.invalid',"
    b"password:document.getElementById('pw').value})});"
    b"const j=await r.json();document.title=String(j.access_token.length)}</script></body></html>"
)
LOGIN_RESPONSE = json.dumps({"access_token": ACCESS, "refresh_token": REFRESH, "user": {"id": "u1"}}).encode()


class _LocalApp(http.server.BaseHTTPRequestHandler):
    """A page with a password form, and a login route that answers tokens and a cookie."""

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the test output quiet."""

    def _answer(self, content_type: str, body: bytes, *headers: tuple[str, str]) -> None:
        """Send one complete answer."""
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        """Serve the sign-in page."""
        self._answer("text/html", PAGE)

    def do_POST(self) -> None:
        """Answer the sign-in with tokens and a refresh cookie."""
        self.rfile.read(int(self.headers["Content-Length"]))
        self._answer("application/json", LOGIN_RESPONSE, ("Set-Cookie", f"refresh={COOKIE}; Path=/; HttpOnly"))


class _BurstServer(http.server.ThreadingHTTPServer):
    """A loopback server whose listen queue holds every connection a page load opens at once.

    The standard library queues five. The trace viewer opens about nine together, so on a busy
    machine the kernel reset one, a viewer script never loaded and the viewer never started.
    """

    request_queue_size = 128


@pytest.fixture
def served(tmp_path: pathlib.Path) -> Iterator[tuple[str, str, pathlib.Path]]:
    """Serve the local app, and Playwright's trace viewer from a copy, on loopback ports."""
    import playwright  # noqa: PLC0415

    viewer = pathlib.Path(playwright.__file__).parent / "driver/package/lib/vite/traceViewer"
    if not viewer.is_dir():
        pytest.skip("this Playwright build ships no trace viewer bundle")
    root = tmp_path / "viewer"
    shutil.copytree(viewer, root)
    app = _BurstServer(("127.0.0.1", 0), _LocalApp)
    files = _BurstServer(("127.0.0.1", 0), functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root)))
    for server in (app, files):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{app.server_port}", f"http://127.0.0.1:{files.server_port}", root
    finally:
        for server in (app, files):
            server.shutdown()
            server.server_close()


class TestRealTrace:
    """A trace Chromium really recorded comes out clean and still opens in the viewer."""

    def test_a_recorded_sign_in_is_scrubbed_and_still_opens(self, served: tuple[str, str, pathlib.Path]) -> None:
        """No fake token, cookie or password survives, and the viewer lists the same steps."""
        sync_api = pytest.importorskip("playwright.sync_api")
        url, base, viewer = served
        raw, out = viewer / "raw.zip", viewer / "out.zip"
        with sync_api.sync_playwright() as driver:
            try:
                browser = driver.chromium.launch()
            except sync_api.Error as error:
                pytest.skip(f"no Chromium to record with: {type(error).__name__}")
            context = browser.new_context(base_url=url)
            context.add_cookies([{"name": "gate", "value": GATE, "url": url}])
            context.tracing.start(screenshots=True, snapshots=True, sources=False)
            page = context.new_page()
            page.goto("/")
            page.fill("#pw", PASSWORD)
            page.click("#go")
            page.wait_for_function("document.title.length > 0")
            cookies = {cookie["value"] for cookie in context.cookies()}
            context.tracing.stop(path=str(raw))
            assert any(ACCESS.encode() in data for data in read_trace(raw).values())

            scrub_trace(raw, out, {PASSWORD, *cookies})
            for data in read_trace(out).values():
                for value in (ACCESS, REFRESH, COOKIE, GATE, PASSWORD):
                    assert value.encode() not in data

            viewer_page = browser.new_page()
            errors: list[str] = []
            viewer_page.on("pageerror", lambda error: errors.append(str(error)))
            viewer_page.goto(f"{base}/index.html?trace={base}/out.zip")
            viewer_page.get_by_text("Fill", exact=False).first.wait_for(timeout=20_000)
            viewer_page.get_by_role("tab", name="Network").first.click()
            viewer_page.get_by_text("login", exact=True).first.wait_for(timeout=10_000)
            assert errors == []
            browser.close()
