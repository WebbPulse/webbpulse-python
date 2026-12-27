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
    scrub_trace,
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
        ["access_token", "Refresh-Token", "id_token", "token", "PASSWORD", "client_secret", "apiKey", "set_cookie"],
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


@pytest.fixture
def served(tmp_path: pathlib.Path) -> Iterator[tuple[str, str, pathlib.Path]]:
    """Serve the local app, and Playwright's trace viewer from a copy, on loopback ports."""
    import playwright  # noqa: PLC0415

    viewer = pathlib.Path(playwright.__file__).parent / "driver/package/lib/vite/traceViewer"
    if not viewer.is_dir():
        pytest.skip("this Playwright build ships no trace viewer bundle")
    root = tmp_path / "viewer"
    shutil.copytree(viewer, root)
    app = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LocalApp)
    files = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root))
    )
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
