"""Tests for the signed-in read-only mode a production page-load budget uses.

A read-only run that sets `E2E_READ_ONLY_SIGNED_IN` signs the cases marked
`e2e_signed_in_read_only` in as the durable e2e user, through a client that refuses every
write, and still skips every other signed-in case. The session cases run a real pytest
session through `pytester`, with the anonymous client swapped for one on an
`httpx.MockTransport`, so the login and every request are answered in-process.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import httpx
import pytest

from webbpulse.e2e import (
    READ_ONLY_REASON,
    READ_ONLY_SIGNED_IN,
    READ_ONLY_SIGNED_IN_MARKER,
    E2EEnvironment,
    MissingEnvironment,
    ReadOnlyViolation,
)
from webbpulse.e2e.browser import GUARD_ATTRIBUTE, BrowserFailure, ReadOnlyRouteGuard, is_read_only_guarded, sign_in
from webbpulse.e2e.client import E2EClient
from webbpulse.e2e.identity import login, refresh
from webbpulse.e2e.journeys import LoginForm

if TYPE_CHECKING:
    from collections.abc import Mapping

pytest_plugins = ["pytester"]

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

PASSWORD = "not-a-real-password"

BASE_ENVIRONMENT: dict[str, str] = {
    "E2E_ENVIRONMENT": "production",
    "E2E_API_BASE_URL": "https://api.example.invalid",
    "E2E_WEB_BASE_URL": "https://www.example.invalid",
    "E2E_AWS_REGION": "us-west-2",
    "E2E_API_ID": "prod123",
    "E2E_ACCESS_LOG_GROUP": "/aws/apigateway/example",
    "E2E_RUN_ID": "run1",
}

CREDENTIALS: dict[str, str] = {"E2E_USER_EMAIL": "e2e@example.invalid", "E2E_USER_PASSWORD": PASSWORD}

CONFTEST = """
import base64
import json

import httpx
import pytest

pytest_plugins = ["webbpulse.e2e"]

import os

os.environ.update({environment!r})

SENT = []


def _token():
    'A fake unsigned JWT naming one subject.'
    def segment(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
    return f"{{segment({{'alg': 'RS256'}})}}.{{segment({{'sub': 'user-1', 'exp': 4102444800}})}}.sig"


def _answer(request):
    'Answer the login with a token and every other request with an empty object.'
    SENT.append((request.method, request.url.path))
    if request.url.path == "/api/auth/login":
        return httpx.Response(200, json={{"access_token": _token(), "refresh_token": "r1"}})
    return httpx.Response(200, json={{}})


@pytest.fixture(scope="session")
def anon(e2e_env):
    'An anonymous client answered in-process.'
    from webbpulse.e2e.client import E2EClient

    client = E2EClient(base_url=e2e_env.api_base_url, transport=httpx.MockTransport(_answer), per_minute=0)
    yield client
    client.close()


@pytest.fixture
def sent():
    'Every request the transport received.'
    return SENT
"""

CASES = """
import pytest

from webbpulse.e2e import ReadOnlyViolation


@pytest.mark.e2e_signed_in_read_only
def test_marked_reads(api, sent):
    assert api.get("/api/things").status_code == 200
    assert ("POST", "/api/auth/login") in sent


@pytest.mark.e2e_signed_in_read_only
def test_marked_cannot_write(api, sent):
    with pytest.raises(ReadOnlyViolation):
        api.post("/api/things", json={})
    assert ("POST", "/api/things") not in sent


def test_unmarked_signed_in(api):
    assert api.get("/api/things").status_code == 200


@pytest.mark.e2e_writes
def test_unmarked_writes(api):
    api.post("/api/things", json={})


def test_anonymous(anon):
    assert anon.get("/api/health").status_code == 200
"""

STAGING_CASES = """
import pytest


@pytest.mark.e2e_signed_in_read_only
def test_marked_writes_outside_read_only(api, sent):
    assert api.post("/api/things", json={}).status_code == 200
    assert ("POST", "/api/things") in sent
"""


def _run(pytester: pytest.Pytester, environment: Mapping[str, str], cases: str = CASES) -> pytest.RunResult:
    """Run the cases in an inner session whose conftest sets `environment`.

    Args:
        pytester: The pytester fixture.
        environment: The `E2E_*` variables the inner session runs with.
        cases: The test module's source.

    Returns:
        The inner session's result.
    """
    pytester.makeconftest(CONFTEST.format(environment=dict(environment)))
    pytester.makepyfile(test_cases=cases)
    return pytester.runpytest_inprocess("-p", "no:cacheprovider", "-rs", "-v")


def _skip_reasons(result: pytest.RunResult) -> str:
    """The inner session's output, where `-v` names each outcome and `-rs` each skip reason."""
    return result.stdout.str()


class TestSession:
    """What a whole session runs, signs in and skips under each combination."""

    def test_opt_in_signs_the_marked_cases_in_and_skips_the_rest(self, pytester: pytest.Pytester) -> None:
        """The opt-in signs only the marked cases in, and skips every other signed-in case."""
        environment = {**BASE_ENVIRONMENT, **CREDENTIALS, "E2E_READ_ONLY": "true", READ_ONLY_SIGNED_IN: "true"}
        result = _run(pytester, environment)
        result.assert_outcomes(passed=3, skipped=2)
        output = _skip_reasons(result)
        assert "test_unmarked_signed_in SKIPPED" in output
        assert "test_unmarked_writes SKIPPED" in output
        assert "test_marked_reads PASSED" in output
        assert READ_ONLY_REASON[:40] in output
        assert PASSWORD not in output

    def test_without_the_opt_in_every_signed_in_case_is_skipped(self, pytester: pytest.Pytester) -> None:
        """A read-only run without the opt-in stays anonymous, marker or not."""
        environment = {**BASE_ENVIRONMENT, **CREDENTIALS, "E2E_READ_ONLY": "true"}
        result = _run(pytester, environment)
        result.assert_outcomes(passed=1, skipped=4)
        assert READ_ONLY_REASON[:40] in _skip_reasons(result)

    def test_the_opt_in_is_ignored_outside_a_read_only_run(self, pytester: pytest.Pytester) -> None:
        """Outside a read-only run the marker is a no-op and the client can write."""
        environment = {**BASE_ENVIRONMENT, **CREDENTIALS, "E2E_ENVIRONMENT": "local", READ_ONLY_SIGNED_IN: "true"}
        result = _run(pytester, environment, STAGING_CASES)
        result.assert_outcomes(passed=1)

    def test_the_opt_in_without_credentials_errors(self, pytester: pytest.Pytester) -> None:
        """The opt-in with no durable user fails the cases that need one rather than skipping."""
        environment = {**BASE_ENVIRONMENT, "E2E_READ_ONLY": "true", READ_ONLY_SIGNED_IN: "true"}
        result = _run(pytester, environment)
        assert result.parseoutcomes().get("errors", 0) >= 1
        result.stdout.fnmatch_lines(["*E2E_READ_ONLY_SIGNED_IN is set on a read-only run*"])


class TestEnvironment:
    """How `E2EEnvironment.from_environ` reads the opt-in."""

    def test_opt_in_with_credentials_signs_in_read_only(self) -> None:
        """A read-only run with the opt-in and both credentials signs in read-only."""
        env = E2EEnvironment.from_environ(
            {**BASE_ENVIRONMENT, **CREDENTIALS, "E2E_READ_ONLY": "true", READ_ONLY_SIGNED_IN: "true"}
        )
        assert env.signs_in_read_only
        assert not env.signs_in

    def test_opt_in_without_credentials_names_them(self) -> None:
        """The refusal names each missing variable and never the password."""
        with pytest.raises(MissingEnvironment, match="E2E_USER_EMAIL, E2E_USER_PASSWORD"):
            E2EEnvironment.from_environ({**BASE_ENVIRONMENT, "E2E_READ_ONLY": "true", READ_ONLY_SIGNED_IN: "true"})

    def test_read_only_without_opt_in_does_not_sign_in(self) -> None:
        """A plain read-only run neither signs in nor needs credentials."""
        env = E2EEnvironment.from_environ({**BASE_ENVIRONMENT, "E2E_READ_ONLY": "true"})
        assert not env.signs_in_read_only

    def test_opt_in_outside_read_only_is_ignored(self) -> None:
        """The opt-in means nothing without `E2E_READ_ONLY`."""
        env = E2EEnvironment.from_environ({**BASE_ENVIRONMENT, **CREDENTIALS, READ_ONLY_SIGNED_IN: "true"})
        assert not env.read_only_signed_in
        assert env.signs_in


def _segment(value: Mapping[str, object]) -> str:
    """One base64url JWT segment with its padding removed."""
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


TOKEN = f"{_segment({'alg': 'RS256'})}.{_segment({'sub': 'user-1', 'exp': 4102444800})}.sig"


@dataclass
class Recorder:
    """An in-process API that records each request and signs anyone in."""

    sent: list[tuple[str, str]] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Answer the login and refresh with a token, and everything else with `{}`."""
        self.sent.append((request.method, request.url.path))
        if request.url.path in ("/api/auth/login", "/api/auth/refresh"):
            return httpx.Response(200, json={"access_token": TOKEN, "refresh_token": "r1"})
        return httpx.Response(200, json={})


def _client(recorder: Recorder) -> E2EClient:
    """An anonymous client answered by `recorder`, unpaced."""
    return E2EClient(base_url="https://api.example.invalid", transport=httpx.MockTransport(recorder), per_minute=0)


class TestReadOnlyClient:
    """The client a read-only signed-in session hands out."""

    def test_a_post_is_refused_before_sending(self) -> None:
        """A POST raises and never reaches the API."""
        recorder = Recorder()
        session = login(_client(recorder), "e2e@example.invalid", PASSWORD, read_only=True)
        with pytest.raises(ReadOnlyViolation, match=READ_ONLY_SIGNED_IN_MARKER) as raised:
            session.client.post("/api/things", json={})
        assert ("POST", "/api/things") not in recorder.sent
        assert PASSWORD not in str(raised.value)

    @pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
    def test_every_other_write_is_refused(self, method: str) -> None:
        """Every non-safe method is refused, through clones too."""
        recorder = Recorder()
        session = login(_client(recorder), "e2e@example.invalid", PASSWORD, read_only=True)
        with pytest.raises(ReadOnlyViolation):
            session.client.unrecorded("other").request(method, "/api/things")
        assert recorder.sent == [("POST", "/api/auth/login")]

    @pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
    def test_a_safe_method_is_sent(self, method: str) -> None:
        """GET, HEAD and OPTIONS go out with the session's token."""
        recorder = Recorder()
        session = login(_client(recorder), "e2e@example.invalid", PASSWORD, read_only=True)
        assert session.client.request(method, "/api/things").status_code == 200
        assert (method, "/api/things") in recorder.sent

    def test_the_refresh_goes_through_the_private_client(self) -> None:
        """The token exchange still works although the case-facing client cannot POST."""
        recorder = Recorder()
        session = login(_client(recorder), "e2e@example.invalid", PASSWORD, read_only=True)
        assert refresh(session).status_code == 200
        assert ("POST", "/api/auth/refresh") in recorder.sent

    def test_repr_carries_no_credential(self) -> None:
        """Neither the session nor its client prints the token or the refresh material."""
        recorder = Recorder()
        session = login(_client(recorder), "e2e@example.invalid", PASSWORD, read_only=True)
        assert TOKEN not in repr(session)
        assert TOKEN not in repr(session.client)
        assert TOKEN not in repr(_client(recorder).with_token(TOKEN))
        assert "r1" not in repr(session)

    def test_a_default_login_can_write(self) -> None:
        """Without `read_only`, the session's client writes as before."""
        recorder = Recorder()
        session = login(_client(recorder), "e2e@example.invalid", PASSWORD)
        assert session.client.post("/api/things", json={}).status_code == 200


@dataclass
class FakeRequest:
    """The parts of a Playwright `Request` the guard reads."""

    method: str
    url: str


@dataclass
class FakeRoute:
    """A Playwright `Route` that records whether it was continued or aborted."""

    request: FakeRequest
    outcome: str = ""

    def continue_(self) -> None:
        """Record that the request went on."""
        self.outcome = "continued"

    def abort(self, error_code: str) -> None:
        """Record that the request was aborted."""
        self.outcome = f"aborted:{error_code}"


class TestRouteGuard:
    """The route handler a signed-in read-only browser context runs every API request through."""

    @pytest.mark.parametrize(
        ("method", "url", "outcome"),
        [
            ("GET", "https://api.example.invalid/api/things", "continued"),
            ("POST", "https://api.example.invalid/api/auth/login", "continued"),
            ("POST", "https://api.example.invalid/api/auth/refresh", "continued"),
            ("POST", "https://api.example.invalid/api/things", "aborted:blockedbyclient"),
            ("DELETE", "https://api.example.invalid/api/things/1", "aborted:blockedbyclient"),
            ("POST", "https://api.example.invalid/api/auth/logout", "aborted:blockedbyclient"),
        ],
    )
    def test_only_reads_and_the_token_exchange_pass(self, method: str, url: str, outcome: str) -> None:
        """Safe methods and the login and refresh POSTs pass; everything else is aborted."""
        guard = ReadOnlyRouteGuard.for_api("https://api.example.invalid")
        route = FakeRoute(FakeRequest(method, url))
        guard(route)
        assert route.outcome == outcome

    def test_matches_only_the_api_origin(self) -> None:
        """Requests to the web origin or a lookalike host are not routed."""
        guard = ReadOnlyRouteGuard.for_api("https://api.example.invalid/")
        assert guard.matches("https://api.example.invalid/api/things")
        assert not guard.matches("https://www.example.invalid/api/things")
        assert not guard.matches("https://api.example.invalid.evil/api/things")

    @pytest.mark.parametrize(
        ("url", "guarded"),
        [
            ("https://api.example.invalid/api/things", True),
            ("https://www.example.invalid/api/things", True),
            ("https://www.example.invalid/api?x=1", True),
            ("https://www.example.invalid/api-docs", False),
            ("https://www.example.invalid/login", False),
        ],
    )
    def test_matches_the_api_on_the_web_app_s_own_host(self, url: str, guarded: bool) -> None:
        """With the web base URL, its `/api` is guarded and its pages are not."""
        guard = ReadOnlyRouteGuard.for_api("https://api.example.invalid", "https://www.example.invalid/")
        assert guard.matches(url) is guarded

    def test_a_same_origin_write_is_aborted(self) -> None:
        """A write on the web app's own host is refused as it is on the API host."""
        guard = ReadOnlyRouteGuard.for_api("https://api.example.invalid", "https://www.example.invalid")
        route = FakeRoute(FakeRequest("POST", "https://www.example.invalid/api/things"))
        guard(route)
        assert route.outcome == "aborted:blockedbyclient"

    def test_base_urls_leave_out_a_missing_web_app(self) -> None:
        """Without a web base URL there is one base, never an empty one that matches everything."""
        api = "https://api.example.invalid"
        assert ReadOnlyRouteGuard.for_api(api).base_urls == (api,)
        assert ReadOnlyRouteGuard.for_api(api, "https://www.example.invalid").base_urls == (
            api,
            "https://www.example.invalid/api",
        )


BROWSER_CONFTEST = """
import os

import pytest

pytest_plugins = ["webbpulse.e2e"]

os.environ.update({environment!r})

CONTEXTS = []


class FakeTracing:
    def __init__(self):
        self.started = False

    def start(self, **kwargs):
        self.started = True

    def stop(self, path=None):
        pass


class FakeContext:
    def __init__(self):
        self.tracing = FakeTracing()
        self.routes = []
        self.pages = []

    def add_cookies(self, cookies):
        pass

    def route(self, url, handler):
        self.routes.append((url, handler))

    def close(self):
        pass


class FakeBrowser:
    def new_context(self, **kwargs):
        context = FakeContext()
        CONTEXTS.append(context)
        return context


@pytest.fixture(scope="session")
def browser():
    return FakeBrowser()
"""

BROWSER_CASES = """
import pytest


@pytest.mark.e2e_signed_in_read_only
def test_marked(context):
    from webbpulse.e2e.browser import is_read_only_guarded

    assert not context.tracing.started
    assert len(context.routes) == 1
    assert is_read_only_guarded(type("Page", (), {"context": context})())


def test_anonymous(context):
    assert context.tracing.started
    assert context.routes == []
"""


class TestBrowserContext:
    """The browser context a marked case gets on an opted-in read-only run."""

    def test_marked_context_records_nothing_and_guards_the_api(
        self, pytester: pytest.Pytester, tmp_path: object
    ) -> None:
        """No trace is started for the marked case, and its API requests are routed."""
        environment = {
            **BASE_ENVIRONMENT,
            **CREDENTIALS,
            "E2E_READ_ONLY": "true",
            READ_ONLY_SIGNED_IN: "true",
            "E2E_BROWSER_ARTIFACTS_DIR": str(tmp_path),
        }
        pytester.makeconftest(BROWSER_CONFTEST.format(environment=environment))
        pytester.makepyfile(test_cases=BROWSER_CASES)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider")
        result.assert_outcomes(passed=2)


@dataclass
class FakePage:
    """A Playwright page whose only used part is its context, plus a record of navigations."""

    context: object
    visited: list[str] = field(default_factory=list)

    def goto(self, path: str, **_: object) -> None:
        """Record a navigation."""
        self.visited.append(path)


@dataclass
class BareContext:
    """A browser context with nothing installed on it."""


@dataclass(frozen=True)
class SignInEnvironment:
    """The parts of an `E2EEnvironment` `sign_in` reads before it touches the page."""

    signs_in_read_only: bool
    user_email: str = "e2e@example.invalid"
    user_password: str = PASSWORD
    browser_timeout_ms: int = 1


class TestSignInRefusal:
    """`sign_in` on a read-only signed-in run refuses a page the guard does not cover."""

    def test_an_unguarded_page_is_refused_before_navigating(self) -> None:
        """The refusal comes before the login form is opened and never names the password."""
        page = FakePage(BareContext())
        with pytest.raises(BrowserFailure, match="ReadOnlyRouteGuard") as raised:
            sign_in(page, LoginForm(path="/login"), SignInEnvironment(signs_in_read_only=True))
        assert page.visited == []
        assert PASSWORD not in str(raised.value)

    def test_a_guarded_page_is_recognised(self) -> None:
        """A context carrying the guard passes the check."""
        context = BareContext()
        setattr(context, GUARD_ATTRIBUTE, ReadOnlyRouteGuard.for_api("https://api.example.invalid"))
        assert is_read_only_guarded(FakePage(context))
        assert not is_read_only_guarded(FakePage(BareContext()))
