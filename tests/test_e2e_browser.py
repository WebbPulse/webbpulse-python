"""Tests for the browser layer: the collectors, the artifact naming and the parametrisation.

The parametrisation cases run a real pytest session through `pytester` with fake hooks,
because what is worth asserting is that a product's declarations become one junit case
each and that an absent declaration skips with a reason rather than erroring on a missing
fixture. Nothing here launches a browser; the cases that would need one skip when
chromium is not installed, which is the ordinary state of this package's own CI.
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path
from typing import ClassVar

import pytest

from webbpulse import e2e
from webbpulse.e2e import suite
from webbpulse.e2e.browser import (
    DEFAULT_ARTIFACTS_DIR,
    DROPPED_TRACE_SUFFIX,
    ROOT_SELECTORS,
    TRACE_REDACTION_MARKER,
    BrowserFailure,
    ConsoleErrors,
    FailedRequests,
    _stop_tracing_redacted,
    artifact_name,
    browser_is_available,
    expected_browser_dirs,
    is_session_probe,
    message_location_url,
    playwright_browsers_root,
    redact_zip,
    register_trace_secret,
    resource_load_status,
    sign_in,
    sign_out,
)
from webbpulse.e2e.ephemeral import Credentials, EphemeralUser, created_passwords
from webbpulse.e2e.gate import COOKIE_NAMES
from webbpulse.e2e.journeys import LoginForm


class _Env:
    """The few environment fields the sign-in and sign-out helpers read."""

    user_email = "e2e@example.invalid"
    user_password = "a-very-secret-password"
    browser_timeout_ms = 15000

    def durable_credentials(self) -> Credentials:
        """The durable user, as `E2EEnvironment.durable_credentials` answers it."""
        return Credentials(email=self.user_email, password=self.user_password)


pytest_plugins = ["pytester"]

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

API = "https://api.staging.example.invalid"
WEB = "https://www.example.invalid"

ENVIRONMENT = """
import os

for _name, _value in {
    "E2E_ENVIRONMENT": "staging",
    "E2E_API_BASE_URL": "https://api.staging.example.invalid",
    "E2E_WEB_BASE_URL": "https://www.staging.example.invalid",
    "E2E_AWS_REGION": "us-west-2",
    "E2E_API_ID": "abc123",
    "E2E_ACCESS_LOG_GROUP": "/aws/apigateway/example",
    "E2E_USER_EMAIL": "e2e@example.invalid",
    "E2E_USER_PASSWORD": "unused",
    "E2E_RUN_ID": "run1",
}.items():
    os.environ[_name] = _value
"""


class TestConsoleErrors:
    """Tests for the console and page error collector."""

    def test_it_starts_empty_and_reads_falsy(self) -> None:
        """A page with nothing wrong must not fail the render case."""
        assert not ConsoleErrors()

    def test_a_recorded_message_makes_it_truthy(self) -> None:
        """One console error is enough to fail a route's render case."""
        errors = ConsoleErrors()
        errors.record("pageerror: TypeError")
        assert errors

    def test_clearing_forgets_everything(self) -> None:
        """The render case clears between navigations so one route's noise is its own."""
        errors = ConsoleErrors()
        errors.record("a")
        errors.clear()
        assert not errors

    def test_the_summary_is_capped(self) -> None:
        """A failure message quotes the first few rather than a page of them."""
        errors = ConsoleErrors()
        for index in range(20):
            errors.record(f"error-{index}")
        assert errors.summary(limit=3) == "error-0; error-1; error-2"


CHROMIUM_401 = "Failed to load resource: the server responded with a status of 401 ()"
WEBKIT_403 = "Failed to load resource: the server responded with a status of 403 (Forbidden)"
FIREFOX_401 = f"Failed to load resource: the server responded with a status 401 for {API}/api/auth/refresh"


class TestResourceLoadStatus:
    """Tests for reading the status out of each engine's resource-load message."""

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (CHROMIUM_401, 401),
            (WEBKIT_403, 403),
            (FIREFOX_401, 401),
            ("HTTP load failed with status 403. See the console for details.", 403),
            ("Failed to load resource: the server responded with a status of 500 ()", 500),
        ],
    )
    def test_a_resource_load_message_yields_its_status(self, text: str, expected: int) -> None:
        """Chromium, WebKit and Firefox each phrase it differently and all three must parse."""
        assert resource_load_status(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "TypeError: Cannot read properties of undefined (reading 'map')",
            "Warning: Each child in a list should have a unique key prop.",
            "Uncaught (in promise) Error: 401",
        ],
    )
    def test_an_ordinary_error_yields_no_status(self, text: str) -> None:
        """A render error that merely mentions a number is not a resource-load error."""
        assert resource_load_status(text) is None


class TestConsoleGuardExemption:
    """Tests for the console collector agreeing with `FailedRequests` about one HTTP event.

    The shared `@webbpulse/api-client` calls `POST /api/auth/refresh` on load, and
    anonymously that correctly answers 401, which the browser also logs as a console error.
    """

    def test_a_guard_resource_error_is_ignored_when_asked(self) -> None:
        """The 401 an anonymous visit provokes must not fail every public route."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        errors.record(f"console.error: {CHROMIUM_401}", f"{API}/api/auth/refresh")
        assert not errors

    @pytest.mark.parametrize("status", [401, 403])
    def test_both_guard_statuses_are_ignored(self, status: int) -> None:
        """The exemption covers the same status set `FailedRequests` exempts."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        text = f"Failed to load resource: the server responded with a status of {status} ()"
        errors.record(f"console.error: {text}", f"{API}/api/auth/refresh")
        assert not errors

    def test_the_firefox_shape_is_ignored_from_its_text_alone(self) -> None:
        """Firefox names the URL in the text rather than in a location, and still matches."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        errors.record(f"console.error: {FIREFOX_401}")
        assert not errors

    def test_the_webkit_shape_is_ignored(self) -> None:
        """WebKit spells the reason phrase out and the status still parses."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        errors.record(f"console.error: {WEBKIT_403}", f"{API}/api/auth/refresh")
        assert not errors

    def test_a_guard_status_counts_when_signed_in(self) -> None:
        """A protected route is visited signed in, where a 401 is a real failure.

        Asserted on a product path rather than on the refresh path, because the cold-load
        session probe is exempt on its own terms whoever is visiting.
        """
        errors = ConsoleErrors(api_base_url=API)
        errors.record(f"console.error: {CHROMIUM_401}", f"{API}/api/builds")
        assert errors

    def test_a_server_error_still_fails_while_guards_are_exempt(self) -> None:
        """The exemption is for the two guard statuses alone, exactly as on `FailedRequests`."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        text = "Failed to load resource: the server responded with a status of 500 ()"
        errors.record(f"console.error: {text}", f"{API}/api/builds")
        assert errors

    def test_a_404_still_fails_while_guards_are_exempt(self) -> None:
        """A missing endpoint is a real bug an anonymous visit has no licence to provoke."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        text = "Failed to load resource: the server responded with a status of 404 ()"
        errors.record(f"console.error: {text}", f"{API}/api/gone")
        assert errors

    def test_a_render_error_still_fails_while_guards_are_exempt(self) -> None:
        """The whole point of the collector is the uncaught exception behind a blank page."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        errors.record("console.error: TypeError: Cannot read properties of undefined")
        assert errors

    def test_a_page_error_still_fails_while_guards_are_exempt(self) -> None:
        """An uncaught page error carries no status and is never a guard response."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        errors.record("pageerror: Error: render crashed")
        assert errors

    def test_a_guard_status_on_another_origin_still_fails(self) -> None:
        """The exemption is scoped to this product's API, the way `FailedRequests` is."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        errors.record(f"console.error: {CHROMIUM_401}", "https://cdn.example.invalid/private.json")
        assert errors

    def test_the_summary_still_names_what_was_kept(self) -> None:
        """A failure message must quote the errors that survived the exemption."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=True)
        errors.record(f"console.error: {CHROMIUM_401}", f"{API}/api/auth/refresh")
        errors.record("console.error: TypeError: boom")
        assert errors.summary() == "console.error: TypeError: boom"


class TestMessageLocationUrl:
    """Tests for reading the URL off a Playwright console message."""

    def test_a_mapping_location_yields_its_url(self) -> None:
        """The sync API hands `location` over as a mapping."""

        class Message:
            location: ClassVar[dict[str, object]] = {"url": f"{API}/api/auth/refresh", "lineNumber": 0}

        assert message_location_url(Message()) == f"{API}/api/auth/refresh"

    def test_an_object_location_yields_its_url(self) -> None:
        """A driver build that hands an object over must read the same."""

        class Location:
            url = f"{API}/api/auth/refresh"

        class Message:
            location = Location()

        assert message_location_url(Message()) == f"{API}/api/auth/refresh"

    def test_a_message_with_no_location_yields_none(self) -> None:
        """A message reported without one must not raise."""

        class Message:
            pass

        assert message_location_url(Message()) is None

    def test_an_empty_url_yields_none(self) -> None:
        """An empty string is no URL, and must not be scoped against the API base."""

        class Message:
            location: ClassVar[dict[str, object]] = {"url": ""}

        assert message_location_url(Message()) is None


class TestFailedRequests:
    """Tests for the failed API call collector."""

    def test_a_successful_response_is_not_recorded(self) -> None:
        """Only 400 and above are failures."""
        failures = FailedRequests(api_base_url=API)
        failures.record(f"{API}/api/builds", 200)
        assert not failures

    def test_a_server_error_is_recorded(self) -> None:
        """A 500 behind a rendered page is invisible to a server-side probe."""
        failures = FailedRequests(api_base_url=API)
        failures.record(f"{API}/api/builds", 500)
        assert failures

    def test_a_call_to_another_origin_is_ignored(self) -> None:
        """An analytics or font host answering 404 is not this product's failure."""
        failures = FailedRequests(api_base_url=API)
        failures.record("https://cdn.example.invalid/font.woff2", 404)
        assert not failures

    @pytest.mark.parametrize("status", [401, 403])
    def test_guard_statuses_are_exempt_when_asked(self, status: int) -> None:
        """An anonymous visit provokes these on purpose, so counting them asserts nothing."""
        failures = FailedRequests(api_base_url=API, ignore_guard_statuses=True)
        failures.record(f"{API}/api/me", status)
        assert not failures

    @pytest.mark.parametrize("status", [401, 403])
    def test_guard_statuses_count_by_default(self, status: int) -> None:
        """A signed-in visit answering 401 is a real failure and must not be swallowed."""
        failures = FailedRequests(api_base_url=API)
        failures.record(f"{API}/api/me", status)
        assert failures

    def test_a_500_is_recorded_even_when_guards_are_exempt(self) -> None:
        """The exemption is for the two guard statuses alone, not for everything."""
        failures = FailedRequests(api_base_url=API, ignore_guard_statuses=True)
        failures.record(f"{API}/api/me", 500)
        assert failures

    def test_the_summary_names_the_status_and_the_url(self) -> None:
        """A failure message that says which call failed and how."""
        failures = FailedRequests(api_base_url=API)
        failures.record(f"{API}/api/builds", 502)
        assert failures.summary() == f"502 {API}/api/builds"

    def test_a_same_origin_api_failure_is_recorded(self) -> None:
        """A call the web app makes to its own host's `/api` is this product's API."""
        failures = FailedRequests(api_base_url=API, web_base_url=WEB)
        failures.record(f"{WEB}/api/builds", 500)
        assert failures.summary() == f"500 {WEB}/api/builds"

    @pytest.mark.parametrize("path", ["/api-docs", "/assets/index.js", "/"])
    def test_other_paths_on_the_web_host_are_ignored(self, path: str) -> None:
        """Only `/api` on the web host is the API."""
        failures = FailedRequests(api_base_url=API, web_base_url=WEB)
        failures.record(f"{WEB}{path}", 404)
        assert not failures

    def test_a_same_origin_refresh_refusal_still_counts(self) -> None:
        """The session probe belongs on the API host, which holds the refresh cookie."""
        failures = FailedRequests(api_base_url=API, web_base_url=WEB)
        failures.record(f"{WEB}/api/auth/refresh", 401)
        assert failures

    @pytest.mark.parametrize(("path", "counted"), [("/api/me", False), ("/me", True)])
    def test_the_console_guard_exemption_covers_same_origin_calls(self, path: str, counted: bool) -> None:
        """The console's copy of an exempt same-origin refusal is exempt, and a page's own is not."""
        errors = ConsoleErrors(api_base_url=API, web_base_url=WEB, ignore_guard_statuses=True)
        errors.record("Failed to load resource: the server responded with a status of 401 ()", f"{WEB}{path}")
        assert bool(errors) is counted


class TestArtifactNaming:
    """Tests for turning a node id into a filename."""

    def test_a_node_id_becomes_a_safe_stem(self) -> None:
        """Colons, slashes and brackets all appear in a node id and none survive."""
        stem = artifact_name("e2e/test_shared.py::TestBrowser::test_x[protected:/garage]")
        assert "/" not in stem
        assert ":" not in stem
        assert "[" not in stem

    def test_the_stem_stays_short_enough_for_a_filesystem(self) -> None:
        """A parametrised id can run past the 255 byte limit on its own."""
        assert len(artifact_name("a" * 400)) <= 120

    def test_an_unnameable_id_still_yields_a_name(self) -> None:
        """A file must be written even when the id reduces to nothing."""
        assert artifact_name("///") == "unnamed"

    def test_the_default_directory_is_the_documented_one(self) -> None:
        """`e2e.yml` uploads this path by name, so it is part of the contract."""
        assert DEFAULT_ARTIFACTS_DIR == "e2e-browser-artifacts"


_BROWSERS_JSON = {
    "browsers": [
        {"name": "chromium", "revision": "1243"},
        {"name": "chromium-headless-shell", "revision": "1243"},
        {"name": "firefox", "revision": "1543"},
        {"name": "webkit", "revision": "2359", "revisionOverrides": {"mac14": "2251"}},
    ]
}


def _write_browsers_json(package: Path) -> Path:
    """Write a `browsers.json` like the one Playwright ships into a fake package directory."""
    package.mkdir(parents=True, exist_ok=True)
    (package / "browsers.json").write_text(json.dumps(_BROWSERS_JSON))
    return package


def _fake_playwright(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point the check at a fake driver package and return a cache root to install into."""
    package = _write_browsers_json(tmp_path / "package")
    monkeypatch.setattr("webbpulse.e2e.browser._playwright_package_dir", lambda: str(package))
    return tmp_path / "browsers"


def _install(root: Path, directory: str) -> None:
    """Create one finished build directory, marker included, as `playwright install` does."""
    build = root / directory
    build.mkdir(parents=True, exist_ok=True)
    (build / "INSTALLATION_COMPLETE").write_text("")


class TestBrowserAvailability:
    """Tests for the check that decides whether the browser group can run."""

    def test_an_unknown_browser_name_is_reported(self) -> None:
        """A typo in `E2E_BROWSER` past the environment check still answers a reason."""
        assert browser_is_available("netscape")

    def test_the_answer_is_a_string(self) -> None:
        """Empty means available; anything else is the reason it is not."""
        assert isinstance(browser_is_available("chromium"), str)

    def test_an_older_revision_alone_is_not_available(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """A cache holding only a build older than the pinned revision cannot be launched."""
        root = _fake_playwright(monkeypatch, tmp_path)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(root))
        _install(root, "chromium_headless_shell-1100")
        reason = browser_is_available("chromium")
        assert "chromium_headless_shell-1243" in reason
        assert str(root) in reason

    def test_the_pinned_revision_is_available(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """The exact build `browsers.json` pins, fully downloaded, answers empty."""
        root = _fake_playwright(monkeypatch, tmp_path)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(root))
        _install(root, "chromium_headless_shell-1243")
        assert browser_is_available("chromium") == ""

    def test_a_headed_chromium_needs_the_full_build(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Headless launches the headless shell, headed launches full Chromium."""
        root = _fake_playwright(monkeypatch, tmp_path)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(root))
        _install(root, "chromium_headless_shell-1243")
        assert browser_is_available("chromium", headless=False)
        _install(root, "chromium-1243")
        assert browser_is_available("chromium", headless=False) == ""

    def test_the_chromium_channel_needs_the_full_build_even_headless(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Chrome for Testing is the full Chromium build, never the headless shell."""
        root = _fake_playwright(monkeypatch, tmp_path)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(root))
        _install(root, "chromium_headless_shell-1243")
        assert "chromium-1243" in browser_is_available("chromium", channel="chromium")
        _install(root, "chromium-1243")
        assert browser_is_available("chromium", channel="chromium") == ""

    def test_an_installed_browser_channel_skips_the_cache_check(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Google Chrome lives outside Playwright's cache, so an empty cache is no reason to skip."""
        root = _fake_playwright(monkeypatch, tmp_path)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(root))
        assert browser_is_available("chromium")
        assert browser_is_available("chromium", channel="chrome") == ""

    def test_an_unfinished_download_is_not_available(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """A build directory without Playwright's completion marker is a broken download."""
        root = _fake_playwright(monkeypatch, tmp_path)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(root))
        (root / "firefox-1543").mkdir(parents=True)
        assert browser_is_available("firefox")

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="XDG_CACHE_HOME is a Linux rule")
    def test_xdg_cache_home_redirects_the_cache_root(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """With no explicit path, Linux Playwright looks under `XDG_CACHE_HOME`, not `~/.cache`."""
        _fake_playwright(monkeypatch, tmp_path)
        monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
        home = tmp_path / "home"
        monkeypatch.setenv("HOME", str(home))
        _install(home / ".cache" / "ms-playwright", "webkit-2359")
        cache = tmp_path / "xdg"
        monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
        assert playwright_browsers_root() == str(cache / "ms-playwright")
        assert browser_is_available("webkit")
        _install(cache / "ms-playwright", "webkit-2359")
        assert browser_is_available("webkit") == ""

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="XDG_CACHE_HOME is a Linux rule")
    def test_home_cache_is_used_without_xdg_cache_home(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """With neither variable set, the root is `~/.cache/ms-playwright`."""
        monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
        monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert playwright_browsers_root() == str(tmp_path / ".cache" / "ms-playwright")

    def test_playwright_browsers_path_wins_over_xdg_cache_home(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """An explicit `PLAYWRIGHT_BROWSERS_PATH` is the only place looked."""
        _fake_playwright(monkeypatch, tmp_path)
        explicit = tmp_path / "browsers"
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(explicit))
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
        _install(tmp_path / "xdg" / "ms-playwright", "firefox-1543")
        assert playwright_browsers_root() == str(explicit)
        assert browser_is_available("firefox")
        _install(explicit, "firefox-1543")
        assert browser_is_available("firefox") == ""

    def test_a_relative_browsers_path_resolves_against_the_working_directory(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Playwright resolves a relative path against `INIT_CWD` or the working directory."""
        monkeypatch.delenv("INIT_CWD", raising=False)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", "pw")
        assert playwright_browsers_root() == str(tmp_path / "pw")

    def test_browsers_path_zero_means_the_package_local_browsers(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """`0` is Playwright's switch for browsers inside the driver package itself."""
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", "0")
        assert playwright_browsers_root(str(tmp_path)) == str(tmp_path / ".local-browsers")

    def test_a_revision_override_adds_its_special_directory(self, tmp_path: Path) -> None:
        """A macOS override build lives in a `_special` directory, accepted beside the default."""
        package = _write_browsers_json(tmp_path / "package")
        dirs = expected_browser_dirs("webkit", "/cache", str(package))
        assert dirs == ["/cache/webkit-2359", "/cache/webkit_mac14_special-2251"]

    def test_an_unreadable_manifest_falls_back_to_any_finished_build(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Without `browsers.json` the check accepts any completed build of the engine."""
        monkeypatch.setattr("webbpulse.e2e.browser._playwright_package_dir", lambda: str(tmp_path / "missing"))
        root = tmp_path / "browsers"
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(root))
        assert expected_browser_dirs("firefox", str(root), str(tmp_path / "missing")) is None
        assert browser_is_available("firefox")
        _install(root, "firefox-1000")
        assert browser_is_available("firefox") == ""

    def test_the_root_selectors_start_at_the_conventional_mount_points(self) -> None:
        """`#root` and `#app` are what the shell check already looks for."""
        assert ROOT_SELECTORS[:2] == ("#root", "#app")


HOOK_CONFTEST = f'''
pytest_plugins = ["webbpulse.e2e"]

{ENVIRONMENT}

from webbpulse.e2e import Goto, Journey, LoginForm, Record, RouteSpec


def pytest_e2e_login_form(env):
    """The fake product's login locators."""
    return LoginForm(path="/login")


def pytest_e2e_routes(env):
    """Two public routes, one protected and one guest-only."""
    return [
        RouteSpec(path="/", access="public"),
        RouteSpec(path="/about", access="public"),
        RouteSpec(path="/garage", access="protected"),
        RouteSpec(path="/login", access="guest-only"),
    ]


def pytest_e2e_journeys(env):
    """One read-only journey and one that records what it creates."""
    return [
        Journey(name="browse", steps=[Goto("/")], signed_in=False),
        Journey(
            name="create",
            steps=[Goto("/new"), Record("e2e-{{run_id}}-thing")],
            mutates=True,
        ),
    ]
'''

CASES = """
from webbpulse.e2e.suite import pytest_generate_tests  # noqa: F401


def test_routes(declared_route):
    assert declared_route is not None


def test_protected(protected_route):
    assert protected_route.access == "protected"


def test_guest_only(guest_only_route):
    assert guest_only_route.access == "guest-only"


def test_journeys(journey):
    assert journey.name
"""


class TestParametrisation:
    """Tests for `pytest_generate_tests` turning the hook results into junit cases."""

    def test_each_declaration_becomes_its_own_case(self, pytester: pytest.Pytester) -> None:
        """Four routes, one protected, one guest-only and two journeys, each its own case."""
        pytester.makeconftest(HOOK_CONFTEST)
        pytester.makepyfile(test_cases=CASES)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider")
        result.assert_outcomes(passed=8)

    def test_the_case_ids_name_the_route_and_the_journey(self, pytester: pytest.Pytester) -> None:
        """A failure has to say which route or journey, not which assertion tripped."""
        pytester.makeconftest(HOOK_CONFTEST)
        pytester.makepyfile(test_cases=CASES)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "--collect-only", "-q")
        result.stdout.fnmatch_lines(["*protected:/garage*"])
        result.stdout.fnmatch_lines(["*test_journeys[[]create[]]*"])

    def test_the_hooks_are_called_once_for_the_whole_session(self, pytester: pytest.Pytester) -> None:
        """Four fixtures and several cases, but the product's hooks run once each."""
        pytester.makeconftest(
            HOOK_CONFTEST.replace(
                'def pytest_e2e_routes(env):\n    """Two public routes, one protected and one guest-only."""',
                'def pytest_e2e_routes(env):\n    """Two public routes, one protected and one guest-only."""\n'
                '    with open("routes.log", "a") as handle:\n        handle.write("called\\n")',
            )
        )
        pytester.makepyfile(test_cases=CASES)
        pytester.runpytest_inprocess("-p", "no:cacheprovider")
        assert (pytester.path / "routes.log").read_text().count("called") == 1

    def test_no_declaration_skips_with_a_reason(self, pytester: pytest.Pytester) -> None:
        """A product with no browser hooks gets skips naming the hook, not fixture errors."""
        pytester.makeconftest(f'pytest_plugins = ["webbpulse.e2e"]\n{ENVIRONMENT}')
        pytester.makepyfile(test_cases=CASES)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-rs")
        result.assert_outcomes(skipped=4)
        result.stdout.fnmatch_lines(["*pytest_e2e_routes declared no routes*"])

    def test_declaring_only_public_routes_skips_the_guard_cases(self, pytester: pytest.Pytester) -> None:
        """The route cases run; the protected and guest-only ones skip with their own reason."""
        pytester.makeconftest(
            f'''
pytest_plugins = ["webbpulse.e2e"]

{ENVIRONMENT}

from webbpulse.e2e import RouteSpec


def pytest_e2e_routes(env):
    """One public route and nothing else."""
    return [RouteSpec(path="/", access="public")]
'''
        )
        pytester.makepyfile(test_cases=CASES)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-rs")
        result.assert_outcomes(passed=1, skipped=3)
        result.stdout.fnmatch_lines(["*declared no protected routes*"])


class TestMutatingJourneyRefusal:
    """Tests for a mutating journey with no `Record` step failing at collection."""

    def test_the_session_fails_before_any_case_runs(self, pytester: pytest.Pytester) -> None:
        """A journey that would leak must never get as far as touching the stage."""
        pytester.makeconftest(
            f'''
pytest_plugins = ["webbpulse.e2e"]

{ENVIRONMENT}

from webbpulse.e2e import Goto, Journey


def pytest_e2e_journeys(env):
    """A journey that mutates and records nothing, which the constructor refuses."""
    return [Journey(name="leaky", steps=[Goto("/new")], mutates=True)]
'''
        )
        pytester.makepyfile(test_cases=CASES)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider")
        assert result.ret != 0
        result.stdout.fnmatch_lines(["*no Record step*"])

    def test_the_message_says_which_journey(self, pytester: pytest.Pytester) -> None:
        """A product with a dozen journeys needs the one that is wrong named."""
        pytester.makeconftest(
            f'''
pytest_plugins = ["webbpulse.e2e"]

{ENVIRONMENT}

from webbpulse.e2e import Goto, Journey


def pytest_e2e_journeys(env):
    """A named journey that mutates and records nothing."""
    return [Journey(name="create-a-build", steps=[Goto("/new")], mutates=True)]
'''
        )
        pytester.makepyfile(test_cases=CASES)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider")
        result.stdout.fnmatch_lines(["*create-a-build*"])


class TestSuiteExports:
    """Tests for what the star import a product writes brings across."""

    def test_the_browser_group_is_exported(self) -> None:
        """`TestBrowser` reaches the product's `test_shared.py` through `__all__`."""
        assert "TestBrowser" in suite.__all__
        assert hasattr(suite, "TestBrowser")

    def test_a_star_import_lands_the_browser_group(self) -> None:
        """The one line a product writes yields the group as well as the hook."""
        namespace: dict[str, object] = {}
        exec("from webbpulse.e2e.suite import *", namespace)
        assert "TestBrowser" in namespace

    def test_the_declaration_types_are_importable_from_the_plugin(self) -> None:
        """A conftest imports these by name, so they are part of the package surface."""
        for name in ("LoginForm", "RouteSpec", "Journey", "Goto", "Click", "Fill", "Record"):
            assert name in e2e.__all__
            assert hasattr(e2e, name)


REFRESH = f"{API}/api/auth/refresh"

PROBE_ERROR = "console.error: Failed to load resource: the server responded with a status of 401 ()"


class TestSessionProbeExemption:
    """The shared auth client's cold-load `POST /api/auth/refresh` probe is always exempt.

    `@webbpulse/auth` asks on every cold load whether a refresh cookie exists, and with no
    session the API correctly answers 401 `NO_SESSION`. Counting that one exchange failed the
    sign-in journey and every product journey that starts from a cold load, because those
    cases are signed in and so do not set the guard-status flag.
    """

    def test_the_probe_is_not_a_failed_request_when_signed_in(self) -> None:
        """The exemption does not depend on `ignore_guard_statuses`."""
        requests = FailedRequests(api_base_url=API)
        requests.record(REFRESH, 401)
        assert not requests

    def test_the_probe_is_not_a_console_error_when_signed_in(self) -> None:
        """The console listener's copy of the same event is exempt on the same terms."""
        errors = ConsoleErrors(api_base_url=API)
        errors.record(PROBE_ERROR, REFRESH)
        assert not errors

    def test_the_probe_is_recognised_from_the_message_text_alone(self) -> None:
        """A browser that reports the URL only inside the text is still matched."""
        errors = ConsoleErrors(api_base_url=API)
        text = f"Failed to load resource: the server responded with a status of 401 for {REFRESH}"
        errors.record(f"console.error: {text}")
        assert not errors

    def test_a_query_string_on_the_probe_is_still_the_probe(self) -> None:
        """Matching is on the path, so a cache-busting query does not defeat it."""
        requests = FailedRequests(api_base_url=API)
        requests.record(f"{REFRESH}?t=1", 401)
        assert not requests

    @pytest.mark.parametrize("status", [403, 500, 404])
    def test_only_a_401_on_that_path_is_exempt(self, status: int) -> None:
        """A different status from the same path is a real failure and still counts."""
        requests = FailedRequests(api_base_url=API)
        requests.record(REFRESH, status)
        assert requests

    def test_a_401_on_another_path_still_counts(self) -> None:
        """Nothing but the refresh path gains the exemption."""
        requests = FailedRequests(api_base_url=API)
        requests.record(f"{API}/api/builds", 401)
        assert requests

    def test_the_probe_path_on_another_origin_still_counts(self) -> None:
        """The path is only exempt under this product's own API base."""
        assert not is_session_probe("https://other.example.invalid/api/auth/refresh", 401, API)

    def test_the_guard_semantics_are_unchanged_for_everything_else(self) -> None:
        """An anonymous case still exempts guard statuses on other paths, as before."""
        requests = FailedRequests(api_base_url=API, ignore_guard_statuses=True)
        requests.record(f"{API}/api/builds", 401)
        assert not requests

    def test_a_render_error_is_never_exempted_by_the_probe_rule(self) -> None:
        """An uncaught page error carries no status, so it can never match."""
        errors = ConsoleErrors(api_base_url=API)
        errors.record("pageerror: TypeError: undefined is not a function")
        assert errors


class TestReportOnlyCspViolations:
    """A CSP violation the browser only reported is not the app under test's failure.

    CMP staging run 34805419305 failed `public:/` on the AdSense iframe reporting its own
    `frame-ancestors` policy against `www.google.com`. The app can neither cause it nor fix
    it, and the browser took no action, so it must not fail a render case.
    """

    ADSENSE = (
        "Framing 'https://www.google.com/' violates the following report-only Content "
        "Security Policy directive: \"frame-ancestors 'self'\". The violation has been "
        "logged, but no further action has been taken."
    )

    def test_the_adsense_report_only_violation_is_exempt(self) -> None:
        """The exact message the staging run failed on must not be recorded."""
        errors = ConsoleErrors(api_base_url=API)
        errors.record(self.ADSENSE)
        assert not errors

    def test_the_exemption_is_unconditional(self) -> None:
        """A signed-in journey's page reports the same third-party frame the same way."""
        errors = ConsoleErrors(api_base_url=API, ignore_guard_statuses=False)
        errors.record(self.ADSENSE)
        assert not errors

    def test_the_match_is_case_insensitive(self) -> None:
        """Browsers differ on the casing of the directive name they quote."""
        errors = ConsoleErrors(api_base_url=API)
        errors.record("Refused to frame: violates the following REPORT-ONLY CONTENT SECURITY POLICY directive")
        assert not errors

    def test_an_enforced_violation_still_counts(self) -> None:
        """An enforced policy blocked something, which is a real defect in the app's own page."""
        errors = ConsoleErrors(api_base_url=API)
        errors.record(
            "Refused to load the script 'https://cdn.invalid/x.js' because it violates the "
            "following Content Security Policy directive: \"script-src 'self'\"."
        )
        assert errors

    def test_an_unrelated_console_error_still_counts(self) -> None:
        """Nothing but a report-only CSP message gains this exemption."""
        errors = ConsoleErrors(api_base_url=API)
        errors.record("pageerror: TypeError: undefined is not a function")
        assert errors

    def test_the_predicate_is_callable_on_its_own(self) -> None:
        """The exemption is a named method, so a product can ask the same question."""
        errors = ConsoleErrors()
        assert errors.is_report_only_csp_violation(self.ADSENSE)
        assert not errors.is_report_only_csp_violation("Content Security Policy directive")


class TestTraceRedaction:
    """The durable e2e user's password never reaches a trace zip in the artifacts directory.

    Playwright records a `fill` step's parameters verbatim, and so does every other typing
    path it offers, so the trace is scrubbed before it is written where CI collects it.
    """

    @staticmethod
    def _zip_with_the_secret(path: object, secret: str) -> None:
        """Build a small zip carrying the secret in two separate entries."""
        with zipfile.ZipFile(str(path), "w") as writer:
            writer.writestr(
                "trace.trace",
                '{"method":"fill","params":{"selector":"#pw","value":"' + secret + '"}}\n{"type":"log"}\n',
            )
            writer.writestr("trace.network", '{"body":"password=' + secret + '"}')
            writer.writestr("resources/page.html", f"<input value='{secret}'>")

    def test_every_entry_is_scrubbed(self, tmp_path: object) -> None:
        """The secret is gone from all three entries, and the count names how many changed."""
        secret = "a-very-secret-password"
        source = tmp_path / "raw.zip"  # type: ignore[operator]
        destination = tmp_path / "out" / "trace.zip"  # type: ignore[operator]
        self._zip_with_the_secret(source, secret)

        changed = redact_zip(source, destination, secret)

        assert changed == 3
        with zipfile.ZipFile(str(destination)) as reader:
            names = reader.namelist()
            assert names == ["trace.trace", "trace.network", "resources/page.html"]
            for name in names:
                assert secret.encode() not in reader.read(name)
                assert TRACE_REDACTION_MARKER in reader.read(name)

    def test_the_trace_entry_stays_valid_jsonl(self, tmp_path: object) -> None:
        """Replacing bytes inside a JSON string leaves the trace parseable, so it still opens."""
        secret = "a-very-secret-password"
        source = tmp_path / "raw.zip"  # type: ignore[operator]
        destination = tmp_path / "trace.zip"  # type: ignore[operator]
        self._zip_with_the_secret(source, secret)

        redact_zip(source, destination, secret)

        with zipfile.ZipFile(str(destination)) as reader:
            lines = [line for line in reader.read("trace.trace").decode().splitlines() if line.strip()]
            parsed = [json.loads(line) for line in lines]
        assert parsed[0]["params"]["value"] == TRACE_REDACTION_MARKER.decode()

    def test_an_untouched_entry_is_copied_through(self, tmp_path: object) -> None:
        """An entry that never held the secret is preserved exactly."""
        source = tmp_path / "raw.zip"  # type: ignore[operator]
        destination = tmp_path / "trace.zip"  # type: ignore[operator]
        with zipfile.ZipFile(str(source), "w") as writer:
            writer.writestr("trace.trace", "no secret here")

        assert redact_zip(source, destination, "a-very-secret-password") == 0
        with zipfile.ZipFile(str(destination)) as reader:
            assert reader.read("trace.trace") == b"no secret here"

    def test_several_secrets_are_scrubbed_longest_first(self, tmp_path: Path) -> None:
        """A secret that contains another leaves no fragment, and an empty one is ignored."""
        source = tmp_path / "raw.zip"
        with zipfile.ZipFile(source, "w") as writer:
            writer.writestr("trace.trace", "first-secret-extended first-secret other-secret")

        assert redact_zip(source, tmp_path / "trace.zip", ["", "first-secret", "first-secret-extended", "other-secret"])
        with zipfile.ZipFile(tmp_path / "trace.zip") as reader:
            assert reader.read("trace.trace") == b" ".join([TRACE_REDACTION_MARKER] * 3)

    def test_a_percent_encoded_secret_is_scrubbed(self, tmp_path: Path) -> None:
        """A password a URL or form body percent-encoded, in either hex case, is replaced."""
        secret = "synthetic p@ss~word"
        source = tmp_path / "raw.zip"
        with zipfile.ZipFile(source, "w") as writer:
            writer.writestr("trace.network", "p=synthetic+p%40ss~word q=synthetic%20p%40ss%7eword")

        assert redact_zip(source, tmp_path / "trace.zip", secret) == 1
        with zipfile.ZipFile(tmp_path / "trace.zip") as reader:
            assert reader.read("trace.network") == b"p=" + TRACE_REDACTION_MARKER + b" q=" + TRACE_REDACTION_MARKER

    def test_a_secret_json_escapes_is_scrubbed(self, tmp_path: Path) -> None:
        """A quote or a backslash in the password does not hide it from the scrub."""
        secret = 'quote"back\\slash-secret'
        source = tmp_path / "raw.zip"
        with zipfile.ZipFile(source, "w") as writer:
            writer.writestr("trace.trace", json.dumps({"value": secret}))

        assert redact_zip(source, tmp_path / "trace.zip", secret) == 1
        with zipfile.ZipFile(tmp_path / "trace.zip") as reader:
            assert json.loads(reader.read("trace.trace")) == {"value": TRACE_REDACTION_MARKER.decode()}


class _StagedTracing:
    """A context's tracing that writes a known trace and records where it was asked to."""

    def __init__(self, entry: bytes) -> None:
        self.entry = entry
        self.written: list[Path] = []

    @property
    def tracing(self) -> _StagedTracing:
        """Stand in for the browser context as well as its tracing."""
        return self

    def cookies(self) -> list[dict[str, str]]:
        """Answer an empty cookie jar, as a fresh context does."""
        return []

    def stop(self, path: str) -> None:
        """Write the raw trace where the caller asked for it."""
        self.written.append(Path(path))
        with zipfile.ZipFile(path, "w") as writer:
            writer.writestr("trace.trace", self.entry)


class TestTraceIsAlwaysStaged:
    """Playwright never writes a raw trace into the directory CI collects."""

    @pytest.mark.parametrize(
        ("secrets", "expected"),
        [
            pytest.param(frozenset[str](), b'["typed a-very-secret-password"]\n', id="no-known-password"),
            pytest.param(
                frozenset({"a-very-secret-password"}),
                b'["typed ' + TRACE_REDACTION_MARKER + b'"]\n',
                id="known-password",
            ),
        ],
    )
    def test_the_raw_trace_goes_to_a_temporary_file(
        self, tmp_path: Path, secrets: frozenset[str], expected: bytes
    ) -> None:
        """With no known password the trace is copied through unchanged, by the same staged path."""
        instance = _StagedTracing(b'["typed a-very-secret-password"]\n')
        destination = tmp_path / "artifacts" / "case-trace.zip"

        _stop_tracing_redacted(instance, destination, secrets)

        (raw,) = instance.written
        assert not raw.is_relative_to(tmp_path)
        assert not raw.exists()
        with zipfile.ZipFile(destination) as reader:
            assert reader.namelist() == ["trace.trace"]
            assert reader.read("trace.trace") == expected

    def test_a_trace_is_kept_across_filesystems(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A temporary directory on another filesystem, where a rename fails, still keeps the trace."""
        monkeypatch.setattr(os, "rename", _refuse_cross_device)
        monkeypatch.setattr(os, "replace", _refuse_cross_device)
        destination = tmp_path / "artifacts" / "case-trace.zip"

        _stop_tracing_redacted(_StagedTracing(b'["step"]\n'), destination, frozenset())

        with zipfile.ZipFile(destination) as reader:
            assert reader.read("trace.trace") == b'["step"]\n'
        assert [path.name for path in destination.parent.iterdir()] == ["case-trace.zip"]

    def test_a_failed_move_drops_the_trace_with_a_note(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A copy that fails part way leaves no partial trace and does not raise at teardown."""

        def fill_the_disk(_source: object, target: Path) -> None:
            """Write part of the file, then fail as a full disk does."""
            target.write_bytes(b"partial")
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(shutil, "move", fill_the_disk)
        destination = tmp_path / "artifacts" / "case-trace.zip"

        _stop_tracing_redacted(_StagedTracing(b'["step"]\n'), destination, frozenset())

        (note,) = destination.parent.iterdir()
        assert note.name == "case-trace-dropped.txt"
        assert "OSError" in note.read_text()


def _refuse_cross_device(*_args: object, **_kwargs: object) -> None:
    """Fail as a rename between two filesystems does."""
    raise OSError(errno.EXDEV, "Cross-device link")


EPHEMERAL_PASSWORD = "ephemeral-Secret-1"
OTHER_PASSWORD = "other-Secret-2"
DURABLE_PASSWORD = "durable-Secret-3"

TRACE_CONFTEST = f"""
import json
import os
import zipfile

import pytest

from webbpulse.e2e.journeys import LoginForm

pytest_plugins = ["webbpulse.e2e"]
{ENVIRONMENT}
os.environ.update(
    E2E_MINT_ENABLED="true",
    E2E_KMS_KEY_ID="alias/example",
    E2E_ISSUER="https://api.staging.example.invalid",
    E2E_AUDIENCE="example",
    E2E_USER_EMAIL="",
    E2E_USER_PASSWORD=os.environ.get("TEST_DURABLE_PASSWORD", ""),
    E2E_BROWSER_ARTIFACTS_DIR="artifacts",
)


class Tracing:
    def __init__(self):
        self.entries = []
        self.cookies = []

    def start(self, **_):
        pass

    def stop(self, path=None):
        if path is not None:
            with zipfile.ZipFile(path, "w") as writer:
                writer.writestr("trace.trace", json.dumps(self.entries))
                writer.writestr("trace.network", json.dumps(self.cookies))


class Page:
    def __init__(self, context):
        self.context = context

    def goto(self, *_args, **_kwargs):
        pass

    click = close = wait_for_selector = on = goto

    def fill(self, selector, value):
        self.context.tracing.entries.append([selector, value])


class Context:
    def __init__(self):
        self.tracing = Tracing()
        self.pages = []

    def add_cookies(self, cookies):
        self.tracing.cookies.extend(cookies)

    def cookies(self):
        return list(self.tracing.cookies)

    def new_page(self):
        return Page(self)

    def close(self):
        pass


class Browser:
    def new_context(self, **_):
        return Context()


@pytest.fixture(scope="session")
def browser():
    return Browser()


@pytest.fixture(scope="session")
def anon():
    return object()


@pytest.fixture(scope="session")
def admin_mint_token():
    return "admin-token"


@pytest.fixture(scope="session", autouse=True)
def e2e_hygiene():
    pass


@pytest.fixture(scope="session")
def login_form():
    return LoginForm(path="/login")
"""


class TestTraceKeepsNoTypedPassword:
    """A failed case's trace holds no password, whichever user the case signed in as."""

    @pytest.fixture(autouse=True)
    def created(self, monkeypatch: pytest.MonkeyPatch) -> list[EphemeralUser]:
        """Replace the create and delete calls, and return the users the inner run created."""
        users: list[EphemeralUser] = []

        def create(*_args: object, **_kwargs: object) -> EphemeralUser:
            """Hand back a user with a known password, as the create route would."""
            own = Credentials(email="e2e-1@e2e.invalid", password=EPHEMERAL_PASSWORD, user_id="u1", ephemeral=True)
            users.append(EphemeralUser(credentials=own, user_id="u1"))
            return users[-1]

        def deleted(*_args: object, **_kwargs: object) -> str:
            """Report a clean delete."""
            return ""

        monkeypatch.setattr(e2e, "attempt_ephemeral_user", create)
        monkeypatch.setattr(e2e, "describe_delete_failure", deleted)
        return users

    def _trace(self, pytester: pytest.Pytester, case: str) -> bytes:
        """Run one failing case against a fake browser and return its trace entry."""
        pytester.makeconftest(TRACE_CONFTEST)
        pytester.makepyfile(test_trace=case)
        pytester.runpytest_inprocess("-p", "no:cacheprovider").assert_outcomes(failed=1)
        (written,) = (pytester.path / "artifacts").glob("*-trace.zip")
        with zipfile.ZipFile(written) as reader:
            return reader.read("trace.trace")

    @pytest.mark.parametrize(
        ("case", "password"),
        [
            pytest.param("def test_it(signed_in_page):\n    assert False", EPHEMERAL_PASSWORD, id="signed-in-page"),
            pytest.param(
                "def test_it(page, ephemeral_user):\n"
                "    page.fill('#password', ephemeral_user.credentials.password)\n"
                "    assert False",
                EPHEMERAL_PASSWORD,
                id="typed-by-the-case",
            ),
            pytest.param(
                "from webbpulse.e2e.browser import sign_in\n"
                "from webbpulse.e2e.ephemeral import Credentials\n"
                "def test_it(page, login_form, e2e_env):\n"
                f"    sign_in(page, login_form, e2e_env, Credentials(email='o', password='{OTHER_PASSWORD}'))\n"
                "    assert False",
                OTHER_PASSWORD,
                id="another-user",
            ),
        ],
    )
    def test_no_durable_password_is_configured(self, pytester: pytest.Pytester, case: str, password: str) -> None:
        """With `E2E_USER_PASSWORD` empty the trace is still scrubbed of what was typed."""
        trace = self._trace(pytester, case)
        assert password.encode() not in trace
        assert TRACE_REDACTION_MARKER in trace

    def test_the_durable_password_is_still_scrubbed(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Both passwords go when a case types the durable one beside the ephemeral user's."""
        monkeypatch.setenv("TEST_DURABLE_PASSWORD", DURABLE_PASSWORD)
        case = (
            "def test_it(signed_in_page, e2e_env):\n"
            "    signed_in_page.fill('#password', e2e_env.user_password)\n"
            "    assert False"
        )
        trace = self._trace(pytester, case)
        assert DURABLE_PASSWORD.encode() not in trace
        assert EPHEMERAL_PASSWORD.encode() not in trace
        assert trace.count(TRACE_REDACTION_MARKER) == 2

    def test_a_case_that_never_signs_in_creates_no_user(
        self, pytester: pytest.Pytester, created: list[EphemeralUser]
    ) -> None:
        """Working out what to scrub does not bring an ephemeral user into being."""
        trace = self._trace(pytester, "def test_it(page):\n    page.fill('#search', 'hello')\n    assert False")
        assert b"hello" in trace
        assert created == []


class _RecordingPage:
    """A page that records every call and answers waits from a scripted marker timeline."""

    def __init__(self, detached: tuple[str, ...] = ()) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self._detached = set(detached)

    def goto(self, path: str, **_: object) -> None:
        self.calls.append(("goto", path, ""))

    def fill(self, selector: str, _value: str) -> None:
        self.calls.append(("fill", selector, ""))

    def click(self, selector: str) -> None:
        self.calls.append(("click", selector, ""))

    def wait_for_selector(self, selector: str, state: str = "visible", **_: object) -> None:
        self.calls.append(("wait", selector, state))
        if state == "detached" and selector not in self._detached:
            msg = f"{selector} never detached"
            raise TimeoutError(msg)

    def waits(self) -> list[tuple[str, str]]:
        """The wait calls only, as selector and state pairs."""
        return [(selector, state) for kind, selector, state in self.calls if kind == "wait"]


class TestSignInSettles:
    """`sign_in` hands back a page whose login route has actually gone.

    The signed-in marker going visible is not a settled sign-in: an app whose header reads
    the session store shows it before the router swaps the login route away, so for a frame
    the marker and the login form are both up.
    """

    def test_it_waits_for_the_marker_and_then_the_form_to_detach(self) -> None:
        """Both waits run, the visible marker first and the detached submit button second."""
        form = LoginForm(path="/login")
        page = _RecordingPage(detached=(form.submit,))

        sign_in(page, form, _Env())

        assert page.waits() == [(form.signed_in_marker, "visible"), (form.submit, "detached")]

    def test_a_login_form_that_never_leaves_fails_the_sign_in(self) -> None:
        """A marker that appears over a login page still up is reported as sign-in failing."""
        form = LoginForm(path="/login")
        page = _RecordingPage()

        with pytest.raises(BrowserFailure, match="does not complete a sign-in"):
            sign_in(page, form, _Env())

    def test_the_password_never_reaches_the_failure_message(self) -> None:
        """The refusal names the path and the marker, never a value from the form."""
        form = LoginForm(path="/login")
        page = _RecordingPage()

        with pytest.raises(BrowserFailure) as caught:
            sign_in(page, form, _Env())

        assert _Env().user_password not in str(caught.value)


class TestSignOutClearsFirst:
    """`sign_out` waits for the signed-in marker to go before reading the signed-out one.

    A shared session client holds `isAuthenticated` true while the logout call is in
    flight, so the header keeps the marker up until that call settles.
    """

    def test_the_signed_in_marker_must_detach_before_the_login_form_is_read(self) -> None:
        """The detach wait comes first, so the assertion never races the logout call."""
        form = LoginForm(path="/login")
        page = _RecordingPage(detached=(form.signed_in_marker,))

        sign_out(page, form, _Env())

        assert page.waits() == [
            (form.signed_in_marker, "detached"),
            (form.signed_out_marker, "visible"),
        ]

    def test_it_clicks_sign_out_before_waiting(self) -> None:
        """The click is the first call, so the waits describe the state it produced."""
        form = LoginForm(path="/login")
        page = _RecordingPage(detached=(form.signed_in_marker,))

        sign_out(page, form, _Env())

        assert page.calls[0] == ("click", form.sign_out, "")

    def test_a_marker_that_never_goes_away_still_fails(self) -> None:
        """A session the app never clears keeps raising, which is the defect this case exists for."""
        form = LoginForm(path="/login")
        page = _RecordingPage()

        with pytest.raises(TimeoutError):
            sign_out(page, form, _Env())


LAUNCH_CONFTEST = f"""
import json
import pathlib

import pytest

pytest_plugins = ["webbpulse.e2e"]
{ENVIRONMENT}


class _Instance:
    def close(self):
        pass


class _Engine:
    def launch(self, **options):
        pathlib.Path("launch.json").write_text(json.dumps(options))
        return _Instance()


class _Driver:
    chromium = _Engine()


@pytest.fixture(scope="session")
def playwright():
    return _Driver()
"""

LAUNCH_CASE = """
def test_launch(browser):
    assert browser is not None
"""


class TestBrowserChannel:
    """Tests for the `E2E_BROWSER_CHANNEL` pass-through to Playwright's launch."""

    def _launch_options(self, pytester: pytest.Pytester) -> dict[str, object]:
        """Run the `browser` fixture against a fake driver and return what it launched with."""
        pytester.makeconftest(LAUNCH_CONFTEST)
        pytester.makepyfile(test_launch=LAUNCH_CASE)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider")
        result.assert_outcomes(passed=1)
        options: dict[str, object] = json.loads((pytester.path / "launch.json").read_text())
        return options

    def test_a_named_channel_is_passed_to_launch(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Chrome for Testing is what a performance measurement launches."""
        monkeypatch.setenv("E2E_BROWSER_CHANNEL", "chromium")
        assert self._launch_options(pytester) == {"headless": True, "channel": "chromium"}

    def test_no_channel_is_passed_when_unset(self, pytester: pytest.Pytester) -> None:
        """Unset keeps the launch exactly as before, which is the headless shell."""
        assert self._launch_options(pytester) == {"headless": True}


GATE_POLICY = "synthetic-Policy-value__"
GATE_SIGNATURE = "synthetic~Signature-value_"
GATE_KEY_PAIR_ID = "KSYNTHETIC"

GATED_CASE = f"""
import pytest

from webbpulse.e2e.gate import GateCookies


@pytest.fixture(scope="session")
def gate_cookies():
    return GateCookies(
        policy="{GATE_POLICY}",
        signature="{GATE_SIGNATURE}",
        key_pair_id="{GATE_KEY_PAIR_ID}",
        domain="staging.example.invalid",
        expires=1,
    )


def test_it(page):
    assert False
"""


class TestTraceKeepsNoGateCookie:
    """A failed case's trace cannot be used to pass the web gate."""

    def test_the_gate_cookies_are_scrubbed_from_the_network_log(self, pytester: pytest.Pytester) -> None:
        """The cookies are still sent and named in the trace, without the values that admit a request."""
        pytester.makeconftest(TRACE_CONFTEST)
        pytester.makepyfile(test_gated=GATED_CASE)
        pytester.runpytest_inprocess("-p", "no:cacheprovider").assert_outcomes(failed=1)

        (written,) = (pytester.path / "artifacts").glob("*-trace.zip")
        with zipfile.ZipFile(written) as reader:
            network = reader.read("trace.network").decode()
        values = {cookie["name"]: cookie["value"] for cookie in json.loads(network)}
        assert {values[name] for name in COOKIE_NAMES} == {TRACE_REDACTION_MARKER.decode()}
        assert GATE_POLICY not in network
        assert GATE_SIGNATURE not in network
        assert GATE_KEY_PAIR_ID not in network


HAND_TYPED = "hand-typed-secret-value"
DIRECT_PASSWORD = "synthetic-Direct-Wiring-9!"
DIRECT_USER_CASE = f"""
from webbpulse.e2e.ephemeral import create_ephemeral_user


class Created:
    status_code = 201
    text = ""

    def json(self):
        return {{"user_id": "user-1"}}


class Client:
    def with_token(self, token):
        return self

    def post(self, path, *, json=None):
        return Created()


def test_it(page):
    create_ephemeral_user(Client(), run_id="run-1", admin_token="admin", password={DIRECT_PASSWORD!r})
    page.fill("#new-password", {DIRECT_PASSWORD!r})
    assert False
"""
COOKIE_JAR_VALUE = "synthetic-session-cookie-value"


class TestRegisteredSecrets:
    """A value a case types itself is scrubbed once the case registers it."""

    def test_a_registered_secret_is_scrubbed(self, pytester: pytest.Pytester) -> None:
        """The value the case typed is gone from the failed case's trace."""
        pytester.makeconftest(TRACE_CONFTEST)
        pytester.makepyfile(
            test_typed=(
                "from webbpulse.e2e import register_trace_secret\n\n"
                "def test_it(page):\n"
                f"    register_trace_secret(page, {HAND_TYPED!r})\n"
                f"    page.fill('#new-password', {HAND_TYPED!r})\n"
                "    assert False\n"
            )
        )
        pytester.runpytest_inprocess("-p", "no:cacheprovider").assert_outcomes(failed=1)
        (written,) = (pytester.path / "artifacts").glob("*-trace.zip")
        with zipfile.ZipFile(written) as reader:
            trace = reader.read("trace.trace")
        assert HAND_TYPED.encode() not in trace
        assert TRACE_REDACTION_MARKER in trace

    def test_a_user_the_case_creates_directly_needs_no_registration(self, pytester: pytest.Pytester) -> None:
        """A password sent by a direct `create_ephemeral_user` call is scrubbed from the trace."""
        pytester.makeconftest(TRACE_CONFTEST)
        pytester.makepyfile(test_direct=DIRECT_USER_CASE)
        pytester.runpytest_inprocess("-p", "no:cacheprovider").assert_outcomes(failed=1)
        assert DIRECT_PASSWORD in created_passwords()
        (written,) = (pytester.path / "artifacts").glob("*-trace.zip")
        with zipfile.ZipFile(written) as reader:
            trace = reader.read("trace.trace")
        assert b"#new-password" in trace
        assert DIRECT_PASSWORD.encode() not in trace
        assert TRACE_REDACTION_MARKER in trace

    def test_a_page_the_plugin_did_not_make_is_refused(self) -> None:
        """Registering against an untraced page would protect nothing, so it raises."""

        class Untraced:
            """A context the plugin never saw."""

        with pytest.raises(TypeError):
            register_trace_secret(Untraced(), HAND_TYPED)


class TestTraceFailsClosed:
    """A trace the fixture cannot scrub is dropped, never kept as it was recorded."""

    output: str = ""

    def _run(self, pytester: pytest.Pytester, conftest: str, case: str) -> Path:
        """Run one failing case against the fake browser and return its artifacts directory.

        Warnings are errors in the inner run, as many product suites configure them, so a
        dropped trace is shown to be reported without failing the teardown.
        """
        pytester.makeconftest(conftest)
        pytester.makepyfile(test_case=case)
        result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-W", "error")
        result.assert_outcomes(failed=1)
        self.output = result.stdout.str()
        return pytester.path / "artifacts"

    def test_the_context_cookie_values_are_scrubbed(self, pytester: pytest.Pytester) -> None:
        """A cookie the session set is replaced wherever the trace repeats its value."""
        artifacts = self._run(
            pytester,
            TRACE_CONFTEST,
            "def test_it(page):\n"
            f"    page.context.add_cookies([{{'name': 'sid', 'value': {COOKIE_JAR_VALUE!r}}}])\n"
            f"    page.fill('#echo', 'seen ' + {COOKIE_JAR_VALUE!r})\n"
            "    assert False\n",
        )
        (written,) = artifacts.glob("*-trace.zip")
        with zipfile.ZipFile(written) as reader:
            assert all(COOKIE_JAR_VALUE.encode() not in reader.read(name) for name in reader.namelist())

    def test_an_unparsable_trace_is_dropped_with_a_note(self, pytester: pytest.Pytester) -> None:
        """No trace is written, and a note beside it says why without quoting the content."""
        conftest = TRACE_CONFTEST.replace(
            'writer.writestr("trace.trace", json.dumps(self.entries))',
            'writer.writestr("trace.trace", "{" + json.dumps(self.entries))',
        )
        artifacts = self._run(
            pytester, conftest, f"def test_it(page):\n    page.fill('#pw', {HAND_TYPED!r})\n    assert False\n"
        )
        assert list(artifacts.glob("*-trace.zip")) == []
        (note,) = artifacts.glob(f"*{DROPPED_TRACE_SUFFIX}")
        text = note.read_text()
        assert "dropped" in text
        assert "trace.trace" in text
        assert HAND_TYPED not in text
        assert "was dropped rather than kept unscrubbed" in self.output

    def test_a_context_whose_cookies_cannot_be_read_drops_the_trace(self, pytester: pytest.Pytester) -> None:
        """Failing to learn the cookie values is a failure to scrub, so nothing is kept."""
        conftest = TRACE_CONFTEST.replace(
            "    def cookies(self):\n        return list(self.tracing.cookies)\n",
            "    def cookies(self):\n        raise RuntimeError('the browser went away')\n",
        )
        artifacts = self._run(pytester, conftest, "def test_it(page):\n    assert False\n")
        assert list(artifacts.glob("*-trace.zip")) == []
        (note,) = artifacts.glob(f"*{DROPPED_TRACE_SUFFIX}")
        assert "RuntimeError" in note.read_text()
        assert "went away" not in note.read_text()

    def test_a_secret_that_survives_the_scrub_drops_the_trace(self, pytester: pytest.Pytester) -> None:
        """The final check finds a registered value no replacement could reach, so nothing is kept."""
        conftest = TRACE_CONFTEST.replace(
            'writer.writestr("trace.trace", json.dumps(self.entries))',
            'writer.writestr("trace.trace", json.dumps([*self.entries, 12345678]))',
        )
        artifacts = self._run(
            pytester,
            conftest,
            "from webbpulse.e2e import register_trace_secret\n\n"
            "def test_it(page):\n"
            "    register_trace_secret(page, '12345678')\n"
            "    assert False\n",
        )
        assert list(artifacts.glob("*-trace.zip")) == []
        (note,) = artifacts.glob(f"*{DROPPED_TRACE_SUFFIX}")
        text = note.read_text()
        assert "still present" in text
        assert "12345678" not in text
        assert "was dropped rather than kept unscrubbed" in self.output
