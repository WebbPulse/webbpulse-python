"""Playwright fixtures for driving the deployed SPA the way a person does.

The API groups prove the gateway routes and the identity flows; none of them proves the
app renders. A bundle that joined the wrong API base, a route guard that unmounts on a
loading flag, a router with no catch-all: all three answer 200 to an httpx probe and show a
person a blank page. These fixtures open the real browser against the deployed origin,
carrying the staging gate cookies so the CloudFront function admits the request.

Everything is the synchronous Playwright API, because the suite around it is synchronous
and a mixed event loop under pytest costs more than it buys. A failing test leaves a
`trace.zip` and a screenshot under `E2E_BROWSER_ARTIFACTS_DIR`, named after the node id, which
is the difference between a red CI job and a reproducible one.

Importing this module does not import Playwright; the fixtures do, and skip with a clear
reason when it or its browser binary is absent.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import zipfile
from collections.abc import Collection, Generator, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import pytest

from .client import READ_ONLY_SIGNED_IN_MARKER, SAFE_METHODS, is_under_base_url, same_origin_api_base_url
from .ephemeral import created_passwords
from .gate import GateCookies
from .identity import DEFAULT_LOGIN_PATH, DEFAULT_REFRESH_PATH
from .journeys import Journey, LoginForm, RouteSpec
from .trace_scrub import TraceScrubError, scrub_trace, secret_spellings

__all__ = [
    "DEFAULT_ARTIFACTS_DIR",
    "ROOT_SELECTORS",
    "TRACE_REDACTION_MARKER",
    "BrowserFailure",
    "ConsoleErrors",
    "FailedRequests",
    "ReadOnlyRouteGuard",
    "artifact_name",
    "browser_is_available",
    "expected_browser_dirs",
    "is_read_only_guarded",
    "is_session_probe",
    "message_location_url",
    "playwright_browsers_root",
    "redact_zip",
    "register_trace_secret",
    "resource_load_status",
]

DEFAULT_ARTIFACTS_DIR = "e2e-browser-artifacts"
DROPPED_TRACE_SUFFIX = "-trace-dropped.txt"
ROOT_SELECTORS = ("#root", "#app", "main", "body")
GUARD_STATUSES = (401, 403)
SESSION_PROBE_PATH = "/api/auth/refresh"
SESSION_PROBE_STATUS = 401
REPORT_ONLY_CSP = "report-only content security policy"
TRACE_REDACTION_MARKER = b"[redacted]"
GUARD_ATTRIBUTE = "_webbpulse_read_only_guard"

TYPED_PASSWORDS_ATTRIBUTE = "_webbpulse_typed_passwords"

RUN_PASSWORDS_KEY: pytest.StashKey[set[str]] = pytest.StashKey()
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")
_RESOURCE_LOAD_PREFIX = re.compile(r"\b(?:Failed to load resource|HTTP load failed|NS_ERROR_|was loaded over)\b")
_RESOURCE_LOAD_STATUS = re.compile(r"\bstatus(?: of|:)? (\d{3})\b")
_URL_IN_TEXT = re.compile(r"https?://[^\s'\"()<>]+")


def resource_load_status(text: str) -> int | None:
    """The HTTP status a browser's resource-load console error names, or None.

    Chromium and WebKit both log `Failed to load resource: the server responded with a
    status of 401 ()`, WebKit also logs `HTTP load failed with status 403`, and Firefox
    phrases the same event as `... with a status 401 for <url>`. The message must read as a
    resource-load report and then name a three digit status, so a render error that merely
    mentions a number is never mistaken for one.
    """
    if not _RESOURCE_LOAD_PREFIX.search(text):
        return None
    found = _RESOURCE_LOAD_STATUS.search(text)
    return int(found.group(1)) if found else None


def is_session_probe(url: str, status: int, api_base_url: str) -> bool:
    """Whether one response is the shared auth client's cold-load session probe.

    `@webbpulse/auth` sends `POST /api/auth/refresh` on every cold load to find out whether
    a refresh cookie already exists, and before any sign in the API correctly answers 401
    `NO_SESSION`. That one exchange is a healthy app answering correctly, so it is exempt in
    both collectors whether or not the case is signed in: a signed-in journey that starts
    from a cold load makes the same probe before its sign in, and counting it fails every
    such journey.

    The match is deliberately narrow, on the URL path under this product's API base and that
    one status. A 500 from the same path, a 401 from any other path, and the same path on
    another origin all still count.
    """
    if status != SESSION_PROBE_STATUS or not api_base_url:
        return False
    if not url.startswith(api_base_url):
        return False

    return urlsplit(url).path == SESSION_PROBE_PATH


class BrowserFailure(AssertionError):
    """A browser case failed in a way worth naming apart from a plain assertion."""


def artifact_name(node_id: str) -> str:
    """A filesystem-safe stem for one test's trace and screenshot, from its node id."""
    return _UNSAFE.sub("-", node_id).strip("-")[:120] or "unnamed"


def browser_is_available(browser_name: str, headless: bool = True, channel: str = "") -> str:
    """Empty when the named browser can be launched, or the reason it cannot.

    Answered from the files Playwright itself would open rather than by starting a driver,
    so the package's own unit tests can ask the question cheaply and a machine with no
    browser binary skips the browser group with a reason rather than erroring inside a
    session fixture. The build checked is the exact revision the installed Playwright
    pins in its `browsers.json`, under the same cache root it resolves, and a headless
    Chromium is the `chromium-headless-shell` build Playwright launches for that mode.

    A `channel` of `chromium` launches the full Chromium build in either mode, so that build
    is the one checked. Any other channel, such as `chrome`, is a browser installed outside
    Playwright's cache, so only Playwright itself is checked and the launch reports a
    missing install.

    Args:
        browser_name: The Playwright engine, `chromium`, `firefox` or `webkit`.
        headless: Whether the browser launches headless.
        channel: The Playwright channel the launch names, or empty for none.

    Returns:
        An empty string when the browser can be launched, otherwise the reason it cannot.
    """
    if browser_name not in ("chromium", "firefox", "webkit"):
        return f"playwright has no browser named {browser_name!r}"
    try:
        from playwright._impl._driver import compute_driver_executable  # noqa: PLC0415, F401
        from playwright._repo_version import version  # noqa: PLC0415, F401
    except ImportError:
        return "playwright is not installed, so no browser case can run"
    if channel and channel != "chromium":
        return ""
    if channel:
        headless = False
    package_dir = _playwright_package_dir()
    root = playwright_browsers_root(package_dir)
    install = f"Run `python -m playwright install {browser_name}`"
    expected = expected_browser_dirs(browser_name, root, package_dir, headless=headless)
    if expected is None:
        if not _installed_browser_paths(browser_name, root):
            return f"the {browser_name} binary is not installed under {root}. {install}"
        return ""
    if not any(_is_complete_install(path) for path in expected):
        wanted = ", ".join(os.path.basename(path) for path in expected)
        return f"the {browser_name} build this Playwright launches ({wanted}) is not installed under {root}. {install}"
    return ""


def _playwright_package_dir() -> str | None:
    """The bundled driver package directory of the installed Playwright, or None."""
    try:
        import playwright  # noqa: PLC0415
    except ImportError:
        return None
    location = getattr(playwright, "__file__", None)
    if not location:
        return None
    return os.path.join(os.path.dirname(location), "driver", "package")


def playwright_browsers_root(package_dir: str | None = None) -> str:
    """The browser cache directory Playwright resolves, by the same rules it applies.

    `PLAYWRIGHT_BROWSERS_PATH` wins, with `0` meaning the driver package's own
    `.local-browsers` and a relative path resolved against `INIT_CWD` or the working
    directory. Otherwise it is `ms-playwright` under the platform cache directory, which on
    Linux is `XDG_CACHE_HOME` when set and `~/.cache` when not.
    """
    configured = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
    if configured == "0" and package_dir:
        root = os.path.join(package_dir, ".local-browsers")
    elif configured and configured != "0":
        root = configured
    else:
        root = os.path.join(_platform_cache_dir(), "ms-playwright")
    if not os.path.isabs(root):
        root = os.path.join(os.environ.get("INIT_CWD") or os.getcwd(), root)
    return os.path.normpath(root)


def _platform_cache_dir() -> str:
    """The per-user cache directory Playwright uses on this platform."""
    home = os.path.expanduser("~")
    if sys.platform == "darwin":
        return os.path.join(home, "Library", "Caches")
    if sys.platform == "win32":
        return os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    return os.environ.get("XDG_CACHE_HOME") or os.path.join(home, ".cache")


def expected_browser_dirs(
    browser_name: str, root: str, package_dir: str | None, headless: bool = True
) -> list[str] | None:
    """The build directories Playwright would launch this engine from, or None if unknown.

    Read from the `browsers.json` the installed Playwright ships. A headless Chromium uses
    `chromium-headless-shell` where that file lists it. A platform revision override, which
    only some macOS hosts take, adds its own `_special` directory beside the default one,
    since which host matches is decided inside the driver. None means the file could not be
    read, and the caller falls back to a looser check.
    """
    manifest = _read_browsers_json(package_dir)
    if manifest is None:
        return None
    entries = {str(entry.get("name")): entry for entry in manifest if isinstance(entry, Mapping)}
    name = browser_name
    if browser_name == "chromium" and headless and "chromium-headless-shell" in entries:
        name = "chromium-headless-shell"
    entry = entries.get(name)
    if entry is None or not entry.get("revision"):
        return None
    prefix = name.replace("-", "_")
    dirs = [os.path.join(root, f"{prefix}-{entry['revision']}")]
    overrides = entry.get("revisionOverrides") or {}
    if isinstance(overrides, Mapping):
        for platform, revision in overrides.items():
            dirs.append(os.path.join(root, f"{prefix}_{platform}_special-{revision}"))
    return dirs


def _read_browsers_json(package_dir: str | None) -> list[Any] | None:
    """The `browsers` list from Playwright's `browsers.json`, or None when unreadable."""
    if not package_dir:
        return None
    try:
        with open(os.path.join(package_dir, "browsers.json"), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    browsers = data.get("browsers") if isinstance(data, Mapping) else None
    return browsers if isinstance(browsers, list) else None


def _is_complete_install(path: str) -> bool:
    """Whether a build directory holds the marker Playwright writes once a download finishes."""
    return os.path.isfile(os.path.join(path, "INSTALLATION_COMPLETE"))


def _installed_browser_paths(browser_name: str, root: str) -> list[str]:
    """Every completed build directory for one engine under the cache root.

    The fallback for a Playwright whose `browsers.json` cannot be read, so any finished
    build of the engine counts.
    """
    if not os.path.isdir(root):
        return []
    found: list[str] = []
    for entry in os.listdir(root):
        path = os.path.join(root, entry)
        if entry.split("-")[0].startswith(browser_name) and _is_complete_install(path):
            found.append(path)
    return found


@dataclass
class ConsoleErrors:
    """Every console error and uncaught page error one page produced.

    A React render error is an uncaught exception and a blank page; the API suite cannot
    see either, and the browser suite only sees them if something is listening.

    `ignore_guard_statuses` mirrors the flag of the same name on `FailedRequests`, and is
    set by the same cases for the same reason. The two collectors see one HTTP event twice:
    the response listener sees the 401 an anonymous visit is meant to provoke, and the
    console listener sees the resource-load error the browser logs for it. Ignoring the
    first while counting the second fails every public route on a healthy app, so the
    exemption covers both, on the same status set and the same anonymous versus signed-in
    rule.

    The shared auth client's cold-load session probe is exempt separately and
    unconditionally, through `is_session_probe`, because it is correct on a signed-in
    journey's first load too. A report-only CSP violation is exempt the same way, through
    `is_report_only_csp_violation`. Every other console error still counts.

    `web_base_url` is the web app's own base URL. When it is set, calls under its `/api` are
    this product's API too.
    """

    api_base_url: str = ""
    web_base_url: str = ""
    ignore_guard_statuses: bool = False
    messages: list[str] = field(default_factory=list)

    def record(self, message: str, url: str | None = None) -> None:
        """Record one console error or page error, honouring every exemption."""
        if self.is_session_probe_error(message, url):
            return
        if self.is_report_only_csp_violation(message):
            return
        if self.is_ignored_guard_error(message, url):
            return
        self.messages.append(message)

    def is_report_only_csp_violation(self, message: str) -> bool:
        """Whether a console message reports a CSP violation the browser did not act on.

        Unconditional, because a report-only policy is usually a third-party frame's own,
        such as the AdSense iframe reporting `frame-ancestors` against `www.google.com`, and
        the app under test can neither cause it nor fix it. An enforced violation names no
        report-only directive and still counts.
        """
        return REPORT_ONLY_CSP in message.casefold()

    def is_session_probe_error(self, message: str, url: str | None = None) -> bool:
        """Whether a console message is the resource-load error the session probe made.

        Unconditional, because the probe is correct behaviour on a cold load whoever is
        visiting. The console listener may only ever see the message text and a location,
        so the URL is taken from either and judged on its path plus the status the message
        names.
        """
        status = resource_load_status(message)
        if status is None:
            return False
        target = url if url else _url_in(message)
        if target is None:
            return False
        return is_session_probe(target, status, self.api_base_url)

    def is_ignored_guard_error(self, message: str, url: str | None = None) -> bool:
        """Whether a console message is the resource-load error an exempt failed request made.

        The message must name a guard status in a resource-load error, and the URL it carries
        must be one `FailedRequests` would have scoped to this product's API. A console
        message that carries no URL at all is judged on the text alone, because a browser
        that reports the status without a location still reports the same event.
        """
        if not self.ignore_guard_statuses:
            return False
        status = resource_load_status(message)
        if status is None or status not in GUARD_STATUSES:
            return False
        target = url if url else _url_in(message)
        if target is None:
            return True
        if self.api_base_url and target.startswith(self.api_base_url):
            return True
        return is_under_base_url(target, same_origin_api_base_url(self.web_base_url))

    def clear(self) -> None:
        """Forget everything recorded so far, between navigations in one test."""
        self.messages.clear()

    def __bool__(self) -> bool:
        """Whether anything was recorded."""
        return bool(self.messages)

    def summary(self, limit: int = 5) -> str:
        """The first few recorded messages, for a failure message."""
        return "; ".join(self.messages[:limit])


@dataclass
class FailedRequests:
    """Every response the page received from the API with a status of 400 or above.

    `ignore_guard_statuses` is set while a case visits a route anonymously on purpose, so
    the 401 and 403 the app is meant to provoke are not counted as failures. The shared auth
    client's cold-load session probe is exempt whatever that flag says, through
    `is_session_probe`.

    `web_base_url` is the web app's own base URL. When it is set, responses under its `/api`
    are recorded too, and nothing else on that host is.
    """

    api_base_url: str
    web_base_url: str = ""
    ignore_guard_statuses: bool = False
    entries: list[tuple[str, int]] = field(default_factory=list)

    def record(self, url: str, status: int) -> None:
        """Record one API response, honouring both exemptions."""
        same_origin = is_under_base_url(url, same_origin_api_base_url(self.web_base_url))
        if not same_origin and not url.startswith(self.api_base_url):
            return
        if status < 400:
            return
        if is_session_probe(url, status, self.api_base_url):
            return
        if self.ignore_guard_statuses and status in GUARD_STATUSES:
            return
        self.entries.append((url, status))

    def clear(self) -> None:
        """Forget everything recorded so far."""
        self.entries.clear()

    def __bool__(self) -> bool:
        """Whether anything was recorded."""
        return bool(self.entries)

    def summary(self, limit: int = 5) -> str:
        """The first few recorded failures, for a failure message."""
        return "; ".join(f"{status} {url}" for url, status in self.entries[:limit])


@pytest.fixture(scope="session")
def browser_artifacts_dir(e2e_env: Any) -> Any:
    """The directory traces and screenshots are written to, created on first use."""
    path = pathlib.Path(e2e_env.browser_artifacts_dir or DEFAULT_ARTIFACTS_DIR)
    path.mkdir(parents=True, exist_ok=True)
    return path


@pytest.fixture(scope="session")
def playwright(e2e_env: Any) -> Iterator[Any]:
    """The Playwright driver for the run, skipping when it or its browser is absent."""
    reason = browser_is_available(e2e_env.browser_name, headless=e2e_env.headless, channel=e2e_env.browser_channel)
    if reason:
        pytest.skip(reason)
    from playwright.sync_api import sync_playwright  # noqa: PLC0415

    with sync_playwright() as driver:
        yield driver


@pytest.fixture(scope="session")
def browser(playwright: Any, e2e_env: Any) -> Iterator[Any]:
    """One browser for the run, headless unless `E2E_HEADLESS` says otherwise.

    `E2E_BROWSER_CHANNEL` names the Playwright channel to launch, such as `chromium` for
    Chrome for Testing; unset, no channel is passed and a headless Chromium is the headless
    shell.
    """
    engine = getattr(playwright, e2e_env.browser_name)
    if e2e_env.browser_channel:
        instance = engine.launch(headless=e2e_env.headless, channel=e2e_env.browser_channel)
    else:
        instance = engine.launch(headless=e2e_env.headless)
    try:
        yield instance
    finally:
        instance.close()


@dataclass(frozen=True)
class ReadOnlyRouteGuard:
    """A Playwright route handler that lets a signed-in page read the API and never write to it.

    GET, HEAD and OPTIONS pass, and so does a POST to one of `token_paths`, which are the
    login and refresh routes the UI needs to hold a session. Every other request to the API
    is aborted before it leaves the browser. `same_origin_api_base_url` is the base the web
    app's own host serves the API on, and is empty when it serves none.
    """

    api_base_url: str
    token_paths: frozenset[str]
    same_origin_api_base_url: str = ""

    @classmethod
    def for_api(cls, api_base_url: str, web_base_url: str = "") -> ReadOnlyRouteGuard:
        """The guard for one API, allowing its identity login and refresh POSTs.

        Args:
            api_base_url: The API origin, with any path prefix the routes sit under.
            web_base_url: The web app's base URL, whose `/api` is then guarded too.

        Returns:
            The guard.
        """
        prefix = urlsplit(api_base_url).path.rstrip("/")
        return cls(
            api_base_url=api_base_url.rstrip("/"),
            token_paths=frozenset({prefix + DEFAULT_LOGIN_PATH, prefix + DEFAULT_REFRESH_PATH}),
            same_origin_api_base_url=same_origin_api_base_url(web_base_url),
        )

    @property
    def base_urls(self) -> tuple[str, ...]:
        """Every base URL the guarded API is served on, for a caller that intercepts by URL."""
        return tuple(base for base in (self.api_base_url, self.same_origin_api_base_url) if base)

    def matches(self, url: str) -> bool:
        """Whether a request URL is on the guarded API.

        Args:
            url: The request URL.

        Returns:
            True for either base the API is served on and anything under it.
        """
        return any(is_under_base_url(url, base) for base in self.base_urls)

    def allows(self, method: str, url: str) -> bool:
        """Whether one request may reach the API.

        Args:
            method: The request's HTTP method.
            url: The request URL.

        Returns:
            True for a safe method, or a POST to a login or refresh route.
        """
        verb = method.upper()
        if verb in SAFE_METHODS:
            return True
        return verb == "POST" and urlsplit(url).path in self.token_paths

    def __call__(self, route: Any) -> None:
        """Continue an allowed request and abort any other.

        Args:
            route: The Playwright `Route` being intercepted.
        """
        if self.allows(route.request.method, route.request.url):
            route.continue_()
        else:
            route.abort("blockedbyclient")


def _guards_read_only(request: pytest.FixtureRequest, e2e_env: Any) -> bool:
    """Whether this case runs signed in on a read-only run, so its browser must not write."""
    marked = request.node.get_closest_marker(READ_ONLY_SIGNED_IN_MARKER) is not None
    return marked and bool(getattr(e2e_env, "signs_in_read_only", False))


@pytest.fixture
def context(
    request: pytest.FixtureRequest,
    browser: Any,
    e2e_env: Any,
    gate_cookies: GateCookies | None,
    browser_artifacts_dir: Any,
) -> Iterator[Any]:
    """A fresh browser context per test, gate cookies attached and tracing on.

    A fresh context per test rather than a shared one is the point: the guard cases need a
    genuinely anonymous visitor, and a context that carried a previous test's session
    would assert the opposite of what it reads as asserting.

    On failure the trace and a full-page screenshot are written under the artifacts
    directory, named after the node id. On success the trace is discarded, because a
    passing run's traces are a hundred megabytes of nothing anyone reads. Every password the
    case could have typed is scrubbed from the trace: the durable user's, this run's
    ephemeral user's, any other `sign_in` was given, and any the case registered with
    `register_trace_secret`. So are the gate cookies' policy, signature and key pair id, the
    context's own cookie values, and every credential `scrub_trace` finds by its shape: the
    credential headers, every cookie, and the token fields of every JSON body. A trace that
    cannot be scrubbed with certainty is dropped, never written.

    A case marked `e2e_signed_in_read_only` on an opted-in read-only run gets a context
    that records no trace and saves no screenshot, because it holds a production session,
    and whose requests to the API pass through `ReadOnlyRouteGuard`. Routing disables the
    context's HTTP cache, so each of its page loads is cold.
    """
    guarded = _guards_read_only(request, e2e_env)
    instance = browser.new_context(base_url=e2e_env.web_base_url, ignore_https_errors=False)
    if gate_cookies is not None:
        instance.add_cookies(gate_cookies.as_playwright_cookies())
    if guarded:
        guard = ReadOnlyRouteGuard.for_api(e2e_env.api_base_url, e2e_env.web_base_url)
        instance.route(guard.matches, guard)
        setattr(instance, GUARD_ATTRIBUTE, guard)
    setattr(instance, TYPED_PASSWORDS_ATTRIBUTE, set())
    if not guarded:
        instance.tracing.start(screenshots=True, snapshots=True, sources=False)
    stem = artifact_name(request.node.nodeid)
    try:
        yield instance
    finally:
        try:
            if not guarded:
                secrets = _secrets_to_redact(instance, request.config, e2e_env, gate_cookies)
                _finish_tracing(instance, request, browser_artifacts_dir, stem, secrets)
        finally:
            instance.close()


def _secrets_to_redact(
    instance: Any, config: pytest.Config, e2e_env: Any, gate_cookies: GateCookies | None
) -> frozenset[str]:
    """Every password and gate cookie that could be in one context's trace, without creating any user.

    Args:
        instance: The browser context, carrying the passwords `sign_in` typed into it.
        config: The pytest config, carrying the passwords of users this run created. Users
            a case created itself are added from `created_passwords`.
        e2e_env: The parsed `E2EEnvironment`, for the durable user's password.
        gate_cookies: The gate session on the context, or None where there is no web gate.

    Returns:
        The non-empty secrets. Empty only when the run knows no password and has no web gate.
    """
    typed: set[str] = getattr(instance, TYPED_PASSWORDS_ATTRIBUTE, set())
    created = {*config.stash.get(RUN_PASSWORDS_KEY, set()), *created_passwords()}
    gate = () if gate_cookies is None else (gate_cookies.policy, gate_cookies.signature, gate_cookies.key_pair_id)
    return frozenset(secret for secret in {e2e_env.user_password, *typed, *created, *gate} if secret)


def _note_typed_password(page: Any, password: str) -> None:
    """Record on the page's context that a password is about to be typed into it.

    Args:
        page: The Playwright page. A context the `context` fixture is not tracing is ignored.
        password: The password to scrub from that context's trace.
    """
    typed = getattr(getattr(page, "context", None), TYPED_PASSWORDS_ATTRIBUTE, None)
    if isinstance(typed, set):
        typed.add(password)


def register_trace_secret(target: Any, secret: str) -> None:
    """Have the `context` fixture scrub a value a case types or reads itself from its trace.

    `sign_in` registers the password it types, but a case that signs up, changes a password
    or types any other secret through `page.fill` holds a value the fixture cannot know.
    Register it before typing it, and a failed case's trace is scrubbed of it wherever it
    appears.

    Args:
        target: The Playwright page, or the browser context, from the `page` or `context`
            fixture.
        secret: The value to scrub. An empty one is ignored.

    Raises:
        TypeError: The page or context did not come from the plugin's `context` fixture, so
            nothing would scrub its trace.
    """
    context = getattr(target, "context", target)
    typed = getattr(context, TYPED_PASSWORDS_ATTRIBUTE, None)
    if not isinstance(typed, set):
        msg = (
            "register_trace_secret needs a page or context from the webbpulse e2e plugin's "
            "context fixture; this one is not traced by it, so nothing would scrub its trace."
        )
        raise TypeError(msg)
    if secret:
        typed.add(secret)


def _finish_tracing(
    instance: Any, request: pytest.FixtureRequest, directory: Any, stem: str, secrets: Collection[str]
) -> None:
    """Write a failed case's redacted trace and screenshots, or discard a passing case's trace.

    Args:
        instance: The browser context whose tracing is running.
        request: The case's fixture request.
        directory: The artifacts directory.
        stem: The file name stem for this case.
        secrets: The passwords and gate cookie values to scrub from the trace.
    """
    if _test_failed(request):
        _stop_tracing_redacted(instance, directory / f"{stem}-trace.zip", secrets)
        _screenshot_open_pages(instance, directory, stem)
    else:
        instance.tracing.stop()


def _stop_tracing_redacted(instance: Any, destination: Any, secrets: Collection[str]) -> None:
    """Stop tracing and write the trace out scrubbed, or drop it when it cannot be.

    Playwright records a `fill` step's parameters, and every other typing path it offers
    records the value just as verbatim, so there is no way to type a password that keeps it
    out of the recording; and a signed-in case's network log holds the session's tokens and
    cookies. The trace is therefore written to a temporary file first, scrubbed by
    `scrub_trace`, and only then moved into the artifacts directory, so a secret never exists
    at the path CI collects. The move copies when the temporary directory is on another
    filesystem, which a rename cannot cross.

    The context's cookie values are read just before tracing stops and scrubbed as known
    values too. Any failure on the way, reading the cookies, scrubbing or moving, drops the trace:
    a note naming the failure is written beside where it would have been, and the same line
    goes to standard error, where the failed case's report shows it, but no trace is kept. It
    is not a warning, because a suite that turns warnings into errors would then lose the
    case's screenshots too.

    Args:
        instance: The browser context whose tracing is running.
        destination: Where the scrubbed trace is written.
        secrets: The passwords and gate cookie values to scrub.
    """
    target = pathlib.Path(destination)
    with tempfile.TemporaryDirectory() as staging:
        raw = pathlib.Path(staging) / "trace.zip"
        scrubbed = pathlib.Path(staging) / "scrubbed.zip"
        failure: Exception | None = None
        known = set(secrets)
        try:
            known.update(_cookie_values(instance))
        except Exception as error:
            failure = error
        instance.tracing.stop(path=str(raw))
        if failure is None:
            try:
                scrub_trace(raw, scrubbed, frozenset(known))
                target.parent.mkdir(parents=True, exist_ok=True)
                _move_scrubbed_trace(scrubbed, target)
            except Exception as error:
                failure = error
        if failure is not None:
            _note_dropped_trace(target, failure)


def _move_scrubbed_trace(scrubbed: pathlib.Path, target: pathlib.Path) -> None:
    """Move a scrubbed trace into place, leaving nothing half-written when the move fails.

    Args:
        scrubbed: The scrubbed trace in the temporary directory.
        target: Where to keep it, on any filesystem.

    Raises:
        OSError: The trace could not be moved.
    """
    try:
        shutil.move(scrubbed, target)
    except OSError:
        target.unlink(missing_ok=True)
        raise


def _cookie_values(instance: Any) -> set[str]:
    """Every cookie value the context holds, to scrub from its trace as a known value.

    Raises:
        TypeError: The context answered cookies in a shape that is not a list of mappings.
    """
    cookies = instance.cookies()
    if not isinstance(cookies, list):
        msg = "the browser context's cookies are not a list"
        raise TypeError(msg)
    values: set[str] = set()
    for cookie in cookies:
        if not isinstance(cookie, Mapping):
            msg = "a browser context cookie is not a mapping"
            raise TypeError(msg)
        value = cookie.get("value")
        if isinstance(value, str) and value:
            values.add(value)
    return values


def _note_dropped_trace(target: pathlib.Path, failure: Exception) -> None:
    """Say a trace was dropped, beside where it would have been, without any of its content.

    Args:
        target: The path the trace would have been written to.
        failure: Why it was dropped. Only a `TraceScrubError` message is quoted, because it
            names an entry and never a value; any other failure is named by its type alone.
    """
    reason = str(failure) if isinstance(failure, TraceScrubError) else type(failure).__name__
    message = (
        f"The Playwright trace for this case was dropped rather than kept unscrubbed: {reason}. "
        "The screenshots are still saved."
    )
    note = target.with_name(target.name.removesuffix("-trace.zip") + DROPPED_TRACE_SUFFIX)
    note.parent.mkdir(parents=True, exist_ok=True)
    note.write_text(message + "\n")
    sys.stderr.write(message + "\n")


def _needles(secret: str | Collection[str]) -> list[bytes]:
    """The byte strings to replace for one secret or several, longest first.

    Args:
        secret: One secret, or a collection of them. Empty ones are ignored.

    Returns:
        Each secret in every spelling `secret_spellings` names: as typed, JSON and HTML
        escaped, and percent-encoded. Longest first, so a secret that contains another is
        replaced whole.
    """
    secrets = {secret} if isinstance(secret, str) else set(secret)
    shapes = {shape.encode() for value in secrets for shape in secret_spellings(value)}
    return sorted(shapes, key=lambda shape: (-len(shape), shape))


def redact_zip(
    source: Any, destination: Any, secret: str | Collection[str], marker: bytes = TRACE_REDACTION_MARKER
) -> int:
    """Copy one zip to `destination`, replacing every occurrence of each secret in every entry.

    Entries are rewritten byte for byte rather than parsed, because the password reaches a
    trace through several shapes at once: the `fill` call parameters and its log line in
    `trace.trace`, a `__playwright_value_` attribute in the DOM snapshot beside it, a request
    body in `trace.network`, and any resource entry that quoted it. Replacing the bytes
    catches all of them, and because the secret only ever appears inside a JSON string or a
    resource body, the result stays valid JSONL and `playwright show-trace` still opens it.

    Args:
        source: The zip to read.
        destination: Where the scrubbed copy is written.
        secret: The secret to replace, or several of them. Empty ones are ignored.
        marker: What each occurrence is replaced with.

    Returns:
        The number of entries that were changed, so a caller can assert on it.
    """
    needles = _needles(secret)
    changed = 0
    source_path = pathlib.Path(source)
    destination_path = pathlib.Path(destination)
    destination_path.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(source_path) as reader, zipfile.ZipFile(destination_path, "w", zipfile.ZIP_DEFLATED) as writer:
        for info in reader.infolist():
            original = reader.read(info.filename)
            data = original
            for needle in needles:
                data = data.replace(needle, marker)
            if data != original:
                changed += 1
            writer.writestr(_copied_info(info), data)
    return changed


def _copied_info(info: Any) -> Any:
    """A `ZipInfo` carrying the original entry's name, timestamp and mode, for the new zip.

    The size is deliberately left to be recomputed, because redaction changes it.
    """
    copied = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    copied.compress_type = zipfile.ZIP_DEFLATED
    copied.external_attr = info.external_attr
    copied.internal_attr = info.internal_attr
    copied.create_system = info.create_system
    return copied


def _screenshot_open_pages(instance: Any, directory: Any, stem: str) -> None:
    """Save a full-page screenshot of every open page, ignoring one that will not paint."""
    for index, page in enumerate(instance.pages):
        suffix = "" if index == 0 else f"-{index}"
        try:
            page.screenshot(path=str(directory / f"{stem}{suffix}.png"), full_page=True)
        except Exception:
            continue


def _test_failed(request: pytest.FixtureRequest) -> bool:
    """Whether the test that used this fixture failed, via the report hook's stash."""
    report = getattr(request.node, "_webbpulse_e2e_failed", None)
    return bool(report)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    """Stash on the item whether any phase failed, so the context fixture can see it.

    A fixture's teardown runs before the test's own report is available anywhere it could
    read it, so the flag is set here as each phase's report is made.
    """
    report = yield
    if report.failed:
        item._webbpulse_e2e_failed = True  # type: ignore[attr-defined]
    return report


@pytest.fixture
def page(context: Any, console_errors: Any, failed_requests: Any) -> Iterator[Any]:
    """A page in the test's own context, with the listeners already attached."""
    opened = context.new_page()
    _attach_listeners(opened, console_errors, failed_requests)
    try:
        yield opened
    finally:
        opened.close()


def _attach_listeners(page: Any, console_errors: ConsoleErrors, failed_requests: FailedRequests) -> None:
    """Wire the console, page error and response listeners onto one page."""
    page.on("console", lambda message: _record_console(console_errors, message))
    page.on("pageerror", lambda error: console_errors.record(f"pageerror: {error}"))
    page.on("response", lambda response: failed_requests.record(response.url, response.status))


def _record_console(console_errors: ConsoleErrors, message: Any) -> None:
    """Hand one console error to the collector, with the URL the message carries.

    A resource-load error names the failing URL in `location`, which is where the collector
    can scope it to this product's API rather than to a font host that happens to 401.
    """
    if getattr(message, "type", None) != "error":
        return
    text = str(getattr(message, "text", ""))
    console_errors.record(f"console.error: {text}", message_location_url(message))


def message_location_url(message: Any) -> str | None:
    """The URL a Playwright console message's `location` names, or None when it carries none.

    `location` is a mapping in the sync API and absent on messages a browser reports without
    one, so both shapes and neither are tolerated.
    """
    location = getattr(message, "location", None)
    if isinstance(location, Mapping):
        url = location.get("url")
        return str(url) if url else None
    url = getattr(location, "url", None)
    return str(url) if url else None


def _url_in(text: str) -> str | None:
    """The first absolute http URL a console message's text names, or None."""
    found = _URL_IN_TEXT.search(text)
    return found.group(0) if found else None


@pytest.fixture
def console_errors(e2e_env: Any) -> ConsoleErrors:
    """Collector for console errors and uncaught page errors on the test's page."""
    return ConsoleErrors(api_base_url=e2e_env.api_base_url, web_base_url=e2e_env.web_base_url)


@pytest.fixture
def failed_requests(e2e_env: Any) -> FailedRequests:
    """Collector for API responses of 400 or above on the test's page."""
    return FailedRequests(api_base_url=e2e_env.api_base_url, web_base_url=e2e_env.web_base_url)


@pytest.fixture(scope="session")
def login_form(request: pytest.FixtureRequest, e2e_env: Any) -> LoginForm:
    """The product's `LoginForm`, skipping the case when it declares none."""
    form = browser_contract(request.config, e2e_env).login_form
    if form is None:
        pytest.skip(
            "no pytest_e2e_login_form hook is implemented, so the shared suite does not "
            "know how to sign in through this product's UI"
        )
    return form


@pytest.fixture
def signed_in_page(page: Any, login_form: LoginForm, e2e_env: Any, credentials: Any) -> Any:
    """A page that has signed in as this run's e2e user through the real UI.

    The real form rather than an injected token, because the thing worth proving is that
    the deployed login page still works, and an injected session proves only that the app
    reads a session it was handed.
    """
    sign_in(page, login_form, e2e_env, credentials)
    return page


def sign_in(page: Any, form: LoginForm, env: Any, credentials: Any = None) -> None:
    """Fill and submit the login form, then wait for the signed-in page to have settled.

    Signs in as whoever `credentials` names, which is this run's ephemeral user where one
    was created and the durable user otherwise. Falling back to the environment's own
    durable user keeps a caller that predates the ephemeral user working, and raises
    `MissingEnvironment` before touching the page when that user is not configured.

    On a read-only run that signs in, this raises `BrowserFailure` before touching the page
    unless the page's context routes the API through `ReadOnlyRouteGuard`.

    The password is recorded on the page's context, so the `context` fixture scrubs it from
    a failed case's trace, and otherwise reaches only `Locator.fill`. A timeout here is reported as
    the sign-in failing, with no value from the form in the message.

    The signed-in marker going visible is not on its own a settled sign-in. An app whose
    header reads the session store renders that marker as soon as the store holds a user,
    which is before the router has swapped the login route away, so for a frame the marker
    and the login form are both on the page. Acting then clicks sign-out against a page
    that is still mid-transition, and the signed-out wait is satisfied instantly by the
    login form that never left. Waiting for the submit button to detach as well pins the
    navigation down, so a caller is handed a page showing only the signed-in state.
    """
    _refuse_unguarded(page, env)
    user = credentials if credentials is not None else env.durable_credentials()
    _note_typed_password(page, user.password)
    page.goto(form.path, wait_until="domcontentloaded")
    page.fill(form.email, user.email)
    page.fill(form.password, user.password)
    page.click(form.submit)
    try:
        page.wait_for_selector(form.signed_in_marker, state="visible", timeout=env.browser_timeout_ms)
        page.wait_for_selector(form.submit, state="detached", timeout=env.browser_timeout_ms)
    except Exception as error:
        msg = (
            f"signing in as the e2e user through {form.path} never showed "
            f"{form.signed_in_marker}, so the deployed login page does not complete a "
            f"sign-in ({type(error).__name__})"
        )
        raise BrowserFailure(msg) from None


def is_read_only_guarded(page: Any) -> bool:
    """Whether a page's browser context routes the API through a `ReadOnlyRouteGuard`.

    Args:
        page: The Playwright page.

    Returns:
        True when the `context` fixture installed the guard on the page's context.
    """
    return isinstance(getattr(page.context, GUARD_ATTRIBUTE, None), ReadOnlyRouteGuard)


def _refuse_unguarded(page: Any, env: Any) -> None:
    """Refuse to sign in on a read-only run through a page whose API requests are not guarded.

    Args:
        page: The Playwright page about to sign in.
        env: The parsed `E2EEnvironment`.

    Raises:
        BrowserFailure: The run signs in read-only and the page's context has no guard.
    """
    if not getattr(env, "signs_in_read_only", False) or is_read_only_guarded(page):
        return
    msg = (
        "refusing to sign in: this read-only run signs in as the production e2e user, but "
        "this page's browser context does not route the API through ReadOnlyRouteGuard. "
        f"Use the plugin's context or page fixture in a case marked {READ_ONLY_SIGNED_IN_MARKER}."
    )
    raise BrowserFailure(msg)


def sign_out(page: Any, form: LoginForm, env: Any) -> None:
    """Click sign-out and wait for the signed-in marker to go away, then the login form.

    The signed-in marker detaching is the step that carries the meaning. A shared session
    client holds `isAuthenticated` true while the logout call is in flight, so the header
    keeps the marker up until the call settles; asserting before then reads a session the
    app is still in the middle of ending and calls a correct sign-out a failure.
    """
    page.click(form.sign_out)
    page.wait_for_selector(form.signed_in_marker, state="detached", timeout=env.browser_timeout_ms)
    page.wait_for_selector(form.signed_out_marker, state="visible", timeout=env.browser_timeout_ms)


@dataclass(frozen=True)
class BrowserContract:
    """What the product declared through the three browser hooks, gathered once."""

    login_form: LoginForm | None = None
    routes: tuple[RouteSpec, ...] = ()
    journeys: tuple[Journey, ...] = ()


def browser_contract(config: pytest.Config, env: Any) -> BrowserContract:
    """The product's browser declarations, called once per session and cached on the config.

    The parametrisation hook runs at collection, before any fixture, and the fixtures want
    the same objects, so the hooks are called exactly once and both read the cache.
    """
    cached = getattr(config, "_webbpulse_e2e_browser_contract", None)
    if isinstance(cached, BrowserContract):
        return cached
    hook = config.hook
    built = BrowserContract(
        login_form=_one(hook, "pytest_e2e_login_form", env),
        routes=tuple(_many(hook, "pytest_e2e_routes", env)),
        journeys=tuple(_many(hook, "pytest_e2e_journeys", env)),
    )
    config._webbpulse_e2e_browser_contract = built  # type: ignore[attr-defined]
    return built


def _one(hook: Any, name: str, env: Any) -> Any:
    """Call a firstresult hook by name, tolerating a product that implements none."""
    caller = getattr(hook, name, None)
    if caller is None:
        return None
    return caller(env=env)


def _many(hook: Any, name: str, env: Any) -> Sequence[Any]:
    """Call a firstresult hook expected to return a sequence, or an empty one."""
    result = _one(hook, name, env)
    return tuple(result) if result else ()
