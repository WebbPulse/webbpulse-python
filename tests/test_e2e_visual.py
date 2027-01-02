"""Tests for `webbpulse.e2e.visual`: what is captured, how it is recorded and what keeps it stable."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import FunctionType, MethodType, SimpleNamespace
from typing import Any, Final, cast

import pytest

from webbpulse.e2e import E2EEnvironment
from webbpulse.e2e.visual import (
    CAPTURES_FILE,
    FIXED_NOW,
    MAX_HEIGHT,
    CapturesFile,
    TimestampShift,
    Viewport,
    VisualCaptureError,
    VisualPage,
    VisualReview,
)

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

WEB: Final = "http://localhost:5173"
API: Final = "http://localhost:8000"
NOW: Final = datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)
PHONE: Final = Viewport("phone", 390, 844, touch=True)
DESKTOP: Final = Viewport("desktop", 1440, 900)


def _environment(name: str = "local") -> E2EEnvironment:
    """An e2e environment with a short browser timeout.

    Args:
        name: The environment's name.

    Returns:
        The environment.
    """
    values = {
        "E2E_ENVIRONMENT": name,
        "E2E_API_BASE_URL": API,
        "E2E_WEB_BASE_URL": WEB,
        "E2E_AWS_REGION": "us-west-2",
        "E2E_RUN_ID": "1",
        "E2E_USER_EMAIL": "e2e@example.invalid",
        "E2E_USER_PASSWORD": "not-a-real-password",
        "E2E_BROWSER_TIMEOUT_MS": "200",
    }
    return E2EEnvironment.from_environ(values)


@dataclass(frozen=True)
class FakeRequest:
    """A request a page started."""

    url: str
    resource_type: str


@dataclass
class FakePage:
    """A page whose frames, height and overflow a test chooses."""

    context: FakeContext
    handlers: dict[str, Callable[[Any], None]] = field(default_factory=dict)
    theme: str = ""
    closed: bool = False
    routed: bool = False
    clips: list[dict[str, int]] = field(default_factory=list)

    def on(self, event: str, handler: Callable[[Any], None]) -> None:
        """Remember a listener, which Playwright needs to be able to set an attribute on."""
        assert isinstance(handler, FunctionType | MethodType)
        self.handlers[event] = handler

    def emulate_media(self, *, color_scheme: str, reduced_motion: str) -> None:
        """Switch the theme."""
        assert reduced_motion == "reduce"
        self.theme = color_scheme

    def goto(self, path: str, *, wait_until: str) -> None:
        """Record the visit and fire whatever the test wants the page to report."""
        del wait_until
        self.context.browser.visits.append(path)
        for event, value in self.context.browser.events:
            self.handlers[event](value)

    def locator(self, selector: str) -> SimpleNamespace:
        """A locator that appears unless the test says it never does."""

        def wait_for(*, state: str, timeout: float) -> None:
            """Time out for the missing selector."""
            assert state == "visible"
            if selector == self.context.browser.missing_selector:
                msg = f"Timeout {timeout}ms exceeded.\nCall log: a second line"
                raise TimeoutError(msg)

        return SimpleNamespace(selector=selector, first=SimpleNamespace(wait_for=wait_for))

    def evaluate(self, script: str) -> int | bool:
        """Answer the three questions the capture asks."""
        if "fonts" in script:
            return True
        return self.context.browser.overflow if "scrollWidth" in script else self.context.browser.height

    def screenshot(self, **options: Any) -> bytes:
        """The next frame."""
        assert options["animations"] == "disabled"
        assert options["caret"] == "hide"
        self.clips.append(options["clip"])
        self.context.browser.masks.append([mask.selector for mask in options["mask"]])
        self.context.browser.clips.append(options["clip"])
        return self.context.browser.frame(self.theme)

    def wait_for_timeout(self, milliseconds: float) -> None:
        """Pass no real time."""

    def route(self, pattern: str, handler: Callable[[Any], None]) -> None:
        """Remember the route handler."""
        assert pattern == "**/*"
        self.context.router = handler
        self.routed = True

    def unroute_all(self, *, behavior: str) -> None:
        """Let go of requests in flight."""
        assert behavior == "ignoreErrors"
        self.routed = False

    def close(self) -> None:
        """Close the page, which must not leave a request with a handler."""
        assert not self.routed
        self.closed = True


@dataclass
class FakeContext:
    """A browser context that records how it was set up."""

    browser: FakeBrowser
    options: dict[str, Any]
    router: Callable[[Any], None] | None = None
    scripts: list[str] = field(default_factory=list)
    closed: bool = False

    @property
    def clock(self) -> SimpleNamespace:
        """A clock that records the time it was fixed at."""
        return SimpleNamespace(set_fixed_time=self.browser.fixed_times.append)

    def add_init_script(self, script: str) -> None:
        """Remember the script."""
        self.scripts.append(script)

    def new_page(self) -> FakePage:
        """Open a page."""
        return FakePage(self)

    def close(self) -> None:
        """Close the context."""
        self.closed = True


@dataclass
class FakeBrowser:
    """A browser whose pages behave as the test sets."""

    height: int = 1000
    overflow: int = 0
    missing_selector: str = ""
    events: list[tuple[str, Any]] = field(default_factory=list)
    frames: list[bytes] = field(default_factory=list)
    contexts: list[FakeContext] = field(default_factory=list)
    visits: list[str] = field(default_factory=list)
    masks: list[list[str]] = field(default_factory=list)
    clips: list[dict[str, int]] = field(default_factory=list)
    fixed_times: list[datetime] = field(default_factory=list)

    def new_context(self, **options: Any) -> FakeContext:
        """Open a context."""
        context = FakeContext(self, options)
        self.contexts.append(context)
        return context

    def frame(self, theme: str) -> bytes:
        """The next queued frame, then the theme's steady one."""
        return self.frames.pop(0) if self.frames else theme.encode()


def _review(browser: FakeBrowser, directory: Path, *viewports: Viewport, **options: Any) -> VisualReview:
    """A review over a fake browser.

    Args:
        browser: The fake.
        directory: Where images go.
        viewports: The sizes, a phone when none is given.
        options: Any other `VisualReview` field.

    Returns:
        The review.
    """
    settings: dict[str, Any] = {"env": _environment(), "sign_in_to": lambda _page: None, **options}
    return VisualReview(
        browser=cast("Any", browser),
        directory=directory,
        head_sha="a" * 40,
        viewports=viewports or (PHONE,),
        **settings,
    )


def _captures(directory: Path) -> CapturesFile:
    """The `captures.json` a review wrote."""
    return cast("CapturesFile", json.loads((directory / CAPTURES_FILE).read_text(encoding="utf-8")))


PAGE: Final = VisualPage("issue", "/w/{slug}/issues/{issue}", ready="h1")
VALUES: Final = {"slug": "orbit", "issue": "ORB-1"}


class TestNames:
    """Names become file names and report text, so only safe ones are accepted."""

    @pytest.mark.parametrize("name", ["", "Home", "a b", "../x", "a--b", "-a", "a|b", "a\n"])
    def test_an_unsafe_name_is_refused(self, name: str) -> None:
        """Neither a page nor a screen size can carry one."""
        with pytest.raises(ValueError, match="lower case"):
            VisualPage(name, "/", ready="h1")
        with pytest.raises(ValueError, match="lower case"):
            Viewport(name, 1, 1)

    def test_a_page_needs_an_absolute_path_and_a_ready_selector(self) -> None:
        """Without a ready selector a page could be shot while it loads."""
        with pytest.raises(ValueError, match="slash"):
            VisualPage("home", "home", ready="h1")
        with pytest.raises(ValueError, match="ready selector"):
            VisualPage("home", "/", ready=" ")

    def test_a_screen_needs_a_size(self) -> None:
        """An empty screen is refused."""
        with pytest.raises(ValueError, match="positive"):
            Viewport("phone", 0, 844)

    def test_a_path_is_filled_from_the_seed(self) -> None:
        """A missing value names the page and the placeholder."""
        assert PAGE.url_path(VALUES) == "/w/orbit/issues/ORB-1"
        with pytest.raises(VisualCaptureError, match="issue needs a seeded value for 'issue'"):
            PAGE.url_path({"slug": "orbit"})


class TestTimestampShift:
    """API timestamps read the same whenever the run happens."""

    def test_events_of_this_run_read_as_just_now_in_order(self) -> None:
        """Two events seconds apart stay in order and close to the fixed time."""
        shift = TimestampShift(NOW)
        first = shift.move(NOW - timedelta(seconds=90))
        second = shift.move(NOW - timedelta(seconds=30))
        assert first < second <= FIXED_NOW
        assert FIXED_NOW - first < timedelta(seconds=1)

    def test_a_later_date_keeps_its_distance_to_the_hour(self) -> None:
        """A trial that ends in 14 days still does, however long the seed took."""
        for delay in (5, 400):
            ends = NOW - timedelta(seconds=delay) + timedelta(days=14)
            assert TimestampShift(NOW).move(ends) == FIXED_NOW + timedelta(days=14)

    def test_a_time_set_relative_to_now_reads_the_same_on_every_run(self) -> None:
        """A fixed time does not, so a seed never uses one."""
        later = NOW + timedelta(hours=3)
        assert TimestampShift(NOW).move(NOW + timedelta(days=2)) == TimestampShift(later).move(
            later + timedelta(days=2)
        )
        fixed = FIXED_NOW + timedelta(days=1)
        assert TimestampShift(NOW).move(fixed) != TimestampShift(later).move(fixed)

    @pytest.mark.parametrize(
        ("sent", "expected"),
        [
            ("2027-01-15T12:00:00Z", "2026-07-01T17:00:30Z"),
            ("2027-01-15T12:00:00+00:00", "2026-07-01T17:00:30+00:00"),
            ("2027-01-15T12:00:00.123Z", "2026-07-01T17:00:30.000Z"),
            ("2027-01-15T12:00:00.123456+00:00", "2026-07-01T17:00:30.000000+00:00"),
            ("2027-01-15T04:00:00-08:00", "2026-07-01T09:00:30-08:00"),
        ],
    )
    def test_the_format_is_kept(self, sent: str, expected: str) -> None:
        """The app parses the same shape it always does."""
        assert TimestampShift(NOW).rewrite(json.dumps({"at": sent})) == json.dumps({"at": expected})

    def test_dates_prose_and_impossible_times_are_left_alone(self) -> None:
        """Only a whole quoted timestamp is moved."""
        body = json.dumps(
            {"due": "2027-01-15", "text": "at 2027-01-15T12:00:00Z we met", "bad": "2027-13-40T99:00:00Z"}
        )
        assert TimestampShift(NOW).rewrite(body) == body


class TestCapture:
    """Each size and theme gets an image and a record."""

    def test_only_a_local_stack_is_captured(self, tmp_path: Path) -> None:
        """A deployed stage could show real people's data."""
        environment = cast("E2EEnvironment", SimpleNamespace(environment="staging"))
        with pytest.raises(VisualCaptureError, match="local stack only, not staging"):
            _review(FakeBrowser(), tmp_path, env=environment)

    @pytest.mark.parametrize(
        "url",
        [
            "https://example.com",
            "https://localhost.example.com",
            "http://localhost@example.com",
            "http://10.0.0.5:8000",
            "http://0.0.0.0:8000",
            "localhost:8000",
        ],
    )
    @pytest.mark.parametrize("name", ["web", "API"])
    def test_an_address_off_this_machine_is_refused(self, tmp_path: Path, name: str, url: str) -> None:
        """The stage's name alone could be wrong for a deployed site."""
        local = "http://localhost:5173"
        environment = SimpleNamespace(
            environment="local",
            web_base_url=url if name == "web" else local,
            api_base_url=url if name == "API" else local,
        )
        with pytest.raises(VisualCaptureError, match=f"the {name} base URL is not on this machine"):
            _review(FakeBrowser(), tmp_path, env=cast("E2EEnvironment", environment))

    @pytest.mark.parametrize(
        "url", ["http://LOCALHOST:8000", "http://app.localhost:8000", "http://127.0.0.2:8000", "http://[::1]:8000"]
    )
    def test_any_loopback_address_is_accepted(self, tmp_path: Path, url: str) -> None:
        """A product may run its stack on any of them."""
        environment = SimpleNamespace(environment="local", web_base_url=url, api_base_url=url)
        _review(FakeBrowser(), tmp_path, env=cast("E2EEnvironment", environment))

    def test_every_size_and_theme_is_recorded(self, tmp_path: Path) -> None:
        """The record carries the route template, never the seeded ids."""
        browser = FakeBrowser(overflow=12)
        _review(browser, tmp_path, PHONE, DESKTOP).capture(PAGE, VALUES)
        written = _captures(tmp_path)
        assert written["schema"] == 1
        assert written["head_sha"] == "a" * 40
        assert [(entry["viewport"], entry["theme"]) for entry in written["captures"]] == [
            ("phone", "light"),
            ("phone", "dark"),
            ("desktop", "light"),
            ("desktop", "dark"),
        ]
        assert {entry["path"] for entry in written["captures"]} == {PAGE.path}
        assert {entry["overflow_px"] for entry in written["captures"]} == {12}
        assert (tmp_path / "issue--phone--dark.png").read_bytes() == b"dark"
        assert browser.visits == ["/w/orbit/issues/ORB-1"] * 2
        assert set(browser.fixed_times) == {FIXED_NOW}

    def test_a_page_is_shot_once_two_frames_match(self, tmp_path: Path) -> None:
        """Frames from while it was still drawing are dropped."""
        browser = FakeBrowser(frames=[b"1", b"2", b"3", b"3"])
        _review(browser, tmp_path).capture(PAGE, VALUES)
        assert (tmp_path / "issue--phone--light.png").read_bytes() == b"3"

    def test_a_page_that_never_loads_names_the_request(self, tmp_path: Path) -> None:
        """The reason says what it was waiting for."""
        request = FakeRequest(f"{API}/api/slow?token=x", "fetch")
        browser = FakeBrowser(events=[("request", request)])
        with pytest.raises(VisualCaptureError, match=r"never stopped loading /api/slow$"):
            _review(browser, tmp_path).capture(PAGE, VALUES)

    def test_streams_and_other_hosts_are_not_waited_for(self, tmp_path: Path) -> None:
        """An event stream never finishes, and another host is blocked."""
        browser = FakeBrowser(
            events=[
                ("request", FakeRequest(f"{API}/api/events", "eventsource")),
                ("request", FakeRequest("https://cdn.example.test/a.js", "script")),
            ]
        )
        _review(browser, tmp_path).capture(PAGE, VALUES)
        assert len(_captures(tmp_path)["captures"]) == 2

    def test_a_failed_size_is_recorded_and_the_rest_still_run(self, tmp_path: Path) -> None:
        """The reason is one line, and the context is replaced."""
        browser = FakeBrowser(missing_selector="h1")
        with pytest.raises(VisualCaptureError, match=r"phone: Timeout.*desktop: Timeout"):
            _review(browser, tmp_path, PHONE, DESKTOP).capture(PAGE, VALUES)
        entries = _captures(tmp_path)["captures"]
        assert len(entries) == 4
        assert {entry["error"] for entry in entries} == {"Timeout 200ms exceeded."}
        assert all(entry["file"] is None for entry in entries)
        assert all(context.closed for context in browser.contexts)

    def test_a_tall_page_is_cut_off_and_masks_are_passed_on(self, tmp_path: Path) -> None:
        """The image stays a size someone can look at."""
        browser = FakeBrowser(height=MAX_HEIGHT * 2)
        _review(browser, tmp_path).capture(VisualPage("home", "/", ready="h1", masks=(".ticker",)))
        assert browser.clips[0] == {"x": 0, "y": 0, "width": 390, "height": MAX_HEIGHT}
        assert browser.masks[0] == [".ticker"]

    def test_console_errors_a_reviewer_can_act_on_are_kept(self, tmp_path: Path) -> None:
        """A blocked host and a signed-out check are this run's own doing."""

        def message(text: str, url: str, kind: str = "error") -> tuple[str, SimpleNamespace]:
            """One console event."""
            return ("console", SimpleNamespace(type=kind, text=text, location={"url": url}))

        failed = "Failed to load resource: the server responded with a status of"
        browser = FakeBrowser(
            events=[
                message("Failed to load resource: net::ERR_FAILED", "https://cdn.example.test/a.js"),
                message(f"{failed} 401 ()", f"{API}/api/refresh"),
                message("only a warning", WEB, "warning"),
                message(f"{failed} 500 ()", f"{API}/api/items"),
                ("pageerror", RuntimeError("boom")),
            ]
        )
        _review(browser, tmp_path).capture(PAGE, VALUES)
        assert _captures(tmp_path)["captures"][0]["console_errors"] == [f"{failed} 500 () /api/items", "uncaught: boom"]


class TestContexts:
    """A context is opened once per size and sign-in state."""

    def test_sign_in_happens_once_per_size(self, tmp_path: Path) -> None:
        """Signed-out pages never share a signed-in context."""
        signed_in: list[object] = []
        browser = FakeBrowser()
        review = _review(browser, tmp_path, sign_in_to=signed_in.append, init_script="theme()")
        review.capture(PAGE, VALUES)
        review.capture(VisualPage("home", "/", ready="h1"))
        review.capture(VisualPage("sign-in", "/login", ready="h1", signed_in=False))
        assert len(signed_in) == 1
        assert len(browser.contexts) == 2
        assert browser.contexts[0].options["is_mobile"] is True
        assert browser.contexts[0].options["service_workers"] == "block"
        assert browser.contexts[0].scripts == ["theme()"]
        review.close()
        assert all(context.closed for context in browser.contexts)

    def test_a_context_is_closed_when_sign_in_fails(self, tmp_path: Path) -> None:
        """Nothing is left open behind a failure."""

        def refuse(_page: object) -> None:
            """Fail to sign in."""
            msg = "sign-in was refused"
            raise RuntimeError(msg)

        browser = FakeBrowser()
        with pytest.raises(VisualCaptureError, match="sign-in was refused"):
            _review(browser, tmp_path, sign_in_to=refuse).capture(PAGE, VALUES)
        assert browser.contexts[0].closed


@dataclass
class FakeRoute:
    """One intercepted request."""

    url: str
    resource_type: str = "fetch"
    accept: str = "application/json"
    content_type: str = "application/json"
    body: str = "{}"
    failure: str = ""
    outcome: str = ""
    fulfilled: dict[str, Any] = field(default_factory=dict)

    @property
    def request(self) -> SimpleNamespace:
        """The request."""
        return SimpleNamespace(url=self.url, resource_type=self.resource_type, headers={"accept": self.accept})

    def abort(self) -> None:
        """Block it."""
        self.outcome = "abort"

    def continue_(self) -> None:
        """Let it through."""
        self.outcome = "continue"

    def fetch(self, *, max_redirects: int, max_retries: int) -> SimpleNamespace:
        """The server's answer."""
        assert max_redirects == 0
        assert max_retries > 0
        if self.failure:
            raise RuntimeError(self.failure)
        return SimpleNamespace(headers={"content-type": self.content_type}, text=lambda: self.body)

    def fulfill(self, **answer: Any) -> None:
        """Answer it."""
        self.outcome = "fulfill"
        self.fulfilled = answer


class TestRouting:
    """What a captured page may load, and what it is told."""

    def _handle(self, tmp_path: Path, route: FakeRoute) -> FakeRoute:
        """Pass one request through a context's route handler."""
        browser = FakeBrowser()
        _review(browser, tmp_path).capture(VisualPage("home", "/", ready="h1"))
        handler = browser.contexts[0].router
        assert handler is not None
        handler(route)
        return route

    def test_another_host_is_blocked(self, tmp_path: Path) -> None:
        """A third party's content could change any day."""
        assert self._handle(tmp_path, FakeRoute("https://cdn.example.test/a.js", "script")).outcome == "abort"

    @pytest.mark.parametrize(
        "route",
        [
            FakeRoute(f"{WEB}/app.js", "script"),
            FakeRoute(f"{API}/api/events", accept="text/event-stream"),
            FakeRoute("data:image/png;base64,AA", "image"),
        ],
    )
    def test_assets_and_streams_pass_through(self, tmp_path: Path, route: FakeRoute) -> None:
        """Only API answers are rewritten."""
        assert self._handle(tmp_path, route).outcome == "continue"

    def test_an_api_answer_has_its_timestamps_moved(self, tmp_path: Path) -> None:
        """An issue made just now reads as made at the fixed time."""
        body = json.dumps({"created_at": datetime.now(UTC).isoformat()})
        route = self._handle(tmp_path, FakeRoute(f"{API}/api/items", body=body))
        assert json.loads(route.fulfilled["body"])["created_at"].startswith("2026-06-17T17:00:")

    def test_an_answer_that_is_not_json_is_untouched(self, tmp_path: Path) -> None:
        """A file download keeps its bytes."""
        route = self._handle(tmp_path, FakeRoute(f"{API}/api/file", content_type="image/png"))
        assert "body" not in route.fulfilled

    def test_a_request_that_fails_never_raises_its_headers(self, tmp_path: Path) -> None:
        """Playwright's error lists the request's headers, and the bearer token is one of them."""
        route = self._handle(tmp_path, FakeRoute(f"{API}/api/items", failure="ECONNRESET authorization: Bearer abc"))
        assert route.outcome == "abort"
