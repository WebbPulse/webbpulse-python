"""Screenshots of a product's important pages, for an agent to review on a pull request.

List the plugin after `webbpulse.e2e` in `e2e/conftest.py`, and write one file that names the
pages, such as `e2e/visual_review.py`. Its name keeps it out of the main suite, which collects
`test_*.py`, so it runs only when a command names it:

    PAGES = (
        VisualPage("sign-in", "/login", ready="[data-testid=login-submit]", signed_in=False),
        VisualPage("issue", "/w/{slug}/issues/{issue}", ready="main h1"),
    )

    @pytest.mark.parametrize("visual_page", PAGES, ids=lambda page: page.name)
    def test_capture(visual_review, visual_page, seeded) -> None:
        visual_review.capture(visual_page, seeded)

Each page is opened once per screen size and shot in light and dark. The images and a
`captures.json` land in `E2E_VISUAL_DIR`. Nothing here compares images or fails on how a page
looks: the shared `visual-review.yml` workflow compares them with the base branch.

Two captures of the same commit have to match, so the capture takes everything that moves out of
the page: the browser's clock is fixed, timestamps the API made during the run are moved onto
that clock, animations and the caret are off, other hosts are blocked, and a page is shot only
once two frames in a row are identical.

It refuses any environment but `local`, because the images are public on a public repository.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal, TypedDict
from urllib.parse import urlsplit

import pytest

from .browser import message_location_url, resource_load_status, sign_in

if TYPE_CHECKING:
    from playwright.sync_api import Browser, BrowserContext, ConsoleMessage, Page, Request, Route

    from . import Credentials, E2EEnvironment, LoginForm

__all__ = [
    "CAPTURES_FILE",
    "DEFAULT_VIEWPORTS",
    "FIXED_NOW",
    "THEMES",
    "Capture",
    "CapturesFile",
    "TimestampShift",
    "Viewport",
    "VisualCaptureError",
    "VisualPage",
    "VisualReview",
]

type Theme = Literal["light", "dark"]

THEMES: Final[tuple[Theme, ...]] = ("light", "dark")
"""The colour schemes every page is shot in."""

CAPTURES_FILE: Final = "captures.json"
"""The file beside the images that describes each one."""

SCHEMA_VERSION: Final = 1
"""The version of `captures.json` the compare step reads."""

DIRECTORY_VARIABLE: Final = "E2E_VISUAL_DIR"
"""The environment variable naming where the images go."""

DEFAULT_DIRECTORY: Final = "e2e-visual"
"""Where the images go when `E2E_VISUAL_DIR` is unset."""

FIXED_NOW: Final = datetime(2026, 6, 17, 17, 0, 30, tzinfo=UTC)
"""The time every captured page believes it is: a Wednesday, midday in every US time zone."""

MAX_HEIGHT: Final = 3000
"""The tallest image taken, in CSS pixels. A longer page is cut off here."""

FETCH_RETRIES: Final = 2
"""How often a request is sent again when the server closes an idle connection under it."""

SETTLE_INTERVAL_MS: Final = 100
"""How long to wait between two frames when checking that a page has stopped changing."""

MAX_CONSOLE_ERRORS: Final = 5
"""How many console errors one capture keeps."""

MAX_CONSOLE_ERROR_LENGTH: Final = 300
"""How much of one console error a capture keeps."""

RUN_WINDOW: Final = timedelta(hours=1)
"""How near the capture a timestamp must be to count as made by this run."""

_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_TIMESTAMP = re.compile(r'(?<=")(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)(?=")')
_OVERFLOW_SCRIPT: Final = "() => Math.max(0, document.documentElement.scrollWidth - window.innerWidth)"
_HEIGHT_SCRIPT: Final = "() => Math.max(document.documentElement.scrollHeight, window.innerHeight)"
_ASSETS_READY_SCRIPT: Final = (
    "() => document.fonts.status === 'loaded' && [...document.images].every((image) => "
    "image.complete || image.loading === 'lazy')"
)


class VisualCaptureError(RuntimeError):
    """A page could not be captured."""


def _is_loopback(url: str) -> bool:
    """Whether a URL's host can only be this machine.

    Args:
        url: The base URL to check.

    Returns:
        True for `localhost`, a name under it, and a loopback IP address.
    """
    host = urlsplit(url).hostname or ""
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _check_name(name: str) -> None:
    """Refuse a name that is not lower case words joined by hyphens.

    Args:
        name: The page or screen size name, which becomes a file name and report text.

    Raises:
        ValueError: The name has any other character.
    """
    if not _NAME.fullmatch(name):
        msg = f"{name!r} must be lower case letters and digits joined by single hyphens"
        raise ValueError(msg)


@dataclass(frozen=True)
class Viewport:
    """One screen size.

    Attributes:
        name: The name in file names and the report, in lower case.
        width: The width in CSS pixels.
        height: The height in CSS pixels.
        touch: Whether it is a touch screen, which also turns on mobile layout rules.
    """

    name: str
    width: int
    height: int
    touch: bool = False

    def __post_init__(self) -> None:
        """Refuse a name the report could not carry safely, or an empty screen."""
        _check_name(self.name)
        if self.width <= 0 or self.height <= 0:
            msg = f"viewport {self.name} must have a positive width and height"
            raise ValueError(msg)


DEFAULT_VIEWPORTS: Final = (
    Viewport("phone", 390, 844, touch=True),
    Viewport("tablet", 820, 1180, touch=True),
    Viewport("desktop", 1440, 900),
)
"""An iPhone, an iPad held upright and a laptop."""


@dataclass(frozen=True)
class VisualPage:
    """One page worth looking at.

    Attributes:
        name: The name in file names and the report, in lower case with hyphens.
        path: The route, with `{placeholders}` filled from the seeded values.
        ready: A Playwright selector that is visible only once the page shows its content.
        signed_in: Whether to open it as the signed-in e2e user.
        masks: Selectors to paint over, for content that differs between two runs.
    """

    name: str
    path: str
    ready: str
    signed_in: bool = True
    masks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Refuse a name the report could not carry, a relative path or an empty selector."""
        _check_name(self.name)
        if not self.path.startswith("/"):
            msg = f"page {self.name} needs a path that starts with a slash, got {self.path!r}"
            raise ValueError(msg)
        if not self.ready.strip():
            msg = f"page {self.name} needs a ready selector, or it could be shot while loading"
            raise ValueError(msg)

    def url_path(self, values: Mapping[str, str]) -> str:
        """The route with its placeholders filled in.

        Args:
            values: The seeded value for each placeholder.

        Returns:
            The path to open.

        Raises:
            VisualCaptureError: A placeholder has no seeded value.
        """
        try:
            return self.path.format_map(values)
        except KeyError as error:
            msg = f"page {self.name} needs a seeded value for {error.args[0]!r}"
            raise VisualCaptureError(msg) from None


class Capture(TypedDict):
    """One image, or the reason there is none, as `captures.json` stores it."""

    page: str
    path: str
    viewport: str
    width: int
    theme: Theme
    file: str | None
    overflow_px: int
    console_errors: list[str]
    error: str | None


class CapturesFile(TypedDict):
    """The whole of `captures.json`."""

    schema: int
    head_sha: str
    captures: list[Capture]


@dataclass(frozen=True)
class TimestampShift:
    """Moves the API's timestamps onto the fixed clock, so a page reads the same every run.

    A timestamp within an hour of the capture was made by this run. Its distance from now is
    divided by a thousand, which keeps the order of events and makes all of them read as just
    now. Any other one keeps its distance to the nearest hour, so a trial that ends in 14 days
    still does. A seed therefore sets a time relative to the real now: a fixed one is at a
    different distance on every run, and would read differently each time.

    Attributes:
        real_now: The real time of the capture.
        fixed_now: The time the page believes it is.
    """

    real_now: datetime
    fixed_now: datetime = FIXED_NOW

    def move(self, moment: datetime) -> datetime:
        """One timestamp on the fixed clock.

        Args:
            moment: The timestamp the API sent.

        Returns:
            The timestamp the page is given.
        """
        distance = moment - self.real_now
        if abs(distance) < RUN_WINDOW:
            return self.fixed_now + distance / 1000
        return self.fixed_now + timedelta(hours=round(distance / timedelta(hours=1)))

    def rewrite(self, body: str) -> str:
        """A JSON body with every quoted ISO timestamp moved.

        Dates without a time are left alone: a seed chooses those.

        Args:
            body: The response body.

        Returns:
            The same body with its timestamps moved.
        """
        return _TIMESTAMP.sub(self._replacement, body)

    def _replacement(self, match: re.Match[str]) -> str:
        """The text for one matched timestamp, in the shape it came in."""
        zone = match.group(3)
        try:
            moment = datetime.fromisoformat(match.group(0))
        except ValueError:
            return match.group(0)
        moved = self.move(moment).astimezone(moment.tzinfo).replace(tzinfo=None)
        digits = len(match.group(2)) - 1 if match.group(2) else 0
        fraction = f".{f'{moved.microsecond:06d}'[:digits].ljust(digits, '0')}" if digits else ""
        return f"{moved.replace(microsecond=0).isoformat()}{fraction}{zone}"


@dataclass
class _Traffic:
    """What one page has in flight and has complained about.

    Attributes:
        hosts: The `host:port` of the web app and the API, the only ones it may reach.
        pending: Requests to those hosts that have not finished.
        errors: Console errors and uncaught exceptions.
    """

    hosts: frozenset[str]
    pending: set[Request] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)

    def attach(self, page: Page) -> None:
        """Listen to one page."""
        page.on("request", self._started)
        page.on("requestfinished", self._finished)
        page.on("requestfailed", self._finished)
        page.on("console", self._console)
        page.on("pageerror", lambda error: self._error(f"uncaught: {error}"))

    def _started(self, request: Request) -> None:
        """Count a request, unless it is a stream that never finishes."""
        if urlsplit(request.url).netloc in self.hosts and request.resource_type not in ("eventsource", "websocket"):
            self.pending.add(request)

    def _finished(self, request: Request) -> None:
        """Stop waiting for a request."""
        self.pending.discard(request)

    def _console(self, message: ConsoleMessage) -> None:
        """Keep a console error that a reviewer could act on.

        A failed request to another host is this module's own blocking, and a 401 is how an
        app finds out that nobody is signed in.
        """
        if message.type != "error":
            return
        url = message_location_url(message)
        blocked = url is not None and urlsplit(url).netloc not in self.hosts
        if message.text.startswith("Failed to load resource") and (
            blocked or resource_load_status(message.text) == 401
        ):
            return
        path = urlsplit(url).path if url is not None else ""
        self._error(f"{message.text} {path}".strip() if message.text.startswith("Failed to load") else message.text)

    def _error(self, text: str) -> None:
        """Keep the first few errors, cut short."""
        if len(self.errors) < MAX_CONSOLE_ERRORS:
            self.errors.append(text[:MAX_CONSOLE_ERROR_LENGTH])


@dataclass
class VisualReview:
    """Captures pages at every screen size and theme, as the `visual_review` fixture.

    Attributes:
        browser: The Playwright browser.
        env: The e2e environment, which must be `local`.
        directory: Where the images and `captures.json` go.
        head_sha: The commit under test, for the report.
        viewports: The screen sizes.
        init_script: JavaScript that runs before the app does, for example to choose a theme.
        sign_in_to: Signs one page in as the e2e user.
    """

    browser: Browser
    env: E2EEnvironment
    directory: Path
    head_sha: str
    sign_in_to: Callable[[Page], None]
    viewports: Sequence[Viewport] = DEFAULT_VIEWPORTS
    init_script: str = ""
    _captures: list[Capture] = field(default_factory=list, init=False)
    _contexts: dict[tuple[str, bool], BrowserContext] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        """Refuse a deployed stage, whose pages could hold real people's data.

        The addresses are checked as well as the stage's name, which one wrong variable could
        leave at `local` for a deployed site.

        Raises:
            VisualCaptureError: The environment is not a local stack, or an address is not loopback.
        """
        if self.env.environment != "local":
            msg = f"visual review captures a local stack only, not {self.env.environment}"
            raise VisualCaptureError(msg)
        for name, url in (("web", self.env.web_base_url), ("API", self.env.api_base_url)):
            if url and not _is_loopback(url):
                msg = f"visual review captures a local stack only, and the {name} base URL is not on this machine"
                raise VisualCaptureError(msg)

    def capture(self, page: VisualPage, values: Mapping[str, str] | None = None) -> None:
        """Shoot one page at every screen size, in light and dark.

        A size that fails is recorded with its reason and the rest are still tried.

        Args:
            page: The page to shoot.
            values: The seeded values its path needs.

        Raises:
            VisualCaptureError: At least one size could not be captured.
        """
        path = page.url_path(values or {})
        failures: list[str] = []
        for viewport in self.viewports:
            try:
                self._capture_viewport(page, path, viewport)
            except Exception as error:
                reason = (str(error).strip().splitlines() or [""])[0][:MAX_CONSOLE_ERROR_LENGTH] or type(error).__name__
                failures.append(f"{viewport.name}: {reason}")
                self._drop(page, viewport)
                self._captures.append(self._entry(page, viewport, "light", error=reason))
                self._captures.append(self._entry(page, viewport, "dark", error=reason))
            finally:
                self._write()
        if failures:
            msg = f"{page.name} was not captured at every size. {'; '.join(failures)}"
            raise VisualCaptureError(msg)

    def close(self) -> None:
        """Close every browser context this opened."""
        for context in self._contexts.values():
            context.close()
        self._contexts.clear()

    def _capture_viewport(self, page: VisualPage, path: str, viewport: Viewport) -> None:
        """Open one page at one size and shoot both themes without loading it again."""
        context = self._context(viewport, signed_in=page.signed_in)
        opened = self._open(context)
        try:
            traffic = _Traffic(self._hosts())
            traffic.attach(opened)
            opened.emulate_media(color_scheme=THEMES[0], reduced_motion="reduce")
            opened.goto(path, wait_until="domcontentloaded")
            opened.locator(page.ready).first.wait_for(state="visible", timeout=self.env.browser_timeout_ms)
            for theme in THEMES:
                opened.emulate_media(color_scheme=theme, reduced_motion="reduce")
                image = self._settled_image(opened, page, viewport, traffic)
                entry = self._entry(page, viewport, theme)
                file = f"{page.name}--{viewport.name}--{theme}.png"
                entry["file"] = file
                entry["overflow_px"] = int(opened.evaluate(_OVERFLOW_SCRIPT))
                entry["console_errors"] = list(traffic.errors)
                self.directory.mkdir(parents=True, exist_ok=True)
                (self.directory / file).write_bytes(image)
                self._captures.append(entry)
        finally:
            self._close_page(opened)

    def _settled_image(self, opened: Page, page: VisualPage, viewport: Viewport, traffic: _Traffic) -> bytes:
        """The page's image once nothing is loading and two frames in a row match.

        Raises:
            VisualCaptureError: The page was still changing when the browser timeout ran out.
        """
        deadline = time.monotonic() + self.env.browser_timeout_ms / 1000
        previous = b""
        while time.monotonic() < deadline:
            if traffic.pending or not opened.evaluate(_ASSETS_READY_SCRIPT):
                previous = b""
            else:
                current = self._shoot(opened, page, viewport)
                if current == previous:
                    return current
                previous = current
            opened.wait_for_timeout(SETTLE_INTERVAL_MS)
        waiting = sorted({urlsplit(request.url).path for request in traffic.pending})
        msg = f"the page never stopped {'loading ' + ', '.join(waiting) if waiting else 'changing'}"
        raise VisualCaptureError(msg)

    def _shoot(self, opened: Page, page: VisualPage, viewport: Viewport) -> bytes:
        """One image of the whole page, cut off at `MAX_HEIGHT`."""
        height = min(int(opened.evaluate(_HEIGHT_SCRIPT)), MAX_HEIGHT)
        return opened.screenshot(
            full_page=True,
            clip={"x": 0, "y": 0, "width": viewport.width, "height": height},
            animations="disabled",
            caret="hide",
            scale="css",
            mask=[opened.locator(selector) for selector in page.masks],
            mask_color="#808080",
        )

    def _context(self, viewport: Viewport, *, signed_in: bool) -> BrowserContext:
        """The browser context for one size, signed in once and then kept for every page."""
        key = (viewport.name, signed_in)
        existing = self._contexts.get(key)
        if existing is not None:
            return existing
        context = self.browser.new_context(
            base_url=self.env.web_base_url,
            viewport={"width": viewport.width, "height": viewport.height},
            is_mobile=viewport.touch,
            has_touch=viewport.touch,
            device_scale_factor=1,
            locale="en-US",
            timezone_id="America/Los_Angeles",
            service_workers="block",
        )
        try:
            context.clock.set_fixed_time(FIXED_NOW)
            if self.init_script:
                context.add_init_script(self.init_script)
            if signed_in:
                entry = self._open(context)
                self.sign_in_to(entry)
                self._close_page(entry)
        except BaseException:
            context.close()
            raise
        self._contexts[key] = context
        return context

    def _open(self, context: BrowserContext) -> Page:
        """A new page whose requests pass through `_route`."""
        page = context.new_page()
        page.route("**/*", self._route)
        return page

    @staticmethod
    def _close_page(page: Page) -> None:
        """Close a page, letting go of any request it still has in flight.

        Without that, a request the closing page cancels raises inside its route handler and
        Playwright reports it from whichever call comes next, on another page.
        """
        page.unroute_all(behavior="ignoreErrors")
        page.close()

    def _drop(self, page: VisualPage, viewport: Viewport) -> None:
        """Forget a context after a failure and its half-recorded entries, so the next page starts clean."""
        self._captures = [
            entry for entry in self._captures if (entry["page"], entry["viewport"]) != (page.name, viewport.name)
        ]
        context = self._contexts.pop((viewport.name, page.signed_in), None)
        if context is not None:
            context.close()

    def _hosts(self) -> frozenset[str]:
        """The `host:port` of the web app and the API."""
        return frozenset(urlsplit(url).netloc for url in (self.env.web_base_url, self.env.api_base_url) if url)

    def _route(self, route: Route) -> None:
        """Answer one request, failing it in the browser when it can't be answered.

        Playwright's error for a failed fetch lists the request's headers, and the session's
        bearer token is one of them, so that error must never reach a log.
        """
        try:
            self._answer(route)
        except Exception:
            with contextlib.suppress(Exception):
                route.abort()

    def _answer(self, route: Route) -> None:
        """Block other hosts, and move the timestamps in what the API answers."""
        request = route.request
        target = urlsplit(request.url)
        if target.scheme in ("http", "https") and target.netloc not in self._hosts():
            route.abort()
            return
        if request.resource_type not in ("fetch", "xhr") or "text/event-stream" in request.headers.get("accept", ""):
            route.continue_()
            return
        response = route.fetch(max_redirects=0, max_retries=FETCH_RETRIES)
        if "json" not in response.headers.get("content-type", ""):
            route.fulfill(response=response)
            return
        route.fulfill(response=response, body=TimestampShift(datetime.now(UTC)).rewrite(response.text()))

    def _entry(self, page: VisualPage, viewport: Viewport, theme: Theme, error: str | None = None) -> Capture:
        """The record of one image, before its file is known."""
        return {
            "page": page.name,
            "path": page.path,
            "viewport": viewport.name,
            "width": viewport.width,
            "theme": theme,
            "file": None,
            "overflow_px": 0,
            "console_errors": [],
            "error": error,
        }

    def _write(self) -> None:
        """Write `captures.json` as it stands, so a run that is cut short still has one."""
        self.directory.mkdir(parents=True, exist_ok=True)
        document: CapturesFile = {"schema": SCHEMA_VERSION, "head_sha": self.head_sha, "captures": self._captures}
        (self.directory / CAPTURES_FILE).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


@pytest.fixture(scope="session")
def visual_viewports() -> Sequence[Viewport]:
    """The screen sizes to capture. Override it to change them."""
    return DEFAULT_VIEWPORTS


@pytest.fixture(scope="session")
def visual_init_script() -> str:
    """JavaScript to run before the app does. Override it when the app stores its own theme."""
    return ""


@pytest.fixture(scope="session")
def visual_review(
    browser: Browser,
    e2e_env: E2EEnvironment,
    login_form: LoginForm,
    credentials: Credentials,
    visual_viewports: Sequence[Viewport],
    visual_init_script: str,
) -> Iterator[VisualReview]:
    """Captures pages into `E2E_VISUAL_DIR`, signed in as this run's e2e user."""
    review = VisualReview(
        browser=browser,
        env=e2e_env,
        directory=Path(os.environ.get(DIRECTORY_VARIABLE) or DEFAULT_DIRECTORY),
        head_sha=os.environ.get("TARGET_SHA") or os.environ.get("GITHUB_SHA") or "",
        sign_in_to=lambda page: sign_in(page, login_form, e2e_env, credentials),
        viewports=visual_viewports,
        init_script=visual_init_script,
    )
    try:
        yield review
    finally:
        review.close()
