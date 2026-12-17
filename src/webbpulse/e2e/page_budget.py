"""A per-page budget on how many API requests a page load makes and how deep they chain.

A page that feels slow while every endpoint answers quickly is usually loading its data in
a chain: one request has to finish before the next can start. This module turns the API
calls the browser recorded during one navigation into the numbers that describe that
shape, so a staging e2e case can gate on them without depending on timing jitter.

- `request_count`: how many API calls the navigation made.
- `waterfall_depth`: the length of the critical path, the longest chain of calls in which
  each one started within `DEPENDENCY_GAP_MS` of an earlier one finishing, which is how a
  dependent fetch looks from the outside.
- `duplicates`: extra calls to an identical method and URL.
- `fan_outs`: templated paths called for `FAN_OUT_MIN_CALLS` or more distinct URLs, the
  N+1 shape.

Only structure is gated, through `PageBudget(max_requests, max_depth)`. Timings vary with
the runner and the network, so they are written to `GITHUB_STEP_SUMMARY` as trend data and
never fail a run.

Paths are templated before they are compared or reported. `PathTemplater` replaces ULIDs,
UUIDs, numbers and long hex ids with `{id}` and keeps only query parameter names, so a
report carries no identifier and no query value. A product whose URLs carry ids of its own
shape, such as issue keys, passes a templater with extra patterns.

The module is also a pytest plugin. Listing it after `webbpulse.e2e` in a product's
`pytest_plugins` adds the `page_budget` fixture, which measures a page and gates it in one
call. Importing the module does not import Playwright.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal, Protocol
from urllib.parse import parse_qsl, urlsplit

import pytest

if TYPE_CHECKING:
    from playwright.sync_api import Browser, BrowserContext, Page

__all__ = [
    "BUDGET_FILE_NAME",
    "DEFAULT_SUMMARY_TITLE",
    "DEPENDENCY_GAP_MS",
    "FAN_OUT_MIN_CALLS",
    "GENERIC_ID_PATTERNS",
    "NETWORK_CONDITIONS",
    "NETWORK_ENV_VAR",
    "RESULTS_ENV_VAR",
    "SETTLE_CAP_MS",
    "SETTLE_QUIET_MS",
    "TREND_HEADER",
    "ApiCall",
    "NetworkProfile",
    "PageBudget",
    "PageBudgetExceededError",
    "PageBudgetFileError",
    "PageBudgetHarness",
    "PageLoadReport",
    "PathTemplater",
    "RequestFilter",
    "RequestRecorder",
    "Templater",
    "api_host_filter",
    "append_result",
    "browser_label",
    "budget_breaches",
    "critical_path",
    "duplicates",
    "fan_outs",
    "find_budget_file",
    "load_page_budgets",
    "measure_navigation",
    "network_profile",
    "summarize",
    "trend_row",
    "write_result",
    "write_step_summary",
]

DEPENDENCY_GAP_MS: Final = 150.0
"""How soon after one call ends another must start to count as waiting on it."""

FAN_OUT_MIN_CALLS: Final = 3
"""The fewest distinct URLs on one templated path that counts as a per-entity fan-out."""

SETTLE_QUIET_MS: Final = 2000.0
"""How long a page must make no new API call after its content shows to count as settled."""

SETTLE_CAP_MS: Final = 20000.0
"""The longest a page is watched after its content shows, so a polling page still ends."""

READY_TIMEOUT_MS: Final = 60000.0
"""How long a page may take to show its usable-content marker."""

NETWORK_ENV_VAR: Final = "E2E_PERF_NETWORK"
"""The environment variable that picks the throttling profile, `none` when unset."""

RESULTS_ENV_VAR: Final = "PERF_RESULTS_PATH"
"""The environment variable naming the JSON lines file every report is appended to.

The shared e2e workflow sets it when the repository has a `page-budget.json`, and gates on
each line's `page`, `request_count` and `waterfall_depth`. Those names are a contract.
"""

BUDGET_FILE_NAME: Final = "page-budget.json"
"""The file the per-page ceilings live in: `{"pages": {"<page>": {"max_requests", "max_depth"}}}`."""

DEFAULT_SUMMARY_TITLE: Final = "Page-load budget"
"""The heading the trend table is written under in the job summary."""

TREND_HEADER: Final = (
    "| Page | Requests | Depth | Duplicates | Usable ms | Last API ms | Critical wait ms | Network | Browser |\n"
    "|---|---|---|---|---|---|---|---|---|\n"
)
"""The Markdown table header that `trend_row` rows sit under."""

GENERIC_ID_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$"),
    re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE),
    re.compile(r"^\d+$"),
    re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE),
)
"""Path segments that read as an id in any product: ULIDs, UUIDs, numbers and long hex."""

NetworkProfile = Literal["none", "fast4g"]

NETWORK_CONDITIONS: Final[Mapping[str, Mapping[str, float | bool]]] = {
    "fast4g": {
        "offline": False,
        "latency": 60.0,
        "downloadThroughput": 9_000_000 / 8,
        "uploadThroughput": 1_500_000 / 8,
    },
}
"""Chrome DevTools network conditions per profile; `none` applies no throttling."""

Templater = Callable[[str], str]
"""Turns a URL into the templated path every aggregate groups by."""

RequestFilter = Callable[[str, str], bool]
"""Decides from a request's method and URL whether it is an API call to record."""


@dataclass(frozen=True)
class PathTemplater:
    """Templates a URL's path by replacing id segments with `{id}` and dropping query values.

    Attributes:
        id_patterns: The patterns a whole path segment must match to read as an id.
    """

    id_patterns: tuple[re.Pattern[str], ...] = GENERIC_ID_PATTERNS

    def with_patterns(self, *patterns: str | re.Pattern[str]) -> PathTemplater:
        """A templater that also treats segments matching `patterns` as ids.

        Args:
            *patterns: Extra id shapes, as compiled patterns or pattern strings, matched
                against a whole segment.

        Returns:
            A new templater with the extra patterns after the existing ones.
        """
        compiled = tuple(re.compile(pattern) if isinstance(pattern, str) else pattern for pattern in patterns)
        return PathTemplater(self.id_patterns + compiled)

    def __call__(self, url: str) -> str:
        """The URL's path with every id segment replaced and only query names kept.

        Args:
            url: An absolute or path-only URL.

        Returns:
            The templated path, followed by `?` and the sorted, de-duplicated query
            parameter names when the URL had a query.
        """
        parts = urlsplit(url)
        segments = [
            "{id}" if any(pattern.fullmatch(segment) for pattern in self.id_patterns) else segment
            for segment in parts.path.split("/")
        ]
        names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
        path = "/".join(segments)
        return f"{path}?{'&'.join(names)}" if names else path


_DEFAULT_TEMPLATER: Final = PathTemplater()


@dataclass(frozen=True)
class ApiCall:
    """One API call the browser made, reduced to what the metrics need.

    Attributes:
        method: The HTTP method.
        url: The full URL. Used for duplicate detection and never reported as is.
        start_ms: When the request started, in milliseconds on any monotonic clock.
        end_ms: When the response finished, on the same clock.
        status: The HTTP status, or 0 when the request failed.
        wait_ms: Time to first byte as the browser measured it, or -1 when unknown.
    """

    method: str
    url: str
    start_ms: float
    end_ms: float
    status: int
    wait_ms: float = -1.0

    def template(self, templater: Templater = _DEFAULT_TEMPLATER) -> str:
        """The method and templated path, the key every aggregate groups by.

        Args:
            templater: Turns the URL into its templated path.

        Returns:
            The method, a space and the templated path.
        """
        return f"{self.method} {templater(self.url)}"


def critical_path(calls: Sequence[ApiCall], gap_ms: float = DEPENDENCY_GAP_MS) -> list[ApiCall]:
    """The longest chain of calls where each started within `gap_ms` of the previous ending.

    Ties on chain length go to the chain that finishes last, since that is the one the page
    waits on.

    Args:
        calls: The calls one navigation made, in any order.
        gap_ms: The largest idle gap that still reads as one call waiting on another.

    Returns:
        The chain in start order, empty when there were no calls.
    """
    ordered = sorted(calls, key=lambda call: call.start_ms)
    if not ordered:
        return []
    depth = [1] * len(ordered)
    parent = [-1] * len(ordered)
    for index, call in enumerate(ordered):
        for earlier in range(index):
            waited = call.start_ms - ordered[earlier].end_ms
            if 0 <= waited <= gap_ms and depth[earlier] + 1 > depth[index]:
                depth[index] = depth[earlier] + 1
                parent[index] = earlier
    tail = max(range(len(ordered)), key=lambda index: (depth[index], ordered[index].end_ms))
    chain: list[ApiCall] = []
    cursor = tail
    while cursor >= 0:
        chain.append(ordered[cursor])
        cursor = parent[cursor]
    chain.reverse()
    return chain


def duplicates(calls: Sequence[ApiCall], templater: Templater = _DEFAULT_TEMPLATER) -> dict[str, int]:
    """Extra calls to an identical method and URL, keyed by template.

    Args:
        calls: The calls one navigation made.
        templater: Turns a URL into its templated path.

    Returns:
        For each template with a repeated URL, how many calls beyond the first there were.
    """
    repeats = Counter((call.method, call.url) for call in calls)
    extra: Counter[str] = Counter()
    for (method, url), count in repeats.items():
        if count > 1:
            extra[f"{method} {templater(url)}"] += count - 1
    return dict(extra)


def fan_outs(
    calls: Sequence[ApiCall],
    min_calls: int = FAN_OUT_MIN_CALLS,
    templater: Templater = _DEFAULT_TEMPLATER,
) -> dict[str, int]:
    """Templates that were called for at least `min_calls` distinct URLs.

    Distinct URLs on one template differ only in an id segment or a query value, such as
    one `teams/{id}/labels` call per team or one `cycles?team_id` call per team, which is the
    per-entity shape a batched endpoint replaces. Repeats of one URL are duplicates, not
    fan-out, and are not counted here.

    Args:
        calls: The calls one navigation made.
        min_calls: The fewest distinct URLs that counts as a fan-out.
        templater: Turns a URL into its templated path.

    Returns:
        Each qualifying template mapped to its number of distinct URLs.
    """
    distinct: dict[str, set[str]] = {}
    for call in calls:
        distinct.setdefault(call.template(templater), set()).add(call.url)
    return {template: len(urls) for template, urls in distinct.items() if len(urls) >= min_calls}


@dataclass(frozen=True)
class PageLoadReport:
    """The structural and timing numbers for one navigation.

    Attributes:
        page: The page's name in the report.
        browser: The browser name and exact version the numbers were measured on.
        network: The network profile the browser was throttled to.
        request_count: How many API calls the navigation made.
        waterfall_depth: The number of calls on the critical path.
        duplicates: Extra identical calls by template.
        fan_outs: Per-entity fan-outs by template.
        time_to_usable_ms: From navigation start to the page's usable-content marker.
        last_api_response_ms: From navigation start to the last API response.
        critical_path: The templates on the critical path, in order.
        server_wait_ms: The summed time to first byte of every call.
        critical_wait_ms: The summed time to first byte of the critical-path calls.
    """

    page: str
    browser: str
    network: str
    request_count: int
    waterfall_depth: int
    duplicates: dict[str, int]
    fan_outs: dict[str, int]
    time_to_usable_ms: float
    last_api_response_ms: float
    critical_path: list[str] = field(default_factory=list)
    server_wait_ms: float = 0.0
    critical_wait_ms: float = 0.0


def summarize(
    page: str,
    calls: Sequence[ApiCall],
    *,
    navigation_start_ms: float,
    usable_ms: float,
    browser: str,
    network: str,
    templater: Templater = _DEFAULT_TEMPLATER,
    gap_ms: float = DEPENDENCY_GAP_MS,
    fan_out_min_calls: int = FAN_OUT_MIN_CALLS,
) -> PageLoadReport:
    """Build one navigation's report from the calls it made.

    Args:
        page: The page's name in the report.
        calls: The API calls made from navigation start until the page settled.
        navigation_start_ms: When the navigation started, on the calls' clock.
        usable_ms: When the usable-content marker appeared, on the same clock.
        browser: The browser name and exact version.
        network: The network profile in force.
        templater: Turns a URL into its templated path.
        gap_ms: The largest idle gap that still reads as one call waiting on another.
        fan_out_min_calls: The fewest distinct URLs on one template that counts as a fan-out.

    Returns:
        The report for this navigation.
    """
    chain = critical_path(calls, gap_ms)
    last = max((call.end_ms for call in calls), default=navigation_start_ms)
    return PageLoadReport(
        page=page,
        browser=browser,
        network=network,
        request_count=len(calls),
        waterfall_depth=len(chain),
        duplicates=duplicates(calls, templater),
        fan_outs=fan_outs(calls, fan_out_min_calls, templater),
        time_to_usable_ms=round(usable_ms - navigation_start_ms, 1),
        last_api_response_ms=round(last - navigation_start_ms, 1),
        critical_path=[call.template(templater) for call in chain],
        server_wait_ms=round(sum(max(call.wait_ms, 0.0) for call in calls), 1),
        critical_wait_ms=round(sum(max(call.wait_ms, 0.0) for call in chain), 1),
    )


@dataclass(frozen=True)
class PageBudget:
    """The structural ceilings one page's load may not exceed.

    Only structure is budgeted. Timings vary with the runner and the network, so they are
    reported as trend data and never fail a run. Set each ceiling from the product's own
    staging baseline: the observed request count plus about 15 percent, and the deepest
    observed waterfall plus one, since depth is inferred from request timing.

    Attributes:
        max_requests: The most API requests the page may make before it settles.
        max_depth: The deepest critical-path waterfall the page may build.
    """

    max_requests: int
    max_depth: int


class PageBudgetExceededError(AssertionError):
    """A page made more API requests, or built a deeper waterfall, than its budget allows."""


def budget_breaches(report: PageLoadReport, budget: PageBudget) -> list[str]:
    """Each way the report exceeds its budget, as a sentence naming the page and the numbers.

    Args:
        report: One page's measured load.
        budget: That page's ceilings.

    Returns:
        One message per exceeded ceiling; empty when the page is within budget.
    """
    breaches: list[str] = []
    if report.request_count > budget.max_requests:
        breaches.append(
            f"{report.page} made {report.request_count} API requests, over its budget of {budget.max_requests}"
        )
    if report.waterfall_depth > budget.max_depth:
        chain = " > ".join(report.critical_path)
        breaches.append(
            f"{report.page} built a waterfall {report.waterfall_depth} deep, over its budget of "
            f"{budget.max_depth}: {chain}"
        )
    return breaches


def trend_row(report: PageLoadReport) -> str:
    """One Markdown table row of the report's structure and timings, under `TREND_HEADER`.

    Args:
        report: One page's measured load.

    Returns:
        The row, without a trailing newline.
    """
    return (
        f"| {report.page} | {report.request_count} | {report.waterfall_depth} | "
        f"{sum(report.duplicates.values())} | {report.time_to_usable_ms:.0f} | "
        f"{report.last_api_response_ms:.0f} | {report.critical_wait_ms:.0f} | {report.network} | {report.browser} |"
    )


def write_step_summary(
    report: PageLoadReport,
    *,
    title: str = DEFAULT_SUMMARY_TITLE,
    environ: Mapping[str, str] | None = None,
) -> Path | None:
    """Append the report as a trend row of the GitHub job summary, when the run has one.

    The heading and table header are written before the first row under `title` in the
    summary file, so the pages of one step share one table however they are ordered.

    Args:
        report: One page's measured load.
        title: The heading the table sits under.
        environ: The environment to read `GITHUB_STEP_SUMMARY` from; the process's when None.

    Returns:
        The summary file written to, or None when the run has no job summary.
    """
    source = os.environ if environ is None else environ
    target = source.get("GITHUB_STEP_SUMMARY", "").strip()
    if not target:
        return None
    path = Path(target)
    heading = f"### {title}\n"
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    with path.open("a", encoding="utf-8") as handle:
        if heading not in existing:
            handle.write(f"\n{heading}\n{TREND_HEADER}")
        handle.write(trend_row(report) + "\n")
    return path


def append_result(report: PageLoadReport, path: str | Path, extra: Mapping[str, object] | None = None) -> None:
    """Append the report to `path` as one JSON line, with `extra` fields merged in.

    Args:
        report: One page's measured load.
        path: The JSON lines file.
        extra: Further fields for the line, such as the seeded workspace's size.
    """
    line = {**asdict(report), **(extra or {})}
    with Path(path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(line) + "\n")


def write_result(
    report: PageLoadReport,
    *,
    extra: Mapping[str, object] | None = None,
    environ: Mapping[str, str] | None = None,
) -> Path | None:
    """Append the report to the file `PERF_RESULTS_PATH` names, when it is set.

    Each line carries at least `page`, `request_count` and `waterfall_depth`, which the
    shared e2e workflow's budget gate reads.

    Args:
        report: One page's measured load.
        extra: Further fields for the line.
        environ: The environment to read `PERF_RESULTS_PATH` from; the process's when None.

    Returns:
        The results file written to, or None when the variable is unset.
    """
    source = os.environ if environ is None else environ
    target = source.get(RESULTS_ENV_VAR, "").strip()
    if not target:
        return None
    path = Path(target)
    append_result(report, path, extra)
    return path


class PageBudgetFileError(ValueError):
    """A `page-budget.json` file is not shaped as the ceilings contract says."""


def _ceiling(page: str, entry: Mapping[str, object], key: str) -> int:
    """One non-negative integer ceiling from a page's entry in the budget file.

    Args:
        page: The page's name, for the error message.
        entry: The page's entry.
        key: The ceiling's name.

    Returns:
        The ceiling.

    Raises:
        PageBudgetFileError: When the ceiling is missing, not an integer or negative.
    """
    value = entry.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        msg = f"{BUDGET_FILE_NAME}: pages.{page}.{key} must be a non-negative integer, not {value!r}"
        raise PageBudgetFileError(msg)
    return value


def load_page_budgets(path: str | Path) -> dict[str, PageBudget]:
    """Read per-page ceilings from a `page-budget.json` file.

    Args:
        path: The file, shaped `{"pages": {"<page>": {"max_requests": int, "max_depth": int}}}`.

    Returns:
        Each page's budget, by page name.

    Raises:
        PageBudgetFileError: When the file is not that shape.
    """
    document: object = json.loads(Path(path).read_text(encoding="utf-8"))
    pages = document.get("pages") if isinstance(document, dict) else None
    if not isinstance(pages, dict):
        msg = f"{BUDGET_FILE_NAME} must be an object with a `pages` object"
        raise PageBudgetFileError(msg)
    budgets: dict[str, PageBudget] = {}
    for page, entry in pages.items():
        if not isinstance(entry, dict):
            msg = f"{BUDGET_FILE_NAME}: pages.{page} must be an object"
            raise PageBudgetFileError(msg)
        budgets[str(page)] = PageBudget(
            max_requests=_ceiling(str(page), entry, "max_requests"),
            max_depth=_ceiling(str(page), entry, "max_depth"),
        )
    return budgets


def find_budget_file(start: str | Path) -> Path | None:
    """The nearest `page-budget.json` in `start` or a directory above it.

    Args:
        start: Where to start looking, usually the pytest root directory.

    Returns:
        The file, or None when there is none.
    """
    directory = Path(start).resolve()
    for candidate in (directory, *directory.parents):
        found = candidate / BUDGET_FILE_NAME
        if found.is_file():
            return found
    return None


def network_profile(environ: Mapping[str, str] | None = None, *, name: str = NETWORK_ENV_VAR) -> NetworkProfile:
    """The throttling profile the environment names, `none` by default.

    Args:
        environ: The environment to read; the process's when None.
        name: The variable that names the profile.

    Returns:
        The profile.

    Raises:
        ValueError: When the variable names a profile that does not exist.
    """
    source = os.environ if environ is None else environ
    raw = source.get(name, "none").strip().lower() or "none"
    if raw == "none":
        return "none"
    if raw == "fast4g":
        return "fast4g"
    msg = f"{name} is {raw!r}; use none or fast4g"
    raise ValueError(msg)


def api_host_filter(api_base_url: str) -> RequestFilter:
    """A request filter that keeps calls to the API's host and drops CORS preflights.

    Args:
        api_base_url: The API's base URL.

    Returns:
        The filter.
    """
    host = urlsplit(api_base_url).hostname or ""

    def is_api_call(method: str, url: str) -> bool:
        """Whether the request went to the API host and is not a preflight.

        Args:
            method: The HTTP method.
            url: The request URL.

        Returns:
            True when the request is an API call to record.
        """
        return method != "OPTIONS" and urlsplit(url).hostname == host

    return is_api_call


class ResponseLike(Protocol):
    """The part of a Playwright response the recorder reads."""

    @property
    def status(self) -> int:
        """The HTTP status."""
        ...


class RequestLike(Protocol):
    """The part of a Playwright request the recorder reads."""

    @property
    def url(self) -> str:
        """The request URL."""
        ...

    @property
    def method(self) -> str:
        """The HTTP method."""
        ...

    @property
    def timing(self) -> Mapping[str, object]:
        """The browser's resource timing: `startTime` in epoch ms, the rest offsets from it."""
        ...

    def response(self) -> ResponseLike | None:
        """The response, or None when there was none."""
        ...


def _timing(timing: Mapping[str, object], key: str) -> float:
    """One resource-timing value, or -1 when the browser did not report it.

    Args:
        timing: The request's resource timing.
        key: The timing field.

    Returns:
        The value in milliseconds, or -1.
    """
    value = timing.get(key)
    return float(value) if isinstance(value, int | float) else -1.0


class RequestRecorder:
    """Collects the API calls one page makes, with browser-measured timings.

    Attributes:
        calls: The calls recorded so far, in completion order.
        last_seen_ms: The wall-clock time in epoch ms the last call was recorded, or 0.
    """

    def __init__(self, include: RequestFilter, *, clock: Callable[[], float] = time.time) -> None:
        """Record only requests `include` accepts.

        Args:
            include: Decides from the method and URL whether a request is an API call.
            clock: Wall-clock seconds, for calls the browser has no end time for.
        """
        self._include = include
        self._clock = clock
        self.calls: list[ApiCall] = []
        self.last_seen_ms = 0.0

    def on_finished(self, request: RequestLike) -> None:
        """Record a finished request when the filter accepts it.

        Args:
            request: The Playwright request.
        """
        self._record(request, failed=False)

    def on_failed(self, request: RequestLike) -> None:
        """Record a failed request when the filter accepts it.

        Args:
            request: The Playwright request.
        """
        self._record(request, failed=True)

    def _record(self, request: RequestLike, *, failed: bool) -> None:
        """Turn a Playwright request into an `ApiCall`.

        Args:
            request: The Playwright request.
            failed: Whether the request failed rather than finished.
        """
        if not self._include(request.method, request.url):
            return
        now_ms = self._clock() * 1000
        timing = request.timing
        start = _timing(timing, "startTime")
        end_offset = _timing(timing, "responseEnd")
        end = start + end_offset if end_offset >= 0 else now_ms
        request_start = _timing(timing, "requestStart")
        response_start = _timing(timing, "responseStart")
        wait = response_start - request_start if request_start >= 0 and response_start >= 0 else -1.0
        status = 0
        if not failed:
            response = request.response()
            status = int(response.status) if response is not None else 0
        self.calls.append(ApiCall(request.method, request.url, start, end, status, wait))
        self.last_seen_ms = now_ms


def browser_label(browser: Browser) -> str:
    """The browser engine and its exact version, as the report records it.

    Args:
        browser: The launched browser.

    Returns:
        A label such as `chromium 141.0.7390.37`.
    """
    return f"{browser.browser_type.name} {browser.version}"


def measure_navigation(
    context: BrowserContext,
    path: str,
    ready: str | Callable[[Page], None],
    *,
    name: str,
    include: RequestFilter,
    network: NetworkProfile = "none",
    templater: Templater = _DEFAULT_TEMPLATER,
    settle_quiet_ms: float = SETTLE_QUIET_MS,
    settle_cap_ms: float = SETTLE_CAP_MS,
) -> PageLoadReport:
    """Open one page cold in `context` and report the API calls it made until it settled.

    A fresh page is opened for the navigation, so the app boots with an empty in-memory
    cache. The page counts as usable once `ready` is satisfied, and as settled once it has
    made no new API call for `settle_quiet_ms`, or `settle_cap_ms` after it became usable,
    so a page that polls still ends.

    Args:
        context: A browser context, usually signed in, whose `base_url` is the web origin.
        path: The route to open.
        ready: The exact text whose appearance means the page is usable, or a callable that
            returns once the page is usable.
        name: The page's name in the report.
        include: Decides which requests are API calls.
        network: The throttling profile to apply through the DevTools protocol.
        templater: Turns a URL into its templated path.
        settle_quiet_ms: How long without a new API call counts as settled.
        settle_cap_ms: The longest the page is watched after it became usable.

    Returns:
        The page's report.
    """
    page = context.new_page()
    recorder = RequestRecorder(include)
    try:
        if network != "none":
            session = context.new_cdp_session(page)
            session.send("Network.enable")
            session.send("Network.emulateNetworkConditions", dict(NETWORK_CONDITIONS[network]))
        page.on("requestfinished", recorder.on_finished)
        page.on("requestfailed", recorder.on_failed)
        started = time.time() * 1000
        page.goto(path, wait_until="commit")
        if isinstance(ready, str):
            page.get_by_text(ready, exact=True).first.wait_for(state="visible", timeout=READY_TIMEOUT_MS)
        else:
            ready(page)
        usable = time.time() * 1000
        while True:
            now = time.time() * 1000
            quiet_since = max(recorder.last_seen_ms, usable)
            if now - quiet_since >= settle_quiet_ms or now - usable >= settle_cap_ms:
                break
            page.wait_for_timeout(250)
        calls = [call for call in recorder.calls if call.start_ms >= started]
        browser = context.browser
        return summarize(
            name,
            calls,
            navigation_start_ms=started,
            usable_ms=usable,
            browser=browser_label(browser) if browser is not None else "unknown",
            network=network,
            templater=templater,
        )
    finally:
        page.close()


class EnvironmentLike(Protocol):
    """The part of `webbpulse.e2e.E2EEnvironment` the budget reads."""

    @property
    def api_base_url(self) -> str:
        """The API's base URL."""
        ...

    @property
    def is_local(self) -> bool:
        """Whether the run drives a stack built from source on the runner."""
        ...


@dataclass(frozen=True)
class PageBudgetHarness:
    """Measures a page and checks it against its budget, as the `page_budget` fixture.

    Attributes:
        include: Decides which requests are API calls.
        templater: Turns a URL into its templated path.
        network: The throttling profile every measurement applies.
        gate: Whether a breach fails the test. Off on a local stack, whose latency differs
            enough from a deployed stage to shift the timing-inferred depth.
        summary_title: The heading of the trend table in the job summary.
        environ: The environment `GITHUB_STEP_SUMMARY` and `PERF_RESULTS_PATH` are read
            from; the process's when None.
        budgets: Per-page ceilings `check` falls back on, usually from `page-budget.json`.
    """

    include: RequestFilter
    templater: Templater = _DEFAULT_TEMPLATER
    network: NetworkProfile = "none"
    gate: bool = True
    summary_title: str = DEFAULT_SUMMARY_TITLE
    environ: Mapping[str, str] | None = None
    budgets: Mapping[str, PageBudget] = field(default_factory=dict)

    def measure(
        self, context: BrowserContext, path: str, ready: str | Callable[[Page], None], *, name: str
    ) -> PageLoadReport:
        """Open one page cold and report its API calls and timings.

        Args:
            context: A browser context whose `base_url` is the web origin.
            path: The route to open.
            ready: The exact text that marks the page usable, or a callable that waits for it.
            name: The page's name in the report.

        Returns:
            The page's report.
        """
        return measure_navigation(
            context,
            path,
            ready,
            name=name,
            include=self.include,
            network=self.network,
            templater=self.templater,
        )

    def check(
        self,
        report: PageLoadReport,
        budget: PageBudget | None = None,
        *,
        extra: Mapping[str, object] | None = None,
    ) -> None:
        """Record the report as trend data, then fail when it exceeds its budget.

        The trend row is written to the job summary, the result line to `PERF_RESULTS_PATH`
        and the row printed before any check, so a breaching page still leaves its numbers
        behind. Timings never fail.

        Args:
            report: One page's measured load.
            budget: That page's ceilings; when None, the page's entry in `budgets`.
            extra: Further fields for the result line.

        Raises:
            PageBudgetExceededError: When the page made no API call at all, which means the
                filter saw nothing, or, with gating on, when the page has no ceiling or
                exceeds one.
        """
        write_step_summary(report, title=self.summary_title, environ=self.environ)
        write_result(report, extra=extra, environ=self.environ)
        print(trend_row(report))
        if report.request_count == 0:
            msg = f"{report.page} made no API call, so the recorder saw nothing"
            raise PageBudgetExceededError(msg)
        if not self.gate:
            return
        ceiling = budget if budget is not None else self.budgets.get(report.page)
        if ceiling is None:
            msg = f"{report.page} has no ceiling: pass a PageBudget or add it to {BUDGET_FILE_NAME}"
            raise PageBudgetExceededError(msg)
        breaches = budget_breaches(report, ceiling)
        if breaches:
            raise PageBudgetExceededError("; ".join(breaches))


@pytest.fixture(scope="session")
def page_budget_templater() -> Templater:
    """The templater page reports group URLs by. Override it to add the product's id shapes.

    Returns:
        The generic templater.
    """
    return _DEFAULT_TEMPLATER


@pytest.fixture(scope="session")
def page_budget_request_filter(e2e_env: EnvironmentLike) -> RequestFilter:
    """Which requests count as API calls: the API host's, preflights aside. Override to narrow.

    Args:
        e2e_env: The run's environment.

    Returns:
        The request filter.
    """
    return api_host_filter(e2e_env.api_base_url)


@pytest.fixture(scope="session")
def page_budget_summary_title() -> str:
    """The heading of the trend table in the job summary. Override to name the product.

    Returns:
        The heading.
    """
    return DEFAULT_SUMMARY_TITLE


@pytest.fixture(scope="session")
def page_budget_ceilings(request: pytest.FixtureRequest) -> Mapping[str, PageBudget]:
    """Per-page ceilings from the nearest `page-budget.json` at or above the pytest root.

    Args:
        request: The pytest request, for the root directory.

    Returns:
        The ceilings by page name, empty when there is no file.
    """
    found = find_budget_file(request.config.rootpath)
    return load_page_budgets(found) if found is not None else {}


@pytest.fixture(scope="session")
def page_budget(
    e2e_env: EnvironmentLike,
    page_budget_templater: Templater,
    page_budget_request_filter: RequestFilter,
    page_budget_summary_title: str,
    page_budget_ceilings: Mapping[str, PageBudget],
) -> PageBudgetHarness:
    """Measures a page and gates it on its request and waterfall budget.

    Gating is off on a local stack, which still records and reports the numbers. The
    throttling profile comes from `E2E_PERF_NETWORK`.

    Args:
        e2e_env: The run's environment.
        page_budget_templater: Turns a URL into its templated path.
        page_budget_request_filter: Decides which requests are API calls.
        page_budget_summary_title: The heading of the trend table.
        page_budget_ceilings: Per-page ceilings `check` falls back on.

    Returns:
        The harness.
    """
    return PageBudgetHarness(
        include=page_budget_request_filter,
        templater=page_budget_templater,
        network=network_profile(),
        gate=not e2e_env.is_local,
        summary_title=page_budget_summary_title,
        budgets=page_budget_ceilings,
    )
