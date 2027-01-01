"""Page-load measurements for a staging e2e case: outcome timings plus request structure.

Each navigation is measured under one fixed throttling profile, `slow4g`, and reported as:

- `ready_ms`: from navigation start until the page's usable-content marker shows.
- `lcp_ms`: the page's Largest Contentful Paint, from a buffered PerformanceObserver.
- `inp_ms`: Interaction to Next Paint, null until the harness drives interactions.
- `cpu_benchmark_ms`: how long a fixed script took in the unthrottled browser right before
  the navigation, which shows how fast the runner's CPU was at that moment.
- `cpu_rate`: the DevTools CPU throttling rate the navigation ran under.
- `request_count`: how many API calls the navigation made.
- `waterfall_depth`: the length of the critical path, the longest chain of calls in which
  each one started within `DEPENDENCY_GAP_MS` of an earlier one finishing, which is how a
  dependent fetch looks from the outside.
- `duplicates`: extra calls to an identical method and URL.
- `fan_outs`: templated paths called for `FAN_OUT_MIN_CALLS` or more distinct URLs, the
  N+1 shape.

This module fails nothing on a budget. It measures each page `runs` times and appends one
JSON line per run to `PERF_RESULTS_PATH`; the shared e2e workflow gate takes the medians and
fails a run only on the outcome timings, `max_ready_ms`, `max_lcp_ms` and `max_inp_ms`.
Request count and depth are proxies, so their ceilings are report-only, here and in the
gate. `GITHUB_STEP_SUMMARY` shows every run with any overage named. The one failure left is
a page that recorded no API call, which means the measurement is broken.

A fixed CPU throttling rate on runners of different speeds measures different devices, so
the same commit swings by tens of percent from one CI job to the next. With
`cpu_benchmark_target_ms` set in `page-budget.json`, each navigation is throttled at the
target over the benchmark it just measured instead, clamped to `MIN_CPU_RATE` through
`MAX_CPU_RATE`, so every run emulates the same device, Lighthouse's calibration of its CPU
multiplier by benchmark. Without it the profile's fixed rate applies and the benchmark is
only reported.

Paths are templated before they are compared or reported. `PathTemplater` replaces ULIDs,
UUIDs, numbers and long hex ids with `{id}` and keeps only query parameter names, so a
report carries no identifier and no query value. A product whose URLs carry ids of its own
shape, such as issue keys, passes a templater with extra patterns.

The module is also a pytest plugin. Listing it after `webbpulse.e2e` in a product's
`pytest_plugins` adds the `page_budget` fixture, which measures and records a page in one
call. Importing the module does not import Playwright.
"""

from __future__ import annotations

import json
import os
import re
import statistics
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal, Protocol
from urllib.parse import parse_qsl, urlsplit

import pytest

from .client import is_under_base_url, same_origin_api_base_url

if TYPE_CHECKING:
    from playwright.sync_api import Browser, BrowserContext, Page

__all__ = [
    "BUDGET_FILE_NAME",
    "CPU_BENCHMARK_REPEATS",
    "CPU_SLOWDOWN",
    "DEFAULT_NETWORK",
    "DEFAULT_RUNS",
    "DEFAULT_SUMMARY_TITLE",
    "DEPENDENCY_GAP_MS",
    "FAN_OUT_MIN_CALLS",
    "GENERIC_ID_PATTERNS",
    "MAX_CPU_RATE",
    "MIN_CPU_RATE",
    "NETWORK_CONDITIONS",
    "NETWORK_ENV_VAR",
    "RESULTS_ENV_VAR",
    "RUNS_ENV_VAR",
    "SETTLE_CAP_MS",
    "SETTLE_QUIET_MS",
    "TREND_HEADER",
    "ApiCall",
    "NetworkProfile",
    "PageBudget",
    "PageBudgetFile",
    "PageBudgetFileError",
    "PageBudgetHarness",
    "PageLoadReport",
    "PageMeasurementError",
    "PathTemplater",
    "RequestFilter",
    "RequestRecorder",
    "Templater",
    "api_host_filter",
    "append_result",
    "browser_label",
    "budget_breaches",
    "cpu_throttle_rate",
    "critical_path",
    "duplicates",
    "fan_outs",
    "find_budget_file",
    "load_budget_file",
    "load_page_budgets",
    "measure_cpu_benchmark",
    "measure_navigation",
    "network_profile",
    "perf_runs",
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

LCP_SETTLE_MS: Final = 100
"""How long the LCP probe waits for buffered entries to be delivered."""

DEFAULT_RUNS: Final = 5
"""How many times a page is measured when neither the caller nor `page-budget.json` says."""

NETWORK_ENV_VAR: Final = "E2E_PERF_NETWORK"
"""The environment variable that picks the throttling profile, `slow4g` when unset."""

RUNS_ENV_VAR: Final = "PERF_RUNS"
"""The environment variable the shared e2e workflow exports its `runs` input as."""

RESULTS_ENV_VAR: Final = "PERF_RESULTS_PATH"
"""The environment variable naming the JSON lines file every run's report is appended to.

The shared e2e workflow sets it when the repository has a `page-budget.json`. Each line
carries `page`, `run`, `ready_ms`, `lcp_ms`, `inp_ms`, `request_count`, `waterfall_depth`
and `network`, and the gate takes per-page medians over the runs. Those names are a contract.
"""

BUDGET_FILE_NAME: Final = "page-budget.json"
"""The file the per-page ceilings and the run count live in."""

DEFAULT_SUMMARY_TITLE: Final = "Page-load budget"
"""The heading the trend table is written under in the job summary."""

TREND_HEADER: Final = (
    "| Page | Run | Ready ms | LCP ms | Requests | Depth | Duplicates | Last API ms | Critical wait ms "
    "| Network | Browser | Over budget |\n"
    "|---|---|---|---|---|---|---|---|---|---|---|---|\n"
)
"""The Markdown table header that `trend_row` rows sit under."""

GENERIC_ID_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$"),
    re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE),
    re.compile(r"^\d+$"),
    re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE),
)
"""Path segments that read as an id in any product: ULIDs, UUIDs, numbers and long hex."""

NetworkProfile = Literal["none", "slow4g"]

DEFAULT_NETWORK: Final[NetworkProfile] = "slow4g"
"""The fixed profile every gated measurement runs under; `none` is for a local stack only."""

NETWORK_CONDITIONS: Final[Mapping[str, Mapping[str, float | bool]]] = {
    "slow4g": {
        "offline": False,
        "latency": 150.0,
        "downloadThroughput": 1638.4 * 1024 / 8,
        "uploadThroughput": 750 * 1024 / 8,
    },
}
"""Chrome DevTools network conditions per profile, Lighthouse's Slow 4G; `none` applies none."""

CPU_SLOWDOWN: Final[Mapping[str, float]] = {"slow4g": 4.0}
"""The DevTools CPU throttling rate per profile, Lighthouse's mobile 4x for `slow4g`."""

MIN_CPU_RATE: Final = 1.0
"""The lowest calibrated throttling rate; DevTools cannot make a CPU faster than it is."""

MAX_CPU_RATE: Final = 16.0
"""The highest calibrated throttling rate, so a stalled benchmark cannot freeze the page."""

CPU_BENCHMARK_REPEATS: Final = 5
"""How many times the CPU benchmark runs before a navigation; its median is kept."""

CPU_BENCHMARK_SCRIPT: Final = (
    "() => { const start = performance.now(); const values = [];"
    " for (let i = 0; i < 200000; i += 1) { values.push((i * 7919) % 100003); }"
    " values.sort((a, b) => a - b); let text = '';"
    " for (let i = 0; i < 100000; i += 1) { text += String.fromCharCode(97 + (values[i] % 26)); }"
    " return text.length > 0 ? performance.now() - start : -1; }"
)
"""A fixed allocation, sort and string workload whose duration measures the browser's CPU."""

_LCP_SCRIPT: Final = (
    "() => new Promise((resolve) => {"
    " if (!PerformanceObserver.supportedEntryTypes.includes('largest-contentful-paint')) {"
    " resolve(null); return; }"
    " let latest = null;"
    " const take = (entries) => { for (const entry of entries) latest = entry.startTime; };"
    " const observer = new PerformanceObserver((list) => take(list.getEntries()));"
    " observer.observe({ type: 'largest-contentful-paint', buffered: true });"
    f" setTimeout(() => {{ take(observer.takeRecords()); observer.disconnect(); resolve(latest); }}, {LCP_SETTLE_MS});"
    " })"
)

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
        url: The full URL. Used for duplicate detection and never reported as is, `repr` included.
        start_ms: When the request started, in milliseconds on any monotonic clock.
        end_ms: When the response finished, on the same clock.
        status: The HTTP status, or 0 when the request failed.
        wait_ms: Time to first byte as the browser measured it, or -1 when unknown.
    """

    method: str
    url: str = field(repr=False)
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
    """The outcome timings and request structure of one navigation.

    Attributes:
        page: The page's name in the report.
        browser: The browser name and exact version the numbers were measured on.
        network: The throttling profile the browser ran under.
        request_count: How many API calls the navigation made.
        waterfall_depth: The number of calls on the critical path.
        duplicates: Extra identical calls by template.
        fan_outs: Per-entity fan-outs by template.
        ready_ms: From navigation start to the page's usable-content marker.
        last_api_response_ms: From navigation start to the last API response.
        critical_path: The templates on the critical path, in order.
        server_wait_ms: The summed time to first byte of every call.
        critical_wait_ms: The summed time to first byte of the critical-path calls.
        lcp_ms: The Largest Contentful Paint, or None when the browser reported none.
        inp_ms: Interaction to Next Paint, or None when no interaction was measured.
        run: Which of the page's measurements this is, counted from 1.
        cpu_benchmark_ms: The unthrottled CPU benchmark measured before the navigation, or
            None when none was measured.
        cpu_rate: The DevTools CPU throttling rate the navigation ran under, or None when
            the CPU was not throttled.
    """

    page: str
    browser: str
    network: str
    request_count: int
    waterfall_depth: int
    duplicates: dict[str, int]
    fan_outs: dict[str, int]
    ready_ms: float
    last_api_response_ms: float
    critical_path: list[str] = field(default_factory=list)
    server_wait_ms: float = 0.0
    critical_wait_ms: float = 0.0
    lcp_ms: float | None = None
    inp_ms: float | None = None
    run: int = 1
    cpu_benchmark_ms: float | None = None
    cpu_rate: float | None = None


def summarize(
    page: str,
    calls: Sequence[ApiCall],
    *,
    navigation_start_ms: float,
    usable_ms: float,
    browser: str,
    network: str,
    lcp_ms: float | None = None,
    run: int = 1,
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
        network: The throttling profile in force.
        lcp_ms: The Largest Contentful Paint the browser reported, or None.
        run: Which of the page's measurements this is, counted from 1.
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
        ready_ms=round(float(usable_ms - navigation_start_ms), 1),
        last_api_response_ms=round(float(last - navigation_start_ms), 1),
        critical_path=[call.template(templater) for call in chain],
        server_wait_ms=round(sum(max(call.wait_ms, 0.0) for call in calls), 1),
        critical_wait_ms=round(sum(max(call.wait_ms, 0.0) for call in chain), 1),
        lcp_ms=None if lcp_ms is None else round(float(lcp_ms), 1),
        run=run,
    )


@dataclass(frozen=True, kw_only=True)
class PageBudget:
    """One page's ceilings, shown against each run in the job summary and never raised here.

    The shared e2e workflow gate fails a run on the median of the timing ceilings only.
    `max_requests` and `max_depth` are proxies and report-only everywhere. Every ceiling is
    optional; an unset one is not compared.

    Attributes:
        max_ready_ms: The slowest median time to the usable-content marker the gate allows.
        max_lcp_ms: The slowest median Largest Contentful Paint the gate allows.
        max_inp_ms: The slowest median Interaction to Next Paint the gate allows.
        max_requests: The request count past which the summary flags the page.
        max_depth: The waterfall depth past which the summary flags the page.
    """

    max_ready_ms: float | None = None
    max_lcp_ms: float | None = None
    max_inp_ms: float | None = None
    max_requests: int | None = None
    max_depth: int | None = None


class PageMeasurementError(AssertionError):
    """A page load could not be measured, such as when the recorder saw no API call."""


def _timing_breach(page: str, label: str, value: float | None, ceiling: float | None) -> str | None:
    """A sentence when one measured timing is missing or over its ceiling.

    Args:
        page: The page's name.
        label: The timing's name in the sentence.
        value: The measured timing, or None when it was not measured.
        ceiling: The ceiling, or None when the page has none.

    Returns:
        The sentence, or None when there is no ceiling or the timing is within it.
    """
    if ceiling is None:
        return None
    if value is None:
        return f"{page} recorded no {label}, so its ceiling of {ceiling:.0f} ms cannot be compared"
    if value > ceiling:
        return f"{page} {label} took {value:.0f} ms, over its ceiling of {ceiling:.0f} ms"
    return None


def budget_breaches(report: PageLoadReport, budget: PageBudget) -> list[str]:
    """Each way one run exceeds its page's ceilings, for the summary and the test log.

    Nothing here fails a run: the workflow gate judges medians of the timings.

    Args:
        report: One run's measured load.
        budget: That page's ceilings.

    Returns:
        One sentence per exceeded ceiling, timings first; empty when the run is within them.
    """
    timings = (
        _timing_breach(report.page, "ready time", report.ready_ms, budget.max_ready_ms),
        _timing_breach(report.page, "LCP", report.lcp_ms, budget.max_lcp_ms),
        _timing_breach(report.page, "INP", report.inp_ms, budget.max_inp_ms),
    )
    breaches = [breach for breach in timings if breach is not None]
    if budget.max_requests is not None and report.request_count > budget.max_requests:
        breaches.append(
            f"{report.page} made {report.request_count} API requests, over its budget of {budget.max_requests}"
        )
    if budget.max_depth is not None and report.waterfall_depth > budget.max_depth:
        chain = " > ".join(report.critical_path)
        breaches.append(
            f"{report.page} built a waterfall {report.waterfall_depth} deep, over its budget of "
            f"{budget.max_depth}: {chain}"
        )
    return breaches


def _overages(report: PageLoadReport, budget: PageBudget | None) -> str:
    """The short form of each exceeded ceiling, for the summary's last column.

    Args:
        report: One run's measured load.
        budget: That page's ceilings, or None when it has none.

    Returns:
        The overages separated by commas, or an empty string.
    """
    if budget is None:
        return ""
    checks: tuple[tuple[str, float | None, float | None], ...] = (
        ("ready", report.ready_ms, budget.max_ready_ms),
        ("LCP", report.lcp_ms, budget.max_lcp_ms),
        ("INP", report.inp_ms, budget.max_inp_ms),
        ("requests", report.request_count, budget.max_requests),
        ("depth", report.waterfall_depth, budget.max_depth),
    )
    labels: list[str] = []
    for label, value, ceiling in checks:
        if ceiling is None:
            continue
        if value is None:
            labels.append(f"{label} not measured")
        elif value > ceiling:
            labels.append(f"{label} {value:.0f} > {ceiling:.0f}")
    return ", ".join(labels)


def _ms(value: float | None) -> str:
    """A timing for the summary table.

    Args:
        value: The timing, or None.

    Returns:
        The rounded milliseconds, or `n/a`.
    """
    return "n/a" if value is None else f"{value:.0f}"


def trend_row(report: PageLoadReport, budget: PageBudget | None = None) -> str:
    """One Markdown table row of the run's timings and structure, under `TREND_HEADER`.

    Args:
        report: One run's measured load.
        budget: That page's ceilings; any overage is named in the last column.

    Returns:
        The row, without a trailing newline.
    """
    return (
        f"| {report.page} | {report.run} | {_ms(report.ready_ms)} | {_ms(report.lcp_ms)} | "
        f"{report.request_count} | {report.waterfall_depth} | {sum(report.duplicates.values())} | "
        f"{_ms(report.last_api_response_ms)} | {_ms(report.critical_wait_ms)} | {report.network} | "
        f"{report.browser} | {_overages(report, budget)} |"
    )


def write_step_summary(
    report: PageLoadReport,
    *,
    budget: PageBudget | None = None,
    title: str = DEFAULT_SUMMARY_TITLE,
    environ: Mapping[str, str] | None = None,
) -> Path | None:
    """Append the report as a trend row of the GitHub job summary, when the run has one.

    The heading and table header are written before the first row under `title` in the
    summary file, so the pages of one step share one table however they are ordered.

    Args:
        report: One run's measured load.
        budget: That page's ceilings, whose overages the row names.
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
        handle.write(trend_row(report, budget) + "\n")
    return path


def append_result(report: PageLoadReport, path: str | Path, extra: Mapping[str, object] | None = None) -> None:
    """Append the report to `path` as one JSON line, with `extra` fields merged in.

    Args:
        report: One run's measured load.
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

    Each line carries at least `page`, `run`, `ready_ms`, `lcp_ms`, `inp_ms`,
    `request_count`, `waterfall_depth` and `network`, which the shared e2e workflow's budget
    gate reads. A timing that was not measured is null.

    Args:
        report: One run's measured load.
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


@dataclass(frozen=True)
class PageBudgetFile:
    """The contents of a `page-budget.json` file.

    Attributes:
        pages: Each page's ceilings, by page name.
        runs: How many times each page is measured.
        cpu_benchmark_target_ms: The CPU benchmark time every navigation is throttled to
            emulate, or None to apply the profile's fixed rate.
    """

    pages: dict[str, PageBudget]
    runs: int = DEFAULT_RUNS
    cpu_benchmark_target_ms: float | None = None


def _count_ceiling(page: str, entry: Mapping[str, object], key: str) -> int | None:
    """One optional non-negative integer ceiling from a page's entry in the budget file.

    Args:
        page: The page's name, for the error message.
        entry: The page's entry.
        key: The ceiling's name.

    Returns:
        The ceiling, or None when the entry does not set it.

    Raises:
        PageBudgetFileError: When the ceiling is set but is not a non-negative integer.
    """
    if key not in entry:
        return None
    value = entry[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        msg = f"{BUDGET_FILE_NAME}: pages.{page}.{key} must be a non-negative integer, not {value!r}"
        raise PageBudgetFileError(msg)
    return value


def _ms_ceiling(page: str, entry: Mapping[str, object], key: str) -> float | None:
    """One optional non-negative millisecond ceiling from a page's entry in the budget file.

    Args:
        page: The page's name, for the error message.
        entry: The page's entry.
        key: The ceiling's name.

    Returns:
        The ceiling, or None when the entry does not set it.

    Raises:
        PageBudgetFileError: When the ceiling is set but is not a non-negative number.
    """
    if key not in entry:
        return None
    value = entry[key]
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        msg = f"{BUDGET_FILE_NAME}: pages.{page}.{key} must be a non-negative number of milliseconds, not {value!r}"
        raise PageBudgetFileError(msg)
    return float(value)


def load_budget_file(path: str | Path) -> PageBudgetFile:
    """Read the per-page ceilings and the run count from a `page-budget.json` file.

    Args:
        path: The file, shaped `{"runs": int, "pages": {"<page>": {"max_ready_ms",
            "max_lcp_ms", "max_inp_ms", "max_requests", "max_depth"}},
            "cpu_benchmark_target_ms": number}`, every key but `pages` optional. Unknown
            keys are ignored.

    Returns:
        The file's contents.

    Raises:
        PageBudgetFileError: When the file is not that shape.
    """
    document: object = json.loads(Path(path).read_text(encoding="utf-8"))
    pages = document.get("pages") if isinstance(document, dict) else None
    if not isinstance(document, dict) or not isinstance(pages, dict):
        msg = f"{BUDGET_FILE_NAME} must be an object with a `pages` object"
        raise PageBudgetFileError(msg)
    runs = document.get("runs", DEFAULT_RUNS)
    if isinstance(runs, bool) or not isinstance(runs, int) or runs < 1:
        msg = f"{BUDGET_FILE_NAME}: runs must be a positive integer, not {runs!r}"
        raise PageBudgetFileError(msg)
    target = document.get("cpu_benchmark_target_ms")
    if target is not None and (isinstance(target, bool) or not isinstance(target, (int, float)) or target <= 0):
        msg = f"{BUDGET_FILE_NAME}: cpu_benchmark_target_ms must be a positive number, not {target!r}"
        raise PageBudgetFileError(msg)
    budgets: dict[str, PageBudget] = {}
    for page, entry in pages.items():
        if not isinstance(entry, dict):
            msg = f"{BUDGET_FILE_NAME}: pages.{page} must be an object"
            raise PageBudgetFileError(msg)
        name = str(page)
        budgets[name] = PageBudget(
            max_ready_ms=_ms_ceiling(name, entry, "max_ready_ms"),
            max_lcp_ms=_ms_ceiling(name, entry, "max_lcp_ms"),
            max_inp_ms=_ms_ceiling(name, entry, "max_inp_ms"),
            max_requests=_count_ceiling(name, entry, "max_requests"),
            max_depth=_count_ceiling(name, entry, "max_depth"),
        )
    return PageBudgetFile(
        pages=budgets,
        runs=runs,
        cpu_benchmark_target_ms=None if target is None else float(target),
    )


def load_page_budgets(path: str | Path) -> dict[str, PageBudget]:
    """Read only the per-page ceilings from a `page-budget.json` file.

    Args:
        path: The file, shaped as `load_budget_file` reads it.

    Returns:
        Each page's ceilings, by page name.
    """
    return load_budget_file(path).pages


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


def perf_runs(environ: Mapping[str, str] | None = None, *, default: int = DEFAULT_RUNS) -> int:
    """How many times each page is measured: `PERF_RUNS` when set, else `default`.

    Args:
        environ: The environment to read; the process's when None.
        default: The run count when `PERF_RUNS` is unset or empty.

    Returns:
        The run count.

    Raises:
        ValueError: When `PERF_RUNS` is set but is not a positive integer.
    """
    source = os.environ if environ is None else environ
    raw = source.get(RUNS_ENV_VAR, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or int(raw) < 1:
        msg = f"{RUNS_ENV_VAR} is {raw!r}; use a positive integer"
        raise ValueError(msg)
    return int(raw)


def network_profile(environ: Mapping[str, str] | None = None, *, name: str = NETWORK_ENV_VAR) -> NetworkProfile:
    """The throttling profile the environment names, `slow4g` by default.

    Args:
        environ: The environment to read; the process's when None.
        name: The variable that names the profile.

    Returns:
        The profile.

    Raises:
        ValueError: When the variable names a profile that does not exist.
    """
    source = os.environ if environ is None else environ
    raw = source.get(name, "").strip().lower() or DEFAULT_NETWORK
    if raw == "none":
        return "none"
    if raw == "slow4g":
        return "slow4g"
    msg = f"{name} is {raw!r}; use slow4g or none"
    raise ValueError(msg)


def api_host_filter(api_base_url: str, web_base_url: str = "") -> RequestFilter:
    """A request filter that keeps calls to the API and drops CORS preflights.

    Args:
        api_base_url: The API's base URL. Every request to its host is kept.
        web_base_url: The web app's base URL. Requests under its `/api` are kept too.

    Returns:
        The filter.
    """
    host = urlsplit(api_base_url).hostname or ""
    same_origin_base = same_origin_api_base_url(web_base_url)

    def is_api_call(method: str, url: str) -> bool:
        """Whether the request went to the API and is not a preflight.

        Args:
            method: The HTTP method.
            url: The request URL.

        Returns:
            True when the request is an API call to record.
        """
        if method == "OPTIONS":
            return False
        return urlsplit(url).hostname == host or is_under_base_url(url, same_origin_base)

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


def _largest_contentful_paint(page: Page) -> float | None:
    """The page's Largest Contentful Paint, read through a buffered PerformanceObserver.

    Args:
        page: The Playwright page, after it has settled.

    Returns:
        The latest LCP entry's start time in milliseconds from the navigation's time
        origin, or None when the browser reported none.
    """
    value: object = page.evaluate(_LCP_SCRIPT)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def cpu_throttle_rate(
    network: NetworkProfile,
    benchmark_ms: float | None = None,
    target_ms: float | None = None,
) -> float | None:
    """The DevTools CPU throttling rate a navigation runs under.

    With a target and a measured benchmark the rate is the target over the benchmark, so a
    fast runner is slowed more than a slow one and both emulate the same device; it is
    clamped to `MIN_CPU_RATE` through `MAX_CPU_RATE` and rounded to two places. Otherwise
    it is the profile's fixed rate.

    Args:
        network: The throttling profile.
        benchmark_ms: The unthrottled CPU benchmark just measured, or None.
        target_ms: The benchmark time the throttled CPU should take, or None.

    Returns:
        The rate, or None when the profile throttles no CPU.
    """
    fixed = CPU_SLOWDOWN.get(network)
    if fixed is None:
        return None
    if target_ms is None or benchmark_ms is None or benchmark_ms <= 0:
        return fixed
    return round(min(max(target_ms / benchmark_ms, MIN_CPU_RATE), MAX_CPU_RATE), 2)


def measure_cpu_benchmark(context: BrowserContext, *, repeats: int = CPU_BENCHMARK_REPEATS) -> float | None:
    """Time a fixed script in a fresh, unthrottled page and keep the median.

    Args:
        context: The browser context the navigations run in.
        repeats: How many times to run the script.

    Returns:
        The median duration in milliseconds, rounded to one place, or None when the browser
        returned no usable timing.

    Raises:
        ValueError: When `repeats` is less than 1.
    """
    if repeats < 1:
        msg = f"repeats must be at least 1, not {repeats}"
        raise ValueError(msg)
    page = context.new_page()
    try:
        timings: list[float] = []
        for _ in range(repeats):
            value: object = page.evaluate(CPU_BENCHMARK_SCRIPT)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                return None
            timings.append(float(value))
    finally:
        page.close()
    return round(statistics.median(timings), 1)


def measure_navigation(
    context: BrowserContext,
    path: str,
    ready: str | Callable[[Page], None],
    *,
    name: str,
    include: RequestFilter,
    network: NetworkProfile = DEFAULT_NETWORK,
    run: int = 1,
    templater: Templater = _DEFAULT_TEMPLATER,
    settle_quiet_ms: float = SETTLE_QUIET_MS,
    settle_cap_ms: float = SETTLE_CAP_MS,
    cpu_rate: float | None = None,
    cpu_benchmark_ms: float | None = None,
) -> PageLoadReport:
    """Open one page cold in `context` and report its timings and the API calls it made.

    A fresh page is opened for the navigation, so the app boots with an empty in-memory
    cache. The page counts as ready once `ready` is satisfied, and as settled once it has
    made no new API call for `settle_quiet_ms`, or `settle_cap_ms` after it became ready,
    so a page that polls still ends. LCP is read after it settles.

    Args:
        context: A browser context, usually signed in, whose `base_url` is the web origin.
        path: The route to open.
        ready: The exact text whose appearance means the page is usable, or a callable that
            returns once the page is usable.
        name: The page's name in the report.
        include: Decides which requests are API calls.
        network: The throttling profile to apply through the DevTools protocol.
        run: Which of the page's measurements this is, counted from 1.
        templater: Turns a URL into its templated path.
        settle_quiet_ms: How long without a new API call counts as settled.
        settle_cap_ms: The longest the page is watched after it became ready.
        cpu_rate: The CPU throttling rate to apply; the profile's fixed rate when None.
            Ignored under `none`, which throttles nothing.
        cpu_benchmark_ms: The CPU benchmark measured before the navigation, for the report.

    Returns:
        The page's report.
    """
    rate = None if network == "none" else cpu_throttle_rate(network) if cpu_rate is None else cpu_rate
    page = context.new_page()
    recorder = RequestRecorder(include)
    try:
        if network != "none":
            session = context.new_cdp_session(page)
            session.send("Network.enable")
            session.send("Network.emulateNetworkConditions", dict(NETWORK_CONDITIONS[network]))
            if rate is not None:
                session.send("Emulation.setCPUThrottlingRate", {"rate": rate})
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
        lcp = _largest_contentful_paint(page)
        calls = [call for call in recorder.calls if call.start_ms >= started]
        browser = context.browser
        report = summarize(
            name,
            calls,
            navigation_start_ms=started,
            usable_ms=usable,
            browser=browser_label(browser) if browser is not None else "unknown",
            network=network,
            lcp_ms=lcp,
            run=run,
            templater=templater,
        )
        return replace(report, cpu_benchmark_ms=cpu_benchmark_ms, cpu_rate=rate)
    finally:
        page.close()


class EnvironmentLike(Protocol):
    """The part of `webbpulse.e2e.E2EEnvironment` the budget reads."""

    @property
    def api_base_url(self) -> str:
        """The API's base URL."""
        ...

    @property
    def web_base_url(self) -> str:
        """The web app's base URL, or an empty string when the product has none."""
        ...


@dataclass(frozen=True)
class PageBudgetHarness:
    """Measures pages and records every run, as the `page_budget` fixture.

    It fails nothing on a budget. The shared e2e workflow gate reads the result lines and
    fails a run on median timings; this harness only measures, records and reports.

    Attributes:
        include: Decides which requests are API calls.
        templater: Turns a URL into its templated path.
        network: The throttling profile every measurement applies.
        runs: How many times `record` measures a page by default.
        summary_title: The heading of the trend table in the job summary.
        environ: The environment `GITHUB_STEP_SUMMARY` and `PERF_RESULTS_PATH` are read
            from; the process's when None. Kept out of `repr`, since it may be a whole process
            environment.
        budgets: Per-page ceilings the summary compares each run with.
        cpu_benchmark_target_ms: The CPU benchmark time each navigation is throttled to
            emulate, or None for the profile's fixed rate.
    """

    include: RequestFilter
    templater: Templater = _DEFAULT_TEMPLATER
    network: NetworkProfile = DEFAULT_NETWORK
    runs: int = DEFAULT_RUNS
    summary_title: str = DEFAULT_SUMMARY_TITLE
    environ: Mapping[str, str] | None = field(default=None, repr=False)
    budgets: Mapping[str, PageBudget] = field(default_factory=dict)
    cpu_benchmark_target_ms: float | None = None

    def measure(
        self,
        context: BrowserContext,
        path: str,
        ready: str | Callable[[Page], None],
        *,
        name: str,
        run: int = 1,
    ) -> PageLoadReport:
        """Open one page cold once and report its timings and API calls.

        Under a profile that throttles the CPU, the CPU benchmark is measured first and the
        navigation's throttling rate calibrated from it.

        Args:
            context: A browser context whose `base_url` is the web origin.
            path: The route to open.
            ready: The exact text that marks the page usable, or a callable that waits for it.
            name: The page's name in the report.
            run: Which of the page's measurements this is, counted from 1.

        Returns:
            The page's report.
        """
        benchmark = measure_cpu_benchmark(context) if self.network in CPU_SLOWDOWN else None
        return measure_navigation(
            context,
            path,
            ready,
            name=name,
            include=self.include,
            network=self.network,
            run=run,
            templater=self.templater,
            cpu_rate=cpu_throttle_rate(self.network, benchmark, self.cpu_benchmark_target_ms),
            cpu_benchmark_ms=benchmark,
        )

    def record(
        self,
        context: BrowserContext,
        path: str,
        ready: str | Callable[[Page], None],
        *,
        name: str,
        runs: int | None = None,
        budget: PageBudget | None = None,
        extra: Mapping[str, object] | None = None,
    ) -> list[PageLoadReport]:
        """Measure one page `runs` times and check each run as soon as it is measured.

        Args:
            context: A browser context whose `base_url` is the web origin.
            path: The route to open.
            ready: The exact text that marks the page usable, or a callable that waits for it.
            name: The page's name in the report.
            runs: How many times to measure; the harness's `runs` when None.
            budget: The page's ceilings for the summary; its entry in `budgets` when None.
            extra: Further fields for every result line.

        Returns:
            Every run's report, in order.

        Raises:
            ValueError: When `runs` is less than 1.
        """
        count = self.runs if runs is None else runs
        if count < 1:
            msg = f"runs must be at least 1, not {count}"
            raise ValueError(msg)
        reports: list[PageLoadReport] = []
        for run in range(1, count + 1):
            report = self.measure(context, path, ready, name=name, run=run)
            self.check(report, budget, extra=extra)
            reports.append(report)
        return reports

    def check(
        self,
        report: PageLoadReport,
        budget: PageBudget | None = None,
        *,
        extra: Mapping[str, object] | None = None,
    ) -> list[str]:
        """Record one run as a summary row and a result line, and print its row.

        Budgets never fail here: the shared workflow gate judges median timings from the
        result lines. The only failure is a run that recorded no API call at all.

        Args:
            report: One run's measured load.
            budget: That page's ceilings; when None, the page's entry in `budgets`.
            extra: Further fields for the result line.

        Returns:
            The run's overages, as `budget_breaches` words them; empty without a ceiling.

        Raises:
            PageMeasurementError: When the page made no API call at all, which means the
                filter saw nothing.
        """
        ceiling = budget if budget is not None else self.budgets.get(report.page)
        write_step_summary(report, budget=ceiling, title=self.summary_title, environ=self.environ)
        write_result(report, extra=extra, environ=self.environ)
        print(trend_row(report, ceiling))
        if report.request_count == 0:
            msg = f"{report.page} made no API call, so the recorder saw nothing"
            raise PageMeasurementError(msg)
        return budget_breaches(report, ceiling) if ceiling is not None else []


@pytest.fixture(scope="session")
def page_budget_templater() -> Templater:
    """The templater page reports group URLs by. Override it to add the product's id shapes.

    Returns:
        The generic templater.
    """
    return _DEFAULT_TEMPLATER


@pytest.fixture(scope="session")
def page_budget_request_filter(e2e_env: EnvironmentLike) -> RequestFilter:
    """Which requests count as API calls, on either host and preflights aside. Override to narrow.

    Args:
        e2e_env: The run's environment.

    Returns:
        The request filter.
    """
    return api_host_filter(e2e_env.api_base_url, e2e_env.web_base_url)


@pytest.fixture(scope="session")
def page_budget_summary_title() -> str:
    """The heading of the trend table in the job summary. Override to name the product.

    Returns:
        The heading.
    """
    return DEFAULT_SUMMARY_TITLE


@pytest.fixture(scope="session")
def page_budget_file(request: pytest.FixtureRequest) -> PageBudgetFile | None:
    """The nearest `page-budget.json` at or above the pytest root.

    Args:
        request: The pytest request, for the root directory.

    Returns:
        The file's contents, or None when there is no file.
    """
    found = find_budget_file(request.config.rootpath)
    return load_budget_file(found) if found is not None else None


@pytest.fixture(scope="session")
def page_budget_ceilings(page_budget_file: PageBudgetFile | None) -> Mapping[str, PageBudget]:
    """Per-page ceilings for the summary, from `page-budget.json`.

    Args:
        page_budget_file: The budget file, or None.

    Returns:
        The ceilings by page name, empty when there is no file.
    """
    return page_budget_file.pages if page_budget_file is not None else {}


@pytest.fixture(scope="session")
def page_budget_runs(page_budget_file: PageBudgetFile | None) -> int:
    """How many times `record` measures each page.

    `PERF_RUNS`, which the shared e2e workflow exports from its `runs` input, wins; then the
    file's `runs`; then `DEFAULT_RUNS`.

    Args:
        page_budget_file: The budget file, or None.

    Returns:
        The run count.
    """
    return perf_runs(default=page_budget_file.runs if page_budget_file is not None else DEFAULT_RUNS)


@pytest.fixture(scope="session")
def page_budget_cpu_benchmark_target_ms(page_budget_file: PageBudgetFile | None) -> float | None:
    """The CPU benchmark time navigations are throttled to emulate, from `page-budget.json`.

    Args:
        page_budget_file: The repository's budget file, or None.

    Returns:
        The file's `cpu_benchmark_target_ms`, or None for the profile's fixed rate.
    """
    return None if page_budget_file is None else page_budget_file.cpu_benchmark_target_ms


@pytest.fixture(scope="session")
def page_budget(
    page_budget_templater: Templater,
    page_budget_request_filter: RequestFilter,
    page_budget_summary_title: str,
    page_budget_ceilings: Mapping[str, PageBudget],
    page_budget_runs: int,
    page_budget_cpu_benchmark_target_ms: float | None,
) -> PageBudgetHarness:
    """Measures pages and records every run for the shared workflow gate.

    The throttling profile comes from `E2E_PERF_NETWORK`, `slow4g` unless set to `none`.

    Args:
        page_budget_templater: Turns a URL into its templated path.
        page_budget_request_filter: Decides which requests are API calls.
        page_budget_summary_title: The heading of the trend table.
        page_budget_ceilings: Per-page ceilings the summary compares runs with.
        page_budget_runs: How many times `record` measures each page.
        page_budget_cpu_benchmark_target_ms: The CPU benchmark time to calibrate to, or None.

    Returns:
        The harness.
    """
    return PageBudgetHarness(
        include=page_budget_request_filter,
        templater=page_budget_templater,
        network=network_profile(),
        runs=page_budget_runs,
        summary_title=page_budget_summary_title,
        budgets=page_budget_ceilings,
        cpu_benchmark_target_ms=page_budget_cpu_benchmark_target_ms,
    )
