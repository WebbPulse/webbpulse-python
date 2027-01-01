"""Tests for `webbpulse.e2e.page_budget`: the metric math, the report-only ceilings and the result lines."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import pytest

from webbpulse.e2e.page_budget import (
    CPU_BENCHMARK_SCRIPT,
    CPU_SLOWDOWN,
    DEFAULT_NETWORK,
    DEFAULT_RUNS,
    DEFAULT_SUMMARY_TITLE,
    MAX_CPU_RATE,
    MIN_CPU_RATE,
    NETWORK_CONDITIONS,
    TREND_HEADER,
    ApiCall,
    PageBudget,
    PageBudgetFile,
    PageBudgetFileError,
    PageBudgetHarness,
    PageLoadReport,
    PageMeasurementError,
    PathTemplater,
    RequestRecorder,
    api_host_filter,
    append_result,
    budget_breaches,
    cpu_throttle_rate,
    critical_path,
    duplicates,
    fan_outs,
    find_budget_file,
    load_budget_file,
    load_page_budgets,
    measure_cpu_benchmark,
    network_profile,
    perf_runs,
    summarize,
    trend_row,
    write_result,
    write_step_summary,
)

pytest_plugins = ["pytester"]

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

API: Final = "https://api.example.test/api/workspaces/01HZX3Y4ABCDEFGHJKMNPQRSTV"
ISSUE_KEY: Final = r"[A-Z][A-Z0-9]{1,9}-\d+"


def _call(path: str, start: float, end: float, *, method: str = "GET", wait: float = -1.0) -> ApiCall:
    """An `ApiCall` against the test workspace.

    Args:
        path: The path after the workspace segment, with any query.
        start: The start offset in milliseconds.
        end: The end offset in milliseconds.
        method: The HTTP method.
        wait: The server wait in milliseconds.

    Returns:
        The call.
    """
    return ApiCall(method, f"{API}{path}", start, end, 200, wait)


def _home_report(*, lcp_ms: float | None = 1200.0, run: int = 1) -> PageLoadReport:
    """A two-call home report whose calls chain, for the budget tests.

    Args:
        lcp_ms: The report's Largest Contentful Paint.
        run: The report's run number.

    Returns:
        The report: two requests, a waterfall two deep, ready at 900 ms.
    """
    calls = [_call("/home", 1000, 1500), _call("/projects", 1520, 1700)]
    return summarize(
        "home",
        calls,
        navigation_start_ms=900,
        usable_ms=1800,
        browser="CfT",
        network="slow4g",
        lcp_ms=lcp_ms,
        run=run,
    )


def test_templater_replaces_generic_ids_and_keeps_only_query_names() -> None:
    """ULIDs, UUIDs, numbers and long hex ids become `{id}`, and query values never reach the report."""
    url = (
        f"{API}/items/42/blobs/0123456789abcdef0123/runs/123e4567-e89b-12d3-a456-426614174000"
        "?team_id=01HZX3Y4ABCDEFGHJKMNPQRSTW&limit=50&limit=10"
    )
    assert PathTemplater()(url) == "/api/workspaces/{id}/items/{id}/blobs/{id}/runs/{id}?limit&team_id"


def test_templater_leaves_product_ids_alone_until_given_their_pattern() -> None:
    """An issue key is a plain segment to the generic templater and an id once its pattern is added."""
    url = f"{API}/issues/STUP-12"
    assert PathTemplater()(url) == "/api/workspaces/{id}/issues/STUP-12"
    assert PathTemplater().with_patterns(ISSUE_KEY)(url) == "/api/workspaces/{id}/issues/{id}"


def test_templater_matches_whole_segments_only() -> None:
    """A segment that merely contains digits is not an id."""
    assert PathTemplater()("/api/v2/items") == "/api/v2/items"


def test_critical_path_follows_calls_that_start_right_after_another_ends() -> None:
    """A call that starts within the gap after another ends extends that chain."""
    calls = [
        _call("/members", 0, 100),
        _call("/teams", 0, 50),
        _call("/display-defaults", 120, 300),
        _call("/issues", 350, 900),
        _call("/labels", 2000, 2100),
    ]
    chain = critical_path(calls)
    assert [call.url.rsplit("/", 1)[1] for call in chain] == ["members", "display-defaults", "issues"]


def test_critical_path_treats_parallel_calls_as_depth_one() -> None:
    """Calls that all start together form no chain."""
    calls = [_call(f"/teams/{index}/statuses", 0, 100 + index) for index in range(5)]
    assert len(critical_path(calls)) == 1


def test_critical_path_is_empty_without_calls() -> None:
    """No calls means no chain."""
    assert critical_path([]) == []


def test_critical_path_breaks_a_tie_toward_the_chain_that_ends_last() -> None:
    """Of two equally deep chains, the one the page finishes waiting on later wins."""
    calls = [
        _call("/a", 0, 100),
        _call("/b", 150, 200),
        _call("/c", 0, 300),
        _call("/d", 360, 900),
    ]
    assert [call.url.rsplit("/", 1)[1] for call in critical_path(calls)] == ["c", "d"]


def test_critical_path_honours_a_custom_gap() -> None:
    """A wider gap links calls the default gap leaves apart."""
    calls = [_call("/a", 0, 100), _call("/b", 400, 500)]
    assert len(critical_path(calls)) == 1
    assert len(critical_path(calls, gap_ms=500)) == 2


def test_duplicates_counts_only_identical_requests() -> None:
    """Two reads of the same URL are one duplicate; a different method is not."""
    calls = [
        _call("/inbox/count", 0, 10),
        _call("/inbox/count", 20, 30),
        _call("/inbox/count", 40, 50),
        _call("/inbox/count", 40, 50, method="POST"),
    ]
    assert duplicates(calls) == {"GET /api/workspaces/{id}/inbox/count": 2}


def test_fan_outs_catch_per_entity_reads_in_path_and_query() -> None:
    """Reads repeated per team show up whether the id is in the path or the query."""
    teams = ["01HZX3Y4ABCDEFGHJKMNPQRS0" + suffix for suffix in "ABC"]
    calls = [_call(f"/teams/{team}/labels", 0, 10) for team in teams]
    calls += [_call(f"/cycles?team_id={team}", 0, 10) for team in teams]
    calls += [_call("/projects", 0, 10)]
    assert fan_outs(calls) == {
        "GET /api/workspaces/{id}/teams/{id}/labels": 3,
        "GET /api/workspaces/{id}/cycles?team_id": 3,
    }


def test_fan_outs_group_product_ids_through_the_given_templater() -> None:
    """Per-issue reads are one fan-out only when the templater knows issue keys."""
    calls = [_call(f"/issues/STUP-{number}/comments", 0, 10) for number in range(3)]
    assert fan_outs(calls) == {}
    templater = PathTemplater().with_patterns(ISSUE_KEY)
    assert fan_outs(calls, templater=templater) == {"GET /api/workspaces/{id}/issues/{id}/comments": 3}


def test_summarize_reports_timings_then_structure() -> None:
    """The report carries ready time, LCP and run plus count, depth and the API timings."""
    calls = [_call("/home", 1000, 1500, wait=400), _call("/projects", 1520, 1700, wait=100)]
    report = summarize(
        "home",
        calls,
        navigation_start_ms=900,
        usable_ms=1800,
        browser="Chrome for Testing 1",
        network="slow4g",
        lcp_ms=1234.56,
        run=3,
    )
    assert (report.ready_ms, report.lcp_ms, report.inp_ms, report.run) == (900, 1234.6, None, 3)
    assert (report.request_count, report.waterfall_depth) == (2, 2)
    assert report.last_api_response_ms == pytest.approx(800)
    assert report.server_wait_ms == pytest.approx(500)
    assert report.critical_wait_ms == pytest.approx(500)
    assert report.critical_path == ["GET /api/workspaces/{id}/home", "GET /api/workspaces/{id}/projects"]


def test_budget_breaches_is_empty_at_the_ceiling() -> None:
    """A run exactly at every ceiling is within budget."""
    budget = PageBudget(max_ready_ms=900, max_lcp_ms=1200, max_requests=2, max_depth=2)
    assert budget_breaches(_home_report(), budget) == []


def test_budget_breaches_names_timings_first_then_counts_and_the_chain() -> None:
    """Every exceeded ceiling is named, timings before the report-only counts."""
    budget = PageBudget(max_ready_ms=800, max_lcp_ms=1000, max_requests=1, max_depth=1)
    breaches = budget_breaches(_home_report(), budget)
    assert len(breaches) == 4
    assert "ready time took 900 ms, over its ceiling of 800 ms" in breaches[0]
    assert "LCP took 1200 ms, over its ceiling of 1000 ms" in breaches[1]
    assert "2 API requests, over its budget of 1" in breaches[2]
    assert breaches[3].endswith("/home > GET /api/workspaces/{id}/projects")


def test_budget_breaches_flags_a_timing_ceiling_that_was_not_measured() -> None:
    """A ceiling on LCP or INP with nothing measured is named rather than silently met."""
    budget = PageBudget(max_lcp_ms=2500, max_inp_ms=200)
    breaches = budget_breaches(_home_report(lcp_ms=None), budget)
    assert [breach.split(" recorded ")[1].split(",")[0] for breach in breaches] == ["no LCP", "no INP"]


def test_page_budget_ceilings_are_keyword_only() -> None:
    """A positional 0.165.0-style `PageBudget(32, 7)` fails loudly instead of meaning milliseconds."""
    with pytest.raises(TypeError):
        PageBudget(32, 7)  # type: ignore[call-arg]


def test_trend_row_carries_timings_structure_and_overages() -> None:
    """The summary row leads with page, run and timings, and names each overage last."""
    row = trend_row(_home_report(run=2), PageBudget(max_ready_ms=800, max_requests=1))
    assert row.startswith("| home | 2 | 900 | 1200 | 2 | 2 | 0 | 800 |")
    assert row.endswith("| slow4g | CfT | ready 900 > 800, requests 2 > 1 |")
    assert trend_row(_home_report(lcp_ms=None)).endswith("| slow4g | CfT |  |")
    assert "| 900 | n/a |" in trend_row(_home_report(lcp_ms=None))


def test_write_step_summary_is_a_no_op_without_a_job_summary() -> None:
    """Outside GitHub Actions nothing is written."""
    assert write_step_summary(_home_report(), environ={}) is None


def test_write_step_summary_writes_one_table_for_every_page(tmp_path: Path) -> None:
    """The heading and header go in once, before the first row, and every run adds a row."""
    summary = tmp_path / "summary.md"
    summary.write_text("earlier step output\n", encoding="utf-8")
    environ = {"GITHUB_STEP_SUMMARY": str(summary)}
    write_step_summary(_home_report(), title="Shop page-load budget", environ=environ)
    write_step_summary(_home_report(), title="Shop page-load budget", environ=environ)
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("earlier step output\n")
    assert text.count("### Shop page-load budget") == 1
    assert text.count(TREND_HEADER) == 1
    assert text.count(trend_row(_home_report())) == 2


def test_append_result_writes_one_json_line_with_extra_fields(tmp_path: Path) -> None:
    """Each report is one JSON line carrying the report's fields and the caller's."""
    target = tmp_path / "results.jsonl"
    append_result(_home_report(), target, {"teams": 5})
    append_result(_home_report(), target)
    lines = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert lines[0]["request_count"] == 2
    assert lines[0]["teams"] == 5
    assert "teams" not in lines[1]


def test_write_result_pins_the_line_format_the_workflow_gate_reads(tmp_path: Path) -> None:
    """Every line carries the gate's fields under these exact names and types; unmeasured timings are null."""
    target = tmp_path / "results.jsonl"
    environ = {"PERF_RESULTS_PATH": str(target)}
    written = write_result(_home_report(run=2), extra={"teams": 5}, environ=environ)
    write_result(_home_report(lcp_ms=None), environ=environ)
    assert written == target
    measured, unmeasured = [json.loads(text) for text in target.read_text(encoding="utf-8").splitlines()]
    contract = {
        key: measured[key]
        for key in ("page", "run", "ready_ms", "lcp_ms", "inp_ms", "request_count", "waterfall_depth", "network")
    }
    assert contract == {
        "page": "home",
        "run": 2,
        "ready_ms": 900.0,
        "lcp_ms": 1200.0,
        "inp_ms": None,
        "request_count": 2,
        "waterfall_depth": 2,
        "network": "slow4g",
    }
    assert [type(measured[key]) for key in ("run", "request_count", "waterfall_depth")] == [int, int, int]
    assert [type(measured[key]) for key in ("ready_ms", "lcp_ms")] == [float, float]
    assert measured["teams"] == 5
    assert unmeasured["lcp_ms"] is None


def test_write_result_is_a_no_op_without_a_results_path(tmp_path: Path) -> None:
    """Without `PERF_RESULTS_PATH` nothing is written."""
    assert write_result(_home_report(), environ={}) is None
    assert write_result(_home_report(), environ={"PERF_RESULTS_PATH": " "}) is None
    assert list(tmp_path.iterdir()) == []


def test_load_budget_file_reads_timing_ceilings_and_runs(tmp_path: Path) -> None:
    """The `page-budget.json` shape the workflow gate reads loads into per-page ceilings and a run count."""
    path = tmp_path / "page-budget.json"
    document = {
        "runs": 7,
        "pages": {"home": {"max_ready_ms": 3000, "max_lcp_ms": 2500.5, "max_inp_ms": 200, "max_requests": 32}},
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    home = PageBudget(max_ready_ms=3000, max_lcp_ms=2500.5, max_inp_ms=200, max_requests=32)
    assert load_budget_file(path) == PageBudgetFile(pages={"home": home}, runs=7)
    assert load_page_budgets(path) == {"home": home}


def test_load_budget_file_reads_the_cpu_benchmark_target(tmp_path: Path) -> None:
    """`cpu_benchmark_target_ms` loads as a float, and a file without it calibrates nothing."""
    path = tmp_path / "page-budget.json"
    path.write_text(json.dumps({"cpu_benchmark_target_ms": 240, "pages": {}}), encoding="utf-8")
    assert load_budget_file(path).cpu_benchmark_target_ms == 240.0
    path.write_text(json.dumps({"pages": {}}), encoding="utf-8")
    assert load_budget_file(path).cpu_benchmark_target_ms is None


def test_load_page_budgets_still_reads_a_0_165_0_count_only_file(tmp_path: Path) -> None:
    """A file with only `max_requests` and `max_depth` loads, with the default run count."""
    path = tmp_path / "page-budget.json"
    path.write_text(json.dumps({"pages": {"home": {"max_requests": 32, "max_depth": 7}}}), encoding="utf-8")
    assert load_budget_file(path) == PageBudgetFile(
        pages={"home": PageBudget(max_requests=32, max_depth=7)}, runs=DEFAULT_RUNS
    )


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"pages": []},
        {"pages": {"home": 3}},
        {"pages": {"home": {"max_requests": "3"}}},
        {"pages": {"home": {"max_requests": -1}}},
        {"pages": {"home": {"max_requests": True}}},
        {"pages": {"home": {"max_depth": 1.5}}},
        {"pages": {"home": {"max_ready_ms": "3000"}}},
        {"pages": {"home": {"max_lcp_ms": -1}}},
        {"pages": {"home": {"max_inp_ms": False}}},
        {"runs": 0, "pages": {}},
        {"runs": "5", "pages": {}},
        {"cpu_benchmark_target_ms": 0, "pages": {}},
        {"cpu_benchmark_target_ms": -5, "pages": {}},
        {"cpu_benchmark_target_ms": True, "pages": {}},
        {"cpu_benchmark_target_ms": "200", "pages": {}},
    ],
)
def test_load_page_budgets_refuses_a_malformed_file(tmp_path: Path, document: object) -> None:
    """A file that breaks the shape fails loudly rather than reporting against nothing."""
    path = tmp_path / "page-budget.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(PageBudgetFileError):
        load_page_budgets(path)


def test_find_budget_file_walks_up_from_the_start(tmp_path: Path) -> None:
    """The nearest file at or above the start directory is found."""
    (tmp_path / "page-budget.json").write_text("{}", encoding="utf-8")
    nested = tmp_path / "backend" / "e2e"
    nested.mkdir(parents=True)
    assert find_budget_file(nested) == (tmp_path / "page-budget.json").resolve()


def test_network_profile_defaults_to_slow4g_and_accepts_none() -> None:
    """An unset or empty variable means the fixed `slow4g` profile; `none` is read in any case."""
    assert DEFAULT_NETWORK == "slow4g"
    assert network_profile({}) == "slow4g"
    assert network_profile({"E2E_PERF_NETWORK": " "}) == "slow4g"
    assert network_profile({"E2E_PERF_NETWORK": "NONE"}) == "none"
    assert network_profile({"PERF_NETWORK": "none"}, name="PERF_NETWORK") == "none"


@pytest.mark.parametrize("profile", ["3g", "fast4g"])
def test_network_profile_refuses_any_other_profile(profile: str) -> None:
    """A typo or a retired profile fails loudly instead of measuring under another network."""
    with pytest.raises(ValueError, match="use slow4g or none"):
        network_profile({"E2E_PERF_NETWORK": profile})


def test_perf_runs_reads_the_workflow_run_count_and_falls_back_to_five() -> None:
    """`PERF_RUNS` sets the run count when present; unset or empty means the default of 5."""
    assert DEFAULT_RUNS == 5
    assert perf_runs({"PERF_RUNS": "9"}) == 9
    assert perf_runs({"PERF_RUNS": "9"}, default=3) == 9
    assert perf_runs({}) == 5
    assert perf_runs({"PERF_RUNS": " "}) == 5
    assert perf_runs({}, default=3) == 3


@pytest.mark.parametrize("value", ["0", "-2", "five", "2.5"])
def test_perf_runs_refuses_a_run_count_that_is_not_positive(value: str) -> None:
    """A bad `PERF_RUNS` fails loudly instead of measuring a surprising number of times."""
    with pytest.raises(ValueError, match="positive integer"):
        perf_runs({"PERF_RUNS": value})


def test_slow4g_matches_lighthouse_slow_4g() -> None:
    """`slow4g` is Lighthouse's Slow 4G: 150 ms RTT, 1.6 Mbps down, 750 kbps up and a 4x CPU slowdown."""
    assert NETWORK_CONDITIONS["slow4g"] == {
        "offline": False,
        "latency": 150.0,
        "downloadThroughput": 1638.4 * 1024 / 8,
        "uploadThroughput": 750 * 1024 / 8,
    }
    assert CPU_SLOWDOWN == {"slow4g": 4.0}


def test_api_host_filter_keeps_api_calls_and_drops_preflights_and_other_hosts() -> None:
    """Only non-preflight requests to the API host are API calls."""
    include = api_host_filter("https://api.example.test/")
    assert include("GET", f"{API}/home")
    assert not include("OPTIONS", f"{API}/home")
    assert not include("GET", "https://app.example.test/assets/index.js")
    assert not include("GET", "https://app.example.test/api/home")


def test_api_host_filter_keeps_same_origin_api_calls() -> None:
    """With the web app's base URL, its `/api` calls count and nothing else on its host does."""
    include = api_host_filter("https://api.example.test", "https://app.example.test/")
    assert include("GET", f"{API}/home")
    assert include("GET", "https://app.example.test/api/home")
    assert not include("OPTIONS", "https://app.example.test/api/home")
    assert not include("GET", "https://app.example.test/api-docs")
    assert not include("GET", "https://app.example.test/assets/index.js")


@dataclass
class _Response:
    """A stand-in for a Playwright response.

    Attributes:
        status: The HTTP status.
    """

    status: int


@dataclass
class _Request:
    """A stand-in for a Playwright request.

    Attributes:
        url: The request URL.
        method: The HTTP method.
        timing: The resource timing.
        answer: The response, or None.
    """

    url: str
    method: str = "GET"
    timing: Mapping[str, object] = field(default_factory=dict)
    answer: _Response | None = None

    def response(self) -> _Response | None:
        """The response.

        Returns:
            The canned response.
        """
        return self.answer


def _clock() -> float:
    """A fixed wall clock.

    Returns:
        5 seconds after the epoch.
    """
    return 5.0


def test_recorder_records_browser_timings_and_status() -> None:
    """A finished API request becomes a call with its start, end, wait and status."""
    recorder = RequestRecorder(api_host_filter(API), clock=_clock)
    timing = {"startTime": 1000.0, "requestStart": 10.0, "responseStart": 70.0, "responseEnd": 90.0}
    recorder.on_finished(_Request(f"{API}/home", timing=timing, answer=_Response(200)))
    assert recorder.calls == [ApiCall("GET", f"{API}/home", 1000.0, 1090.0, 200, 60.0)]
    assert recorder.last_seen_ms == 5000.0


def test_recorder_records_a_failed_request_with_status_zero_and_clock_end() -> None:
    """A failed request has no status and, without a response end, ends when it was seen."""
    recorder = RequestRecorder(api_host_filter(API), clock=_clock)
    recorder.on_failed(_Request(f"{API}/home", timing={"startTime": 1000.0, "responseEnd": -1}))
    assert recorder.calls == [ApiCall("GET", f"{API}/home", 1000.0, 5000.0, 0, -1.0)]


def test_recorder_ignores_requests_the_filter_rejects() -> None:
    """Asset loads and preflights never reach the metrics."""
    recorder = RequestRecorder(api_host_filter(API), clock=_clock)
    recorder.on_finished(_Request("https://app.example.test/index.js", timing={"startTime": 1.0}))
    recorder.on_finished(_Request(f"{API}/home", method="OPTIONS", timing={"startTime": 1.0}))
    assert recorder.calls == []
    assert recorder.last_seen_ms == 0.0


def test_check_passes_a_run_over_every_ceiling_and_reports_the_overage(tmp_path: Path) -> None:
    """Counts and timings over their ceilings never fail here; the summary row names each one."""
    summary = tmp_path / "summary.md"
    harness = PageBudgetHarness(include=api_host_filter(API), environ={"GITHUB_STEP_SUMMARY": str(summary)})
    budget = PageBudget(max_ready_ms=1, max_lcp_ms=1, max_requests=0, max_depth=0)
    breaches = harness.check(_home_report(), budget)
    assert len(breaches) == 4
    text = summary.read_text(encoding="utf-8")
    assert f"### {DEFAULT_SUMMARY_TITLE}" in text
    assert "ready 900 > 1, LCP 1200 > 1, requests 2 > 0, depth 2 > 0 |" in text


def test_check_writes_the_result_line_for_every_run(tmp_path: Path) -> None:
    """Each checked run leaves its line for the workflow gate."""
    target = tmp_path / "results.jsonl"
    harness = PageBudgetHarness(include=api_host_filter(API), environ={"PERF_RESULTS_PATH": str(target)})
    harness.check(_home_report(run=1))
    harness.check(_home_report(run=2))
    lines = [json.loads(text) for text in target.read_text(encoding="utf-8").splitlines()]
    assert [(line["page"], line["run"]) for line in lines] == [("home", 1), ("home", 2)]


def test_check_falls_back_on_the_loaded_ceilings() -> None:
    """Without an explicit budget, the page's entry in `budgets` is compared."""
    harness = PageBudgetHarness(
        include=api_host_filter(API), environ={}, budgets={"home": PageBudget(max_ready_ms=500)}
    )
    (breach,) = harness.check(_home_report())
    assert "over its ceiling of 500 ms" in breach


def test_check_passes_a_page_with_no_ceiling() -> None:
    """A page missing from the ceilings is recorded and passes; the workflow gate owns failing."""
    harness = PageBudgetHarness(include=api_host_filter(API), environ={})
    assert harness.check(_home_report()) == []


def test_check_fails_a_page_that_made_no_api_call() -> None:
    """No recorded call means the filter matched nothing, which is a broken measurement."""
    empty = summarize("home", [], navigation_start_ms=0, usable_ms=10, browser="CfT", network="slow4g")
    harness = PageBudgetHarness(include=api_host_filter(API), environ={})
    with pytest.raises(PageMeasurementError, match="made no API call"):
        harness.check(empty, PageBudget(max_requests=10, max_depth=10))


class _FakeLocator:
    """A stand-in for the Playwright locator `measure_navigation` waits on."""

    @property
    def first(self) -> _FakeLocator:
        """The first match.

        Returns:
            This locator.
        """
        return self

    def wait_for(self, *, state: str, timeout: float) -> None:
        """Return at once, as if the marker were already visible.

        Args:
            state: The awaited state.
            timeout: The timeout in milliseconds.
        """


@dataclass
class _FakeCdpSession:
    """A stand-in for a DevTools protocol session that records what was sent.

    Attributes:
        sent: Every method sent, with its parameters.
    """

    sent: list[tuple[str, object]] = field(default_factory=list)

    def send(self, method: str, params: object = None) -> None:
        """Record one protocol call.

        Args:
            method: The protocol method.
            params: Its parameters.
        """
        self.sent.append((method, params))


@dataclass
class _FakePage:
    """A stand-in for a Playwright page that makes one API call and reports a fixed LCP.

    Attributes:
        lcp: What the LCP probe evaluates to.
        benchmark: What the CPU benchmark script evaluates to.
        handlers: The event handlers registered on the page.
        scripts: Every script evaluated on the page.
    """

    lcp: object
    benchmark: object = 50.0
    handlers: dict[str, object] = field(default_factory=dict)
    scripts: list[str] = field(default_factory=list)

    def on(self, event: str, handler: object) -> None:
        """Register an event handler.

        Args:
            event: The event name.
            handler: The handler.
        """
        self.handlers[event] = handler

    def goto(self, path: str, *, wait_until: str) -> None:
        """Fire one finished API request, as a navigation would.

        Args:
            path: The route.
            wait_until: The load state awaited.
        """
        handler = self.handlers["requestfinished"]
        assert callable(handler)
        now_ms = time.time() * 1000
        handler(_Request(f"{API}/home", timing={"startTime": now_ms + 1, "responseEnd": 5}, answer=_Response(200)))

    def get_by_text(self, text: str, *, exact: bool) -> _FakeLocator:
        """The locator for the usable-content marker.

        Args:
            text: The marker text.
            exact: Whether the match is exact.

        Returns:
            A locator that is visible at once.
        """
        return _FakeLocator()

    def wait_for_timeout(self, timeout: float) -> None:
        """Wait without blocking the test.

        Args:
            timeout: The wait in milliseconds.
        """

    def evaluate(self, script: str) -> object:
        """Record the script and answer with the canned benchmark or LCP.

        Args:
            script: The script.

        Returns:
            The canned benchmark for the CPU benchmark script, the canned LCP otherwise.
        """
        self.scripts.append(script)
        return self.benchmark if script == CPU_BENCHMARK_SCRIPT else self.lcp

    def close(self) -> None:
        """Close the page."""


@dataclass
class _FakeContext:
    """A stand-in for a Playwright browser context that hands out one fake page.

    Attributes:
        page: The page `new_page` returns.
        session: The protocol session `new_cdp_session` returns.
        browser: The browser, absent here.
    """

    page: _FakePage
    session: _FakeCdpSession = field(default_factory=_FakeCdpSession)
    browser: None = None

    def new_page(self) -> _FakePage:
        """The page.

        Returns:
            The fake page.
        """
        return self.page

    def new_cdp_session(self, page: _FakePage) -> _FakeCdpSession:
        """The protocol session.

        Args:
            page: The page the session attaches to.

        Returns:
            The fake session.
        """
        return self.session


def test_record_measures_each_run_under_slow4g_and_writes_a_line_per_run(tmp_path: Path) -> None:
    """`record` throttles network and CPU, reads LCP from a buffered observer and writes one line per run."""
    target = tmp_path / "results.jsonl"
    context = _FakeContext(_FakePage(lcp=1530.25))
    harness = PageBudgetHarness(include=api_host_filter(API), environ={"PERF_RESULTS_PATH": str(target)})
    reports = harness.record(context, "/w/acme", "Shipped", name="home", runs=2)  # type: ignore[arg-type]
    assert [(report.run, report.lcp_ms, report.network) for report in reports] == [
        (1, 1530.2, "slow4g"),
        (2, 1530.2, "slow4g"),
    ]
    (probe,) = {script for script in context.page.scripts if script != CPU_BENCHMARK_SCRIPT}
    assert "largest-contentful-paint" in probe
    assert "buffered: true" in probe
    sent = dict(context.session.sent)
    assert sent["Network.emulateNetworkConditions"] == dict(NETWORK_CONDITIONS["slow4g"])
    assert sent["Emulation.setCPUThrottlingRate"] == {"rate": 4.0}
    lines = [json.loads(text) for text in target.read_text(encoding="utf-8").splitlines()]
    assert [(line["run"], line["lcp_ms"], line["request_count"]) for line in lines] == [(1, 1530.2, 1), (2, 1530.2, 1)]


def test_record_without_a_target_keeps_the_fixed_rate_and_reports_the_benchmark(tmp_path: Path) -> None:
    """Without a calibration target the fixed 4x applies, and each line still carries the benchmark."""
    target = tmp_path / "results.jsonl"
    context = _FakeContext(_FakePage(lcp=1000.0, benchmark=62.0))
    harness = PageBudgetHarness(include=api_host_filter(API), environ={"PERF_RESULTS_PATH": str(target)})
    (report,) = harness.record(context, "/w/acme", "Shipped", name="home", runs=1)  # type: ignore[arg-type]
    assert (report.cpu_benchmark_ms, report.cpu_rate) == (62.0, CPU_SLOWDOWN["slow4g"])
    (line,) = [json.loads(text) for text in target.read_text(encoding="utf-8").splitlines()]
    assert (line["cpu_benchmark_ms"], line["cpu_rate"]) == (62.0, 4.0)


@pytest.mark.parametrize(("benchmark", "rate"), [(25.0, 8.0), (50.0, 4.0), (100.0, 2.0)])
def test_record_calibrates_the_cpu_rate_so_every_runner_emulates_one_device(benchmark: float, rate: float) -> None:
    """A faster runner is throttled harder, so the throttled benchmark lands on the target."""
    context = _FakeContext(_FakePage(lcp=1000.0, benchmark=benchmark))
    harness = PageBudgetHarness(include=api_host_filter(API), runs=1, environ={}, cpu_benchmark_target_ms=200.0)
    (report,) = harness.record(context, "/w/acme", "Shipped", name="home")  # type: ignore[arg-type]
    assert (report.cpu_benchmark_ms, report.cpu_rate) == (benchmark, rate)
    assert dict(context.session.sent)["Emulation.setCPUThrottlingRate"] == {"rate": rate}
    assert context.page.scripts.count(CPU_BENCHMARK_SCRIPT) == 5


def test_record_falls_back_to_the_fixed_rate_when_the_benchmark_is_unusable() -> None:
    """A benchmark the browser could not time leaves the profile's fixed rate in force."""
    context = _FakeContext(_FakePage(lcp=1000.0, benchmark=None))
    harness = PageBudgetHarness(include=api_host_filter(API), runs=1, environ={}, cpu_benchmark_target_ms=200.0)
    (report,) = harness.record(context, "/w/acme", "Shipped", name="home")  # type: ignore[arg-type]
    assert (report.cpu_benchmark_ms, report.cpu_rate) == (None, 4.0)


def test_cpu_throttle_rate_clamps_and_rounds_the_calibrated_rate() -> None:
    """The rate never speeds a CPU up, never exceeds the cap, and `none` throttles nothing."""
    assert cpu_throttle_rate("slow4g") == 4.0
    assert cpu_throttle_rate("slow4g", 40.0) == 4.0
    assert cpu_throttle_rate("slow4g", 30.0, 100.0) == 3.33
    assert cpu_throttle_rate("slow4g", 400.0, 100.0) == MIN_CPU_RATE
    assert cpu_throttle_rate("slow4g", 1.0, 100.0) == MAX_CPU_RATE
    assert cpu_throttle_rate("slow4g", 0.0, 100.0) == 4.0
    assert cpu_throttle_rate("none", 30.0, 100.0) is None


def test_measure_cpu_benchmark_keeps_the_median_of_its_repeats() -> None:
    """The median damps a single slow repeat, and zero repeats is refused."""

    @dataclass
    class _Varying(_FakePage):
        """A page whose benchmark readings come from a list.

        Attributes:
            readings: The readings to answer with, in order.
        """

        readings: list[float] = field(default_factory=list)

        def evaluate(self, script: str) -> object:
            """Answer with the next reading.

            Args:
                script: The script.

            Returns:
                The next reading.
            """
            return self.readings.pop(0)

    context = _FakeContext(_Varying(lcp=None, readings=[40.0, 90.0, 41.0, 39.0, 42.5]))
    assert measure_cpu_benchmark(context) == 41.0  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at least 1"):
        measure_cpu_benchmark(context, repeats=0)  # type: ignore[arg-type]


def test_record_reports_no_lcp_when_the_browser_has_none() -> None:
    """A browser without LCP support leaves `lcp_ms` null, and `none` applies no throttling."""
    context = _FakeContext(_FakePage(lcp=None))
    harness = PageBudgetHarness(include=api_host_filter(API), network="none", runs=1, environ={})
    (report,) = harness.record(context, "/w/acme", "Shipped", name="home")  # type: ignore[arg-type]
    assert report.lcp_ms is None
    assert context.session.sent == []


def test_record_refuses_zero_runs() -> None:
    """Zero runs would leave the gate nothing to judge."""
    harness = PageBudgetHarness(include=api_host_filter(API), environ={})
    with pytest.raises(ValueError, match="at least 1"):
        harness.record(_FakeContext(_FakePage(lcp=None)), "/", "x", name="home", runs=0)  # type: ignore[arg-type]


def test_page_budget_fixture_takes_the_file_and_product_overrides(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plugin's fixture resolves from `page-budget.json`, the environment and a product's overrides."""
    pytester.makeconftest(
        """
        import types

        import pytest

        from webbpulse.e2e.page_budget import PathTemplater

        pytest_plugins = ["webbpulse.e2e.page_budget"]


        @pytest.fixture(scope="session")
        def e2e_env():
            return types.SimpleNamespace(
                api_base_url="https://api.example.test", web_base_url="https://app.example.test", is_local=False
            )


        @pytest.fixture(scope="session")
        def page_budget_templater():
            return PathTemplater().with_patterns(r"[A-Z]+-\\d+")


        @pytest.fixture(scope="session")
        def page_budget_summary_title():
            return "Shop page-load budget"
        """
    )
    pytester.makepyfile(
        """
        def test_fixture(page_budget):
            assert page_budget.summary_title == "Shop page-load budget"
            assert page_budget.network == "slow4g"
            assert page_budget.runs == 3
            assert page_budget.templater("/issues/AB-1") == "/issues/{id}"
            assert page_budget.include("GET", "https://api.example.test/x")
            assert not page_budget.include("GET", "https://web.example.test/x")
            assert page_budget.budgets["home"].max_lcp_ms == 2500
            assert page_budget.budgets["home"].max_depth == 7
            assert page_budget.cpu_benchmark_target_ms == 180.0
        """
    )
    pytester.makefile(
        ".json",
        **{
            "page-budget": (
                '{"runs": 3, "cpu_benchmark_target_ms": 180, '
                '"pages": {"home": {"max_lcp_ms": 2500, "max_requests": 32, "max_depth": 7}}}'
            )
        },
    )
    monkeypatch.delenv("E2E_PERF_NETWORK", raising=False)
    monkeypatch.delenv("PERF_RUNS", raising=False)
    result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-p", "no:xdist")
    result.assert_outcomes(passed=1)
    monkeypatch.setenv("PERF_RUNS", "3")
    pytester.makefile(
        ".json",
        **{
            "page-budget": (
                '{"runs": 8, "cpu_benchmark_target_ms": 180, "pages": {"home": {"max_lcp_ms": 2500, "max_depth": 7}}}'
            )
        },
    )
    pytester.runpytest_inprocess("-p", "no:cacheprovider", "-p", "no:xdist").assert_outcomes(passed=1)


def test_importing_the_module_does_not_import_playwright() -> None:
    """Playwright stays optional: only a measurement reaches for it."""
    probe = "import sys, webbpulse.e2e.page_budget; print('playwright' in sys.modules)"
    output = subprocess.run([sys.executable, "-c", probe], check=True, capture_output=True, text=True).stdout
    assert output.strip() == "False"
