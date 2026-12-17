"""Tests for `webbpulse.e2e.page_budget`: the metric math, the budget gate and the trend data."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import pytest

from webbpulse.e2e.page_budget import (
    DEFAULT_SUMMARY_TITLE,
    TREND_HEADER,
    ApiCall,
    PageBudget,
    PageBudgetExceededError,
    PageBudgetFileError,
    PageBudgetHarness,
    PageLoadReport,
    PathTemplater,
    RequestRecorder,
    api_host_filter,
    append_result,
    budget_breaches,
    critical_path,
    duplicates,
    fan_outs,
    find_budget_file,
    load_page_budgets,
    network_profile,
    summarize,
    trend_row,
    write_result,
    write_step_summary,
)

pytest_plugins = ["pytester"]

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


def _home_report() -> PageLoadReport:
    """A two-call home report whose calls chain, for the budget tests.

    Returns:
        The report: two requests, a waterfall two deep.
    """
    calls = [_call("/home", 1000, 1500), _call("/projects", 1520, 1700)]
    return summarize("home", calls, navigation_start_ms=900, usable_ms=1800, browser="CfT", network="none")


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


def test_summarize_reports_structure_then_timings() -> None:
    """The report carries count and depth plus the timings relative to navigation."""
    calls = [_call("/home", 1000, 1500, wait=400), _call("/projects", 1520, 1700, wait=100)]
    report = summarize(
        "home", calls, navigation_start_ms=900, usable_ms=1800, browser="Chrome for Testing 1", network="none"
    )
    assert (report.request_count, report.waterfall_depth) == (2, 2)
    assert report.time_to_usable_ms == pytest.approx(900)
    assert report.last_api_response_ms == pytest.approx(800)
    assert report.server_wait_ms == pytest.approx(500)
    assert report.critical_wait_ms == pytest.approx(500)
    assert report.critical_path == ["GET /api/workspaces/{id}/home", "GET /api/workspaces/{id}/projects"]


def test_budget_breaches_is_empty_at_the_ceiling() -> None:
    """A page exactly at its ceilings is within budget."""
    assert budget_breaches(_home_report(), PageBudget(max_requests=2, max_depth=2)) == []


def test_budget_breaches_names_each_exceeded_ceiling_and_the_chain() -> None:
    """Exceeding both ceilings reports both, with the critical path spelled out."""
    breaches = budget_breaches(_home_report(), PageBudget(max_requests=1, max_depth=1))
    assert len(breaches) == 2
    assert "2 API requests, over its budget of 1" in breaches[0]
    assert "2 deep, over its budget of 1" in breaches[1]
    assert breaches[1].endswith("/home > GET /api/workspaces/{id}/projects")


def test_trend_row_carries_structure_and_timings() -> None:
    """The summary row leads with the page, count and depth and carries the timings."""
    row = trend_row(_home_report())
    assert row.startswith("| home | 2 | 2 | 0 | 900 | 800 |")
    assert row.endswith("| none | CfT |")


def test_write_step_summary_is_a_no_op_without_a_job_summary() -> None:
    """Outside GitHub Actions nothing is written."""
    assert write_step_summary(_home_report(), environ={}) is None


def test_write_step_summary_writes_one_table_for_every_page(tmp_path: Path) -> None:
    """The heading and header go in once, before the first row, and every page adds a row."""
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
    """Every line carries `page`, `request_count` and `waterfall_depth` under those exact names and types."""
    target = tmp_path / "results.jsonl"
    written = write_result(_home_report(), extra={"teams": 5}, environ={"PERF_RESULTS_PATH": str(target)})
    assert written == target
    (line,) = [json.loads(text) for text in target.read_text(encoding="utf-8").splitlines()]
    assert line["page"] == "home"
    assert line["request_count"] == 2
    assert line["waterfall_depth"] == 2
    assert type(line["request_count"]) is int
    assert type(line["waterfall_depth"]) is int
    assert line["teams"] == 5


def test_write_result_is_a_no_op_without_a_results_path(tmp_path: Path) -> None:
    """Without `PERF_RESULTS_PATH` nothing is written."""
    assert write_result(_home_report(), environ={}) is None
    assert write_result(_home_report(), environ={"PERF_RESULTS_PATH": " "}) is None
    assert list(tmp_path.iterdir()) == []


def test_load_page_budgets_reads_the_shared_ceilings_file(tmp_path: Path) -> None:
    """The `page-budget.json` shape the workflow gate reads loads into per-page budgets."""
    path = tmp_path / "page-budget.json"
    path.write_text(json.dumps({"pages": {"home": {"max_requests": 32, "max_depth": 7}}}), encoding="utf-8")
    assert load_page_budgets(path) == {"home": PageBudget(max_requests=32, max_depth=7)}


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"pages": []},
        {"pages": {"home": 3}},
        {"pages": {"home": {"max_requests": 3}}},
        {"pages": {"home": {"max_requests": "3", "max_depth": 2}}},
        {"pages": {"home": {"max_requests": -1, "max_depth": 2}}},
        {"pages": {"home": {"max_requests": True, "max_depth": 2}}},
    ],
)
def test_load_page_budgets_refuses_a_malformed_file(tmp_path: Path, document: object) -> None:
    """A file that breaks the shape fails loudly rather than gating on nothing."""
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


def test_network_profile_defaults_to_none_and_accepts_fast4g() -> None:
    """An unset or empty variable means no throttling; `fast4g` is read in any case."""
    assert network_profile({}) == "none"
    assert network_profile({"E2E_PERF_NETWORK": " "}) == "none"
    assert network_profile({"E2E_PERF_NETWORK": "FAST4G"}) == "fast4g"
    assert network_profile({"PERF_NETWORK": "fast4g"}, name="PERF_NETWORK") == "fast4g"


def test_network_profile_refuses_an_unknown_profile() -> None:
    """A typo in the profile fails loudly instead of measuring unthrottled."""
    with pytest.raises(ValueError, match="use none or fast4g"):
        network_profile({"E2E_PERF_NETWORK": "3g"})


def test_api_host_filter_keeps_api_calls_and_drops_preflights_and_other_hosts() -> None:
    """Only non-preflight requests to the API host are API calls."""
    include = api_host_filter("https://api.example.test/")
    assert include("GET", f"{API}/home")
    assert not include("OPTIONS", f"{API}/home")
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


def test_check_records_the_trend_row_before_failing_a_breach(tmp_path: Path) -> None:
    """A page over budget fails, and its numbers are already in the job summary."""
    summary = tmp_path / "summary.md"
    harness = PageBudgetHarness(include=api_host_filter(API), environ={"GITHUB_STEP_SUMMARY": str(summary)})
    with pytest.raises(PageBudgetExceededError, match="over its budget of 1"):
        harness.check(_home_report(), PageBudget(max_requests=1, max_depth=5))
    assert trend_row(_home_report()) in summary.read_text(encoding="utf-8")
    assert f"### {DEFAULT_SUMMARY_TITLE}" in summary.read_text(encoding="utf-8")


def test_check_writes_the_result_line_before_failing_a_breach(tmp_path: Path) -> None:
    """A breaching page still leaves its line for the workflow gate."""
    target = tmp_path / "results.jsonl"
    harness = PageBudgetHarness(include=api_host_filter(API), environ={"PERF_RESULTS_PATH": str(target)})
    with pytest.raises(PageBudgetExceededError):
        harness.check(_home_report(), PageBudget(max_requests=1, max_depth=1))
    assert json.loads(target.read_text(encoding="utf-8"))["page"] == "home"


def test_check_falls_back_on_the_loaded_ceilings() -> None:
    """Without an explicit budget, the page's entry in `budgets` gates it."""
    harness = PageBudgetHarness(
        include=api_host_filter(API), environ={}, budgets={"home": PageBudget(max_requests=1, max_depth=5)}
    )
    with pytest.raises(PageBudgetExceededError, match="over its budget of 1"):
        harness.check(_home_report())


def test_check_fails_a_gated_page_with_no_ceiling() -> None:
    """A gated page missing from the ceilings fails instead of passing unchecked."""
    harness = PageBudgetHarness(include=api_host_filter(API), environ={})
    with pytest.raises(PageBudgetExceededError, match="has no ceiling"):
        harness.check(_home_report())


def test_check_passes_within_budget() -> None:
    """A page within its ceilings passes."""
    harness = PageBudgetHarness(include=api_host_filter(API), environ={})
    harness.check(_home_report(), PageBudget(max_requests=2, max_depth=2))


def test_check_reports_without_gating_when_the_gate_is_off() -> None:
    """With the gate off, a page over budget is recorded and passes."""
    harness = PageBudgetHarness(include=api_host_filter(API), gate=False, environ={})
    harness.check(_home_report(), PageBudget(max_requests=0, max_depth=0))


def test_check_fails_a_page_that_made_no_api_call_even_ungated() -> None:
    """No recorded call means the filter matched nothing, which is a broken measurement."""
    empty = summarize("home", [], navigation_start_ms=0, usable_ms=10, browser="CfT", network="none")
    harness = PageBudgetHarness(include=api_host_filter(API), gate=False, environ={})
    with pytest.raises(PageBudgetExceededError, match="made no API call"):
        harness.check(empty, PageBudget(max_requests=10, max_depth=10))


def test_page_budget_fixture_gates_deployed_stages_and_takes_product_overrides(pytester: pytest.Pytester) -> None:
    """The plugin's fixture resolves from the run's environment and a product's overrides."""
    pytester.makeconftest(
        """
        import types

        import pytest

        from webbpulse.e2e.page_budget import PathTemplater

        pytest_plugins = ["webbpulse.e2e.page_budget"]


        @pytest.fixture(scope="session", params=[False, True], ids=["deployed", "local"])
        def e2e_env(request):
            return types.SimpleNamespace(api_base_url="https://api.example.test", is_local=request.param)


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
        def test_fixture(page_budget, e2e_env):
            assert page_budget.gate is not e2e_env.is_local
            assert page_budget.summary_title == "Shop page-load budget"
            assert page_budget.network == "none"
            assert page_budget.templater("/issues/AB-1") == "/issues/{id}"
            assert page_budget.include("GET", "https://api.example.test/x")
            assert not page_budget.include("GET", "https://web.example.test/x")
            assert page_budget.budgets["home"].max_depth == 7
        """
    )
    pytester.makefile(".json", **{"page-budget": '{"pages": {"home": {"max_requests": 32, "max_depth": 7}}}'})
    result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-p", "no:xdist")
    result.assert_outcomes(passed=2)


def test_importing_the_module_does_not_import_playwright() -> None:
    """Playwright stays optional: only a measurement reaches for it."""
    probe = "import sys, webbpulse.e2e.page_budget; print('playwright' in sys.modules)"
    output = subprocess.run([sys.executable, "-c", probe], check=True, capture_output=True, text=True).stdout
    assert output.strip() == "False"
