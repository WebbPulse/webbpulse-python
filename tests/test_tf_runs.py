"""`wp-tf runs` and `wp-tf wait` against a fake control plane."""

from __future__ import annotations

import argparse
import io
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

from webbpulse.tf import cli
from webbpulse.tf.client import ControlPlane

API = "https://api.example.test"
WS_ID = "ws-01M3G00GJ5VPVR3QDJV8HNBQX1"
TOKEN = "wpk_unit_test_token"
RUN_ID = "run-01M9J0XGK758TR5Q9VTMVKKT8H"
NO_CHANGES = {"add": 0, "change": 0, "destroy": 0}
ONE_ADD = {"add": 1, "change": 0, "destroy": 0}

PR_RUN: dict[str, Any] = {
    "run_id": "run-pr123",
    "status": "planned_and_finished",
    "source": "vcs_pr",
    "created_at": "2026-12-10T10:00:00Z",
    "changes": {"add": 2, "change": 1, "destroy": 0},
    "vcs": {"sha": "aaaa111merge", "head_sha": "bbbb222head", "pr_number": 123, "ref": "refs/pull/123/merge"},
}
PUSH_RUN: dict[str, Any] = {
    "run_id": "run-push",
    "status": "applied",
    "source": "vcs_push",
    "created_at": "2026-12-10T11:00:00Z",
    "changes": ONE_ADD,
    "vcs": {"sha": "cccc333push", "branch": "staging", "ref": "refs/heads/staging", "pull_request": {"number": 123}},
}
OTHER_PR_RUN: dict[str, Any] = {
    "run_id": "run-pr456",
    "status": "errored",
    "source": "vcs_pr",
    "created_at": "2026-12-10T12:00:00Z",
    "vcs": {"sha": "dddd444merge", "head_sha": "eeee555head", "pr_number": 456, "ref": "refs/pull/456/merge"},
}
API_RUN: dict[str, Any] = {
    "run_id": "run-api",
    "status": "pending",
    "source": "api",
    "created_at": "2026-12-10T13:00:00Z",
}


class FakePlane:
    """A control plane holding one workspace's runs and one run whose statuses are scripted."""

    def __init__(self, runs: list[dict[str, Any]] | None = None, statuses: list[dict[str, Any]] | None = None) -> None:
        """Keep the workspace's runs, newest first, and the bodies `GET /runs/{id}` answers in order."""
        self.runs = runs or []
        self.statuses = statuses or []
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer one request."""
        self.requests.append(request)
        path = request.url.path
        if path == "/api/v1/workspaces":
            return httpx.Response(200, json={"items": [{"workspace_id": WS_ID, "name": "demo-staging"}]})
        if path == f"/api/v1/workspaces/{WS_ID}":
            return httpx.Response(200, json={"workspace_id": WS_ID, "name": "demo-staging"})
        if path == "/api/v1/runs" and request.url.params.get("workspace_id") == WS_ID:
            return httpx.Response(200, json={"items": self.runs, "next_cursor": None})
        if path == f"/api/v1/runs/{RUN_ID}":
            body = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
            return httpx.Response(200, json={"run_id": RUN_ID, **body})
        return httpx.Response(404, json={"detail": {"message": "not found", "error_code": "NOT_FOUND"}})


class Clock:
    """A monotonic clock that advances only when the CLI sleeps."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0
        self.sleeps: list[float] = []

    def sleep(self, seconds: float) -> None:
        """Advance the clock by `seconds`."""
        self.sleeps.append(seconds)
        self.now += seconds

    def __call__(self) -> float:
        """The current time."""
        return self.now


def _run(plane: FakePlane, argv: list[str], clock: Clock | None = None) -> tuple[int, str, str]:
    """Run the CLI against the fake plane and return the code, stdout and stderr."""
    ticking = clock or Clock()

    def connect(args: argparse.Namespace, environ: Mapping[str, str], home: Path | None) -> tuple[str, ControlPlane]:
        return "terraform.example.test", ControlPlane(API, TOKEN, transport=httpx.MockTransport(plane.handler))

    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, stdout=out, stderr=err, environ={}, connect=connect, sleep=ticking.sleep, clock=ticking)
    return code, out.getvalue(), err.getvalue()


def _all_runs() -> FakePlane:
    """A workspace holding every sample run, newest first."""
    return FakePlane([API_RUN, OTHER_PR_RUN, PUSH_RUN, PR_RUN])


def test_runs_lists_each_run_on_one_line() -> None:
    """`runs` prints id, status, source, short commit, created time and change counts, newest first."""
    code, out, _ = _run(_all_runs(), ["runs", "demo-staging"])
    assert code == 0
    assert out.splitlines() == [
        "run-api\tpending\tapi\t-\t2026-12-10T13:00:00Z\t-",
        "run-pr456\terrored\tpr#456\teeee555\t2026-12-10T12:00:00Z\t-",
        "run-push\tapplied\tstaging (pr#123)\tcccc333\t2026-12-10T11:00:00Z\t+1 ~0 -0",
        "run-pr123\tplanned_and_finished\tpr#123\tbbbb222\t2026-12-10T10:00:00Z\t+2 ~1 -0",
    ]


def test_runs_accepts_a_workspace_id_and_asks_for_that_workspace() -> None:
    """A `ws-` id is used directly and the run list is read for it."""
    plane = _all_runs()
    code, _, _ = _run(plane, ["runs", WS_ID])
    assert code == 0
    assert plane.requests[-1].url.params["workspace_id"] == WS_ID


def test_runs_pr_finds_the_speculative_plan_and_the_merge() -> None:
    """`--pr` keeps the pull request's own plan and the pushed run its commit merged into."""
    code, out, _ = _run(_all_runs(), ["runs", "demo-staging", "--pr", "123"])
    assert code == 0
    assert [line.split("\t")[0] for line in out.splitlines()] == ["run-push", "run-pr123"]


@pytest.mark.parametrize(
    ("sha", "expected"), [("BBBB222", ["run-pr123"]), ("aaaa", ["run-pr123"]), ("cccc", ["run-push"])]
)
def test_runs_sha_matches_a_prefix_of_the_head_or_merge_commit(sha: str, expected: list[str]) -> None:
    """`--sha` matches a case-insensitive prefix of the pull request head or the run's commit."""
    code, out, _ = _run(_all_runs(), ["runs", "demo-staging", "--sha", sha])
    assert code == 0
    assert [line.split("\t")[0] for line in out.splitlines()] == expected


def test_runs_status_and_limit_filter_before_limiting() -> None:
    """`--status` filters first, then `--limit` keeps the newest of what is left."""
    plane = FakePlane([{**PR_RUN, "run_id": f"run-{index}"} for index in range(5)])
    code, out, _ = _run(plane, ["runs", "demo-staging", "--status", "planned_and_finished", "--limit", "2"])
    assert code == 0
    assert [line.split("\t")[0] for line in out.splitlines()] == ["run-0", "run-1"]
    code, out, _ = _run(_all_runs(), ["runs", "demo-staging", "--status", "applied"])
    assert [line.split("\t")[0] for line in out.splitlines()] == ["run-push"]


def test_runs_json_prints_the_runs_as_an_array() -> None:
    """`--json` prints the filtered runs whole."""
    code, out, _ = _run(_all_runs(), ["runs", "demo-staging", "--pr", "456", "--json"])
    assert code == 0
    assert json.loads(out) == [OTHER_PR_RUN]


def test_runs_with_no_match_prints_nothing_and_exits_0() -> None:
    """A filter nothing matches is an empty list, not an error."""
    code, out, _ = _run(_all_runs(), ["runs", "demo-staging", "--pr", "999"])
    assert (code, out) == (0, "")


@pytest.mark.parametrize(
    "argv",
    [
        ["runs", "demo-staging", "--sha", "abc"],
        ["runs", "demo-staging", "--sha", "zzzz"],
        ["runs", "demo-staging", "--pr", "0"],
        ["runs", "demo-staging", "--limit", "x"],
        ["runs", "demo-staging", "--status", "done"],
        ["wait", RUN_ID, "--until", "merged"],
        ["wait", RUN_ID, "--timeout", "0"],
    ],
)
def test_bad_runs_and_wait_arguments_exit_1(argv: list[str]) -> None:
    """Arguments that cannot filter or wait are refused before any request."""
    plane = _all_runs()
    code, _, err = _run(plane, argv)
    assert code == 1
    assert err.startswith("wp-tf: ")
    assert plane.requests == []


def test_runs_on_an_unknown_workspace_exits_1() -> None:
    """A workspace name the plane does not have is an error."""
    code, _, err = _run(_all_runs(), ["runs", "missing"])
    assert code == 1
    assert "no workspace named 'missing'" in err


@pytest.mark.parametrize(
    ("until", "statuses", "code", "line"),
    [
        ("applied", ["planning", "awaiting_confirmation", "applying", "applied"], 0, "applied +1 ~0 -0"),
        ("applied", ["planning", "planned_and_finished"], 0, "planned_and_finished +0 ~0 -0"),
        ("applied", ["planning", "errored"], 1, "errored +1 ~0 -0 boom"),
        ("applied", ["applying", "cancelled"], 1, "cancelled +1 ~0 -0 boom"),
        ("applied", ["awaiting_confirmation", "discarded"], 1, "discarded +1 ~0 -0 boom"),
        ("planned", ["pending", "planning", "awaiting_confirmation"], 2, "awaiting_confirmation +1 ~0 -0"),
        ("planned", ["planning", "planned_and_finished"], 0, "planned_and_finished +0 ~0 -0"),
        ("planned", ["planning", "errored"], 1, "errored +1 ~0 -0 boom"),
        ("finished", ["planning", "planned_and_finished"], 2, "planned_and_finished +1 ~0 -0"),
        ("finished", ["planning", "planned_and_finished"], 0, "planned_and_finished +0 ~0 -0"),
        ("finished", ["applying", "applied"], 0, "applied +1 ~0 -0"),
    ],
)
def test_wait_exits_by_outcome(until: str, statuses: list[str], code: int, line: str) -> None:
    """`wait` polls quietly and prints one line: 0 done, 2 plan has changes, 1 failed."""
    changes = NO_CHANGES if line.split(" ")[1] == "+0" else ONE_ADD
    plane = FakePlane(statuses=[{"status": status, "changes": changes, "error": "boom"} for status in statuses])
    exit_code, out, err = _run(plane, ["wait", RUN_ID, "--until", until])
    assert exit_code == code
    assert out == f"{RUN_ID} {line}\n"
    assert err == ""


def test_wait_defaults_to_finished() -> None:
    """With no `--until`, a speculative plan with changes that has finished exits 2."""
    plane = FakePlane(statuses=[{"status": "planning"}, {"status": "planned_and_finished", "changes": ONE_ADD}])
    code, out, _ = _run(plane, ["wait", RUN_ID])
    assert code == 2
    assert out == f"{RUN_ID} planned_and_finished +1 ~0 -0\n"


def test_wait_does_not_stop_at_a_plan_awaiting_an_apply() -> None:
    """`--until applied` keeps waiting through `awaiting_confirmation` and times out with 3."""
    clock = Clock()
    plane = FakePlane(statuses=[{"status": "awaiting_confirmation", "changes": ONE_ADD}])
    code, out, _ = _run(plane, ["wait", RUN_ID, "--until", "applied", "--timeout", "12"], clock)
    assert code == 3
    assert out == f"{RUN_ID} awaiting_confirmation timed out after 12s waiting for applied\n"
    assert sum(clock.sleeps) == pytest.approx(12)
    assert max(clock.sleeps) <= cli.WAIT_POLL_SECONDS


def test_wait_on_a_finished_run_reads_it_once() -> None:
    """A run that already ended answers at once, without sleeping."""
    clock = Clock()
    plane = FakePlane(statuses=[{"status": "applied", "changes": ONE_ADD}])
    code, _, _ = _run(plane, ["wait", RUN_ID], clock)
    assert code == 0
    assert clock.sleeps == []
    assert len(plane.requests) == 1


def test_wait_on_an_unknown_run_exits_1() -> None:
    """A run the plane does not have is an error from the API."""
    plane = FakePlane(statuses=[{"status": "applied"}])
    code, _, err = _run(plane, ["wait", "run-missing"])
    assert code == 1
    assert "404" in err
