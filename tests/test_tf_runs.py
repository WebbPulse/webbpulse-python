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
WS_NAME = "Standupless-staging"
PR_SHA = "4ebd8df0c1a2b3c4d5e6f708192a3b4c5d6e7f80"
PUSH_SHA = "281c22371e751384a0592b9337c6586aead63e06"

RUNS: list[dict[str, Any]] = [
    {
        "run_id": "run-3",
        "status": "planned_and_finished",
        "source": "vcs_pr",
        "created_at": "2026-12-17T07:30:00Z",
        "finished_at": "2026-12-17T07:32:00Z",
        "changes": {"add": 2, "change": 1, "destroy": 0},
        "vcs": {"branch": "tw/feature", "sha": PR_SHA, "pull_request": {"number": 123, "url": "u"}},
    },
    {
        "run_id": "run-2",
        "status": "applied",
        "source": "vcs_push",
        "created_at": "2026-12-17T06:59:22Z",
        "finished_at": "2026-12-17T07:18:59Z",
        "changes": {"add": 13, "change": 6, "destroy": 5},
        "vcs": {"branch": "staging", "sha": PUSH_SHA, "pull_request": {"number": 1184, "url": "u"}},
    },
    {
        "run_id": "run-1",
        "status": "errored",
        "source": "api",
        "created_at": "2026-12-16T01:00:00Z",
        "finished_at": None,
        "changes": None,
        "vcs": None,
    },
]


class FakePlane:
    """A control plane holding one workspace's runs and one run whose statuses are scripted."""

    def __init__(self, statuses: list[dict[str, Any]] | None = None) -> None:
        """Script the bodies `GET /runs/run-w` returns in order; the last one repeats."""
        self.statuses = list(statuses or [])
        self.run_reads = 0
        self.list_params: list[dict[str, str]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer one request."""
        path = request.url.path
        if path == "/api/v1/workspaces":
            item = {"workspace_id": WS_ID, "name": WS_NAME, "working_directory": ""}
            return httpx.Response(200, json={"items": [item]})
        if path == f"/api/v1/workspaces/{WS_ID}":
            return httpx.Response(200, json={"workspace_id": WS_ID, "name": WS_NAME, "working_directory": ""})
        if path == "/api/v1/runs" and request.method == "GET":
            self.list_params.append(dict(request.url.params))
            return httpx.Response(200, json={"items": RUNS, "next_cursor": None})
        if path == "/api/v1/runs/run-w":
            self.run_reads += 1
            body = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
            return httpx.Response(200, json={"run_id": "run-w", **body})
        return httpx.Response(404, json={"detail": {"message": "not found", "error_code": "NOT_FOUND"}})


class FakeClock:
    """A monotonic clock that only moves when the fake sleep is called."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0
        self.sleeps: list[float] = []

    def time(self) -> float:
        """The current fake time."""
        return self.now

    def sleep(self, seconds: float) -> None:
        """Move the clock forward instead of waiting."""
        self.sleeps.append(seconds)
        self.now += seconds


def _run(plane: FakePlane, argv: list[str], clock: FakeClock | None = None) -> tuple[int, str, str]:
    """Run the CLI against the fake plane and return the code, stdout and stderr."""

    def connect(args: argparse.Namespace, environ: Mapping[str, str], home: Path | None) -> tuple[str, ControlPlane]:
        return "terraform.example.test", ControlPlane(API, "wpk_unit", transport=httpx.MockTransport(plane.handler))

    timer = clock or FakeClock()
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, stdout=out, stderr=err, environ={}, connect=connect, sleep=timer.sleep, clock=timer.time)
    return code, out.getvalue(), err.getvalue()


def test_runs_finds_a_pull_requests_plan_by_workspace_name() -> None:
    """`runs <name> --pr N` resolves the workspace and prints only that pull request's run."""
    plane = FakePlane()
    code, out, err = _run(plane, ["runs", WS_NAME, "--pr", "123"])
    assert code == 0, err
    assert out.splitlines() == [
        "run-3\tplanned_and_finished\tPR #123\t4ebd8df\t2026-12-17T07:30:00Z\t+2 ~1 -0",
    ]
    assert plane.list_params == [{"workspace_id": WS_ID}]


def test_runs_lists_newest_first_with_every_source() -> None:
    """With no filter every run prints, a run with no commit block showing its source and no commit."""
    code, out, _ = _run(FakePlane(), ["runs", WS_ID])
    assert code == 0
    assert [line.split("\t")[:4] for line in out.splitlines()] == [
        ["run-3", "planned_and_finished", "PR #123", "4ebd8df"],
        ["run-2", "applied", "PR #1184", "281c223"],
        ["run-1", "errored", "api", "-"],
    ]
    assert out.splitlines()[2].endswith("\t-")


def test_runs_filters_by_commit_prefix_and_status() -> None:
    """`--sha` matches a commit prefix in any case, and `--status` takes repeats and commas."""
    _, out, _ = _run(FakePlane(), ["runs", WS_NAME, "--sha", "281C22"])
    assert [line.split("\t")[0] for line in out.splitlines()] == ["run-2"]
    _, out, _ = _run(FakePlane(), ["runs", WS_NAME, "--status", "applied,errored"])
    assert [line.split("\t")[0] for line in out.splitlines()] == ["run-2", "run-1"]
    _, out, _ = _run(FakePlane(), ["runs", WS_NAME, "--status", "errored", "--status", "planned_and_finished"])
    assert [line.split("\t")[0] for line in out.splitlines()] == ["run-3", "run-1"]


def test_runs_limit_and_json() -> None:
    """`--limit` keeps the newest N, and `--json` prints the summaries as a list."""
    code, out, _ = _run(FakePlane(), ["runs", WS_NAME, "--limit", "1", "--json"])
    assert code == 0
    assert json.loads(out) == [
        {
            "run_id": "run-3",
            "status": "planned_and_finished",
            "source": "vcs_pr",
            "pr_number": 123,
            "branch": "tw/feature",
            "sha": PR_SHA,
            "created_at": "2026-12-17T07:30:00Z",
            "finished_at": "2026-12-17T07:32:00Z",
            "changes": {"add": 2, "change": 1, "destroy": 0},
        }
    ]


def test_runs_with_no_match_prints_nothing_and_exits_zero() -> None:
    """A filter that matches nothing is not an error."""
    code, out, _ = _run(FakePlane(), ["runs", WS_NAME, "--pr", "9"])
    assert (code, out) == (0, "")


def test_runs_for_an_unknown_workspace_exits_one() -> None:
    """A workspace name the plane does not know fails with its error."""
    code, _, err = _run(FakePlane(), ["runs", "nope"])
    assert code == 1
    assert "no workspace named 'nope'" in err


@pytest.mark.parametrize("argv", [["--pr", "0"], ["--limit", "0"], ["--pr", "x"]])
def test_runs_refuses_bad_numbers(argv: list[str]) -> None:
    """A pull request number or limit below 1 is a usage error."""
    code, _, err = _run(FakePlane(), ["runs", WS_NAME, *argv])
    assert code == 1
    assert "at least 1" in err


def _status(status: str, changes: Mapping[str, int] | None = None, **extra: Any) -> dict[str, Any]:
    """A run body in `status` with optional change counts."""
    return {"status": status, "changes": dict(changes) if changes is not None else None, **extra}


NO_CHANGES = {"add": 0, "change": 0, "destroy": 0}
CHANGES = {"add": 1, "change": 2, "destroy": 3}


@pytest.mark.parametrize(
    ("until", "bodies", "code", "line"),
    [
        (
            "applied",
            [_status("pending"), _status("planning"), _status("applying", CHANGES), _status("applied", CHANGES)],
            0,
            "run-w applied: 1 added, 2 changed, 3 destroyed",
        ),
        ("applied", [_status("planning"), _status("errored", error="boom")], 1, "run-w errored: boom"),
        ("applied", [_status("planning"), _status("cancelled")], 1, "run-w cancelled"),
        ("applied", [_status("awaiting_confirmation", CHANGES), _status("discarded", CHANGES)], 1, "run-w discarded"),
        (
            "applied",
            [_status("planning"), _status("planned_and_finished", CHANGES)],
            2,
            "run-w planned_and_finished: 1 to add, 2 to change, 3 to destroy",
        ),
        (
            "applied",
            [_status("planning"), _status("planned_and_finished", NO_CHANGES)],
            0,
            "run-w planned_and_finished: 0 to add, 0 to change, 0 to destroy",
        ),
        (
            "planned",
            [_status("pending"), _status("awaiting_confirmation", CHANGES)],
            2,
            "run-w awaiting_confirmation: 1 to add, 2 to change, 3 to destroy",
        ),
        (
            "planned",
            [_status("planning"), _status("planned", NO_CHANGES)],
            0,
            "run-w planned: 0 to add, 0 to change, 0 to destroy",
        ),
        ("planned", [_status("planning"), _status("errored")], 1, "run-w errored"),
        (
            "finished",
            [_status("planning"), _status("planned_and_finished", CHANGES)],
            0,
            "run-w planned_and_finished: 1 to add, 2 to change, 3 to destroy",
        ),
        (
            "finished",
            [_status("applying"), _status("applied", CHANGES, apply_changes=NO_CHANGES)],
            0,
            "run-w applied: 0 added, 0 changed, 0 destroyed",
        ),
    ],
)
def test_wait_exit_codes(until: str, bodies: list[dict[str, Any]], code: int, line: str) -> None:
    """`wait` polls quietly and maps each outcome to its exit code and one line on stdout."""
    plane = FakePlane(bodies)
    got, out, err = _run(plane, ["wait", "run-w", "--until", until])
    assert (got, out.splitlines()) == (code, [line])
    assert err == ""
    assert plane.run_reads == len(bodies)


def test_wait_times_out_with_exit_three() -> None:
    """A run that never reaches the target ends the wait with exit 3 once the timeout runs out."""
    clock = FakeClock()
    plane = FakePlane([_status("awaiting_confirmation", CHANGES)])
    code, out, _ = _run(plane, ["wait", "run-w", "--until", "applied", "--timeout", "25", "--interval", "10"], clock)
    assert code == 3
    assert out.strip() == "run-w still awaiting_confirmation after 25s, waiting for applied"
    assert clock.sleeps == [10.0, 10.0, 5.0]
    assert plane.run_reads == 4


def test_wait_defaults_to_finished() -> None:
    """With no `--until`, `wait` waits for the run to end."""
    code, out, _ = _run(
        FakePlane([_status("planned", CHANGES), _status("planned_and_finished", CHANGES)]), ["wait", "run-w"]
    )
    assert code == 0
    assert out.startswith("run-w planned_and_finished")


@pytest.mark.parametrize("argv", [["--until", "done"], ["--timeout", "0"], ["--interval", "-1"], ["--timeout", "inf"]])
def test_wait_refuses_bad_options(argv: list[str]) -> None:
    """An unknown target or a non-positive duration is a usage error."""
    code, _, _ = _run(FakePlane([_status("pending")]), ["wait", "run-w", *argv])
    assert code == 1


def test_wait_for_an_unknown_run_exits_one() -> None:
    """A run the plane does not have fails with its error."""
    code, _, err = _run(FakePlane([_status("pending")]), ["wait", "run-nope"])
    assert code == 1
    assert "404" in err
