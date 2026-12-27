"""`wp-tf status` saying what a pending run is waiting on."""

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


def _run(runs: Mapping[str, dict[str, Any]]) -> tuple[int, str, str, list[str]]:
    """Run `wp-tf status run-p` against a plane holding `runs`; return code, stdout, stderr and reads."""
    reads: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        run_id = request.url.path.rsplit("/", 1)[-1]
        reads.append(run_id)
        if run_id in runs:
            return httpx.Response(200, json={"run_id": run_id, **runs[run_id]})
        return httpx.Response(404, json={"detail": {"message": "No such run.", "error_code": "NOT_FOUND"}})

    def connect(args: argparse.Namespace, environ: Mapping[str, str], home: Path | None) -> tuple[str, ControlPlane]:
        return "terraform.example.test", ControlPlane(API, "wpk_unit", transport=httpx.MockTransport(handler))

    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["status", "run-p"], stdout=out, stderr=err, environ={}, connect=connect)
    return code, out.getvalue(), err.getvalue(), reads


def test_the_planes_waiting_on_reason_is_printed_to_stderr() -> None:
    """A plane that sends `waiting_on` has its reason printed, and stdout stays the run's JSON."""
    run = {
        "status": "pending",
        "queued_behind": "run-a",
        "waiting_on": {
            "kind": "run",
            "run_id": "run-a",
            "run_status": "applying",
            "reason": "Queued behind run-a, which is applying.",
        },
    }
    code, out, err, reads = _run({"run-p": run})
    assert code == 0
    assert json.loads(out)["waiting_on"]["kind"] == "run"
    assert err == "run-p is pending: Queued behind run-a, which is applying.\n"
    assert reads == ["run-p"]


def test_an_older_plane_has_the_run_ahead_read_for_its_status() -> None:
    """Without `waiting_on`, the run named by `queued_behind` is read once for its status."""
    code, _, err, reads = _run(
        {"run-p": {"status": "pending", "queued_behind": "run-a"}, "run-a": {"status": "applying"}}
    )
    assert code == 0
    assert err == "run-p is pending: Queued behind run-a, which is applying.\n"
    assert reads == ["run-p", "run-a"]


def test_a_run_ahead_that_cannot_be_read_is_still_named() -> None:
    """A blocker the plane no longer has is named without a status, and status still succeeds."""
    code, _, err, _ = _run({"run-p": {"status": "pending", "queued_behind": "run-gone"}})
    assert code == 0
    assert err == "run-p is pending: Queued behind run-gone, whose status could not be read.\n"


@pytest.mark.parametrize(
    ("run", "reason"),
    [
        ({"status": "pending"}, "the control plane has not dispatched this run"),
        ({"status": "pending", "execution_arn": "arn:aws:states:x"}, "waiting for the execution to pick the run up"),
        ({"status": "pending", "queued_behind": "speculative-slots#ws-1"}, "Waiting for a speculative plan slot"),
    ],
)
def test_an_older_plane_without_a_run_ahead(run: dict[str, Any], reason: str) -> None:
    """A lost dispatch, a started execution and a slot wait each get their own reason."""
    _, _, err, reads = _run({"run-p": run})
    assert reason in err
    assert reads == ["run-p"]


@pytest.mark.parametrize("status", ["planning", "applied", "errored"])
def test_a_run_past_pending_prints_nothing_to_stderr(status: str) -> None:
    """Only a pending run gets a reason line."""
    code, out, err, _ = _run({"run-p": {"status": status, "queued_behind": None}})
    assert (code, err) == (0, "")
    assert json.loads(out)["status"] == status
