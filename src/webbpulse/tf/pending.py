"""Say what a pending run is waiting on, for `wp-tf status`.

A control plane that returns `waiting_on` has already worked out the reason, and its
`reason` sentence is printed as is. An older plane returns only `queued_behind` and
`execution_arn`, so the reason is worked out here the same way, reading the run ahead
once for its status.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Final

from .client import ApiError

SPECULATIVE_SLOTS_PREFIX: Final = "speculative-slots#"
"""The `queued_behind` value of a plan waiting for a speculative plan slot rather than a run."""

RunReader = Callable[[str], Mapping[str, object]]
"""Reads one run by id."""


def pending_reason(run: Mapping[str, object], read_run: RunReader) -> str | None:
    """One line saying what a pending run is waiting on, or `None` for any other run.

    Args:
        run: The run as `GET /runs/{id}` returned it.
        read_run: Reads the run ahead, used only when the plane sent no `waiting_on`.

    Returns:
        `"<run> is pending: <reason>"`, or `None` when the run is not pending.
    """
    if run.get("status") != "pending":
        return None
    run_id = str(run.get("run_id", "the run"))
    waiting = run.get("waiting_on")
    if isinstance(waiting, Mapping):
        reason = waiting.get("reason")
        if isinstance(reason, str) and reason:
            return f"{run_id} is pending: {reason}"
    return f"{run_id} is pending: {_derived_reason(run, read_run)}"


def _derived_reason(run: Mapping[str, object], read_run: RunReader) -> str:
    """Work out the reason from `queued_behind` and `execution_arn`, as the plane does.

    Args:
        run: The pending run.
        read_run: Reads the run ahead.

    Returns:
        The reason sentence.
    """
    ahead = str(run.get("queued_behind") or "")
    if ahead.startswith(SPECULATIVE_SLOTS_PREFIX):
        return "Waiting for a speculative plan slot: the workspace caps how many plans run at once."
    if ahead:
        try:
            status = str(read_run(ahead).get("status", "unknown"))
        except ApiError:
            return f"Queued behind {ahead}, whose status could not be read."
        return f"Queued behind {ahead}, which is {status}."
    if run.get("execution_arn"):
        return "Started; waiting for the execution to pick the run up."
    return "Not queued behind anything and not started: the control plane has not dispatched this run."


__all__ = ["SPECULATIVE_SLOTS_PREFIX", "RunReader", "pending_reason"]
