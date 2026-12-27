"""`wp-tf runs` and `wp-tf wait`: find a workspace's runs and wait on one without streaming its log.

`runs` filters a workspace's runs, newest first, by pull request, commit and status, and
prints one line per run. `wait` polls a run quietly until it reaches a target and turns the
outcome into an exit code, so an agent can block on a run without reading its log.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal, TypedDict

WaitTarget = Literal["planned", "applied", "finished"]
"""What `wait` waits for: the plan to finish, the apply to finish, or the run to end."""

WAIT_TARGETS: Final[tuple[WaitTarget, ...]] = ("planned", "applied", "finished")

EXIT_REACHED: Final = 0
"""The run reached the target with no errors."""

EXIT_FAILED: Final = 1
"""The run errored, was cancelled or was discarded."""

EXIT_CHANGES: Final = 2
"""The run stopped at a plan with changes that was not applied, as `plan --detailed-exitcode` says."""

EXIT_TIMEOUT: Final = 3
"""The run had not reached the target when the timeout ran out."""

FAILED_STATUSES: Final = frozenset({"errored", "cancelled", "discarded"})
"""The statuses of a run that ended without doing what it set out to."""

PLANNED_STATUSES: Final = frozenset({"planned", "awaiting_confirmation", "planned_and_finished", "applying", "applied"})
"""The statuses of a run whose plan has finished."""

FINISHED_STATUSES: Final = frozenset({"planned_and_finished", "applied"}) | FAILED_STATUSES
"""The statuses after which nothing more happens to a run."""

DEFAULT_LIMIT: Final = 20
"""The runs `runs` prints when given no `--limit`."""

DEFAULT_TIMEOUT_SECONDS: Final = 3600.0
"""How long `wait` waits when given no `--timeout`."""

DEFAULT_INTERVAL_SECONDS: Final = 10.0
"""How often `wait` reads the run when given no `--interval`."""

SHORT_SHA_LENGTH: Final = 7


class RunChangeCounts(TypedDict):
    """A plan's resources to add, change and destroy."""

    add: int
    change: int
    destroy: int


class RunSummary(TypedDict):
    """The fields of one run that `runs` prints, and the shape of its `--json` items."""

    run_id: str
    status: str
    source: str
    pr_number: int | None
    branch: str | None
    sha: str | None
    created_at: str
    finished_at: str | None
    changes: RunChangeCounts | None


@dataclass(frozen=True)
class RunFilter:
    """Which of a workspace's runs `runs` keeps.

    Attributes:
        pr_number: Keep only runs for this pull request.
        sha: Keep only runs whose commit starts with this, ignoring case.
        statuses: Keep only runs in one of these statuses; empty keeps every status.
    """

    pr_number: int | None = None
    sha: str | None = None
    statuses: frozenset[str] = frozenset()

    def matches(self, summary: RunSummary) -> bool:
        """Whether a run passes every filter that is set.

        Args:
            summary: The run, as `summarize` renders it.

        Returns:
            True when the run passes.
        """
        if self.pr_number is not None and summary["pr_number"] != self.pr_number:
            return False
        if self.sha and not (summary["sha"] or "").lower().startswith(self.sha.lower()):
            return False
        return not self.statuses or summary["status"] in self.statuses


@dataclass(frozen=True)
class WaitOutcome:
    """How `wait` ended.

    Attributes:
        exit_code: One of the `EXIT_` codes.
        line: The one line `wait` prints.
        run: The last read of the run.
    """

    exit_code: int
    line: str
    run: Mapping[str, object]


def _text(value: object) -> str | None:
    """A non-empty string, or None for anything else."""
    return value if isinstance(value, str) and value else None


def _count(value: object) -> int:
    """A change count as a whole number, zero when it is missing or not a number."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return 0


def change_counts(value: object) -> RunChangeCounts | None:
    """A run's `changes` or `apply_changes` block as counts, or None when it has none.

    Args:
        value: The block as the API returned it.

    Returns:
        The counts, or None when the block is not a mapping.
    """
    if not isinstance(value, Mapping):
        return None
    return RunChangeCounts(
        add=_count(value.get("add")), change=_count(value.get("change")), destroy=_count(value.get("destroy"))
    )


def _pr_number(vcs: Mapping[str, object]) -> int | None:
    """The pull request a run's commit block names, from `pull_request.number` or `pr_number`."""
    pull_request = vcs.get("pull_request")
    candidates = [pull_request.get("number") if isinstance(pull_request, Mapping) else None, vcs.get("pr_number")]
    for candidate in candidates:
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            return candidate
        if isinstance(candidate, str) and candidate.isdigit():
            return int(candidate)
    return None


def summarize(run: Mapping[str, object]) -> RunSummary:
    """The fields `runs` prints for one run.

    Args:
        run: The run as the API returned it.

    Returns:
        Its summary. A run with no commit block has no pull request, branch or commit.
    """
    raw_vcs = run.get("vcs")
    vcs: Mapping[str, object] = raw_vcs if isinstance(raw_vcs, Mapping) else {}
    return RunSummary(
        run_id=_text(run.get("run_id")) or "",
        status=_text(run.get("status")) or "",
        source=_text(run.get("source")) or "api",
        pr_number=_pr_number(vcs),
        branch=_text(vcs.get("branch")),
        sha=_text(vcs.get("head_sha")) or _text(vcs.get("sha")),
        created_at=_text(run.get("created_at")) or "",
        finished_at=_text(run.get("finished_at")),
        changes=change_counts(run.get("changes")),
    )


def select_runs(runs: Iterable[Mapping[str, object]], run_filter: RunFilter, limit: int) -> list[RunSummary]:
    """The newest `limit` runs that pass the filter, in the order given.

    Args:
        runs: A workspace's runs, newest first, as the API returned them.
        run_filter: Which runs to keep.
        limit: The most runs to return.

    Returns:
        The kept runs' summaries.
    """
    kept: list[RunSummary] = []
    for run in runs:
        summary = summarize(run)
        if run_filter.matches(summary):
            kept.append(summary)
            if len(kept) >= limit:
                break
    return kept


def _changes_text(changes: RunChangeCounts | None) -> str:
    """Change counts as `+add ~change -destroy`, or `-` when the run has none yet."""
    if changes is None:
        return "-"
    return f"+{changes['add']} ~{changes['change']} -{changes['destroy']}"


def format_row(summary: RunSummary) -> str:
    """One tab-separated `runs` line: id, status, source, commit, created time and change counts.

    Args:
        summary: The run.

    Returns:
        The line. The source is `PR #N` for a pull request run, the branch for a push, else
        what started the run.
    """
    if summary["pr_number"] is not None:
        source = f"PR #{summary['pr_number']}"
    else:
        source = summary["branch"] or summary["source"]
    commit = (summary["sha"] or "-")[:SHORT_SHA_LENGTH]
    row = (
        summary["run_id"],
        summary["status"],
        source,
        commit,
        summary["created_at"],
        _changes_text(summary["changes"]),
    )
    return "\t".join(row)


def _has_changes(changes: RunChangeCounts | None) -> bool:
    """Whether a plan changes anything."""
    return changes is not None and any(changes[key] for key in ("add", "change", "destroy"))


def _summary_line(run_id: str, status: str, run: Mapping[str, object]) -> str:
    """The line `wait` prints for a run that stopped: its status, then its counts or its error."""
    if status in FAILED_STATUSES:
        error = _text(run.get("error"))
        return f"{run_id} {status}{f': {error}' if error else ''}"
    counts = change_counts(run.get("apply_changes")) if status == "applied" else None
    changes = counts or change_counts(run.get("changes"))
    if changes is None:
        return f"{run_id} {status}"
    verb = ("added", "changed", "destroyed") if status == "applied" else ("to add", "to change", "to destroy")
    return (
        f"{run_id} {status}: {changes['add']} {verb[0]}, {changes['change']} {verb[1]}, {changes['destroy']} {verb[2]}"
    )


def judge(run: Mapping[str, object], until: WaitTarget) -> int | None:
    """The exit code a run's current status gives under `until`, or None while it should be waited on.

    Args:
        run: The run as the API returned it.
        until: What the caller waits for.

    Returns:
        `EXIT_FAILED` for a run that errored, was cancelled or was discarded, under any target.
        `planned`: once the plan is done, `EXIT_CHANGES` when it has changes, else `EXIT_REACHED`.
        `applied`: `EXIT_REACHED` once applied or ended at a plan with no changes, and
        `EXIT_CHANGES` when it ended at a plan with changes that will never apply.
        `finished`: `EXIT_REACHED` once the run ends any way but a failure.
        None while the run has not got there yet.
    """
    status = _text(run.get("status")) or ""
    if status in FAILED_STATUSES:
        return EXIT_FAILED
    changes = change_counts(run.get("changes"))
    if until == "planned":
        if status not in PLANNED_STATUSES:
            return None
        if status == "applied":
            return EXIT_REACHED
        return EXIT_CHANGES if _has_changes(changes) else EXIT_REACHED
    if status not in FINISHED_STATUSES:
        return None
    if until == "applied" and status == "planned_and_finished" and _has_changes(changes):
        return EXIT_CHANGES
    return EXIT_REACHED


def wait_for_run(
    get_run: Callable[[str], Mapping[str, object]],
    run_id: str,
    until: WaitTarget,
    *,
    timeout: float,
    interval: float,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> WaitOutcome:
    """Read a run every `interval` seconds until `judge` decides, or `timeout` seconds pass.

    Args:
        get_run: Reads the run by id.
        run_id: The run to wait on.
        until: What to wait for.
        timeout: The most seconds to wait.
        interval: The seconds between reads.
        sleep: Waits between reads.
        clock: A monotonic clock in seconds.

    Returns:
        The outcome, with `EXIT_TIMEOUT` when the run had not reached the target in time.
    """
    deadline = clock() + timeout
    while True:
        run = get_run(run_id)
        status = _text(run.get("status")) or ""
        code = judge(run, until)
        if code is not None:
            return WaitOutcome(code, _summary_line(run_id, status, run), run)
        remaining = deadline - clock()
        if remaining <= 0:
            line = f"{run_id} still {status or 'unknown'} after {timeout:g}s, waiting for {until}"
            return WaitOutcome(EXIT_TIMEOUT, line, run)
        sleep(min(interval, remaining))


def statuses_from(values: Sequence[str] | None) -> frozenset[str]:
    """The `--status` values, each also split on commas.

    Args:
        values: The repeated flag's values, or None when it was not given.

    Returns:
        The statuses named, empty when none were.
    """
    return frozenset(part.strip() for value in values or () for part in value.split(",") if part.strip())


__all__ = [
    "DEFAULT_INTERVAL_SECONDS",
    "DEFAULT_LIMIT",
    "DEFAULT_TIMEOUT_SECONDS",
    "EXIT_CHANGES",
    "EXIT_FAILED",
    "EXIT_REACHED",
    "EXIT_TIMEOUT",
    "FAILED_STATUSES",
    "FINISHED_STATUSES",
    "PLANNED_STATUSES",
    "WAIT_TARGETS",
    "RunChangeCounts",
    "RunFilter",
    "RunSummary",
    "WaitOutcome",
    "WaitTarget",
    "change_counts",
    "format_row",
    "judge",
    "select_runs",
    "statuses_from",
    "summarize",
    "wait_for_run",
]
