"""Hide the credentials the suite creates from the GitHub Actions log, as each one is created.

The suite mints an admin token, makes up a password for its ephemeral user and signs in,
and each of those values could reach a public CI log through a library's error message or
a traceback that quotes it. Under `GITHUB_ACTIONS=true` every such value is registered
with the runner through the `::add-mask::` workflow command the moment it exists, so the
runner prints `***` wherever it would have appeared.

The command is written to file descriptor 2 with pytest's capture suspended, because a
captured write reaches the runner only if the case fails, and a value masked late is not
masked at all. An xdist worker inherits the controller's standard error, so the command
reaches the runner from every worker. Outside GitHub Actions nothing is written.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterator
from typing import Final, Protocol

__all__ = ["GITHUB_ACTIONS_VARIABLE", "install_capture_manager", "mask_in_runner_log", "workflow_command_data"]

GITHUB_ACTIONS_VARIABLE: Final = "GITHUB_ACTIONS"
_STDERR: Final = 2


class _CaptureManager(Protocol):
    """The part of pytest's capture manager this module uses."""

    def global_and_fixture_disabled(self) -> contextlib.AbstractContextManager[None]:
        """Suspend every capture for the duration of the block."""
        ...


_state: dict[str, _CaptureManager | None] = {"capture": None}


def install_capture_manager(capture: _CaptureManager | None) -> None:
    """Remember pytest's capture manager, so a mask is written past it.

    Args:
        capture: The `capturemanager` plugin, or None to forget it.
    """
    _state["capture"] = capture


def workflow_command_data(value: str) -> str:
    """Escape a value the way the runner unescapes a workflow command's data.

    Args:
        value: The raw value.

    Returns:
        The value with `%`, carriage return and newline percent-encoded, so it stays on one
        line and the runner masks exactly the original.
    """
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


@contextlib.contextmanager
def _uncaptured() -> Iterator[None]:
    """Suspend pytest's capture where a capture manager was installed."""
    capture = _state["capture"]
    if capture is None:
        yield
        return
    with capture.global_and_fixture_disabled():
        yield


def mask_in_runner_log(*values: str) -> None:
    """Register each non-empty value with the GitHub Actions runner as a secret to mask.

    Args:
        values: The credentials to hide. Empty ones are ignored.
    """
    if os.environ.get(GITHUB_ACTIONS_VARIABLE) != "true":
        return
    lines = "".join(f"::add-mask::{workflow_command_data(value)}\n" for value in values if value)
    if not lines:
        return
    with _uncaptured():
        os.write(_STDERR, f"\n{lines}".encode())
