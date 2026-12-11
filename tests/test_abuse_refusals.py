"""Tests for the signals, windows, verdicts and detectors `webbpulse.abuse` refuses to build."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from webbpulse.abuse import Signal, SignalWindow, Verdict, VerdictAction, WebhookFloodDetector

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def test_a_signal_with_a_blank_kind_is_refused() -> None:
    """A signal no detector could select by kind is a bug at the producer."""
    with pytest.raises(ValueError, match="A signal needs a kind"):
        Signal(kind="  ", occurred_at=NOW)


def test_a_window_with_a_naive_bound_is_refused() -> None:
    """A naive bound cannot be compared with an aware signal time."""
    with pytest.raises(ValueError, match="bounds must be timezone-aware"):
        SignalWindow(start=NOW.replace(tzinfo=None), end=NOW + timedelta(hours=1))


def test_a_verdict_with_no_detector_name_is_refused() -> None:
    """The detector's name is the metric dimension, so it cannot be blank."""
    with pytest.raises(ValueError, match="needs its detector's name"):
        Verdict(detector=" ", action="allow")


@pytest.mark.parametrize(
    ("limit", "action", "match"),
    [(0, "suspend", "at least 1"), (5, "allow", "must flag or suspend")],
)
def test_a_webhook_flood_detector_that_could_never_act_is_refused(
    limit: int, action: VerdictAction, match: str
) -> None:
    """A zero limit trips on every delivery, and an `allow` trip does nothing.

    Args:
        limit: The delivery limit to build with.
        action: The action a trip asks for.
        match: A fragment of the expected error message.
    """
    with pytest.raises(ValueError, match=match):
        WebhookFloodDetector(limit=limit, action=action)
