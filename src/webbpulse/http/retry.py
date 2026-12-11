"""A rate-limit-aware retry loop for outbound HTTP calls.

`send_with_retry` calls a zero-argument `send` until it answers with something worth keeping or
the policy's budget runs out. A response whose status is in `RetryPolicy.retry_statuses`, or
that a caller's `retry_when` flags, is retried, and so is a dropped connection or timeout
(`httpx.TransportError`). Any other error, an `UnsafeDestination` or `ResponseTooLarge` from
`webbpulse.http.safe_client` among them, propagates at once, so the loop composes with the safe
client by wrapping a call to it without either depending on the other.

The wait before the next attempt comes from, in order: the caller's `wait_from` hook (Slack's or
Discord's body-carried `retry_after`), the response's `Retry-After` header in either the
delta-seconds or the HTTP-date form (`parse_retry_after`), then exponential backoff from
`base_delay`. Every wait, the server's included, is capped at `max_delay`, so a
`Retry-After: 86400` cannot stall a Lambda until it times out. With a `deadline` the whole call,
waits included, stays inside that many seconds: a wait that would cross it ends the loop instead.

When the budget runs out the last response is returned as is, or the last connection error is
raised, so a client keeps mapping both onto its own errors exactly as it did before retrying.
`httpx` is only imported when a call is made; install any extra that brings it in.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:  # pragma: no cover
    import httpx

__all__ = [
    "DEFAULT_RETRY_STATUSES",
    "RETRY_AFTER_HEADER",
    "RetryPolicy",
    "parse_retry_after",
    "send_with_retry",
]

type Sender = Callable[[], httpx.Response]
"""Send one request and return its response."""
type WaitFrom = Callable[[httpx.Response], float | None]
"""Read how many seconds a response asks to wait from wherever it carries it, or None."""
type RetryWhen = Callable[[httpx.Response], bool]
"""Decide whether a response should be retried."""

RETRY_AFTER_HEADER: Final = "Retry-After"

DEFAULT_RETRY_STATUSES: Final = frozenset({429, 500, 502, 503, 504})
"""Rate limited, plus the server errors a later attempt can plausibly get past."""


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """How many times, and how patiently, `send_with_retry` tries a call.

    Attributes:
        max_attempts: Total attempts, the first included; 1 never retries.
        base_delay: Seconds before the first retry when the server names no wait; each later
            retry doubles it.
        max_delay: The cap on any single wait, a server's `Retry-After` included.
        retry_statuses: Response statuses that are retried.
        deadline: Seconds the whole call may take, waits included, or None for no limit.
    """

    max_attempts: int = 3
    base_delay: float = 1.0
    max_delay: float = 30.0
    retry_statuses: frozenset[int] = field(default=DEFAULT_RETRY_STATUSES)
    deadline: float | None = None

    def __post_init__(self) -> None:
        """Refuse a policy that could not run as written.

        Raises:
            ValueError: When `max_attempts` is below 1, a delay is negative or not finite,
                `max_delay` is below `base_delay`, or `deadline` is not a positive finite number.
        """
        if self.max_attempts < 1:
            msg = "max_attempts must be at least 1"
            raise ValueError(msg)
        if not (math.isfinite(self.base_delay) and self.base_delay >= 0):
            msg = "base_delay must be a finite number of seconds, zero or more"
            raise ValueError(msg)
        if not (math.isfinite(self.max_delay) and self.max_delay >= self.base_delay):
            msg = "max_delay must be finite and at least base_delay"
            raise ValueError(msg)
        if self.deadline is not None and not (math.isfinite(self.deadline) and self.deadline > 0):
            msg = "deadline must be a positive finite number of seconds"
            raise ValueError(msg)

    def backoff(self, attempt: int) -> float:
        """The capped exponential wait after a failed attempt.

        Args:
            attempt: The attempt that just failed, counted from 1.

        Returns:
            `base_delay * 2 ** (attempt - 1)`, no more than `max_delay`.
        """
        return min(self.base_delay * 2.0 ** max(attempt - 1, 0), self.max_delay)


def parse_retry_after(response: httpx.Response, *, now: datetime | None = None) -> float | None:
    """How many seconds a response's `Retry-After` header asks the caller to wait.

    Args:
        response: The response to read.
        now: The current time an HTTP-date is measured from; defaults to the current UTC time.

    Returns:
        The seconds to wait, zero for an HTTP-date already past, or None when the header is
        absent, negative or neither delta-seconds nor an HTTP-date.
    """
    raw = response.headers.get(RETRY_AFTER_HEADER)
    if raw is None:
        return None
    text = raw.strip()
    try:
        seconds = float(text)
    except ValueError:
        return _seconds_until(text, now or datetime.now(UTC))
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return seconds


def _seconds_until(text: str, now: datetime) -> float | None:
    """The seconds from `now` until an HTTP-date, never negative.

    Args:
        text: The header value.
        now: The current time; a naive value is taken as UTC.

    Returns:
        The seconds until the date, zero when it is past, or None when `text` is not a date.
    """
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    return max((_as_utc(when) - _as_utc(now)).total_seconds(), 0.0)


def _as_utc(moment: datetime) -> datetime:
    """`moment` as an aware datetime, reading a naive one as UTC.

    Args:
        moment: The datetime to normalize.

    Returns:
        An aware datetime.
    """
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _wait_for(response: httpx.Response, attempt: int, policy: RetryPolicy, wait_from: WaitFrom | None) -> float:
    """The capped wait before retrying after `response`.

    Args:
        response: The response that is being retried.
        attempt: The attempt that produced it, counted from 1.
        policy: The policy in force.
        wait_from: The caller's hook for a wait carried outside the header, if any.

    Returns:
        Seconds to wait, between zero and `policy.max_delay`.
    """
    asked = wait_from(response) if wait_from is not None else None
    if asked is None:
        asked = parse_retry_after(response)
    if asked is None or not math.isfinite(asked):
        return policy.backoff(attempt)
    return min(max(asked, 0.0), policy.max_delay)


def send_with_retry(
    send: Sender,
    *,
    policy: RetryPolicy | None = None,
    sleep: Callable[[float], object] = time.sleep,
    wait_from: WaitFrom | None = None,
    retry_when: RetryWhen | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> httpx.Response:
    """Call `send` until it answers with a response worth keeping or the budget runs out.

    Args:
        send: Sends one request and returns its response; called once per attempt.
        policy: Attempts, delays, statuses and deadline; defaults to `RetryPolicy()`.
        sleep: Waits the given seconds between attempts.
        wait_from: Reads a wait the response carries outside `Retry-After`, such as a JSON
            `retry_after`; a None answer falls back to the header, then to backoff.
        retry_when: Decides whether a response is retried, replacing the
            `policy.retry_statuses` check, for refusals like GitHub's rate-limited 403.
        clock: Monotonic seconds, measuring the deadline.

    Returns:
        The first response that is not retried, or the last response when the attempts or the
        deadline run out.

    Raises:
        httpx.TransportError: The last connection error or timeout, when the attempts or the
            deadline run out on one.
    """
    import httpx  # noqa: PLC0415

    rules = policy or RetryPolicy()
    started = clock()
    attempt = 0
    while True:
        attempt += 1
        try:
            response = send()
        except httpx.TransportError:
            if not _may_retry(attempt, rules.backoff(attempt), rules, started, clock):
                raise
            sleep(rules.backoff(attempt))
            continue
        retry = retry_when(response) if retry_when is not None else response.status_code in rules.retry_statuses
        if not retry:
            return response
        wait = _wait_for(response, attempt, rules, wait_from)
        if not _may_retry(attempt, wait, rules, started, clock):
            return response
        response.close()
        sleep(wait)


def _may_retry(attempt: int, wait: float, policy: RetryPolicy, started: float, clock: Callable[[], float]) -> bool:
    """Whether another attempt fits in the policy after waiting `wait` seconds.

    Args:
        attempt: The attempt that just failed, counted from 1.
        wait: Seconds the loop would wait before the next attempt.
        policy: The policy in force.
        started: The clock reading when the call began.
        clock: Monotonic seconds.

    Returns:
        True when attempts remain and the wait ends inside the deadline, if there is one.
    """
    if attempt >= policy.max_attempts:
        return False
    return policy.deadline is None or clock() - started + wait < policy.deadline
