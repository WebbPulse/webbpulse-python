"""Tests for the rate-limit-aware retry loop in `webbpulse.http.retry`."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import httpx
import pytest

from webbpulse.http import RetryPolicy, parse_retry_after, send_with_retry
from webbpulse.http.safe_client import UnsafeDestination, safe_client

NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)

type Outcome = httpx.Response | Exception


class Script:
    """A `send` callable answering each attempt with the next scripted outcome."""

    def __init__(self, *outcomes: Outcome) -> None:
        """Hold the outcomes in attempt order.

        Args:
            outcomes: One response or exception per attempt.
        """
        self.outcomes = list(outcomes)
        self.calls = 0

    def __call__(self) -> httpx.Response:
        """Answer the next attempt.

        Returns:
            The next scripted response.

        Raises:
            Exception: The next scripted exception.
        """
        outcome = self.outcomes[self.calls]
        self.calls += 1
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class FakeTime:
    """A monotonic clock that `sleep` advances, recording every wait."""

    def __init__(self) -> None:
        """Start the clock at zero with no waits."""
        self.now = 0.0
        self.waits: list[float] = []

    def clock(self) -> float:
        """The current reading.

        Returns:
            Seconds since the start.
        """
        return self.now

    def sleep(self, seconds: float) -> None:
        """Record a wait and advance the clock by it.

        Args:
            seconds: The wait.
        """
        self.waits.append(seconds)
        self.now += seconds


def response(status: int, headers: dict[str, str] | None = None, json: object = None) -> httpx.Response:
    """A response with the given status, headers and JSON body.

    Args:
        status: The status code.
        headers: Response headers.
        json: A JSON body, if any.

    Returns:
        The response.
    """
    return httpx.Response(status, headers=headers, json=json)


def run(
    script: Script,
    fake: FakeTime,
    policy: RetryPolicy | None = None,
    *,
    wait_from: Callable[[httpx.Response], float | None] | None = None,
    retry_when: Callable[[httpx.Response], bool] | None = None,
) -> httpx.Response:
    """Run `send_with_retry` over a script on fake time.

    Args:
        script: The scripted `send`.
        fake: The fake clock and sleep.
        policy: The policy, or the default.
        wait_from: The body-carried wait hook, if the test supplies one.
        retry_when: The retry predicate, if the test supplies one.

    Returns:
        What `send_with_retry` returned.
    """
    return send_with_retry(
        script, policy=policy, sleep=fake.sleep, clock=fake.clock, wait_from=wait_from, retry_when=retry_when
    )


def body_wait(response: httpx.Response) -> float | None:
    """The `retry_after` a JSON body carries, the way Slack and Discord send it.

    Args:
        response: The response to read.

    Returns:
        The seconds asked for, or None.
    """
    value = response.json().get("retry_after")
    return float(value) if isinstance(value, int | float) else None


@pytest.mark.parametrize(("header", "expected"), [("120", 120.0), (" 3 ", 3.0), ("0", 0.0), ("1.5", 1.5)])
def test_delta_seconds_are_read(header: str, expected: float) -> None:
    """Delta-seconds, padded or fractional, are read as seconds."""
    assert parse_retry_after(response(429, {"Retry-After": header}), now=NOW) == expected


def test_http_date_is_measured_from_now() -> None:
    """An HTTP-date is the seconds between `now` and that date."""
    later = format_datetime(NOW + timedelta(seconds=90), usegmt=True)
    assert parse_retry_after(response(503, {"Retry-After": later}), now=NOW) == 90.0


def test_http_date_in_the_past_means_no_wait() -> None:
    """An HTTP-date already past asks for no wait at all."""
    earlier = format_datetime(NOW - timedelta(minutes=5), usegmt=True)
    assert parse_retry_after(response(503, {"Retry-After": earlier}), now=NOW) == 0.0


def test_naive_now_is_read_as_utc() -> None:
    """A naive `now` is taken as UTC."""
    later = format_datetime(NOW + timedelta(seconds=30), usegmt=True)
    assert parse_retry_after(response(503, {"Retry-After": later}), now=NOW.replace(tzinfo=None)) == 30.0


@pytest.mark.parametrize("header", ["soon", "-5", "nan", "inf", ""])
def test_unreadable_or_negative_headers_are_none(header: str) -> None:
    """A header that is neither non-negative seconds nor a date is None."""
    assert parse_retry_after(response(429, {"Retry-After": header}), now=NOW) is None


def test_missing_header_is_none() -> None:
    """No header is None, not zero."""
    assert parse_retry_after(response(429), now=NOW) is None


def test_success_is_returned_without_waiting() -> None:
    """A success is returned after one attempt."""
    script, fake = Script(response(200)), FakeTime()
    assert run(script, fake).status_code == 200
    assert script.calls == 1
    assert fake.waits == []


def test_non_retryable_status_is_returned_at_once() -> None:
    """A status outside `retry_statuses` is returned without retrying."""
    script, fake = Script(response(404)), FakeTime()
    assert run(script, fake).status_code == 404
    assert script.calls == 1


def test_retry_after_seconds_are_honoured() -> None:
    """A 429's `Retry-After` seconds are the wait."""
    script, fake = Script(response(429, {"Retry-After": "7"}), response(200)), FakeTime()
    assert run(script, fake).status_code == 200
    assert fake.waits == [7.0]


def test_retry_after_http_date_is_honoured() -> None:
    """A 503's HTTP-date `Retry-After` is honoured, up to the cap."""
    later = format_datetime(datetime.now(UTC) + timedelta(hours=1), usegmt=True)
    script, fake = Script(response(503, {"Retry-After": later}), response(200)), FakeTime()
    assert run(script, fake, RetryPolicy(max_delay=45.0)).status_code == 200
    assert fake.waits == [45.0]


def test_a_huge_retry_after_is_capped_at_max_delay() -> None:
    """`Retry-After: 86400` waits no longer than `max_delay`."""
    script, fake = Script(response(429, {"Retry-After": "86400"}), response(200)), FakeTime()
    run(script, fake, RetryPolicy(max_delay=10.0))
    assert fake.waits == [10.0]


def test_server_errors_back_off_exponentially_up_to_the_cap() -> None:
    """Server errors with no header double the wait each time, up to `max_delay`."""
    script = Script(response(500), response(502), response(504), response(503), response(200))
    fake = FakeTime()
    assert run(script, fake, RetryPolicy(max_attempts=5, base_delay=2.0, max_delay=5.0)).status_code == 200
    assert fake.waits == [2.0, 4.0, 5.0, 5.0]


def test_exhausted_attempts_return_the_last_response() -> None:
    """When attempts run out the last response is returned for the caller to map."""
    script, fake = Script(response(503), response(503), response(503)), FakeTime()
    result = run(script, fake, RetryPolicy(max_attempts=3, base_delay=1.0))
    assert result.status_code == 503
    assert script.calls == 3
    assert fake.waits == [1.0, 2.0]


def test_connection_errors_are_retried() -> None:
    """Dropped connections and timeouts are retried with backoff."""
    script = Script(httpx.ConnectError("reset"), httpx.ReadTimeout("slow"), response(200))
    fake = FakeTime()
    assert run(script, fake, RetryPolicy(base_delay=0.5)).status_code == 200
    assert fake.waits == [0.5, 1.0]


def test_the_last_connection_error_is_raised_when_attempts_run_out() -> None:
    """When attempts run out on a connection error, that error is raised."""
    script, fake = Script(httpx.ConnectError("one"), httpx.ConnectError("two")), FakeTime()
    with pytest.raises(httpx.ConnectError, match="two"):
        run(script, fake, RetryPolicy(max_attempts=2))
    assert script.calls == 2


def test_errors_that_are_not_transport_errors_are_not_retried() -> None:
    """Any error other than a transport error propagates at once."""
    script, fake = Script(ValueError("bug"), response(200)), FakeTime()
    with pytest.raises(ValueError, match="bug"):
        run(script, fake)
    assert script.calls == 1


def test_a_wait_past_the_deadline_returns_the_response_without_waiting() -> None:
    """A wait that would cross the deadline ends the loop instead of sleeping."""
    script = Script(response(429, {"Retry-After": "20"}), response(200))
    fake = FakeTime()
    result = run(script, fake, RetryPolicy(max_attempts=5, max_delay=60.0, deadline=15.0))
    assert result.status_code == 429
    assert fake.waits == []


def test_the_deadline_counts_time_already_spent() -> None:
    """The deadline covers the whole call, waits already taken included."""
    script = Script(response(500), response(500), response(500), response(200))
    fake = FakeTime()
    result = run(script, fake, RetryPolicy(max_attempts=10, base_delay=4.0, max_delay=60.0, deadline=10.0))
    assert result.status_code == 500
    assert fake.waits == [4.0]
    assert script.calls == 2


def test_a_connection_error_past_the_deadline_is_raised() -> None:
    """A connection error whose backoff would cross the deadline is raised."""
    script = Script(httpx.ConnectError("one"), httpx.ConnectError("two"), response(200))
    fake = FakeTime()
    with pytest.raises(httpx.ConnectError, match="two"):
        run(script, fake, RetryPolicy(max_attempts=5, base_delay=3.0, max_delay=60.0, deadline=5.0))
    assert fake.waits == [3.0]


def test_wait_from_reads_a_body_carried_wait_before_the_header() -> None:
    """`wait_from` wins over the header when it answers."""
    script = Script(response(429, {"Retry-After": "9"}, json={"retry_after": 2.5}), response(200))
    fake = FakeTime()
    run(script, fake, wait_from=body_wait)
    assert fake.waits == [2.5]


def test_wait_from_answering_none_falls_back_to_the_header() -> None:
    """`wait_from` answering None falls back to `Retry-After`."""
    script = Script(response(429, {"Retry-After": "9"}, json={}), response(200))
    fake = FakeTime()
    run(script, fake, wait_from=body_wait)
    assert fake.waits == [9.0]


def test_wait_from_is_capped_too() -> None:
    """A body-carried wait is capped at `max_delay` like the header."""
    script = Script(response(429, json={"retry_after": 3600}), response(200))
    fake = FakeTime()
    run(script, fake, RetryPolicy(max_delay=4.0), wait_from=body_wait)
    assert fake.waits == [4.0]


def test_retry_when_replaces_the_status_check() -> None:
    """`retry_when` decides retries, so a rate-limited 403 retries and a 500 does not."""
    limited = response(403, {"x-ratelimit-remaining": "0", "Retry-After": "1"})
    script, fake = Script(limited, response(500)), FakeTime()
    result = run(script, fake, retry_when=lambda r: r.headers.get("x-ratelimit-remaining") == "0")
    assert result.status_code == 500
    assert script.calls == 2
    assert fake.waits == [1.0]


def test_custom_retry_statuses() -> None:
    """Only the policy's `retry_statuses` are retried."""
    script, fake = Script(response(500), response(200)), FakeTime()
    assert run(script, fake, RetryPolicy(retry_statuses=frozenset({429}))).status_code == 500
    assert script.calls == 1


def test_one_attempt_never_retries() -> None:
    """`max_attempts=1` never waits or retries."""
    script, fake = Script(response(429, {"Retry-After": "1"})), FakeTime()
    assert run(script, fake, RetryPolicy(max_attempts=1)).status_code == 429
    assert fake.waits == []


@pytest.mark.parametrize(
    "build",
    [
        lambda: RetryPolicy(max_attempts=0),
        lambda: RetryPolicy(base_delay=-1.0),
        lambda: RetryPolicy(base_delay=float("inf")),
        lambda: RetryPolicy(base_delay=5.0, max_delay=1.0),
        lambda: RetryPolicy(max_delay=float("nan")),
        lambda: RetryPolicy(deadline=0.0),
        lambda: RetryPolicy(deadline=float("inf")),
    ],
)
def test_invalid_policies_are_refused(build: Callable[[], RetryPolicy]) -> None:
    """A policy that could not run as written is refused when it is built."""
    with pytest.raises(ValueError, match="must be"):
        build()


def test_the_safe_client_composes_and_its_refusals_are_not_retried() -> None:
    """Wrapping a safe client call works, and its SSRF refusal is not retried."""
    attempts = 0

    def send() -> httpx.Response:
        nonlocal attempts
        attempts += 1
        with safe_client() as client:
            return client.get("https://169.254.169.254/latest/meta-data/")

    with pytest.raises(UnsafeDestination):
        send_with_retry(send, sleep=FakeTime().sleep)
    assert attempts == 1
