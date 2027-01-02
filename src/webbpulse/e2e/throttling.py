"""Retry an AWS read that was throttled, and nothing else.

A staging account's API quotas are shared with its Terraform plans, so a suite can be
throttled by a plan it knows nothing about. Waiting that out is safe. Any other error is
raised on its first occurrence, so a retry never hides a real failure.
"""

from __future__ import annotations

import time
from collections.abc import Callable

__all__ = [
    "DEFAULT_THROTTLE_BACKOFF_SECONDS",
    "DEFAULT_THROTTLE_RETRIES",
    "THROTTLE_BACKOFF_CAP_SECONDS",
    "THROTTLING_ERROR_CODES",
    "call_through_throttling",
    "is_throttling",
]

DEFAULT_THROTTLE_RETRIES = 6
DEFAULT_THROTTLE_BACKOFF_SECONDS = 1.0
THROTTLE_BACKOFF_CAP_SECONDS = 20.0
THROTTLING_ERROR_CODES = frozenset(
    {"ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded"}
)


def is_throttling(error: Exception) -> bool:
    """Whether `error` is a botocore client error AWS raised for a throttled request.

    Args:
        error: The exception an AWS call raised.

    Returns:
        True when the error code is one of `THROTTLING_ERROR_CODES`.
    """
    from botocore.exceptions import ClientError  # noqa: PLC0415

    if not isinstance(error, ClientError):
        return False
    return str(error.response.get("Error", {}).get("Code", "")) in THROTTLING_ERROR_CODES


def call_through_throttling[T](
    call: Callable[[], T],
    *,
    retries: int = DEFAULT_THROTTLE_RETRIES,
    backoff_seconds: float = DEFAULT_THROTTLE_BACKOFF_SECONDS,
    sleeper: Callable[[float], None] = time.sleep,
) -> T:
    """The result of `call`, retried with a bounded backoff while AWS throttles it.

    Args:
        call: The read to make, which must be safe to repeat.
        retries: How many times to retry after a throttle.
        backoff_seconds: The first wait, doubled on each retry and capped at
            `THROTTLE_BACKOFF_CAP_SECONDS`.
        sleeper: What waits between attempts.

    Returns:
        What `call` returned.

    Raises:
        botocore.exceptions.ClientError: The throttle outlasted `retries`, or the call failed
            for any other reason, which is never retried here.
    """
    attempt = 0
    while True:
        try:
            return call()
        except Exception as error:
            if attempt >= retries or not is_throttling(error):
                raise
        sleeper(min(backoff_seconds * 2**attempt, THROTTLE_BACKOFF_CAP_SECONDS))
        attempt += 1
