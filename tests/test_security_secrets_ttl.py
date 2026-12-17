"""Tests for the TTL, cached-miss and invalidation options of `webbpulse.security.app_secrets`.

The shared Secrets Manager client is replaced with a stub through `webbpulse.config`'s
client factory, so every read goes through the cached path without a network call, and
time comes from an injected clock rather than sleeping.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from functools import lru_cache
from typing import Any

import boto3
import pytest
from moto import mock_aws
from pytest import MonkeyPatch

from webbpulse import config
from webbpulse.config import SecretNotJsonObjectError
from webbpulse.security import app_secrets, invalidate_secret, reset_secret_cache

ARN = "arn:aws:secretsmanager:us-west-2:111111111111:secret:svc/app"
OTHER_ARN = "arn:aws:secretsmanager:us-west-2:111111111111:secret:svc/other"


class MissingSecretError(Exception):
    """An error shaped like botocore's `ClientError` for a secret that does not exist."""

    def __init__(self, code: str = "ResourceNotFoundException") -> None:
        """Carry the error code where botocore puts it.

        Args:
            code: The Secrets Manager error code.
        """
        super().__init__(code)
        self.response: dict[str, dict[str, str]] = {"Error": {"Code": code, "Message": "absent"}}


class StubSecrets:
    """A Secrets Manager client whose secrets the test can rewrite, counting every read."""

    def __init__(self) -> None:
        """Start with no secrets and no reads."""
        self.values: dict[str, str] = {}
        self.calls: list[str] = []
        self.error: Exception | None = None

    def put(self, arn: str, payload: dict[str, Any]) -> None:
        """Store `payload` as the secret's JSON value.

        Args:
            arn: The secret ARN.
            payload: The JSON object to store.
        """
        self.values[arn] = json.dumps(payload)

    def get_secret_value(self, *, SecretId: str) -> dict[str, str]:
        """Answer the stored value in the shape the real API returns.

        Args:
            SecretId: The secret ARN.

        Returns:
            The `SecretString` response.

        Raises:
            MissingSecretError: When the secret has not been stored.
        """
        self.calls.append(SecretId)
        if self.error is not None:
            raise self.error
        if SecretId not in self.values:
            raise MissingSecretError
        return {"SecretString": self.values[SecretId]}


class FakeClock:
    """A monotonic clock the test advances by hand."""

    def __init__(self) -> None:
        """Start at an arbitrary non-zero time."""
        self.now = 1000.0

    def __call__(self) -> float:
        """The current time.

        Returns:
            The time in seconds.
        """
        return self.now

    def advance(self, seconds: float) -> None:
        """Move the clock forward.

        Args:
            seconds: How far to move it.
        """
        self.now += seconds


@pytest.fixture
def stub(monkeypatch: MonkeyPatch) -> Iterator[StubSecrets]:
    """Route the shared client to a stub and start and end with empty caches.

    Yields:
        The stub every shared read goes through.
    """
    reset_secret_cache()
    secrets = StubSecrets()
    monkeypatch.setattr(config, "_secrets_client", lru_cache(maxsize=1)(lambda _region: secrets))
    yield secrets
    reset_secret_cache()


@pytest.fixture
def clock() -> FakeClock:
    """A fresh hand-driven clock.

    Returns:
        The clock.
    """
    return FakeClock()


def test_without_a_ttl_a_read_is_kept_for_the_life_of_the_process(stub: StubSecrets, clock: FakeClock) -> None:
    """The default is unchanged: one read, however much time passes."""
    stub.put(ARN, {"A": "1"})
    assert app_secrets(ARN, clock=clock) == {"A": "1"}
    stub.put(ARN, {"A": "2"})
    clock.advance(86_400)
    assert app_secrets(ARN, clock=clock) == {"A": "1"}
    assert stub.calls == [ARN]


def test_a_read_within_the_ttl_is_served_from_the_cache(stub: StubSecrets, clock: FakeClock) -> None:
    """A warm function does not re-read the secret before the TTL runs out."""
    stub.put(ARN, {"A": "1"})
    assert app_secrets(ARN, ttl_seconds=60, clock=clock) == {"A": "1"}
    stub.put(ARN, {"A": "2"})
    clock.advance(59.9)
    assert app_secrets(ARN, ttl_seconds=60, clock=clock) == {"A": "1"}
    assert stub.calls == [ARN]


def test_a_read_past_the_ttl_fetches_the_new_value(stub: StubSecrets, clock: FakeClock) -> None:
    """Once the TTL runs out the next call sees what was written since."""
    stub.put(ARN, {"A": "1"})
    app_secrets(ARN, ttl_seconds=60, clock=clock)
    stub.put(ARN, {"A": "2"})
    clock.advance(60)
    assert app_secrets(ARN, ttl_seconds=60, clock=clock) == {"A": "2"}
    assert stub.calls == [ARN, ARN]


def test_a_ttl_caller_refreshes_a_read_cached_without_one(stub: StubSecrets, clock: FakeClock) -> None:
    """Each caller's TTL applies to the age of the cached read, whoever cached it."""
    stub.put(ARN, {"A": "1"})
    app_secrets(ARN, clock=clock)
    stub.put(ARN, {"A": "2"})
    clock.advance(30)
    assert app_secrets(ARN, ttl_seconds=10, clock=clock) == {"A": "2"}
    assert app_secrets(ARN, clock=clock) == {"A": "2"}


def test_a_negative_ttl_is_refused(stub: StubSecrets) -> None:
    """A negative TTL is a caller bug, not a request to never cache."""
    with pytest.raises(ValueError, match="must not be negative"):
        app_secrets(ARN, ttl_seconds=-1)
    assert stub.calls == []


def test_a_missing_secret_raises_by_default(stub: StubSecrets) -> None:
    """Without `cache_misses` a secret that does not exist is still an error."""
    with pytest.raises(MissingSecretError):
        app_secrets(ARN)
    with pytest.raises(MissingSecretError):
        app_secrets(ARN)
    assert stub.calls == [ARN, ARN]


def test_a_cached_miss_reads_as_empty_until_the_ttl_runs_out(stub: StubSecrets, clock: FakeClock) -> None:
    """A secret polled before it is written costs one read per TTL, then appears."""
    assert app_secrets(ARN, ttl_seconds=60, cache_misses=True, clock=clock) == {}
    stub.put(ARN, {"A": "1"})
    clock.advance(30)
    assert app_secrets(ARN, ttl_seconds=60, cache_misses=True, clock=clock) == {}
    assert stub.calls == [ARN]
    clock.advance(30)
    assert app_secrets(ARN, ttl_seconds=60, cache_misses=True, clock=clock) == {"A": "1"}
    assert stub.calls == [ARN, ARN]


def test_a_cached_miss_is_not_served_to_a_caller_that_did_not_ask_for_misses(
    stub: StubSecrets,
    clock: FakeClock,
) -> None:
    """A caller without `cache_misses` reads again rather than getting another caller's empty map."""
    app_secrets(ARN, ttl_seconds=60, cache_misses=True, clock=clock)
    with pytest.raises(MissingSecretError):
        app_secrets(ARN, clock=clock)
    assert stub.calls == [ARN, ARN]


def test_cache_misses_does_not_swallow_other_errors(stub: StubSecrets) -> None:
    """Only a missing secret reads as empty; a denied read still raises and is not cached."""
    stub.error = MissingSecretError("AccessDeniedException")
    with pytest.raises(MissingSecretError):
        app_secrets(ARN, cache_misses=True)
    stub.error = None
    stub.put(ARN, {"A": "1"})
    assert app_secrets(ARN, cache_misses=True) == {"A": "1"}


def test_cache_misses_does_not_hide_a_malformed_secret(stub: StubSecrets) -> None:
    """A secret that exists but is not a JSON object is still a configuration error."""
    stub.values[ARN] = "not json"
    with pytest.raises(SecretNotJsonObjectError):
        app_secrets(ARN, cache_misses=True)


def test_invalidate_secret_forces_the_next_read(stub: StubSecrets, clock: FakeClock) -> None:
    """The function that wrote the secret sees the new value at once."""
    stub.put(ARN, {"A": "1"})
    app_secrets(ARN, ttl_seconds=60, clock=clock)
    stub.put(ARN, {"A": "2"})
    invalidate_secret(ARN)
    assert app_secrets(ARN, ttl_seconds=60, clock=clock) == {"A": "2"}


def test_invalidate_secret_reaches_a_process_lifetime_read(stub: StubSecrets) -> None:
    """Invalidation also refreshes a read cached without a TTL, past every cache layer."""
    stub.put(ARN, {"A": "1"})
    app_secrets(ARN)
    stub.put(ARN, {"A": "2"})
    invalidate_secret(ARN)
    assert app_secrets(ARN) == {"A": "2"}


def test_invalidate_secret_drops_a_cached_miss(stub: StubSecrets, clock: FakeClock) -> None:
    """A miss cached before the secret was written is forgotten when the writer invalidates."""
    app_secrets(ARN, ttl_seconds=60, cache_misses=True, clock=clock)
    stub.put(ARN, {"A": "1"})
    invalidate_secret(ARN)
    assert app_secrets(ARN, ttl_seconds=60, cache_misses=True, clock=clock) == {"A": "1"}


def test_invalidating_one_secret_keeps_the_others(stub: StubSecrets) -> None:
    """Only the named ARN is re-read."""
    stub.put(ARN, {"A": "1"})
    stub.put(OTHER_ARN, {"B": "1"})
    app_secrets(ARN)
    app_secrets(OTHER_ARN)
    invalidate_secret(ARN)
    app_secrets(ARN)
    app_secrets(OTHER_ARN)
    assert stub.calls == [ARN, OTHER_ARN, ARN]


def test_invalidating_every_secret(stub: StubSecrets) -> None:
    """With no ARN every cached read is dropped."""
    stub.put(ARN, {"A": "1"})
    stub.put(OTHER_ARN, {"B": "1"})
    app_secrets(ARN)
    app_secrets(OTHER_ARN)
    invalidate_secret()
    app_secrets(ARN)
    app_secrets(OTHER_ARN)
    assert stub.calls == [ARN, OTHER_ARN, ARN, OTHER_ARN]


def test_a_read_in_flight_during_an_invalidation_is_not_cached(stub: StubSecrets, monkeypatch: MonkeyPatch) -> None:
    """A slow read of the old value cannot put it back after the writer invalidated."""
    stub.put(ARN, {"A": "old"})
    reading = threading.Event()
    release = threading.Event()
    real_get = stub.get_secret_value

    def slow_get(*, SecretId: str) -> dict[str, str]:
        """Read the value now, then wait for the test before answering it.

        Args:
            SecretId: The secret ARN.

        Returns:
            The value as it was when the read began.
        """
        answer = real_get(SecretId=SecretId)
        reading.set()
        release.wait(timeout=5)
        return answer

    monkeypatch.setattr(stub, "get_secret_value", slow_get)
    results: list[dict[str, str]] = []
    reader = threading.Thread(target=lambda: results.append(app_secrets(ARN)))
    reader.start()
    assert reading.wait(timeout=5)
    stub.put(ARN, {"A": "new"})
    invalidate_secret(ARN)
    release.set()
    reader.join(timeout=5)

    monkeypatch.setattr(stub, "get_secret_value", real_get)
    assert results == [{"A": "old"}]
    assert app_secrets(ARN) == {"A": "new"}


def test_concurrent_callers_all_get_the_value(stub: StubSecrets, clock: FakeClock) -> None:
    """Warm-Lambda threads sharing the cache each get a full, private copy."""
    stub.put(ARN, {"A": "1"})
    results: list[dict[str, str]] = []
    lock = threading.Lock()

    def read() -> None:
        """Read the secret and record the answer."""
        value = app_secrets(ARN, ttl_seconds=60, clock=clock)
        with lock:
            results.append(value)

    threads = [threading.Thread(target=read) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert results == [{"A": "1"}] * 8
    results[0]["A"] = "mutated"
    assert app_secrets(ARN, ttl_seconds=60, clock=clock) == {"A": "1"}


def test_an_injected_client_ignores_the_ttl_cache(stub: StubSecrets, clock: FakeClock) -> None:
    """An injected client still reads every time and never seeds the shared cache."""
    injected = StubSecrets()
    injected.put(ARN, {"A": "injected"})
    assert app_secrets(ARN, client=injected, ttl_seconds=60, clock=clock) == {"A": "injected"}
    assert app_secrets(ARN, client=injected, ttl_seconds=60, clock=clock) == {"A": "injected"}
    assert injected.calls == [ARN, ARN]
    stub.put(ARN, {"A": "shared"})
    assert app_secrets(ARN, ttl_seconds=60, clock=clock) == {"A": "shared"}


def test_cache_misses_with_an_injected_client_reads_as_empty() -> None:
    """The miss handling applies to an injected client too, without caching anything."""
    injected = StubSecrets()
    assert app_secrets(ARN, client=injected, cache_misses=True) == {}
    assert injected.calls == [ARN]


def test_a_real_missing_secret_is_cached_as_empty_and_then_appears(monkeypatch: MonkeyPatch) -> None:
    """Against moto, Secrets Manager's own not-found error is what `cache_misses` recognises."""
    reset_secret_cache()
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    clock = FakeClock()
    try:
        with mock_aws():
            client = boto3.client("secretsmanager", region_name="us-west-2")
            arn = client.create_secret(Name="svc/github-app")["ARN"]
            assert app_secrets(arn, ttl_seconds=60, cache_misses=True, clock=clock) == {}
            client.put_secret_value(SecretId=arn, SecretString='{"APP_ID": "7"}')
            assert app_secrets(arn, ttl_seconds=60, cache_misses=True, clock=clock) == {}
            clock.advance(60)
            assert app_secrets(arn, ttl_seconds=60, cache_misses=True, clock=clock) == {"APP_ID": "7"}
    finally:
        reset_secret_cache()
