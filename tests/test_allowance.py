"""Tests for the monthly allowance of an amount per tenant."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from threading import Lock
from typing import Any

import pytest

from webbpulse import ratelimit
from webbpulse.allowance import AllowanceDecision, MonthlyAllowance, month_resets_at

NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)
JANUARY = datetime(2027, 1, 1, tzinfo=UTC)


def _allowance(namespace: str = "downloads", **kwargs: Any) -> MonthlyAllowance:
    """An allowance bound to the moto-backed `rate-limits` table."""
    return MonthlyAllowance(namespace, prefix="", region_name="us-west-2", **kwargs)


def _explode(*args: Any, **kwargs: Any) -> Any:
    """Stand in for a DynamoDB call that fails."""
    msg = "dynamodb is down"
    raise RuntimeError(msg)


def test_amounts_add_up_to_the_limit_and_the_next_is_refused(rate_limit_table: Any) -> None:
    """The last of the allowance can be taken exactly, and a refusal counts nothing."""
    assert rate_limit_table is not None
    allowance = _allowance()

    first = allowance.take("ws1", 60, limit=100, now=NOW)
    last = allowance.take("ws1", 40, limit=100, now=NOW)
    refused = allowance.take("ws1", 1, limit=100, now=NOW)

    assert (first.allowed, first.used) == (True, 60)
    assert (last.allowed, last.used) == (True, 100)
    assert (refused.allowed, refused.used, refused.failed) == (False, 100, False)
    assert refused.resets_at == JANUARY
    assert allowance.used("ws1", now=NOW) == 100


def test_a_smaller_amount_still_fits_after_a_larger_one_was_refused(rate_limit_table: Any) -> None:
    """A refusal is about one amount, not the rest of the month."""
    assert rate_limit_table is not None
    allowance = _allowance()
    allowance.take("ws1", 90, limit=100, now=NOW)

    assert allowance.take("ws1", 20, limit=100, now=NOW).allowed is False
    assert allowance.take("ws1", 10, limit=100, now=NOW).allowed is True


def test_an_amount_over_the_whole_limit_is_refused_on_a_new_month(rate_limit_table: Any) -> None:
    """The first call of a month is held to the limit too."""
    assert rate_limit_table is not None
    allowance = _allowance()

    assert allowance.take("ws1", 101, limit=100, now=NOW).allowed is False
    assert allowance.used("ws1", now=NOW) == 0


class _ItemSerialisingAllowance(MonthlyAllowance):
    """An allowance whose every request runs alone, as DynamoDB runs writes to one item.

    Moto checks a condition and then writes without a lock, so two threads can both pass it.
    Each request is serialised here and the calls around it are not, so a take that read the
    total in one request and wrote it in another would still lose the race.
    """

    _request_lock = Lock()

    def get(self, *args: Any, **kwargs: Any) -> Any:
        """Read one item with no other request in flight."""
        with self._request_lock:
            return super().get(*args, **kwargs)

    def update(self, *args: Any, **kwargs: Any) -> Any:
        """Write one item with no other request in flight."""
        with self._request_lock:
            return super().update(*args, **kwargs)


def _racing_allowance() -> MonthlyAllowance:
    """An allowance on the moto table that is safe to call from several threads."""
    return _ItemSerialisingAllowance("downloads", prefix="", region_name="us-west-2")


def test_overshoot_allows_the_call_that_passes_the_limit_and_no_other(rate_limit_table: Any) -> None:
    """Anything left admits one amount of any size, and a spent allowance admits none."""
    assert rate_limit_table is not None
    allowance = _racing_allowance()
    allowance.take("ws1", 99, limit=100, now=NOW)

    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(lambda _: allowance.take("ws1", 50, limit=100, overshoot=True, now=NOW), range(8)))

    assert sum(decision.allowed for decision in decisions) == 1
    assert allowance.used("ws1", now=NOW) == 149
    assert sum(decision.crossed(100) for decision in decisions) == 1


def test_overshoot_allows_an_exact_fit_then_refuses_and_never_opens_a_zero_limit(rate_limit_table: Any) -> None:
    """A total equal to the limit is spent, and a limit of zero admits nothing."""
    assert rate_limit_table is not None
    allowance = _allowance()

    assert allowance.take("ws1", 100, limit=100, overshoot=True, now=NOW).allowed is True
    assert allowance.take("ws1", 1, limit=100, overshoot=True, now=NOW).allowed is False
    assert allowance.take("ws2", 1, limit=0, overshoot=True, now=NOW).allowed is False


def test_racing_calls_never_take_more_than_the_limit(rate_limit_table: Any) -> None:
    """Of twenty calls for a tenth each, ten are allowed."""
    assert rate_limit_table is not None
    allowance = _racing_allowance()

    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(lambda _: allowance.take("ws1", 10, limit=100, now=NOW), range(20)))

    assert sum(decision.allowed for decision in decisions) == 10
    assert allowance.used("ws1", now=NOW) == 100
    assert sum(decision.crossed(80) for decision in decisions) == 1


def test_tenants_namespaces_and_months_are_counted_apart(rate_limit_table: Any) -> None:
    """Spending one allowance leaves every other one whole."""
    assert rate_limit_table is not None
    allowance = _allowance()
    allowance.take("ws1", 100, limit=100, now=NOW)

    assert allowance.take("ws2", 100, limit=100, now=NOW).allowed is True
    assert _allowance("exports").take("ws1", 100, limit=100, now=NOW).allowed is True
    assert allowance.take("ws1", 100, limit=100, now=JANUARY).allowed is True
    assert allowance.take("ws1", 1, limit=100, now=JANUARY - timedelta(microseconds=1)).allowed is False


def test_the_month_is_the_utc_month(rate_limit_table: Any) -> None:
    """A local time already in January is still December in UTC."""
    assert rate_limit_table is not None
    ahead = datetime(2027, 1, 1, 3, tzinfo=timezone(timedelta(hours=9)))

    assert _allowance().take("ws1", 1, limit=10, now=ahead).resets_at == JANUARY


def test_a_raised_limit_applies_to_the_next_call(rate_limit_table: Any) -> None:
    """An upgrade needs no reset, and a lowered limit refuses without going negative."""
    assert rate_limit_table is not None
    allowance = _allowance()
    allowance.take("ws1", 100, limit=100, now=NOW)

    assert allowance.take("ws1", 50, limit=200, now=NOW).allowed is True
    assert allowance.take("ws1", 1, limit=100, now=NOW).allowed is False


def test_the_item_expires_after_its_month(rate_limit_table: Any) -> None:
    """The table's TTL removes a finished month, and never the running one."""
    _allowance().take("ws1", 1, limit=10, now=NOW)

    item = rate_limit_table.scan()["Items"][0]
    assert item["pk"] == "downloads#ws1#2026-12"
    assert int(item["expires_at"]) == int(JANUARY.timestamp()) + 60


def test_zero_writes_nothing_and_is_always_allowed(rate_limit_table: Any) -> None:
    """An empty file costs nothing, even on a spent allowance."""
    assert _allowance().take("ws1", 0, limit=0, now=NOW).allowed is True
    assert rate_limit_table.scan()["Items"] == []


@pytest.mark.parametrize(("on_error", "allowed"), [("closed", False), ("open", True)])
def test_a_dynamodb_failure_is_answered_by_on_error(
    monkeypatch: pytest.MonkeyPatch, on_error: ratelimit.OnError, allowed: bool
) -> None:
    """The call never raises, and the decision says it was not judged."""
    allowance = _allowance(on_error=on_error)
    monkeypatch.setattr(allowance, "update", _explode)

    decision = allowance.take("ws1", 1, limit=10, now=NOW)

    assert (decision.allowed, decision.failed, decision.used) == (allowed, True, None)
    assert decision.crossed(80) is False


@pytest.mark.parametrize("amount", [1, 200])
@pytest.mark.parametrize("on_error", ["closed", "open"])
def test_a_refusal_stands_when_the_total_cannot_be_read(
    rate_limit_table: Any, monkeypatch: pytest.MonkeyPatch, on_error: ratelimit.OnError, amount: int
) -> None:
    """`on_error` decides only calls that were not judged, and a spent limit already judged this one."""
    assert rate_limit_table is not None
    allowance = _allowance(on_error=on_error)
    allowance.take("ws1", 100, limit=100, now=NOW)
    monkeypatch.setattr(allowance, "get", _explode)

    decision = allowance.take("ws1", amount, limit=100, now=NOW)

    assert (decision.allowed, decision.failed, decision.used) == (False, False, None)


@pytest.mark.parametrize(
    ("used", "amount", "crossed"),
    [(79, 10, False), (80, 1, True), (80, 80, True), (95, 20, True), (95, 15, False), (100, 5, False)],
)
def test_only_the_call_that_passes_the_mark_crosses_it(used: int, amount: int, crossed: bool) -> None:
    """Crossing compares the totals before and after the call."""
    assert AllowanceDecision(True, amount, 100, used, JANUARY).crossed(80) is crossed


def test_a_refused_call_crosses_nothing() -> None:
    """A refusal left the total where it was."""
    assert AllowanceDecision(False, 50, 100, 90, JANUARY).crossed(80) is False


@pytest.mark.parametrize("percent", [0, 101])
def test_a_share_outside_one_to_a_hundred_is_refused(percent: int) -> None:
    """A share given as a fraction or over the whole is a mistake."""
    with pytest.raises(ValueError, match="percent"):
        AllowanceDecision(True, 1, 100, 1, JANUARY).crossed(percent)


@pytest.mark.parametrize("namespace", ["", "a#b"])
def test_a_namespace_that_could_mix_keys_is_refused(namespace: str) -> None:
    """The key's parts are joined by `#`."""
    with pytest.raises(ValueError, match="namespace"):
        _allowance(namespace)


def test_bad_arguments_are_refused() -> None:
    """A negative amount would hand allowance back, and a naive time has no month."""
    allowance = _allowance()
    with pytest.raises(ValueError, match="negative"):
        allowance.take("ws1", -1, limit=10, now=NOW)
    with pytest.raises(ValueError, match="negative"):
        allowance.take("ws1", 1, limit=-1, now=NOW)
    with pytest.raises(ValueError, match="tenant"):
        allowance.take("", 1, limit=10, now=NOW)
    with pytest.raises(ValueError, match="timezone"):
        allowance.used("ws1", now=datetime(2026, 12, 1))


def test_an_unprefixed_table_is_refused_on_lambda(monkeypatch: pytest.MonkeyPatch) -> None:
    """A deployed function with no table prefix fails when the allowance is built."""
    monkeypatch.setattr(ratelimit, "_on_lambda", lambda: True)

    with pytest.raises(ratelimit.RateLimitTableUnavailableError):
        _allowance()


def test_month_resets_at_rolls_over_the_year_and_reads_the_moment_in_utc() -> None:
    """December ends in January, and a local evening already in the next UTC month counts there."""
    behind = timezone(timedelta(hours=-8))

    assert month_resets_at(datetime(2026, 12, 31, 12, tzinfo=UTC)) == datetime(2027, 1, 1, tzinfo=UTC)
    assert month_resets_at(datetime(2026, 12, 31, 20, tzinfo=behind)) == datetime(2027, 2, 1, tzinfo=UTC)
    with pytest.raises(ValueError, match="timezone"):
        month_resets_at(datetime(2026, 12, 31))
