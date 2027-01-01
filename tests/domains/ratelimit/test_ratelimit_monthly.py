"""Tests for the tiered limiter's monthly quota, its multiplier and its refusals."""

from __future__ import annotations

import random
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI, Request

from webbpulse.ratelimit import (
    TTL_ATTRIBUTE,
    LimitClass,
    PlanLimits,
    Quota,
    RateLimitDecision,
    RateLimitSubject,
    ScopeLimits,
    TieredLimits,
    TieredRateLimiter,
    rate_limit_middleware,
)


def _at(*parts: int) -> float:
    """The epoch time of a UTC date and time."""
    year, month, day, *clock = parts
    hour, minute, second = (*clock, 0, 0, 0)[:3]
    return datetime(year, month, day, hour, minute, second, tzinfo=UTC).timestamp()


MONTH_START = _at(2027, 1, 1)

MONTH_END = _at(2027, 2, 1)

NOW = _at(2027, 1, 15, 12, 0, 5)


def _resolver(request: Request) -> RateLimitSubject | None:
    """Count every request against one workspace, with its plan and seats from test headers."""
    return RateLimitSubject(
        plan=request.headers.get("x-plan", "free"),
        tenant="w1",
        multiplier=int(request.headers.get("x-seats", "1")),
    )


def _tiers(**overrides: Any) -> TieredLimits:
    """A small monthly Free plan and a per-seat Pro plan, with exact counts unless overridden."""
    defaults: dict[str, Any] = {
        "resolver": _resolver,
        "plans": {
            "free": PlanLimits(tenant=ScopeLimits.combined(Quota(per_minute=100, per_month=3))),
            "pro": PlanLimits(tenant=ScopeLimits.combined(Quota(per_minute=100, per_month=5))),
        },
        "default_plan": "free",
        "max_lease": 1,
    }
    return TieredLimits(**{**defaults, **overrides})


def _limiter(tiers: TieredLimits | None = None, **kwargs: Any) -> TieredRateLimiter:
    """A tiered limiter on the moto table, standing in for one container."""
    return TieredRateLimiter(tiers or _tiers(), prefix="", region_name="us-west-2", **{"clock": lambda: NOW, **kwargs})


def _leasing() -> TieredRateLimiter:
    """A limiter that leases aggressively, so a hot key holds counts in memory."""
    return _limiter(_tiers(max_lease=10, lease_divisor=2))


def _wrap_update(monkeypatch: pytest.MonkeyPatch, limiter: TieredRateLimiter, before: Callable[[], None]) -> list[str]:
    """Run `before` ahead of every `UpdateItem` the limiter sends, and record each expression."""
    calls: list[str] = []
    original = limiter.update

    def recording(*args: Any, **kwargs: Any) -> Any:
        """Record one call and pass it through."""
        calls.append(kwargs["update_expression"])
        before()
        return original(*args, **kwargs)

    monkeypatch.setattr(limiter, "update", recording)
    return calls


def _count_updates(monkeypatch: pytest.MonkeyPatch, limiter: TieredRateLimiter) -> list[str]:
    """Record the update expression of every `UpdateItem` the limiter sends."""
    return _wrap_update(monkeypatch, limiter, lambda: None)


def _spend(limiter: TieredRateLimiter, quota: Quota, times: int, now: float = NOW) -> list[RateLimitDecision]:
    """Send `times` requests for one workspace."""
    return [limiter.check_key("tenant", "w1", quota, now=now) for _ in range(times)]


def _allowed(decisions: list[RateLimitDecision]) -> int:
    """How many decisions let their request through."""
    return sum(decision.allowed for decision in decisions)


def test_a_quota_takes_a_positive_month_and_not_a_day_too() -> None:
    """A zero month, or a day and a month together, is a configuration error."""
    with pytest.raises(ValueError, match="per_month"):
        Quota(per_minute=1, per_month=0)
    with pytest.raises(ValueError, match="not both"):
        Quota(per_minute=1, per_day=1, per_month=1)


def test_a_multiplier_scales_only_the_month() -> None:
    """The minute and daily caps keep their plan values under any multiplier."""
    assert Quota(per_minute=5, per_month=10).scaled(3) == Quota(per_minute=5, per_month=30)
    assert Quota(per_minute=5, per_day=10).scaled(3) == Quota(per_minute=5, per_day=10)
    with pytest.raises(ValueError, match="multiplier"):
        Quota(per_minute=5, per_month=10).scaled(0)


@pytest.mark.parametrize("multiplier", [0, -1])
def test_a_subject_refuses_a_non_positive_multiplier(multiplier: int) -> None:
    """A subject cannot scale a quota away."""
    with pytest.raises(ValueError, match="multiplier"):
        RateLimitSubject(plan="free", tenant="w1", multiplier=multiplier)


def test_one_item_per_month_costs_one_write_per_request(rate_limit_table: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Requests on different days share one item that outlives the month, one write each."""
    limiter = _limiter()
    calls = _count_updates(monkeypatch, limiter)
    quota = Quota(per_minute=10, per_month=100)

    for day in (1, 15, 31):
        limiter.check_key("tenant", "w1", quota, now=_at(2027, 1, day, 9))

    [item] = rate_limit_table.scan()["Items"]
    assert len(calls) == 3
    assert item["all_month"] == 3
    assert item["pk"] == f"tier#tenant#w1#month-{int(MONTH_START)}"
    assert item[TTL_ATTRIBUTE] > MONTH_END


def test_the_first_of_the_month_does_not_share_the_days_item(rate_limit_table: Any) -> None:
    """A key counted by the day on the 1st keeps its month on an item with the month's TTL."""
    limiter = _limiter()
    limiter.check_key("tenant", "w1", Quota(per_minute=10), now=MONTH_START + 5)
    limiter.check_key("tenant", "w1", Quota(per_minute=10, per_month=10), now=MONTH_START + 5)

    expiries = sorted(int(item[TTL_ATTRIBUTE]) for item in rate_limit_table.scan()["Items"])
    assert expiries == [int(MONTH_START) + 86_400 + 60, int(MONTH_END) + 60]


def test_a_spent_month_says_so_and_resets_at_the_next_one(rate_limit_table: Any) -> None:
    """The refusal names the month, its quota and its end, and the next month starts afresh."""
    assert rate_limit_table is not None
    limiter = _limiter()
    quota = Quota(per_minute=10, per_month=3)

    decisions = _spend(limiter, quota, 4)
    refused = decisions[-1]

    assert [d.allowed for d in decisions] == [True, True, True, False]
    assert (refused.window, refused.limit, refused.remaining) == ("month", 3, 0)
    assert refused.reset_after == int(MONTH_END - NOW)
    assert refused.window_seconds == 31 * 86_400
    assert _allowed(_spend(limiter, quota, 1, now=MONTH_END - 1)) == 0
    assert _allowed(_spend(limiter, quota, 4, now=MONTH_END)) == 3


@pytest.mark.parametrize(
    ("now", "end"),
    [
        (_at(2027, 12, 31, 23, 59, 59), _at(2028, 1, 1)),
        (_at(2028, 2, 29), _at(2028, 3, 1)),
        (_at(2027, 4, 1), _at(2027, 5, 1)),
    ],
)
def test_the_month_ends_on_the_calendar(rate_limit_table: Any, now: float, end: float) -> None:
    """Year ends, leap days and a month's first second all reset at the next month's start."""
    assert rate_limit_table is not None
    refused = _spend(_limiter(), Quota(per_minute=10, per_month=1), 2, now=now)[-1]

    assert refused.window == "month"
    assert refused.reset_after == int(end - now)


def test_a_burst_refusal_names_the_minute_and_a_day_the_day(rate_limit_table: Any) -> None:
    """Each window is named, so a monthly cap can be answered apart from a burst."""
    assert rate_limit_table is not None
    limiter = _limiter()

    burst = _refusal(limiter, "burst", Quota(per_minute=1, per_month=100))
    daily = _refusal(limiter, "daily", Quota(per_minute=100, per_day=1))

    assert (burst.window, burst.limit, burst.reset_after) == ("minute", 1, 55)
    assert (daily.window, daily.limit, daily.window_seconds) == ("day", 1, 86_400)


def _refusal(limiter: TieredRateLimiter, key: str, quota: Quota) -> RateLimitDecision:
    """The refusal a second request gets under a quota of one."""
    limiter.check_key("tenant", key, quota, now=NOW)
    refused = limiter.check_key("tenant", key, quota, now=NOW)
    assert not refused.allowed
    return refused


def test_a_spent_month_is_refused_from_memory(rate_limit_table: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """While the quota stands, a month's refusal costs no more writes, even days later."""
    assert rate_limit_table is not None
    limiter = _limiter()
    quota = Quota(per_minute=10, per_month=1)
    _spend(limiter, quota, 2)
    calls = _count_updates(monkeypatch, limiter)

    later = _spend(limiter, Quota(per_minute=10, per_month=1), 5, now=NOW + 5 * 86_400)

    assert _allowed(later) == 0
    assert calls == []


@pytest.mark.parametrize(
    "upgraded",
    [RateLimitSubject(plan="pro", tenant="w1"), RateLimitSubject(plan="free", tenant="w1", multiplier=2)],
    ids=["plan", "multiplier"],
)
def test_raising_the_quota_lifts_a_monthly_refusal(rate_limit_table: Any, upgraded: RateLimitSubject) -> None:
    """The same running limiter serves the next request, and the month's count carries over."""
    assert rate_limit_table is not None
    limiter = _limiter()
    free = RateLimitSubject(plan="free", tenant="w1")
    before = [limiter.check_subject(free, "GET") for _ in range(5)]

    after = [limiter.check_subject(upgraded, "GET") for _ in range(8)]

    allowed_before = _allowed([d for d in before if d is not None])
    allowed_after = _allowed([d for d in after if d is not None])
    raised = 5 if upgraded.plan == "pro" else 6
    assert allowed_before == 3
    assert allowed_after == raised - 3 - 1, "the one refused write is the only count lost"
    assert after[-1] is not None and (after[-1].window, after[-1].limit) == ("month", raised)


def test_a_lowered_quota_refuses_under_the_new_limit(rate_limit_table: Any) -> None:
    """A downgrade below what the month has used is refused at once, and reports the new limit."""
    assert rate_limit_table is not None
    limiter = _limiter()
    _spend(limiter, Quota(per_minute=100, per_month=50), 10)

    refused = limiter.check_key("tenant", "w1", Quota(per_minute=100, per_month=5), now=NOW)

    assert (refused.allowed, refused.window, refused.limit) == (False, "month", 5)


def test_a_lease_does_not_outlive_a_lowered_quota(rate_limit_table: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Counts held in memory under a higher quota are not served once it drops below the usage."""
    assert rate_limit_table is not None
    limiter = _leasing()
    high = Quota(per_minute=1_000, per_month=1_000)
    _spend(limiter, high, 30)
    calls = _count_updates(monkeypatch, limiter)
    while not calls:
        _spend(limiter, high, 1)
    assert _allowed(_spend(limiter, high, 1)) == 1
    assert len(calls) == 1, "the limiter is serving from a lease"

    assert _allowed(_spend(limiter, Quota(per_minute=1_000, per_month=20), 5)) == 0


def test_a_lease_survives_a_raised_quota(rate_limit_table: Any) -> None:
    """Counts held when the quota goes up are still used, and the new cap is reached exactly."""
    assert rate_limit_table is not None
    limiter = _leasing()
    first = _allowed(_spend(limiter, Quota(per_minute=1_000, per_month=100), 30))

    rest = _allowed(_spend(limiter, Quota(per_minute=1_000, per_month=120), 200))

    assert first + rest == 120


def test_the_raised_quota_is_reported_after_an_upgrade(rate_limit_table: Any) -> None:
    """An allowed decision's remaining follows the raised quota, not the one it replaced."""
    assert rate_limit_table is not None
    limiter = _limiter()
    _spend(limiter, Quota(per_minute=1_000, per_month=10), 4)

    decision = limiter.check_key("tenant", "w1", Quota(per_minute=1_000, per_month=20), now=NOW)

    assert (decision.window, decision.limit, decision.remaining) == ("month", 20, 15)


def test_requests_refused_by_the_minute_do_not_spend_the_month(rate_limit_table: Any) -> None:
    """A burst past the minute cap leaves the month's full quota to later minutes."""
    assert rate_limit_table is not None
    limiter = _limiter()
    quota = Quota(per_minute=2, per_month=6)

    allowed = [_allowed(_spend(limiter, quota, 5, now=NOW + 60 * minute)) for minute in range(4)]

    assert allowed == [2, 2, 2, 0]


def test_a_lease_left_at_the_minutes_end_is_used_later(rate_limit_table: Any) -> None:
    """One container serves its whole monthly quota, however its leases meet the minutes."""
    assert rate_limit_table is not None
    limiter = _leasing()
    quota = Quota(per_minute=1_000, per_month=200)

    allowed = sum(_allowed(_spend(limiter, quota, 23, now=NOW + 60 * minute)) for minute in range(15))

    assert allowed == 200


def test_a_lease_does_not_cross_the_month(rate_limit_table: Any) -> None:
    """Counts leased in the last minute are not added to the next month's quota."""
    assert rate_limit_table is not None
    limiter = _leasing()
    quota = Quota(per_minute=1_000, per_month=50)
    _spend(limiter, quota, 30, now=MONTH_END - 10)

    assert _allowed(_spend(limiter, quota, 100, now=MONTH_END + 1)) == 50


@pytest.mark.parametrize("seed", range(5))
def test_interleaved_containers_never_pass_the_month(rate_limit_table: Any, seed: int) -> None:
    """Leasing containers in any order, over many minutes, never serve more than the cap."""
    assert rate_limit_table is not None
    order = random.Random(seed)
    containers = [_leasing() for _ in range(4)]
    quota = Quota(per_minute=60, per_month=150)

    allowed = 0
    for step in range(500):
        container = order.choice(containers)
        allowed += _allowed(_spend(container, quota, 1, now=NOW + step))

    assert 110 <= allowed <= 150, "at most a lease per container may go unused"


@pytest.mark.parametrize(("max_lease", "least"), [(1, 100), (10, 60)])
def test_concurrent_containers_never_pass_the_month(
    rate_limit_table: Any, monkeypatch: pytest.MonkeyPatch, max_lease: int, least: int
) -> None:
    """Threads racing through several limiters on one table stay within the cap.

    The mocked table is not atomic across threads as DynamoDB is, so each write holds a lock.
    """
    assert rate_limit_table is not None
    containers = [_limiter(_tiers(max_lease=max_lease, lease_divisor=2)) for _ in range(4)]
    table_lock = threading.Lock()
    for container in containers:
        original = container.update

        def atomic(*args: Any, _update: Callable[..., Any] = original, **kwargs: Any) -> Any:
            """Write with the table to itself."""
            with table_lock:
                return _update(*args, **kwargs)

        monkeypatch.setattr(container, "update", atomic)
    quota = Quota(per_minute=10_000, per_month=100)
    workers = 8
    start = threading.Barrier(workers)

    def hammer(worker: int) -> int:
        """Send one thread's share of the requests."""
        start.wait()
        return _allowed(_spend(containers[worker % len(containers)], quota, 40))

    with ThreadPoolExecutor(workers) as pool:
        allowed = sum(pool.map(hammer, range(workers)))

    assert least <= allowed <= 100


def test_an_unreachable_table_keeps_a_known_refusal_and_loses_no_count(
    rate_limit_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Failing open serves only keys not already refused, and claimed counts survive the outage."""
    assert rate_limit_table is not None
    limiter = _limiter(on_error="open")
    spent = Quota(per_minute=10, per_month=1)
    _spend(limiter, spent, 2)
    burst = Quota(per_minute=1, per_month=3)
    for _ in range(2):
        limiter.check_key("tenant", "w2", burst, now=NOW)

    def explode() -> None:
        """Fail in place of a DynamoDB call."""
        msg = "table gone"
        raise RuntimeError(msg)

    with monkeypatch.context() as outage:
        _wrap_update(outage, limiter, explode)
        refused = limiter.check_key("tenant", "w1", spent, now=NOW + 60)
        opened = limiter.check_key("tenant", "w2", burst, now=NOW + 60)
    after = [limiter.check_key("tenant", "w2", burst, now=NOW + 60 * minute) for minute in range(2, 6)]

    assert (refused.allowed, refused.window) == (False, "month")
    assert (opened.allowed, opened.failed_open, opened.window) == (True, True, None)
    assert [d.allowed for d in after] == [True, True, False, False]


def test_the_multiplier_scales_the_tenant_and_not_the_person(rate_limit_table: Any) -> None:
    """Seats widen the shared pool, while one person's own monthly quota stays as planned."""
    assert rate_limit_table is not None
    monthly = ScopeLimits.combined(Quota(per_minute=100, per_month=2))
    limiter = _limiter(_tiers(plans={"free": PlanLimits(token=monthly, user=monthly, tenant=monthly)}))

    def send(**keys: str) -> RateLimitDecision:
        """Send one request from a three-seat workspace."""
        decision = limiter.check_subject(RateLimitSubject(plan="free", tenant="w1", multiplier=3, **keys), "GET")
        assert decision is not None
        return decision

    first = [send(user="u1") for _ in range(3)]
    second = [send(token="t1") for _ in range(3)]
    third = [send(user=f"u{n}") for n in range(2, 5)]

    assert [d.allowed for d in first] == [True, True, False]
    assert (first[-1].limit_name, first[-1].limit) == ("user-all", 2)
    assert [d.allowed for d in second] == [True, True, False]
    assert second[-1].limit_name == "token-all"
    assert [d.allowed for d in third] == [True, True, False]
    assert (third[-1].limit_name, third[-1].limit) == ("tenant-all", 6)


def test_the_middleware_answers_a_spent_month_and_an_upgrade(
    rate_limit_table: Any, test_client: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """The 429 names the monthly limit with its headers, and added seats lift it."""
    assert rate_limit_table is not None
    tiers = _tiers()
    app = FastAPI()
    app.middleware("http")(
        rate_limit_middleware(
            [LimitClass(name="default", limit=3, window_seconds=60)], tiers=tiers, tiered_limiter=_limiter(tiers)
        )
    )

    @app.get("/api/issues")
    async def issues() -> dict[str, bool]:
        """A read route."""
        return {"ok": True}

    client = test_client(app)
    served = [client.get("/api/issues") for _ in range(3)]
    refused = client.get("/api/issues")
    upgraded = client.get("/api/issues", headers={"x-seats": "2"})

    seconds = int(MONTH_END - NOW)
    assert [r.status_code for r in served] == [200, 200, 200]
    assert served[0].headers["RateLimit-Policy"] == f'"tenant-all";q=3;w={31 * 86_400}'
    assert refused.status_code == 429
    assert refused.headers["Retry-After"] == str(seconds)
    assert refused.headers["X-RateLimit-Limit"] == "3"
    assert refused.json()["detail"] == "This month's limit of 3 requests is used up. It resets within 17 days."
    assert [r.rate_limit_window for r in caplog.records if hasattr(r, "rate_limit_window")] == ["month"]
    assert upgraded.status_code == 200
