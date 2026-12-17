"""Usage readers: what fills `BillingSummary.usage` for `BillingService` and `billing_router`.

A `UsageReader` answers an org's usage per meter for the plan in force. `CounterUsageReader`
is the ready-made one: it reads each meter's month total from a `UsageCounter`, such as
`DynamoUsageCounter`, for the current `usage_period`, takes `included` from the plan's limit
on the meter, and reports the end of the calendar month in UTC as `period_end`, because that
is the period the counters are keyed by. It reads only the counter, so it works with Stripe
unconfigured.

This module imports only `webbpulse.billing.core`; `webbpulse.billing.metering` is imported
when a reader first runs, so importing `webbpulse.billing` stays light.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Protocol

from webbpulse.billing.core import Limit, Plan, UsageView, _aware

if TYPE_CHECKING:
    from webbpulse.billing.metering import UsageCounter
    from webbpulse.tenancy.core import OrgId

__all__ = ["CounterUsageReader", "UsageReader", "period_end"]


class UsageReader(Protocol):
    """Reads an org's usage per meter for `BillingSummary.usage`."""

    async def __call__(self, org_id: OrgId, plan: Plan | None) -> tuple[UsageView, ...]:
        """The org's usage this period.

        Args:
            org_id: The org.
            plan: The plan in force, or None when the org has none.

        Returns:
            One view per meter, in a stable order.
        """
        ...


def _utc_now() -> datetime:
    """The current time, aware, in UTC."""
    return datetime.now(UTC)


def period_end(moment: datetime) -> datetime:
    """The end of the calendar month `moment` falls in: the first instant of the next UTC month.

    Args:
        moment: Any aware time.

    Returns:
        Midnight UTC on the first day of the following month.

    Raises:
        ValueError: When `moment` is naive.
    """
    later_in_next_month = _aware(moment).replace(day=28) + timedelta(days=4)
    return datetime(later_in_next_month.year, later_in_next_month.month, 1, tzinfo=UTC)


def _period_limits(plan: Plan | None) -> dict[str, Limit]:
    """The plan's per-period limits by meter, leaving out `queue` concurrency ceilings."""
    if plan is None:
        return {}
    return {limit.meter: limit for limit in plan.limits if limit.kind != "queue"}


class CounterUsageReader:
    """A `UsageReader` over a `UsageCounter`'s month totals, reading DynamoDB only."""

    def __init__(
        self,
        counter: UsageCounter,
        *,
        meters: Sequence[str] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Bind the counter and the meters to report.

        Args:
            counter: The usage counter, such as `DynamoUsageCounter`.
            meters: The meters to report, in order, each with `included` from the plan's limit
                on it, or None when the plan does not limit it. None reports every meter the
                plan limits per period, sorted by name, and nothing without a plan.
            clock: The current time, aware; defaults to the system clock in UTC.
        """
        self.counter = counter
        self.meters = tuple(meters) if meters is not None else None
        self._clock = clock if clock is not None else _utc_now

    def __repr__(self) -> str:
        """Name the class and the meters only."""
        return f"CounterUsageReader(meters={self.meters!r})"

    async def __call__(self, org_id: OrgId, plan: Plan | None) -> tuple[UsageView, ...]:
        """The org's usage of each meter this calendar month.

        Args:
            org_id: The org.
            plan: The plan in force, or None when the org has none.

        Returns:
            One view per meter.

        Raises:
            UnknownMeter: When the counter does not know a reported meter.
        """
        from webbpulse.billing.metering import usage_period  # noqa: PLC0415

        limits = _period_limits(plan)
        names = self.meters if self.meters is not None else tuple(sorted(limits))
        if not names:
            return ()
        now = self._clock()
        period = usage_period(now)
        ends = period_end(now)
        totals = await asyncio.gather(*(self.counter.total(org_id, name, period) for name in names))
        return tuple(
            UsageView(
                meter=name,
                used=max(used, 0),
                included=limits[name].included if name in limits else None,
                period_end=ends,
            )
            for name, used in zip(names, totals, strict=True)
        )
