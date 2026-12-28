"""Usage metering: batched counters, ledger lines, Stripe meter reporting, quotas and budgets.

Products aggregate usage in process with `UsageAggregator` and flush one `UsageBatch` per
(org, meter). `DynamoUsageCounter.add` writes a batch as one non-transactional `UpdateItem`
on the org's hourly counter, `ADD value :n, batch_ids :id`, conditioned on `batch_ids` not
already holding the batch id, so a retried flush counts nothing. An hourly item holds a
bounded number of batch ids; once it is full, later batches go to overflow items beside it,
chosen by the batch id's hash, so a retry always finds the item that counted it. Only `ledgered` meters, the
TF and OMNI meters that cost WebbPulse money, also keep one ledger line per event:
`DynamoUsageCounter.record` writes the line and the counter increment in one transaction,
conditioned on the line not existing, so the counter never grows a per-event batch id. That is
the only transactional write; batches, gauges, reservations and reporting use none.

`report_usage_handler` sends each org's closed hour of every billed `sum` meter to a Stripe
Billing Meter, `report_gauges_handler` sends `last` gauges once a day, and
`reconcile_usage_handler` compares the counters with Stripe's meter event summaries. Each
walks only the `METERED` directory items, so free and comp orgs are never read.
`require_quota` enforces plan limits before work starts, and `reserve` and `settle` give a
hard per-org cap that overshoots by at most one call.

A batch may name a `scope`, such as a project, to count a second, finer counter beside the
org's; scoped counters are never billed and never fold into the org's totals, so a product
that wants both writes both. `require_quota` reads an hour, a UTC day or a month, optionally
for one scope and against an explicit allowance, and can refuse with the 429
`QuotaWindowExceeded`, which names the scope and when the period resets, instead of the
default 402 `QuotaExceeded`. A meter with a `report_divisor` above 1 reports whole reporting
units: each hour sends the month-to-date floor difference, so the sub-unit remainder carries
into the next hour rather than being dropped.

Every item carries a TTL. The layout and the decisions are in the Standupless document
"Shared multi-tenant interface (PLAT-241)", sections 3.7, 6.1, 6.2 and 11.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import re
import time
from base64 import urlsafe_b64encode
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import TYPE_CHECKING, ClassVar, Final, Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from webbpulse.billing.core import (
    _METER,
    BillingError,
    BillingState,
    Entitlements,
    LimitKind,
    MeterAggregation,
    _aware,
    gauge_event_identifier,
    meter_event_identifier,
    window_start,
)
from webbpulse.dynamodb import ConditionFailed, TransactionCanceled, new_ulid, ttl_at
from webbpulse.metrics import emit
from webbpulse.pagination import iter_all
from webbpulse.tenancy.core import OrgContext, OrgId, parse_org_id, partition_key

if TYPE_CHECKING:
    from collections.abc import Awaitable

    import stripe
    from boto3.dynamodb.conditions import ConditionBase

    from webbpulse.dynamodb import Item, Repository

__all__ = [
    "DEFAULT_RESERVATION_TTL_SECONDS",
    "LEDGER_TTL_DAYS",
    "MAX_REPORT_AGE",
    "METERING_EXCEPTION_MAP",
    "USAGE_TTL_DAYS",
    "BatchSink",
    "ConcurrencyLimited",
    "Drift",
    "DynamoUsageCounter",
    "Meter",
    "MeterEventGateway",
    "MeteringError",
    "MeteringRuntime",
    "QuotaExceeded",
    "QuotaPeriod",
    "QuotaRefusal",
    "QuotaStatus",
    "QuotaWindowExceeded",
    "ReconcileSummary",
    "ReportSummary",
    "Reservation",
    "StripeMeterEventGateway",
    "UnknownMeter",
    "UsageAggregator",
    "UsageBatch",
    "UsageCounter",
    "UsageDirectory",
    "UsageEvent",
    "UsageReportIncomplete",
    "meter_index",
    "quota_period_bounds",
    "quota_status",
    "reconcile_usage_handler",
    "report_gauges_handler",
    "report_usage_handler",
    "require_quota",
    "reserve_quota",
    "usage_period",
]

_log = logging.getLogger(__name__)

USAGE_TTL_DAYS: Final = 400
"""How long hourly counters and gauges are kept."""

LEDGER_TTL_DAYS: Final = 400
"""The default retention of a ledger line."""

DEFAULT_RESERVATION_TTL_SECONDS: Final = 15 * 60
"""How long a reservation holds budget before the next `reserve` releases it."""

RESERVATION_RETENTION: Final = timedelta(days=2)
"""How long an expired reservation row outlives its expiry, so a late `settle` still counts once."""

MAX_REPORT_AGE: Final = timedelta(hours=20)
"""The oldest window the reporter sends: Stripe deduplicates identifiers for 24 hours."""

DEFAULT_REPORT_LOOKBACK_HOURS: Final = 3
"""How many closed hours each hourly run covers, so a missed run is caught up."""

_MAX_BATCH_IDS: Final = 256
"""How many batch ids one counter item holds before later batches go to its overflow items."""

_MAX_REMEMBERED_ITEMS: Final = 128
"""How many full counter items a `DynamoUsageCounter` remembers the batch ids of."""

_OVERFLOW: Final = "#"
_USAGE_ENTITY: Final = "USAGE"
_RESERVE_ENTITY: Final = "RESERVE"
_PK: Final = "pk"
_SK: Final = "sk"
_TTL: Final = "expires_at"
_VALUE: Final = "value"
_BATCH_IDS: Final = "batch_ids"
_HELD: Final = "held"
_RELEASED: Final = "released"
_SETTLE_WINDOW: Final = "settle_window"
_HELD_PREFIX: Final = "HELD#"
_REPORTED: Final = "reported"
_METRIC_NAMESPACE: Final = "WebbPulse/Metering"
_COUNT_PREFIX: Final = "COUNT#"
_SCOPE: Final = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

QuotaPeriod = Literal["hour", "day", "month"]
"""The UTC period a quota counts usage over."""

QuotaRefusal = Literal["payment_required", "rate_limited"]
"""How a `hard` limit refuses: the 402 `QuotaExceeded` or the 429 `QuotaWindowExceeded`."""


class MeteringError(BillingError):
    """Base class for every error the metering layer raises."""


class UnknownMeter(MeteringError, LookupError):
    """A meter name is not in the counter's meter catalogue."""


def _utcnow() -> datetime:
    """The current UTC time."""
    return datetime.now(UTC)


def _ledger_already_written(exc: TransactionCanceled) -> bool:
    """Whether `record`'s transaction was cancelled because its ledger line already exists.

    The ledger put is the transaction's first action, so its reason comes first. A conflict
    or throttle that leaves the ledger condition unfailed is not this, and is re-raised for
    the caller to retry.
    """
    first = exc.reasons[0] if exc.reasons else {}
    return first.get("Code") == "ConditionalCheckFailed"


def _hour_iso(moment: datetime) -> str:
    """An hour window start as a compact UTC ISO string, such as `2026-12-09T13:00:00Z`."""
    return window_start(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str) -> datetime:
    """Read an ISO timestamp written by this module, `Z` suffix included."""
    return _aware(datetime.fromisoformat(value.replace("Z", "+00:00")))


def usage_period(moment: datetime) -> str:
    """The billing month a moment falls in, as the usage partitions name it.

    Args:
        moment: Any aware time.

    Returns:
        `YYYY-MM` in UTC.

    Raises:
        ValueError: When `moment` is naive.
    """
    return _aware(moment).strftime("%Y-%m")


def quota_period_bounds(period: QuotaPeriod, moment: datetime) -> tuple[datetime, datetime]:
    """The UTC hour, day or month a moment falls in.

    Args:
        period: `hour`, `day` or `month`.
        moment: Any aware time.

    Returns:
        The period's start, inclusive, and its end, exclusive, which is when its quota resets.

    Raises:
        ValueError: When `moment` is naive.
    """
    hour = window_start(moment)
    if period == "hour":
        return hour, hour + timedelta(hours=1)
    day = hour.replace(hour=0)
    if period == "day":
        return day, day + timedelta(days=1)
    month = day.replace(day=1)
    if month.month == 12:
        return month, month.replace(year=month.year + 1, month=1)
    return month, month.replace(month=month.month + 1)


def _check_scope(value: str | None) -> str | None:
    """Hold a counter scope to a short key-safe token, or None for the org's own counter.

    Raises:
        ValueError: When the scope is empty, too long or holds a character outside
            `A-Z a-z 0-9 _ . : -`.
    """
    if value is not None and not _SCOPE.fullmatch(value):
        msg = "A scope is 1 to 128 characters of A-Z, a-z, 0-9, _, ., : or -."
        raise ValueError(msg)
    return value


def _count_stem(meter: str, scope: str | None) -> str:
    """The sort key prefix every hourly counter of one meter and scope starts with."""
    return f"{_COUNT_PREFIX}{meter}#" if scope is None else f"{_COUNT_PREFIX}{meter}@{scope}#"


def _overflow_slot(batch_id: str, depth: int) -> tuple[str, str]:
    """Where a batch id is held at one overflow depth.

    Each depth fans out sixteen ways on one more hex digit of the id's hash, so an id has one
    fixed path of items and a retry walks the same one.

    Args:
        batch_id: The batch id.
        depth: 0 for the hourly item, 1 for the overflow items it fills into, and so on.

    Returns:
        The suffix the item's sort key carries after the hour, and the token its `batch_ids`
        holds: the id itself on the hourly item, and a fixed 16 character digest below it.
    """
    if depth == 0:
        return "", batch_id
    digest = hashlib.sha256(batch_id.encode()).digest()
    return f"{_OVERFLOW}{digest.hex()[:depth]}", urlsafe_b64encode(digest[-12:]).decode()


def _previous_period(period: str) -> str:
    """The month before `period`, both `YYYY-MM`."""
    first = datetime.strptime(f"{period}-01", "%Y-%m-%d").replace(tzinfo=UTC)
    return usage_period(first - timedelta(days=1))


def _as_int(value: object) -> int:
    """A stored DynamoDB number as an `int`; anything else counts as zero."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int | Decimal):
        return int(value)
    return 0


class Meter(BaseModel):
    """One usage meter a product counts.

    Attributes:
        name: The meter, `<product>.<meter>`, such as `tf.run_minutes`.
        stripe_event_name: The `event_name` of the Stripe Billing Meter it reports to.
        aggregation: `sum` is counted hourly and reported hourly; `last` is a gauge
            reported daily and at period close.
        billed: False counts usage for quotas and budgets without ever reporting it.
        ledgered: Whether each event also keeps a ledger line; only TF and OMNI meters that
            cost WebbPulse money set it.
        ledger_ttl_days: How long a ledger line is kept.
        report_divisor: How many counted units make one reported unit, such as `1_000_000`
            to count bytes and bill megabytes. Above 1, each hour reports the month-to-date
            floor difference, so the remainder carries into the next hour; the remainder
            left at the month's end is not billed. Only a `sum` meter can set it.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    stripe_event_name: str = Field(min_length=1)
    aggregation: MeterAggregation
    billed: bool = True
    ledgered: bool = False
    ledger_ttl_days: int = Field(default=LEDGER_TTL_DAYS, ge=1)
    report_divisor: int = Field(default=1, ge=1)

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        """Hold `name` to `<product>.<meter>`."""
        if not _METER.fullmatch(value):
            msg = "A meter is named <product>.<meter>, lowercase."
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _check_ledger(self) -> Self:
        """Only a `sum` meter keeps ledger lines."""
        if self.ledgered and self.aggregation != "sum":
            msg = "Only a sum meter can be ledgered."
            raise ValueError(msg)
        if self.report_divisor != 1 and self.aggregation != "sum":
            msg = "Only a sum meter can set a report_divisor."
            raise ValueError(msg)
        return self


def meter_index(meters: Iterable[Meter]) -> Mapping[str, Meter]:
    """Index meters by name, refusing duplicates.

    Args:
        meters: The product's meters.

    Returns:
        Each meter by its name.

    Raises:
        ValueError: When two meters share a name.
    """
    index: dict[str, Meter] = {}
    for meter in meters:
        if meter.name in index:
            msg = f"Meter {meter.name} is declared twice."
            raise ValueError(msg)
        index[meter.name] = meter
    return index


class UsageEvent(BaseModel):
    """One occurrence of usage: the input of a ledgered meter.

    Attributes:
        org_id: The org.
        meter: The meter, `<product>.<meter>`.
        value: Whole units; the product picks the unit.
        idempotency_key: Unique per event, such as `<run_id>:<phase>` or `<turn_id>:<seq>`.
        occurred_at: When it happened; its month places the ledger line.
        dimensions: Extra attributes kept on the ledger line.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    meter: str
    value: int = Field(ge=0)
    idempotency_key: str = Field(min_length=1, max_length=256)
    occurred_at: datetime
    dimensions: Mapping[str, str] = Field(default_factory=dict)

    @field_validator("org_id")
    @classmethod
    def _check_org_id(cls, value: str) -> OrgId:
        """Hold `org_id` to the canonical ULID form."""
        return parse_org_id(value)

    @field_validator("occurred_at")
    @classmethod
    def _check_occurred_at(cls, value: datetime) -> datetime:
        """Hold `occurred_at` to an aware UTC time."""
        return _aware(value)


class UsageBatch(BaseModel):
    """Usage of one meter by one org, aggregated in process and written once.

    Attributes:
        org_id: The org.
        meter: The meter, `<product>.<meter>`.
        batch_id: Deterministic per flush: an ingest request id, an SQS batch id, or
            `<container>:<seq>`. A retry with the same id counts nothing.
        value: The summed value.
        event_count: How many events were summed.
        window_start: The hour the batch counts in, pinned so a retry lands on the same
            counter; None counts it in the hour it is written.
        scope: A finer counter under the org, such as a project id, counted apart from the
            org's own counter and never billed; None counts the org's counter.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    meter: str
    batch_id: str = Field(min_length=1, max_length=256)
    value: int = Field(ge=0)
    event_count: int = Field(ge=0)
    window_start: datetime | None = None
    scope: str | None = None

    @field_validator("org_id")
    @classmethod
    def _check_org_id(cls, value: str) -> OrgId:
        """Hold `org_id` to the canonical ULID form."""
        return parse_org_id(value)

    @field_validator("window_start")
    @classmethod
    def _check_window(cls, value: datetime | None) -> datetime | None:
        """Hold `window_start` to the start of an aware UTC hour."""
        return None if value is None else window_start(value)

    @field_validator("scope")
    @classmethod
    def _check_scope(cls, value: str | None) -> str | None:
        """Hold `scope` to a short key-safe token."""
        return _check_scope(value)


class Reservation(BaseModel):
    """Budget held by `reserve` until `settle` replaces it with actual usage.

    Attributes:
        reservation_id: A ULID, unique per reservation.
        org_id: The org.
        meter: The meter the budget is held on.
        amount: The amount held.
        period: The month, `YYYY-MM`, whose budget holds it.
        created_at: When it was reserved.
        expires_at: When the next `reserve` may release it unsettled.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    reservation_id: str
    org_id: OrgId
    meter: str
    amount: int = Field(ge=0)
    period: str
    created_at: datetime
    expires_at: datetime


class QuotaStatus(BaseModel):
    """An org's standing against one plan limit, as the frontend shows it.

    Attributes:
        meter: The meter.
        kind: The limit's kind.
        used: Usage so far this period, or current concurrency for a `queue` limit.
        limit: The effective allowance.
        remaining: What is left, never below zero.
        is_free: Whether the org is on the product's free plan.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    meter: str
    kind: LimitKind
    used: int
    limit: int
    remaining: int
    is_free: bool


class QuotaExceeded(MeteringError):
    """A `hard` limit or a budget cap refuses the work: HTTP 402."""

    status_code: ClassVar[int] = 402

    def __init__(self, status: QuotaStatus) -> None:
        """Carry the org's standing against the limit.

        Args:
            status: The quota status the frontend shows.
        """
        super().__init__(f"Quota exceeded on {status.meter}: {status.used} of {status.limit} used.")
        self.status = status

    def payload(self) -> dict[str, object]:
        """The response body detail, `is_free` included.

        Returns:
            The quota status as JSON-ready attributes.
        """
        return dict(self.status.model_dump(mode="json"))


class ConcurrencyLimited(MeteringError):
    """A `queue` limit is at its ceiling for a synchronous caller: HTTP 429."""

    status_code: ClassVar[int] = 429

    def __init__(self, status: QuotaStatus) -> None:
        """Carry the org's standing against the ceiling.

        Args:
            status: The quota status the frontend shows.
        """
        super().__init__(f"Concurrency limit reached on {status.meter}: {status.used} of {status.limit}.")
        self.status = status

    def payload(self) -> dict[str, object]:
        """The response body detail, `is_free` included.

        Returns:
            The quota status as JSON-ready attributes.
        """
        return dict(self.status.model_dump(mode="json"))


class QuotaWindowExceeded(MeteringError):
    """A `hard` limit refuses work until its period resets: HTTP 429 with `Retry-After`.

    `require_quota` raises it instead of `QuotaExceeded` only when asked with
    `refusal="rate_limited"`. The exception map gives the status alone; send `headers` with
    the response for the `Retry-After` value.
    """

    status_code: ClassVar[int] = 429

    def __init__(
        self, status: QuotaStatus, *, period: QuotaPeriod, scope: str | None, resets_at: datetime, now: datetime
    ) -> None:
        """Carry the standing, the scope, and when the period resets.

        Args:
            status: The quota status the frontend shows.
            period: The period the quota counts over.
            scope: The scope that was over its allowance, or None for the org.
            resets_at: When the period ends and the quota resets, aware.
            now: The moment of the refusal, aware.
        """
        where = "the org" if scope is None else f"scope {scope}"
        super().__init__(
            f"Quota exceeded on {status.meter} for {where}: {status.used} of {status.limit} used this {period}."
        )
        self.status = status
        self.period: QuotaPeriod = period
        self.scope = scope
        self.resets_at = _aware(resets_at)
        self.retry_after_seconds = max(1, math.ceil((self.resets_at - _aware(now)).total_seconds()))

    @property
    def headers(self) -> dict[str, str]:
        """The response headers: `Retry-After` in whole seconds until the reset."""
        return {"Retry-After": str(self.retry_after_seconds)}

    def payload(self) -> dict[str, object]:
        """The response body detail: the quota status plus the period, scope and reset.

        Returns:
            The quota status as JSON-ready attributes, with `period`, `scope`, `resets_at`
            and `retry_after`.
        """
        return {
            **self.status.model_dump(mode="json"),
            "period": self.period,
            "scope": self.scope,
            "resets_at": self.resets_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "retry_after": self.retry_after_seconds,
        }


METERING_EXCEPTION_MAP: Final[Mapping[type[BaseException], int]] = {
    QuotaExceeded: QuotaExceeded.status_code,
    ConcurrencyLimited: ConcurrencyLimited.status_code,
    QuotaWindowExceeded: QuotaWindowExceeded.status_code,
}
"""The statuses to pass as `exception_map` to `webbpulse.http`."""


class BatchSink(Protocol):
    """Where `UsageAggregator` writes its batches; every `UsageCounter` is one."""

    async def add(self, batch: UsageBatch) -> bool:
        """Count a batch once; False when its batch id was already counted."""
        ...


class UsageCounter(Protocol):
    """Where usage is counted: batched hourly counters, ledger lines, gauges and budgets."""

    async def add(self, batch: UsageBatch) -> bool:
        """Count a batch once; False when its batch id was already counted."""
        ...

    async def record(self, event: UsageEvent) -> bool:
        """Write a ledgered event's ledger line, then count it; False when already counted."""
        ...

    async def set_gauge(self, org_id: OrgId, meter: str, value: int) -> None:
        """Store the latest snapshot of a `last` meter."""
        ...

    async def total(self, org_id: OrgId, meter: str, period: str) -> int:
        """The month's total of a `sum` meter, or the gauge of a `last` meter."""
        ...

    async def window_total(self, org_id: OrgId, meter: str, window: datetime) -> int:
        """One hourly counter's value."""
        ...

    async def hourly_totals(
        self, org_id: OrgId, meter: str, start: datetime, end: datetime, *, scope: str | None = None
    ) -> Mapping[datetime, int]:
        """Every non-empty hourly counter from `start`, inclusive, to `end`, exclusive."""
        ...

    async def period_total(
        self, org_id: OrgId, meter: str, *, period: QuotaPeriod, at: datetime, scope: str | None = None
    ) -> int:
        """The total of the hour, UTC day or month `at` falls in, for the org or one scope."""
        ...

    async def gauge(self, org_id: OrgId, meter: str, period: str) -> int | None:
        """The month's gauge, carried forward from the month before; None when never set."""
        ...

    async def reserve(
        self,
        ctx: OrgContext,
        meter: str,
        amount: int,
        *,
        limit: int | None,
        is_free: bool = False,
        ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
    ) -> Reservation:
        """Hold `amount` against `limit`; raises `QuotaExceeded` when it would cross it."""
        ...

    async def settle(self, reservation: Reservation, actual: int) -> None:
        """Count the actual usage once and release the hold."""
        ...


class UsageDirectory(Protocol):
    """The parts of the org directory the reporters read and write."""

    async def metered_org_ids(self) -> Sequence[OrgId]:
        """Every org with a metered Stripe subscription item."""
        ...

    async def get_billing(self, org_id: OrgId) -> Mapping[str, object] | None:
        """The org's stored billing state."""
        ...

    async def put_usage_report(self, meter: str, window_start: datetime, report: Mapping[str, object]) -> None:
        """Record the reporter's progress for one meter window."""
        ...

    async def get_usage_report(self, meter: str, window_start: datetime) -> Mapping[str, object] | None:
        """The reporter's progress for one meter window."""
        ...


class MeterEventGateway(Protocol):
    """The Stripe Billing Meter calls the reporters make."""

    def send_meter_event(
        self, *, event_name: str, customer_id: str, value: int, identifier: str, timestamp: datetime
    ) -> None:
        """Send one meter event; a duplicate identifier is not an error."""
        ...

    def meter_event_total(self, *, event_name: str, customer_id: str, start: datetime, end: datetime) -> int:
        """Stripe's aggregated value of a customer's meter events from `start` to `end`."""
        ...


class StripeMeterEventGateway:
    """`MeterEventGateway` over a `stripe.StripeClient`.

    The meter id a summary needs is found by `event_name` among the account's meters and
    cached for the life of the gateway.
    """

    def __init__(self, client: stripe.StripeClient) -> None:
        """Wrap a configured client.

        Args:
            client: The Stripe client, from `webbpulse.integrations.stripe.stripe_client`.
        """
        self.client = client
        self._meter_ids: dict[str, str] = {}

    def send_meter_event(
        self, *, event_name: str, customer_id: str, value: int, identifier: str, timestamp: datetime
    ) -> None:
        """Send one meter event.

        Args:
            event_name: The meter's event name.
            customer_id: The Stripe customer.
            value: The whole-unit value.
            identifier: The event identifier Stripe deduplicates on.
            timestamp: When the usage happened, aware.

        Raises:
            stripe.StripeError: When Stripe refuses the event for any reason but a duplicate
                identifier.
        """
        import stripe  # noqa: PLC0415

        try:
            self.client.v1.billing.meter_events.create(
                params={
                    "event_name": event_name,
                    "payload": {"stripe_customer_id": customer_id, "value": str(value)},
                    "identifier": identifier,
                    "timestamp": int(_aware(timestamp).timestamp()),
                }
            )
        except stripe.InvalidRequestError as exc:
            if "duplicate" not in (exc.code or ""):
                raise
            _log.info("Stripe already has meter event %s", identifier)

    def _meter_id(self, event_name: str) -> str:
        """The id of the meter with `event_name`.

        Raises:
            UnknownMeter: When the account has no such meter.
        """
        cached = self._meter_ids.get(event_name)
        if cached is not None:
            return cached
        for meter in self.client.v1.billing.meters.list(params={"limit": 100}).auto_paging_iter():
            self._meter_ids[meter.event_name] = meter.id
        found = self._meter_ids.get(event_name)
        if found is None:
            msg = f"No Stripe meter has event_name {event_name!r}."
            raise UnknownMeter(msg)
        return found

    def meter_event_total(self, *, event_name: str, customer_id: str, start: datetime, end: datetime) -> int:
        """Stripe's aggregated value of a customer's meter events in a time range.

        Args:
            event_name: The meter's event name.
            customer_id: The Stripe customer.
            start: The aware start, inclusive.
            end: The aware end, exclusive.

        Returns:
            The sum of the summaries' aggregated values.

        Raises:
            UnknownMeter: When no meter has `event_name`.
        """
        meter_id = self._meter_id(event_name)
        summaries = self.client.v1.billing.meters.event_summaries.list(
            meter_id,
            params={
                "customer": customer_id,
                "start_time": int(_aware(start).timestamp()),
                "end_time": int(_aware(end).timestamp()),
            },
        )
        return int(sum(summary.aggregated_value for summary in summaries.auto_paging_iter()))


class DynamoUsageCounter:
    """`UsageCounter` over one org-scoped DynamoDB table keyed `pk` and `sk`.

    Items, every one with a TTL on `expires_at`:

    - `<org_id>#USAGE#<YYYY-MM>` / `COUNT#<meter>#<window_start>`: an hourly counter, with
      `value` and the `batch_ids` string set, which stops growing at a fixed count.
    - `<org_id>#USAGE#<YYYY-MM>` / `COUNT#<meter>#<window_start>#<hash prefix>`: an overflow
      counter for batches that arrived once the hourly item was full, with the same
      attributes and `batch_ids` holding digests. An hour's usage is the sum of its hourly
      item and its overflow items. Scoped counters overflow the same way.
    - `<org_id>#USAGE#<YYYY-MM>` / `COUNT#<meter>@<scope>#<window_start>`: a scoped hourly
      counter, such as a project's, kept apart from the org's so its totals never include it.
    - `<org_id>#USAGE#<YYYY-MM>` / `GAUGE#<meter>`: a gauge's latest snapshot.
    - `<org_id>#USAGE#<YYYY-MM>` / `LEDGER#<meter>#<idempotency_key>`: a ledger line, for
      ledgered meters only; its month is the event's.
    - `<org_id>#RESERVE#<meter>` / `HELD#<YYYY-MM>`: the budget held by open reservations.
    - `<org_id>#RESERVE#<meter>` / `<reservation_id>`: one reservation.

    Only `record` writes transactionally, putting the ledger line and adding to the counter
    together; every other write is a single item write. `total` and `period_total` cache the
    period's closed hours until the hour turns and the open hour for `total_cache_seconds`;
    `reserve` always reads the open hour, and `hourly_totals` never caches.
    """

    def __init__(
        self,
        repository: Repository,
        meters: Iterable[Meter],
        *,
        clock: Callable[[], datetime] = _utcnow,
        total_cache_seconds: float = 60.0,
    ) -> None:
        """Bind the table and the product's meters.

        Args:
            repository: The repository over the org-scoped table.
            meters: Every meter the product counts.
            clock: The current UTC time; tests pass a fixed one.
            total_cache_seconds: How long `total` reuses the open hour's value.
        """
        self.repository = repository
        self.meters = meter_index(meters)
        self._clock = clock
        self._cache_seconds = total_cache_seconds
        self._closed: dict[tuple[OrgId, str, str], tuple[datetime, int]] = {}
        self._open: dict[tuple[OrgId, str], tuple[datetime, int]] = {}
        self._full: dict[tuple[OrgId, str], frozenset[str]] = {}

    def meter(self, name: str) -> Meter:
        """The meter called `name`.

        Args:
            name: The meter's name.

        Returns:
            The meter.

        Raises:
            UnknownMeter: When the counter does not know it.
        """
        meter = self.meters.get(name)
        if meter is None:
            msg = f"Unknown meter {name!r}."
            raise UnknownMeter(msg)
        return meter

    def _sum_meter(self, name: str) -> Meter:
        """The `sum` meter called `name`, refusing a gauge."""
        meter = self.meter(name)
        if meter.aggregation != "sum":
            msg = f"{name} is a gauge; use set_gauge."
            raise MeteringError(msg)
        return meter

    @staticmethod
    def _usage_pk(org_id: OrgId, period: str) -> str:
        """The partition of an org's usage items for one month."""
        return partition_key(org_id, _USAGE_ENTITY, period)

    @staticmethod
    def _reserve_pk(org_id: OrgId, meter: str) -> str:
        """The partition of an org's reservations on one meter."""
        return partition_key(org_id, _RESERVE_ENTITY, meter)

    def _count_key(self, org_id: OrgId, meter: str, window: datetime, scope: str | None = None) -> dict[str, str]:
        """The key of one hourly counter, the org's or one scope's."""
        return {
            _PK: self._usage_pk(org_id, usage_period(window)),
            _SK: f"{_count_stem(meter, scope)}{_hour_iso(window)}",
        }

    def _gauge_key(self, org_id: OrgId, meter: str, period: str) -> dict[str, str]:
        """The key of one month's gauge."""
        return {_PK: self._usage_pk(org_id, period), _SK: f"GAUGE#{meter}"}

    async def add(self, batch: UsageBatch) -> bool:
        """Count a batch with a conditional `UpdateItem ADD`.

        The value and the batch id land in one item write, so a batch is counted exactly once
        however often it is retried. An item that already holds its limit of batch ids takes
        no more, and the batch moves on to the next overflow item on its id's path. A full
        item never changes its ids again, so they are remembered and later batches skip it
        without a request.

        Args:
            batch: The batch.

        Returns:
            True when counted, False when its batch id was already counted in that hour.

        Raises:
            UnknownMeter: When the meter is unknown.
            MeteringError: When the meter is a gauge.
        """
        self._sum_meter(batch.meter)
        window = batch.window_start or window_start(self._clock())
        hour_key = self._count_key(batch.org_id, batch.meter, window, batch.scope)
        depth = 0
        while True:
            suffix, token = _overflow_slot(batch.batch_id, depth)
            key = {**hour_key, _SK: f"{hour_key[_SK]}{suffix}"}
            held = self._full.get((batch.org_id, key[_SK]))
            if held is None:
                if await self._add_to_item(batch, key, window, token):
                    self._open.pop((batch.org_id, hour_key[_SK]), None)
                    return True
                held = await self._held_batch_ids(batch.org_id, key)
            if token in held:
                return False
            if len(held) >= _MAX_BATCH_IDS:
                depth += 1

    async def _add_to_item(self, batch: UsageBatch, key: dict[str, str], window: datetime, token: str) -> bool:
        """Add a batch to one counter item, unless the item holds its token or is full.

        Args:
            batch: The batch.
            key: The counter item's key.
            window: The hour the batch counts in.
            token: What `batch_ids` holds for the batch on this item.

        Returns:
            True when counted, False when the item refused it.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        ids = Attr(_BATCH_IDS)
        try:
            await asyncio.to_thread(
                self.repository.update,
                key,
                update_expression="SET #ttl = :ttl, #org = :org, #meter = :meter ADD #value :n, #ids :ids",
                expression_names={
                    "#ttl": _TTL,
                    "#org": "org_id",
                    "#meter": "meter",
                    "#value": _VALUE,
                    "#ids": _BATCH_IDS,
                },
                expression_values={
                    ":ttl": ttl_at(window + timedelta(days=USAGE_TTL_DAYS)),
                    ":org": batch.org_id,
                    ":meter": batch.meter,
                    ":n": batch.value,
                    ":ids": {token},
                },
                condition=ids.not_exists() | (~ids.contains(token) & ids.size().lt(_MAX_BATCH_IDS)),
            )
        except ConditionFailed:
            return False
        return True

    async def _held_batch_ids(self, org_id: OrgId, key: dict[str, str]) -> frozenset[str]:
        """The batch ids one counter item holds, remembered once the item is full.

        Args:
            org_id: The org.
            key: The counter item's key.

        Returns:
            The item's `batch_ids`, empty when it has none.
        """
        item = await asyncio.to_thread(self.repository.get, key, consistent=True)
        stored = item.get(_BATCH_IDS) if item is not None else None
        held = frozenset(str(entry) for entry in stored) if isinstance(stored, set | frozenset) else frozenset[str]()
        if len(held) >= _MAX_BATCH_IDS:
            while len(self._full) >= _MAX_REMEMBERED_ITEMS:
                self._full.pop(next(iter(self._full)), None)
            self._full[(org_id, key[_SK])] = held
        return held

    async def _hour_total(self, org_id: OrgId, period: str, hour_sk: str) -> int:
        """One hour's usage: its hourly item and any overflow items, in one consistent query.

        Args:
            org_id: The org.
            period: The month the hour is in, `YYYY-MM`.
            hour_sk: The hourly item's sort key.

        Returns:
            The counted value, zero when nothing was counted.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        condition = Key(_PK).eq(self._usage_pk(org_id, period)) & Key(_SK).begins_with(hour_sk)
        items = await asyncio.to_thread(self._aggregate_query, condition)
        return sum(_as_int(item.get(_VALUE)) for item in items)

    async def record(self, event: UsageEvent) -> bool:
        """Write a ledger line for a ledgered event and count it, in one transaction.

        The ledger put is conditioned on the line not existing, and the counter update adds
        the value without touching `batch_ids`, so the counter item stays small however many
        events an org sends in an hour. A retry, even in a later hour, fails the ledger
        condition and the whole transaction counts nothing.

        Args:
            event: The event.

        Returns:
            True when counted, False when the event was already counted.

        Raises:
            UnknownMeter: When the meter is unknown.
            MeteringError: When the meter is not ledgered.
            TransactionCanceled: When the transaction was cancelled for any reason other
                than the ledger line already existing, such as a `TransactionConflict` a
                retry can clear.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        meter = self._sum_meter(event.meter)
        if not meter.ledgered:
            msg = f"{meter.name} is not ledgered; aggregate it with UsageAggregator."
            raise MeteringError(msg)
        now = self._clock()
        window = window_start(now)
        item: Item = {
            _PK: self._usage_pk(event.org_id, usage_period(event.occurred_at)),
            _SK: f"LEDGER#{meter.name}#{event.idempotency_key}",
            "org_id": event.org_id,
            "meter": meter.name,
            _VALUE: event.value,
            "idempotency_key": event.idempotency_key,
            "occurred_at": event.occurred_at.isoformat(),
            "window_start": _hour_iso(window),
            "dimensions": dict(event.dimensions),
            _TTL: ttl_at(now + timedelta(days=meter.ledger_ttl_days)),
        }
        actions = [
            self.repository.put_action(item, condition=Attr(_PK).not_exists()),
            self.repository.update_action(
                self._count_key(event.org_id, meter.name, window),
                update_expression="SET #ttl = :ttl, #org = :org, #meter = :meter ADD #value :n",
                expression_names={"#ttl": _TTL, "#org": "org_id", "#meter": "meter", "#value": _VALUE},
                expression_values={
                    ":ttl": ttl_at(window + timedelta(days=USAGE_TTL_DAYS)),
                    ":org": event.org_id,
                    ":meter": meter.name,
                    ":n": event.value,
                },
            ),
        ]
        try:
            await asyncio.to_thread(self.repository.transact_write, actions)
        except TransactionCanceled as exc:
            if _ledger_already_written(exc):
                return False
            raise
        self._open.pop((event.org_id, self._count_key(event.org_id, meter.name, window)[_SK]), None)
        return True

    async def set_gauge(self, org_id: OrgId, meter: str, value: int) -> None:
        """Store the latest snapshot of a `last` meter for the current month.

        Args:
            org_id: The org.
            meter: The gauge meter.
            value: The snapshot.

        Raises:
            UnknownMeter: When the meter is unknown.
            MeteringError: When the meter is a `sum` meter.
        """
        if self.meter(meter).aggregation != "last":
            msg = f"{meter} is a sum meter; count it with add or record."
            raise MeteringError(msg)
        now = self._clock()
        item: Item = {
            **self._gauge_key(parse_org_id(org_id), meter, usage_period(now)),
            "org_id": org_id,
            "meter": meter,
            _VALUE: value,
            "updated_at": now.isoformat(),
            _TTL: ttl_at(now + timedelta(days=USAGE_TTL_DAYS)),
        }
        await asyncio.to_thread(self.repository.put, item)

    async def gauge(self, org_id: OrgId, meter: str, period: str) -> int | None:
        """The month's gauge, carried forward from the month before when it is unset.

        A gauge that does not change is written once, so the first read in a new month
        copies the previous month's snapshot forward. The daily reporter keeps the chain.

        Args:
            org_id: The org.
            meter: The gauge meter.
            period: The month, `YYYY-MM`.

        Returns:
            The snapshot, or None when it was never set in either month.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        key = self._gauge_key(org_id, meter, period)
        item = await asyncio.to_thread(self.repository.get, key, consistent=True)
        if item is not None:
            return _as_int(item.get(_VALUE))
        previous = await asyncio.to_thread(
            self.repository.get, self._gauge_key(org_id, meter, _previous_period(period)), consistent=True
        )
        if previous is None:
            return None
        value = _as_int(previous.get(_VALUE))
        carried: Item = {
            **key,
            "org_id": org_id,
            "meter": meter,
            _VALUE: value,
            "updated_at": previous.get("updated_at", ""),
            _TTL: ttl_at(self._clock() + timedelta(days=USAGE_TTL_DAYS)),
        }
        try:
            await asyncio.to_thread(self.repository.put, carried, condition=Attr(_PK).not_exists())
        except ConditionFailed:
            fresh = await asyncio.to_thread(self.repository.get, key, consistent=True)
            return _as_int(fresh.get(_VALUE)) if fresh is not None else value
        return value

    async def window_total(self, org_id: OrgId, meter: str, window: datetime) -> int:
        """One hour's counted value, overflow items included.

        Args:
            org_id: The org.
            meter: The `sum` meter.
            window: Any aware time in the hour.

        Returns:
            The counted value, zero when nothing was counted.
        """
        return await self._hour_total(org_id, usage_period(window), self._count_key(org_id, meter, window)[_SK])

    async def total(self, org_id: OrgId, meter: str, period: str) -> int:
        """The month's total of a `sum` meter, or the gauge of a `last` meter.

        Args:
            org_id: The org.
            meter: The meter.
            period: The month, `YYYY-MM`.

        Returns:
            The total, zero when nothing was counted.

        Raises:
            UnknownMeter: When the meter is unknown.
        """
        return await self._total(org_id, meter, period, fresh=False)

    async def _total(self, org_id: OrgId, meter: str, period: str, *, fresh: bool) -> int:
        """The month's total, reading the open hour afresh when `fresh` is set."""
        if self.meter(meter).aggregation == "last":
            return await self.gauge(org_id, meter, period) or 0
        return await self._prefix_total(org_id, period, _count_stem(meter, None), "", fresh=fresh)

    async def _prefix_total(self, org_id: OrgId, period: str, stem: str, within: str, *, fresh: bool) -> int:
        """The sum of one month's hourly counters of one stem whose hour starts with `within`.

        The closed hours are cached until the hour turns and the open hour for
        `total_cache_seconds`, unless `fresh` is set.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        now = self._clock()
        current = window_start(now)
        prefix = f"{stem}{within}"
        current_sk = f"{stem}{_hour_iso(current)}"
        open_sk = current_sk if usage_period(current) == period and current_sk.startswith(prefix) else None
        closed_key = (org_id, period, prefix)
        cached = self._closed.get(closed_key)
        if cached is not None and cached[0] == current:
            closed = cached[1]
        elif open_sk == prefix:
            closed = 0
        else:
            condition = Key(_PK).eq(self._usage_pk(org_id, period)) & Key(_SK).begins_with(prefix)
            items = await asyncio.to_thread(self._aggregate_query, condition)
            closed = sum(
                _as_int(item.get(_VALUE)) for item in items if open_sk is None or not str(item[_SK]).startswith(open_sk)
            )
            self._closed[closed_key] = (current, closed)
        if open_sk is None:
            return closed
        open_key = (org_id, open_sk)
        remembered = self._open.get(open_key)
        if not fresh and remembered is not None and (now - remembered[0]).total_seconds() < self._cache_seconds:
            return closed + remembered[1]
        value = await self._hour_total(org_id, period, open_sk)
        self._open[open_key] = (now, value)
        return closed + value

    async def period_total(
        self, org_id: OrgId, meter: str, *, period: QuotaPeriod, at: datetime, scope: str | None = None
    ) -> int:
        """The total of the UTC hour, day or month `at` falls in, for the org or one scope.

        A day or an hour is read with one query on the month's partition, never one read per
        hour. A `last` meter has no period and returns the month's gauge.

        Args:
            org_id: The org.
            meter: The meter.
            period: `hour`, `day` or `month`.
            at: Any aware time in the period.
            scope: The scope whose counters are read, or None for the org's.

        Returns:
            The total, zero when nothing was counted.

        Raises:
            UnknownMeter: When the meter is unknown.
            MeteringError: When a scope is asked of a `last` meter.
            ValueError: When `scope` is malformed or `at` is naive.
        """
        found = self.meter(meter)
        start, _ = quota_period_bounds(period, at)
        month = usage_period(start)
        if found.aggregation == "last":
            if scope is not None:
                msg = f"{meter} is a gauge; gauges have no scope."
                raise MeteringError(msg)
            return await self.gauge(org_id, meter, month) or 0
        if period == "month":
            within = ""
        elif period == "day":
            within = start.strftime("%Y-%m-%dT")
        else:
            within = _hour_iso(start)
        return await self._prefix_total(org_id, month, _count_stem(meter, _check_scope(scope)), within, fresh=False)

    async def hourly_totals(
        self, org_id: OrgId, meter: str, start: datetime, end: datetime, *, scope: str | None = None
    ) -> Mapping[datetime, int]:
        """Every non-empty hourly counter from `start`, inclusive, to `end`, exclusive.

        Reads one query per month the range touches, uncached.

        Args:
            org_id: The org.
            meter: The `sum` meter.
            start: The first hour, aware; a time inside an hour starts at that hour.
            end: The end, aware and exclusive.
            scope: The scope whose counters are read, or None for the org's.

        Returns:
            Each hour's start mapped to its counted value; hours with nothing counted are
            left out.

        Raises:
            UnknownMeter: When the meter is unknown.
            MeteringError: When the meter is a gauge.
            ValueError: When `end` is not after `start`, `scope` is malformed or a time is naive.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        self._sum_meter(meter)
        first = window_start(start)
        if _aware(end) <= _aware(start):
            msg = "hourly_totals needs an end after its start."
            raise ValueError(msg)
        last = window_start(_aware(end) - timedelta(microseconds=1))
        stem = _count_stem(meter, _check_scope(scope))
        low, high = f"{stem}{_hour_iso(first)}", f"{stem}{_hour_iso(last)}{_OVERFLOW}~"
        totals: dict[datetime, int] = {}
        month = quota_period_bounds("month", first)[0]
        while month <= last:
            condition = Key(_PK).eq(self._usage_pk(org_id, usage_period(month))) & Key(_SK).between(low, high)
            for item in await asyncio.to_thread(self._aggregate_query, condition):
                value = _as_int(item.get(_VALUE))
                if value:
                    hour = _parse_iso(str(item[_SK])[len(stem) :].partition(_OVERFLOW)[0])
                    totals[hour] = totals.get(hour, 0) + value
            month = quota_period_bounds("month", month)[1]
        return totals

    def _aggregate_query(self, condition: ConditionBase) -> list[Item]:
        """Every item a key condition matches, read consistently for a client-side sum."""
        return list(iter_all(self.repository.query_pages(condition, consistent=True), reason="client-side-aggregate"))

    async def _release_expired(self, org_id: OrgId, meter: str, now: datetime) -> None:
        """Release every unsettled reservation on a meter whose hold has expired."""
        from boto3.dynamodb.conditions import Attr, Key  # noqa: PLC0415

        pk = self._reserve_pk(org_id, meter)
        items = await asyncio.to_thread(
            lambda: list(
                iter_all(self.repository.query_pages(Key(_PK).eq(pk), consistent=True), reason="cleanup-sweep")
            )
        )
        for item in items:
            sk = str(item.get(_SK, ""))
            if sk.startswith(_HELD_PREFIX) or item.get(_RELEASED):
                continue
            expires = item.get("hold_expires_at")
            if not isinstance(expires, str) or _parse_iso(expires) > now:
                continue
            try:
                await asyncio.to_thread(
                    self.repository.update,
                    {_PK: pk, _SK: sk},
                    update_expression="SET #released = :yes",
                    expression_names={"#released": _RELEASED},
                    expression_values={":yes": True},
                    condition=Attr(_PK).exists() & Attr(_RELEASED).not_exists(),
                )
            except ConditionFailed:
                continue
            await self._adjust_held(org_id, meter, str(item.get("period", "")), -_as_int(item.get("amount")))

    async def _adjust_held(self, org_id: OrgId, meter: str, period: str, delta: int) -> None:
        """Move the held budget of one month by `delta`, without a condition."""
        await asyncio.to_thread(
            self.repository.update,
            {_PK: self._reserve_pk(org_id, meter), _SK: f"{_HELD_PREFIX}{period}"},
            update_expression="ADD #held :delta",
            expression_names={"#held": _HELD},
            expression_values={":delta": delta},
        )

    async def reserve(
        self,
        ctx: OrgContext,
        meter: str,
        amount: int,
        *,
        limit: int | None,
        is_free: bool = False,
        ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
    ) -> Reservation:
        """Hold `amount` of budget with one conditional write that fails past the limit.

        Expired holds are released first. Then the month's held budget is raised by
        `amount` only while held plus used plus `amount` stays within `limit`, so concurrent
        callers cannot both pass, and the overshoot is at most one call's actual usage.

        Args:
            ctx: The request's org context.
            meter: The `sum` meter the budget is on.
            amount: The estimated usage.
            limit: The cap for the month, or None for no cap.
            is_free: Whether the org is on the free plan, for the refusal's payload.
            ttl_seconds: How long the hold lasts unsettled.

        Returns:
            The reservation to settle.

        Raises:
            QuotaExceeded: When the hold would cross `limit`.
            ValueError: When `amount` is negative or `ttl_seconds` is not positive.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        if amount < 0 or ttl_seconds <= 0:
            msg = "A reservation needs a non-negative amount and a positive TTL."
            raise ValueError(msg)
        self._sum_meter(meter)
        org_id = ctx.org_id
        now = self._clock()
        period = usage_period(now)
        await self._release_expired(org_id, meter, now)
        used = await self._total(org_id, meter, period, fresh=True)
        pk = self._reserve_pk(org_id, meter)

        def refusal(held: int) -> QuotaExceeded:
            """The refusal, with the standing the frontend shows."""
            cap = limit or 0
            return QuotaExceeded(
                QuotaStatus(
                    meter=meter,
                    kind="hard",
                    used=used + held,
                    limit=cap,
                    remaining=max(cap - used - held, 0),
                    is_free=is_free,
                )
            )

        condition = None
        if limit is not None:
            room = limit - used - amount
            if room < 0:
                raise refusal(0)
            condition = Attr(_HELD).not_exists() | Attr(_HELD).lte(room)
        held_key = {_PK: pk, _SK: f"{_HELD_PREFIX}{period}"}
        try:
            await asyncio.to_thread(
                self.repository.update,
                held_key,
                update_expression="SET #ttl = :ttl ADD #held :amount",
                expression_names={"#ttl": _TTL, "#held": _HELD},
                expression_values={
                    ":ttl": ttl_at(now + timedelta(days=USAGE_TTL_DAYS)),
                    ":amount": amount,
                },
                condition=condition,
            )
        except ConditionFailed as exc:
            current = await asyncio.to_thread(self.repository.get, held_key, consistent=True)
            raise refusal(_as_int(current.get(_HELD)) if current is not None else 0) from exc
        reservation = Reservation(
            reservation_id=new_ulid(now),
            org_id=org_id,
            meter=meter,
            amount=amount,
            period=period,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
        await asyncio.to_thread(
            self.repository.put,
            {
                _PK: pk,
                _SK: reservation.reservation_id,
                "amount": amount,
                "period": period,
                "hold_expires_at": reservation.expires_at.isoformat(),
                _TTL: ttl_at(reservation.expires_at + RESERVATION_RETENTION),
            },
        )
        return reservation

    async def settle(self, reservation: Reservation, actual: int) -> None:
        """Count the actual usage once and release the reservation's hold.

        The hour the usage counts in is pinned on the reservation the first time, so a
        retried settle counts nothing more. A reservation already released as expired still
        has its usage counted, but its hold is not released twice.

        Args:
            reservation: The reservation `reserve` returned.
            actual: The actual usage, which may exceed the amount held.

        Raises:
            ValueError: When `actual` is negative.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        if actual < 0:
            msg = "Actual usage cannot be negative."
            raise ValueError(msg)
        key = {_PK: self._reserve_pk(reservation.org_id, reservation.meter), _SK: reservation.reservation_id}
        try:
            row = await asyncio.to_thread(
                self.repository.update,
                key,
                update_expression="SET #window = if_not_exists(#window, :window)",
                expression_names={"#window": _SETTLE_WINDOW},
                expression_values={":window": _hour_iso(self._clock())},
                condition=Attr(_PK).exists(),
                return_values="ALL_NEW",
            )
        except ConditionFailed:
            _log.warning("Reservation %s was already settled or has aged out", reservation.reservation_id)
            return
        stored = row.get(_SETTLE_WINDOW) if row is not None else None
        window = _parse_iso(stored) if isinstance(stored, str) else window_start(self._clock())
        await self.add(
            UsageBatch(
                org_id=reservation.org_id,
                meter=reservation.meter,
                batch_id=f"rsv:{reservation.reservation_id}",
                value=actual,
                event_count=1,
                window_start=window,
            )
        )
        try:
            await asyncio.to_thread(
                self.repository.delete, key, condition=Attr(_PK).exists() & Attr(_RELEASED).not_exists()
            )
        except ConditionFailed:
            await asyncio.to_thread(self.repository.delete, key)
            return
        await self._adjust_held(reservation.org_id, reservation.meter, reservation.period, -reservation.amount)


@dataclass
class UsageAggregator:
    """Sums usage in process and writes one `UsageBatch` per (org, meter, scope) on `flush`.

    Use one per ingest request or SQS batch, flushing at the end, or one per container,
    flushing when `due` turns true. Batch ids are `<source>:<seq>`, so `source` must be unique
    per request, batch or container. A flush that fails part way keeps its unwritten batches
    and writes them, with the same ids, on the next flush.

    Attributes:
        counter: Where batches are written.
        source: The request id, SQS batch id or container id the batch ids start with.
        max_window_seconds: How long usage may wait in process before `due` turns true.
        clock: A monotonic clock in seconds; tests pass their own.
    """

    counter: BatchSink
    source: str
    max_window_seconds: int = 60
    clock: Callable[[], float] = time.monotonic
    _sums: dict[tuple[OrgId, str, str | None], tuple[int, int]] = field(default_factory=dict, init=False)
    _pending: list[UsageBatch] = field(default_factory=list, init=False)
    _sequence: int = field(default=0, init=False)
    _opened: float | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        """Refuse an empty source or a non-positive window.

        Raises:
            ValueError: When `source` is empty or `max_window_seconds` is not positive.
        """
        if not self.source:
            msg = "An aggregator needs a source."
            raise ValueError(msg)
        if self.max_window_seconds <= 0:
            msg = "max_window_seconds must be positive."
            raise ValueError(msg)

    def add(self, org_id: OrgId, meter: str, value: int = 1, *, scope: str | None = None) -> None:
        """Count usage in process.

        A scoped count is a separate counter, not part of the org's: to count both, add twice.

        Args:
            org_id: The org.
            meter: The `sum` meter.
            value: Whole units, zero or more.
            scope: The scope to count, such as a project id, or None for the org's counter.

        Raises:
            ValueError: When `value` is negative or `scope` is malformed.
        """
        if value < 0:
            msg = "Usage cannot be negative."
            raise ValueError(msg)
        key = (parse_org_id(org_id), meter, _check_scope(scope))
        total, count = self._sums.get(key, (0, 0))
        self._sums[key] = (total + value, count + 1)
        if self._opened is None:
            self._opened = self.clock()

    @property
    def due(self) -> bool:
        """Whether usage has waited `max_window_seconds` or a failed flush left batches."""
        if self._pending:
            return True
        return self._opened is not None and self.clock() - self._opened >= self.max_window_seconds

    async def flush(self) -> Sequence[UsageBatch]:
        """Write the batches, first any left by a failed flush.

        Returns:
            The batches written by this call, duplicates included.

        Raises:
            Exception: Whatever the counter raised; the unwritten batches stay pending.
        """
        if not self._pending and self._sums:
            self._sequence += 1
            batch_id = f"{self.source}:{self._sequence}"
            self._pending = [
                UsageBatch(org_id=org_id, meter=meter, batch_id=batch_id, value=total, event_count=count, scope=scope)
                for (org_id, meter, scope), (total, count) in self._sums.items()
                if total > 0
            ]
            self._sums.clear()
            self._opened = None
        written: list[UsageBatch] = []
        while self._pending:
            batch = self._pending[0]
            if batch.window_start is None:
                batch = batch.model_copy(update={"window_start": window_start(_utcnow())})
                self._pending[0] = batch
            await self.counter.add(batch)
            self._pending.pop(0)
            written.append(batch)
        return written


class ReportSummary(BaseModel):
    """What one reporter run did.

    Attributes:
        windows: The windows covered, as ISO strings.
        sent: Meter events sent.
        already_reported: Org windows skipped because an earlier run reported them.
        zero: Org windows skipped because nothing was counted.
        no_customer: Org windows skipped because the org has no Stripe customer.
        failed: `<org_id>:<meter>:<window>` for every send that failed.
    """

    model_config = ConfigDict(extra="forbid")

    windows: list[str] = Field(default_factory=list)
    sent: int = 0
    already_reported: int = 0
    zero: int = 0
    no_customer: int = 0
    failed: list[str] = Field(default_factory=list)


class Drift(BaseModel):
    """A day on which Stripe disagrees with the counters for one org and meter.

    Attributes:
        org_id: The org.
        meter: The meter.
        day: The UTC day, `YYYY-MM-DD`.
        counted: What the hourly counters hold.
        reported: What the reporter sent.
        stripe: What Stripe's meter event summaries hold.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: OrgId
    meter: str
    day: str
    counted: int
    reported: int
    stripe: int


class ReconcileSummary(BaseModel):
    """What one reconciliation run found.

    Attributes:
        day: The UTC day reconciled.
        checked: Org and meter pairs compared.
        drifts: Every disagreement.
        failed: `<org_id>:<meter>` for every comparison that could not be made.
    """

    model_config = ConfigDict(extra="forbid")

    day: str
    checked: int = 0
    drifts: list[Drift] = Field(default_factory=list)
    failed: list[str] = Field(default_factory=list)


class UsageReportIncomplete(MeteringError):
    """A reporter run could not send every event; re-running it is safe."""

    def __init__(self, summary: ReportSummary) -> None:
        """Carry the run's summary.

        Args:
            summary: What the run did, failures included.
        """
        super().__init__(f"{len(summary.failed)} meter events failed: {', '.join(summary.failed[:10])}")
        self.summary = summary


@dataclass(frozen=True)
class MeteringRuntime:
    """What the scheduled metering handlers need; a product builds one per Lambda.

    Attributes:
        counter: The usage counter.
        directory: The org directory.
        gateway: The Stripe meter event gateway.
        meters: Every meter the product counts.
        clock: The current UTC time.
        lookback_hours: How many closed hours each hourly run covers.
        alarm: Called once per drift, beside the `UsageDrift` metric and the error log.
        metrics_enabled: Whether the handlers emit metrics.
    """

    counter: UsageCounter
    directory: UsageDirectory
    gateway: MeterEventGateway
    meters: Sequence[Meter]
    clock: Callable[[], datetime] = _utcnow
    lookback_hours: int = DEFAULT_REPORT_LOOKBACK_HOURS
    alarm: Callable[[Drift], None] | None = None
    metrics_enabled: bool = True

    def billed(self, aggregation: MeterAggregation) -> list[Meter]:
        """The billed meters with an aggregation.

        Args:
            aggregation: `sum` or `last`.

        Returns:
            The meters, in declaration order.
        """
        return [meter for meter in self.meters if meter.billed and meter.aggregation == aggregation]


def _event_time(event: Mapping[str, object], name: str) -> datetime | None:
    """An optional ISO time or date in the handler event."""
    value = event.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        msg = f"{name} must be an ISO string."
        raise ValueError(msg)  # noqa: TRY004
    if len(value) == 10:
        return datetime.combine(date.fromisoformat(value), datetime.min.time(), tzinfo=UTC)
    return _parse_iso(value)


def _reported(report: Mapping[str, object] | None) -> dict[str, int]:
    """The org values already sent for a window, from its progress item."""
    raw = report.get(_REPORTED) if report is not None else None
    if not isinstance(raw, Mapping):
        return {}
    return {str(org_id): _as_int(value) for org_id, value in raw.items()}


async def _customer_id(directory: UsageDirectory, org_id: OrgId) -> str | None:
    """The org's Stripe customer, from its billing state."""
    stored = await directory.get_billing(org_id)
    if stored is None:
        return None
    return BillingState.from_item(stored).stripe_customer_id


async def _require_customer_id(directory: UsageDirectory, org_id: OrgId) -> str:
    """The org's Stripe customer, which reconciliation cannot do without.

    Args:
        directory: The usage directory holding the org's billing state.
        org_id: The org to look up.

    Returns:
        The org's Stripe customer id.

    Raises:
        MeteringError: When the org has no Stripe customer.
    """
    customer = await _customer_id(directory, org_id)
    if customer is None:
        msg = "no Stripe customer"
        raise MeteringError(msg)
    return customer


async def _report_window(
    runtime: MeteringRuntime,
    orgs: Sequence[OrgId],
    meter: Meter,
    window: datetime,
    identify: Callable[[str, str, datetime], str],
    read: Callable[[OrgId], Awaitable[int | None]],
    summary: ReportSummary,
) -> None:
    """Send one meter's window for every org not yet reported, recording progress after each.

    Sends are sequential, so calls are serialised per customer and meter as Stripe requires.
    """
    progress = _reported(await runtime.directory.get_usage_report(meter.name, window))
    for org_id in orgs:
        if org_id in progress:
            summary.already_reported += 1
            continue
        value = await read(org_id)
        if value is None or (value == 0 and meter.aggregation == "sum"):
            summary.zero += 1
            continue
        event_identifier = identify(org_id, meter.name, window)
        try:
            customer = await _customer_id(runtime.directory, org_id)
            if customer is None:
                summary.no_customer += 1
                continue
            await asyncio.to_thread(
                runtime.gateway.send_meter_event,
                event_name=meter.stripe_event_name,
                customer_id=customer,
                value=value,
                identifier=event_identifier,
                timestamp=window,
            )
            progress[org_id] = value
            await runtime.directory.put_usage_report(
                meter.name, window, {_REPORTED: dict(progress), "event_name": meter.stripe_event_name}
            )
        except Exception:
            _log.exception("Meter event %s failed", event_identifier)
            summary.failed.append(event_identifier)
            continue
        summary.sent += 1


async def _divided_total(counter: UsageCounter, org_id: OrgId, meter: Meter, start: datetime, end: datetime) -> int:
    """The whole reporting units a meter's month-to-date total gained from `start` to `end`.

    Both ends lie in the month `start` falls in. The result is the floor of the month-to-date
    total through `end` less the floor through `start`, each divided by `report_divisor`, so
    the sub-unit remainder is carried into the next range instead of being dropped.
    """
    month_start = quota_period_bounds("month", start)[0]
    hours = await counter.hourly_totals(org_id, meter.name, month_start, end)
    before = sum(value for hour, value in hours.items() if hour < start)
    through = sum(hours.values())
    return through // meter.report_divisor - before // meter.report_divisor


def _finish(runtime: MeteringRuntime, summary: ReportSummary, kind: Literal["sum", "gauge"]) -> ReportSummary:
    """Emit the run's metrics and raise when any send failed."""
    emit(
        namespace=_METRIC_NAMESPACE,
        metrics={"MeterEventsSent": summary.sent, "MeterEventsFailed": len(summary.failed)},
        dimensions={"Report": kind},
        enabled=runtime.metrics_enabled,
    )
    if summary.failed:
        raise UsageReportIncomplete(summary)
    return summary


async def report_usage_handler(
    event: Mapping[str, object], context: object, *, runtime: MeteringRuntime
) -> ReportSummary:
    """Report closed hours of every billed `sum` meter to Stripe; scheduled hourly at :15.

    Walks only the `METERED` orgs and skips zero counters. Each run covers the last
    `lookback_hours` closed hours, so a missed run is caught up, and skips every org a
    previous run already reported for a window. A window older than `MAX_REPORT_AGE` is
    never sent. The identifier is `<org_id>:<meter>:<window_start>`, so a resend after a
    lost progress write is deduplicated by Stripe. A meter with a `report_divisor` above 1
    sends the hour's month-to-date floor difference in reporting units, which reads the
    month's hourly counters instead of one.

    Args:
        event: The scheduler event; `window_start`, an ISO time, reports one hour instead.
        context: The Lambda context, unused.
        runtime: The product's metering dependencies.

    Returns:
        What the run did.

    Raises:
        UsageReportIncomplete: When any send failed; re-running is safe.
        ValueError: When the requested window is open or older than `MAX_REPORT_AGE`.
    """
    now = runtime.clock()
    current = window_start(now)
    requested = _event_time(event, "window_start")
    if requested is not None:
        windows = [window_start(requested)]
    else:
        windows = [current - timedelta(hours=back) for back in range(runtime.lookback_hours, 0, -1)]
    for window in windows:
        if window >= current:
            msg = f"Window {_hour_iso(window)} is still open."
            raise ValueError(msg)
        if now - window > MAX_REPORT_AGE:
            msg = f"Window {_hour_iso(window)} is older than the Stripe identifier window allows."
            raise ValueError(msg)
    orgs = await runtime.directory.metered_org_ids()
    summary = ReportSummary(windows=[_hour_iso(window) for window in windows])
    for window in windows:
        for meter in runtime.billed("sum"):

            async def read(org_id: OrgId, meter: Meter = meter, window: datetime = window) -> int | None:
                """One org's counter for the window, in reporting units."""
                if meter.report_divisor == 1:
                    return await runtime.counter.window_total(org_id, meter.name, window)
                return await _divided_total(runtime.counter, org_id, meter, window, window + timedelta(hours=1))

            await _report_window(
                runtime,
                orgs,
                meter,
                window,
                meter_event_identifier,
                read,
                summary,
            )
    return _finish(runtime, summary, "sum")


async def report_gauges_handler(
    event: Mapping[str, object], context: object, *, runtime: MeteringRuntime
) -> ReportSummary:
    """Report every billed `last` gauge to Stripe; scheduled daily and at period close.

    Walks only the `METERED` orgs. A gauge never set is skipped; a gauge set to zero is
    sent, since the last value in the period is what Stripe bills. The identifier is
    `<org_id>:<meter>:<YYYY-MM-DD>`.

    Args:
        event: The scheduler event; `day`, `YYYY-MM-DD`, reports that day instead of today.
        context: The Lambda context, unused.
        runtime: The product's metering dependencies.

    Returns:
        What the run did.

    Raises:
        UsageReportIncomplete: When any send failed; re-running is safe.
    """
    requested = _event_time(event, "day")
    moment = requested if requested is not None else runtime.clock()
    day = _aware(moment).replace(hour=0, minute=0, second=0, microsecond=0)
    period = usage_period(day)
    orgs = await runtime.directory.metered_org_ids()
    summary = ReportSummary(windows=[day.date().isoformat()])
    for meter in runtime.billed("last"):

        async def read(org_id: OrgId, meter: Meter = meter) -> int | None:
            """One org's gauge for the day's month."""
            return await runtime.counter.gauge(org_id, meter.name, period)

        await _report_window(
            runtime,
            orgs,
            meter,
            day,
            gauge_event_identifier,
            read,
            summary,
        )
    return _finish(runtime, summary, "gauge")


async def reconcile_usage_handler(
    event: Mapping[str, object], context: object, *, runtime: MeteringRuntime
) -> ReconcileSummary:
    """Compare a day of counters with Stripe's meter event summaries; scheduled daily.

    Only orgs the reporter sent a delta for that day are compared, so idle, free and comp
    orgs cost nothing. Each drift is logged as an error, counted in the `UsageDrift`
    metric and passed to `runtime.alarm`. A meter with a `report_divisor` above 1 is
    compared in reporting units: the day's month-to-date floor difference.

    Args:
        event: The scheduler event; `day`, `YYYY-MM-DD`, reconciles that day instead of
            yesterday.
        context: The Lambda context, unused.
        runtime: The product's metering dependencies.

    Returns:
        What the run found.
    """
    requested = _event_time(event, "day")
    moment = requested if requested is not None else runtime.clock() - timedelta(days=1)
    day = _aware(moment).replace(hour=0, minute=0, second=0, microsecond=0)
    hours = [day + timedelta(hours=hour) for hour in range(24)]
    summary = ReconcileSummary(day=day.date().isoformat())
    for meter in runtime.billed("sum"):
        reported: dict[str, int] = {}
        for hour in hours:
            for org_id, value in _reported(await runtime.directory.get_usage_report(meter.name, hour)).items():
                reported[org_id] = reported.get(org_id, 0) + value
        for raw_org_id, sent in sorted(reported.items()):
            org_id = parse_org_id(raw_org_id)
            try:
                customer = await _require_customer_id(runtime.directory, org_id)
                if meter.report_divisor == 1:
                    counted = 0
                    for hour in hours:
                        counted += await runtime.counter.window_total(org_id, meter.name, hour)
                else:
                    counted = await _divided_total(runtime.counter, org_id, meter, day, day + timedelta(days=1))
                stripe_total = await asyncio.to_thread(
                    runtime.gateway.meter_event_total,
                    event_name=meter.stripe_event_name,
                    customer_id=customer,
                    start=day,
                    end=day + timedelta(days=1),
                )
            except Exception:
                _log.exception("Could not reconcile %s on %s", org_id, meter.name)
                summary.failed.append(f"{org_id}:{meter.name}")
                continue
            summary.checked += 1
            if stripe_total == counted:
                continue
            drift = Drift(
                org_id=org_id, meter=meter.name, day=summary.day, counted=counted, reported=sent, stripe=stripe_total
            )
            summary.drifts.append(drift)
            _log.error(
                "Usage drift for %s on %s, %s: counted %d, reported %d, Stripe %d",
                org_id,
                meter.name,
                summary.day,
                counted,
                sent,
                stripe_total,
            )
            if runtime.alarm is not None:
                runtime.alarm(drift)
    emit(
        namespace=_METRIC_NAMESPACE,
        metrics={"UsageDrift": len(summary.drifts), "ReconcileFailed": len(summary.failed)},
        enabled=runtime.metrics_enabled,
    )
    return summary


async def quota_status(
    ctx: OrgContext,
    counter: UsageCounter,
    entitlements: Entitlements,
    meter: str,
    *,
    now: datetime | None = None,
    period: QuotaPeriod = "month",
    scope: str | None = None,
    allowance: int | None = None,
) -> QuotaStatus | None:
    """An org's standing against a limit on a meter, for the frontend.

    By default the limit is the plan's and usage is the org's this month, read with
    `counter.total`. Any other `period` or a `scope` reads `counter.period_total` instead.

    Args:
        ctx: The request's org context.
        counter: The usage counter.
        entitlements: The org's entitlements.
        meter: The meter.
        now: The moment whose period is read; the current time by default.
        period: The UTC hour, day or month usage is counted over.
        scope: The scope whose usage is read, such as a project id, or None for the org's.
        allowance: An explicit `hard` cap, such as a project's daily quota, used in place of
            the plan's limit; None uses the plan's.

    Returns:
        The status, `is_free` included, or None when no allowance applies to the meter.

    Raises:
        ValueError: When `allowance` is negative.
    """
    kind: LimitKind
    if allowance is None:
        limit = entitlements.limit(meter)
        included = entitlements.limits.get(meter)
        if limit is None or included is None:
            return None
        kind, cap = limit.kind, included
    else:
        if allowance < 0:
            msg = "An allowance cannot be negative."
            raise ValueError(msg)
        kind, cap = "hard", allowance
    moment = now or _utcnow()
    if period == "month" and scope is None:
        used = await counter.total(ctx.org_id, meter, usage_period(moment))
    else:
        used = await counter.period_total(ctx.org_id, meter, period=period, at=moment, scope=scope)
    return QuotaStatus(
        meter=meter,
        kind=kind,
        used=used,
        limit=cap,
        remaining=max(cap - used, 0),
        is_free=entitlements.is_free,
    )


async def require_quota(
    ctx: OrgContext,
    counter: UsageCounter,
    entitlements: Entitlements,
    meter: str,
    amount: int = 1,
    *,
    now: datetime | None = None,
    period: QuotaPeriod = "month",
    scope: str | None = None,
    allowance: int | None = None,
    refusal: QuotaRefusal = "payment_required",
) -> None:
    """Refuse work that would cross a limit on a meter.

    A `hard` limit raises `QuotaExceeded` (402) when the period's usage plus `amount` would
    pass it, or `QuotaWindowExceeded` (429, naming the scope and when the period resets) when
    `refusal` is `rate_limited`. A `queue` limit raises `ConcurrencyLimited` (429) when the
    current concurrency, the meter's gauge, plus `amount` would pass the ceiling; an
    asynchronous caller queues instead of calling this. An `overage` limit never refuses, and
    nor does a meter the plan does not limit, unless an explicit `allowance` is given, which
    is always enforced as `hard`. This is check-then-act; use `reserve_quota` for a hard cap
    that concurrent callers cannot both pass.

    Args:
        ctx: The request's org context.
        counter: The usage counter.
        entitlements: The org's entitlements.
        meter: The meter.
        amount: The usage the work would add.
        now: The moment whose period is read; the current time by default.
        period: The UTC hour, day or month usage is counted over; `month` by default.
        scope: The scope whose usage is limited, such as a project id, or None for the org.
        allowance: An explicit `hard` cap used in place of the plan's limit.
        refusal: `payment_required` for the 402 `QuotaExceeded`, or `rate_limited` for the
            429 `QuotaWindowExceeded`.

    Raises:
        QuotaExceeded: When a `hard` limit refuses with `payment_required`.
        QuotaWindowExceeded: When a `hard` limit refuses with `rate_limited`.
        ConcurrencyLimited: When a `queue` limit refuses.
        ValueError: When `allowance` is negative.
    """
    if allowance is None:
        limit = entitlements.limit(meter)
        if limit is None or limit.kind == "overage":
            return
    moment = now or _utcnow()
    status = await quota_status(
        ctx, counter, entitlements, meter, now=moment, period=period, scope=scope, allowance=allowance
    )
    if status is None or status.used + amount <= status.limit:
        return
    if status.kind == "hard":
        if refusal == "rate_limited":
            resets_at = quota_period_bounds(period, moment)[1]
            raise QuotaWindowExceeded(status, period=period, scope=scope, resets_at=resets_at, now=moment)
        raise QuotaExceeded(status)
    raise ConcurrencyLimited(status)


async def reserve_quota(
    ctx: OrgContext,
    counter: UsageCounter,
    entitlements: Entitlements,
    meter: str,
    amount: int,
    *,
    ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
) -> Reservation:
    """Reserve usage against the plan's limit on a meter before costly work.

    A `hard` limit caps the reservation; an `overage` limit or no limit reserves without a
    cap, so the usage is still settled through the same path.

    Args:
        ctx: The request's org context.
        counter: The usage counter.
        entitlements: The org's entitlements.
        meter: The `sum` meter.
        amount: The estimated usage.
        ttl_seconds: How long the hold lasts unsettled.

    Returns:
        The reservation to settle with the actual usage.

    Raises:
        QuotaExceeded: When the reservation would cross a `hard` limit.
    """
    limit = entitlements.limit(meter)
    cap = entitlements.limits.get(meter) if limit is not None and limit.kind == "hard" else None
    return await counter.reserve(ctx, meter, amount, limit=cap, is_free=entitlements.is_free, ttl_seconds=ttl_seconds)
