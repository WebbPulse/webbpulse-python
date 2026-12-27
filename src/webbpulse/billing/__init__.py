"""Billing: plans, entitlements and Stripe subscription sync for multi-tenant products.

`webbpulse.billing.core` is the pure, vendorable core (plans, entitlements, the Stripe status
mapping, meter identifiers and the frontend's `BillingSummary`) and is what this package
exports, together with `BillingService` and its seams from `webbpulse.billing.stripe`, which
loads without the `stripe` extra because only the Stripe gateway imports `stripe`, and the
usage readers from `webbpulse.billing.usage` that fill `BillingSummary.usage`.
`webbpulse.billing.metering` (usage counters, Stripe meter reporting, quotas and
reservations) is exported here too, but lazily: it is imported on first access to one of its
names, so a Lambda that only builds the billing router does not pay for loading it.
`webbpulse.billing.fastapi` holds the routes and `require_entitled` (the `fastapi` extra);
import it directly so this package stays free of FastAPI.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from webbpulse._lazy import lazy_exports
from webbpulse.billing.core import *  # noqa: F403
from webbpulse.billing.core import __all__ as _core_all
from webbpulse.billing.stripe import (
    AlreadySubscribed,
    BillingDirectory,
    BillingNotice,
    BillingNotifier,
    BillingService,
    FreePlanCheckout,
    NoStripeCustomer,
    PriceUnavailable,
    QuantityNotAllowed,
    WebhookOutcome,
    WebhookResult,
    load_billing_stripe_settings,
)
from webbpulse.billing.usage import CounterUsageReader, UsageReader, period_end

if TYPE_CHECKING:  # pragma: no cover
    from webbpulse.billing.metering import (
        DEFAULT_RESERVATION_TTL_SECONDS,
        LEDGER_TTL_DAYS,
        MAX_REPORT_AGE,
        METERING_EXCEPTION_MAP,
        USAGE_TTL_DAYS,
        BatchSink,
        ConcurrencyLimited,
        Drift,
        DynamoUsageCounter,
        Meter,
        MeterEventGateway,
        MeteringError,
        MeteringRuntime,
        QuotaExceeded,
        QuotaPeriod,
        QuotaRefusal,
        QuotaStatus,
        QuotaWindowExceeded,
        ReconcileSummary,
        ReportSummary,
        Reservation,
        StripeMeterEventGateway,
        UnknownMeter,
        UsageAggregator,
        UsageBatch,
        UsageCounter,
        UsageDirectory,
        UsageEvent,
        UsageReportIncomplete,
        meter_index,
        quota_period_bounds,
        quota_status,
        reconcile_usage_handler,
        report_gauges_handler,
        report_usage_handler,
        require_quota,
        reserve_quota,
        usage_period,
    )

_METERING_ALL: Final[tuple[str, ...]] = (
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
)
"""The names `webbpulse.billing.metering` exports, re-exported here on first access."""

__all__ = [
    *_core_all,
    "AlreadySubscribed",
    "BillingDirectory",
    "BillingNotice",
    "BillingNotifier",
    "BillingService",
    "CounterUsageReader",
    "FreePlanCheckout",
    "NoStripeCustomer",
    "PriceUnavailable",
    "QuantityNotAllowed",
    "UsageReader",
    "WebhookOutcome",
    "WebhookResult",
    "load_billing_stripe_settings",
    "period_end",
]

__all__ += [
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
"""The metering names, listed literally so linters and type checkers see the re-exports."""

if not TYPE_CHECKING:  # pragma: no branch
    __getattr__, __dir__ = lazy_exports(__name__, {"metering": _METERING_ALL})
