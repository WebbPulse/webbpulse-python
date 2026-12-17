"""Billing: plans, entitlements and Stripe subscription sync for multi-tenant products.

`webbpulse.billing.core` is the pure, vendorable core (plans, entitlements, the Stripe status
mapping, meter identifiers and the frontend's `BillingSummary`) and is what this package
exports, together with `BillingService` and its seams from `webbpulse.billing.stripe`, which
loads without the `stripe` extra because only the Stripe gateway imports `stripe`, and the
usage readers from `webbpulse.billing.usage` that fill `BillingSummary.usage`.
`webbpulse.billing.metering` (usage counters, Stripe meter reporting, quotas and
reservations) is exported here too; it needs no extra at import, because it imports `stripe`
only when its Stripe gateway runs and reaches DynamoDB only through the repository it is given.
`webbpulse.billing.fastapi` holds the routes and `require_entitled` (the `fastapi` extra);
import it directly so this package stays free of FastAPI.
"""

from webbpulse.billing.core import *  # noqa: F403
from webbpulse.billing.core import __all__ as _core_all
from webbpulse.billing.metering import *  # noqa: F403
from webbpulse.billing.metering import __all__ as _metering_all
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

__all__ = [
    *_core_all,
    *_metering_all,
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
