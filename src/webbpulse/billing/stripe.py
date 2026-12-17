"""Stripe billing for orgs: Checkout, the customer portal, comp grants and webhook plan sync.

`BillingService` sells a product's `PlanCatalogue` through Stripe Checkout, opens the customer
portal, grants comp plans, summarises an org's billing for the frontend, and keeps each org's
`BillingState` in step with Stripe from verified webhooks. It builds on
`webbpulse.integrations.stripe`: the `BillingGateway` seam for every Stripe call and its
signature check for every delivery.

The webhook verifies the signature, claims the event id, re-fetches the subscription from
Stripe, ignores events older than the state it already wrote and events for another product,
and is, with `grant_comp`, the only writer of billing state. It also keeps the org's `METERED`
directory item, which the usage reporter walks, and moves the org between `pending`, `active`
and `suspended` as its entitlements change. It lifts only a suspension it made itself, one
recorded with the `billing` cause or one with no cause recorded: an `abuse` or `operator`
suspension from `webbpulse.abuse.SuspensionService` stays until an operator unsuspends it.

The service takes no keyring and creates no key of any kind: the org's KEK exists from org
creation. It creates a Stripe Customer only when an org starts its first Checkout for a paid
plan, never for a free org. `load_billing_stripe_settings` reads the Stripe API key and the
webhook signing secret from SSM SecureString parameters; neither is ever logged.

The `stripe` package is imported only by the gateway, so this module loads without the
`stripe` extra. The interface is settled in the Standupless document "Shared multi-tenant
interface (PLAT-241)", sections 3.6 and 10.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable, Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Final, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from webbpulse.billing.core import (
    BillingError,
    BillingState,
    BillingSummary,
    Entitlements,
    PlanCatalogue,
    SubscriptionStatus,
    billing_summary,
    deletion_due_at,
    entitlements,
)
from webbpulse.billing.usage import UsageReader
from webbpulse.integrations.stripe import (
    BillingGateway,
    CheckoutLineItem,
    PaymentMethodCollection,
    StripeEvent,
    StripeNotConfigured,
    StripeSettings,
    load_stripe_settings,
)
from webbpulse.tenancy.core import (
    AuditSink,
    ExternalIdConflict,
    Org,
    OrgContext,
    OrgDirectory,
    OrgId,
    OrgNotFound,
    OrgRole,
    OrgStatus,
    SuspensionCause,
    WebhookEventStore,
    parse_org_id,
    require_permission,
)

__all__ = [
    "API_KEY_PARAMETER_ENV",
    "BILLING_AUDIT_ACTOR",
    "CUSTOMER_OWNER_KEY",
    "HANDLED_EVENT_TYPES",
    "NOTIFIED_ROLES",
    "WEBHOOK_PROVIDER",
    "WEBHOOK_SECRET_PARAMETER_ENV",
    "AlreadySubscribed",
    "BillingDirectory",
    "BillingNotice",
    "BillingNotifier",
    "BillingService",
    "FreePlanCheckout",
    "NoStripeCustomer",
    "PriceUnavailable",
    "QuantityNotAllowed",
    "SsmParameterClient",
    "WebhookOutcome",
    "WebhookResult",
    "load_billing_stripe_settings",
]

WEBHOOK_PROVIDER: Final = "stripe"
"""The provider name webhook event ids are claimed under, as `STRIPE_EVENT#<event_id>`."""

CUSTOMER_OWNER_KEY: Final = "org_id"
"""The Stripe customer metadata key naming the org a customer belongs to."""

BILLING_AUDIT_ACTOR: Final = "stripe"
"""The audit actor of every change a Stripe webhook makes."""

NOTIFIED_ROLES: Final[frozenset[OrgRole]] = frozenset({"owner", "billing"})
"""The roles told about a trial ending or a failed payment."""

API_KEY_PARAMETER_ENV: Final = "STRIPE_API_KEY_PARAMETER"
"""The environment variable naming the SSM SecureString holding the Stripe API key."""

WEBHOOK_SECRET_PARAMETER_ENV: Final = "STRIPE_WEBHOOK_SECRET_PARAMETER"
"""The environment variable naming the SSM SecureString holding the webhook signing secret."""

HANDLED_EVENT_TYPES: Final = frozenset(
    {
        "checkout.session.completed",
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
        "customer.subscription.trial_will_end",
        "invoice.paid",
        "invoice.payment_failed",
    }
)
"""Every Stripe event type the webhook acts on. Any other type is acknowledged and ignored."""

_LIVE_STATUSES: Final[frozenset[SubscriptionStatus]] = frozenset(
    {"trialing", "active", "past_due", "unpaid", "paused", "incomplete"}
)
_ENDED_STATUSES: Final[frozenset[SubscriptionStatus]] = frozenset({"canceled", "incomplete_expired"})
_RECONCILED_ORG_STATUSES: Final[frozenset[OrgStatus]] = frozenset({"pending", "active", "suspended"})
_BILLING_CAUSE: Final[SuspensionCause] = "billing"
_RELEASABLE_CAUSES: Final[frozenset[SuspensionCause]] = frozenset({_BILLING_CAUSE})
_ONE_MICROSECOND: Final = timedelta(microseconds=1)

_log = logging.getLogger(__name__)

type WebhookResult = Literal["processed", "duplicate", "ignored", "stale"]
"""What the webhook did with one delivery."""

type BillingNotice = Literal["trial_will_end", "payment_failed"]
"""Why an org's owners and billing members are being told something."""


class FreePlanCheckout(BillingError):
    """A free plan is never sold through Checkout, so no Stripe Customer is created for it."""


class QuantityNotAllowed(BillingError):
    """A Checkout asked for more units than the plan's `max_quantity` allows."""


class AlreadySubscribed(BillingError):
    """The org already has a live subscription; plan changes go through the customer portal."""


class NoStripeCustomer(BillingError):
    """The org has no Stripe Customer yet, so there is no portal to open."""


class PriceUnavailable(BillingError):
    """Stripe has no active price for a plan's lookup key."""


class BillingDirectory(OrgDirectory, Protocol):
    """The org directory with the `METERED` list the usage reporter walks and guarded status writes.

    `webbpulse.tenancy.store.DynamoOrgDirectory` satisfies it.
    """

    async def set_status(
        self,
        org_id: OrgId,
        status: OrgStatus,
        *,
        expected: OrgStatus | None = None,
        cause: SuspensionCause | None = None,
        releasable_causes: Collection[SuspensionCause] | None = None,
    ) -> Org:
        """Move the org to `status` and its suspension cause with it, in one guarded write.

        Args:
            org_id: The org.
            status: The new status.
            expected: The status the org must still be in.
            cause: The suspension cause to record, only with `status` `suspended`.
            releasable_causes: The suspension causes the write may lift; an org with no
                cause recorded is always releasable.

        Raises:
            OrgNotFound: When the org is absent, deleted, not in `expected`, or held by a
                suspension cause outside `releasable_causes`.
        """
        ...

    async def set_metered(self, org_id: OrgId, *, metered: bool) -> None:
        """Add the org to, or remove it from, the `METERED` list."""
        ...


class BillingNotifier(Protocol):
    """Where trial-ending and payment-failure notices go, such as a product's email sender."""

    async def notify(
        self,
        org_id: OrgId,
        notice: BillingNotice,
        *,
        recipients: Sequence[str],
        summary: BillingSummary,
    ) -> None:
        """Tell `recipients`, the org's owners and billing members by user id, about `notice`."""
        ...


class SsmParameterClient(Protocol):
    """The one SSM call `load_billing_stripe_settings` makes; a boto3 SSM client satisfies it."""

    def get_parameter(self, *, Name: str, WithDecryption: bool) -> Mapping[str, object]:
        """Read one parameter."""
        ...


class WebhookOutcome(BaseModel):
    """What the webhook did with one delivery.

    Attributes:
        event_id: The Stripe event id.
        event_type: The Stripe event type.
        result: `processed`, `duplicate` for an id already claimed, `ignored` for an event this
            product does not act on, or `stale` for one older than the state already written.
        org_id: The org the event concerned, when it was routed to one.
        reason: Why an event was ignored, such as `other_product`.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    event_type: str
    result: WebhookResult
    org_id: str | None = None
    reason: str | None = None


def _id_of(value: object) -> object:
    """The id of a Stripe reference that may be an id string or an expanded object."""
    if isinstance(value, Mapping):
        return value.get("id")
    return value


class _Recurring(BaseModel):
    """The part of a Stripe price's `recurring` the webhook reads."""

    model_config = ConfigDict(extra="ignore")

    usage_type: Literal["licensed", "metered"] | None = None


class _Price(BaseModel):
    """The part of a Stripe price the webhook reads."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    lookup_key: str | None = None
    recurring: _Recurring | None = None


class _SubscriptionItem(BaseModel):
    """The part of a Stripe subscription item the webhook reads."""

    model_config = ConfigDict(extra="ignore")

    id: str
    quantity: int | None = None
    current_period_end: int | None = None
    price: _Price


class _SubscriptionItems(BaseModel):
    """A Stripe subscription's `items` list."""

    model_config = ConfigDict(extra="ignore")

    data: tuple[_SubscriptionItem, ...] = ()


class _Subscription(BaseModel):
    """The part of a Stripe subscription the webhook reads, validated at the boundary."""

    model_config = ConfigDict(extra="ignore")

    id: str
    customer: str
    status: SubscriptionStatus
    metadata: dict[str, str] = Field(default_factory=dict)
    items: _SubscriptionItems = Field(default_factory=_SubscriptionItems)
    trial_end: int | None = None
    current_period_end: int | None = None
    ended_at: int | None = None

    @field_validator("customer", mode="before")
    @classmethod
    def _customer_id(cls, value: object) -> object:
        """Accept an expanded customer as its id."""
        return _id_of(value)


class _CheckoutSession(BaseModel):
    """The part of a Stripe Checkout Session the webhook reads."""

    model_config = ConfigDict(extra="ignore")

    id: str
    mode: str | None = None
    client_reference_id: str | None = None
    customer: str | None = None
    subscription: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("customer", "subscription", mode="before")
    @classmethod
    def _reference_id(cls, value: object) -> object:
        """Accept an expanded customer or subscription as its id."""
        return _id_of(value)


class _StatusTransitions(BaseModel):
    """A Stripe invoice's `status_transitions`."""

    model_config = ConfigDict(extra="ignore")

    paid_at: int | None = None


class _Invoice(BaseModel):
    """The part of a Stripe invoice the webhook reads."""

    model_config = ConfigDict(extra="ignore")

    id: str
    amount_paid: int = 0
    status_transitions: _StatusTransitions = Field(default_factory=_StatusTransitions)


def _moment(seconds: int | None) -> datetime | None:
    """A Stripe Unix timestamp as an aware UTC datetime, or None."""
    return None if seconds is None else datetime.fromtimestamp(seconds, UTC)


def _object_product(obj: Mapping[str, object]) -> str | None:
    """The `metadata.product` an event's object carries, directly or through its subscription details."""
    candidates: list[object] = [obj.get("metadata")]
    parent = obj.get("parent")
    if isinstance(parent, Mapping):
        details = parent.get("subscription_details")
        if isinstance(details, Mapping):
            candidates.append(details.get("metadata"))
    legacy = obj.get("subscription_details")
    if isinstance(legacy, Mapping):
        candidates.append(legacy.get("metadata"))
    for metadata in candidates:
        if isinstance(metadata, Mapping):
            product = metadata.get("product")
            if isinstance(product, str) and product:
                return product
    return None


class BillingService:
    """Checkout, portal, comp grants, billing summaries and webhook plan sync for one product.

    Every Stripe call goes through `gateway`, run on a worker thread because the gateway is
    synchronous. The service takes no keyring: Checkout creates no KMS key and no KEK row.
    """

    def __init__(
        self,
        gateway: BillingGateway,
        directory: BillingDirectory,
        catalogue: PlanCatalogue,
        *,
        events: WebhookEventStore,
        audit: AuditSink,
        notifier: BillingNotifier | None = None,
        clock: Callable[[], datetime] | None = None,
        usage: UsageReader | None = None,
    ) -> None:
        """Hold the seams the service works through.

        Args:
            gateway: The Stripe gateway.
            directory: The org directory, which stores billing state and the `METERED` list.
            catalogue: The product's plans.
            events: Where webhook event ids are claimed.
            audit: Where billing changes are recorded.
            notifier: Where trial-ending and payment-failure notices go, or None to only audit them.
            clock: The current time, aware; defaults to the system clock in UTC.
            usage: What fills `BillingSummary.usage`, such as a `CounterUsageReader`, or None
                to leave it empty.
        """
        self.gateway = gateway
        self.directory = directory
        self.catalogue = catalogue
        self.events = events
        self.audit = audit
        self.notifier = notifier
        self.usage = usage
        self._clock = clock if clock is not None else _utc_now

    def __repr__(self) -> str:
        """Name the class and product only."""
        return f"BillingService(product={self.catalogue.product!r})"

    @property
    def product(self) -> str:
        """The product this service bills, such as `tf`."""
        return self.catalogue.product

    def _metadata(self, org_id: OrgId) -> dict[str, str]:
        """The Stripe metadata naming the org and the product."""
        return {"org_id": org_id, "product": self.product}

    async def state(self, org_id: OrgId) -> BillingState:
        """The org's stored billing state, or an empty one before any was written.

        Args:
            org_id: The org.

        Returns:
            The billing state.

        Raises:
            OrgNotFound: When the org never existed.
        """
        stored = await self.directory.get_billing(org_id)
        if stored is None:
            return BillingState(org_id=org_id)
        return BillingState.from_item(stored)

    async def entitlements(self, org_id: OrgId) -> Entitlements:
        """What the org may do now.

        Args:
            org_id: The org.

        Returns:
            The org's entitlements.

        Raises:
            OrgNotFound: When the org never existed.
        """
        return entitlements(await self.state(org_id), self.catalogue, now=self._clock())

    async def billing_summary(self, ctx: OrgContext, *, usage: UsageReader | None = None) -> BillingSummary:
        """The org's billing as the frontend reads it. Creates nothing in Stripe.

        Args:
            ctx: The request's org context; the caller needs `billing:read`.
            usage: What fills `usage` for this call, in place of the service's own reader.

        Returns:
            The summary, with `usage` from the reader given here or to the service, and empty
            when neither was given.

        Raises:
            Forbidden: When the caller's role lacks `billing:read`.
        """
        require_permission(ctx, "billing:read")
        state = await self.state(ctx.org_id)
        now = self._clock()
        reader = usage if usage is not None else self.usage
        if reader is None:
            return billing_summary(state, self.catalogue, now=now)
        plan = entitlements(state, self.catalogue, now=now).plan
        return billing_summary(state, self.catalogue, now=now, usage=await reader(ctx.org_id, plan))

    async def checkout_session(
        self,
        ctx: OrgContext,
        *,
        lookup_key: str,
        quantity: int,
        success_url: str,
        cancel_url: str,
    ) -> str:
        """Start a subscription Checkout for a paid plan and answer its URL.

        This is where an org's Stripe Customer is created, once, at its first Checkout. The
        session collects a payment method up front, starts the plan's trial on the org's first
        subscription, and tags the session and subscription with `org_id` and `product`.

        Args:
            ctx: The request's org context; the caller needs `billing:manage`.
            lookup_key: The plan's lookup key.
            quantity: The licensed quantity, such as seats.
            success_url: Where Stripe sends the customer after paying.
            cancel_url: Where Stripe sends the customer on cancel.

        Returns:
            The Checkout Session URL.

        Raises:
            Forbidden: When the caller's role lacks `billing:manage`.
            ValueError: When `quantity` is below 1.
            UnknownPlan: When the lookup key names no plan.
            FreePlanCheckout: When the plan is free.
            QuantityNotAllowed: When `quantity` is above the plan's `max_quantity`.
            AlreadySubscribed: When the org already has a live subscription.
            PriceUnavailable: When Stripe has no active price for a lookup key.
        """
        require_permission(ctx, "billing:manage")
        if quantity < 1:
            msg = "quantity must be at least 1"
            raise ValueError(msg)
        plan = self.catalogue.plan(lookup_key)
        if plan.is_free:
            msg = f"{lookup_key} is free and is not sold through Checkout."
            raise FreePlanCheckout(msg)
        if plan.max_quantity is not None and quantity > plan.max_quantity:
            msg = f"{lookup_key} sells at most {plan.max_quantity} per Checkout."
            raise QuantityNotAllowed(msg)
        current = await self.state(ctx.org_id)
        if current.source == "stripe" and current.status in _LIVE_STATUSES:
            msg = "The org already has a subscription; change it in the billing portal."
            raise AlreadySubscribed(msg)
        line_items = [CheckoutLineItem(price_id=await self._price_id(lookup_key), quantity=quantity)]
        for metered_key in plan.metered_lookup_keys:
            line_items.append(CheckoutLineItem(price_id=await self._price_id(metered_key)))
        metadata = self._metadata(ctx.org_id)
        customer_id = await asyncio.to_thread(
            self.gateway.ensure_customer,
            owner_key=CUSTOMER_OWNER_KEY,
            owner_id=ctx.org_id,
            name=ctx.org.name,
            metadata=metadata,
            customer_id=ctx.org.stripe_customer_id or current.stripe_customer_id,
        )
        first_subscription = current.stripe_subscription_id is None and current.first_paid_invoice_at is None
        trial_days = plan.trial_days if first_subscription and plan.trial_days > 0 else None
        collection: PaymentMethodCollection = "always"
        url = await asyncio.to_thread(
            self.gateway.create_checkout_session,
            customer_id=customer_id,
            reference_id=ctx.org_id,
            success_url=success_url,
            cancel_url=cancel_url,
            metadata=metadata,
            line_items=line_items,
            trial_period_days=trial_days,
            payment_method_collection=collection,
        )
        await self.audit.emit(
            ctx.org_id,
            actor=ctx.user_id,
            action="billing.checkout_started",
            target=lookup_key,
            detail={"quantity": str(quantity), "trial_days": str(trial_days or 0)},
        )
        return url

    async def _price_id(self, lookup_key: str) -> str:
        """The active Stripe price for `lookup_key`.

        Raises:
            PriceUnavailable: When Stripe has none.
        """
        price_id = await asyncio.to_thread(self.gateway.find_price_id, lookup_key)
        if price_id is None:
            msg = f"Stripe has no active price {lookup_key!r}."
            raise PriceUnavailable(msg)
        return price_id

    async def portal_session(self, ctx: OrgContext, *, return_url: str) -> str:
        """Open the Stripe customer portal for the org's customer. Never creates a customer.

        Args:
            ctx: The request's org context; the caller needs `billing:manage`.
            return_url: Where the portal sends the customer back to.

        Returns:
            The portal session URL.

        Raises:
            Forbidden: When the caller's role lacks `billing:manage`.
            NoStripeCustomer: When the org has never been through Checkout.
        """
        require_permission(ctx, "billing:manage")
        customer_id = ctx.org.stripe_customer_id or (await self.state(ctx.org_id)).stripe_customer_id
        if not customer_id:
            msg = "The org has no billing account yet."
            raise NoStripeCustomer(msg)
        return await asyncio.to_thread(
            self.gateway.create_portal_session, customer_id=customer_id, return_url=return_url
        )

    async def grant_comp(
        self,
        org_id: OrgId,
        *,
        lookup_key: str,
        quantity: int,
        reason: str,
        actor: str = "webbpulse",
    ) -> BillingState:
        """Grant the org a plan without Stripe, for WebbPulse's own orgs and test tenants.

        A comp org is entitled whatever its Stripe status, is never on the `METERED` list, and
        is activated if it was pending or suspended.

        Args:
            org_id: The org.
            lookup_key: The plan granted.
            quantity: The quantity granted.
            reason: Why, recorded in the audit log.
            actor: Who granted it, recorded in the audit log.

        Returns:
            The comp billing state written.

        Raises:
            ValueError: When `quantity` is below 1 or `reason` is empty.
            UnknownPlan: When the lookup key names no plan.
            OrgNotFound: When the org is absent or deleted.
        """
        org_id = parse_org_id(org_id)
        if quantity < 1:
            msg = "quantity must be at least 1"
            raise ValueError(msg)
        if not reason.strip():
            msg = "A comp grant needs a reason."
            raise ValueError(msg)
        self.catalogue.plan(lookup_key)
        current = await self.state(org_id)
        now = self._clock()
        written_at = _after(now, current.last_event_created)
        state = BillingState(
            org_id=org_id,
            source="comp",
            stripe_customer_id=current.stripe_customer_id,
            plan_lookup_key=lookup_key,
            status="active",
            quantity=quantity,
            first_paid_invoice_at=current.first_paid_invoice_at,
            last_event_created=written_at,
        )
        await self.directory.put_billing(org_id, state.to_item(), event_created=written_at)
        await self.directory.set_metered(org_id, metered=False)
        await self._reconcile_org(org_id, state)
        await self.audit.emit(
            org_id,
            actor=actor,
            action="billing.comp_granted",
            target=lookup_key,
            detail={"quantity": str(quantity), "reason": reason},
        )
        return state

    async def handle_webhook(self, payload: bytes, signature: str | None) -> WebhookOutcome:
        """Verify, claim and apply one Stripe webhook delivery.

        Args:
            payload: The raw request body, exactly as received.
            signature: The `Stripe-Signature` header.

        Returns:
            What was done with the delivery. A duplicate, stale or ignored event is still a
            success, so the caller answers Stripe 200.

        Raises:
            StripeSignatureError: When the signature is missing, wrong or too old, or the
                body is not an event.
            StripeNotConfigured: When no webhook signing secret is configured.
            Exception: Whatever processing a claimed event raised, after the claim is
                released so Stripe's retry of the same event is processed.
        """
        event = await asyncio.to_thread(self.gateway.verify_webhook, payload, signature)
        if not await self.events.claim(WEBHOOK_PROVIDER, event.id):
            return self._outcome(event, "duplicate")
        try:
            return await self._apply(event)
        except BaseException:
            await self.events.release(WEBHOOK_PROVIDER, event.id)
            raise

    async def _apply(self, event: StripeEvent) -> WebhookOutcome:
        """Apply one claimed Stripe event to the org it belongs to."""
        if event.type not in HANDLED_EVENT_TYPES:
            return self._outcome(event, "ignored", reason="unhandled_type")
        product = _object_product(event.data_object)
        if product is not None and product != self.product:
            return self._outcome(event, "ignored", reason="other_product")
        created = _moment(event.created) or self._clock()
        if event.type == "checkout.session.completed":
            return await self._checkout_completed(event, created)
        return await self._subscription_event(event, created)

    def _outcome(
        self,
        event: StripeEvent,
        result: WebhookResult,
        *,
        org_id: str | None = None,
        reason: str | None = None,
    ) -> WebhookOutcome:
        """Log and answer what was done with `event`."""
        _log.info(
            "Handled a Stripe billing event.",
            extra={
                "event_id": event.id,
                "event_type": event.type,
                "result": result,
                "org_id": org_id,
                "reason": reason,
            },
        )
        return WebhookOutcome(event_id=event.id, event_type=event.type, result=result, org_id=org_id, reason=reason)

    async def _checkout_completed(self, event: StripeEvent, created: datetime) -> WebhookOutcome:
        """Link the Checkout's customer to its org, sync the subscription and activate the org.

        Creates no key: the org's KEK row exists from org creation.
        """
        session = _CheckoutSession.model_validate(event.data_object)
        if session.mode != "subscription" or not session.customer or not session.client_reference_id:
            return self._outcome(event, "ignored", reason="not_a_subscription_checkout")
        if session.metadata.get("product") != self.product:
            return self._outcome(event, "ignored", reason="other_product")
        tagged = session.metadata.get("org_id")
        if tagged is not None and tagged != session.client_reference_id:
            return self._outcome(event, "ignored", reason="org_mismatch")
        org = await self._live_org(session.client_reference_id)
        if org is None:
            return self._outcome(event, "ignored", reason="unknown_org")
        try:
            await self.directory.link_external(org.org_id, "stripe_customer", session.customer)
        except ExternalIdConflict:
            _log.error(
                "A Checkout's Stripe customer is linked to another org; the event was not applied.",
                extra={"event_id": event.id, "org_id": org.org_id},
            )
            return self._outcome(event, "ignored", org_id=org.org_id, reason="customer_conflict")
        await self.audit.emit(
            org.org_id,
            actor=BILLING_AUDIT_ACTOR,
            action="billing.checkout_completed",
            target=session.id,
            detail={"event_id": event.id},
        )
        if session.subscription is None:
            return self._outcome(event, "processed", org_id=org.org_id)
        return await self._sync(event, created, org, session.subscription)

    async def _subscription_event(self, event: StripeEvent, created: datetime) -> WebhookOutcome:
        """Route a subscription or invoice event to its org and sync the subscription."""
        subscription_id = event.subscription_id
        if subscription_id is None:
            return self._outcome(event, "ignored", reason="no_subscription")
        customer_id = event.customer_id
        org = await self.directory.org_by_external("stripe_customer", customer_id) if customer_id else None
        if org is not None and org.status in {"deleting", "deleted"}:
            return self._outcome(event, "ignored", org_id=org.org_id, reason="unknown_org")
        return await self._sync(event, created, org, subscription_id)

    async def _live_org(self, org_id: str) -> Org | None:
        """The org, or None when the id is malformed, unknown, deleting or deleted."""
        try:
            org = await self.directory.get_org(parse_org_id(org_id))
        except ValueError:
            return None
        if org is None or org.status in {"deleting", "deleted"}:
            return None
        return org

    async def _sync(
        self,
        event: StripeEvent,
        created: datetime,
        org: Org | None,
        subscription_id: str,
    ) -> WebhookOutcome:
        """Re-fetch the subscription and write the org's latest billing state.

        An event older than the state already written is stale and changes nothing, except
        that a late `invoice.paid` still records the first paid invoice. Events created in the
        same second as the stored state are applied, since Stripe timestamps are whole seconds
        and the state written is always the re-fetched latest.
        """
        raw = await asyncio.to_thread(self.gateway.retrieve_subscription, subscription_id)
        subscription = _Subscription.model_validate(raw)
        if subscription.metadata.get("product") != self.product:
            return self._outcome(event, "ignored", reason="other_product")
        if org is None:
            org = await self._org_from_metadata(subscription)
            if org is None:
                return self._outcome(event, "ignored", reason="unknown_org")
        elif subscription.metadata.get("org_id", org.org_id) != org.org_id:
            return self._outcome(event, "ignored", org_id=org.org_id, reason="org_mismatch")
        current = await self.state(org.org_id)
        paid_at = self._paid_at(event, created)
        if _older(created, current.last_event_created):
            if paid_at is None or current.first_paid_invoice_at is not None:
                return self._outcome(event, "stale", org_id=org.org_id)
            return await self._record_late_payment(event, org, current, paid_at)
        written_at = _after(created, current.last_event_created)
        state = self._state_from(subscription, current, event, written_at, paid_at)
        if not await self.directory.put_billing(org.org_id, state.to_item(), event_created=written_at):
            return self._outcome(event, "stale", org_id=org.org_id)
        metered = state.metered and state.status not in _ENDED_STATUSES
        await self.directory.set_metered(org.org_id, metered=metered)
        await self._reconcile_org(org.org_id, state)
        await self._record(event, org.org_id, state)
        return self._outcome(event, "processed", org_id=org.org_id)

    async def _org_from_metadata(self, subscription: _Subscription) -> Org | None:
        """Route a subscription whose customer is not linked yet by its `org_id` metadata, and link it.

        `customer.subscription.created` can arrive before `checkout.session.completed`.
        """
        tagged = subscription.metadata.get("org_id")
        org = await self._live_org(tagged) if tagged else None
        if org is None:
            return None
        try:
            await self.directory.link_external(org.org_id, "stripe_customer", subscription.customer)
        except ExternalIdConflict:
            _log.error(
                "A subscription's Stripe customer is linked to another org; the event was not applied.",
                extra={"subscription_id": subscription.id, "org_id": org.org_id},
            )
            return None
        return org

    def _paid_at(self, event: StripeEvent, created: datetime) -> datetime | None:
        """When an `invoice.paid` event's invoice was paid, or None for any other event or a zero invoice."""
        if event.type != "invoice.paid":
            return None
        invoice = _Invoice.model_validate(event.data_object)
        if invoice.amount_paid <= 0:
            return None
        return _moment(invoice.status_transitions.paid_at) or created

    async def _record_late_payment(
        self,
        event: StripeEvent,
        org: Org,
        current: BillingState,
        paid_at: datetime,
    ) -> WebhookOutcome:
        """Record the first paid invoice from an `invoice.paid` that arrived after newer events."""
        written_at = _after(current.last_event_created or paid_at, current.last_event_created)
        state = current.model_copy(update={"first_paid_invoice_at": paid_at, "last_event_created": written_at})
        if not await self.directory.put_billing(org.org_id, state.to_item(), event_created=written_at):
            return self._outcome(event, "stale", org_id=org.org_id)
        await self._record(event, org.org_id, state)
        return self._outcome(event, "processed", org_id=org.org_id)

    def _state_from(
        self,
        subscription: _Subscription,
        current: BillingState,
        event: StripeEvent,
        written_at: datetime,
        paid_at: datetime | None,
    ) -> BillingState:
        """The billing state a re-fetched subscription describes, keeping what only events record."""
        licensed = [item for item in subscription.items.data if not self._is_metered(item)]
        planned = [item for item in licensed if self.catalogue.find(item.price.lookup_key) is not None]
        candidates = planned or licensed
        main = candidates[0] if candidates else None
        status = subscription.status
        failing = status == "past_due" or (event.type == "invoice.payment_failed" and status not in _ENDED_STATUSES)
        ended = status in _ENDED_STATUSES
        period_end = main.current_period_end if main is not None else None
        return BillingState(
            org_id=current.org_id,
            source="stripe",
            stripe_customer_id=subscription.customer,
            stripe_subscription_id=subscription.id,
            plan_lookup_key=main.price.lookup_key if main is not None else None,
            status=status,
            quantity=(main.quantity or 1) if main is not None else 1,
            trial_end=_moment(subscription.trial_end),
            current_period_end=_moment(period_end or subscription.current_period_end),
            past_due_since=(current.past_due_since or written_at) if failing else None,
            first_paid_invoice_at=current.first_paid_invoice_at or paid_at,
            last_event_created=written_at,
            ended_at=(_moment(subscription.ended_at) or current.ended_at or written_at) if ended else None,
            metered=any(self._is_metered(item) for item in subscription.items.data),
        )

    def _is_metered(self, item: _SubscriptionItem) -> bool:
        """Whether a subscription item bills through a meter."""
        if item.price.recurring is not None and item.price.recurring.usage_type == "metered":
            return True
        key = item.price.lookup_key
        return key is not None and any(key in plan.metered_lookup_keys for plan in self.catalogue.plans)

    async def _reconcile_org(self, org_id: OrgId, state: BillingState) -> None:
        """Activate an org that can work and suspend one whose subscription lapsed.

        Billing lifts only a suspension with the `billing` cause or none, and every write is
        guarded on the status and cause read, so an abuse or operator suspension, even one
        that lands concurrently, is never lifted here. A write that loses that race is
        skipped: the concurrent change stands.
        """
        org = await self.directory.get_org(org_id)
        if org is None or org.status not in _RECONCILED_ORG_STATUSES:
            return
        granted = entitlements(state, self.catalogue, now=self._clock())
        try:
            if granted.can_work and org.status != "active":
                if org.status == "suspended" and org.suspension_cause not in (None, _BILLING_CAUSE):
                    return
                await self.directory.set_status(
                    org_id, "active", expected=org.status, releasable_causes=_RELEASABLE_CAUSES
                )
            elif granted.state == "lapsed" and org.status == "active":
                await self.directory.set_status(org_id, "suspended", expected="active", cause=_BILLING_CAUSE)
        except OrgNotFound:
            _log.info("The org changed while billing reconciled it; the change stands.", extra={"org_id": org_id})

    async def _record(self, event: StripeEvent, org_id: OrgId, state: BillingState) -> None:
        """Audit a billing state change and send the notice the event calls for."""
        due = deletion_due_at(state, self.catalogue)
        detail = {
            "event_id": event.id,
            "status": state.status or "",
            "plan": state.plan_lookup_key or "",
            "quantity": str(state.quantity),
        }
        if due is not None:
            detail["deletion_due_at"] = due.isoformat()
        await self.audit.emit(
            org_id,
            actor=BILLING_AUDIT_ACTOR,
            action=f"billing.{event.type}",
            target=state.stripe_subscription_id or "",
            detail=detail,
        )
        notice: BillingNotice | None = None
        if event.type == "customer.subscription.trial_will_end":
            notice = "trial_will_end"
        elif event.type == "invoice.payment_failed":
            notice = "payment_failed"
        if notice is None or self.notifier is None:
            return
        members = await self.directory.list_members(org_id)
        recipients = sorted(member.user_id for member in members if member.role in NOTIFIED_ROLES)
        summary = billing_summary(state, self.catalogue, now=self._clock())
        await self.notifier.notify(org_id, notice, recipients=recipients, summary=summary)


def _utc_now() -> datetime:
    """The current time in UTC."""
    return datetime.now(UTC)


def _older(created: datetime, stored: datetime | None) -> bool:
    """Whether an event created at `created` is older than the state stored, to the whole second."""
    return stored is not None and int(created.timestamp()) < int(stored.timestamp())


def _after(moment: datetime, stored: datetime | None) -> datetime:
    """`moment`, or just after `stored` when that is not earlier, so the conditional write accepts it."""
    if stored is not None and moment <= stored:
        return stored + _ONE_MICROSECOND
    return moment


def _read_parameter(client: SsmParameterClient, name: str) -> str:
    """Read one SecureString with decryption, naming only the parameter in any error.

    Raises:
        StripeNotConfigured: When the parameter holds no string value.
    """
    response = client.get_parameter(Name=name, WithDecryption=True)
    parameter = response.get("Parameter")
    value = parameter.get("Value") if isinstance(parameter, Mapping) else None
    if not isinstance(value, str) or not value.strip():
        msg = f"the SSM parameter {name} holds no value"
        raise StripeNotConfigured(msg)
    return value


def load_billing_stripe_settings(
    *,
    api_key_parameter: str | None = None,
    webhook_secret_parameter: str | None = None,
    ssm_client: SsmParameterClient | None = None,
    environ: Mapping[str, str] | None = None,
    secret_arn: str | None = None,
    region_name: str | None = None,
) -> StripeSettings:
    """Resolve the billing `StripeSettings`, reading the secrets from SSM SecureString parameters.

    Each parameter name defaults to its environment variable, `STRIPE_API_KEY_PARAMETER` and
    `STRIPE_WEBHOOK_SECRET_PARAMETER`; the webhook secret's is the parameter the
    `tenant-foundation` Terraform module creates. A secret whose parameter is not named
    falls back to `load_stripe_settings`, the environment and the `app` secret. Neither
    secret value is ever logged or put in an error message.

    Args:
        api_key_parameter: The SSM parameter holding the Stripe API key.
        webhook_secret_parameter: The SSM parameter holding the webhook signing secret.
        ssm_client: The SSM client; built with boto3 when a parameter is named and none is given.
        environ: The environment to read parameter names and fallbacks from; `os.environ` by default.
        secret_arn: The `app` secret the fallback reads.
        region_name: The AWS region for the clients built here.

    Returns:
        The validated settings.

    Raises:
        StripeNotConfigured: When a secret is missing or invalid.
    """
    env = os.environ if environ is None else environ
    names = {
        "STRIPE_API_KEY": api_key_parameter or env.get(API_KEY_PARAMETER_ENV) or None,
        "STRIPE_WEBHOOK_SECRET": webhook_secret_parameter or env.get(WEBHOOK_SECRET_PARAMETER_ENV) or None,
    }
    values: dict[str, str] = {}
    client = ssm_client
    for key, name in names.items():
        if name is None:
            continue
        if client is None:
            import boto3  # noqa: PLC0415

            client = boto3.client("ssm", region_name=region_name)
        values[key] = _read_parameter(client, name)
    if "STRIPE_API_KEY" not in values:
        base = load_stripe_settings(secret_arn, environ=env, region_name=region_name)
        values["STRIPE_API_KEY"] = base.api_key.get_secret_value()
        if base.webhook_secret is not None:
            values.setdefault("STRIPE_WEBHOOK_SECRET", base.webhook_secret.get_secret_value())
        if base.api_version is not None:
            values["STRIPE_API_VERSION"] = base.api_version
    elif env.get("STRIPE_API_VERSION"):
        values["STRIPE_API_VERSION"] = env["STRIPE_API_VERSION"]
    try:
        return StripeSettings.model_validate(values)
    except ValidationError as exc:
        fields = sorted({str(error["loc"][0]) for error in exc.errors() if error["loc"]})
        msg = f"the Stripe configuration has invalid {', '.join(fields)}"
        raise StripeNotConfigured(msg) from None
