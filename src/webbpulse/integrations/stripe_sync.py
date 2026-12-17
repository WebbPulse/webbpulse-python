"""Stripe subscription sync for one billing owner, whatever kind of owner that is.

Products that sell a subscription to an owner, such as a user or a workspace, all need the
same layer above `webbpulse.integrations.stripe`: find or create the owner's one customer,
start a Checkout for a price, and keep the owner's stored subscription in step with Stripe
from verified webhooks. `SubscriptionSync` is that layer. The product injects what is its
own through protocols: a `BillingOwnerStore` reads and writes its owners, and a
`PriceCatalogue` maps a Stripe price to its plan. `LookupKeyCatalogue` is the catalogue
that maps price lookup keys.

The webhook never trusts the event's copy of a subscription: it re-fetches the subscription
through the `BillingGateway` and validates it into a `StripeSubscription`. `subscription_state`
maps it to a `SubscriptionState`, which is paid only when the status is in `PAID_STATUSES`
and the catalogue knows the price, so an unknown price never grants a plan. An event about a
subscription other than the one the owner holds is applied only when that subscription is
paid, so a late event for an old, cancelled subscription never downgrades an owner that has
since bought a new one. `process_webhook_event` claims the event id first and releases the
claim when applying fails, so Stripe's retry does the work once.

Nothing here imports the `stripe` package, and nothing knows any product's prices or plans.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Literal, NamedTuple, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from webbpulse.integrations.stripe import (
    BillingGateway,
    EventClaimStore,
    StripeEvent,
    StripeIntegrationError,
    claim_webhook_event,
    event_claim_key,
)

__all__ = [
    "HANDLED_EVENTS",
    "PAID_STATUSES",
    "SUBSCRIPTION_EVENTS",
    "BillingOwner",
    "BillingOwnerStore",
    "LookupKeyCatalogue",
    "PriceCatalogue",
    "PriceNotFound",
    "ReleasableClaimStore",
    "StripeSubscription",
    "StripeSubscriptionInvalid",
    "SubscriptionItem",
    "SubscriptionPrice",
    "SubscriptionState",
    "SubscriptionStatus",
    "SubscriptionSync",
    "SyncOutcome",
    "WebhookResult",
    "subscription_state",
]

type SubscriptionStatus = Literal[
    "incomplete",
    "incomplete_expired",
    "trialing",
    "active",
    "past_due",
    "canceled",
    "unpaid",
    "paused",
]
"""Every status a Stripe subscription can hold."""

type SyncOutcome = Literal["synced", "no_owner", "stale"]
"""What syncing one subscription did: wrote it, found no owner for it, or skipped an old one."""

PAID_STATUSES: Final[frozenset[SubscriptionStatus]] = frozenset({"active", "trialing"})
"""The subscription statuses that hold a paid plan. Every other status is free at once."""

SUBSCRIPTION_EVENTS: Final = frozenset(
    {
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
    }
)
"""The subscription lifecycle events, whose object is the subscription itself."""

HANDLED_EVENTS: Final = SUBSCRIPTION_EVENTS | {"checkout.session.completed", "invoice.payment_failed"}
"""Every event type the sync acts on; a product's webhook endpoint subscribes to exactly these."""

_log = logging.getLogger(__name__)


class StripeSubscriptionInvalid(StripeIntegrationError):
    """Stripe answered a subscription that does not have the shape the sync reads."""


class PriceNotFound(StripeIntegrationError):
    """No active Stripe price carries the lookup key a Checkout needs."""


def _reference_id(value: object) -> object:
    """The id of a Stripe reference that may be an id string or an expanded object.

    Args:
        value: The reference as Stripe sent it.

    Returns:
        The id of an expanded object, or the value unchanged.
    """
    if isinstance(value, Mapping):
        return value.get("id")
    return value


class SubscriptionPrice(BaseModel):
    """The part of a Stripe price the sync reads.

    Attributes:
        id: The price id, such as `price_...`.
        lookup_key: The price's lookup key, such as `premium_monthly`, when it has one.
    """

    model_config = ConfigDict(extra="ignore", frozen=True)

    id: str | None = None
    lookup_key: str | None = None


class SubscriptionItem(BaseModel):
    """The part of a Stripe subscription item the sync reads.

    Attributes:
        id: The subscription item id, such as `si_...`.
        quantity: How many units the item bills, absent for a metered price.
        current_period_end: When the item's current period ends, as a Unix timestamp.
        price: The price the item bills.
    """

    model_config = ConfigDict(extra="ignore", frozen=True)

    id: str | None = None
    quantity: int | None = None
    current_period_end: int | None = None
    price: SubscriptionPrice = Field(default_factory=SubscriptionPrice)


class _SubscriptionItems(BaseModel):
    """A Stripe subscription's `items` list."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    data: tuple[SubscriptionItem, ...] = ()


class StripeSubscription(BaseModel):
    """The part of a Stripe subscription the sync reads, validated at the boundary.

    Attributes:
        id: The subscription id, such as `sub_...`.
        customer: The id of the customer the subscription bills; an expanded customer is
            read as its id.
        status: The subscription's status.
        metadata: The subscription's metadata.
        items: The subscription's line items.
        current_period_end: The subscription-level period end older API versions send, as a
            Unix timestamp.
        cancel_at_period_end: Whether the subscription ends when its current period does.
    """

    model_config = ConfigDict(extra="ignore", frozen=True)

    id: str = Field(min_length=1)
    customer: str = Field(min_length=1)
    status: SubscriptionStatus
    metadata: dict[str, str] = Field(default_factory=dict)
    items: _SubscriptionItems = Field(default_factory=_SubscriptionItems)
    current_period_end: int | None = None
    cancel_at_period_end: bool = False

    @field_validator("customer", mode="before")
    @classmethod
    def _customer_id(cls, value: object) -> object:
        """Accept an expanded customer as its id.

        Args:
            value: The `customer` field as Stripe sent it.

        Returns:
            The customer id, or the value unchanged for the type check to judge.
        """
        return _reference_id(value)

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> StripeSubscription:
        """Validate a subscription Stripe answered as a plain dict.

        Args:
            payload: The subscription, such as `BillingGateway.retrieve_subscription` answers.

        Returns:
            The validated subscription.

        Raises:
            StripeSubscriptionInvalid: When the payload lacks an id, a customer or a known
                status, or a field has the wrong type.
        """
        try:
            return cls.model_validate(dict(payload))
        except ValidationError:
            msg = "Stripe answered a subscription the sync cannot read"
            raise StripeSubscriptionInvalid(msg) from None

    @property
    def line_items(self) -> tuple[SubscriptionItem, ...]:
        """The subscription's line items, in Stripe's order."""
        return self.items.data

    @property
    def period_end(self) -> datetime | None:
        """When the current period ends: the latest item period end, else the subscription's own."""
        ends = [item.current_period_end for item in self.items.data if item.current_period_end]
        if not ends and self.current_period_end:
            ends = [self.current_period_end]
        return datetime.fromtimestamp(max(ends), UTC) if ends else None


class PriceCatalogue[PlanT](Protocol):
    """Maps a Stripe price to the product's plan, the one thing the sync cannot know."""

    def plan_for(self, price: SubscriptionPrice) -> PlanT | None:
        """The plan a price sells, or None when the price is not one the product sells.

        Args:
            price: The price a subscription item bills.

        Returns:
            The plan, or None for an unknown price.
        """
        ...


class LookupKeyCatalogue[PlanT]:
    """A `PriceCatalogue` that knows a price by its lookup key, so it runs on any Stripe account.

    Attributes:
        plans: Every lookup key the product sells, mapped to its plan.
    """

    def __init__(self, plans: Mapping[str, PlanT]) -> None:
        """Hold the lookup key to plan map.

        Args:
            plans: Every lookup key the product sells, mapped to its plan.
        """
        self.plans: Mapping[str, PlanT] = dict(plans)

    def __repr__(self) -> str:
        """Name the class and its lookup keys."""
        return f"LookupKeyCatalogue({sorted(self.plans)!r})"

    def plan_for(self, price: SubscriptionPrice) -> PlanT | None:
        """The plan the price's lookup key names, or None.

        Args:
            price: The price a subscription item bills.

        Returns:
            The plan, or None when the price has no lookup key or an unknown one.
        """
        if price.lookup_key is None:
            return None
        return self.plans.get(price.lookup_key)


@dataclass(frozen=True)
class SubscriptionState[PlanT]:
    """What a Stripe subscription means for its owner, ready to store.

    Attributes:
        subscription_id: The subscription id.
        customer_id: The customer the subscription bills.
        status: The subscription's status.
        paid: Whether the owner holds a paid plan: the status is in `PAID_STATUSES` and the
            catalogue knows the price.
        plan: The plan the owner holds, or None when the subscription is not paid.
        price_id: The id of the price the state was read from, when there is one.
        lookup_key: That price's lookup key, when it has one.
        quantity: That item's quantity, such as a seat count.
        item_id: That subscription item's id, which a quantity change needs.
        period_end: When the current period ends.
        cancel_at_period_end: Whether the subscription ends when its current period does.
        metadata: The subscription's metadata.
    """

    subscription_id: str
    customer_id: str
    status: SubscriptionStatus
    paid: bool
    plan: PlanT | None
    price_id: str | None
    lookup_key: str | None
    quantity: int | None
    item_id: str | None
    period_end: datetime | None
    cancel_at_period_end: bool
    metadata: Mapping[str, str]


def subscription_state[PlanT](
    subscription: StripeSubscription | Mapping[str, object],
    catalogue: PriceCatalogue[PlanT],
) -> SubscriptionState[PlanT]:
    """Map a Stripe subscription to the state its owner stores.

    The plan comes from the first item whose price the catalogue knows, or the first item
    when it knows none. Only a status in `PAID_STATUSES` with a known price is paid, so a
    `past_due`, `unpaid` or `incomplete` subscription is free at once and an unknown price
    never grants a plan. The period end is the latest item period end, falling back to the
    subscription-level field older API versions send.

    Args:
        subscription: The subscription, validated or as a plain dict.
        catalogue: The product's price to plan map.

    Returns:
        The subscription's state.

    Raises:
        StripeSubscriptionInvalid: When a plain dict is not a subscription the sync can read.
    """
    validated = (
        subscription if isinstance(subscription, StripeSubscription) else StripeSubscription.from_payload(subscription)
    )
    priced = [(item, catalogue.plan_for(item.price)) for item in validated.line_items]
    known = [(item, plan) for item, plan in priced if plan is not None]
    item, plan = (known or priced or [(None, None)])[0]
    paid = validated.status in PAID_STATUSES and plan is not None
    return SubscriptionState(
        subscription_id=validated.id,
        customer_id=validated.customer,
        status=validated.status,
        paid=paid,
        plan=plan if paid else None,
        price_id=item.price.id if item is not None else None,
        lookup_key=item.price.lookup_key if item is not None else None,
        quantity=item.quantity if item is not None else None,
        item_id=item.id if item is not None else None,
        period_end=validated.period_end,
        cancel_at_period_end=validated.cancel_at_period_end,
        metadata=dict(validated.metadata),
    )


class BillingOwner(Protocol):
    """What the sync reads from an owner the product stores: a user, a workspace, an org."""

    @property
    def owner_id(self) -> str:
        """The owner's id, stored in Stripe metadata under the store's `owner_key`."""
        ...

    @property
    def customer_id(self) -> str | None:
        """The Stripe customer id the owner has stored, or None."""
        ...

    @property
    def subscription_id(self) -> str | None:
        """The Stripe subscription id the owner has stored, or None."""
        ...


class BillingOwnerStore[OwnerT: BillingOwner, PlanT](Protocol):
    """Where the product keeps its billing owners; the sync reads and writes them only here."""

    @property
    def owner_key(self) -> str:
        """The Stripe metadata key naming the owner, such as `user_id` or `workspace_id`."""
        ...

    def get_owner(self, owner_id: str) -> OwnerT | None:
        """The owner with this id, or None.

        Args:
            owner_id: An owner id read from Stripe metadata or a Checkout reference. It came
                from Stripe, so it may name no owner or be malformed.

        Returns:
            The owner, or None.
        """
        ...

    def get_owner_by_customer(self, customer_id: str) -> OwnerT | None:
        """The owner that stored this customer id, or None when the product cannot look it up.

        Args:
            customer_id: A Stripe customer id.

        Returns:
            The owner, or None.
        """
        ...

    def save_customer_id(self, owner: OwnerT, customer_id: str) -> None:
        """Store the owner's Stripe customer id.

        Args:
            owner: The owner.
            customer_id: The customer id to store.
        """
        ...

    def apply_subscription(self, owner: OwnerT, state: SubscriptionState[PlanT]) -> None:
        """Store a subscription's state on its owner, including its customer id.

        Args:
            owner: The owner the subscription belongs to.
            state: The subscription's state.
        """
        ...


class ReleasableClaimStore(EventClaimStore, Protocol):
    """An `EventClaimStore` that can give a claim back, so a failed event can be retried.

    `webbpulse.dynamodb.IdempotencyStore` and `webbpulse.testing.FakeIdempotencyStore` both
    satisfy it.
    """

    def release(self, key: str) -> None:
        """Give up the claim on `key`.

        Args:
            key: The claimed key.
        """
        ...


class WebhookResult(NamedTuple):
    """What `SubscriptionSync.process_webhook_event` did with one event.

    Attributes:
        handled: The event was claimed and applied.
        duplicate: The event was claimed before, so nothing was done again.
    """

    handled: bool
    duplicate: bool


class SubscriptionSync[OwnerT: BillingOwner, PlanT]:
    """Customers, Checkout and webhook subscription sync for one kind of billing owner.

    Attributes:
        gateway: The Stripe gateway every call goes through.
        owners: The product's owner store.
        catalogue: The product's price to plan map.
    """

    def __init__(
        self,
        *,
        gateway: BillingGateway,
        owners: BillingOwnerStore[OwnerT, PlanT],
        catalogue: PriceCatalogue[PlanT],
    ) -> None:
        """Hold the gateway and the product's owner store and catalogue.

        Args:
            gateway: The Stripe gateway, such as `StripeGateway` or `FakeStripeGateway`.
            owners: The product's owner store.
            catalogue: The product's price to plan map.
        """
        self.gateway = gateway
        self.owners = owners
        self.catalogue = catalogue

    def __repr__(self) -> str:
        """Name the class and the owner key only."""
        return f"SubscriptionSync(owner_key={self.owners.owner_key!r})"

    def ensure_customer(self, owner: OwnerT, *, email: str | None = None, name: str | None = None) -> str:
        """The owner's one Stripe customer id, created at most once and stored when new.

        The gateway answers the same customer to every concurrent caller, so whichever
        racer's write lands last stores the same id.

        Args:
            owner: The owner.
            email: The customer's email, used only when the customer is created.
            name: The customer's name, used only when the customer is created.

        Returns:
            The customer id.
        """
        customer_id = self.gateway.ensure_customer(
            owner_key=self.owners.owner_key,
            owner_id=owner.owner_id,
            email=email,
            name=name,
            customer_id=owner.customer_id,
        )
        if customer_id != owner.customer_id:
            self.owners.save_customer_id(owner, customer_id)
        return customer_id

    def start_checkout(
        self,
        owner: OwnerT,
        *,
        lookup_key: str,
        success_url: str,
        cancel_url: str,
        quantity: int = 1,
        email: str | None = None,
        name: str | None = None,
        metadata: Mapping[str, str] | None = None,
    ) -> str:
        """Create a subscription Checkout Session for the price a lookup key names.

        The session's reference and its metadata name the owner, so the webhook finds the
        owner from either.

        Args:
            owner: The owner buying the subscription.
            lookup_key: The lookup key of the price to sell.
            success_url: Where Checkout returns the browser after payment.
            cancel_url: Where Checkout returns the browser when cancelled.
            quantity: How many units to bill, such as seats.
            email: The customer's email, used only when the customer is created.
            name: The customer's name, used only when the customer is created.
            metadata: More metadata for the session; the owner key always wins.

        Returns:
            The Checkout Session URL.

        Raises:
            PriceNotFound: When no active price carries `lookup_key`.
        """
        price_id = self.gateway.find_price_id(lookup_key)
        if price_id is None:
            raise PriceNotFound(lookup_key)
        customer_id = self.ensure_customer(owner, email=email, name=name)
        return self.gateway.create_checkout_session(
            customer_id=customer_id,
            price_id=price_id,
            reference_id=owner.owner_id,
            success_url=success_url,
            cancel_url=cancel_url,
            quantity=quantity,
            metadata={**(metadata or {}), self.owners.owner_key: owner.owner_id},
        )

    def _find_owner(self, subscription: StripeSubscription, owner_ref: str | None) -> OwnerT | None:
        """The owner a subscription belongs to: by its metadata, the event's reference, then its customer.

        Args:
            subscription: The validated subscription.
            owner_ref: The owner id the event named, such as a Checkout's reference, or None.

        Returns:
            The owner, or None when nothing names one the store holds.
        """
        for candidate in (subscription.metadata.get(self.owners.owner_key), owner_ref):
            if candidate:
                owner = self.owners.get_owner(candidate)
                if owner is not None:
                    return owner
        return self.owners.get_owner_by_customer(subscription.customer)

    def sync_subscription(self, subscription_id: str, *, owner_ref: str | None = None) -> SyncOutcome:
        """Re-fetch a subscription from Stripe and store its state on its owner.

        Args:
            subscription_id: The subscription to sync.
            owner_ref: The owner id the event named, such as a Checkout's reference.

        Returns:
            `synced` when the state was stored, `no_owner` when no owner matches, and
            `stale` when the subscription is unpaid and not the one the owner holds.

        Raises:
            StripeSubscriptionInvalid: When Stripe answers a subscription the sync cannot read.
        """
        subscription = StripeSubscription.from_payload(self.gateway.retrieve_subscription(subscription_id))
        owner = self._find_owner(subscription, owner_ref)
        if owner is None:
            _log.warning("A Stripe subscription matches no billing owner.", extra={"subscription_id": subscription.id})
            return "no_owner"
        state = subscription_state(subscription, self.catalogue)
        held = owner.subscription_id
        if held and held != state.subscription_id and not state.paid:
            _log.info(
                "Ignored an unpaid subscription the billing owner no longer holds.",
                extra={"owner_id": owner.owner_id, "subscription_id": state.subscription_id},
            )
            return "stale"
        self.owners.apply_subscription(owner, state)
        _log.info(
            "Synced a Stripe subscription onto a billing owner.",
            extra={
                "event": "billing.subscription.synced",
                "owner_id": owner.owner_id,
                "subscription_id": state.subscription_id,
                "status": state.status,
                "paid": state.paid,
            },
        )
        return "synced"

    def apply_event(self, event: StripeEvent) -> bool:
        """Apply one verified event, answering whether it stored a subscription on an owner.

        Args:
            event: The verified event.

        Returns:
            True when the event's subscription was synced onto its owner.

        Raises:
            StripeSubscriptionInvalid: When Stripe answers a subscription the sync cannot read.
        """
        if event.type not in HANDLED_EVENTS:
            return False
        subscription_id = event.subscription_id
        if not subscription_id:
            return False
        return self.sync_subscription(subscription_id, owner_ref=event.reference_id) == "synced"

    def process_webhook_event(self, event: StripeEvent, claims: ReleasableClaimStore) -> WebhookResult:
        """Claim a verified event and apply it, releasing the claim when applying fails.

        An event type outside `HANDLED_EVENTS` is not claimed. A failure while applying
        gives the claim back and re-raises, so the webhook answers an error and Stripe's
        retry does the work.

        Args:
            event: The verified event.
            claims: The store event ids are claimed in.

        Returns:
            Whether the event was handled, and whether it was a duplicate.
        """
        if event.type not in HANDLED_EVENTS:
            return WebhookResult(handled=False, duplicate=False)
        if not claim_webhook_event(event, claims):
            return WebhookResult(handled=False, duplicate=True)
        try:
            self.apply_event(event)
        except Exception:
            claims.release(event_claim_key(event.id))
            raise
        return WebhookResult(handled=True, duplicate=False)
