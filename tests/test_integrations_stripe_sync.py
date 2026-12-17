"""`webbpulse.integrations.stripe_sync`: subscription state, customers, Checkout and webhook sync."""

from __future__ import annotations

import subprocess  # nosec B404
import sys
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Literal

import pytest

from webbpulse.integrations.stripe import StripeEvent, event_claim_key
from webbpulse.integrations.stripe_sync import (
    HANDLED_EVENTS,
    PAID_STATUSES,
    LookupKeyCatalogue,
    PriceNotFound,
    StripeSubscription,
    StripeSubscriptionInvalid,
    SubscriptionPrice,
    SubscriptionState,
    SubscriptionSync,
    WebhookResult,
    subscription_state,
)
from webbpulse.testing import FakeIdempotencyStore, FakeStripeGateway

type Plan = Literal["standard", "business"]

CATALOGUE: LookupKeyCatalogue[Plan] = LookupKeyCatalogue(
    {"standard_monthly": "standard", "business_annual": "business"}
)

PRICES = {"standard_monthly": "price_standard", "business_annual": "price_business", "legacy": "price_legacy"}

OWNER_ID = "ws_one"


@dataclass(frozen=True)
class Workspace:
    """A billing owner as a product might store it."""

    owner_id: str
    customer_id: str | None = None
    subscription_id: str | None = None
    state: SubscriptionState[Plan] | None = None


@dataclass
class Workspaces:
    """An in-memory `BillingOwnerStore` that records every write."""

    owners: dict[str, Workspace] = field(default_factory=dict)
    customer_writes: list[tuple[str, str]] = field(default_factory=list)
    applied: list[SubscriptionState[Plan]] = field(default_factory=list)
    by_customer: bool = True
    fail_apply: bool = False

    @property
    def owner_key(self) -> str:
        """The metadata key naming a workspace."""
        return "workspace_id"

    def get_owner(self, owner_id: str) -> Workspace | None:
        """The stored workspace, or None."""
        return self.owners.get(owner_id)

    def get_owner_by_customer(self, customer_id: str) -> Workspace | None:
        """The workspace holding the customer, when lookup by customer is on."""
        if not self.by_customer:
            return None
        return next((owner for owner in self.owners.values() if owner.customer_id == customer_id), None)

    def save_customer_id(self, owner: Workspace, customer_id: str) -> None:
        """Store the customer id."""
        self.customer_writes.append((owner.owner_id, customer_id))
        self.owners[owner.owner_id] = replace(self.owners[owner.owner_id], customer_id=customer_id)

    def apply_subscription(self, owner: Workspace, state: SubscriptionState[Plan]) -> None:
        """Store the subscription state, or fail when asked to."""
        if self.fail_apply:
            msg = "the store is down"
            raise RuntimeError(msg)
        self.applied.append(state)
        self.owners[owner.owner_id] = replace(
            self.owners[owner.owner_id],
            customer_id=state.customer_id,
            subscription_id=state.subscription_id,
            state=state,
        )


def _subscription(
    *,
    status: str = "active",
    lookup_key: str | None = "standard_monthly",
    items: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """A subscription payload as Stripe answers it."""
    data = (
        items
        if items is not None
        else [
            {
                "id": "si_1",
                "quantity": 3,
                "current_period_end": 1_800_000_000,
                "price": {"id": "price_1", "lookup_key": lookup_key},
            }
        ]
    )
    return {
        "id": "sub_1",
        "object": "subscription",
        "customer": "cus_1",
        "status": status,
        "items": {"data": data},
        **extra,
    }


def _sync(owners: Workspaces | None = None) -> tuple[SubscriptionSync[Workspace, Plan], Workspaces, FakeStripeGateway]:
    """A sync over a fake gateway and an in-memory store holding one workspace."""
    store = owners or Workspaces(owners={OWNER_ID: Workspace(OWNER_ID)})
    gateway = FakeStripeGateway(prices=PRICES)
    return SubscriptionSync(gateway=gateway, owners=store, catalogue=CATALOGUE), store, gateway


def _event(event_type: str, data_object: dict[str, Any], event_id: str = "evt_1") -> StripeEvent:
    """A verified event carrying `data_object`."""
    return StripeEvent.from_payload({"id": event_id, "type": event_type, "data": {"object": data_object}})


@pytest.mark.parametrize(
    ("status", "paid"),
    [
        ("active", True),
        ("trialing", True),
        ("past_due", False),
        ("unpaid", False),
        ("incomplete", False),
        ("incomplete_expired", False),
        ("canceled", False),
        ("paused", False),
    ],
)
def test_only_active_and_trialing_with_a_known_price_are_paid(status: str, *, paid: bool) -> None:
    """The paid matrix: a status in PAID_STATUSES and a known price."""
    state = subscription_state(_subscription(status=status), CATALOGUE)

    assert state.paid is paid
    assert state.plan == ("standard" if paid else None)
    assert state.status == status
    assert (status in PAID_STATUSES) is paid


@pytest.mark.parametrize("lookup_key", ["legacy", None])
def test_an_unknown_price_stays_free_even_when_active(lookup_key: str | None) -> None:
    """A price the catalogue does not know never grants a plan."""
    state = subscription_state(_subscription(lookup_key=lookup_key), CATALOGUE)

    assert state.paid is False
    assert state.plan is None
    assert state.lookup_key == lookup_key


def test_the_state_reads_the_first_item_and_the_subscription() -> None:
    """Price, quantity, item, customer and cancel flag come through."""
    state = subscription_state(
        _subscription(
            customer={"id": "cus_expanded", "object": "customer"},
            cancel_at_period_end=True,
            metadata={"workspace_id": OWNER_ID},
        ),
        CATALOGUE,
    )

    assert state.subscription_id == "sub_1"
    assert state.customer_id == "cus_expanded"
    assert state.price_id == "price_1"
    assert state.lookup_key == "standard_monthly"
    assert state.quantity == 3
    assert state.item_id == "si_1"
    assert state.cancel_at_period_end is True
    assert state.metadata == {"workspace_id": OWNER_ID}
    assert state.period_end == datetime.fromtimestamp(1_800_000_000, UTC)


def test_the_plan_comes_from_the_first_known_item() -> None:
    """An unknown add-on item before the plan's item does not hide the plan."""
    items = [
        {"id": "si_addon", "quantity": 1, "price": {"id": "price_addon", "lookup_key": "addon"}},
        {"id": "si_plan", "quantity": 5, "price": {"id": "price_business", "lookup_key": "business_annual"}},
    ]
    state = subscription_state(_subscription(items=items), CATALOGUE)

    assert state.plan == "business"
    assert state.item_id == "si_plan"
    assert state.quantity == 5


def test_the_period_end_is_the_latest_item_end() -> None:
    """Item period ends win over the subscription-level field."""
    items = [
        {"id": "si_a", "current_period_end": 1_700_000_000, "price": {"lookup_key": "standard_monthly"}},
        {"id": "si_b", "current_period_end": 1_750_000_000, "price": {"lookup_key": "addon"}},
    ]
    state = subscription_state(_subscription(items=items, current_period_end=1_600_000_000), CATALOGUE)

    assert state.period_end == datetime.fromtimestamp(1_750_000_000, UTC)


def test_the_period_end_falls_back_to_the_subscription() -> None:
    """Older API versions carry the period end on the subscription only."""
    items = [{"id": "si_a", "price": {"lookup_key": "standard_monthly"}}]

    assert subscription_state(_subscription(items=items, current_period_end=1_600_000_000), CATALOGUE).period_end == (
        datetime.fromtimestamp(1_600_000_000, UTC)
    )
    assert subscription_state(_subscription(items=items), CATALOGUE).period_end is None


def test_a_subscription_without_items_is_free() -> None:
    """No item means no price and no plan."""
    state = subscription_state(_subscription(items=[]), CATALOGUE)

    assert state.paid is False
    assert (state.price_id, state.quantity, state.item_id) == (None, None, None)


@pytest.mark.parametrize(
    "payload",
    [
        {"customer": "cus_1", "status": "active"},
        {"id": "sub_1", "status": "active"},
        {"id": "sub_1", "customer": "cus_1", "status": "exploded"},
        {"id": "sub_1", "customer": "cus_1", "status": "active", "items": {"data": "nope"}},
    ],
)
def test_a_malformed_subscription_is_refused(payload: dict[str, Any]) -> None:
    """The boundary refuses a payload without an id, a customer or a known status."""
    with pytest.raises(StripeSubscriptionInvalid):
        StripeSubscription.from_payload(payload)
    with pytest.raises(StripeSubscriptionInvalid):
        subscription_state(payload, CATALOGUE)


def test_the_lookup_key_catalogue_maps_lookup_keys_only() -> None:
    """A price is known by its lookup key, not its id."""
    assert CATALOGUE.plan_for(SubscriptionPrice(id="price_x", lookup_key="business_annual")) == "business"
    assert CATALOGUE.plan_for(SubscriptionPrice(id="business_annual")) is None
    assert "standard_monthly" in repr(CATALOGUE)


def test_ensure_customer_creates_once_and_stores_once() -> None:
    """A second call answers the stored id without another create or write."""
    sync, store, gateway = _sync()

    first = sync.ensure_customer(store.owners[OWNER_ID], email="a@example.com", name="One")
    second = sync.ensure_customer(store.owners[OWNER_ID])

    assert first == second
    assert gateway.customer_creates == 1
    assert store.customer_writes == [(OWNER_ID, first)]
    assert gateway.customers[first]["metadata"] == {"workspace_id": OWNER_ID}
    assert gateway.customers[first]["email"] == "a@example.com"


def test_ensure_customer_recovers_a_lost_customer_id() -> None:
    """An owner whose stored id was lost gets its existing customer back, not a new one."""
    sync, store, gateway = _sync()
    first = sync.ensure_customer(store.owners[OWNER_ID])
    store.owners[OWNER_ID] = Workspace(OWNER_ID)

    assert sync.ensure_customer(store.owners[OWNER_ID]) == first
    assert gateway.customer_creates == 1


def test_start_checkout_names_the_owner_and_bills_the_quantity() -> None:
    """The session bills the looked-up price and carries the owner in reference and metadata."""
    sync, store, gateway = _sync()

    url = sync.start_checkout(
        store.owners[OWNER_ID],
        lookup_key="standard_monthly",
        success_url="https://app.example/ok",
        cancel_url="https://app.example/no",
        quantity=4,
        metadata={"plan": "standard", "workspace_id": "spoofed"},
    )

    session = gateway.checkout_sessions[-1]
    assert url
    assert session["customer"] == store.owners[OWNER_ID].customer_id
    assert session["client_reference_id"] == OWNER_ID
    assert session["metadata"] == {"plan": "standard", "workspace_id": OWNER_ID}
    assert session["line_items"] == [{"price": "price_standard", "quantity": 4}]


def test_start_checkout_refuses_an_unknown_lookup_key() -> None:
    """No price for the key raises before any customer is made."""
    sync, store, gateway = _sync()

    with pytest.raises(PriceNotFound):
        sync.start_checkout(
            store.owners[OWNER_ID], lookup_key="nope", success_url="https://a/", cancel_url="https://b/"
        )
    assert gateway.customer_creates == 0


def test_a_subscription_event_syncs_the_owner_named_in_metadata() -> None:
    """The re-fetched subscription's state lands on its owner."""
    sync, store, gateway = _sync()
    subscription = gateway.add_subscription(
        "cus_9", lookup_key="standard_monthly", metadata={"workspace_id": OWNER_ID}, quantity=2
    )

    assert sync.apply_event(
        _event("customer.subscription.updated", {"object": "subscription", "id": subscription["id"]})
    )
    owner = store.owners[OWNER_ID]
    assert owner.subscription_id == subscription["id"]
    assert owner.customer_id == "cus_9"
    assert owner.state is not None
    assert owner.state.paid is True
    assert owner.state.plan == "standard"
    assert owner.state.quantity == 2


def test_a_checkout_event_finds_the_owner_by_its_reference() -> None:
    """A subscription without owner metadata is matched by the Checkout's reference."""
    sync, store, gateway = _sync()
    subscription = gateway.add_subscription("cus_9", lookup_key="business_annual")
    event = _event(
        "checkout.session.completed",
        {
            "object": "checkout.session",
            "subscription": subscription["id"],
            "client_reference_id": OWNER_ID,
            "customer": "cus_9",
        },
    )

    assert sync.apply_event(event)
    assert store.applied[-1].plan == "business"


def test_an_invoice_event_finds_the_owner_by_customer() -> None:
    """With neither metadata nor a reference, the stored customer id finds the owner."""
    sync, store, gateway = _sync(Workspaces(owners={OWNER_ID: Workspace(OWNER_ID, customer_id="cus_9")}))
    subscription = gateway.add_subscription("cus_9", status="past_due", lookup_key="standard_monthly")

    assert sync.apply_event(_event("invoice.payment_failed", {"object": "invoice", "subscription": subscription["id"]}))
    assert store.applied[-1].paid is False
    assert store.applied[-1].status == "past_due"


def test_a_subscription_matching_no_owner_is_skipped() -> None:
    """No metadata, reference or stored customer: nothing is written."""
    sync, store, gateway = _sync()
    subscription = gateway.add_subscription(
        "cus_unknown", lookup_key="standard_monthly", metadata={"workspace_id": "ws_gone"}
    )

    assert sync.sync_subscription(subscription["id"]) == "no_owner"
    assert store.applied == []


def test_an_unpaid_old_subscription_does_not_downgrade_the_owner() -> None:
    """A late cancel of a subscription the owner replaced is ignored; a paid one is applied."""
    store = Workspaces(owners={OWNER_ID: Workspace(OWNER_ID, customer_id="cus_9", subscription_id="sub_current")})
    sync, store, gateway = _sync(store)
    old = gateway.add_subscription(
        "cus_9", status="canceled", lookup_key="standard_monthly", metadata={"workspace_id": OWNER_ID}
    )
    new = gateway.add_subscription("cus_9", lookup_key="business_annual", metadata={"workspace_id": OWNER_ID})

    assert sync.sync_subscription(old["id"]) == "stale"
    assert store.applied == []
    assert sync.sync_subscription(new["id"]) == "synced"
    assert store.owners[OWNER_ID].subscription_id == new["id"]


@pytest.mark.parametrize(
    ("event_type", "data_object"),
    [
        ("customer.created", {"object": "customer", "id": "cus_1"}),
        ("checkout.session.completed", {"object": "checkout.session", "mode": "payment"}),
    ],
)
def test_events_without_a_subscription_to_sync_do_nothing(event_type: str, data_object: dict[str, Any]) -> None:
    """Unhandled types and handled events naming no subscription apply nothing."""
    sync, store, _ = _sync()

    assert sync.apply_event(_event(event_type, data_object)) is False
    assert store.applied == []


def test_process_webhook_event_claims_once() -> None:
    """The first delivery is handled, a redelivery is a duplicate, an unhandled type is not claimed."""
    sync, _, gateway = _sync()
    subscription = gateway.add_subscription("cus_9", lookup_key="standard_monthly", metadata={"workspace_id": OWNER_ID})
    claims = FakeIdempotencyStore()
    event = _event("customer.subscription.created", {"object": "subscription", "id": subscription["id"]})

    assert sync.process_webhook_event(event, claims) == WebhookResult(handled=True, duplicate=False)
    assert sync.process_webhook_event(event, claims) == WebhookResult(handled=False, duplicate=True)
    handled, duplicate = sync.process_webhook_event(
        _event("customer.created", {"object": "customer", "id": "cus_9"}, "evt_2"), claims
    )
    assert (handled, duplicate) == (False, False)
    assert event_claim_key("evt_2") not in claims.claims


def test_process_webhook_event_releases_the_claim_when_applying_fails() -> None:
    """A failure gives the claim back, so Stripe's retry does the work."""
    sync, store, gateway = _sync(Workspaces(owners={OWNER_ID: Workspace(OWNER_ID)}, fail_apply=True))
    subscription = gateway.add_subscription("cus_9", lookup_key="standard_monthly", metadata={"workspace_id": OWNER_ID})
    claims = FakeIdempotencyStore()
    event = _event("customer.subscription.updated", {"object": "subscription", "id": subscription["id"]})

    with pytest.raises(RuntimeError):
        sync.process_webhook_event(event, claims)

    store.fail_apply = False
    assert sync.process_webhook_event(event, claims) == WebhookResult(handled=True, duplicate=False)
    assert store.applied[-1].subscription_id == subscription["id"]


def test_the_handled_events_are_the_billing_events() -> None:
    """Exactly the events both products subscribe to."""
    assert {
        "checkout.session.completed",
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
        "invoice.payment_failed",
    } == HANDLED_EVENTS


def test_importing_the_module_does_not_import_stripe() -> None:
    """The sync loads without the `stripe` package."""
    code = "import sys, webbpulse.integrations.stripe_sync; print('stripe' in sys.modules)"
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)  # nosec B603

    assert result.stdout.strip() == "False"
