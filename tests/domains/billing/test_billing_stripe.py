"""Tests for `webbpulse.billing.stripe`: Checkout, portal, comp grants and webhook plan sync.

Every webhook body is a recorded Stripe payload under `tests/domains/billing/fixtures/stripe`, with the
customer, subscription, org and product ids filled in per test. Stripe itself is the
in-memory `FakeStripeGateway`; no test reaches a real Stripe API.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypedDict

import pytest

from webbpulse.abuse import ABUSE_AUDIT_ACTIONS, OPERATOR_DETECTOR, SuspensionService
from webbpulse.audit import AuditActor, AuditCatalogue, AuditRecorder, InMemoryAuditLogStore
from webbpulse.billing import (
    AlreadySubscribed,
    BillingService,
    BillingState,
    BillingSummary,
    FreePlanCheckout,
    Limit,
    NoStripeCustomer,
    Plan,
    PlanCatalogue,
    UnknownPlan,
    WebhookOutcome,
    load_billing_stripe_settings,
)
from webbpulse.billing.stripe import BillingNotice
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.integrations.stripe import StripeNotConfigured, StripeSignatureError
from webbpulse.tenancy.core import Forbidden, Org, OrgContext, OrgId, OrgRole, SuspensionCause
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    DynamoWebhookEventStore,
    directory_table_spec,
    org_scoped_table_spec,
)
from webbpulse.testing import FakeStripeGateway, sign_stripe_payload

FIXTURES = Path(__file__).parent / "fixtures" / "stripe"
MEMBERS_TABLE = "org-members"
WEBHOOK_SECRET = "whsec_test_billing_fixture_secret"
PRODUCT = "tf"
CREATED = 1767225600
NOW = datetime(2026, 1, 2, tzinfo=UTC)
PRICES = {"tf_team_monthly": "price_team", "tf_business_monthly": "price_biz", "tf_runs_monthly": "price_runs"}

FREE = Plan(lookup_key="tf_free_monthly", product=PRODUCT, features=frozenset({"tf.runs"}), trial_days=0, is_free=True)
TEAM = Plan(
    lookup_key="tf_team_monthly",
    product=PRODUCT,
    name="Team",
    features=frozenset({"tf.runs", "tf.policy_checks"}),
    limits=(Limit(meter="tf.runs", kind="overage", included=100),),
    metered_lookup_keys=("tf_runs_monthly",),
)
BUSINESS = Plan(
    lookup_key="tf_business_monthly",
    product=PRODUCT,
    features=frozenset({"tf.runs", "tf.policy_checks", "tf.sso"}),
)
WITH_FREE = PlanCatalogue(product=PRODUCT, plans=(FREE, TEAM, BUSINESS), free_plan=FREE.lookup_key)
PAID_ONLY = PlanCatalogue(product=PRODUCT, plans=(TEAM, BUSINESS))


class Ids(TypedDict):
    """The ids one subscribed org's events carry."""

    org_id: OrgId
    customer_id: str
    subscription_id: str


@dataclass
class RecordingAudit:
    """An `AuditSink` that keeps every event."""

    events: list[tuple[str, str, str, dict[str, str]]] = field(default_factory=list)

    async def emit(
        self,
        org_id: OrgId,
        *,
        actor: str,
        action: str,
        target: str,
        detail: Mapping[str, str],
    ) -> None:
        """Keep the event."""
        self.events.append((org_id, actor, action, dict(detail)))

    def actions(self) -> list[str]:
        """Every action recorded, in order."""
        return [action for _, _, action, _ in self.events]


@dataclass
class RecordingNotifier:
    """A `BillingNotifier` that keeps every notice."""

    notices: list[tuple[str, BillingNotice, list[str], BillingSummary]] = field(default_factory=list)

    async def notify(
        self,
        org_id: OrgId,
        notice: BillingNotice,
        *,
        recipients: Sequence[str],
        summary: BillingSummary,
    ) -> None:
        """Keep the notice."""
        self.notices.append((org_id, notice, list(recipients), summary))


@dataclass
class RecordingEvents:
    """A `WebhookEventStore` over another that keeps every release it is asked for."""

    inner: DynamoWebhookEventStore
    released: list[tuple[str, str]] = field(default_factory=list)

    async def claim(self, provider: str, event_id: str) -> bool:
        """Claim through the wrapped store."""
        return await self.inner.claim(provider, event_id)

    async def release(self, provider: str, event_id: str) -> None:
        """Keep the release, then release through the wrapped store."""
        self.released.append((provider, event_id))
        await self.inner.release(provider, event_id)


class NoKeyDirectory(DynamoOrgDirectory):
    """A directory that fails any attempt to record a key, proving billing never touches one."""

    async def set_kek_version(self, org_id: OrgId, version: int) -> Org:
        """Refuse: billing creates and records no key."""
        msg = "billing must not touch the org's key"
        raise AssertionError(msg)


@dataclass
class Harness:
    """A billing service over moto tables and the fake gateway, with its recorders."""

    service: BillingService
    directory: NoKeyDirectory
    gateway: FakeStripeGateway
    audit: RecordingAudit
    notifier: RecordingNotifier
    clock: list[datetime]

    def org(self, slug: str = "alpha") -> Org:
        """A pending org owned by `owner`, with a billing member `biller` and a member `member`."""
        org = asyncio.run(self.directory.create_org(slug=slug, name=slug.title(), owner_user_id="owner"))
        roles: dict[str, OrgRole] = {"biller": "billing", "member": "member"}
        for user_id, role in roles.items():
            asyncio.run(self.directory.set_role(org.org_id, user_id, role))
        return org

    def ctx(self, org_id: OrgId, user_id: str = "owner", role: OrgRole = "owner") -> OrgContext:
        """The org context of `user_id` acting as `role`."""
        org = asyncio.run(self.directory.get_org(org_id))
        assert org is not None
        return OrgContext(org=org, user_id=user_id, role=role)

    def state(self, org_id: OrgId) -> BillingState:
        """The org's stored billing state."""
        return asyncio.run(self.service.state(org_id))

    def status(self, org_id: OrgId) -> str:
        """The org's status."""
        org = asyncio.run(self.directory.get_org(org_id))
        assert org is not None
        return org.status

    def cause(self, org_id: OrgId) -> SuspensionCause | None:
        """The org's recorded suspension cause."""
        org = asyncio.run(self.directory.get_org(org_id))
        assert org is not None
        return org.suspension_cause

    def suspensions(self) -> SuspensionService:
        """The abuse suspension service over the same directory."""
        recorder = AuditRecorder(InMemoryAuditLogStore(), AuditCatalogue(ABUSE_AUDIT_ACTIONS), best_effort=False)
        return SuspensionService(self.directory, recorder, metrics_enabled=False)

    def metered(self) -> tuple[OrgId, ...]:
        """Every org on the `METERED` list."""
        return asyncio.run(self.directory.metered_org_ids())

    def subscribe(self, org_id: OrgId, customer_id: str, *, product: str = PRODUCT) -> str:
        """Seed the recorded subscription in the fake Stripe for `customer_id` and answer its id."""
        subscription_id = f"sub_{product}_{org_id[-8:].lower()}"
        self.gateway.subscriptions[subscription_id] = fixture(
            "subscription.json",
            customer=customer_id,
            subscription=subscription_id,
            org_id=org_id,
            product=product,
        )
        return subscription_id

    def subscription(self, subscription_id: str) -> dict[str, Any]:
        """The fake Stripe's live subscription, to change as Stripe would."""
        live: dict[str, Any] = self.gateway.subscriptions[subscription_id]
        return live

    def deliver(
        self,
        name: str,
        *,
        org_id: OrgId,
        customer_id: str,
        subscription_id: str,
        created: int = CREATED,
        event_id: str | None = None,
        product: str = PRODUCT,
        changes: Mapping[str, Any] | None = None,
    ) -> WebhookOutcome:
        """Sign and deliver one recorded event."""
        body = fixture(name, customer=customer_id, subscription=subscription_id, org_id=org_id, product=product)
        body["created"] = created
        if event_id is not None:
            body["id"] = event_id
        body["data"]["object"].update(changes or {})
        payload = json.dumps(body).encode()
        return asyncio.run(self.service.handle_webhook(payload, sign_stripe_payload(payload, WEBHOOK_SECRET)))

    def checkout(self, org_id: OrgId, lookup_key: str = "tf_team_monthly", quantity: int = 3) -> tuple[str, str]:
        """Run a Checkout to completion and answer the customer and subscription ids."""
        asyncio.run(
            self.service.checkout_session(
                self.ctx(org_id),
                lookup_key=lookup_key,
                quantity=quantity,
                success_url="https://app.example.test/ok",
                cancel_url="https://app.example.test/cancel",
            )
        )
        customer_id = next(iter(self.gateway.customers))
        subscription_id = self.subscribe(org_id, customer_id)
        outcome = self.deliver(
            "checkout_session_completed.json",
            org_id=org_id,
            customer_id=customer_id,
            subscription_id=subscription_id,
        )
        assert outcome.result == "processed"
        return customer_id, subscription_id


def fixture(name: str, *, customer: str, subscription: str, org_id: str, product: str) -> dict[str, Any]:
    """A recorded Stripe payload with its placeholder ids filled in."""
    text = (FIXTURES / name).read_text()
    for placeholder, value in {
        "__CUSTOMER__": customer,
        "__SUBSCRIPTION__": subscription,
        "__ORG_ID__": org_id,
        "__PRODUCT__": product,
    }.items():
        text = text.replace(placeholder, value)
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def make_harness(catalogue: PlanCatalogue) -> Harness:
    """A harness over the moto tables, which the caller has created."""
    directory = NoKeyDirectory(Repository(DIRECTORY_TABLE_NAME, prefix=""), Repository(MEMBERS_TABLE, prefix=""))
    gateway = FakeStripeGateway(prices=PRICES, webhook_secret=WEBHOOK_SECRET)
    audit = RecordingAudit()
    notifier = RecordingNotifier()
    clock = [NOW]
    service = BillingService(
        gateway,
        directory,
        catalogue,
        events=DynamoWebhookEventStore(Repository(DIRECTORY_TABLE_NAME, prefix="")),
        audit=audit,
        notifier=notifier,
        clock=lambda: clock[0],
    )
    return Harness(service, directory, gateway, audit, notifier, clock)


@pytest.fixture
def tables(dynamodb_resource: Any) -> None:
    """The directory and members tables in moto."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )


@pytest.fixture
def harness(tables: None) -> Harness:
    """A harness for a product with a free plan."""
    return make_harness(WITH_FREE)


@pytest.fixture
def paid_harness(tables: None) -> Harness:
    """A harness for a product with no free plan."""
    return make_harness(PAID_ONLY)


def test_service_takes_no_keyring() -> None:
    """Checkout creates no keys, so the service has no keyring seam at all."""
    parameters = inspect.signature(BillingService.__init__).parameters
    assert not any("key" in name for name in parameters)


def test_checkout_creates_one_customer_and_a_trial_session(harness: Harness) -> None:
    """The first Checkout creates the customer, tags it, collects a card and starts the trial."""
    org = harness.org()
    url = asyncio.run(
        harness.service.checkout_session(
            harness.ctx(org.org_id),
            lookup_key="tf_team_monthly",
            quantity=3,
            success_url="https://app.example.test/ok",
            cancel_url="https://app.example.test/cancel",
        )
    )
    assert url.startswith("https://")
    assert harness.gateway.customer_creates == 1
    customer = next(iter(harness.gateway.customers.values()))
    assert customer["metadata"] == {"org_id": org.org_id, "product": PRODUCT}
    [session] = harness.gateway.checkout_sessions
    assert session["trial_period_days"] == 14
    assert session["payment_method_collection"] == "always"
    assert session["client_reference_id"] == org.org_id
    assert session["metadata"] == {"org_id": org.org_id, "product": PRODUCT}
    assert session["line_items"] == [{"price": "price_team", "quantity": 3}, {"price": "price_runs"}]
    assert harness.status(org.org_id) == "pending"
    assert harness.audit.actions() == ["billing.checkout_started"]


def test_checkout_completion_links_customer_and_activates_without_touching_keys(harness: Harness) -> None:
    """Completion links the customer, writes the trial, lists the org as metered and creates no key."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)

    linked = asyncio.run(harness.directory.org_by_external("stripe_customer", customer_id))
    assert linked is not None
    assert linked.org_id == org.org_id
    assert linked.stripe_customer_id == customer_id
    assert linked.kek_version is None
    assert harness.status(org.org_id) == "active"
    state = harness.state(org.org_id)
    assert state.status == "trialing"
    assert state.plan_lookup_key == "tf_team_monthly"
    assert state.quantity == 3
    assert state.stripe_subscription_id == subscription_id
    assert state.trial_end == datetime(2026, 1, 15, tzinfo=UTC)
    assert state.metered is True
    assert harness.metered() == (org.org_id,)
    assert "billing.checkout_completed" in harness.audit.actions()


def test_free_plan_checkout_creates_no_customer(harness: Harness) -> None:
    """A free plan is refused before any Stripe call, and a free org never gets a customer."""
    org = harness.org()
    ctx = harness.ctx(org.org_id)
    with pytest.raises(FreePlanCheckout):
        asyncio.run(
            harness.service.checkout_session(
                ctx,
                lookup_key="tf_free_monthly",
                quantity=1,
                success_url="https://app.example.test/ok",
                cancel_url="https://app.example.test/cancel",
            )
        )
    with pytest.raises(NoStripeCustomer):
        asyncio.run(harness.service.portal_session(ctx, return_url="https://app.example.test/billing"))
    summary = asyncio.run(harness.service.billing_summary(ctx))
    assert harness.gateway.customers == {}
    assert harness.gateway.customer_creates == 0
    assert summary.is_free is True
    assert summary.plan is not None
    assert summary.plan.is_free is True


def test_free_org_summary_serialises_is_free_true(harness: Harness) -> None:
    """The frontend reads `is_free` from the summary and the plan, so both are on the wire."""
    org = harness.org()
    wire = asyncio.run(harness.service.billing_summary(harness.ctx(org.org_id))).model_dump(mode="json")
    assert wire["is_free"] is True
    assert wire["plan"]["is_free"] is True
    assert wire["plan"]["lookup_key"] == "tf_free_monthly"
    assert wire["plan"]["name"] == "tf_free_monthly"
    assert wire["state"] == "entitled"
    assert wire["source"] == "stripe"


def test_checkout_refuses_unknown_plan_bad_quantity_and_a_second_subscription(harness: Harness) -> None:
    """Unknown plans and quantities below one are refused, and so is Checkout on a subscribed org."""
    org = harness.org()
    ctx = harness.ctx(org.org_id)
    urls = {"success_url": "https://app.example.test/ok", "cancel_url": "https://app.example.test/cancel"}
    with pytest.raises(UnknownPlan):
        asyncio.run(harness.service.checkout_session(ctx, lookup_key="tf_gold_monthly", quantity=1, **urls))
    with pytest.raises(ValueError, match="quantity"):
        asyncio.run(harness.service.checkout_session(ctx, lookup_key="tf_team_monthly", quantity=0, **urls))
    assert harness.gateway.customer_creates == 0
    harness.checkout(org.org_id)
    with pytest.raises(AlreadySubscribed):
        asyncio.run(
            harness.service.checkout_session(
                harness.ctx(org.org_id), lookup_key="tf_business_monthly", quantity=1, **urls
            )
        )


def test_portal_opens_for_the_linked_customer(harness: Harness) -> None:
    """The portal opens on the org's customer and creates no other."""
    org = harness.org()
    customer_id, _ = harness.checkout(org.org_id)
    url = asyncio.run(harness.service.portal_session(harness.ctx(org.org_id), return_url="https://app.example.test/b"))
    assert url.startswith("https://")
    assert [session["customer"] for session in harness.gateway.portal_sessions] == [customer_id]
    assert harness.gateway.customer_creates == 1


def test_member_cannot_manage_billing(harness: Harness) -> None:
    """Checkout needs `billing:manage`."""
    org = harness.org()
    with pytest.raises(Forbidden):
        asyncio.run(
            harness.service.checkout_session(
                harness.ctx(org.org_id, "member", "member"),
                lookup_key="tf_team_monthly",
                quantity=1,
                success_url="https://app.example.test/ok",
                cancel_url="https://app.example.test/cancel",
            )
        )


def test_bad_signature_is_refused_before_anything_is_written(harness: Harness) -> None:
    """A delivery signed with the wrong secret raises and claims nothing."""
    org = harness.org()
    body = fixture(
        "customer_subscription_updated.json", customer="cus_x", subscription="sub_x", org_id=org.org_id, product=PRODUCT
    )
    payload = json.dumps(body).encode()
    with pytest.raises(StripeSignatureError):
        asyncio.run(harness.service.handle_webhook(payload, sign_stripe_payload(payload, "whsec_wrong")))
    with pytest.raises(StripeSignatureError):
        asyncio.run(harness.service.handle_webhook(payload, None))
    assert asyncio.run(harness.service.events.claim("stripe", body["id"])) is True


def test_duplicate_delivery_does_its_work_once(harness: Harness) -> None:
    """A redelivered event id answers `duplicate` and writes nothing."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    first = harness.deliver("customer_subscription_updated.json", created=CREATED + 10, **ids)
    harness.subscription(subscription_id)["items"]["data"][0]["quantity"] = 9
    again = harness.deliver("customer_subscription_updated.json", created=CREATED + 10, **ids)
    assert first.result == "processed"
    assert again.result == "duplicate"
    assert harness.state(org.org_id).quantity == 3


def test_failed_processing_releases_the_claim_so_the_retry_is_processed(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An event whose processing raises is released, and Stripe's retry of it is applied."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    events = RecordingEvents(DynamoWebhookEventStore(Repository(DIRECTORY_TABLE_NAME, prefix="")))
    harness.service.events = events
    harness.subscription(subscription_id)["items"]["data"][0]["quantity"] = 7
    retrieve = harness.gateway.retrieve_subscription

    def unavailable(subscription_id: str) -> dict[str, Any]:
        """Fail like a Stripe outage."""
        raise ConnectionError(subscription_id)

    monkeypatch.setattr(harness.gateway, "retrieve_subscription", unavailable)
    with pytest.raises(ConnectionError):
        harness.deliver("customer_subscription_updated.json", created=CREATED + 10, event_id="evt_retry", **ids)
    assert events.released == [("stripe", "evt_retry")]
    assert harness.state(org.org_id).quantity == 3
    monkeypatch.setattr(harness.gateway, "retrieve_subscription", retrieve)
    retried = harness.deliver("customer_subscription_updated.json", created=CREATED + 10, event_id="evt_retry", **ids)
    assert retried.result == "processed"
    assert harness.state(org.org_id).quantity == 7


def test_successful_processing_never_releases_the_claim(harness: Harness) -> None:
    """Processed, ignored and duplicate deliveries all keep their claim."""
    events = RecordingEvents(DynamoWebhookEventStore(Repository(DIRECTORY_TABLE_NAME, prefix="")))
    harness.service.events = events
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    first = harness.deliver("customer_subscription_updated.json", created=CREATED + 10, **ids)
    again = harness.deliver("customer_subscription_updated.json", created=CREATED + 10, **ids)
    other = harness.deliver(
        "customer_subscription_updated.json",
        created=CREATED + 20,
        event_id="evt_other_product",
        product="flag",
        **ids,
    )
    assert (first.result, again.result, other.result) == ("processed", "duplicate", "ignored")
    assert events.released == []


def test_out_of_order_events_cannot_regress_state(harness: Harness) -> None:
    """An event older than the state written is stale and changes nothing."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    harness.subscription(subscription_id)["status"] = "active"
    harness.subscription(subscription_id)["items"]["data"][0]["quantity"] = 5
    assert harness.deliver("customer_subscription_updated.json", created=CREATED + 100, **ids).result == "processed"
    harness.subscription(subscription_id)["items"]["data"][0]["quantity"] = 1
    late = harness.deliver(
        "customer_subscription_created.json",
        created=CREATED + 50,
        event_id="evt_late_created",
        **ids,
    )
    assert late.result == "stale"
    state = harness.state(org.org_id)
    assert state.quantity == 5
    assert state.status == "active"


def test_same_second_events_are_both_applied(harness: Harness) -> None:
    """Stripe timestamps are whole seconds, so a second event in the same second still applies."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    harness.subscription(subscription_id)["items"]["data"][0]["quantity"] = 4
    outcome = harness.deliver(
        "customer_subscription_updated.json",
        org_id=org.org_id,
        customer_id=customer_id,
        subscription_id=subscription_id,
    )
    assert outcome.result == "processed"
    assert harness.state(org.org_id).quantity == 4


def test_upgrade_and_quantity_change_follow_the_refetched_subscription(harness: Harness) -> None:
    """The state follows Stripe's latest subscription, not the event body."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    live = harness.subscription(subscription_id)
    live["status"] = "active"
    live["items"]["data"] = [
        {
            "id": "si_upgraded",
            "quantity": 7,
            "current_period_end": CREATED + 3_000_000,
            "price": {"id": "price_biz", "lookup_key": "tf_business_monthly", "recurring": {"usage_type": "licensed"}},
        }
    ]
    outcome = harness.deliver(
        "customer_subscription_updated.json",
        org_id=org.org_id,
        customer_id=customer_id,
        subscription_id=subscription_id,
        created=CREATED + 60,
    )
    assert outcome.result == "processed"
    state = harness.state(org.org_id)
    assert state.plan_lookup_key == "tf_business_monthly"
    assert state.quantity == 7
    assert state.metered is False
    assert harness.metered() == ()
    granted = asyncio.run(harness.service.entitlements(org.org_id))
    assert granted.has("tf.sso")


def test_metered_item_is_listed_and_removed_on_cancel(paid_harness: Harness) -> None:
    """METERED follows the metered item; cancel removes it, suspends the org and dates deletion."""
    harness = paid_harness
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    assert harness.metered() == (org.org_id,)
    harness.subscription(subscription_id).update({"status": "canceled", "ended_at": CREATED + 86_400})
    outcome = harness.deliver(
        "customer_subscription_deleted.json",
        org_id=org.org_id,
        customer_id=customer_id,
        subscription_id=subscription_id,
        created=CREATED + 86_400,
    )
    assert outcome.result == "processed"
    assert harness.metered() == ()
    state = harness.state(org.org_id)
    assert state.status == "canceled"
    assert state.ended_at == datetime(2026, 1, 2, tzinfo=UTC)
    assert harness.status(org.org_id) == "suspended"
    _, actor, action, detail = harness.audit.events[-1]
    assert (actor, action) == ("stripe", "billing.customer.subscription.deleted")
    assert detail["deletion_due_at"] == "2026-02-01T00:00:00+00:00"


def test_cancel_with_a_free_plan_falls_back_to_free(harness: Harness) -> None:
    """A product with a free plan keeps a cancelled org working on it, and never dates deletion."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    harness.subscription(subscription_id)["status"] = "canceled"
    harness.deliver(
        "customer_subscription_deleted.json",
        org_id=org.org_id,
        customer_id=customer_id,
        subscription_id=subscription_id,
        created=CREATED + 10,
    )
    summary = asyncio.run(harness.service.billing_summary(harness.ctx(org.org_id)))
    assert summary.is_free is True
    assert summary.deletion_due_at is None
    assert harness.status(org.org_id) == "active"
    assert harness.metered() == ()


def test_trial_will_end_notifies_owners_and_billing_members(harness: Harness) -> None:
    """The trial-ending notice goes to owners and billing members only."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    harness.deliver(
        "customer_subscription_trial_will_end.json",
        org_id=org.org_id,
        customer_id=customer_id,
        subscription_id=subscription_id,
        created=CREATED + 10,
    )
    [(notified_org, notice, recipients, summary)] = harness.notifier.notices
    assert (notified_org, notice, recipients) == (org.org_id, "trial_will_end", ["biller", "owner"])
    assert summary.state == "entitled"


def test_payment_failure_enters_grace_then_lapses(paid_harness: Harness) -> None:
    """A failed payment starts grace and notifies; after grace the org lapses, and unpaid suspends it."""
    harness = paid_harness
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    harness.subscription(subscription_id)["status"] = "past_due"
    failed = harness.deliver("invoice_payment_failed.json", created=CREATED + 100, **ids)
    assert failed.result == "processed"
    state = harness.state(org.org_id)
    assert state.status == "past_due"
    assert state.past_due_since == datetime.fromtimestamp(CREATED + 100, UTC)
    assert asyncio.run(harness.service.entitlements(org.org_id)).state == "grace"
    assert harness.status(org.org_id) == "active"
    assert [notice for _, notice, _, _ in harness.notifier.notices] == ["payment_failed"]

    harness.deliver("customer_subscription_updated.json", created=CREATED + 200, **ids)
    assert harness.state(org.org_id).past_due_since == datetime.fromtimestamp(CREATED + 100, UTC)

    harness.clock[0] = NOW + timedelta(days=30)
    assert asyncio.run(harness.service.entitlements(org.org_id)).state == "lapsed"
    harness.subscription(subscription_id)["status"] = "unpaid"
    harness.deliver(
        "customer_subscription_updated.json",
        created=CREATED + 300,
        event_id="evt_unpaid",
        **ids,
    )
    assert harness.status(org.org_id) == "suspended"

    harness.subscription(subscription_id)["status"] = "active"
    harness.deliver(
        "customer_subscription_updated.json",
        created=CREATED + 400,
        event_id="evt_recovered",
        **ids,
    )
    assert harness.state(org.org_id).past_due_since is None
    assert harness.status(org.org_id) == "active"


def test_first_paid_invoice_is_recorded_once(harness: Harness) -> None:
    """`invoice.paid` with money sets `first_paid_invoice_at` once; a zero invoice does not."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    harness.deliver(
        "invoice_paid.json",
        created=CREATED + 10,
        event_id="evt_zero",
        changes={"amount_paid": 0},
        **ids,
    )
    assert harness.state(org.org_id).first_paid_invoice_at is None
    harness.deliver("invoice_paid.json", created=CREATED + 20, **ids)
    paid_at = datetime.fromtimestamp(1768435300, UTC)
    assert harness.state(org.org_id).first_paid_invoice_at == paid_at
    harness.deliver(
        "invoice_paid.json",
        created=CREATED + 30,
        event_id="evt_second_paid",
        changes={"status_transitions": {"paid_at": 1771113700}},
        **ids,
    )
    assert harness.state(org.org_id).first_paid_invoice_at == paid_at


def test_late_invoice_paid_still_records_the_first_payment(harness: Harness) -> None:
    """An `invoice.paid` older than the state still records the first payment, without regressing anything."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    harness.subscription(subscription_id)["items"]["data"][0]["quantity"] = 6
    harness.deliver("customer_subscription_updated.json", created=CREATED + 100, **ids)
    harness.subscription(subscription_id)["items"]["data"][0]["quantity"] = 1
    outcome = harness.deliver("invoice_paid.json", created=CREATED + 50, **ids)
    assert outcome.result == "processed"
    state = harness.state(org.org_id)
    assert state.first_paid_invoice_at is not None
    assert state.quantity == 6


def test_another_products_events_are_ignored(harness: Harness) -> None:
    """Events tagged for another product, in the event body or the re-fetched subscription, write nothing."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    before = harness.state(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    tagged = harness.deliver("customer_subscription_updated.json", created=CREATED + 10, product="flag", **ids)
    assert (tagged.result, tagged.reason) == ("ignored", "other_product")
    other = harness.subscribe(org.org_id, customer_id, product="flag")
    untagged = harness.deliver(
        "invoice_payment_failed.json",
        org_id=org.org_id,
        customer_id=customer_id,
        subscription_id=other,
        created=CREATED + 20,
        changes={"parent": {"subscription_details": {"subscription": other}}},
    )
    assert (untagged.result, untagged.reason) == ("ignored", "other_product")
    assert harness.state(org.org_id) == before
    assert harness.notifier.notices == []


def test_subscription_created_before_checkout_completed_routes_by_metadata(harness: Harness) -> None:
    """`customer.subscription.created` can arrive first; it links the customer from the subscription metadata."""
    org = harness.org()
    subscription_id = harness.subscribe(org.org_id, "cus_early")
    outcome = harness.deliver(
        "customer_subscription_created.json",
        org_id=org.org_id,
        customer_id="cus_early",
        subscription_id=subscription_id,
    )
    assert outcome.result == "processed"
    linked = asyncio.run(harness.directory.org_by_external("stripe_customer", "cus_early"))
    assert linked is not None
    assert linked.org_id == org.org_id
    assert harness.status(org.org_id) == "active"


def test_unknown_customer_without_metadata_is_ignored(harness: Harness) -> None:
    """An event no org can be found for is acknowledged and ignored."""
    org = harness.org()
    subscription_id = harness.subscribe(org.org_id, "cus_stranger")
    del harness.subscription(subscription_id)["metadata"]["org_id"]
    outcome = harness.deliver(
        "customer_subscription_updated.json",
        org_id=org.org_id,
        customer_id="cus_stranger",
        subscription_id=subscription_id,
    )
    assert (outcome.result, outcome.reason) == ("ignored", "unknown_org")


def test_comp_grant_entitles_without_stripe(harness: Harness) -> None:
    """A comp grant entitles the org, keeps it off METERED, activates it and is audited."""
    org = harness.org()
    state = asyncio.run(
        harness.service.grant_comp(org.org_id, lookup_key="tf_business_monthly", quantity=10, reason="dogfood")
    )
    assert state.source == "comp"
    assert harness.state(org.org_id) == state
    granted = asyncio.run(harness.service.entitlements(org.org_id))
    assert granted.has("tf.sso")
    assert granted.source == "comp"
    assert harness.metered() == ()
    assert harness.status(org.org_id) == "active"
    assert harness.gateway.customer_creates == 0
    assert harness.audit.events[-1][2:] == ("billing.comp_granted", {"quantity": "10", "reason": "dogfood"})
    with pytest.raises(ValueError, match="reason"):
        asyncio.run(harness.service.grant_comp(org.org_id, lookup_key="tf_team_monthly", quantity=1, reason=" "))


class FakeSsm:
    """An SSM client holding SecureString parameters in memory."""

    def __init__(self, parameters: Mapping[str, str]) -> None:
        """Hold `parameters` by name."""
        self.parameters = dict(parameters)
        self.calls: list[tuple[str, bool]] = []

    def get_parameter(self, *, Name: str, WithDecryption: bool) -> Mapping[str, object]:
        """Answer one parameter as SSM does."""
        self.calls.append((Name, WithDecryption))
        return {"Parameter": {"Name": Name, "Type": "SecureString", "Value": self.parameters[Name]}}


API_KEY = "sk_test_billingFixtureApiKey0123456789"


def test_settings_read_both_secrets_from_ssm_without_logging_them(caplog: pytest.LogCaptureFixture) -> None:
    """Both secrets come from SecureString parameters with decryption, and neither is ever shown."""
    ssm = FakeSsm({"/tf/stripe/api-key": API_KEY, "/tf/stripe/webhook-secret": WEBHOOK_SECRET})
    with caplog.at_level(logging.DEBUG):
        settings = load_billing_stripe_settings(
            ssm_client=ssm,
            environ={
                "STRIPE_API_KEY_PARAMETER": "/tf/stripe/api-key",
                "STRIPE_WEBHOOK_SECRET_PARAMETER": "/tf/stripe/webhook-secret",
            },
        )
    assert settings.api_key.get_secret_value() == API_KEY
    assert settings.webhook_secret is not None
    assert settings.webhook_secret.get_secret_value() == WEBHOOK_SECRET
    assert sorted(ssm.calls) == [("/tf/stripe/api-key", True), ("/tf/stripe/webhook-secret", True)]
    shown = repr(settings) + str(settings) + caplog.text
    assert API_KEY not in shown
    assert WEBHOOK_SECRET not in shown


def test_settings_fall_back_to_the_environment_for_the_api_key() -> None:
    """With only the webhook secret in SSM, the API key comes from the existing loader."""
    ssm = FakeSsm({"/tf/stripe/webhook-secret": WEBHOOK_SECRET})
    settings = load_billing_stripe_settings(
        webhook_secret_parameter="/tf/stripe/webhook-secret",
        ssm_client=ssm,
        environ={"STRIPE_API_KEY": API_KEY},
    )
    assert settings.api_key.get_secret_value() == API_KEY
    assert ssm.calls == [("/tf/stripe/webhook-secret", True)]


def test_invalid_secret_errors_name_the_field_not_the_value() -> None:
    """A malformed secret raises `StripeNotConfigured` without echoing it."""
    leaked = "not_a_whsec_value_0123456789"
    ssm = FakeSsm({"/tf/stripe/webhook-secret": leaked, "/tf/stripe/api-key": API_KEY})
    with pytest.raises(StripeNotConfigured) as caught:
        load_billing_stripe_settings(
            api_key_parameter="/tf/stripe/api-key",
            webhook_secret_parameter="/tf/stripe/webhook-secret",
            ssm_client=ssm,
            environ={},
        )
    assert "STRIPE_WEBHOOK_SECRET" in str(caught.value)
    assert leaked not in str(caught.value)
    assert API_KEY not in str(caught.value)
    assert caught.value.__cause__ is None


OPERATOR = AuditActor(id="operator-1", kind="user", source="admin")


def _can_work_events(harness: Harness, ids: Ids, *, start: int) -> None:
    """Deliver a plan sync and a paid invoice for a live subscription, each of which lets the org work."""
    harness.subscription(ids["subscription_id"])["status"] = "active"
    synced = harness.deliver("customer_subscription_updated.json", created=start, event_id=f"evt_sync_{start}", **ids)
    paid = harness.deliver("invoice_paid.json", created=start + 1, event_id=f"evt_paid_{start}", **ids)
    assert (synced.result, paid.result) == ("processed", "processed")
    assert asyncio.run(harness.service.entitlements(ids["org_id"])).can_work


@pytest.mark.parametrize(("detector", "cause"), [("signup_velocity", "abuse"), (OPERATOR_DETECTOR, "operator")])
def test_an_abuse_or_operator_suspension_survives_a_can_work_webhook(
    harness: Harness, detector: str, cause: SuspensionCause
) -> None:
    """A plan sync or paid invoice never lifts a suspension `SuspensionService` made; only unsuspend does."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    suspensions = harness.suspensions()
    suspended = asyncio.run(suspensions.suspend(org.org_id, reason="Card testing.", actor=OPERATOR, detector=detector))
    assert suspended.org.suspension_cause == cause

    _can_work_events(harness, ids, start=CREATED + 100)
    assert harness.status(org.org_id) == "suspended"
    assert harness.cause(org.org_id) == cause

    restored = asyncio.run(suspensions.unsuspend(org.org_id, reason="Cleared on review.", actor=OPERATOR))
    assert restored.org.status == "active"
    assert restored.org.suspension_cause is None


def test_a_billing_lapsed_org_is_suspended_for_billing_and_reactivates(paid_harness: Harness) -> None:
    """A lapse suspends with the billing cause, and the next paid event lifts it and clears the cause."""
    harness = paid_harness
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    harness.subscription(subscription_id)["status"] = "unpaid"
    harness.deliver("customer_subscription_updated.json", created=CREATED + 100, event_id="evt_unpaid", **ids)
    assert harness.status(org.org_id) == "suspended"
    assert harness.cause(org.org_id) == "billing"

    _can_work_events(harness, ids, start=CREATED + 200)
    assert harness.status(org.org_id) == "active"
    assert harness.cause(org.org_id) is None


def test_abuse_on_a_billing_suspended_org_restamps_the_cause_so_billing_cannot_lift_it(paid_harness: Harness) -> None:
    """Suspending an org billing already suspended records abuse, and a later payment leaves it suspended."""
    harness = paid_harness
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    harness.subscription(subscription_id)["status"] = "unpaid"
    harness.deliver("customer_subscription_updated.json", created=CREATED + 100, event_id="evt_unpaid", **ids)
    change = asyncio.run(harness.suspensions().suspend(org.org_id, reason="Fraud.", detector="card_velocity"))
    assert change.changed
    assert (change.previous_status, change.org.suspension_cause) == ("suspended", "abuse")

    _can_work_events(harness, ids, start=CREATED + 200)
    assert (harness.status(org.org_id), harness.cause(org.org_id)) == ("suspended", "abuse")


def test_a_legacy_suspended_org_with_no_cause_still_reactivates(harness: Harness) -> None:
    """An org suspended before causes were recorded behaves as before: a can-work event activates it."""
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    asyncio.run(harness.directory.set_status(org.org_id, "suspended"))
    assert harness.cause(org.org_id) is None

    _can_work_events(harness, ids, start=CREATED + 100)
    assert harness.status(org.org_id) == "active"


def test_an_abuse_suspension_landing_mid_reconcile_is_not_lifted(
    paid_harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When abuse re-stamps a billing suspension after billing read the org, billing's guarded write skips."""
    harness = paid_harness
    org = harness.org()
    customer_id, subscription_id = harness.checkout(org.org_id)
    ids: Ids = {"org_id": org.org_id, "customer_id": customer_id, "subscription_id": subscription_id}
    harness.subscription(subscription_id)["status"] = "unpaid"
    harness.deliver("customer_subscription_updated.json", created=CREATED + 100, event_id="evt_unpaid", **ids)
    directory = harness.directory
    read = directory.get_org

    async def racing_get_org(org_id: OrgId) -> Org | None:
        """Read the org, then let an abuse suspension re-stamp it before billing writes."""
        current = await read(org_id)
        if current is not None and current.suspension_cause == "billing":
            await directory.set_status(org_id, "suspended", expected="suspended", cause="abuse")
        return current

    monkeypatch.setattr(directory, "get_org", racing_get_org)
    harness.subscription(subscription_id)["status"] = "active"
    outcome = harness.deliver("customer_subscription_updated.json", created=CREATED + 200, event_id="evt_ok", **ids)
    monkeypatch.undo()
    assert outcome.result == "processed"
    assert (harness.status(org.org_id), harness.cause(org.org_id)) == ("suspended", "abuse")


def test_a_delivery_signed_outside_the_tolerance_is_refused_before_anything_is_written(harness: Harness) -> None:
    """A correctly signed delivery whose signature is older than the tolerance is refused and claims nothing."""
    org = harness.org()
    body = fixture(
        "customer_subscription_updated.json", customer="cus_x", subscription="sub_x", org_id=org.org_id, product=PRODUCT
    )
    payload = json.dumps(body).encode()
    stale = int(datetime.now(UTC).timestamp()) - 3600
    with pytest.raises(StripeSignatureError):
        asyncio.run(
            harness.service.handle_webhook(payload, sign_stripe_payload(payload, WEBHOOK_SECRET, timestamp=stale))
        )
    assert asyncio.run(harness.service.events.claim("stripe", body["id"])) is True
