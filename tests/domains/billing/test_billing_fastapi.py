"""Tests for the billing routes and `require_entitled` in `webbpulse.billing.fastapi`."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from pydantic import ValidationError

from webbpulse.billing import BillingService, Plan, PlanCatalogue
from webbpulse.billing.fastapi import (
    BILLING_CONFLICT_ERROR_CODE,
    ENTITLEMENT_REQUIRED_ERROR_CODE,
    INVALID_PLAN_ERROR_CODE,
    INVALID_SIGNATURE_ERROR_CODE,
    BillingUrls,
    billing_router,
    require_entitled,
)
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.http import register_error_handlers
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.tenancy.core import Org, OrgContext, OrgId, OrgRole, OrgStatus
from webbpulse.tenancy.fastapi import org_context_dependency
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
WEBHOOK_SECRET = "whsec_test_billing_routes_secret"
NOW = datetime(2026, 1, 2, tzinfo=UTC)
CATALOGUE = PlanCatalogue(
    product="tf",
    plans=(
        Plan(lookup_key="tf_free_monthly", product="tf", features=frozenset({"tf.runs"}), trial_days=0, is_free=True),
        Plan(lookup_key="tf_team_monthly", product="tf", name="Team", features=frozenset({"tf.runs", "tf.sso"})),
        Plan(lookup_key="tf_pro_monthly", product="tf", name="Pro", features=frozenset({"tf.runs"}), max_quantity=1),
    ),
    free_plan="tf_free_monthly",
)
URLS = BillingUrls(
    success_url="https://app.example.test/orgs/{org_id}/billing?done=1",
    cancel_url="https://app.example.test/orgs/{org_id}/billing",
    return_url="https://app.example.test/orgs/{org_id}/billing",
)


class NullAudit:
    """An `AuditSink` that drops every event."""

    async def emit(
        self,
        org_id: OrgId,
        *,
        actor: str,
        action: str,
        target: str,
        detail: Mapping[str, str],
    ) -> None:
        """Drop the event."""


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from the `x-sub` test header, standing in for a verified authorizer context."""
    claims: dict[str, Any] = {}
    if "x-sub" in request.headers:
        claims["sub"] = request.headers["x-sub"]
    return AuthorizerClaims(claims)


class App:
    """A product app with the billing router and one entitled route."""

    def __init__(self, org_prefix: str = "") -> None:
        """Build the service over the moto tables, which the caller has created.

        Args:
            org_prefix: The `org_prefix` given to `billing_router`.
        """
        self.directory = DynamoOrgDirectory(
            Repository(DIRECTORY_TABLE_NAME, prefix=""), Repository(MEMBERS_TABLE, prefix="")
        )
        self.gateway = FakeStripeGateway(
            prices={"tf_team_monthly": "price_team", "tf_pro_monthly": "price_pro"}, webhook_secret=WEBHOOK_SECRET
        )
        self.service = BillingService(
            self.gateway,
            self.directory,
            CATALOGUE,
            events=DynamoWebhookEventStore(Repository(DIRECTORY_TABLE_NAME, prefix="")),
            audit=NullAudit(),
            clock=lambda: NOW,
        )
        app = FastAPI()
        register_error_handlers(app, error_codes=True)
        app.include_router(
            billing_router(self.service, urls=URLS, claims_dependency=header_claims, org_prefix=org_prefix)
        )
        self.app = app
        org_context = org_context_dependency(self.directory, claims_dependency=header_claims)
        needs_sso = require_entitled("tf.sso", source=self.service, context_dependency=org_context)

        @app.get("/orgs/{org_id}/sso")
        async def sso(ctx: OrgContext = Depends(needs_sso)) -> dict[str, str]:
            """A route only orgs entitled to `tf.sso` reach."""
            return {"org_id": ctx.org_id}

        self.client = TestClient(app)

    def org(self, status: OrgStatus = "active") -> Org:
        """An org owned by `owner` with a member `member` and a billing member `biller`."""
        org = asyncio.run(self.directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner"))
        roles: dict[str, OrgRole] = {"member": "member", "biller": "billing"}
        for user_id, role in roles.items():
            asyncio.run(self.directory.set_role(org.org_id, user_id, role))
        return asyncio.run(self.directory.set_status(org.org_id, status))


def create_billing_tables(dynamodb_resource: Any) -> None:
    """Create the directory and members tables in moto."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )


@pytest.fixture
def app(dynamodb_resource: Any) -> App:
    """The app over moto tables."""
    create_billing_tables(dynamodb_resource)
    return App()


def billing_paths(app: App) -> set[tuple[str, str]]:
    """The `(method, path)` pairs of the billing operations the app's OpenAPI schema publishes."""
    paths: dict[str, dict[str, object]] = app.app.openapi()["paths"]
    return {(method.upper(), path) for path, operations in paths.items() if "billing" in path for method in operations}


@pytest.mark.parametrize("org_prefix", ["", "/v1", "/api/v2"])
def test_org_prefix_moves_only_the_org_routes(dynamodb_resource: Any, org_prefix: str) -> None:
    """The three org routes sit under `org_prefix` and the webhook stays at `/billing/stripe/webhook`."""
    create_billing_tables(dynamodb_resource)
    assert billing_paths(App(org_prefix)) == {
        ("GET", f"{org_prefix}/orgs/{{org_id}}/billing"),
        ("POST", f"{org_prefix}/orgs/{{org_id}}/billing/checkout-session"),
        ("POST", f"{org_prefix}/orgs/{{org_id}}/billing/portal-session"),
        ("POST", "/billing/stripe/webhook"),
    }


def test_org_routes_answer_under_v1_and_not_at_the_root(dynamodb_resource: Any) -> None:
    """With `/v1`, the org routes answer there, the unprefixed paths are gone, and the webhook still verifies."""
    create_billing_tables(dynamodb_resource)
    app = App("/v1")
    org = app.org()
    summary = app.client.get(f"/v1/orgs/{org.org_id}/billing", headers={"x-sub": "member"})
    assert summary.status_code == 200
    assert summary.json()["is_free"] is True
    portal = app.client.post(f"/v1/orgs/{org.org_id}/billing/portal-session", headers={"x-sub": "owner"})
    assert portal.status_code == 409
    assert app.client.get(f"/orgs/{org.org_id}/billing", headers={"x-sub": "member"}).status_code == 404
    assert app.client.post("/v1/billing/stripe/webhook", content=b"{}").status_code == 404
    unsigned = app.client.post("/billing/stripe/webhook", content=b"{}")
    assert unsigned.status_code == 400
    assert unsigned.json()["error_code"] == INVALID_SIGNATURE_ERROR_CODE


@pytest.mark.parametrize("org_prefix", ["v1", "/v1/", "/"])
def test_org_prefix_must_join_cleanly(dynamodb_resource: Any, org_prefix: str) -> None:
    """A prefix without a leading `/`, or with a trailing one, is refused when the router is built."""
    create_billing_tables(dynamodb_resource)
    with pytest.raises(ValueError, match="org_prefix"):
        App(org_prefix)


def test_get_billing_serialises_a_free_org(app: App) -> None:
    """A free org's summary is `is_free: true` on the wire, in snake case."""
    org = app.org()
    response = app.client.get(f"/orgs/{org.org_id}/billing", headers={"x-sub": "member"})
    assert response.status_code == 200
    body = response.json()
    assert body["is_free"] is True
    assert body["plan"] == {
        "lookup_key": "tf_free_monthly",
        "name": "tf_free_monthly",
        "features": ["tf.runs"],
        "limits": [],
        "is_free": True,
    }
    assert body["usage"] == []
    assert app.gateway.customer_creates == 0


def test_checkout_session_answers_an_https_url(app: App) -> None:
    """A billing member starts Checkout with the org's redirect URLs."""
    org = app.org()
    response = app.client.post(
        f"/orgs/{org.org_id}/billing/checkout-session",
        json={"lookup_key": "tf_team_monthly", "quantity": 2},
        headers={"x-sub": "biller"},
    )
    assert response.status_code == 200
    assert response.json()["url"].startswith("https://")
    [session] = app.gateway.checkout_sessions
    assert session["success_url"] == f"https://app.example.test/orgs/{org.org_id}/billing?done=1"
    assert session["line_items"] == [{"price": "price_team", "quantity": 2}]


def test_checkout_stays_reachable_on_a_suspended_org(app: App) -> None:
    """`billing:manage` routes accept writes from the owner of a suspended org, so it can pay."""
    org = app.org("suspended")
    response = app.client.post(
        f"/orgs/{org.org_id}/billing/checkout-session",
        json={"lookup_key": "tf_team_monthly", "quantity": 1},
        headers={"x-sub": "owner"},
    )
    assert response.status_code == 200


def test_checkout_refusals(app: App) -> None:
    """A member gets 403, a free or unknown plan 422, and nothing reaches Stripe."""
    org = app.org()
    path = f"/orgs/{org.org_id}/billing/checkout-session"
    member = app.client.post(path, json={"lookup_key": "tf_team_monthly", "quantity": 1}, headers={"x-sub": "member"})
    assert member.status_code == 403
    for lookup_key in ("tf_free_monthly", "tf_gold_monthly"):
        refused = app.client.post(path, json={"lookup_key": lookup_key, "quantity": 1}, headers={"x-sub": "owner"})
        assert refused.status_code == 422
        assert refused.json()["error_code"] == INVALID_PLAN_ERROR_CODE
    assert (
        app.client.post(
            path, json={"lookup_key": "tf_team_monthly", "quantity": 0}, headers={"x-sub": "owner"}
        ).status_code
        == 422
    )
    assert app.gateway.customer_creates == 0


def test_per_org_plan_refuses_a_quantity_above_one(app: App) -> None:
    """A plan capped at one unit answers 422 `invalid_plan` for more, before any Stripe call."""
    org = app.org()
    path = f"/orgs/{org.org_id}/billing/checkout-session"
    refused = app.client.post(path, json={"lookup_key": "tf_pro_monthly", "quantity": 5}, headers={"x-sub": "owner"})
    assert refused.status_code == 422
    assert refused.json()["error_code"] == INVALID_PLAN_ERROR_CODE
    assert app.gateway.customer_creates == 0
    assert app.gateway.checkout_sessions == []


def test_per_org_plan_checks_out_one_unit(app: App) -> None:
    """A plan capped at one unit still checks out the default quantity of one."""
    org = app.org()
    response = app.client.post(
        f"/orgs/{org.org_id}/billing/checkout-session",
        json={"lookup_key": "tf_pro_monthly"},
        headers={"x-sub": "owner"},
    )
    assert response.status_code == 200
    [session] = app.gateway.checkout_sessions
    assert session["line_items"] == [{"price": "price_pro", "quantity": 1}]


def test_portal_without_a_customer_is_a_conflict(app: App) -> None:
    """An org that never checked out has no portal, and none is created."""
    org = app.org()
    response = app.client.post(f"/orgs/{org.org_id}/billing/portal-session", headers={"x-sub": "owner"})
    assert response.status_code == 409
    assert response.json()["error_code"] == BILLING_CONFLICT_ERROR_CODE
    assert app.gateway.customer_creates == 0


def test_require_entitled_answers_402_until_the_plan_includes_the_feature(app: App) -> None:
    """The free plan lacks `tf.sso`, so 402; a comp grant of a plan with it lets the request through."""
    org = app.org()
    refused = app.client.get(f"/orgs/{org.org_id}/sso", headers={"x-sub": "member"})
    assert refused.status_code == 402
    assert refused.json()["error_code"] == ENTITLEMENT_REQUIRED_ERROR_CODE
    asyncio.run(app.service.grant_comp(org.org_id, lookup_key="tf_team_monthly", quantity=1, reason="test tenant"))
    allowed = app.client.get(f"/orgs/{org.org_id}/sso", headers={"x-sub": "member"})
    assert allowed.status_code == 200


def test_webhook_route_verifies_and_acknowledges(app: App) -> None:
    """A signed delivery answers 200, again 200 as a duplicate, and a bad signature 400."""
    org = app.org("pending")
    body = json.loads(
        (FIXTURES / "checkout_session_completed.json")
        .read_text()
        .replace("__ORG_ID__", org.org_id)
        .replace("__PRODUCT__", "tf")
        .replace("__CUSTOMER__", "cus_route")
        .replace("__SUBSCRIPTION__", "sub_route")
    )
    subscription = json.loads(
        (FIXTURES / "subscription.json")
        .read_text()
        .replace("__ORG_ID__", org.org_id)
        .replace("__PRODUCT__", "tf")
        .replace("__CUSTOMER__", "cus_route")
        .replace("__SUBSCRIPTION__", "sub_route")
    )
    app.gateway.subscriptions["sub_route"] = subscription
    payload = json.dumps(body).encode()
    signed = {"Stripe-Signature": sign_stripe_payload(payload, WEBHOOK_SECRET), "content-type": "application/json"}

    first = app.client.post("/billing/stripe/webhook", content=payload, headers=signed)
    assert first.status_code == 200
    assert first.json()["result"] == "processed"
    again = app.client.post("/billing/stripe/webhook", content=payload, headers=signed)
    assert again.status_code == 200
    assert again.json()["result"] == "duplicate"
    forged = {"Stripe-Signature": sign_stripe_payload(payload, "whsec_forged"), "content-type": "application/json"}
    bad = app.client.post("/billing/stripe/webhook", content=payload, headers=forged)
    assert bad.status_code == 400
    assert bad.json()["error_code"] == INVALID_SIGNATURE_ERROR_CODE
    unsigned = app.client.post("/billing/stripe/webhook", content=payload)
    assert unsigned.status_code == 400
    refreshed = asyncio.run(app.directory.get_org(org.org_id))
    assert refreshed is not None
    assert refreshed.status == "active"


def test_billing_urls_must_be_https() -> None:
    """A redirect URL that is not https is refused at configuration time."""
    with pytest.raises(ValidationError):
        BillingUrls(success_url="http://x.test", cancel_url="https://x.test", return_url="https://x.test")
