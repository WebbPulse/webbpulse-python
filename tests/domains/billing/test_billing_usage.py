"""Tests for `BillingSummary.usage` from `webbpulse.billing.usage` through the service and the router."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from webbpulse.billing import (
    BillingService,
    CounterUsageReader,
    Limit,
    Meter,
    Plan,
    PlanCatalogue,
    UsageBatch,
    UsageView,
    period_end,
)
from webbpulse.billing.fastapi import BillingUrls, billing_router
from webbpulse.billing.metering import DynamoUsageCounter
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.tenancy.core import Org, OrgContext, OrgId, OrgRole, new_org_id
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    DynamoWebhookEventStore,
    directory_table_spec,
    org_scoped_table_spec,
)
from webbpulse.testing import FakeStripeGateway

NOW = datetime(2026, 12, 16, 9, 30, tzinfo=UTC)
MONTH_END = datetime(2027, 1, 1, tzinfo=UTC)
MEMBERS_TABLE = "org-members"
USAGE_TABLE = "org-usage"
EVALUATIONS = Meter(name="flag.evaluations", stripe_event_name="flag_evaluations", aggregation="sum")
EXPORTS = Meter(name="flag.exports", stripe_event_name="flag_exports", aggregation="sum")
STREAMS = Meter(name="flag.streams", stripe_event_name="flag_streams", aggregation="sum")
FREE = Plan(
    lookup_key="flag_free_monthly",
    product="flag",
    trial_days=0,
    is_free=True,
    limits=(
        Limit(meter="flag.evaluations", kind="hard", included=1000),
        Limit(meter="flag.streams", kind="queue", included=2),
    ),
)
CATALOGUE = PlanCatalogue(product="flag", plans=(FREE,), free_plan="flag_free_monthly")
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


class FixedReader:
    """A `UsageReader` answering fixed views and noting each plan it was asked about."""

    def __init__(self, views: tuple[UsageView, ...]) -> None:
        """Hold the views to answer.

        Args:
            views: What every call answers.
        """
        self.views = views
        self.calls: list[tuple[OrgId, Plan | None]] = []

    async def __call__(self, org_id: OrgId, plan: Plan | None) -> tuple[UsageView, ...]:
        """Note the call and answer the views."""
        self.calls.append((org_id, plan))
        return self.views


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from the `x-sub` test header."""
    claims: dict[str, Any] = {}
    if "x-sub" in request.headers:
        claims["sub"] = request.headers["x-sub"]
    return AuthorizerClaims(claims)


def counter() -> DynamoUsageCounter:
    """A usage counter over the moto usage table, at `NOW`."""
    return DynamoUsageCounter(Repository(USAGE_TABLE, prefix=""), (EVALUATIONS, EXPORTS, STREAMS), clock=lambda: NOW)


def count(usage: DynamoUsageCounter, org_id: OrgId, meter: str, value: int, batch_id: str) -> None:
    """Count `value` units of `meter` for the org in the hour of `NOW`."""
    batch = UsageBatch(org_id=org_id, meter=meter, batch_id=batch_id, value=value, event_count=1, window_start=NOW)
    assert asyncio.run(usage.add(batch)) is True


def directory() -> DynamoOrgDirectory:
    """The org directory over the moto tables."""
    return DynamoOrgDirectory(Repository(DIRECTORY_TABLE_NAME, prefix=""), Repository(MEMBERS_TABLE, prefix=""))


def service(*, usage: CounterUsageReader | FixedReader | None = None) -> BillingService:
    """A billing service over the moto tables with no Stripe prices configured."""
    return BillingService(
        FakeStripeGateway(prices={}),
        directory(),
        CATALOGUE,
        events=DynamoWebhookEventStore(Repository(DIRECTORY_TABLE_NAME, prefix="")),
        audit=NullAudit(),
        clock=lambda: NOW,
        usage=usage,
    )


def new_org() -> Org:
    """A new free org owned by `owner`, with a member `member`."""
    org = asyncio.run(directory().create_org(slug="alpha", name="Alpha", owner_user_id="owner"))
    role: OrgRole = "member"
    asyncio.run(directory().set_role(org.org_id, "member", role))
    return asyncio.run(directory().set_status(org.org_id, "active"))


def ctx_for(org: Org) -> OrgContext:
    """The context of the org's owner."""
    return OrgContext(org=org, user_id="owner", role="owner")


@pytest.fixture
def tables(dynamodb_resource: Any) -> None:
    """Create the directory, members and usage tables in moto."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE), org_scoped_table_spec(USAGE_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )


@pytest.mark.parametrize(
    ("moment", "expected"),
    [
        (datetime(2026, 12, 16, 9, 30, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC)),
        (datetime(2026, 2, 28, 23, 59, tzinfo=UTC), datetime(2026, 3, 1, tzinfo=UTC)),
        (datetime(2026, 1, 31, tzinfo=UTC), datetime(2026, 2, 1, tzinfo=UTC)),
    ],
)
def test_period_end_is_the_start_of_the_next_calendar_month(moment: datetime, expected: datetime) -> None:
    """The period ends at midnight UTC on the first of the next month, across a year end too."""
    assert period_end(moment) == expected


def test_period_end_refuses_a_naive_time() -> None:
    """A naive moment is ambiguous."""
    with pytest.raises(ValueError, match="naive"):
        period_end(datetime(2026, 12, 16))


@pytest.mark.usefixtures("tables")
def test_summary_without_a_reader_has_no_usage() -> None:
    """With no reader, the summary is what it was: no usage, free plan."""
    org = new_org()
    summary = asyncio.run(service().billing_summary(ctx_for(org)))
    assert summary.usage == ()
    assert summary.is_free is True


@pytest.mark.usefixtures("tables")
def test_summary_carries_the_service_readers_usage_for_the_plan_in_force() -> None:
    """The service's reader is asked about the org and its plan, and its views land in `usage`."""
    org = new_org()
    view = UsageView(meter="flag.evaluations", used=3, included=1000, period_end=MONTH_END)
    reader = FixedReader((view,))
    summary = asyncio.run(service(usage=reader).billing_summary(ctx_for(org)))
    assert summary.usage == (view,)
    assert reader.calls == [(org.org_id, FREE)]


@pytest.mark.usefixtures("tables")
def test_counter_reader_reads_dynamodb_with_stripe_unconfigured() -> None:
    """The ready-made reader totals the month from DynamoDB, with `included` from the plan's period limits."""
    org = new_org()
    usage = counter()
    count(usage, org.org_id, "flag.evaluations", 40, "a:1")
    count(usage, org.org_id, "flag.evaluations", 2, "a:2")
    count(usage, org.org_id, "flag.streams", 1, "s:1")
    summary = asyncio.run(service(usage=CounterUsageReader(usage, clock=lambda: NOW)).billing_summary(ctx_for(org)))
    assert summary.usage == (UsageView(meter="flag.evaluations", used=42, included=1000, period_end=MONTH_END),)


@pytest.mark.usefixtures("tables")
def test_counter_reader_reports_named_meters_in_order() -> None:
    """Named meters are reported in order, unlimited ones with no `included`, uncounted ones at zero."""
    org_id = new_org_id()
    usage = counter()
    count(usage, org_id, "flag.exports", 7, "e:1")
    reader = CounterUsageReader(usage, meters=("flag.exports", "flag.evaluations"), clock=lambda: NOW)
    assert asyncio.run(reader(org_id, FREE)) == (
        UsageView(meter="flag.exports", used=7, included=None, period_end=MONTH_END),
        UsageView(meter="flag.evaluations", used=0, included=1000, period_end=MONTH_END),
    )


@pytest.mark.usefixtures("tables")
def test_counter_reader_reports_nothing_without_a_plan_or_meters() -> None:
    """With no plan and no named meters there is nothing to report, and DynamoDB is not read."""
    reader = CounterUsageReader(counter(), clock=lambda: NOW)
    assert asyncio.run(reader(new_org_id(), None)) == ()


@pytest.mark.usefixtures("tables")
def test_billing_router_answers_usage_from_its_reader() -> None:
    """`billing_router`'s reader fills `usage` on `GET /orgs/{org_id}/billing`, over a service without one."""
    org = new_org()
    usage = counter()
    count(usage, org.org_id, "flag.evaluations", 5, "r:1")
    app = FastAPI()
    app.include_router(
        billing_router(
            service(),
            urls=URLS,
            claims_dependency=header_claims,
            usage=CounterUsageReader(usage, clock=lambda: NOW),
        )
    )
    response = TestClient(app).get(f"/orgs/{org.org_id}/billing", headers={"x-sub": "member"})
    assert response.status_code == 200
    assert response.json()["usage"] == [
        {"meter": "flag.evaluations", "used": 5, "included": 1000, "period_end": "2027-01-01T00:00:00Z"}
    ]


@pytest.mark.usefixtures("tables")
def test_billing_router_without_a_reader_answers_empty_usage() -> None:
    """With no reader anywhere, the wire summary's `usage` stays empty."""
    org = new_org()
    app = FastAPI()
    app.include_router(billing_router(service(), urls=URLS, claims_dependency=header_claims))
    response = TestClient(app).get(f"/orgs/{org.org_id}/billing", headers={"x-sub": "member"})
    assert response.status_code == 200
    assert response.json()["usage"] == []
