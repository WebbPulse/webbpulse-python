"""Tests for `require_writable` in `webbpulse.billing.fastapi`, the guard that makes a lapsed org read-only."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.testclient import TestClient

from webbpulse.billing import Entitlements
from webbpulse.billing.core import EntitlementState
from webbpulse.billing.fastapi import BILLING_LAPSED_ERROR_CODE, BILLING_LAPSED_RESPONSES, require_writable
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.http import register_error_handlers
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.tenancy.core import Org, OrgContext, OrgId, OrgRole, SuspensionCause
from webbpulse.tenancy.fastapi import ORG_SUSPENDED_ERROR_CODE, org_context_dependency, require_org_permission
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    directory_table_spec,
    org_scoped_table_spec,
)

MEMBERS_TABLE = "org-members"
WRITE_ROUTES = ["flags", "flags/f1"]
EXEMPT_ROUTES = ["evaluate", "keys/revoke", "billing/checkout"]


class FixedEntitlements:
    """An `EntitlementSource` answering one state for every org and counting its reads.

    Attributes:
        state: The entitlement state every org is in.
        reads: How many times entitlements were read.
    """

    def __init__(self, state: EntitlementState) -> None:
        """Answer `state` for every org.

        Args:
            state: The entitlement state.
        """
        self.state: EntitlementState = state
        self.reads: int = 0

    async def entitlements(self, org_id: OrgId) -> Entitlements:
        """The fixed entitlements, counting the read.

        Args:
            org_id: The org, ignored.

        Returns:
            Entitlements in `state` with no plan or features.
        """
        self.reads += 1
        return Entitlements(state=self.state, plan=None, features=frozenset(), limits={})


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from the `x-sub` test header, standing in for a verified authorizer context."""
    claims: dict[str, Any] = {}
    if "x-sub" in request.headers:
        claims["sub"] = request.headers["x-sub"]
    return AuthorizerClaims(claims)


@pytest.fixture
def directory(dynamodb_resource: Any) -> DynamoOrgDirectory:
    """A directory over moto tables created from their specs."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )
    return DynamoOrgDirectory(Repository(DIRECTORY_TABLE_NAME, prefix=""), Repository(MEMBERS_TABLE, prefix=""))


def make_org(directory: DynamoOrgDirectory, cause: SuspensionCause | None = None) -> Org:
    """An org owned by `owner` with a billing member `biller`, suspended for `cause` when one is given."""
    org = asyncio.run(directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner"))
    biller: OrgRole = "billing"
    asyncio.run(directory.set_role(org.org_id, "biller", biller))
    if cause is None:
        return asyncio.run(directory.set_status(org.org_id, "active"))
    return asyncio.run(directory.set_status(org.org_id, "suspended", cause=cause))


def client_for(directory: DynamoOrgDirectory, source: FixedEntitlements) -> TestClient:
    """An app whose org router is guarded by `require_writable`, with reads, writes and exempt writes."""
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    org_context = org_context_dependency(directory, claims_dependency=header_claims)
    router = APIRouter(
        prefix="/orgs/{org_id}",
        dependencies=[Depends(require_writable(source, context_dependency=org_context))],
        responses=BILLING_LAPSED_RESPONSES,
    )
    reader = require_org_permission("data:read", context_dependency=org_context)
    writer = require_org_permission("data:write", context_dependency=org_context)
    revoker = require_org_permission("data:write", context_dependency=org_context, allow_when_suspended=True)
    payer = require_org_permission("billing:manage", context_dependency=org_context)

    @router.get("/flags")
    def list_flags(ctx: OrgContext = Depends(reader)) -> dict[str, str]:
        """A read."""
        return {"role": ctx.role}

    @router.post("/flags")
    def create_flag(ctx: OrgContext = Depends(writer)) -> dict[str, str]:
        """A write."""
        return {"role": ctx.role}

    @router.delete("/flags/f1")
    def delete_flag(ctx: OrgContext = Depends(writer)) -> dict[str, str]:
        """A write by another method."""
        return {"role": ctx.role}

    @router.post("/evaluate")
    def evaluate(ctx: OrgContext = Depends(reader)) -> dict[str, str]:
        """A read-only POST."""
        return {"role": ctx.role}

    @router.post("/keys/revoke")
    def revoke(ctx: OrgContext = Depends(revoker)) -> dict[str, str]:
        """A credential revoke, marked as allowed while suspended."""
        return {"role": ctx.role}

    @router.post("/billing/checkout")
    def checkout(ctx: OrgContext = Depends(payer)) -> dict[str, str]:
        """A billing write, so a lapsed org can pay."""
        return {"role": ctx.role}

    app.include_router(router)
    return TestClient(app, raise_server_exceptions=False)


def send(client: TestClient, org: Org, route: str, user_id: str = "owner") -> Any:
    """Send the write a route answers: DELETE for `flags/f1`, POST for the rest."""
    method = "DELETE" if route == "flags/f1" else "POST"
    return client.request(method, f"/orgs/{org.org_id}/{route}", headers={"x-sub": user_id})


@pytest.mark.parametrize("route", WRITE_ROUTES)
def test_a_lapsed_org_cannot_write(directory: DynamoOrgDirectory, route: str) -> None:
    """A write to an active org whose entitlement lapsed answers 402 `billing_lapsed`."""
    org = make_org(directory)
    response = send(client_for(directory, FixedEntitlements("lapsed")), org, route)
    assert response.status_code == 402
    assert response.json()["error_code"] == BILLING_LAPSED_ERROR_CODE


@pytest.mark.parametrize("state", ["entitled", "grace", "none"])
@pytest.mark.parametrize("route", WRITE_ROUTES)
def test_entitled_grace_and_never_subscribed_orgs_write(
    directory: DynamoOrgDirectory, route: str, state: EntitlementState
) -> None:
    """Only `lapsed` is refused; `entitled`, `grace` and a never-subscribed org write as usual."""
    org = make_org(directory)
    source = FixedEntitlements(state)
    response = send(client_for(directory, source), org, route)
    assert response.status_code == 200
    assert source.reads == 1


def test_reads_never_read_billing(directory: DynamoOrgDirectory) -> None:
    """A GET answers from a lapsed org without reading its entitlements."""
    org = make_org(directory)
    source = FixedEntitlements("lapsed")
    response = client_for(directory, source).get(f"/orgs/{org.org_id}/flags", headers={"x-sub": "owner"})
    assert response.status_code == 200
    assert source.reads == 0


@pytest.mark.parametrize("route", EXEMPT_ROUTES)
def test_a_lapsed_org_can_query_revoke_and_pay(directory: DynamoOrgDirectory, route: str) -> None:
    """Read-only POSTs, `allow_when_suspended` revokes and `billing:manage` writes pass without reading billing."""
    org = make_org(directory)
    source = FixedEntitlements("lapsed")
    response = send(client_for(directory, source), org, route)
    assert response.status_code == 200
    assert source.reads == 0


@pytest.mark.parametrize("route", WRITE_ROUTES)
def test_a_billing_suspension_answers_billing_lapsed(directory: DynamoOrgDirectory, route: str) -> None:
    """Once billing suspended the org, the context refuses its writes with the same 402 `billing_lapsed`."""
    org = make_org(directory, cause="billing")
    response = send(client_for(directory, FixedEntitlements("lapsed")), org, route)
    assert response.status_code == 402
    assert response.json()["error_code"] == BILLING_LAPSED_ERROR_CODE


@pytest.mark.parametrize("route", EXEMPT_ROUTES)
def test_a_billing_suspended_org_can_query_revoke_and_pay(directory: DynamoOrgDirectory, route: str) -> None:
    """The suspended-org exemptions hold for a billing suspension too."""
    org = make_org(directory, cause="billing")
    assert send(client_for(directory, FixedEntitlements("lapsed")), org, route).status_code == 200


@pytest.mark.parametrize("cause", ["abuse", "operator"])
def test_other_suspensions_keep_org_suspended(directory: DynamoOrgDirectory, cause: SuspensionCause) -> None:
    """An abuse or operator suspension still answers 403 `org_suspended`, whatever the billing state."""
    org = make_org(directory, cause=cause)
    response = send(client_for(directory, FixedEntitlements("entitled")), org, "flags")
    assert response.status_code == 403
    assert response.json()["error_code"] == ORG_SUSPENDED_ERROR_CODE


def test_the_402_is_documented_in_openapi(directory: DynamoOrgDirectory) -> None:
    """Routes declaring `BILLING_LAPSED_RESPONSES` advertise the 402 with the shared error envelope."""
    schema = client_for(directory, FixedEntitlements("entitled")).get("/openapi.json").json()
    documented = schema["paths"]["/orgs/{org_id}/flags"]["post"]["responses"]["402"]
    assert BILLING_LAPSED_ERROR_CODE in documented["description"]
    assert documented["content"]["application/json"]["schema"]["$ref"].endswith("/ErrorResponse")
