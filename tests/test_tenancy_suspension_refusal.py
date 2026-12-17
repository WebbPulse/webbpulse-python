"""Tests for recognising and lifting suspension refusals in `webbpulse.tenancy.fastapi`."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from webbpulse.dynamodb import Repository, create_tables
from webbpulse.http import register_error_handlers
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.tenancy.core import Org, OrgContext, SuspensionCause
from webbpulse.tenancy.fastapi import (
    BILLING_LAPSED_ERROR_CODE,
    FORBIDDEN_ERROR_CODE,
    NOT_FOUND_ERROR_CODE,
    ORG_SUSPENDED_ERROR_CODE,
    is_suspension_refusal,
    org_context_dependency,
    require_org_permission,
)
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    directory_table_spec,
    org_scoped_table_spec,
)

MEMBERS_TABLE = "org-members"

SUSPENSION_CAUSES: list[SuspensionCause] = ["billing", "abuse", "operator"]


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from the `x-sub` header, standing in for a verified authorizer context."""
    return AuthorizerClaims({"sub": request.headers["x-sub"]} if "x-sub" in request.headers else {})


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


def suspended_org(directory: DynamoOrgDirectory, cause: SuspensionCause) -> Org:
    """An org owned by `owner`, with `viewer` as a viewer, suspended for `cause`."""
    org = asyncio.run(directory.create_org(slug="alpha", name="Alpha", owner_user_id="owner"))
    asyncio.run(directory.set_role(org.org_id, "viewer", "viewer"))
    return asyncio.run(directory.set_status(org.org_id, "suspended", cause=cause))


def client_for(directory: DynamoOrgDirectory) -> TestClient:
    """An app with a plain write, an opted-out write, and a write that catches the refusal itself."""
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    org_context = org_context_dependency(directory, claims_dependency=header_claims)

    @app.post("/orgs/{org_id}/data")
    def write(
        ctx: OrgContext = Depends(require_org_permission("data:write", context_dependency=org_context)),
    ) -> dict[str, str]:
        """A write a suspension refuses."""
        return {"role": ctx.role}

    @app.delete("/orgs/{org_id}")
    def delete_org(
        ctx: OrgContext = Depends(
            require_org_permission("data:write", context_dependency=org_context, allow_when_suspended=True)
        ),
    ) -> dict[str, str]:
        """A write marked `allow_when_suspended`, such as deleting the org."""
        return {"role": ctx.role}

    @app.post("/orgs/{org_id}/probe")
    async def probe(request: Request) -> dict[str, Any]:
        """Run the shared dependency by hand and report whether its refusal is a suspension."""
        try:
            await org_context(request, header_claims(request))
        except HTTPException as exc:
            return {"status_code": exc.status_code, "suspension": is_suspension_refusal(exc)}
        return {"status_code": 200, "suspension": False}

    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize(
    ("cause", "status_code"),
    [("billing", 402), ("abuse", 403), ("operator", 403)],
)
def test_the_predicate_recognises_the_refusal_for_every_cause(
    directory: DynamoOrgDirectory, cause: SuspensionCause, status_code: int
) -> None:
    """`is_suspension_refusal` is true for the 402 `billing_lapsed` and the 403 `org_suspended` alike."""
    org = suspended_org(directory, cause)
    response = client_for(directory).post(f"/orgs/{org.org_id}/probe", headers={"x-sub": "owner"})
    assert response.json() == {"status_code": status_code, "suspension": True}


def test_the_predicate_rejects_the_not_found_refusal(directory: DynamoOrgDirectory) -> None:
    """A non-member's 404 from the same dependency is not a suspension refusal."""
    org = suspended_org(directory, "billing")
    response = client_for(directory).post(f"/orgs/{org.org_id}/probe", headers={"x-sub": "stranger"})
    assert response.json() == {"status_code": 404, "suspension": False}


@pytest.mark.parametrize(
    "exc",
    [
        HTTPException(status_code=402, detail={"error_code": BILLING_LAPSED_ERROR_CODE}),
        HTTPException(status_code=403, detail={"error_code": ORG_SUSPENDED_ERROR_CODE}),
    ],
)
def test_the_predicate_accepts_both_suspension_refusals(exc: HTTPException) -> None:
    """Both codes count, with the status each is raised with."""
    assert is_suspension_refusal(exc)


@pytest.mark.parametrize(
    "exc",
    [
        HTTPException(status_code=403, detail={"error_code": FORBIDDEN_ERROR_CODE}),
        HTTPException(status_code=404, detail={"error_code": NOT_FOUND_ERROR_CODE}),
        HTTPException(status_code=402, detail={"error_code": "payment_required"}),
        HTTPException(status_code=403, detail={"error_code": BILLING_LAPSED_ERROR_CODE}),
        HTTPException(status_code=402, detail={"error_code": ORG_SUSPENDED_ERROR_CODE}),
        HTTPException(status_code=403, detail=ORG_SUSPENDED_ERROR_CODE),
        HTTPException(status_code=403),
        ValueError(ORG_SUSPENDED_ERROR_CODE),
    ],
)
def test_the_predicate_rejects_every_other_error(exc: BaseException) -> None:
    """Other codes, mismatched statuses, string details and non-HTTP errors are not suspension refusals."""
    assert not is_suspension_refusal(exc)


@pytest.mark.parametrize("cause", SUSPENSION_CAUSES)
def test_allow_when_suspended_lifts_the_refusal_for_every_cause(
    directory: DynamoOrgDirectory, cause: SuspensionCause
) -> None:
    """A route marked `allow_when_suspended` writes whether the suspension is for billing or not."""
    org = suspended_org(directory, cause)
    client = client_for(directory)
    refused = client.post(f"/orgs/{org.org_id}/data", headers={"x-sub": "owner"})
    assert refused.json()["error_code"] in {BILLING_LAPSED_ERROR_CODE, ORG_SUSPENDED_ERROR_CODE}
    lifted = client.delete(f"/orgs/{org.org_id}", headers={"x-sub": "owner"})
    assert lifted.status_code == 200
    assert lifted.json() == {"role": "owner"}


@pytest.mark.parametrize("cause", SUSPENSION_CAUSES)
def test_allow_when_suspended_still_checks_the_permission(
    directory: DynamoOrgDirectory, cause: SuspensionCause
) -> None:
    """The opt-out lifts only the suspension: a viewer without `data:write` gets 403 `FORBIDDEN`."""
    org = suspended_org(directory, cause)
    response = client_for(directory).delete(f"/orgs/{org.org_id}", headers={"x-sub": "viewer"})
    assert response.status_code == 403
    assert response.json()["error_code"] == FORBIDDEN_ERROR_CODE
