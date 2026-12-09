"""Tests for the FastAPI org dependencies in `webbpulse.tenancy.fastapi`."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from webbpulse.dynamodb import Repository, create_tables
from webbpulse.http import register_error_handlers
from webbpulse.identity.api_keys import TENANT_CLAIM
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.tenancy.core import Org, OrgContext, OrgStatus, new_org_id
from webbpulse.tenancy.fastapi import (
    FORBIDDEN_ERROR_CODE,
    NOT_FOUND_ERROR_CODE,
    ORG_SUSPENDED_ERROR_CODE,
    org_context_dependency,
    require_org_permission,
    scoped_session_dependency,
)
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    directory_table_spec,
    org_scoped_table_spec,
)

if TYPE_CHECKING:
    import boto3

MEMBERS_TABLE = "org-members"
ROLE_ARN = "arn:aws:iam::123456789012:role/tenant-access"


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from test headers, standing in for a verified authorizer context."""
    claims: dict[str, Any] = {}
    if "x-sub" in request.headers:
        claims["sub"] = request.headers["x-sub"]
    if "x-tenant" in request.headers:
        claims[TENANT_CLAIM] = request.headers["x-tenant"]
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


def make_org(directory: DynamoOrgDirectory, slug: str = "alpha", status: OrgStatus = "active") -> Org:
    """An org owned by `owner`, with `viewer` and `biller` as members, in `status`."""
    org = asyncio.run(directory.create_org(slug=slug, name=slug.title(), owner_user_id="owner"))
    asyncio.run(directory.set_role(org.org_id, "viewer", "viewer"))
    asyncio.run(directory.set_role(org.org_id, "biller", "billing"))
    return asyncio.run(directory.set_status(org.org_id, status))


def client_for(directory: DynamoOrgDirectory) -> TestClient:
    """An app with read, write and billing routes under `/orgs/{org_id}`."""
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    org_context = org_context_dependency(directory, claims_dependency=header_claims)

    @app.get("/orgs/{org_id}")
    def read(ctx: OrgContext = Depends(org_context)) -> dict[str, str]:
        """Echo the resolved org and role."""
        return {"org_id": ctx.org_id, "role": ctx.role}

    @app.post("/orgs/{org_id}/data")
    def write(
        ctx: OrgContext = Depends(require_org_permission("data:write", context_dependency=org_context)),
    ) -> dict[str, str]:
        """A write guarded by `data:write`."""
        return {"role": ctx.role}

    @app.post("/orgs/{org_id}/billing", dependencies=[Depends(org_context)])
    def manage_billing(ctx: OrgContext = Depends(require_org_permission("billing:manage"))) -> dict[str, str]:
        """A billing write whose permission check reads the context from request state."""
        return {"role": ctx.role}

    @app.get("/unguarded/{org_id}")
    def unguarded(ctx: OrgContext = Depends(require_org_permission("org:read"))) -> dict[str, str]:
        """A route that forgot to resolve the org first."""
        return {"role": ctx.role}

    return TestClient(app, raise_server_exceptions=False)


def test_a_member_resolves_the_org_and_role(directory: DynamoOrgDirectory) -> None:
    """A member's request carries the org and their role."""
    org = make_org(directory)
    response = client_for(directory).get(f"/orgs/{org.org_id}", headers={"x-sub": "viewer"})
    assert response.status_code == 200
    assert response.json() == {"org_id": org.org_id, "role": "viewer"}


@pytest.mark.parametrize("status", ["deleting", "deleted"])
def test_invisible_orgs_answer_404(directory: DynamoOrgDirectory, status: OrgStatus) -> None:
    """Deleting and deleted orgs are not found, even for their owner."""
    org = make_org(directory, status=status)
    response = client_for(directory).get(f"/orgs/{org.org_id}", headers={"x-sub": "owner"})
    assert response.status_code == 404
    assert response.json()["error_code"] == NOT_FOUND_ERROR_CODE


def test_unknown_malformed_and_foreign_orgs_answer_the_same_404(directory: DynamoOrgDirectory) -> None:
    """Unknown ids, malformed ids, non-members and keys bound to another org cannot tell orgs apart."""
    org = make_org(directory)
    other = make_org(directory, slug="bravo")
    client = client_for(directory)
    responses = [
        client.get(f"/orgs/{new_org_id()}", headers={"x-sub": "owner"}),
        client.get("/orgs/not-an-org", headers={"x-sub": "owner"}),
        client.get(f"/orgs/{org.org_id}", headers={"x-sub": "stranger"}),
        client.get(f"/orgs/{org.org_id}", headers={"x-sub": "owner", "x-tenant": other.org_id}),
    ]
    assert [response.status_code for response in responses] == [404, 404, 404, 404]
    assert len({response.text for response in responses}) == 1
    bound = client.get(f"/orgs/{org.org_id}", headers={"x-sub": "owner", "x-tenant": org.org_id})
    assert bound.status_code == 200


def test_claims_without_a_subject_answer_401(directory: DynamoOrgDirectory) -> None:
    """A request with no subject is unauthenticated, not merely forbidden."""
    org = make_org(directory)
    assert client_for(directory).get(f"/orgs/{org.org_id}").status_code == 401


def test_permissions_follow_the_role_matrix(directory: DynamoOrgDirectory) -> None:
    """A viewer cannot write data, a billing user can manage billing, an owner can do both."""
    org = make_org(directory)
    client = client_for(directory)
    denied = client.post(f"/orgs/{org.org_id}/data", headers={"x-sub": "viewer"})
    assert denied.status_code == 403
    assert denied.json()["error_code"] == FORBIDDEN_ERROR_CODE
    assert client.post(f"/orgs/{org.org_id}/data", headers={"x-sub": "owner"}).status_code == 200
    assert client.post(f"/orgs/{org.org_id}/billing", headers={"x-sub": "biller"}).status_code == 200
    assert client.post(f"/orgs/{org.org_id}/billing", headers={"x-sub": "viewer"}).status_code == 403


def test_a_suspended_org_reads_but_refuses_writes(directory: DynamoOrgDirectory) -> None:
    """Reads still work in a suspended org; writes answer 403 `org_suspended`."""
    org = make_org(directory, status="suspended")
    client = client_for(directory)
    assert client.get(f"/orgs/{org.org_id}", headers={"x-sub": "owner"}).status_code == 200
    response = client.post(f"/orgs/{org.org_id}/data", headers={"x-sub": "owner"})
    assert response.status_code == 403
    assert response.json()["error_code"] == ORG_SUSPENDED_ERROR_CODE


def test_a_permission_check_without_an_org_context_fails_closed(directory: DynamoOrgDirectory) -> None:
    """A route that never resolved the org errors instead of granting access."""
    org = make_org(directory)
    assert client_for(directory).get(f"/unguarded/{org.org_id}", headers={"x-sub": "owner"}).status_code == 500


class FakeSts:
    """An STS stand-in recording each `AssumeRole` call."""

    def __init__(self, lifetime: timedelta) -> None:
        """Issue credentials lasting `lifetime`."""
        self.lifetime = lifetime
        self.calls: list[Mapping[str, Any]] = []

    def assume_role(self, **kwargs: Any) -> Mapping[str, Any]:
        """Return numbered credentials for the request."""
        self.calls.append(kwargs)
        number = len(self.calls)
        return {
            "Credentials": {
                "AccessKeyId": f"AKIA{number}",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
                "Expiration": datetime.now(UTC) + self.lifetime,
            }
        }


def session_for(dependency: Any, org: Org) -> boto3.Session:
    """Resolve the scoped-session dependency for a context in `org`."""
    ctx = OrgContext(org=org, user_id="owner", role="owner")
    session: boto3.Session = asyncio.run(dependency(ctx))
    return session


def access_key(session: boto3.Session) -> str:
    """The access key a session signs with."""
    credentials = session.get_credentials()
    assert credentials is not None
    return str(credentials.access_key)


def test_scoped_session_tags_the_org_and_caches_per_org(directory: DynamoOrgDirectory) -> None:
    """Each org gets one tagged AssumeRole, reused while its credentials are fresh."""
    org_a, org_b = make_org(directory), make_org(directory, slug="bravo")
    sts = FakeSts(timedelta(hours=1))
    dependency = scoped_session_dependency(ROLE_ARN, sts_client=sts, region_name="us-east-1")
    assert access_key(session_for(dependency, org_a)) == "AKIA1"
    assert access_key(session_for(dependency, org_a)) == "AKIA1"
    assert access_key(session_for(dependency, org_b)) == "AKIA2"
    assert [call["Tags"] for call in sts.calls] == [
        [{"Key": "org_id", "Value": org_a.org_id}],
        [{"Key": "org_id", "Value": org_b.org_id}],
    ]
    assert {call["RoleArn"] for call in sts.calls} == {ROLE_ARN}


def test_scoped_session_refreshes_near_expiry_and_evicts_the_oldest_org(directory: DynamoOrgDirectory) -> None:
    """Credentials inside the refresh margin are replaced, and the cache holds a bounded number of orgs."""
    org_a, org_b = make_org(directory), make_org(directory, slug="bravo")
    short = FakeSts(timedelta(minutes=4))
    refreshing = scoped_session_dependency(ROLE_ARN, sts_client=short, refresh_margin_seconds=300)
    session_for(refreshing, org_a)
    session_for(refreshing, org_a)
    assert len(short.calls) == 2

    sts = FakeSts(timedelta(hours=1))
    bounded = scoped_session_dependency(ROLE_ARN, sts_client=sts, max_cached_orgs=1)
    session_for(bounded, org_a)
    session_for(bounded, org_b)
    session_for(bounded, org_a)
    assert len(sts.calls) == 3


def test_scoped_session_validates_its_settings() -> None:
    """A refresh margin at or past the duration, and an empty cache, are refused."""
    with pytest.raises(ValueError):
        scoped_session_dependency(ROLE_ARN, duration_seconds=300, refresh_margin_seconds=300)
    with pytest.raises(ValueError):
        scoped_session_dependency(ROLE_ARN, max_cached_orgs=0)
