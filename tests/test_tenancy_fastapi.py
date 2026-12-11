"""Tests for the FastAPI org dependencies in `webbpulse.tenancy.fastapi`."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.testclient import TestClient

from webbpulse.dynamodb import Repository, create_tables
from webbpulse.http import register_error_handlers
from webbpulse.identity.api_keys import TENANT_CLAIM
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.tenancy.core import Org, OrgContext, OrgRole, OrgStatus, SuspensionCause, new_org_id
from webbpulse.tenancy.fastapi import (
    BILLING_LAPSED_ERROR_CODE,
    FORBIDDEN_ERROR_CODE,
    NOT_FOUND_ERROR_CODE,
    ORG_SUSPENDED_ERROR_CODE,
    allows_suspended_write,
    declared_org_permissions,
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


USER_ROLES: dict[str, OrgRole] = {
    "owner": "owner",
    "admin": "admin",
    "biller": "billing",
    "member": "member",
    "viewer": "viewer",
}


def make_org(directory: DynamoOrgDirectory, slug: str = "alpha", status: OrgStatus = "active") -> Org:
    """An org owned by `owner`, with a member named after every other role in `USER_ROLES`, in `status`."""
    org = asyncio.run(directory.create_org(slug=slug, name=slug.title(), owner_user_id="owner"))
    for user_id, role in USER_ROLES.items():
        if role != "owner":
            asyncio.run(directory.set_role(org.org_id, user_id, role))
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

    @app.post("/orgs/{org_id}/billing/checkout")
    def checkout(
        ctx: OrgContext = Depends(require_org_permission("billing:manage", context_dependency=org_context)),
    ) -> dict[str, str]:
        """A billing checkout session, the route a suspended org pays through."""
        return {"role": ctx.role}

    portal = APIRouter(dependencies=[Depends(org_context), Depends(require_org_permission("billing:manage"))])

    @portal.post("/orgs/{org_id}/billing/portal")
    def portal_session(request: Request) -> dict[str, str]:
        """A billing portal session declaring its permission on the router."""
        return {"route": request.url.path}

    app.include_router(portal)

    @app.post("/orgs/{org_id}/billing/mixed")
    def mixed(
        ctx: OrgContext = Depends(
            require_org_permission("billing:manage", "data:write", context_dependency=org_context)
        ),
    ) -> dict[str, str]:
        """A write needing `billing:manage` and a permission a suspended org drops."""
        return {"role": ctx.role}

    @app.post("/orgs/{org_id}/query")
    def query(
        ctx: OrgContext = Depends(require_org_permission("data:read", "org:read", context_dependency=org_context)),
    ) -> dict[str, str]:
        """A read-only POST carrying a query body, declaring only read permissions."""
        return {"role": ctx.role}

    @app.post("/orgs/{org_id}/keys/revoke")
    def revoke(
        ctx: OrgContext = Depends(
            require_org_permission("data:write", context_dependency=org_context, allow_when_suspended=True)
        ),
    ) -> dict[str, str]:
        """A credential revoke, a write marked as allowed while suspended."""
        return {"role": ctx.role}

    revocations = APIRouter(
        dependencies=[Depends(org_context), Depends(require_org_permission("data:write", allow_when_suspended=True))]
    )

    @revocations.delete("/orgs/{org_id}/keys/{key_id}")
    def delete_key(key_id: str) -> dict[str, str]:
        """A credential revoke marked on its router rather than the route."""
        return {"key_id": key_id}

    app.include_router(revocations)

    @app.post("/orgs/{org_id}/undeclared")
    def undeclared(ctx: OrgContext = Depends(org_context)) -> dict[str, str]:
        """A write that declares no permission at all."""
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


BILLING_ROUTES = ["billing", "billing/checkout", "billing/portal"]


@pytest.mark.parametrize("route", BILLING_ROUTES)
@pytest.mark.parametrize("user_id", ["owner", "biller"])
def test_a_suspended_org_can_still_pay(directory: DynamoOrgDirectory, user_id: str, route: str) -> None:
    """Owner and billing roles reach `billing:manage` routes in a suspended org."""
    org = make_org(directory, status="suspended")
    response = client_for(directory).post(f"/orgs/{org.org_id}/{route}", headers={"x-sub": user_id})
    assert response.status_code == 200


@pytest.mark.parametrize("route", ["data", "billing/mixed", "undeclared"])
@pytest.mark.parametrize("user_id", list(USER_ROLES))
def test_a_suspended_org_refuses_every_other_write(directory: DynamoOrgDirectory, user_id: str, route: str) -> None:
    """Writes not declaring `billing:manage`, or also needing a dropped permission, stay refused for every role."""
    org = make_org(directory, status="suspended")
    response = client_for(directory).post(f"/orgs/{org.org_id}/{route}", headers={"x-sub": user_id})
    assert response.status_code == 403
    assert response.json()["error_code"] == ORG_SUSPENDED_ERROR_CODE


@pytest.mark.parametrize("route", BILLING_ROUTES)
@pytest.mark.parametrize("user_id", ["admin", "member", "viewer"])
def test_a_suspended_org_refuses_billing_writes_without_billing_manage(
    directory: DynamoOrgDirectory, user_id: str, route: str
) -> None:
    """A role without `billing:manage` gets `org_suspended` on a billing route."""
    org = make_org(directory, status="suspended")
    response = client_for(directory).post(f"/orgs/{org.org_id}/{route}", headers={"x-sub": user_id})
    assert response.status_code == 403
    assert response.json()["error_code"] == ORG_SUSPENDED_ERROR_CODE


@pytest.mark.parametrize(
    ("cause", "status_code", "error_code"),
    [
        ("billing", 402, BILLING_LAPSED_ERROR_CODE),
        ("abuse", 403, ORG_SUSPENDED_ERROR_CODE),
        ("operator", 403, ORG_SUSPENDED_ERROR_CODE),
    ],
)
def test_a_suspended_write_is_refused_by_its_cause(
    directory: DynamoOrgDirectory, cause: SuspensionCause, status_code: int, error_code: str
) -> None:
    """A billing suspension answers 402 `billing_lapsed`; abuse and operator keep 403 `org_suspended`."""
    org = make_org(directory)
    asyncio.run(directory.set_status(org.org_id, "suspended", cause=cause))
    client = client_for(directory)
    response = client.post(f"/orgs/{org.org_id}/data", headers={"x-sub": "owner"})
    assert response.status_code == status_code
    assert response.json()["error_code"] == error_code
    assert client.get(f"/orgs/{org.org_id}", headers={"x-sub": "owner"}).status_code == 200


READ_ROLES = ["owner", "admin", "member", "viewer"]


@pytest.mark.parametrize("status", ["active", "suspended"])
@pytest.mark.parametrize("user_id", READ_ROLES)
def test_a_read_only_post_answers_in_any_org(directory: DynamoOrgDirectory, user_id: str, status: OrgStatus) -> None:
    """A POST declaring only read permissions answers every role that reads, suspended or not."""
    org = make_org(directory, status=status)
    response = client_for(directory).post(f"/orgs/{org.org_id}/query", headers={"x-sub": user_id})
    assert response.status_code == 200
    assert response.json() == {"role": USER_ROLES[user_id]}


def test_a_read_only_post_refuses_a_suspended_role_without_the_read(directory: DynamoOrgDirectory) -> None:
    """A billing member, who lacks `data:read`, still gets `org_suspended` on a read-only POST."""
    org = make_org(directory, status="suspended")
    response = client_for(directory).post(f"/orgs/{org.org_id}/query", headers={"x-sub": "biller"})
    assert response.status_code == 403
    assert response.json()["error_code"] == ORG_SUSPENDED_ERROR_CODE


@pytest.mark.parametrize("user_id", ["owner", "admin", "member"])
def test_a_suspended_org_can_revoke_its_credentials(directory: DynamoOrgDirectory, user_id: str) -> None:
    """A write marked `allow_when_suspended`, on the route or its router, reaches a suspended org."""
    org = make_org(directory, status="suspended")
    client = client_for(directory)
    revoked = client.post(f"/orgs/{org.org_id}/keys/revoke", headers={"x-sub": user_id})
    assert revoked.status_code == 200
    assert revoked.json() == {"role": user_id}
    deleted = client.delete(f"/orgs/{org.org_id}/keys/k1", headers={"x-sub": user_id})
    assert deleted.status_code == 200
    assert deleted.json() == {"key_id": "k1"}


@pytest.mark.parametrize(("method", "route"), [("POST", "keys/revoke"), ("DELETE", "keys/k1")])
@pytest.mark.parametrize("user_id", ["biller", "viewer"])
def test_a_suspended_revoke_still_needs_the_declared_permission(
    directory: DynamoOrgDirectory, user_id: str, method: str, route: str
) -> None:
    """`allow_when_suspended` lifts only the suspension; a role without `data:write` gets 403 `FORBIDDEN`."""
    org = make_org(directory, status="suspended")
    response = client_for(directory).request(method, f"/orgs/{org.org_id}/{route}", headers={"x-sub": user_id})
    assert response.status_code == 403
    assert response.json()["error_code"] == FORBIDDEN_ERROR_CODE


def test_allows_suspended_write_fails_closed_without_a_route() -> None:
    """Anything that is not a route, so declares nothing, is refused for every role."""
    assert not any(allows_suspended_write(None, role) for role in USER_ROLES.values())


def test_declared_org_permissions_reads_every_level_of_the_route(directory: DynamoOrgDirectory) -> None:
    """Parameter, router and nested declarations are all found; an undeclared route has none."""
    org = make_org(directory)

    async def owner_context() -> OrgContext:
        """A fixed owner context, so the permission checks pass."""
        return OrgContext(org=org, user_id="owner", role="owner")

    def declared(request: Request) -> list[str]:
        """The permissions the matched route declares, sorted."""
        return sorted(declared_org_permissions(request.scope["route"]))

    def nested(ctx: OrgContext = Depends(require_org_permission("org:read", context_dependency=owner_context))) -> str:
        """A helper dependency that declares a permission of its own."""
        return ctx.role

    app = FastAPI()
    router = APIRouter(
        dependencies=[Depends(require_org_permission("billing:manage", context_dependency=owner_context))]
    )

    @router.post("/routed")
    def routed(
        request: Request,
        ctx: OrgContext = Depends(require_org_permission("billing:read", context_dependency=owner_context)),
        role: str = Depends(nested),
    ) -> list[str]:
        """Echo the declaration of a route under a declaring router."""
        return declared(request)

    app.include_router(router)

    @app.post("/plain")
    def plain(request: Request) -> list[str]:
        """Echo the declaration of a route that declares nothing."""
        return declared(request)

    client = TestClient(app)
    assert client.post("/routed").json() == ["billing:manage", "billing:read", "org:read"]
    assert client.post("/plain").json() == []
    assert declared_org_permissions(None) == frozenset()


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
