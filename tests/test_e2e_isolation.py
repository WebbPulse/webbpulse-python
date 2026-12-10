"""Tests for the cross-tenant isolation harness in `webbpulse.e2e.isolation`.

The harness runs against a real FastAPI app on `webbpulse.tenancy`: orgs in a moto-backed
`DynamoOrgDirectory`, `org_context_dependency` resolving the caller, and one `TestClient`
per org owner. The app is built with switchable holes, so each test can prove the harness
catches exactly the regression it is meant to.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from webbpulse.dynamodb import Repository, create_tables
from webbpulse.e2e.isolation import (
    DENIED_STATUSES,
    IsolationCase,
    IsolationOrg,
    IsolationTableError,
    SeededResource,
    Tenant,
    assert_isolated,
    assert_routes_covered,
    expand_path,
    fastapi_routes,
    isolation_coverage,
    probe,
    provision_orgs,
    run_isolation,
    tenant_pairs,
)
from webbpulse.http import register_error_handlers
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.tenancy.core import OrgContext
from webbpulse.tenancy.fastapi import org_context_dependency
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    directory_table_spec,
    org_scoped_table_spec,
)

pytest_plugins = ["pytester"]

MEMBERS_TABLE = "org-members"


@dataclass
class Holes:
    """Which isolation bugs the test app carries."""

    unscoped_read: bool = False
    delete_then_hide: bool = False


@dataclass
class Items:
    """An in-memory item store, each item recording its org."""

    rows: dict[str, dict[str, str]] = field(default_factory=dict)

    def create(self, org_id: str, secret: str) -> str:
        """Store one item and return its id."""
        item_id = secrets.token_hex(6)
        self.rows[item_id] = {"org_id": org_id, "secret": secret}
        return item_id


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from the `x-sub` test header, standing in for a verified authorizer context."""
    sub = request.headers.get("x-sub")
    return AuthorizerClaims({"sub": sub} if sub else {})


def build_app(directory: DynamoOrgDirectory, items: Items, holes: Holes) -> FastAPI:
    """An org-scoped items API, with the bugs `holes` switches on."""
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    org_context = org_context_dependency(directory, claims_dependency=header_claims)

    @app.get("/health")
    def health() -> dict[str, str]:
        """A public health check."""
        return {"status": "ok"}

    @app.get("/orgs/{org_id}")
    def read_org(ctx: OrgContext = Depends(org_context)) -> dict[str, str]:
        """The caller's org, by name."""
        return {"org_id": ctx.org_id, "name": ctx.org.name}

    @app.post("/orgs/{org_id}/items", status_code=201)
    def create_item(body: dict[str, str], ctx: OrgContext = Depends(org_context)) -> dict[str, str]:
        """Create an item in the caller's org."""
        return {"item_id": items.create(ctx.org_id, body.get("secret", ""))}

    @app.get("/orgs/{org_id}/items/{item_id}", response_model=None)
    async def read_item(item_id: str, request: Request) -> dict[str, str] | JSONResponse:
        """Read one item, scoped to the caller's org unless the hole is open."""
        row = items.rows.get(item_id)
        if holes.unscoped_read and row is not None:
            return row
        ctx = await _resolve(directory, request)
        if ctx is None or row is None or row["org_id"] != ctx.org_id:
            return JSONResponse({"error_code": "NOT_FOUND"}, status_code=404)
        return row

    @app.delete("/orgs/{org_id}/items/{item_id}", status_code=204)
    def delete_item(item_id: str, ctx: OrgContext = Depends(org_context)) -> None:
        """Delete one item in the caller's org; the hole deletes first and checks after."""
        row = items.rows.get(item_id)
        if holes.delete_then_hide and row is not None:
            items.rows.pop(item_id)
        if row is None or row["org_id"] != ctx.org_id:
            raise HTTPException(status_code=404, detail="Not found")
        items.rows.pop(item_id, None)

    @app.get("/orgs/{org_id}/hidden", include_in_schema=False)
    def hidden(ctx: OrgContext = Depends(org_context)) -> dict[str, str]:
        """A route left out of the OpenAPI document."""
        return {"org_id": ctx.org_id}

    nested = FastAPI()

    @nested.get("/orgs/{org_id}/export")
    def export(ctx: OrgContext = Depends(org_context)) -> dict[str, str]:
        """A route served by a mounted sub-application."""
        return {"org_id": ctx.org_id}

    app.mount("/v2", nested)
    return app


async def _resolve(directory: DynamoOrgDirectory, request: Request) -> OrgContext | None:
    """The caller's context in the path's org, or `None` when they are not a member."""
    org_id = request.path_params["org_id"]
    org = await directory.get_org(org_id)
    membership = await directory.get_membership(org_id, request.headers.get("x-sub", ""))
    if org is None or membership is None:
        return None
    return OrgContext(org=org, user_id=membership.user_id, role=membership.role)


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


@pytest.fixture
def items() -> Items:
    """An empty item store."""
    return Items()


@pytest.fixture
def holes() -> Holes:
    """No holes until a test opens one."""
    return Holes()


@pytest.fixture
def app(directory: DynamoOrgDirectory, items: Items, holes: Holes) -> FastAPI:
    """The items API over the shared directory, store and holes."""
    return build_app(directory, items, holes)


@pytest.fixture
def tenants(directory: DynamoOrgDirectory, app: FastAPI) -> Iterator[tuple[Tenant, ...]]:
    """Three provisioned orgs, each with a `TestClient` acting as its owner."""
    orgs = asyncio.run(provision_orgs(directory, 3))
    clients = [TestClient(app, headers={"x-sub": org.owner_user_id}) for org in orgs]
    yield tuple(
        Tenant(org=org.org, owner_user_id=org.owner_user_id, requester=client, markers=org.markers)
        for org, client in zip(orgs, clients, strict=True)
    )
    for client in clients:
        client.close()


def seed_item(items: Items) -> Callable[[Tenant], SeededResource]:
    """A factory seeding one item with a unique secret in the owner's org."""

    def seed(owner: Tenant) -> SeededResource:
        """Create the item and declare its secret as owner-only data."""
        secret = f"secret-{secrets.token_hex(8)}"
        item_id = items.create(owner.org.org_id, secret)
        return SeededResource(path_params={"item_id": item_id}, markers=(secret,))

    return seed


def table(items: Items) -> tuple[IsolationCase, ...]:
    """The isolation table for the items API."""
    return (
        IsolationCase("GET", "/orgs/{org_id}", owner_statuses=frozenset({200})),
        IsolationCase("POST", "/orgs/{org_id}/items", body=lambda _: {"secret": "x"}),
        IsolationCase("GET", "/orgs/{org_id}/items/{item_id}", seed=seed_item(items), owner_statuses=frozenset({200})),
        IsolationCase(
            "DELETE", "/orgs/{org_id}/items/{item_id}", seed=seed_item(items), owner_statuses=frozenset({204})
        ),
        IsolationCase("GET", "/orgs/{org_id}/hidden"),
        IsolationCase("GET", "/v2/orgs/{org_id}/export"),
    )


EXEMPT = {("GET", "/health"): "Public liveness check with no org data."}


def test_an_isolated_app_passes_for_every_ordered_pair(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """Every case runs once per ordered pair of the three orgs and every probe is refused."""
    cases = table(items)
    results = run_isolation(cases, tenants)
    resource_cases = [case for case in cases if case.seed is not None]
    assert len(results) == (len(cases) + len(resource_cases)) * 6
    assert {result.path_org for result in results} == {"owner", "intruder"}
    assert {(result.owner_org_id, result.intruder_org_id) for result in results} == {
        (owner.org.org_id, intruder.org.org_id) for owner, intruder in tenant_pairs(tenants)
    }
    assert_isolated(results)


def test_an_unscoped_read_fails_with_its_status_and_leak(
    items: Items, holes: Holes, tenants: tuple[Tenant, ...]
) -> None:
    """A read that skips the org check answers 200 with the owner's secret through either org's path."""
    holes.unscoped_read = True
    case = IsolationCase("GET", "/orgs/{org_id}/items/{item_id}", seed=seed_item(items))
    by_org = {result.path_org: result for result in probe(case, owner=tenants[0], intruder=tenants[1])}
    assert by_org["intruder"].status == 200
    result = by_org["owner"]
    assert result.status == 200
    assert len(result.leaked) == 1
    assert result.leaked[0].startswith("secret-")
    with pytest.raises(AssertionError) as raised:
        assert_isolated([result])
    message = str(raised.value)
    assert "GET /orgs/{org_id}/items/{item_id}" in message
    assert "got 200" in message
    assert "leaked 1 owner marker" in message
    assert result.leaked[0] not in message


def test_a_refusal_that_names_the_owner_org_is_a_leak(tenants: tuple[Tenant, ...]) -> None:
    """The provisioned org's display name is an owner marker, so a refusal echoing it fails."""

    @dataclass(frozen=True)
    class Echo:
        """A refusal body that names the org."""

        status_code: int
        text: str

    class Chatty:
        """A requester whose 404 names the owner org."""

        def request(self, method: str, url: str, /, *, json: object = None) -> Echo:
            """Refuse, naming the owner org."""
            return Echo(404, f"{tenants[0].org.name} has no such item")

    intruder = Tenant(org=tenants[1].org, owner_user_id="x", requester=Chatty())
    (result,) = probe(IsolationCase("GET", "/orgs/{org_id}"), owner=tenants[0], intruder=intruder)
    assert result.path_org == "owner"
    assert result.status in DENIED_STATUSES
    assert result.leaked == (tenants[0].org.name,)
    assert not result.passed


def test_a_foreign_delete_that_lands_behind_a_404_is_caught(
    items: Items, holes: Holes, tenants: tuple[Tenant, ...]
) -> None:
    """Through its own org's path the intruder gets 404, but the delete landed, so the owner's 404s too."""
    holes.delete_then_hide = True
    case = IsolationCase(
        "DELETE", "/orgs/{org_id}/items/{item_id}", seed=seed_item(items), owner_statuses=frozenset({204})
    )
    results = probe(case, owner=tenants[0], intruder=tenants[1])
    assert [result.path_org for result in results] == ["owner", "intruder"]
    assert [result.status for result in results] == [404, 404]
    assert all(result.failures == ("owner got 404, expected one of [204]",) for result in results)
    with pytest.raises(AssertionError, match="via intruder org path"):
        assert_isolated(results)


def test_a_path_typo_is_caught_by_the_owner_control(tenants: tuple[Tenant, ...]) -> None:
    """A case whose path 404s for everyone proves nothing, and the owner control says so."""
    case = IsolationCase("GET", "/orgs/{org_id}/itemz", owner_statuses=frozenset({200}))
    result = probe(case, owner=tenants[0], intruder=tenants[1])[0]
    assert result.status == 404
    assert not result.passed
    assert "owner got 404" in result.describe()


@pytest.mark.parametrize("path", ["/items/{item_id}", "/orgs/{org_id}"])
def test_a_path_without_both_an_org_and_a_resource_is_sent_once(
    items: Items, tenants: tuple[Tenant, ...], path: str
) -> None:
    """With no org, or nothing but the org, in the path there is no second variant to send."""
    case = IsolationCase("GET", path, seed=seed_item(items))
    results = probe(case, owner=tenants[0], intruder=tenants[1])
    assert [result.path_org for result in results] == ["owner"]


def test_fastapi_routes_walks_hidden_and_mounted_routes_but_not_docs(app: FastAPI) -> None:
    """The router walk finds `include_in_schema=False` and mounted routes, and skips the docs routes."""
    routes = fastapi_routes(app)
    assert ("GET", "/orgs/{org_id}/hidden") in routes
    assert ("GET", "/v2/orgs/{org_id}/export") in routes
    assert ("DELETE", "/orgs/{org_id}/items/{item_id}") in routes
    assert not {path for _, path in routes} & {"/openapi.json", "/docs", "/redoc", "/docs/oauth2-redirect"}
    assert not [route for route in routes if route[0] == "HEAD"]


def test_fastapi_routes_strips_convertors_and_keeps_a_lone_head() -> None:
    """A `{name:path}` convertor reads as `{name}`, and a HEAD-only route is kept."""
    app = FastAPI(openapi_url=None)
    router = APIRouter()

    @router.api_route("/files/{rest:path}", methods=["HEAD"])
    def head_file(rest: str) -> None:
        """A HEAD-only route."""

    app.include_router(router)
    assert fastapi_routes(app) == frozenset({("HEAD", "/files/{rest}")})


def test_the_meta_test_passes_when_every_route_is_covered(app: FastAPI, items: Items) -> None:
    """The table plus one exemption covers the whole app."""
    assert_routes_covered(fastapi_routes(app), table(items), EXEMPT)


def test_the_meta_test_fails_on_an_uncovered_route(app: FastAPI, items: Items) -> None:
    """A route added to the app without a case fails the meta-test, naming the route."""

    @app.patch("/orgs/{org_id}/items/{item_id}")
    def rename_item(item_id: str) -> dict[str, str]:
        """A new route nobody added to the isolation table."""
        return {"item_id": item_id}

    with pytest.raises(AssertionError) as raised:
        assert_routes_covered(fastapi_routes(app), table(items), EXEMPT)
    assert "Routes with no isolation case:\n  PATCH /orgs/{org_id}/items/{item_id}" in str(raised.value)


def test_the_meta_test_reports_stale_cases_and_exemptions(app: FastAPI, items: Items) -> None:
    """Cases and exemptions naming unserved routes, and blank reasons, all fail."""
    cases = (*table(items), IsolationCase("GET", "/orgs/{org_id}/gone"))
    exempt = {**EXEMPT, ("get", "/old"): "Removed last release.", ("GET", "/orgs/{org_id}"): " "}
    coverage = isolation_coverage(fastapi_routes(app), cases, exempt)
    assert coverage.uncovered == ()
    assert coverage.stale_cases == (("GET", "/orgs/{org_id}/gone"),)
    assert coverage.stale_exemptions == (("GET", "/old"),)
    assert coverage.blank_exemptions == (("GET", "/orgs/{org_id}"),)
    assert not coverage.complete
    with pytest.raises(AssertionError, match="Cases for routes that are not served"):
        assert_routes_covered(fastapi_routes(app), cases, exempt)


def test_the_meta_test_accepts_a_deployed_route_table(items: Items) -> None:
    """Served routes may come from anywhere as pairs, with convertors and any method case."""
    served = [(case.method.lower(), case.path.replace("{item_id}", "{item_id:str}")) for case in table(items)]
    assert isolation_coverage(served, table(items)).complete


def test_expand_path_quotes_values_and_refuses_missing_parameters() -> None:
    """Each value fills one segment, and a parameter nothing supplies is a table error."""
    assert expand_path("/a/{x}/b/{y:path}", {"x": "1/2", "y": "z"}) == "/a/1%2F2/b/z"
    with pytest.raises(IsolationTableError, match=r"\['item_id'\]"):
        expand_path("/orgs/{org_id}/items/{item_id}", {"org_id": "o"})


def test_a_case_whose_factory_misses_a_parameter_is_a_table_error(tenants: tuple[Tenant, ...]) -> None:
    """A seed that does not supply the path's parameter fails loudly rather than probing a wrong path."""
    case = IsolationCase("GET", "/orgs/{org_id}/items/{item_id}", seed=lambda _: SeededResource())
    with pytest.raises(IsolationTableError):
        probe(case, owner=tenants[0], intruder=tenants[1])


def test_pairs_need_two_distinct_orgs(tenants: tuple[Tenant, ...]) -> None:
    """One tenant, or two in the same org, cannot prove isolation."""
    with pytest.raises(IsolationTableError, match="at least two"):
        tenant_pairs(tenants[:1])
    with pytest.raises(IsolationTableError, match="its own org"):
        tenant_pairs((tenants[0], tenants[0]))


def test_provision_orgs_makes_distinct_owned_orgs(directory: DynamoOrgDirectory) -> None:
    """Each org is new, owned by its own user, and marked by its unique name."""
    orgs = asyncio.run(provision_orgs(directory, 2, prefix="iso"))
    assert len({org.org.org_id for org in orgs}) == 2
    for org in orgs:
        assert org.org.slug.startswith("iso-")
        assert org.markers == (org.org.name,)
        membership = asyncio.run(directory.get_membership(org.org.org_id, org.owner_user_id))
        assert membership is not None
        assert membership.role == "owner"
    with pytest.raises(IsolationTableError):
        asyncio.run(provision_orgs(directory, 1))


PLUGIN_CONFTEST = """
from datetime import UTC, datetime

import pytest

from webbpulse.tenancy.core import Org, new_org_id

pytest_plugins = ["webbpulse.e2e.isolation"]


class Directory:
    async def create_org(self, *, slug, name, owner_user_id):
        return Org(org_id=new_org_id(), slug=slug, name=name, status="active", created_at=datetime.now(UTC))


class Echo:
    def __init__(self, org):
        self.org = org

    def request(self, method, url, /, *, json=None):
        raise AssertionError("not called")


@pytest.fixture
def isolation_org_count():
    return 3


@pytest.fixture
def isolation_directory():
    return Directory()


@pytest.fixture
def isolation_requester():
    return Echo
"""


def test_the_plugin_fixtures_provision_tenants(pytester: pytest.Pytester) -> None:
    """With the directory and requester overridden, `isolation_tenants` yields one tenant per org."""
    pytester.makeconftest(PLUGIN_CONFTEST)
    pytester.makepyfile(
        """
        from webbpulse.e2e.isolation import tenant_pairs

        def test_tenants(isolation_tenants):
            assert len(isolation_tenants) == 3
            assert len(tenant_pairs(isolation_tenants)) == 6
            for tenant in isolation_tenants:
                assert tenant.requester.org.org == tenant.org
                assert tenant.markers == (tenant.org.name,)
        """
    )
    pytester.runpytest("-p", "no:cacheprovider").assert_outcomes(passed=1)


def test_the_plugin_fails_until_the_directory_is_overridden(pytester: pytest.Pytester) -> None:
    """A product that forgets its directory gets a failure that says which fixture to override."""
    pytester.makeconftest('pytest_plugins = ["webbpulse.e2e.isolation"]\n')
    pytester.makepyfile(
        """
        def test_tenants(isolation_tenants):
            pass
        """
    )
    result = pytester.runpytest("-p", "no:cacheprovider")
    result.assert_outcomes(errors=1)
    result.stdout.fnmatch_lines(["*Override the isolation_directory fixture*"])


def test_isolation_org_is_what_provisioning_returns(directory: DynamoOrgDirectory) -> None:
    """`provision_orgs` returns `IsolationOrg` records a requester factory can key on."""
    orgs = asyncio.run(provision_orgs(directory))
    assert all(isinstance(org, IsolationOrg) for org in orgs)
