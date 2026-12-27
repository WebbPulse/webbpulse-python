"""Tests for the cross-tenant isolation harness in `webbpulse.e2e.isolation`.

The harness runs against a real FastAPI app on `webbpulse.tenancy`: orgs in a moto-backed
`DynamoOrgDirectory`, `org_context_dependency` resolving the caller, and one `TestClient`
per org owner. The app is built with switchable holes, so each test can prove the harness
catches exactly the regression it is meant to.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import pytest
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field, TypeAdapter, field_validator

from webbpulse.dynamodb import Repository, create_tables
from webbpulse.e2e.isolation import (
    DEFAULT_ORG_PARAMS,
    DENIED_STATUSES,
    IsolationCase,
    IsolationOrg,
    IsolationReport,
    IsolationSeeding,
    IsolationTableError,
    JsonValue,
    ProbeResult,
    SeededResource,
    Tenant,
    assert_isolated,
    check_app_isolation,
    expand_path,
    fastapi_routes,
    generate_body,
    isolation_exempt,
    isolation_public,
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

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

MEMBERS_TABLE = "org-members"


@dataclass
class Holes:
    """Which isolation bugs the test app carries."""

    unscoped_read: bool = False
    delete_then_hide: bool = False
    refusal_lists_items: bool = False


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

    @app.get("/health", openapi_extra=isolation_public())
    def health() -> dict[str, str]:
        """A public health check."""
        return {"status": "ok"}

    @app.post("/signup", openapi_extra=isolation_exempt("Sign-up runs before the caller has an org."))
    def signup() -> dict[str, str]:
        """An exempt route outside any org."""
        return {"status": "created"}

    @app.get("/me")
    def me(request: Request) -> dict[str, str]:
        """The caller's own user, scoped by credentials rather than the path."""
        return {"user_id": request.headers.get("x-sub", "")}

    @app.get("/orgs/{org_id}/items")
    async def list_items(request: Request) -> JSONResponse:
        """The caller's items; the hole names the path org's items in its refusal."""
        org_id = request.path_params["org_id"]
        ctx = await _resolve(directory, request)
        ids = [item_id for item_id, row in items.rows.items() if row["org_id"] == org_id]
        if ctx is None:
            known = {"known": ids} if holes.refusal_lists_items else {}
            return JSONResponse({"error_code": "NOT_FOUND", **known}, status_code=404)
        return JSONResponse({"items": ids})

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
    assert "leaked 1 owner identifier" in message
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

        def request(
            self, method: str, url: str, /, *, json: object = None, params: Mapping[str, str] | None = None
        ) -> Echo:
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


def item_seed(items: Items) -> Callable[[Tenant], dict[str, str]]:
    """The seeding hook for the items API: one item per org."""

    def seed(tenant: Tenant) -> dict[str, str]:
        """Create one item in the tenant's org and answer its id."""
        return {"item_id": items.create(tenant.org.org_id, f"secret-{secrets.token_hex(8)}")}

    return seed


def retarget(tenants: tuple[Tenant, ...], app: FastAPI) -> tuple[Tenant, ...]:
    """The same tenants, each with a `TestClient` on another app."""
    return tuple(
        Tenant(
            org=tenant.org,
            owner_user_id=tenant.owner_user_id,
            requester=TestClient(app, headers={"x-sub": tenant.owner_user_id}),
            markers=tenant.markers,
        )
        for tenant in tenants
    )


def probed_routes(report: IsolationReport) -> set[tuple[str, str]]:
    """The `(METHOD, path)` routes a report sent probes for."""
    return {result.case.route for result in report.results}


def test_every_unexempt_route_is_probed_without_a_table(
    app: FastAPI, items: Items, tenants: tuple[Tenant, ...]
) -> None:
    """With only a seeding hook, every served route and method is probed and an isolated app passes."""
    report = check_app_isolation(app, tenants, item_seed(items))
    assert probed_routes(report) == fastapi_routes(app) - {("GET", "/health"), ("POST", "/signup")}
    assert {(result.owner_org_id, result.intruder_org_id) for result in report.results} == {
        (owner.org.org_id, intruder.org.org_id) for owner, intruder in tenant_pairs(tenants)
    }
    assert report.unseeded == ()
    assert report.passed
    assert_isolated(report)


def test_a_route_added_later_is_covered_automatically(app: FastAPI, items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A route registered after the fact is probed with no change to the harness, and its leak fails."""

    @app.patch("/orgs/{org_id}/items/{item_id}")
    def rename_item(item_id: str) -> dict[str, str]:
        """A new route that forgot the org check."""
        return items.rows[item_id]

    report = check_app_isolation(app, tenants, item_seed(items))
    added = [result for result in report.results if result.case.label == "PATCH /orgs/{org_id}/items/{item_id}"]
    assert {result.path_org for result in added} == {"owner", "intruder"}
    assert all(result.status == 200 for result in added)
    with pytest.raises(AssertionError, match=r"PATCH /orgs/\{org_id\}/items/\{item_id\} as .*got 200"):
        assert_isolated(report)


def test_a_leaky_status_fails(app: FastAPI, items: Items, holes: Holes, tenants: tuple[Tenant, ...]) -> None:
    """A read that skips the org check answers 200 to the intruder and fails on its status."""
    holes.unscoped_read = True
    report = check_app_isolation(app, tenants, item_seed(items))
    failed = [result for result in report.results if not result.passed]
    assert {result.case.label for result in failed} == {"GET /orgs/{org_id}/items/{item_id}"}
    assert all("got 200" in result.describe() for result in failed)
    assert not report.passed


def test_a_seeded_identifier_in_a_refusal_body_fails(
    app: FastAPI, items: Items, holes: Holes, tenants: tuple[Tenant, ...]
) -> None:
    """A 404 that names the owner's seeded ids is a leak even though its status is a refusal."""
    holes.refusal_lists_items = True
    report = check_app_isolation(app, tenants, item_seed(items))
    failed = [result for result in report.results if not result.passed]
    assert {result.case.label for result in failed} == {"GET /orgs/{org_id}/items"}
    assert all(result.status == 404 for result in failed)
    assert all(result.failures == ("body leaked 1 owner identifier(s)",) for result in failed)
    with pytest.raises(AssertionError, match="leaked 1 owner identifier"):
        assert_isolated(report)


def test_an_echo_of_the_requested_id_is_not_a_leak(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A refusal that repeats the id the caller sent in the path reveals nothing new."""
    app = FastAPI()

    @app.get("/orgs/{org_id}/items/{item_id}")
    def missing(item_id: str) -> JSONResponse:
        """Refuse everyone, echoing the requested id."""
        return JSONResponse({"detail": f"No item {item_id}"}, status_code=404)

    assert_isolated(check_app_isolation(app, retarget(tenants, app), item_seed(items)))


def test_a_caller_scoped_route_is_judged_on_its_body_only(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A route with no path parameter cannot name another org: 200 passes, another org's id fails."""
    app = FastAPI()
    owner_item: dict[str, str] = {}

    @app.get("/me")
    def me() -> dict[str, str]:
        """The caller's profile."""
        return {"user": "self"}

    @app.get("/recent")
    def recent() -> dict[str, list[str]]:
        """Every org's recent items, a leak."""
        return {"items": list(owner_item.values())}

    def seed(tenant: Tenant) -> dict[str, str]:
        """Seed one item and remember it for the leaky route."""
        item_id = items.create(tenant.org.org_id, "s")
        owner_item[tenant.org.org_id] = item_id
        return {"item_id": item_id}

    report = check_app_isolation(app, retarget(tenants, app), seed)
    by_label = {result.case.label: result.passed for result in report.results}
    assert by_label == {"GET /me": True, "GET /recent": False}


class Kind(StrEnum):
    """An enum the generated body takes the first member of."""

    PLAIN = "plain"
    FANCY = "fancy"


class Label(BaseModel):
    """A nested model with a constrained string."""

    text: str = Field(min_length=3, pattern=r"^[a-z]+$")


class Rename(BaseModel):
    """A write body whose required fields need real values to validate."""

    item_id: str
    name: str = Field(min_length=2)
    kind: Kind
    version: int = Field(ge=1)
    labels: list[Label] = Field(min_length=1)
    note: str | None = None


class Magic(BaseModel):
    """A body only the product knows how to fill."""

    word: str

    @field_validator("word")
    @classmethod
    def must_be_magic(cls, word: str) -> str:
        """Accept only the magic word.

        Args:
            word: The submitted word.

        Returns:
            The word.

        Raises:
            ValueError: When it is not the magic word.
        """
        if word != "abracadabra":
            msg = "not the magic word"
            raise ValueError(msg)
        return word


def test_generate_body_fills_required_fields_and_seeded_ids() -> None:
    """A generated body validates against its model and carries the seeded id by field name."""
    schema = TypeAdapter(Rename).json_schema()
    body = generate_body(schema, {"item_id": "item-1", "org_id": "org-1"})
    assert isinstance(body, dict)
    assert body["item_id"] == "item-1"
    assert "note" not in body
    model = Rename.model_validate(body)
    assert model.kind is Kind.PLAIN
    assert model.version == 1


def test_a_write_route_gets_a_body_that_reaches_the_handler(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A leaky write with a demanding request model is reached through its generated body and fails."""
    app = FastAPI()

    @app.post("/orgs/{org_id}/items/{item_id}/rename")
    def rename_item(item_id: str, body: Rename) -> dict[str, str]:
        """A rename that forgot the org check."""
        return {**items.rows[item_id], "name": body.name}

    report = check_app_isolation(app, retarget(tenants, app), item_seed(items))
    assert report.results
    assert all(result.status == 200 for result in report.results)
    with pytest.raises(AssertionError, match=r"rename as .*got 200"):
        assert_isolated(report)


def test_a_write_that_still_fails_validation_fails_the_route(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A 422 means the probe never reached the handler, so the route fails and says how to fix it."""
    app = FastAPI()

    @app.post("/orgs/{org_id}/items/{item_id}/cast")
    def cast(item_id: str, body: Magic) -> dict[str, str]:
        """A write whose body the kit cannot guess."""
        return {"item_id": item_id, "word": body.word}

    report = check_app_isolation(app, retarget(tenants, app), item_seed(items))
    assert all(result.status == 422 for result in report.results)
    with pytest.raises(AssertionError, match=r"got 422.*seeding hook's bodies or exempt the route"):
        assert_isolated(report)


def test_a_seeded_body_reaches_the_handler(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """The seeding hook's body for a route replaces the generated one."""
    app = FastAPI()
    route = ("POST", "/orgs/{org_id}/items/{item_id}/cast")

    @app.post(route[1])
    def cast(item_id: str, body: Magic) -> dict[str, str]:
        """A cast that forgot the org check."""
        return {**items.rows[item_id], "word": body.word}

    def seed(tenant: Tenant) -> IsolationSeeding:
        """Seed one item, with the body the cast route needs."""
        params = item_seed(items)(tenant)
        return IsolationSeeding(params=params, bodies={route: {"word": "abracadabra"}})

    report = check_app_isolation(app, retarget(tenants, app), seed)
    assert all(result.status == 200 for result in report.results)
    assert not report.passed


def test_an_exempt_write_passes_and_is_reported(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """Only an exemption with a reason passes a write the kit cannot reach."""
    app = FastAPI()

    @app.post("/orgs/{org_id}/items/{item_id}/cast", openapi_extra=isolation_exempt("Casting is a public spell."))
    def cast(item_id: str, body: Magic) -> dict[str, str]:
        """A write exempt from the walk."""
        return {"item_id": item_id, "word": body.word}

    report = check_app_isolation(app, retarget(tenants, app), item_seed(items))
    assert report.passed
    assert [exemption.describe() for exemption in report.exemptions] == [
        "POST /orgs/{org_id}/items/{item_id}/cast: Casting is a public spell."
    ]


def test_a_seeded_body_for_a_route_not_served_is_refused(
    app: FastAPI, items: Items, tenants: tuple[Tenant, ...]
) -> None:
    """A body keyed to a route the app does not serve is a mistake in the hook, not a silent no-op."""

    def seed(tenant: Tenant) -> IsolationSeeding:
        """Seed one item, with a body for a route that does not exist."""
        return IsolationSeeding(params=item_seed(items)(tenant), bodies={("POST", "/nowhere"): {}})

    with pytest.raises(IsolationTableError, match="does not serve"):
        check_app_isolation(app, tenants, seed)


def test_an_exempt_route_passes_and_is_reported(app: FastAPI, items: Items, tenants: tuple[Tenant, ...]) -> None:
    """Marked routes are not probed, and each is reported with its reason."""
    report = check_app_isolation(app, tenants, item_seed(items))
    assert [exemption.describe() for exemption in report.exemptions] == [
        "GET /health: public",
        "POST /signup: Sign-up runs before the caller has an org.",
    ]
    assert not probed_routes(report) & {("GET", "/health"), ("POST", "/signup")}


def test_an_exemption_needs_a_reason() -> None:
    """A blank reason is refused where the route is declared."""
    with pytest.raises(ValueError, match="needs a reason"):
        isolation_exempt("  ")


def test_a_path_parameter_with_no_seed_fails_naming_it(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A route whose parameter the hook does not supply fails, naming the parameter, rather than being skipped."""
    app = FastAPI()

    @app.get("/orgs/{org_id}/items/{item_id}/notes/{note_id}")
    def read_note(item_id: str, note_id: str) -> dict[str, str]:
        """A route needing an id the seeding hook never makes."""
        return {"note_id": note_id}

    report = check_app_isolation(app, retarget(tenants, app), item_seed(items))
    assert report.results == ()
    assert [route.describe() for route in report.unseeded] == [
        "GET /orgs/{org_id}/items/{item_id}/notes/{note_id}: no seeded value for path parameter(s) ['note_id']"
    ]
    with pytest.raises(AssertionError, match="note_id"):
        assert_isolated(report)


def test_an_override_replaces_the_default_probe(app: FastAPI, items: Items, tenants: tuple[Tenant, ...]) -> None:
    """An override's body and owner control are used for its route, and every other route keeps the default."""
    bodies: list[object] = []

    def body(resource: SeededResource) -> JsonValue:
        """Record and build the body."""
        bodies.append(resource.path_params)
        return {"secret": "x"}

    override = IsolationCase("POST", "/orgs/{org_id}/items", body=body, owner_statuses=frozenset({201}))
    report = check_app_isolation(app, tenants, item_seed(items), [override])
    assert bodies
    assert [result.owner_status for result in report.results if result.case is override] == [201] * 6
    assert_isolated(report)


def test_an_override_for_a_route_not_served_is_refused(app: FastAPI, items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A stale override is a configuration error, not a silent no-op."""
    with pytest.raises(IsolationTableError, match="does not serve"):
        check_app_isolation(app, tenants, item_seed(items), [IsolationCase("GET", "/orgs/{org_id}/gone")])


def test_ids_shared_between_orgs_are_refused(app: FastAPI, tenants: tuple[Tenant, ...]) -> None:
    """Two orgs seeded with the same id would let the intruder find its own resource, so the run refuses."""
    with pytest.raises(IsolationTableError, match="'item_id'"):
        check_app_isolation(app, tenants, lambda _: {"item_id": "same"})


def workspace_app(items: Items, tenants: tuple[Tenant, ...]) -> FastAPI:
    """An app keyed by `workspace_id` that checks membership of the path's workspace, then fetches by id alone."""
    workspace_of = {tenant.owner_user_id: tenant.org.org_id for tenant in tenants}
    app = FastAPI()

    @app.get("/t/{workspace_id}/items/{item_id}")
    def read_item(workspace_id: str, item_id: str, request: Request) -> dict[str, str]:
        """Refuse a foreign workspace, but read the item without checking its org."""
        if workspace_of.get(request.headers.get("x-sub", "")) != workspace_id or item_id not in items.rows:
            raise HTTPException(status_code=404, detail="Not found")
        return items.rows[item_id]

    return app


def test_the_default_org_params_are_org_id_and_org_slug(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """By default only `org_id` and `org_slug` name the org, so a `workspace_id` path is sent once."""
    assert frozenset({"org_id", "org_slug"}) == DEFAULT_ORG_PARAMS
    app = workspace_app(items, tenants)
    seed = item_seed(items)

    def seed_with_workspace(tenant: Tenant) -> dict[str, str]:
        """Seed one item and answer the tenant's workspace id with it."""
        return {**seed(tenant), "workspace_id": tenant.org.org_id}

    report = check_app_isolation(app, retarget(tenants, app), seed_with_workspace)
    assert {result.path_org for result in report.results} == {"owner"}
    assert report.passed


def test_a_custom_org_param_sends_the_intruder_org_with_the_owner_ids(
    items: Items, tenants: tuple[Tenant, ...]
) -> None:
    """Naming `workspace_id` probes the intruder's workspace with the owner's item, and catches the lookup by id."""
    app = workspace_app(items, tenants)
    report = check_app_isolation(app, retarget(tenants, app), item_seed(items), org_params=frozenset({"workspace_id"}))
    assert report.unseeded == ()
    intruder_results = [result for result in report.results if result.path_org == "intruder"]
    assert len(intruder_results) == len(tenant_pairs(tenants))
    owner_items = {row["org_id"]: item_id for item_id, row in items.rows.items()}
    for result in intruder_results:
        assert result.path == f"/t/{result.intruder_org_id}/items/{owner_items[result.owner_org_id]}"
        assert result.status == 200
    with pytest.raises(AssertionError, match=r"GET /t/\{workspace_id\}/items/\{item_id\} as .*got 200"):
        assert_isolated(report)


def test_an_empty_org_params_is_refused(app: FastAPI, items: Items, tenants: tuple[Tenant, ...]) -> None:
    """With no tenant parameter the intruder-org probe could never fire, so the run refuses."""
    with pytest.raises(IsolationTableError, match="org_params must name at least one"):
        check_app_isolation(app, tenants, item_seed(items), org_params=frozenset())
    with pytest.raises(IsolationTableError, match="org_params must name at least one"):
        probe(IsolationCase("GET", "/orgs/{org_id}"), owner=tenants[0], intruder=tenants[1], org_params=set())


def workspace_slug_app(items: Items, tenants: tuple[Tenant, ...]) -> FastAPI:
    """An app keyed by `workspace_slug` that checks membership of the path's workspace, then fetches by id alone."""
    workspace_of = {tenant.owner_user_id: tenant.org.slug for tenant in tenants}
    app = FastAPI()

    @app.get("/w/{workspace_slug}/items/{item_id}")
    def read_item(workspace_slug: str, item_id: str, request: Request) -> dict[str, str]:
        """Refuse a foreign workspace, but read the item without checking its org."""
        if workspace_of.get(request.headers.get("x-sub", "")) != workspace_slug or item_id not in items.rows:
            raise HTTPException(status_code=404, detail="Not found")
        return items.rows[item_id]

    return app


def test_a_slug_valued_org_param_probes_with_the_intruder_slug(items: Items, tenants: tuple[Tenant, ...]) -> None:
    """Mapping `workspace_slug` to `"slug"` probes the intruder's own slug with the owner's item, and catches it."""
    app = workspace_slug_app(items, tenants)
    report = check_app_isolation(app, retarget(tenants, app), item_seed(items), org_params={"workspace_slug": "slug"})
    slugs: dict[str, str] = {tenant.org.org_id: tenant.org.slug for tenant in tenants}
    owner_items = {row["org_id"]: item_id for item_id, row in items.rows.items()}
    intruder_results = [result for result in report.results if result.path_org == "intruder"]
    assert len(intruder_results) == len(tenant_pairs(tenants))
    for result in intruder_results:
        assert result.path == f"/w/{slugs[result.intruder_org_id]}/items/{owner_items[result.owner_org_id]}"
        assert result.status == 200
    owner_results = [result for result in report.results if result.path_org == "owner"]
    for result in owner_results:
        assert result.path.startswith(f"/w/{slugs[result.owner_org_id]}/")
    with pytest.raises(AssertionError, match=r"GET /w/\{workspace_slug\}/items/\{item_id\} as .*got 200"):
        assert_isolated(report)


def test_a_mapping_can_mix_id_and_slug_org_params(tenants: tuple[Tenant, ...]) -> None:
    """Each mapped name takes the value its kind names, whatever the name."""
    owner, intruder = tenants[0], tenants[1]
    case = IsolationCase(
        "GET",
        "/x/{org_slug}/{workspace_slug}/{tenant_ref}/items/{item_id}",
        seed=lambda _: SeededResource(path_params={"item_id": "item-1"}),
    )
    results = probe(
        case,
        owner=owner,
        intruder=intruder,
        org_params={"org_slug": "id", "workspace_slug": "slug", "tenant_ref": "id"},
    )
    by_org = {result.path_org: result.path for result in results}
    assert by_org["owner"] == f"/x/{owner.org.org_id}/{owner.org.slug}/{owner.org.org_id}/items/item-1"
    assert by_org["intruder"] == f"/x/{intruder.org.org_id}/{intruder.org.slug}/{intruder.org.org_id}/items/item-1"


def test_a_set_of_org_params_fills_only_org_slug_with_the_slug(tenants: tuple[Tenant, ...]) -> None:
    """The set form keeps its behavior: `org_slug` gets the slug and every other name, `workspace_slug` too, the id."""
    owner, intruder = tenants[0], tenants[1]
    case = IsolationCase(
        "GET",
        "/x/{org_slug}/{workspace_slug}/items/{item_id}",
        seed=lambda _: SeededResource(path_params={"item_id": "item-1"}),
    )
    results = probe(case, owner=owner, intruder=intruder, org_params=frozenset({"org_slug", "workspace_slug"}))
    by_org = {result.path_org: result.path for result in results}
    assert by_org["owner"] == f"/x/{owner.org.slug}/{owner.org.org_id}/items/item-1"
    assert by_org["intruder"] == f"/x/{intruder.org.slug}/{intruder.org.org_id}/items/item-1"


def test_an_unknown_org_param_kind_is_refused(app: FastAPI, items: Items, tenants: tuple[Tenant, ...]) -> None:
    """A kind other than `"id"` or `"slug"` would probe with neither value, so the run refuses it."""
    unknown: Any = {"workspace_slug": "name"}
    with pytest.raises(IsolationTableError, match="'workspace_slug' to 'name'"):
        check_app_isolation(app, tenants, item_seed(items), org_params=unknown)
    with pytest.raises(IsolationTableError, match="org_params must name at least one"):
        run_isolation([IsolationCase("GET", "/orgs/{org_id}")], tenants, org_params={})


AUTO_CONFTEST = """
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel

from webbpulse.e2e.isolation import isolation_exempt, isolation_public
from webbpulse.tenancy.core import Org, new_org_id

pytest_plugins = ["webbpulse.e2e.isolation"]

ITEMS = {}
app = FastAPI()


@app.get("/health", openapi_extra=isolation_public())
def health():
    return {"status": "ok"}


@app.post("/signup", openapi_extra=isolation_exempt("Sign-up runs before any org exists."))
def signup():
    return {}


@app.get("/orgs/{org_id}/items/{item_id}")
def read_item(org_id: str, item_id: str, request: Request):
    if request.headers.get("x-org") != org_id or ITEMS.get(item_id) != org_id:
        return JSONResponse({"detail": "Not found"}, status_code=404)
    return {"item_id": item_id}


class Rename(BaseModel):
    name: str


@app.post("/orgs/{org_id}/items/{item_id}/rename")
def rename_item(org_id: str, item_id: str, body: Rename):
    return JSONResponse({"detail": "Not found"}, status_code=404)


class Directory:
    async def create_org(self, *, slug, name, owner_user_id):
        return Org(org_id=new_org_id(), slug=slug, name=name, status="active", created_at=datetime.now(UTC))


@pytest.fixture
def isolation_directory():
    return Directory()


@pytest.fixture
def isolation_requester():
    return lambda org: TestClient(app, headers={"x-org": org.org.org_id})


@pytest.fixture
def isolation_app():
    return app


@pytest.fixture
def isolation_seed():
    def seed(tenant):
        item_id = f"item-{tenant.org.org_id}"
        ITEMS[item_id] = tenant.org.org_id
        return {"item_id": item_id}

    return seed
"""


def test_the_plugin_runs_the_app_and_lists_exemptions_in_the_summary(pytester: pytest.Pytester) -> None:
    """A product needs only its app, seed, directory and requester, and the summary names each exemption."""
    pytester.makeconftest(AUTO_CONFTEST)
    pytester.makepyfile(
        """
        from webbpulse.e2e.isolation import assert_isolated

        def test_isolation(isolation_report):
            assert len(isolation_report.results) == 8
            assert_isolated(isolation_report)
        """
    )
    result = pytester.runpytest("-p", "no:cacheprovider", "-rN")
    result.assert_outcomes(passed=1)
    result.stdout.fnmatch_lines(
        [
            "*cross-tenant isolation exemptions*",
            "GET /health: public",
            "POST /signup: Sign-up runs before any org exists.",
        ]
    )


def test_the_plugin_fails_until_the_seed_is_overridden(pytester: pytest.Pytester) -> None:
    """A product that forgets its seeding hook is told which fixture to override."""
    pytester.makeconftest(AUTO_CONFTEST.replace("def isolation_seed():", "def unused_seed():"))
    pytester.makepyfile(
        """
        def test_isolation(isolation_report):
            pass
        """
    )
    result = pytester.runpytest("-p", "no:cacheprovider")
    result.assert_outcomes(errors=1)
    result.stdout.fnmatch_lines(["*Override the isolation_seed fixture*"])


def test_the_plugin_probes_a_product_tenant_param_from_its_fixture(pytester: pytest.Pytester) -> None:
    """Overriding `isolation_org_params` makes the plugin send the intruder-org probe for `workspace_id` paths."""
    conftest = (
        AUTO_CONFTEST.replace("/orgs/{org_id}", "/t/{workspace_id}")
        .replace("org_id: str", "workspace_id: str")
        .replace("!= org_id", "!= workspace_id")
    )
    pytester.makeconftest(
        conftest
        + """

@pytest.fixture
def isolation_org_params():
    return frozenset({"workspace_id"})
"""
    )
    pytester.makepyfile(
        """
        from webbpulse.e2e.isolation import assert_isolated

        def test_isolation(isolation_report):
            assert {result.path_org for result in isolation_report.results} == {"owner", "intruder"}
            assert len(isolation_report.results) == 8
            assert_isolated(isolation_report)
        """
    )
    result = pytester.runpytest("-p", "no:cacheprovider")
    result.assert_outcomes(passed=1)


def add_lookup_route(app: FastAPI, directory: DynamoOrgDirectory, items: Items) -> None:
    """A read that needs the item's secret as a required query parameter, echoing it in a refusal."""

    @app.get("/orgs/{org_id}/items/{item_id}/lookup", response_model=None)
    async def lookup(item_id: str, secret: str, request: Request) -> dict[str, str] | JSONResponse:
        """Read one item by id and secret, scoped to the caller's org."""
        row = items.rows.get(item_id)
        ctx = await _resolve(directory, request)
        if ctx is None or row is None or row["org_id"] != ctx.org_id or row["secret"] != secret:
            return JSONResponse({"error_code": "NOT_FOUND", "secret": secret}, status_code=404)
        return row


def lookup_case() -> IsolationCase:
    """The override sending the seeded item's secret as the lookup's query."""
    return IsolationCase(
        "GET",
        "/orgs/{org_id}/items/{item_id}/lookup",
        query=lambda resource: {"secret": resource.path_params["item_secret"]},
        owner_statuses=frozenset({200}),
    )


def secret_seed(items: Items) -> Callable[[Tenant], dict[str, str]]:
    """The seeding hook answering each org's item id and its secret."""

    def seed(tenant: Tenant) -> dict[str, str]:
        """Create one item in the tenant's org and answer its id and secret."""
        secret = f"secret-{secrets.token_hex(8)}"
        return {"item_id": items.create(tenant.org.org_id, secret), "item_secret": secret}

    return seed


def lookup_results(report: IsolationReport) -> list[ProbeResult]:
    """The results for the lookup route."""
    return [result for result in report.results if result.case.label == "GET /orgs/{org_id}/items/{item_id}/lookup"]


def test_a_route_with_a_required_query_fails_on_422_without_a_query_case(
    app: FastAPI, directory: DynamoOrgDirectory, items: Items, tenants: tuple[Tenant, ...]
) -> None:
    """Without a query the lookup answers 422 before its handler runs, which proves nothing and fails."""
    add_lookup_route(app, directory, items)
    report = check_app_isolation(app, tenants, secret_seed(items))
    results = lookup_results(report)
    assert results
    assert {result.status for result in results} == {422}
    assert not report.passed


def test_a_query_case_sends_its_query_on_every_variant_and_the_owner_control(
    app: FastAPI, directory: DynamoOrgDirectory, items: Items, tenants: tuple[Tenant, ...]
) -> None:
    """With a query the intruder gets 404 on both path variants and the owner control gets 200."""
    add_lookup_route(app, directory, items)
    report = check_app_isolation(app, tenants, secret_seed(items), overrides=(lookup_case(),))
    results = lookup_results(report)
    assert {result.path_org for result in results} == {"owner", "intruder"}
    assert len(results) == 2 * len(tenant_pairs(tenants))
    assert {result.status for result in results} == {404}
    assert {result.owner_status for result in results} == {200}
    assert report.passed
    assert_isolated(report)


def test_probe_sends_a_case_query_and_does_not_count_its_echo_as_a_leak(
    app: FastAPI, directory: DynamoOrgDirectory, items: Items, tenants: tuple[Tenant, ...]
) -> None:
    """A refusal echoing the caller's own query value leaks nothing; the owner's other ids are still checked."""
    add_lookup_route(app, directory, items)
    owner, intruder = tenants[0], tenants[1]
    secret = f"secret-{secrets.token_hex(8)}"
    item_id = items.create(owner.org.org_id, secret)
    case = IsolationCase(
        "GET",
        "/orgs/{org_id}/items/{item_id}/lookup",
        seed=lambda _: SeededResource(path_params={"item_id": item_id}, markers=(secret,)),
        query=lambda _: {"secret": secret},
        owner_statuses=frozenset({200}),
    )
    results = probe(case, owner=owner, intruder=intruder)
    assert [(result.path_org, result.status, result.owner_status) for result in results] == [
        ("owner", 404, 200),
        ("intruder", 404, 200),
    ]
    assert all(result.leaked == () for result in results)
    assert_isolated(results)
