"""Cross-tenant isolation: org B's principal acting on org A's resources is refused and learns nothing.

A product describes its API as a table of `IsolationCase` rows, one per route: the method, the
templated path, a factory that seeds the resource in the owning org, and the statuses a
foreign caller may get (403 or 404 by default). `run_isolation` seeds each case in every org
and sends it as every other org's principal, so with N orgs each case runs N x (N - 1)
times. A probe fails when the status is not a refusal, or when the body carries any marker
the seeded resource declared as data only its owner may see. When a case names
`owner_statuses`, the owner then sends the same request, which proves the path was real
rather than a typo that 404s for everyone, and, after a foreign write, that the write did not
land.

`isolation_coverage` is the meta-test: it compares the routes an app serves (from
`fastapi_routes` locally, or the deployed route table post deploy) with the table, so a router
that gains a route without a case fails the suite. An exemption needs a reason, and one that
names a route no longer served is reported as stale.

The same cases run locally against a `TestClient` and post deploy against an `E2EClient`:
both satisfy `Requester`. Load the fixtures with
`pytest_plugins = ["webbpulse.e2e.isolation"]` and override `isolation_directory` and
`isolation_requester`; post deploy, override `isolation_orgs` with the stage's dedicated
test orgs instead of provisioning new ones. The IAM layer probes live in
`webbpulse.e2e.iam_probes`.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import permutations
from typing import TYPE_CHECKING, Final, Literal, Protocol
from urllib.parse import quote

import pytest

if TYPE_CHECKING:  # pragma: no cover
    from starlette.applications import Starlette
    from starlette.routing import BaseRoute

    from webbpulse.tenancy.core import Org, OrgDirectory

__all__ = [
    "DENIED_STATUSES",
    "IsolationCase",
    "IsolationCoverage",
    "IsolationOrg",
    "IsolationTableError",
    "JsonValue",
    "PathOrg",
    "ProbeResponse",
    "ProbeResult",
    "Requester",
    "SeededResource",
    "Tenant",
    "assert_isolated",
    "assert_routes_covered",
    "expand_path",
    "fastapi_routes",
    "isolation_coverage",
    "isolation_directory",
    "isolation_org_count",
    "isolation_orgs",
    "isolation_requester",
    "isolation_tenants",
    "probe",
    "provision_orgs",
    "run_isolation",
    "tenant_pairs",
]

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None
type HttpMethod = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
type RouteKey = tuple[str, str]
type PathOrg = Literal["owner", "intruder"]

DENIED_STATUSES: Final = frozenset({403, 404})
"""The statuses a foreign principal may get: forbidden, or not found so existence never leaks."""

_MIN_ORGS: Final = 2
_ORG_PARAMS: Final = frozenset({"org_id", "org_slug"})
_PARAM: Final = re.compile(r"\{([^}:]+)(?::[^}]*)?\}")


class IsolationTableError(ValueError):
    """The isolation table cannot be run as written, such as a path parameter nothing supplies."""


class ProbeResponse(Protocol):
    """The part of an HTTP response a probe reads; `httpx.Response` satisfies it."""

    @property
    def status_code(self) -> int:
        """The HTTP status."""
        ...

    @property
    def text(self) -> str:
        """The decoded body."""
        ...


class Requester(Protocol):
    """Sends requests as one principal; `TestClient`, `httpx.Client` and `E2EClient` satisfy it."""

    def request(self, method: str, url: str, /, *, json: JsonValue = None) -> ProbeResponse:
        """Send one request.

        Args:
            method: The HTTP method.
            url: The path, relative to the API base.
            json: The JSON body, or `None` for no body.

        Returns:
            The response, whatever its status.
        """
        ...


@dataclass(frozen=True)
class IsolationOrg:
    """One org the harness runs as, and the user who owns it.

    Attributes:
        org: The org.
        owner_user_id: The user the org's principal acts as.
        markers: Text only the org itself may see, such as its display name.
    """

    org: Org
    owner_user_id: str
    markers: tuple[str, ...] = ()


@dataclass(frozen=True)
class Tenant:
    """An org together with the requester that acts as its principal.

    Attributes:
        org: The org.
        owner_user_id: The user the requester acts as.
        requester: Sends requests as that user.
        markers: Text only this org may see; a foreign response carrying any of it is a leak.
    """

    org: Org
    owner_user_id: str
    requester: Requester
    markers: tuple[str, ...] = ()


@dataclass(frozen=True)
class SeededResource:
    """What a case's factory created in the owning org.

    Attributes:
        path_params: Values for the case path's parameters, such as `{"item_id": "..."}`.
            `org_id` and `org_slug` default to the owner's own.
        markers: Text that belongs to the resource and must never reach another org, such as
            a name, a secret value or a body field. Never include values the caller supplies
            in the path, since an error that echoes them leaks nothing.
    """

    path_params: Mapping[str, str] = field(default_factory=dict)
    markers: tuple[str, ...] = ()


@dataclass(frozen=True)
class IsolationCase:
    """One route in the isolation table.

    Attributes:
        method: The HTTP method.
        path: The templated path, as the router declares it, such as `/orgs/{org_id}/items/{item_id}`.
        seed: Creates the resource in the owning org; `None` when the org itself is the resource.
        body: Builds the request body from the seeded resource; `None` for no body.
        denied: The statuses a foreign principal may get.
        owner_statuses: When set, the owner sends the same request after the intruder and must
            get one of these, proving the path is real and that a foreign write did not land.
    """

    method: HttpMethod
    path: str
    seed: Callable[[Tenant], SeededResource] | None = None
    body: Callable[[SeededResource], JsonValue] | None = None
    denied: frozenset[int] = DENIED_STATUSES
    owner_statuses: frozenset[int] | None = None

    @property
    def route(self) -> RouteKey:
        """The `(METHOD, path)` this case covers, with any path convertor removed."""
        return (self.method, _normalise_path(self.path))

    @property
    def label(self) -> str:
        """A stable id for pytest parametrisation."""
        return f"{self.method} {self.path}"


@dataclass(frozen=True)
class ProbeResult:
    """What one foreign request got.

    Attributes:
        case: The case probed.
        owner_org_id: The org the resource belongs to.
        intruder_org_id: The org whose principal sent the request.
        path: The concrete path sent.
        path_org: Whose org the path named: the owner's, or the intruder's own with the
            owner's resource ids.
        status: The status the intruder got.
        leaked: The markers found in the intruder's response body.
        owner_status: The status the owner got afterwards, or `None` when the case has no
            `owner_statuses`.
    """

    case: IsolationCase
    owner_org_id: str
    intruder_org_id: str
    path: str
    path_org: PathOrg
    status: int
    leaked: tuple[str, ...]
    owner_status: int | None = None

    @property
    def failures(self) -> tuple[str, ...]:
        """Every way this probe broke isolation or proved nothing, empty when it passed."""
        found: list[str] = []
        if self.status not in self.case.denied:
            found.append(f"got {self.status}, expected one of {sorted(self.case.denied)}")
        if self.leaked:
            found.append(f"body leaked {len(self.leaked)} owner marker(s)")
        expected_owner = self.case.owner_statuses
        if expected_owner is not None and self.owner_status not in expected_owner:
            found.append(f"owner got {self.owner_status}, expected one of {sorted(expected_owner)}")
        return tuple(found)

    @property
    def passed(self) -> bool:
        """Whether the probe found no failure."""
        return not self.failures

    def describe(self) -> str:
        """One line naming the case, the orgs and every failure, without the leaked values."""
        return (
            f"{self.case.label} as {self.intruder_org_id} on {self.owner_org_id}'s resource "
            f"via {self.path_org} org path {self.path}: " + "; ".join(self.failures)
        )


@dataclass(frozen=True)
class IsolationCoverage:
    """How the isolation table lines up with the routes an app serves.

    Attributes:
        uncovered: Served routes with neither a case nor an exemption.
        stale_cases: Cases naming a route that is not served.
        stale_exemptions: Exemptions naming a route that is not served.
        blank_exemptions: Exemptions with no reason.
    """

    uncovered: tuple[RouteKey, ...]
    stale_cases: tuple[RouteKey, ...]
    stale_exemptions: tuple[RouteKey, ...]
    blank_exemptions: tuple[RouteKey, ...]

    @property
    def complete(self) -> bool:
        """Whether every served route is covered and the table names nothing that is not served."""
        return not (self.uncovered or self.stale_cases or self.stale_exemptions or self.blank_exemptions)


def _normalise_path(path: str) -> str:
    """A templated path with every `{name:convertor}` reduced to `{name}`."""
    return _PARAM.sub(lambda match: "{" + match.group(1) + "}", path)


def expand_path(template: str, params: Mapping[str, str]) -> str:
    """Fill a templated path, quoting each value as one path segment.

    Args:
        template: The path, such as `/orgs/{org_id}/items/{item_id}`.
        params: A value for every parameter in the template.

    Returns:
        The concrete path.

    Raises:
        IsolationTableError: When a parameter has no value.
    """
    missing = sorted(_template_params(template) - set(params))
    if missing:
        msg = f"{template} needs path parameter(s) {missing} that nothing supplies."
        raise IsolationTableError(msg)
    return _PARAM.sub(lambda match: quote(params[match.group(1)], safe=""), template)


def tenant_pairs(tenants: Sequence[Tenant]) -> tuple[tuple[Tenant, Tenant], ...]:
    """Every ordered `(owner, intruder)` pair of distinct tenants.

    Args:
        tenants: Two or more tenants in distinct orgs.

    Returns:
        The pairs, owner first.

    Raises:
        IsolationTableError: When fewer than two tenants, or two in the same org, are given.
    """
    org_ids = [tenant.org.org_id for tenant in tenants]
    if len(org_ids) < _MIN_ORGS:
        msg = "Isolation needs at least two orgs."
        raise IsolationTableError(msg)
    if len(set(org_ids)) != len(org_ids):
        msg = "Each tenant must be in its own org."
        raise IsolationTableError(msg)
    return tuple(permutations(tenants, 2))


def _template_params(template: str) -> frozenset[str]:
    """The parameter names a templated path declares."""
    return frozenset(match.group(1) for match in _PARAM.finditer(template))


def _org_params(tenant: Tenant) -> dict[str, str]:
    """The path parameters that name a tenant's org."""
    return {"org_id": tenant.org.org_id, "org_slug": tenant.org.slug}


def probe(case: IsolationCase, *, owner: Tenant, intruder: Tenant) -> tuple[ProbeResult, ...]:
    """Seed one case in the owner's org, send it as the intruder, then, if asked, as the owner.

    The intruder sends the request twice: once with the owner's org in the path, and once
    with its own org in the path but the owner's resource ids, the shape of a lookup that
    checks membership of the path's org and then fetches the resource by id alone. A path
    naming only the org, or no org at all, is sent once. The owner control runs after both.

    Args:
        case: The case.
        owner: The org whose resource is targeted.
        intruder: The org whose principal sends the request.

    Returns:
        One result per distinct path the intruder sent.

    Raises:
        IsolationTableError: When the path names a parameter the seeded resource does not supply.
    """
    resource = case.seed(owner) if case.seed is not None else SeededResource()
    body = case.body(resource) if case.body is not None else None
    markers = tuple(marker for marker in (*owner.markers, *resource.markers) if marker)
    owner_path = expand_path(case.path, {**_org_params(owner), **resource.path_params})
    variants: dict[str, PathOrg] = {owner_path: "owner"}
    if _template_params(case.path) - _ORG_PARAMS:
        variants.setdefault(expand_path(case.path, {**_org_params(intruder), **resource.path_params}), "intruder")
    responses = {path: intruder.requester.request(case.method, path, json=body) for path in variants}
    owner_status: int | None = None
    if case.owner_statuses is not None:
        owner_status = owner.requester.request(case.method, owner_path, json=body).status_code
    return tuple(
        ProbeResult(
            case=case,
            owner_org_id=owner.org.org_id,
            intruder_org_id=intruder.org.org_id,
            path=path,
            path_org=path_org,
            status=responses[path].status_code,
            leaked=tuple(marker for marker in markers if marker in responses[path].text),
            owner_status=owner_status,
        )
        for path, path_org in variants.items()
    )


def run_isolation(cases: Iterable[IsolationCase], tenants: Sequence[Tenant]) -> tuple[ProbeResult, ...]:
    """Probe every case for every ordered pair of tenants.

    Args:
        cases: The isolation table, or one row of it.
        tenants: Two or more tenants in distinct orgs.

    Returns:
        The results of `probe` for every case and pair.
    """
    pairs = tenant_pairs(tenants)
    return tuple(
        result for case in cases for owner, intruder in pairs for result in probe(case, owner=owner, intruder=intruder)
    )


def assert_isolated(results: Iterable[ProbeResult]) -> None:
    """Fail when any probe broke isolation, naming each one.

    Args:
        results: Probe results from `run_isolation` or `probe`.

    Raises:
        AssertionError: When any result has a failure.
    """
    failed = [result.describe() for result in results if not result.passed]
    if failed:
        raise AssertionError("Cross-tenant isolation broken:\n" + "\n".join(failed))


def _docs_paths(app: object, prefix: str) -> frozenset[str]:
    """The OpenAPI and docs paths an app serves, under the prefix it is mounted at."""
    names = ("openapi_url", "docs_url", "redoc_url", "swagger_ui_oauth2_redirect_url")
    paths = (getattr(app, name, None) for name in names)
    return frozenset(prefix + path for path in paths if isinstance(path, str))


def _route_entries(routes: Sequence[BaseRoute]) -> Iterator[tuple[BaseRoute, str, frozenset[str]]]:
    """Each route with its effective path and methods, included routers expanded.

    FastAPI 0.166 keeps an included router as one lazy entry and expands it through
    `iter_route_contexts`; earlier versions copy its routes into `app.routes`.
    """
    from starlette.routing import Mount, Route  # noqa: PLC0415

    try:
        from fastapi.routing import iter_route_contexts  # noqa: PLC0415
    except ImportError:  # pragma: no cover
        for route in routes:
            if isinstance(route, Route):
                yield route, route.path, frozenset(route.methods or ())
            elif isinstance(route, Mount):
                yield route, route.path, frozenset()
        return
    for context in iter_route_contexts(routes):
        yield context.original_route, context.path or "", frozenset(context.methods or ())


def fastapi_routes(app: Starlette) -> frozenset[RouteKey]:
    """Every `(METHOD, path)` an app registers, included routers and mounts too, docs routes left out.

    Reads the router rather than the OpenAPI document, so a route registered with
    `include_in_schema=False` is still walked. `HEAD` is dropped where the same path serves
    `GET`, since Starlette adds it implicitly.

    Args:
        app: A FastAPI or Starlette app.

    Returns:
        The routes, with path convertors removed.
    """
    from starlette.routing import Mount  # noqa: PLC0415

    def walk(owner: object, routes: Sequence[BaseRoute], prefix: str) -> Iterator[RouteKey]:
        """Yield the routes under one app or router, descending into mounts."""
        docs = _docs_paths(owner, prefix)
        for route, path, methods in _route_entries(routes):
            if isinstance(route, Mount):
                yield from walk(route.app, route.routes, prefix + path)
                continue
            full = _normalise_path(prefix + path)
            if not methods or full in docs:
                continue
            kept = methods - {"HEAD"} if "GET" in methods else methods
            yield from ((method, full) for method in kept)

    return frozenset(walk(app, app.routes, ""))


def isolation_coverage(
    served: Iterable[RouteKey],
    cases: Iterable[IsolationCase],
    exempt: Mapping[RouteKey, str] | None = None,
) -> IsolationCoverage:
    """Compare the routes an app serves with the isolation table.

    Args:
        served: The served `(METHOD, path)` pairs, from `fastapi_routes` or a deployed route table.
        cases: The isolation table.
        exempt: Routes deliberately outside the table, such as a public health check, each
            with the reason.

    Returns:
        The gaps in both directions.
    """
    served_keys = {(method.upper(), _normalise_path(path)) for method, path in served}
    case_keys = {case.route for case in cases}
    exemptions = {(method.upper(), _normalise_path(path)): reason for (method, path), reason in (exempt or {}).items()}
    return IsolationCoverage(
        uncovered=tuple(sorted(served_keys - case_keys - set(exemptions))),
        stale_cases=tuple(sorted(case_keys - served_keys)),
        stale_exemptions=tuple(sorted(set(exemptions) - served_keys)),
        blank_exemptions=tuple(sorted(key for key, reason in exemptions.items() if not reason.strip())),
    )


def assert_routes_covered(
    served: Iterable[RouteKey],
    cases: Iterable[IsolationCase],
    exempt: Mapping[RouteKey, str] | None = None,
) -> None:
    """The route-coverage meta-test: fail unless every served route is in the table or exempt.

    Args:
        served: The served `(METHOD, path)` pairs.
        cases: The isolation table.
        exempt: Routes deliberately outside the table, each with the reason.

    Raises:
        AssertionError: When a route is uncovered, or the table names a route that is not served.
    """
    coverage = isolation_coverage(served, cases, exempt)
    if coverage.complete:
        return
    sections = (
        ("Routes with no isolation case", coverage.uncovered),
        ("Cases for routes that are not served", coverage.stale_cases),
        ("Exemptions for routes that are not served", coverage.stale_exemptions),
        ("Exemptions with no reason", coverage.blank_exemptions),
    )
    lines = [
        f"{title}:\n" + "\n".join(f"  {method} {path}" for method, path in keys) for title, keys in sections if keys
    ]
    raise AssertionError("\n".join(lines))


async def provision_orgs(
    directory: OrgDirectory, count: int = 2, *, prefix: str = "isolation"
) -> tuple[IsolationOrg, ...]:
    """Create `count` fresh orgs, each owned by its own new user.

    Each org's display name is unique to this call and is returned as its marker, so a foreign
    response that names the org is caught.

    Args:
        directory: The org directory to create them in.
        count: How many orgs, at least two.
        prefix: The start of every slug and user id; lowercase letters, digits and hyphens.

    Returns:
        The orgs, in creation order.

    Raises:
        IsolationTableError: When `count` is below two.
    """
    if count < _MIN_ORGS:
        msg = "Isolation needs at least two orgs."
        raise IsolationTableError(msg)
    run = secrets.token_hex(4)
    created: list[IsolationOrg] = []
    for index in range(count):
        slug = f"{prefix}-{run}-{index}"
        owner = f"{slug}-owner"
        org = await directory.create_org(slug=slug, name=f"Isolation org {run} {index}", owner_user_id=owner)
        created.append(IsolationOrg(org=org, owner_user_id=owner, markers=(org.name,)))
    return tuple(created)


@pytest.fixture
def isolation_org_count() -> int:
    """How many orgs `isolation_orgs` provisions. Override for more than two."""
    return 2


@pytest.fixture
def isolation_directory() -> OrgDirectory:
    """The org directory `isolation_orgs` provisions in. The product must override it."""
    pytest.fail("Override the isolation_directory fixture with the product's OrgDirectory.")


@pytest.fixture
def isolation_requester() -> Callable[[IsolationOrg], Requester]:
    """Builds the requester that acts as an org's owner. The product must override it."""
    pytest.fail("Override the isolation_requester fixture with a factory of per-org requesters.")


@pytest.fixture
def isolation_orgs(isolation_directory: OrgDirectory, isolation_org_count: int) -> tuple[IsolationOrg, ...]:
    """Fresh orgs from `provision_orgs`. Post deploy, override with the stage's dedicated test orgs."""
    return asyncio.run(provision_orgs(isolation_directory, isolation_org_count))


@pytest.fixture
def isolation_tenants(
    isolation_orgs: tuple[IsolationOrg, ...], isolation_requester: Callable[[IsolationOrg], Requester]
) -> tuple[Tenant, ...]:
    """Every isolation org with the requester that acts as its owner."""
    return tuple(
        Tenant(
            org=org.org,
            owner_user_id=org.owner_user_id,
            requester=isolation_requester(org),
            markers=org.markers,
        )
        for org in isolation_orgs
    )
