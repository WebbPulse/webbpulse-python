"""Cross-tenant isolation: org B's principal acting on org A's resources is refused and learns nothing.

`check_app_isolation` walks every route and method an app registers, included routers, mounted
apps and routes left out of the OpenAPI document too, so a route added later is covered with
no change. A product supplies one seeding hook that creates resources in an org and answers
`{path_param_name: id}`. For every ordered pair of orgs, each route's path is filled with the
owner's ids and sent as the intruder. A route that names an org and a resource is sent twice:
once under the owner's org, and once under the intruder's own org with the owner's ids, the
shape of a lookup that checks membership of the path's org and then fetches by id alone.

A probe passes when the answer is 403 or 404 and the body carries none of the owner's
identifiers: its org id, slug and name, and every seeded id the request did not itself send. A
route with no path parameter cannot name another org, so only its body is checked. A path
parameter the seed does not supply fails the route and names the parameter; nothing is skipped
silently. Seeded ids must differ between orgs, or the intruder-org probe would find its own
resource.

A POST, PUT or PATCH sent with the kit's placeholder body `{}` that answers 422 stopped at request
validation, before any data was read: it proves nothing either way, so it does not fail, and
the terminal summary lists the route as unexercised. An `IsolationCase` with a valid
body exercises it.

A route leaves the walk only through a marker in its `openapi_extra`, set by
`isolation_public()` or `isolation_exempt(reason)`; the pytest terminal summary lists every
exemption with its reason. An `IsolationCase` overrides one route's probe, such as to send a
valid body or accept another status.

Load the fixtures with `pytest_plugins = ["webbpulse.e2e.isolation"]`, override
`isolation_app`, `isolation_seed`, `isolation_directory` and `isolation_requester`, and assert
on `isolation_report`. Post deploy, override `isolation_orgs` with the stage's dedicated test
orgs instead of provisioning new ones. The IAM layer probes live in `webbpulse.e2e.iam_probes`.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import permutations
from typing import TYPE_CHECKING, Final, Literal, Protocol, TypeIs
from urllib.parse import quote

import pytest

if TYPE_CHECKING:  # pragma: no cover
    from starlette.applications import Starlette
    from starlette.routing import BaseRoute

    from webbpulse.tenancy.core import Org, OrgDirectory

__all__ = [
    "DENIED_STATUSES",
    "ISOLATION_MARKER",
    "IsolationCase",
    "IsolationExemption",
    "IsolationOrg",
    "IsolationReport",
    "IsolationSeed",
    "IsolationTableError",
    "JsonValue",
    "PathOrg",
    "ProbeResponse",
    "ProbeResult",
    "Requester",
    "SeededResource",
    "Tenant",
    "UnseededRoute",
    "assert_isolated",
    "check_app_isolation",
    "expand_path",
    "fastapi_routes",
    "isolation_app",
    "isolation_directory",
    "isolation_exempt",
    "isolation_org_count",
    "isolation_orgs",
    "isolation_overrides",
    "isolation_public",
    "isolation_report",
    "isolation_requester",
    "isolation_seed",
    "isolation_tenants",
    "probe",
    "provision_orgs",
    "run_isolation",
    "tenant_pairs",
]

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None
type HttpMethod = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"]
type RouteKey = tuple[str, str]
type PathOrg = Literal["owner", "intruder"]
type IsolationSeed = Callable[[Tenant], Mapping[str, str]]
"""Creates resources in one org and answers `{path_param_name: id}` for the routes that take them."""

DENIED_STATUSES: Final = frozenset({403, 404})
"""The statuses a foreign principal may get: forbidden, or not found so existence never leaks."""

ISOLATION_MARKER: Final = "x-webbpulse-isolation"
"""The `openapi_extra` key `isolation_public` and `isolation_exempt` set."""

PUBLIC_REASON: Final = "public"
"""The reason reported for a route marked with `isolation_public`."""

_MIN_ORGS: Final = 2
_ORG_PARAMS: Final = frozenset({"org_id", "org_slug"})
_PARAM: Final = re.compile(r"\{([^}:]+)(?::[^}]*)?\}")
_BODY_METHODS: Final = frozenset({"POST", "PUT", "PATCH"})
_UNPROCESSABLE: Final = 422
_METHOD_ORDER: Final = {"GET": 0, "HEAD": 0, "OPTIONS": 0, "TRACE": 0, "POST": 1, "PUT": 2, "PATCH": 2, "DELETE": 3}
_EXEMPTIONS_PROPERTY: Final = "webbpulse_isolation_exemptions"
_SUMMARY_HEADER: Final = "cross-tenant isolation exemptions and unexercised routes"


class IsolationTableError(ValueError):
    """The isolation run cannot go ahead as configured, such as an override for a route not served."""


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


def isolation_public() -> dict[str, JsonValue]:
    """The `openapi_extra` that exempts a public route, such as a health check, from isolation.

    Returns:
        The marker, to pass as `openapi_extra=` or merge into an existing one.
    """
    return {ISOLATION_MARKER: {"public": True}}


def isolation_exempt(reason: str) -> dict[str, JsonValue]:
    """The `openapi_extra` that exempts a route from isolation for a stated reason.

    Args:
        reason: Why the route is not org-scoped, printed in the pytest terminal summary.

    Returns:
        The marker, to pass as `openapi_extra=` or merge into an existing one.

    Raises:
        ValueError: When the reason is blank.
    """
    if not reason.strip():
        msg = "An isolation exemption needs a reason."
        raise ValueError(msg)
    return {ISOLATION_MARKER: {"exempt": reason.strip()}}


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
            a name, a secret value or a body field. A marker the request itself sent in its
            path is not checked, since an error that echoes the caller's input leaks nothing.
    """

    path_params: Mapping[str, str] = field(default_factory=dict)
    markers: tuple[str, ...] = ()


@dataclass(frozen=True)
class IsolationCase:
    """An override for one route's probe, for a route the default probe cannot exercise.

    Attributes:
        method: The HTTP method.
        path: The templated path, as the router declares it, such as `/orgs/{org_id}/items/{item_id}`.
        seed: Adds path parameters and markers to the seeding hook's for this route; `None`
            uses the hook's alone.
        body: Builds the request body from the seeded resource; `None` sends the default,
            `{}` for POST, PUT and PATCH and no body otherwise.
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
        """A stable id for reports and pytest parametrisation."""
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
        leaked: The owner identifiers found in the intruder's response body.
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
    def unexercised(self) -> bool:
        """Whether the kit's placeholder body was refused by request validation before any data was read.

        A path with no parameter has no status to judge, so it is never unexercised.
        """
        placeholder = self.case.body is None and self.case.method in _BODY_METHODS
        return placeholder and bool(_template_params(self.case.path)) and self.status == _UNPROCESSABLE

    @property
    def failures(self) -> tuple[str, ...]:
        """Every way this probe broke isolation or proved nothing, empty when it passed.

        A path with no parameter cannot name another org, and an unexercised probe never reached
        the handler, so neither has its status judged.
        """
        found: list[str] = []
        judged = _template_params(self.case.path) and not self.unexercised
        if judged and self.status not in self.case.denied:
            found.append(f"got {self.status}, expected one of {sorted(self.case.denied)}")
        if self.leaked:
            found.append(f"body leaked {len(self.leaked)} owner identifier(s)")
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
class UnseededRoute:
    """A route that could not be probed because the seed supplies none of its path parameters' values.

    Attributes:
        method: The HTTP method.
        path: The templated path.
        missing: The path parameters with no seeded value.
    """

    method: str
    path: str
    missing: tuple[str, ...]

    def describe(self) -> str:
        """One line naming the route and the parameters the seeding hook must supply."""
        return f"{self.method} {self.path}: no seeded value for path parameter(s) {list(self.missing)}"


@dataclass(frozen=True)
class IsolationExemption:
    """A route left out of the walk by its `openapi_extra` marker.

    Attributes:
        method: The HTTP method.
        path: The templated path.
        reason: `public`, or the reason given to `isolation_exempt`.
    """

    method: str
    path: str
    reason: str

    def describe(self) -> str:
        """One line naming the route and its reason."""
        return f"{self.method} {self.path}: {self.reason}"


@dataclass(frozen=True)
class IsolationReport:
    """Everything `check_app_isolation` found.

    Attributes:
        results: One result per probe sent.
        unseeded: Routes that could not be probed for want of a seeded path parameter.
        exemptions: Routes the app marked public or exempt.
    """

    results: tuple[ProbeResult, ...]
    unseeded: tuple[UnseededRoute, ...]
    exemptions: tuple[IsolationExemption, ...]

    @property
    def failures(self) -> tuple[str, ...]:
        """One line per unseeded route and per failed probe, empty when isolation held."""
        return (
            *(route.describe() for route in self.unseeded),
            *(result.describe() for result in self.results if not result.passed),
        )

    @property
    def passed(self) -> bool:
        """Whether every route was probed and every probe passed."""
        return not self.failures

    @property
    def unexercised(self) -> tuple[str, ...]:
        """One line per route and path variant whose placeholder-body probe stopped at request validation."""
        found = dict.fromkeys((result.case.label, result.path_org) for result in self.results if result.unexercised)
        return tuple(
            f"{label}: {path_org}-org probe unexercised, the placeholder body failed request validation"
            for label, path_org in found
        )


@dataclass(frozen=True)
class _ServedRoute:
    """One method of one served route, with the reason it is exempt, if it is."""

    method: str
    path: str
    exemption: str | None


def _is_http_method(method: str) -> TypeIs[HttpMethod]:
    """Whether a method is one the harness can send."""
    return method in _METHOD_ORDER


def _normalise_path(path: str) -> str:
    """A templated path with every `{name:convertor}` reduced to `{name}`."""
    return _PARAM.sub(lambda match: "{" + match.group(1) + "}", path)


def _template_params(template: str) -> frozenset[str]:
    """The parameter names a templated path declares."""
    return frozenset(match.group(1) for match in _PARAM.finditer(template))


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


def _org_params(tenant: Tenant) -> dict[str, str]:
    """The path parameters that name a tenant's org."""
    return {"org_id": tenant.org.org_id, "org_slug": tenant.org.slug}


def _default_body(method: str) -> JsonValue:
    """An empty object for a method that carries a body, so a body-less request is not refused as malformed."""
    return {} if method in _BODY_METHODS else None


def _probe_resource(
    case: IsolationCase, resource: SeededResource, *, owner: Tenant, intruder: Tenant
) -> tuple[ProbeResult, ...]:
    """Send one case for an already seeded resource as the intruder, then, if asked, as the owner."""
    body = case.body(resource) if case.body is not None else _default_body(case.method)
    owner_ids = (*owner.markers, owner.org.org_id, owner.org.slug, *resource.markers)
    params = _template_params(case.path)
    owner_params = {**_org_params(owner), **resource.path_params}
    variants: dict[str, tuple[PathOrg, dict[str, str]]] = {
        expand_path(case.path, owner_params): ("owner", owner_params)
    }
    if params & _ORG_PARAMS and params - _ORG_PARAMS:
        intruder_params = {**owner_params, **_org_params(intruder)}
        variants.setdefault(expand_path(case.path, intruder_params), ("intruder", intruder_params))
    results: list[ProbeResult] = []
    responses = {path: intruder.requester.request(case.method, path, json=body) for path in variants}
    owner_status: int | None = None
    if case.owner_statuses is not None:
        owner_path = next(iter(variants))
        owner_status = owner.requester.request(case.method, owner_path, json=body).status_code
    for path, (path_org, sent) in variants.items():
        echoed = {sent[name] for name in params if name in sent}
        checked = tuple(dict.fromkeys(marker for marker in owner_ids if marker and marker not in echoed))
        response = responses[path]
        results.append(
            ProbeResult(
                case=case,
                owner_org_id=owner.org.org_id,
                intruder_org_id=intruder.org.org_id,
                path=path,
                path_org=path_org,
                status=response.status_code,
                leaked=tuple(marker for marker in checked if marker in response.text),
                owner_status=owner_status,
            )
        )
    return tuple(results)


def probe(case: IsolationCase, *, owner: Tenant, intruder: Tenant) -> tuple[ProbeResult, ...]:
    """Seed one case in the owner's org, send it as the intruder, then, if asked, as the owner.

    The intruder sends the request twice: once with the owner's org in the path, and once
    with its own org in the path but the owner's resource ids. A path naming only the org, or
    no org at all, is sent once. The owner control runs after both.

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
    return _probe_resource(case, resource, owner=owner, intruder=intruder)


def run_isolation(cases: Iterable[IsolationCase], tenants: Sequence[Tenant]) -> tuple[ProbeResult, ...]:
    """Probe every case for every ordered pair of tenants.

    Args:
        cases: The cases to send.
        tenants: Two or more tenants in distinct orgs.

    Returns:
        The results of `probe` for every case and pair.
    """
    pairs = tenant_pairs(tenants)
    return tuple(
        result for case in cases for owner, intruder in pairs for result in probe(case, owner=owner, intruder=intruder)
    )


def assert_isolated(results: IsolationReport | Iterable[ProbeResult]) -> None:
    """Fail when any route was left unprobed or any probe broke isolation, naming each one.

    Args:
        results: A report from `check_app_isolation`, or results from `run_isolation` or `probe`.

    Raises:
        AssertionError: When anything failed.
    """
    failed = (
        list(results.failures)
        if isinstance(results, IsolationReport)
        else [result.describe() for result in results if not result.passed]
    )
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


def _exemption(route: BaseRoute) -> str | None:
    """The reason a route's `openapi_extra` exempts it, or `None` when it is probed."""
    extra = getattr(route, "openapi_extra", None)
    marker = extra.get(ISOLATION_MARKER) if isinstance(extra, Mapping) else None
    if not isinstance(marker, Mapping):
        return None
    if marker.get("public") is True:
        return PUBLIC_REASON
    reason = marker.get("exempt")
    return reason if isinstance(reason, str) and reason.strip() else None


def _served_routes(app: Starlette) -> tuple[_ServedRoute, ...]:
    """Every method of every route an app registers, with its exemption, in a stable order."""
    from starlette.routing import Mount  # noqa: PLC0415

    def walk(owner: object, routes: Sequence[BaseRoute], prefix: str) -> Iterator[_ServedRoute]:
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
            exemption = _exemption(route)
            yield from (_ServedRoute(method, full, exemption) for method in kept)

    unique = {(served.method, served.path): served for served in walk(app, app.routes, "")}
    return tuple(
        sorted(unique.values(), key=lambda served: (_METHOD_ORDER.get(served.method, 1), served.path, served.method))
    )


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
    return frozenset((served.method, served.path) for served in _served_routes(app))


def _seeds(tenants: Sequence[Tenant], seed: IsolationSeed) -> dict[str, dict[str, str]]:
    """Run the seeding hook once per org, refusing an id two orgs share.

    Raises:
        IsolationTableError: When two orgs' seeds give the same value for a parameter.
    """
    seeded: dict[str, dict[str, str]] = {tenant.org.org_id: dict(seed(tenant)) for tenant in tenants}
    owners: dict[tuple[str, str], str] = {}
    for org_id, params in seeded.items():
        for name, value in params.items():
            other = owners.setdefault((name, value), org_id)
            if other != org_id:
                msg = f"Two orgs were seeded with the same {name!r}; each org's ids must be its own."
                raise IsolationTableError(msg)
    return seeded


def _seeded_resource(case: IsolationCase, owner: Tenant, hook_params: Mapping[str, str]) -> SeededResource:
    """The hook's ids for the owner, with the case's own seed layered on top."""
    extra = case.seed(owner) if case.seed is not None else SeededResource()
    params = {**hook_params, **extra.path_params}
    return SeededResource(path_params=params, markers=(*hook_params.values(), *extra.markers))


def check_app_isolation(
    app: Starlette,
    tenants: Sequence[Tenant],
    seed: IsolationSeed,
    overrides: Iterable[IsolationCase] = (),
) -> IsolationReport:
    """Probe every route and method an app serves as every org against every other org's resources.

    Routes run reads first, then POST, PUT and PATCH, then DELETE, so a leaky delete cannot
    hide a leak in a read of the same resource.

    Args:
        app: The FastAPI or Starlette app whose routes are walked.
        tenants: Two or more tenants in distinct orgs, whose requesters reach `app`.
        seed: Creates resources in one org and answers `{path_param_name: id}`; run once per org.
        overrides: Cases replacing the default probe for their route.

    Returns:
        The report; pass it to `assert_isolated`.

    Raises:
        IsolationTableError: When an override names a route the app does not serve, a route
            uses a method the harness cannot send, two orgs share a seeded id, or fewer than
            two distinct orgs are given.
    """
    pairs = tenant_pairs(tenants)
    served = _served_routes(app)
    by_route = {case.route: case for case in overrides}
    stale = sorted(set(by_route) - {(route.method, route.path) for route in served})
    if stale:
        msg = f"Isolation overrides name routes the app does not serve: {stale}"
        raise IsolationTableError(msg)
    seeded = _seeds(tenants, seed)
    results: list[ProbeResult] = []
    unseeded: list[UnseededRoute] = []
    exemptions: list[IsolationExemption] = []
    for route in served:
        case = by_route.get((route.method, route.path))
        if case is None and route.exemption is not None:
            exemptions.append(IsolationExemption(route.method, route.path, route.exemption))
            continue
        if case is None:
            if not _is_http_method(route.method):
                msg = f"{route.method} {route.path} uses a method the isolation harness cannot send."
                raise IsolationTableError(msg)
            case = IsolationCase(method=route.method, path=route.path)
        needed = _template_params(case.path) - _ORG_PARAMS
        missing: set[str] = set()
        for owner, intruder in pairs:
            resource = _seeded_resource(case, owner, seeded[owner.org.org_id])
            gap = needed - set(resource.path_params)
            if gap:
                missing |= gap
                continue
            results.extend(_probe_resource(case, resource, owner=owner, intruder=intruder))
        if missing:
            unseeded.append(UnseededRoute(route.method, route.path, tuple(sorted(missing))))
    return IsolationReport(results=tuple(results), unseeded=tuple(unseeded), exemptions=tuple(exemptions))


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


class _ExemptionLog:
    """Collects the exemptions every `isolation_report` saw, workers included, for the terminal summary."""

    def __init__(self) -> None:
        """Start with no exemptions."""
        self.lines: dict[str, None] = {}

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Record the exemptions a test attached to its report, which xdist relays to the controller."""
        for name, value in report.user_properties:
            if name == _EXEMPTIONS_PROPERTY and isinstance(value, list | tuple):
                self.lines.update(dict.fromkeys(str(line) for line in value))

    def pytest_terminal_summary(self, terminalreporter: pytest.TerminalReporter) -> None:
        """List every exemption with its reason, and every unexercised route."""
        if not self.lines:
            return
        terminalreporter.write_sep("=", _SUMMARY_HEADER)
        for line in sorted(self.lines):
            terminalreporter.write_line(line)


def pytest_configure(config: pytest.Config) -> None:
    """Register the collector behind the exemptions section of the terminal summary."""
    if not config.pluginmanager.has_plugin(_SUMMARY_HEADER):
        config.pluginmanager.register(_ExemptionLog(), _SUMMARY_HEADER)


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
def isolation_app() -> Starlette:
    """The app whose routes `isolation_report` walks. The product must override it."""
    pytest.fail("Override the isolation_app fixture with the product's FastAPI app.")


@pytest.fixture
def isolation_seed() -> IsolationSeed:
    """Seeds one org and answers `{path_param_name: id}`. The product must override it."""
    pytest.fail("Override the isolation_seed fixture with a hook that seeds one org and returns its ids.")


@pytest.fixture
def isolation_overrides() -> tuple[IsolationCase, ...]:
    """Cases replacing the default probe for their route; none by default."""
    return ()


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


@pytest.fixture
def isolation_report(
    request: pytest.FixtureRequest,
    isolation_app: Starlette,
    isolation_tenants: tuple[Tenant, ...],
    isolation_seed: IsolationSeed,
    isolation_overrides: tuple[IsolationCase, ...],
) -> IsolationReport:
    """Run `check_app_isolation` over the app and record its exemptions and unexercised routes for the summary."""
    report = check_app_isolation(isolation_app, isolation_tenants, isolation_seed, isolation_overrides)
    lines = [*(exemption.describe() for exemption in report.exemptions), *report.unexercised]
    request.node.user_properties.append((_EXEMPTIONS_PROPERTY, lines))
    return report
