"""Cross-tenant isolation: org B's principal acting on org A's resources is refused and learns nothing.

`check_app_isolation` walks every route and method an app registers, included routers, mounted
apps and routes left out of the OpenAPI document too, so a route added later is covered with
no change. A product supplies one seeding hook that creates resources in an org and answers
`{path_param_name: id}`. For every ordered pair of orgs, each route's path is filled with the
owner's ids and sent as the intruder. A route that names an org and a resource is sent twice:
once under the owner's org, and once under the intruder's own org with the owner's ids, the
shape of a lookup that checks membership of the path's org and then fetches by id alone. The
path parameters that name the org are `org_id` and `org_slug` unless a product names its own,
such as `workspace_id`, through `org_params` or the `isolation_org_params` fixture. A set of names
fills `org_slug` with the org's slug and every other name with its id; a mapping of name to
`"id"` or `"slug"` says which value each one takes, such as `{"workspace_slug": "slug"}`.

A probe passes when the answer is 403 or 404 and the body carries none of the owner's
identifiers: its org id, slug and name, and every seeded id the request did not itself send. A
route with no path parameter cannot name another org, so only its body is checked. A path
parameter the seed does not supply fails the route and names the parameter; nothing is skipped
silently. Seeded ids must differ between orgs, or the intruder-org probe would find its own
resource.

A POST, PUT or PATCH carries a body built from the route's request model so the probe reaches
the handler: a field named like a path parameter or seeded id gets the owner's value, and every
other required field the smallest value its schema accepts. Where that cannot pass validation,
the seeding hook answers an `IsolationSeeding` whose `bodies` supply the route's body. A route
still refused with 422 fails like any other unexpected status; only `isolation_exempt(reason)`
passes it.

A route leaves the walk only through a marker in its `openapi_extra`, set by
`isolation_public()` or `isolation_exempt(reason)`; the pytest terminal summary lists every
exemption with its reason. Both live in `webbpulse.isolation_markers`, which imports no pytest,
so route modules import them from there. An `IsolationCase` overrides one route's probe, such
as to send a valid body, add a required query string, or accept another status.

Load the fixtures with `pytest_plugins = ["webbpulse.e2e.isolation"]`, override
`isolation_app`, `isolation_seed`, `isolation_directory` and `isolation_requester`, and assert
on `isolation_report`. Post deploy, override `isolation_orgs` with the stage's dedicated test
orgs instead of provisioning new ones. The IAM layer probes live in `webbpulse.e2e.iam_probes`.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set
from dataclasses import dataclass, field
from itertools import permutations
from typing import TYPE_CHECKING, Final, Literal, Protocol, TypeIs
from urllib.parse import quote

import pytest

from webbpulse.isolation_markers import ISOLATION_MARKER, JsonValue, isolation_exempt, isolation_public

if TYPE_CHECKING:  # pragma: no cover
    from starlette.applications import Starlette
    from starlette.routing import BaseRoute

    from webbpulse.tenancy.core import Org, OrgDirectory

__all__ = [
    "DEFAULT_ORG_PARAMS",
    "DENIED_STATUSES",
    "ISOLATION_MARKER",
    "IsolationCase",
    "IsolationExemption",
    "IsolationOrg",
    "IsolationReport",
    "IsolationSeed",
    "IsolationSeeding",
    "IsolationTableError",
    "JsonValue",
    "OrgParamKind",
    "OrgParams",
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
    "generate_body",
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

type HttpMethod = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"]
type RouteKey = tuple[str, str]
type PathOrg = Literal["owner", "intruder"]
type OrgParamKind = Literal["id", "slug"]
"""Which of the org's values fills a tenant path parameter: its org id or its slug."""
type OrgParams = Set[str] | Mapping[str, OrgParamKind]
"""The tenant path parameters: names, where only `org_slug` takes the slug, or each name mapped to its kind."""
type IsolationSeed = Callable[[Tenant], Mapping[str, str] | IsolationSeeding]
"""Creates resources in one org and answers its ids, `{path_param_name: id}`, or an `IsolationSeeding`."""
type JsonSchema = Mapping[str, object]

DENIED_STATUSES: Final = frozenset({403, 404})
"""The statuses a foreign principal may get: forbidden, or not found so existence never leaks."""

PUBLIC_REASON: Final = "public"
"""The reason reported for a route marked with `isolation_public`."""

DEFAULT_ORG_PARAMS: Final = frozenset({"org_id", "org_slug"})
"""The path parameters that name the tenant unless a product names its own."""

_MIN_ORGS: Final = 2
_ORG_SLUG: Final = "org_slug"
_ORG_PARAM_KINDS: Final[frozenset[str]] = frozenset({"id", "slug"})
_PARAM: Final = re.compile(r"\{([^}:]+)(?::[^}]*)?\}")
_BODY_METHODS: Final = frozenset({"POST", "PUT", "PATCH"})
_UNPROCESSABLE: Final = 422
_PATTERN_CANDIDATES: Final = ("a", "a1", "A", "1", "aa", "a-a", "a.a", "a_a", "example")
_FORMAT_EXAMPLES: Final[Mapping[str, str]] = {
    "date-time": "2026-01-01T00:00:00Z",
    "date": "2026-01-01",
    "time": "00:00:00",
    "email": "isolation@example.com",
    "uri": "https://example.com/",
    "uuid": "00000000-0000-4000-8000-000000000000",
}
_METHOD_ORDER: Final = {"GET": 0, "HEAD": 0, "OPTIONS": 0, "TRACE": 0, "POST": 1, "PUT": 2, "PATCH": 2, "DELETE": 3}
_EXEMPTIONS_PROPERTY: Final = "webbpulse_isolation_exemptions"
_SUMMARY_HEADER: Final = "cross-tenant isolation exemptions"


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

    def request(
        self, method: str, url: str, /, *, json: JsonValue = None, params: Mapping[str, str] | None = None
    ) -> ProbeResponse:
        """Send one request.

        Args:
            method: The HTTP method.
            url: The path, relative to the API base.
            json: The JSON body, or `None` for no body.
            params: The query parameters. The harness passes them only for a case with a
                `query`, so a requester that never serves one may leave them unhandled.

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
    requester: Requester = field(repr=False)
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
    markers: tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class IsolationSeeding:
    """What the seeding hook made in one org, when ids alone cannot build every request.

    Attributes:
        params: The org's ids, `{path_param_name: id}`, filled into paths and into body fields
            of the same name.
        bodies: Request bodies by `(METHOD, path template)`, for routes whose generated body
            cannot pass validation.
    """

    params: Mapping[str, str]
    bodies: Mapping[tuple[str, str], JsonValue] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class IsolationCase:
    """An override for one route's probe, for a route the default probe cannot exercise.

    Attributes:
        method: The HTTP method.
        path: The templated path, as the router declares it, such as `/orgs/{org_id}/items/{item_id}`.
        seed: Adds path parameters and markers to the seeding hook's for this route; `None`
            uses the hook's alone.
        body: Builds the request body from the seeded resource; `None` sends the seeding hook's
            body for the route, or else one generated from the route's request model.
        query: Builds the query parameters from the seeded resource, sent on every intruder
            variant and on the owner control, for a route with a required query parameter;
            `None` sends no query string.
        denied: The statuses a foreign principal may get.
        owner_statuses: When set, the owner sends the same request after the intruder and must
            get one of these, proving the path is real and that a foreign write did not land.
    """

    method: HttpMethod
    path: str
    seed: Callable[[Tenant], SeededResource] | None = None
    body: Callable[[SeededResource], JsonValue] | None = None
    query: Callable[[SeededResource], Mapping[str, str]] | None = None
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
    leaked: tuple[str, ...] = field(repr=False)
    owner_status: int | None = None

    @property
    def failures(self) -> tuple[str, ...]:
        """Every way this probe broke isolation or proved nothing, empty when it passed.

        A path with no parameter cannot name another org, so its status is not judged.
        """
        found: list[str] = []
        if _template_params(self.case.path) and self.status not in self.case.denied:
            hint = (
                ": the body failed request validation; supply one in the seeding hook's bodies or exempt the route"
                if self.status == _UNPROCESSABLE
                else ""
            )
            found.append(f"got {self.status}, expected one of {sorted(self.case.denied)}{hint}")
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


@dataclass(frozen=True)
class _ServedRoute:
    """One method of one served route, with the reason it is exempt, if it is."""

    method: str
    path: str
    exemption: str | None
    body_schema: JsonSchema | None = None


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


def _is_org_param_kind(kind: object) -> TypeIs[OrgParamKind]:
    """Whether a value is one of the kinds a tenant path parameter can take."""
    return kind in _ORG_PARAM_KINDS


def _org_param_kinds(org_params: OrgParams) -> dict[str, OrgParamKind]:
    """Each tenant path parameter mapped to its kind, refusing an empty set and an unknown kind.

    A set of names maps `org_slug` to `"slug"` and every other name to `"id"`.

    Args:
        org_params: The names, or each name mapped to its kind.

    Returns:
        Each name mapped to `"id"` or `"slug"`.

    Raises:
        IsolationTableError: When no name is given, or a mapping gives a kind other than `"id"` or `"slug"`.
    """
    if not org_params:
        msg = "org_params must name at least one tenant path parameter."
        raise IsolationTableError(msg)
    if not isinstance(org_params, Mapping):
        return {name: "slug" if name == _ORG_SLUG else "id" for name in org_params}
    kinds: dict[str, OrgParamKind] = {}
    for name, kind in org_params.items():
        if not _is_org_param_kind(kind):
            msg = f"org_params maps {name!r} to {kind!r}; each kind must be 'id' or 'slug'."
            raise IsolationTableError(msg)
        kinds[name] = kind
    return kinds


def _org_params(tenant: Tenant, kinds: Mapping[str, OrgParamKind]) -> dict[str, str]:
    """The path parameters that name a tenant's org: its slug for a slug-valued name, else its org id."""
    return {name: tenant.org.slug if kinds[name] == "slug" else tenant.org.org_id for name in sorted(kinds)}


def _strings(value: JsonValue) -> Iterator[str]:
    """Every string in a JSON value, keys excluded."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def _send(
    requester: Requester, method: str, path: str, body: JsonValue, query: Mapping[str, str] | None
) -> ProbeResponse:
    """Send one probe as a requester, with `params` only when the case builds a query."""
    if query is None:
        return requester.request(method, path, json=body)
    return requester.request(method, path, json=body, params=query)


def _probe_resource(
    case: IsolationCase,
    resource: SeededResource,
    *,
    owner: Tenant,
    intruder: Tenant,
    org_params: Mapping[str, OrgParamKind],
    body: JsonValue = None,
) -> tuple[ProbeResult, ...]:
    """Send one case for an already seeded resource as the intruder, then, if asked, as the owner."""
    query = dict(case.query(resource)) if case.query is not None else None
    owner_ids = (*owner.markers, owner.org.org_id, owner.org.slug, *resource.markers)
    params = _template_params(case.path)
    owner_params = {**_org_params(owner, org_params), **resource.path_params}
    variants: dict[str, tuple[PathOrg, dict[str, str]]] = {
        expand_path(case.path, owner_params): ("owner", owner_params)
    }
    names = frozenset(org_params)
    if params & names and params - names:
        intruder_params = {**owner_params, **_org_params(intruder, org_params)}
        variants.setdefault(expand_path(case.path, intruder_params), ("intruder", intruder_params))
    results: list[ProbeResult] = []
    responses = {path: _send(intruder.requester, case.method, path, body, query) for path in variants}
    owner_status: int | None = None
    if case.owner_statuses is not None:
        owner_path = next(iter(variants))
        owner_status = _send(owner.requester, case.method, owner_path, body, query).status_code
    for path, (path_org, sent) in variants.items():
        echoed = {sent[name] for name in params if name in sent} | set(_strings(body)) | set((query or {}).values())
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


def probe(
    case: IsolationCase, *, owner: Tenant, intruder: Tenant, org_params: OrgParams = DEFAULT_ORG_PARAMS
) -> tuple[ProbeResult, ...]:
    """Seed one case in the owner's org, send it as the intruder, then, if asked, as the owner.

    The intruder sends the request twice: once with the owner's org in the path, and once
    with its own org in the path but the owner's resource ids. A path naming only the org, or
    no org at all, is sent once. The owner control runs after both.

    Args:
        case: The case.
        owner: The org whose resource is targeted.
        intruder: The org whose principal sends the request.
        org_params: The path parameters that name the tenant. A set of names fills `org_slug`
            with the org's slug and every other name with its id; a mapping of name to `"id"` or
            `"slug"`, such as `{"workspace_slug": "slug"}`, says which value each name takes.

    Returns:
        One result per distinct path the intruder sent.

    Raises:
        IsolationTableError: When the path names a parameter the seeded resource does not supply,
            `org_params` is empty, or it maps a name to a kind other than `"id"` or `"slug"`.
    """
    kinds = _org_param_kinds(org_params)
    resource = case.seed(owner) if case.seed is not None else SeededResource()
    body = case.body(resource) if case.body is not None else None
    return _probe_resource(case, resource, owner=owner, intruder=intruder, org_params=kinds, body=body)


def run_isolation(
    cases: Iterable[IsolationCase], tenants: Sequence[Tenant], *, org_params: OrgParams = DEFAULT_ORG_PARAMS
) -> tuple[ProbeResult, ...]:
    """Probe every case for every ordered pair of tenants.

    Args:
        cases: The cases to send.
        tenants: Two or more tenants in distinct orgs.
        org_params: The path parameters that name the tenant, as for `probe`.

    Returns:
        The results of `probe` for every case and pair.

    Raises:
        IsolationTableError: When `org_params` is empty or maps a name to an unknown kind, or as
            `probe` and `tenant_pairs` raise.
    """
    kinds = _org_param_kinds(org_params)
    pairs = tenant_pairs(tenants)
    return tuple(
        result
        for case in cases
        for owner, intruder in pairs
        for result in probe(case, owner=owner, intruder=intruder, org_params=kinds)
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


def _body_schema(route: BaseRoute) -> JsonSchema | None:
    """The JSON schema of a FastAPI route's request body, or `None` when it takes none."""
    field_info = getattr(getattr(route, "body_field", None), "field_info", None)
    annotation = getattr(field_info, "annotation", None)
    if annotation is None:
        return None
    from pydantic import TypeAdapter  # noqa: PLC0415

    return TypeAdapter(annotation).json_schema()


def _resolve(schema: JsonSchema, defs: JsonSchema) -> JsonSchema:
    """Follow a local `$ref` into the schema's `$defs`."""
    ref = schema.get("$ref")
    if isinstance(ref, str):
        target = defs.get(ref.rsplit("/", 1)[-1])
        if isinstance(target, Mapping):
            return _resolve(target, defs)
    return schema


def _options(schema: JsonSchema) -> list[JsonSchema]:
    """The non-null alternatives of an `anyOf`, `oneOf` or `allOf`, in order."""
    for key in ("anyOf", "oneOf", "allOf"):
        found = schema.get(key)
        if isinstance(found, list):
            return [option for option in found if isinstance(option, Mapping) and option.get("type") != "null"]
    return []


def _schema_type(schema: JsonSchema) -> str | None:
    """The schema's first non-null `type`."""
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((item for item in kind if item != "null"), None)
    return kind if isinstance(kind, str) else None


def _example_string(schema: JsonSchema) -> str:
    """The shortest plain string a string schema accepts."""
    form = schema.get("format")
    if isinstance(form, str) and form in _FORMAT_EXAMPLES:
        return _FORMAT_EXAMPLES[form]
    min_length = schema.get("minLength")
    length = min_length if isinstance(min_length, int) else 1
    pattern = schema.get("pattern")
    candidates = [(candidate * length)[: max(length, len(candidate))] for candidate in _PATTERN_CANDIDATES]
    if isinstance(pattern, str):
        compiled = re.compile(pattern)
        return next((candidate for candidate in candidates if compiled.search(candidate)), candidates[0])
    return candidates[0]


def _example_number(schema: JsonSchema, *, integer: bool) -> int | float:
    """The smallest number a numeric schema accepts, from zero up."""
    low = schema.get("minimum")
    exclusive = schema.get("exclusiveMinimum")
    value: float = 0
    if isinstance(low, int | float):
        value = max(value, low)
    if isinstance(exclusive, int | float):
        value = max(value, exclusive + 1 if integer else exclusive + 0.5)
    return int(value) if integer else float(value)


def _example(schema: JsonSchema, defs: JsonSchema, ids: Mapping[str, str]) -> JsonValue:
    """A minimal value the schema accepts, with any field named like a seeded id set to that id."""
    schema = _resolve(schema, defs)
    if "const" in schema:
        return _json(schema["const"])
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return _json(enum[0])
    options = _options(schema)
    if options:
        return _example(options[0], defs, ids)
    kind = _schema_type(schema)
    if kind == "object":
        return _example_object(schema, defs, ids)
    if kind == "array":
        items = schema.get("items")
        count = schema.get("minItems")
        item = _example(items, defs, ids) if isinstance(items, Mapping) else None
        return [item for _ in range(count if isinstance(count, int) else 0)]
    if kind == "string":
        return _example_string(schema)
    if kind in {"integer", "number"}:
        return _example_number(schema, integer=kind == "integer")
    if kind == "boolean":
        return False
    return None


def _example_object(schema: JsonSchema, defs: JsonSchema, ids: Mapping[str, str]) -> dict[str, JsonValue]:
    """An object with every required property, and every property named like a seeded id."""
    properties = schema.get("properties")
    required = schema.get("required")
    needed = set(required) if isinstance(required, list) else set()
    body: dict[str, JsonValue] = {}
    if not isinstance(properties, Mapping):
        return body
    for name, prop in properties.items():
        if name in ids:
            body[name] = ids[name]
        elif name in needed and isinstance(prop, Mapping):
            body[name] = _example(prop, defs, ids)
    return body


def _json(value: object) -> JsonValue:
    """A schema literal as a JSON value."""
    if value is None or isinstance(value, bool | int | float | str):
        return value
    return str(value)


def generate_body(schema: JsonSchema, ids: Mapping[str, str]) -> JsonValue:
    """Build a minimal request body from a JSON schema, filling fields named like seeded ids.

    Args:
        schema: The request body's JSON schema, with its `$defs`.
        ids: Values for fields by name, such as the owner's seeded ids.

    Returns:
        A body with every required field set to the smallest value its schema accepts.
    """
    defs = schema.get("$defs")
    return _example(schema, defs if isinstance(defs, Mapping) else {}, ids)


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
            schema = _body_schema(route)
            yield from (_ServedRoute(method, full, exemption, schema) for method in kept)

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


def _seeding(answer: Mapping[str, str] | IsolationSeeding) -> IsolationSeeding:
    """The hook's answer as an `IsolationSeeding`."""
    return answer if isinstance(answer, IsolationSeeding) else IsolationSeeding(params=dict(answer))


def _seeds(tenants: Sequence[Tenant], seed: IsolationSeed) -> dict[str, IsolationSeeding]:
    """Run the seeding hook once per org, refusing an id two orgs share.

    Raises:
        IsolationTableError: When two orgs' seeds give the same value for a parameter.
    """
    seeded: dict[str, IsolationSeeding] = {tenant.org.org_id: _seeding(seed(tenant)) for tenant in tenants}
    owners: dict[tuple[str, str], str] = {}
    for org_id, seeding in seeded.items():
        for name, value in seeding.params.items():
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


def _request_body(
    case: IsolationCase,
    route: _ServedRoute,
    resource: SeededResource,
    owner: Tenant,
    seeding: IsolationSeeding,
    org_params: Mapping[str, OrgParamKind],
) -> JsonValue:
    """The case's body, else the hook's for the route, else one generated from the route's request model."""
    if case.body is not None:
        return case.body(resource)
    key = (route.method, route.path)
    if key in seeding.bodies:
        return seeding.bodies[key]
    if route.body_schema is None or route.method not in _BODY_METHODS:
        return None
    return generate_body(route.body_schema, {**_org_params(owner, org_params), **resource.path_params})


def check_app_isolation(
    app: Starlette,
    tenants: Sequence[Tenant],
    seed: IsolationSeed,
    overrides: Iterable[IsolationCase] = (),
    *,
    org_params: OrgParams = DEFAULT_ORG_PARAMS,
) -> IsolationReport:
    """Probe every route and method an app serves as every org against every other org's resources.

    Routes run reads first, then POST, PUT and PATCH, then DELETE, so a leaky delete cannot
    hide a leak in a read of the same resource.

    Args:
        app: The FastAPI or Starlette app whose routes are walked.
        tenants: Two or more tenants in distinct orgs, whose requesters reach `app`.
        seed: Creates resources in one org and answers its ids, or an `IsolationSeeding` with
            bodies for routes whose generated body would not validate; run once per org.
        overrides: Cases replacing the default probe for their route.
        org_params: The path parameters that name the tenant, such as `{"workspace_id"}`. A set
            of names fills `org_slug` with the org's slug and every other name with its id; a
            mapping of name to `"id"` or `"slug"`, such as `{"workspace_slug": "slug"}`, says which
            value each name takes. A path naming one of them and a resource is also sent with the
            intruder's org and the owner's resource ids.

    Returns:
        The report; pass it to `assert_isolated`.

    Raises:
        IsolationTableError: When an override or a seeded body names a route the app does not serve, a route
            uses a method the harness cannot send, two orgs share a seeded id, fewer than
            two distinct orgs are given, or `org_params` is empty or maps a name to an unknown kind.
    """
    kinds = _org_param_kinds(org_params)
    names = frozenset(kinds)
    pairs = tenant_pairs(tenants)
    served = _served_routes(app)
    by_route = {case.route: case for case in overrides}
    stale = sorted(set(by_route) - {(route.method, route.path) for route in served})
    if stale:
        msg = f"Isolation overrides name routes the app does not serve: {stale}"
        raise IsolationTableError(msg)
    seeded = _seeds(tenants, seed)
    served_keys = {(route.method, route.path) for route in served}
    unserved = sorted({key for seeding in seeded.values() for key in seeding.bodies} - served_keys)
    if unserved:
        msg = f"Seeded bodies name routes the app does not serve: {unserved}"
        raise IsolationTableError(msg)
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
        needed = _template_params(case.path) - names
        missing: set[str] = set()
        for owner, intruder in pairs:
            seeding = seeded[owner.org.org_id]
            resource = _seeded_resource(case, owner, seeding.params)
            gap = needed - set(resource.path_params)
            if gap:
                missing |= gap
                continue
            body = _request_body(case, route, resource, owner, seeding, kinds)
            results.extend(_probe_resource(case, resource, owner=owner, intruder=intruder, org_params=kinds, body=body))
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
        """List every exemption with its reason."""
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
def isolation_org_params() -> OrgParams:
    """The path parameters that name the tenant, as for `check_app_isolation`.

    Override when the product's is not `org_id` or `org_slug`, with a mapping such as
    `{"workspace_slug": "slug"}` when a slug-valued parameter has another name.

    Returns:
        `DEFAULT_ORG_PARAMS`.
    """
    return DEFAULT_ORG_PARAMS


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
    isolation_org_params: OrgParams,
) -> IsolationReport:
    """Run `check_app_isolation` over the app and record its exemptions for the terminal summary."""
    report = check_app_isolation(
        isolation_app, isolation_tenants, isolation_seed, isolation_overrides, org_params=isolation_org_params
    )
    lines = [exemption.describe() for exemption in report.exemptions]
    request.node.user_properties.append((_EXEMPTIONS_PROPERTY, lines))
    return report
