"""Live API Gateway routes and the precedence matcher that predicts which one wins.

The matcher is `CarModPicker/scripts/expected_route_key.py` ported whole. That script
replaced a string rule that went stale on every explicit-route promotion, so the
expectation is resolved the way the gateway resolves it: a literal segment beats a
`{var}` segment, a `{var}` segment beats a greedy `{proxy+}`, and a method-specific key
beats `ANY`. Routes are read live from `apigatewayv2 get-routes` rather than parsed out of
Terraform, so the expectation describes the deployed stage and not a plan.
"""

from __future__ import annotations

import io
import json
import time
import zipfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from webbpulse.e2e.throttling import call_through_throttling
from webbpulse.pagination import PageResult, PageSource, iter_all

__all__ = [
    "ABSENT_ID",
    "GATE_AUTHORIZER_SUFFIX",
    "GATE_IDENTITY_CONFIG_FILE",
    "GREEDY",
    "IDENTITY_PREFIX",
    "IDENTITY_ROUTE_KEYS_VARIABLE",
    "LITERAL",
    "VARIABLE",
    "Authorizer",
    "IdentityRouteKeys",
    "Operation",
    "Route",
    "concrete_path",
    "fetch_authorizers",
    "fetch_gate_identity_route_keys",
    "fetch_routes",
    "gate_authorizer_ids",
    "gate_identity_route_keys",
    "identity_authorization_is_observable",
    "identity_route_keys_from_package",
    "matching_route",
    "native_identity_mode",
    "operations_from_openapi",
    "parse_identity_route_keys",
    "probe_method",
    "probe_path",
    "resolve",
    "route_key_is_expressible",
    "route_requires_identity",
    "routes_from_openapi",
]

LITERAL = 2
VARIABLE = 1
GREEDY = 0

LOCAL_TARGET = "local/in-process"

LOCAL_AUTHORIZER_ID = "local-identity"

GATE_AUTHORIZER_SUFFIX = "-access-gate-origin-verify"

GATE_IDENTITY_CONFIG_FILE = "identity_jwt_config.json"

IDENTITY_ROUTE_KEYS_VARIABLE = "E2E_IDENTITY_ROUTE_KEYS"

_INVOKE_URI_FUNCTIONS = "/functions/"

_INVOKE_URI_SUFFIX = "/invocations"

IDENTITY_PREFIX = "/api/auth"

ABSENT_ID = "e2e-obviously-absent-id"

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


@dataclass(frozen=True)
class Route:
    """One live route on the HTTP API.

    `target` is the integration target string API Gateway reports, of the form
    `integrations/<id>`, and `authorizer_id` is empty when the route carries no authorizer.
    """

    route_key: str
    target: str
    authorizer_id: str
    authorization_type: str

    @property
    def method(self) -> str:
        """The route key's method, which is `ANY` for a catch-all key."""
        return self.route_key.partition(" ")[0]

    @property
    def path(self) -> str:
        """The route key's path half."""
        return self.route_key.partition(" ")[2]

    @property
    def has_authorizer(self) -> bool:
        """Whether the gateway will run any authorizer before this route's integration.

        Structural only, and on a gated staging API that is every route, gate included. Use
        `route_requires_identity` to ask the question the coverage assertion means.
        """
        return bool(self.authorizer_id) or self.authorization_type in ("JWT", "CUSTOM", "AWS_IAM")

    @property
    def is_coarse(self) -> bool:
        """Whether this route key covers many operations rather than naming one.

        An `ANY` method or a greedy `{proxy+}` tail both mean the gateway forwards a whole
        family of paths to one integration, so the route carries no per operation opinion
        about authentication and its authorizer slot cannot be compared to one operation's
        `requires_auth`.
        """
        return self.method == "ANY" or self.path.endswith("{proxy+}")


@dataclass(frozen=True)
class Authorizer:
    """One authorizer declared on the HTTP API.

    `kind` is the API Gateway type, `REQUEST` for a Lambda authorizer and `JWT` for a
    native one. `authorizer_uri` is the Lambda invoke URI a REQUEST authorizer calls, and
    is empty for a JWT authorizer.
    """

    authorizer_id: str
    name: str
    kind: str
    authorizer_uri: str = ""

    @property
    def function_arn(self) -> str:
        """The ARN of the Lambda function this authorizer invokes, or "" when it invokes none.

        API Gateway reports a Lambda authorizer as an invoke URI of the form
        `arn:aws:apigateway:<region>:lambda:path/2015-03-31/functions/<function arn>/invocations`,
        so the function ARN is the part between `/functions/` and `/invocations`.
        """
        _, found, tail = self.authorizer_uri.partition(_INVOKE_URI_FUNCTIONS)
        if not found or not tail.endswith(_INVOKE_URI_SUFFIX):
            return ""
        return tail.removesuffix(_INVOKE_URI_SUFFIX)

    @property
    def is_gate(self) -> bool:
        """Whether this is the staging access gate's origin-verify authorizer.

        The gate is a REQUEST authorizer that `modules/staging-access-gate` always names
        `<prefix>-access-gate-origin-verify`, so type and name together identify it without
        a new environment variable. Type alone would not: a product is free to protect a
        route with a Lambda authorizer of its own.
        """
        return self.kind.upper() == "REQUEST" and self.name.endswith(GATE_AUTHORIZER_SUFFIX)


def _token_pages(call: Callable[..., Mapping[str, Any]], **kwargs: Any) -> PageSource[Mapping[str, Any], str]:
    """An `apigatewayv2` list call as a page source, its cursor the response's `NextToken`.

    Each page is retried while API Gateway throttles it, because a Terraform plan on the
    same account spends the same quota.

    Args:
        call: The client method, such as `get_routes`.
        **kwargs: Its arguments, sent with every page.

    Returns:
        A source that reads the page after a `NextToken`, or the first page from `None`.
    """

    def read_page(token: str | None) -> PageResult[Mapping[str, Any], str]:
        """One page after `token`.

        Args:
            token: The `NextToken` to resume from, or `None` for the first page.

        Returns:
            The page's items and its `NextToken`, `None` at the end.
        """
        page_kwargs = {**kwargs, "NextToken": token} if token else kwargs
        response = call_through_throttling(lambda: call(**page_kwargs), sleeper=time.sleep)
        next_token = response.get("NextToken")
        return PageResult(items=list(response.get("Items", [])), next_cursor=str(next_token) if next_token else None)

    return read_page


def fetch_authorizers(client: Any, api_id: str) -> tuple[Authorizer, ...]:
    """Every authorizer declared on the API, read through `apigatewayv2 get-authorizers`.

    Paginated by hand for the same reason `fetch_routes` is: botocore ships no paginator
    for the operation, and a partial list would misclassify the authorizers it did not see.
    """
    source = _token_pages(client.get_authorizers, ApiId=api_id, MaxResults="100")
    authorizers = [
        Authorizer(
            authorizer_id=str(item.get("AuthorizerId", "")),
            name=str(item.get("Name", "")),
            kind=str(item.get("AuthorizerType", "")),
            authorizer_uri=str(item.get("AuthorizerUri", "")),
        )
        for item in iter_all(source, reason="completeness-check")
    ]
    return tuple(sorted(authorizers, key=lambda authorizer: authorizer.name))


def gate_authorizer_ids(authorizers: Iterable[Authorizer]) -> frozenset[str]:
    """The ids of the access gate authorizers among a set, which is none in production."""
    return frozenset(authorizer.authorizer_id for authorizer in authorizers if authorizer.is_gate)


def route_requires_identity(
    route: Route,
    gate_ids: frozenset[str],
    identity_route_keys: frozenset[str] = frozenset(),
) -> bool:
    """Whether a route is behind an authorizer that checks caller identity.

    The staging access gate admits any request carrying the `x-origin-verify` header or the
    signed gate cookies, with no notion of who is calling, and the http-api module attaches
    it to every route it creates including deliberately public ones. Counting it as identity
    authorization makes every public operation look protected, so a gate-only route counts
    only when its key is one of the gate's enforced identity route keys: on those routes the
    gate's Lambda verifies the identity token itself, exactly as a production JWT authorizer
    would.

    Args:
        route: The live route under test.
        gate_ids: The ids of the access gate authorizers on the API.
        identity_route_keys: The route keys on which the gate enforces an identity token,
            empty when they are unknown or the API has no gate.

    Returns:
        True when a request to the route must carry a valid identity token.
    """
    if not route.has_authorizer:
        return False
    if route.authorizer_id not in gate_ids:
        return True
    return route.route_key in identity_route_keys


def identity_authorization_is_observable(
    routes: Iterable[Route],
    gate_ids: frozenset[str],
    identity_route_keys: frozenset[str] = frozenset(),
) -> bool:
    """Whether the deployed configuration can say which operations require an identity token.

    On a staging API with `identity_jwt` null the gate's Lambda authorizer holds each route's
    only authorizer slot and verifies the identity token itself, so the route table alone
    cannot say which operations require a token. The gate's own enforced route keys can, so
    knowing them makes identity observable; without them, a live route carrying a non-gate
    authorizer is the only evidence. The caller skips rather than failing when neither holds.

    Args:
        routes: Every live route on the API.
        gate_ids: The ids of the access gate authorizers on the API.
        identity_route_keys: The route keys on which the gate enforces an identity token,
            empty when they are unknown or the API has no gate.

    Returns:
        True when per-route identity can be compared with each operation's declaration.
    """
    if identity_route_keys:
        return True
    return any(route_requires_identity(route, gate_ids) for route in routes)


@dataclass(frozen=True)
class IdentityRouteKeys:
    """The route keys on which the staging access gate enforces an identity token.

    `keys` is None when no source could supply them, and then `detail` says why. When they
    were found, `detail` names the source, so a failure message can say where the truth it
    compared against came from.
    """

    keys: frozenset[str] | None
    detail: str


def parse_identity_route_keys(raw: str) -> frozenset[str]:
    """The route keys an `E2E_IDENTITY_ROUTE_KEYS` value names.

    Two formats are accepted, so a workflow can pass a Terraform output either way: a JSON
    array of strings, such as `["GET /v1/me", "POST /v1/alerts"]`, which is what
    `jsonencode(module.api.identity_jwt_route_keys)` produces, or the same keys separated by
    commas or newlines, such as `GET /v1/me,POST /v1/alerts`. Each key is an API Gateway
    route key, `METHOD /path`, exactly as the gate's `identity_jwt_route_keys` lists it.
    A blank value names no keys.

    Args:
        raw: The variable's value.

    Returns:
        The named route keys, empty for a blank value.

    Raises:
        ValueError: The value is not a JSON array of strings when it starts with `[`, or a
            key is not a legal HTTP API route key.
    """
    text = raw.strip()
    if not text:
        return frozenset()
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as error:
            msg = f"{IDENTITY_ROUTE_KEYS_VARIABLE} starts with '[' but is not valid JSON: {error}"
            raise ValueError(msg) from error
        if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
            msg = f"{IDENTITY_ROUTE_KEYS_VARIABLE} must be a JSON array of route key strings"
            raise ValueError(msg)
        candidates: list[str] = [str(item) for item in parsed]
    else:
        candidates = text.replace("\n", ",").split(",")
    keys = frozenset(" ".join(candidate.split()) for candidate in candidates if candidate.strip())
    malformed = sorted(key for key in keys if not route_key_is_expressible(key))
    if malformed:
        msg = (
            f"{IDENTITY_ROUTE_KEYS_VARIABLE} names {', '.join(repr(key) for key in malformed)}, which "
            "is not a route key of the form 'METHOD /path'"
        )
        raise ValueError(msg)
    return keys


def identity_route_keys_from_package(archive: bytes) -> frozenset[str]:
    """The enforced route keys inside a gate authorizer's deployment package.

    `modules/staging-access-gate` bakes the keys into the authorizer zip as
    `identity_jwt_config.json`, whose `route_keys` array is the exact set the Lambda checks
    an identity token on, so reading it reads what is deployed rather than what a plan says.

    Args:
        archive: The deployment package's zip bytes.

    Returns:
        The enforced route keys, empty when the gate enforces identity on no route.

    Raises:
        ValueError: The archive is not a zip, carries no `identity_jwt_config.json`, or its
            `route_keys` is not an array of strings.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            payload = package.read(GATE_IDENTITY_CONFIG_FILE)
    except zipfile.BadZipFile as error:
        msg = f"the gate authorizer's deployment package is not a zip: {error}"
        raise ValueError(msg) from error
    except KeyError as error:
        msg = (
            f"the gate authorizer's deployment package carries no {GATE_IDENTITY_CONFIG_FILE}, so it "
            "predates per-route identity enforcement"
        )
        raise ValueError(msg) from error
    try:
        config = json.loads(payload)
    except json.JSONDecodeError as error:
        msg = f"{GATE_IDENTITY_CONFIG_FILE} is not valid JSON: {error}"
        raise ValueError(msg) from error
    route_keys = config.get("route_keys", []) if isinstance(config, dict) else None
    if not isinstance(route_keys, list) or not all(isinstance(key, str) for key in route_keys):
        msg = f"{GATE_IDENTITY_CONFIG_FILE} has no route_keys array of strings"
        raise ValueError(msg)
    return frozenset(str(key).strip() for key in route_keys if str(key).strip())


def fetch_gate_identity_route_keys(
    lambda_client: Any, function_arn: str, download: Callable[[str], bytes]
) -> frozenset[str]:
    """The enforced route keys of one gate authorizer function, read through `lambda get-function`.

    `GetFunctionConfiguration` is not enough: the keys are in the deployment package, not in
    the environment, so this needs `lambda:GetFunction` on the authorizer and fetches the
    package from the presigned `Code.Location` URL the call returns.

    Args:
        lambda_client: A boto3 `lambda` client.
        function_arn: The gate authorizer function's ARN.
        download: Fetches a URL's bytes, raising on any failure.

    Returns:
        The route keys the deployed authorizer enforces an identity token on.

    Raises:
        ValueError: The call returned no package location, or the package is unreadable.
    """
    response = lambda_client.get_function(FunctionName=function_arn)
    code = response.get("Code", {})
    location = code.get("Location", "") if isinstance(code, dict) else ""
    if not location:
        msg = f"lambda get-function returned no Code.Location for {function_arn}"
        raise ValueError(msg)
    return identity_route_keys_from_package(download(str(location)))


def gate_identity_route_keys(
    environ: Mapping[str, str],
    authorizers: Iterable[Authorizer],
    lambda_client: Callable[[], Any],
    download: Callable[[str], bytes],
) -> IdentityRouteKeys:
    """The gate's enforced identity route keys, from the first source that has them.

    `E2E_IDENTITY_ROUTE_KEYS` wins when it is set and names at least one key, so a workflow
    can pin the set it expects; its format is described on `parse_identity_route_keys`.
    Otherwise each gate authorizer's deployment package is read through the e2e role, which
    needs `lambda:GetFunction` on the authorizer function. An API with no gate, a gate whose
    package enforces no route, and a read that fails all yield no keys, with the reason in
    `detail`.

    Args:
        environ: The process environment, or a stand-in for it.
        authorizers: Every authorizer declared on the API.
        lambda_client: Builds a boto3 `lambda` client, called only if the package is read.
        download: Fetches a URL's bytes, raising on any failure.

    Returns:
        The keys and where they came from, or no keys and why not.

    Raises:
        ValueError: `E2E_IDENTITY_ROUTE_KEYS` is set but malformed.
    """
    from_variable = parse_identity_route_keys(environ.get(IDENTITY_ROUTE_KEYS_VARIABLE, ""))
    if from_variable:
        return IdentityRouteKeys(from_variable, IDENTITY_ROUTE_KEYS_VARIABLE)
    gates = [authorizer for authorizer in authorizers if authorizer.is_gate]
    if not gates:
        return IdentityRouteKeys(None, f"{IDENTITY_ROUTE_KEYS_VARIABLE} is unset and the API has no access gate")
    from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    from httpx import HTTPError  # noqa: PLC0415

    keys: set[str] = set()
    sources: list[str] = []
    client: Any = None
    for gate in gates:
        arn = gate.function_arn
        if not arn:
            return IdentityRouteKeys(
                None,
                f"{IDENTITY_ROUTE_KEYS_VARIABLE} is unset and the gate authorizer {gate.name!r} reports no "
                f"Lambda invoke URI ({gate.authorizer_uri!r}) to read its enforced route keys from",
            )
        if client is None:
            client = lambda_client()
        try:
            keys.update(fetch_gate_identity_route_keys(client, arn, download))
        except (BotoCoreError, ClientError, HTTPError, ValueError) as error:
            return IdentityRouteKeys(
                None,
                f"{IDENTITY_ROUTE_KEYS_VARIABLE} is unset and the gate authorizer's route keys could not "
                f"be read from {arn}: {error}. The e2e role needs lambda:GetFunction on it, or the "
                f"workflow can pass {IDENTITY_ROUTE_KEYS_VARIABLE}",
            )
        sources.append(arn)
    if not keys:
        return IdentityRouteKeys(
            None,
            f"{IDENTITY_ROUTE_KEYS_VARIABLE} is unset and the gate authorizer at {', '.join(sources)} "
            "enforces an identity token on no route",
        )
    return IdentityRouteKeys(frozenset(keys), f"{GATE_IDENTITY_CONFIG_FILE} in {', '.join(sources)}")


def download_package(url: str) -> bytes:
    """Fetch a presigned deployment package URL, raising on any non-2xx answer.

    Args:
        url: The presigned `Code.Location` URL `lambda get-function` returned.

    Returns:
        The response body.

    Raises:
        httpx.HTTPError: The request failed or answered an error status.
    """
    import httpx  # noqa: PLC0415

    response = httpx.get(url, timeout=30.0)
    response.raise_for_status()
    return response.content


def native_identity_mode(
    routes: Iterable[Route],
    gate_ids: frozenset[str] | None = None,
    identity_route_keys: frozenset[str] = frozenset(),
) -> bool:
    """Whether the API is deployed in native JWT mode, read from the route table itself.

    In native mode the products publish coarse `ANY /api/<prefix>` and `{proxy+}` routes and
    verify the token in process with the JwksVerifier, so those routes carry no gateway
    authorizer at all. In gate mode every operation gets its own route and its own
    authorizer. The presence of a coarse route carrying no identity authorizer is therefore
    the mode, and reading it here avoids a new environment variable the reusable workflow
    would have to learn.

    Staging attaches the access gate to those same coarse routes, so with no gate ids every
    staging route reads as authorized and the API reads as gate mode. Given the gate ids and
    the gate's enforced identity route keys, a coarse route the gate enforces no identity on
    counts as unauthorized, which reads staging the way production reads.

    Args:
        routes: Every live route on the API.
        gate_ids: The ids of the access gate authorizers, or None to count any authorizer.
        identity_route_keys: The route keys on which the gate enforces an identity token.

    Returns:
        True when the API serves coarse routes that verify identity in process.
    """
    if gate_ids is None:
        return any(route.is_coarse and not route.has_authorizer for route in routes)
    return any(
        route.is_coarse and not route_requires_identity(route, gate_ids, identity_route_keys) for route in routes
    )


@dataclass(frozen=True)
class Operation:
    """One OpenAPI operation, reduced to what the route assertions need."""

    method: str
    path: str
    operation_id: str
    requires_auth: bool
    expected_statuses: tuple[int, ...]

    @property
    def path_parameters(self) -> tuple[str, ...]:
        """Every `{name}` placeholder in the path, in order."""
        return tuple(
            segment[1:-1]
            for segment in self.path.strip("/").split("/")
            if segment.startswith("{") and segment.endswith("}")
        )

    @property
    def is_bare_mutation(self) -> bool:
        """Whether calling this operation as a real user would change that user's state.

        A non-GET operation with no path parameter has nothing to point at an absent id, so
        an authenticated probe of it executes for real: `POST /api/auth/logout` signs the
        durable user out mid-run. Such operations are probed anonymously only.
        """
        return self.method not in ("GET", "HEAD", "OPTIONS") and not self.path_parameters

    @property
    def label(self) -> str:
        """A stable id for pytest parametrisation, so junit output reads well."""
        return f"{self.method} {self.path}"


def _segments(path: str) -> list[str]:
    """One path split into segments, preserving a trailing slash as a final empty segment.

    `"/"` alone is the root and yields no segments; `"/a/"` yields `["a", ""]`, so a key
    for `/a` cannot match it.
    """
    trimmed = path.removeprefix("/")
    if not trimmed:
        return []
    return trimmed.split("/")


def _segment_score(segment: str) -> int:
    """The precedence class of one route key segment."""
    if not segment:
        return LITERAL
    if segment == "{proxy+}":
        return GREEDY
    if segment.startswith("{") and segment.endswith("}"):
        return VARIABLE
    return LITERAL


def _match_score(key_path: str, path: str) -> tuple[int, tuple[int, ...]] | None:
    """Precedence score for a key against a path, or None when it cannot match.

    Higher sorts better. The score is the per-segment kind from left to right, so a literal
    beats a `{var}` at the first segment they differ on, which is the order API Gateway
    resolves in.

    Only the leading slash is stripped, never the trailing one. Stripping both would make
    `/api/build-lists/` and `/api/build-lists` the same string, and the whole reason this
    matcher exists is that the gateway treats them as different: it neither normalises an
    inbound trailing slash nor accepts a key carrying one, so a slashed path falls through
    to a catch-all with no authorizer claims. A trailing slash therefore yields a final
    empty segment, which no literal and no `{var}` segment matches.
    """
    key_segments = _segments(key_path)
    path_segments = _segments(path)

    score: list[int] = []
    for index, key_segment in enumerate(key_segments):
        if key_segment == "{proxy+}":
            if index >= len(path_segments):
                return None
            score.append(GREEDY)
            return (len(score), tuple(score))
        if index >= len(path_segments):
            return None
        kind = _segment_score(key_segment)
        if kind == LITERAL and key_segment != path_segments[index]:
            return None
        score.append(kind)

    if len(key_segments) != len(path_segments):
        return None
    return (len(score), tuple(score))


def concrete_path(template: str) -> str:
    """A path template with every variable filled with the absent-id marker.

    Variables are filled with a marker rather than a plausible id so the request is a
    lookup that misses, which every handler answers without writing anything. A trailing
    slash survives, so a declared slashed operation is called the way its clients call it
    and its request is credited to its own slashed path by coverage.
    """
    segments = []
    for segment in template.strip("/").split("/"):
        if segment == "{proxy+}" or (segment.startswith("{") and segment.endswith("}")):
            segments.append(ABSENT_ID)
        else:
            segments.append(segment)
    joined = "/" + "/".join(segment for segment in segments if segment)
    if joined != "/" and template.endswith("/"):
        joined += "/"
    return joined


def probe_path(route: Route) -> str:
    """A concrete path that resolves to this route and to no more specific one."""
    return concrete_path(route.path)


def probe_method(route: Route) -> str:
    """The method to probe a route with, using GET for an `ANY` key."""
    return "GET" if route.method == "ANY" else route.method


def resolve(path: str, method: str, route_keys: Iterable[str]) -> str:
    """The route key the gateway resolves `method path` to, or "" for none.

    A path ending in a slash resolves to nothing under any key that does not itself end in
    a slash, which is the trailing-slash trap: the gateway neither normalises an inbound
    slash nor accepts a key carrying one, so the request falls through to a `{proxy+}`
    catch-all with no authorizer claims, or to the gateway's own 404.
    """
    best_key = ""
    best_score: tuple[tuple[int, tuple[int, ...]], bool] | None = None

    for key in route_keys:
        key_method, _, key_path = key.partition(" ")
        if key_method != "ANY" and key_method != method:
            continue

        score = _match_score(key_path, path)
        if score is None:
            continue

        ranked = (score, key_method != "ANY")
        if best_score is None or ranked > best_score:
            best_score = ranked
            best_key = key

    return best_key


def route_key_is_expressible(route_key: str) -> bool:
    """Whether a route key is legal for an HTTP API.

    A path part is a whole variable or a whole literal, never a variable embedded in a
    literal, so `GET /sitemap-{name}.xml` is refused at apply time after a green plan. A
    key whose path ends in a slash is equally unusable, since the gateway will never match
    an inbound request to it.
    """
    method, _, path = route_key.partition(" ")
    if not path.startswith("/"):
        return False
    if method != "ANY" and method not in _METHODS and method != "$default":
        return False
    if path != "/" and path.endswith("/"):
        return False
    for segment in path.strip("/").split("/"):
        if not segment:
            continue
        if "{" not in segment and "}" not in segment:
            continue
        if not (segment.startswith("{") and segment.endswith("}")):
            return False
        inner = segment[1:-1].removesuffix("+")
        if not inner or "{" in inner or "}" in inner:
            return False
    return True


def fetch_routes(client: Any, api_id: str) -> tuple[Route, ...]:
    """Every live route on the API, read through `apigatewayv2 get-routes`.

    Paginated by hand rather than through a paginator, because botocore ships no paginator
    for this operation and a partial route list would silently weaken every assertion
    derived from it.
    """
    source = _token_pages(client.get_routes, ApiId=api_id, MaxResults="100")
    routes = [
        Route(
            route_key=str(item.get("RouteKey", "")),
            target=str(item.get("Target", "")),
            authorizer_id=str(item.get("AuthorizerId", "")),
            authorization_type=str(item.get("AuthorizationType", "NONE")),
        )
        for item in iter_all(source, reason="completeness-check")
    ]
    return tuple(sorted(routes, key=lambda route: route.route_key))


def _operation_requires_auth(operation: Mapping[str, Any], document: Mapping[str, Any]) -> bool:
    """Whether an operation declares a security requirement, falling back to the document's."""
    security = operation.get("security")
    if security is None:
        security = document.get("security", [])
    if not isinstance(security, list):
        return False
    return any(isinstance(entry, dict) and entry for entry in security)


def _expected_statuses(operation: Mapping[str, Any]) -> tuple[int, ...]:
    """The numeric status codes the operation's `responses` table declares."""
    responses = operation.get("responses", {})
    if not isinstance(responses, dict):
        return ()
    statuses: list[int] = []
    for code in responses:
        try:
            statuses.append(int(code))
        except (TypeError, ValueError):
            continue
    return tuple(sorted(statuses))


def operations_from_openapi(document: Mapping[str, Any]) -> tuple[Operation, ...]:
    """Every operation in an OpenAPI document, as `Operation` records.

    The document comes from the product's own app factory, so it describes exactly the
    commit that was deployed. `servers` is not consulted: the API base URL is configuration,
    and a document that carries a server prefix its gateway does not would make every
    coverage assertion agree with itself and with nothing else.
    """
    operations: list[Operation] = []
    paths = document.get("paths", {})
    if not isinstance(paths, dict):
        return ()
    for path, item in sorted(paths.items()):
        if not isinstance(item, dict):
            continue
        for method, operation in sorted(item.items()):
            upper = method.upper()
            if upper not in _METHODS or not isinstance(operation, dict):
                continue
            operations.append(
                Operation(
                    method=upper,
                    path=str(path),
                    operation_id=str(operation.get("operationId", f"{upper} {path}")),
                    requires_auth=_operation_requires_auth(operation, document),
                    expected_statuses=_expected_statuses(operation),
                )
            )
    return tuple(operations)


def routes_from_openapi(document: Mapping[str, Any]) -> tuple[Route, ...]:
    """Synthesize a route table from an OpenAPI document, for a stack with no gateway.

    A local stack serves one composed app on one origin and has no API Gateway, so there is
    no route table to read and nothing to read it with. One route per declared operation
    reproduces the shape the rest of the suite takes, keyed on `"<METHOD> <path>"`, with a
    placeholder integration target because every operation is served in process, and with
    an authorizer id set exactly when the operation declares a security requirement.

    Coverage against this table is self consistent by construction: it compares the
    document to a table derived from the same document. That is deliberate and is why the
    route cut group stays post deploy, where the table is the deployed one.
    """
    return tuple(
        sorted(
            (
                Route(
                    route_key=f"{operation.method} {operation.path}",
                    target=LOCAL_TARGET,
                    authorizer_id=LOCAL_AUTHORIZER_ID if operation.requires_auth else "",
                    authorization_type="CUSTOM" if operation.requires_auth else "NONE",
                )
                for operation in operations_from_openapi(document)
            ),
            key=lambda route: route.route_key,
        )
    )


def matching_route(operation: Operation, routes: Sequence[Route]) -> Route | None:
    """The live route an operation's path would resolve to, under gateway precedence.

    The operation's `{name}` placeholders are filled with a literal sample so a `{var}`
    route key matches them the way a real request would. A path that ends in a slash is
    passed through unchanged, so it resolves to nothing and the caller reports the failure
    rather than this quietly normalising it away.
    """
    sample = _sample_path(operation.path)
    by_key = {route.route_key: route for route in routes}
    key = resolve(sample, operation.method, by_key)
    return by_key.get(key)


def _sample_path(path: str) -> str:
    """A concrete path for an operation template, with placeholders filled in.

    Trailing slashes survive, because a slashed path is exactly the case that must fail.
    """
    segments = path.strip("/").split("/")
    filled = ["e2e-sample" if segment.startswith("{") and segment.endswith("}") else segment for segment in segments]
    joined = "/" + "/".join(segment for segment in filled if segment)
    if path.endswith("/") and path != "/":
        joined += "/"
    return joined
