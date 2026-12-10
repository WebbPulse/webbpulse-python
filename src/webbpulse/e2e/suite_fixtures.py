"""The generic suite's session fixtures, registered by the `webbpulse.e2e` plugin.

The `webbpulse.e2e` plugin lists this module in its `pytest_plugins`, so a product's
`e2e/test_shared.py` collects every group by importing only the `Test*` classes and
`pytest_generate_tests` from `webbpulse.e2e.suite`. The names stay importable from
`webbpulse.e2e.suite` for products that still re-export them.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import pytest

from webbpulse.http import ROUTE_KEY_HEADER

from . import runwide
from .access_log import AccessLogLookup
from .client import E2EClient, RequestRecord
from .coverage import RouteCoverage
from .gateway import Operation, Route, probe_method, probe_path, resolve
from .unavailable import ExpectedUnavailable, response_error_code

__all__ = [
    "RouteProbe",
    "expected_unavailable",
    "probe_every_route",
    "route_coverage",
    "route_probes",
    "slashed_routes",
    "uncovered_routes",
]


@dataclass(frozen=True)
class RouteProbe:
    """What one route's up-front probe produced, which the access log case then asks about.

    `served_route_key` is what the app itself reported on the response, which is empty when
    the gateway answered before the function ran. A route every path of which a more
    specific key shadows is never probed, and carries the `skip_reason` its case skips with
    instead of a request id. A probe that raised carries the `error` its case re-raises, so
    a limiter that exhausted the budget fails that route rather than quietly skipping it.

    `error_code` is what the response's error envelope carried, captured here because the
    response itself is not kept and a route declared in `pytest_e2e_expected_unavailable` is
    judged on that code as well as on the status.
    """

    route_key: str
    method: str
    path: str
    request_id: str = ""
    served_route_key: str = ""
    status: int = 0
    error_code: str = ""
    skip_reason: str = ""
    error: Exception | None = None


def probe_every_route(
    routes: Sequence[Route],
    route_keys: Sequence[str],
    client: E2EClient,
) -> dict[str, RouteProbe]:
    """Probe every live route once, returning each route key's probe.

    Probing the whole group before any log is read is what makes the group fast: delivery
    lags roughly half a minute per stream, and one probe per route followed by one wait for
    all of them pays that lag once rather than once per route. A probe that raises is kept
    against its route rather than abandoning the sweep, so one route's exhausted budget
    costs one case and not the whole group.

    Args:
        routes: The live routes to probe.
        route_keys: Every live route key, to detect a route a more specific key shadows.
        client: The anonymous client the probes are sent with.

    Returns:
        Each route key's `RouteProbe`: a skip reason for a shadowed route, the error for a
        probe that raised, and otherwise the response's status, request id, served route key
        and error code.
    """
    probes: dict[str, RouteProbe] = {}
    for route in routes:
        method = probe_method(route)
        path = probe_path(route)
        expected = resolve(path, method, route_keys)
        if expected != route.route_key:
            probes[route.route_key] = RouteProbe(
                route_key=route.route_key,
                method=method,
                path=path,
                skip_reason=f"{path} resolves to {expected or 'no route'}, which shadows {route.route_key}",
            )
            continue
        try:
            response = client.request(method, path)
        except Exception as error:
            probes[route.route_key] = RouteProbe(route_key=route.route_key, method=method, path=path, error=error)
            continue
        probes[route.route_key] = RouteProbe(
            route_key=route.route_key,
            method=method,
            path=path,
            request_id=response.headers.get("apigw-requestid", ""),
            served_route_key=response.headers.get(ROUTE_KEY_HEADER.lower(), ""),
            status=response.status_code,
            error_code=response_error_code(response),
        )
    return probes


@pytest.fixture(scope="session")
def route_probes(
    gateway_routes: Sequence[Route],
    route_keys: Sequence[str],
    anon: E2EClient,
    access_log: AccessLogLookup,
) -> Mapping[str, RouteProbe]:
    """Every live route probed once, up front, before any access log entry is asked for.

    Opens the lookup's delivery window at the first probe, so the later per-route cases scan
    that one window instead of filtering for one request id at a time.
    """
    first_probe_ms = int(time.time() * 1000)
    access_log.open_window(first_probe_ms)
    return probe_every_route(gateway_routes, route_keys, anon)


@pytest.fixture(scope="session")
def uncovered_routes(request: pytest.FixtureRequest, e2e_env: Any) -> Mapping[tuple[str, str], str]:
    """The product's coverage allowlist, or an empty mapping when it declares none.

    Normalised to uppercase methods here so a product may spell them either way.
    """
    declared = request.config.hook.pytest_e2e_uncovered_routes(env=e2e_env)
    return runwide.normalise_allowlist(declared)


@pytest.fixture(scope="session")
def slashed_routes(request: pytest.FixtureRequest, e2e_env: Any) -> Mapping[tuple[str, str], str]:
    """The operations the product declares must keep their trailing slash, with reasons.

    Normalised to uppercase methods the same way as `uncovered_routes`, so a product may
    spell them either way.

    Args:
        request: The fixture request, whose config carries the product's hook.
        e2e_env: The environment under test, passed to the hook.

    Returns:
        A mapping of `(METHOD, path)` to the reason the slash is fixed, empty for none.
    """
    declared = request.config.hook.pytest_e2e_slashed_routes(env=e2e_env)
    return runwide.normalise_allowlist(declared)


@pytest.fixture(scope="session")
def expected_unavailable(request: pytest.FixtureRequest, e2e_env: Any) -> Mapping[tuple[str, str], ExpectedUnavailable]:
    """The routes this stage deliberately answers 503 on, or an empty mapping for none.

    Parsed and normalised here, so a malformed declaration fails every case that consults it
    with the same message rather than being read as no declaration at all.
    """
    try:
        return runwide.expected_unavailable_from_config(request.config, e2e_env)
    except ValueError as error:
        raise pytest.UsageError(str(error)) from error


@pytest.fixture(scope="session")
def route_coverage(
    openapi_operations: Sequence[Operation],
    suite_requests: Sequence[RequestRecord],
    uncovered_routes: Mapping[tuple[str, str], str],
) -> RouteCoverage:
    """This run's coverage of the deployed operations, measured once for the group.

    The served routes come from the deployed OpenAPI document rather than from the gateway's
    route table, because the table is prefix routes with `{proxy+}` catch-alls and says
    nothing about which operations sit behind them.
    """
    served = [(operation.method, operation.path) for operation in openapi_operations]
    return runwide.coverage_for(served, suite_requests, uncovered_routes)
