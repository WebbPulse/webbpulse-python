"""The identity dependency factories are precisely typed, so a consumer can wrap them (PLAT-525).

Each wrapper below is annotated with `ClaimsDependency` instead of `Any`, the way a product's
own `scopes`, `sudo` and step-up helpers are, and mypy checks this file under the package's
strict settings. The runtime assertions prove the typed wrappers still guard a route.
"""

from __future__ import annotations

from typing import assert_type

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

import webbpulse.identity
from webbpulse.identity import ClaimsDependency, ClaimsSource, require_recent_auth, require_scopes
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.identity.device_grant_storage import InMemoryDeviceGrantStore
from webbpulse.identity.device_liveness import DeviceGrantLiveness
from webbpulse.identity.scopes import claims_or_api_key, require_tenant
from webbpulse.identity.share_tokens import claims_or_credential

NOW = 1_800_000_000
MAX_AGE = 300


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from test headers, standing in for a verified authorizer context.

    Args:
        request: The incoming request.

    Returns:
        The claims the headers describe.
    """
    return AuthorizerClaims(
        {
            "sub": "user-1",
            "scope": request.headers.get("x-scope", ""),
            "auth_time": request.headers.get("x-auth-time", str(NOW)),
            "tenant_id": "tenant-1",
        }
    )


async def async_header_claims(request: Request) -> AuthorizerClaims:
    """The `async def` form of `header_claims`.

    Args:
        request: The incoming request.

    Returns:
        The claims the headers describe.
    """
    return header_claims(request)


def scopes(*required: str) -> ClaimsDependency:
    """A consumer's scope guard over the test claims.

    Args:
        required: The scopes the caller must hold.

    Returns:
        The guarding dependency.
    """
    return require_scopes(*required, claims_dependency=header_claims)


def sudo(*required: str) -> ClaimsDependency:
    """A consumer's step-up guard composed over its scope guard.

    Args:
        required: The scopes the caller must hold.

    Returns:
        The guarding dependency.
    """
    return require_recent_auth(MAX_AGE, claims_dependency=scopes(*required), clock=lambda: NOW)


def client_for(guard: ClaimsDependency) -> TestClient:
    """A one-route app whose route takes its claims through `guard`.

    Args:
        guard: The dependency guarding the route.

    Returns:
        A test client over the app.
    """
    app = FastAPI()

    @app.get("/guarded")
    def guarded(claims: AuthorizerClaims = Depends(guard)) -> dict[str, str]:
        """Echo the subject the guard let through.

        Args:
            claims: The claims the guard checked.

        Returns:
            The subject.
        """
        return {"sub": str(claims["sub"])}

    return TestClient(app, raise_server_exceptions=False)


def test_the_aliases_are_exported_from_the_identity_package() -> None:
    """Both aliases resolve from `webbpulse.identity` and are listed in its `__all__`."""
    assert webbpulse.identity.ClaimsDependency is ClaimsDependency
    assert webbpulse.identity.ClaimsSource is ClaimsSource
    assert {"ClaimsDependency", "ClaimsSource"} <= set(webbpulse.identity.__all__)


def test_every_factory_returns_a_claims_dependency() -> None:
    """The factories answer `ClaimsDependency`, not `Any`, to the type checker."""
    store = InMemoryDeviceGrantStore()
    assert_type(claims_or_api_key(), ClaimsDependency)
    assert_type(claims_or_api_key(device_grants=store), ClaimsDependency)
    assert_type(claims_or_api_key(device_grants=DeviceGrantLiveness(store)), ClaimsDependency)
    assert_type(require_scopes("issues:read"), ClaimsDependency)
    assert_type(require_tenant(claims_dependency=header_claims), ClaimsDependency)
    assert_type(require_recent_auth(MAX_AGE), ClaimsDependency)
    assert_type(claims_or_credential(claims_dependency=async_header_claims), ClaimsDependency)


@pytest.mark.parametrize("source", [header_claims, async_header_claims])
def test_a_def_or_async_def_claims_source_is_accepted(source: ClaimsSource) -> None:
    """Both a `def` and an `async def` claims dependency feed a typed guard.

    Args:
        source: The claims dependency under test.
    """
    guard = require_scopes("issues:read", claims_dependency=source)

    response = client_for(guard).get("/guarded", headers={"x-scope": "issues:read"})

    assert response.status_code == 200
    assert response.json() == {"sub": "user-1"}


def test_a_typed_scope_wrapper_still_refuses_a_missing_scope() -> None:
    """The consumer's typed `scopes` wrapper refuses a caller without the scope."""
    response = client_for(scopes("issues:write")).get("/guarded", headers={"x-scope": "issues:read"})

    assert response.status_code == 403


def test_a_typed_step_up_wrapper_composes_over_the_scope_guard() -> None:
    """The consumer's `sudo` passes a fresh login with the scope and refuses a stale one."""
    client = client_for(sudo("admin"))

    fresh = client.get("/guarded", headers={"x-scope": "admin", "x-auth-time": str(NOW)})
    stale = client.get("/guarded", headers={"x-scope": "admin", "x-auth-time": str(NOW - MAX_AGE - 1)})
    unscoped = client.get("/guarded", headers={"x-auth-time": str(NOW)})

    assert fresh.status_code == 200
    assert stale.status_code == 401
    assert unscoped.status_code == 403
