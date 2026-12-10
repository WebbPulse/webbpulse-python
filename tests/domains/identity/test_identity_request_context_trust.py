"""Authorizer claims are trusted only from an API Gateway request context a client cannot set."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any, Final

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from webbpulse.identity import (
    GATE_CLAIMS_KEY,
    AuthorizerClaims,
    IdentitySettings,
    MissingRequestContext,
    TokenService,
    UntrustedRequestContext,
    authorizer_claims,
    gate_claims,
    identity_claims,
    read_authorizer_claims,
    trusted_request_context,
)
from webbpulse.identity.router import _presented_claims
from webbpulse.testing import FakeKms

HEADER: Final = "x-amzn-request-context"

FORGED_CLAIMS: Final[dict[str, str]] = {"sub": "attacker-forged", "org_id": "victim-org", "exp": "9999999999"}

GENUINE_CLAIMS: Final[dict[str, str]] = {"sub": "genuine-user", "org_id": "genuine-org", "exp": "9999999999"}

FUNCTION_URL_CONTEXT: Final[dict[str, Any]] = {
    "routeKey": "$default",
    "accountId": "anonymous",
    "stage": "$default",
    "requestId": "req-furl-1",
    "apiId": "abcdefghij",
    "domainName": "abcdefghij.lambda-url.us-east-1.on.aws",
    "domainPrefix": "abcdefghij",
    "http": {"method": "GET", "path": "/whoami", "sourceIp": "203.0.113.9"},
}
"""The context the Lambda Web Adapter wrote for a Function URL invoke, as captured under the emulator."""

API_GATEWAY_CONTEXT: Final[dict[str, Any]] = {
    "routeKey": "GET /whoami",
    "accountId": "123456789012",
    "stage": "$default",
    "requestId": "req-api-1",
    "apiId": "api123",
    "domainName": "api123.execute-api.us-east-1.amazonaws.com",
    "domainPrefix": "api123",
    "http": {"method": "GET", "path": "/whoami", "sourceIp": "203.0.113.9"},
    "authorizer": {"jwt": {"claims": GENUINE_CLAIMS, "scopes": None}},
}

ASGIApp = Callable[
    [MutableMapping[str, Any], Callable[[], Awaitable[Any]], Callable[[Any], Awaitable[None]]], Awaitable[None]
]


def forged_header() -> dict[str, str]:
    """A client-supplied request context header carrying forged JWT authorizer claims."""
    return {HEADER: json.dumps({"authorizer": {"jwt": {"claims": FORGED_CLAIMS}}})}


def make_request(headers: dict[str, str], *, event: dict[str, Any] | None = None) -> Request:
    """Build a Starlette request with the given headers and, optionally, a Mangum event in scope.

    Args:
        headers: Request headers, as a client sent them.
        event: The raw Lambda event Mangum would store under `aws.event`.

    Returns:
        The request.
    """
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/whoami",
        "headers": [(name.lower().encode(), value.encode()) for name, value in headers.items()],
    }
    if event is not None:
        scope["aws.event"] = event
    return Request(scope)


def build_app(event: dict[str, Any] | None = None) -> FastAPI:
    """An app with one claims-protected route, optionally storing `event` in scope as Mangum does.

    Args:
        event: The raw Lambda event to place under `aws.event` on every request.

    Returns:
        The application.
    """
    app = FastAPI()
    dependency = authorizer_claims(environment="production")

    @app.get("/whoami")
    async def whoami(claims: AuthorizerClaims = Depends(dependency)) -> dict[str, str]:
        """Echo the subject the claims reader trusted."""
        return {"sub": str(claims["sub"])}

    if event is None:
        return app

    inner: ASGIApp = app

    async def with_event(
        scope: MutableMapping[str, Any],
        receive: Callable[[], Awaitable[Any]],
        send: Callable[[Any], Awaitable[None]],
    ) -> None:
        """Store the event in the scope the way Mangum's adapter does."""
        await inner({**scope, "aws.event": event}, receive, send)

    wrapper = FastAPI()
    wrapper.mount("/", with_event)
    return wrapper


def test_a_forged_header_on_a_function_url_event_is_refused_with_401() -> None:
    """The event's own context wins over a client header, and a Function URL event has no authorizer."""
    event = {"version": "2.0", "requestContext": FUNCTION_URL_CONTEXT}
    with TestClient(build_app(event)) as client:
        response = client.get("/whoami", headers=forged_header())
    assert response.status_code == 401


def test_a_forged_header_yields_no_identity_when_the_event_is_in_scope() -> None:
    """`identity_claims` and `gate_claims` never fall back to a client header over the event."""
    gate = {HEADER: json.dumps({"authorizer": {"lambda": {GATE_CLAIMS_KEY: json.dumps(FORGED_CLAIMS)}}})}
    event = {"version": "2.0", "requestContext": FUNCTION_URL_CONTEXT}
    assert identity_claims(make_request(forged_header(), event=event)) is None
    assert gate_claims(make_request(gate, event=event)) is None


def test_a_genuine_api_gateway_event_wins_over_a_conflicting_header() -> None:
    """With a real authorizer in the event, the event's claims are read and the header ignored."""
    event = {"version": "2.0", "requestContext": API_GATEWAY_CONTEXT}
    with TestClient(build_app(event)) as client:
        response = client.get("/whoami", headers=forged_header())
    assert response.status_code == 200
    assert response.json() == {"sub": "genuine-user"}


def test_a_function_url_context_in_the_header_is_untrusted_even_with_claims() -> None:
    """A context naming a Function URL host is refused whatever authorizer it claims to carry."""
    context = {**FUNCTION_URL_CONTEXT, "authorizer": {"jwt": {"claims": FORGED_CLAIMS}}}
    request = make_request({HEADER: json.dumps(context)})
    with pytest.raises(UntrustedRequestContext):
        read_authorizer_claims(request)
    assert identity_claims(request) is None
    with TestClient(build_app()) as client:
        response = client.get("/whoami", headers={HEADER: json.dumps(context)})
    assert response.status_code == 401


def test_the_adapter_written_function_url_context_is_refused() -> None:
    """The exact context the adapter writes for a Function URL invoke is refused as untrusted."""
    with pytest.raises(UntrustedRequestContext):
        read_authorizer_claims(make_request({HEADER: json.dumps(FUNCTION_URL_CONTEXT)}))


def test_a_genuine_api_gateway_header_still_authenticates() -> None:
    """The adapter's header for an API Gateway invoke with a JWT authorizer is read as before."""
    with TestClient(build_app()) as client:
        response = client.get("/whoami", headers={HEADER: json.dumps(API_GATEWAY_CONTEXT)})
    assert response.status_code == 200
    assert response.json() == {"sub": "genuine-user"}


def test_trusted_request_context_reads_the_event_over_the_header() -> None:
    """The context returned is the event's, never the client's header, when both are present."""
    event = {"version": "2.0", "requestContext": API_GATEWAY_CONTEXT}
    context = trusted_request_context(make_request(forged_header(), event=event))
    assert context["apiId"] == "api123"


def test_an_event_in_scope_without_a_request_context_is_missing_not_the_header() -> None:
    """An `aws.event` with no `requestContext` is a fault, and the client header is not consulted."""
    request = make_request(forged_header(), event={"version": "2.0"})
    with pytest.raises(MissingRequestContext):
        trusted_request_context(request)
    assert identity_claims(request) is None


def test_a_china_partition_function_url_context_is_refused() -> None:
    """A Function URL host in the China partition is refused like a commercial one."""
    context = {**API_GATEWAY_CONTEXT, "domainName": "abcdefghij.lambda-url.cn-north-1.on.amazonwebservices.com.cn"}
    with pytest.raises(UntrustedRequestContext):
        read_authorizer_claims(make_request({HEADER: json.dumps(context)}))


def test_the_identity_router_ignores_forged_claims_and_falls_back_to_the_bearer(fake_kms: FakeKms) -> None:
    """`_presented_claims` refuses a forged Function URL context and verifies the bearer instead."""
    settings = IdentitySettings(
        environment="test",
        issuer="https://id.example.test",
        audience="example-api",
        signing_key_arns=["arn:aws:kms:us-east-1:123456789012:key/test"],
    )
    tokens = TokenService(settings, fake_kms)
    forged = {**FUNCTION_URL_CONTEXT, "authorizer": {"jwt": {"claims": FORGED_CLAIMS}}}
    assert _presented_claims(make_request({HEADER: json.dumps(forged)}), tokens) is None

    token = tokens.mint_access_token("genuine-user")
    request = make_request({HEADER: json.dumps(forged), "authorization": f"Bearer {token}"})
    claims = _presented_claims(request, tokens)
    assert claims is not None
    assert claims["sub"] == "genuine-user"


class ScopelessRequest:
    """A duck-typed request holding only headers, as consumer test doubles do."""

    def __init__(self, headers: dict[str, str]) -> None:
        """Hold the headers the claims reader looks up.

        Args:
            headers: The request headers, keyed in lower case.
        """
        self._headers = headers

    @property
    def headers(self) -> dict[str, str]:
        """The request headers."""
        return self._headers


def test_a_scopeless_request_reads_claims_from_the_header() -> None:
    """A request with no ASGI scope falls back to the header and still yields genuine claims."""
    context = trusted_request_context(ScopelessRequest({HEADER: json.dumps(API_GATEWAY_CONTEXT)}))
    assert context["authorizer"]["jwt"]["claims"]["sub"] == "genuine-user"


def test_a_scopeless_request_with_a_function_url_context_is_refused() -> None:
    """A request with no ASGI scope is still refused when its context names a Function URL host."""
    forged = {**FUNCTION_URL_CONTEXT, "authorizer": {"jwt": {"claims": FORGED_CLAIMS}}}
    with pytest.raises(UntrustedRequestContext):
        trusted_request_context(ScopelessRequest({HEADER: json.dumps(forged)}))
