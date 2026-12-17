"""The Bearer fallback behind `subject_dependency`, `caller_subject` and `verify_bearer_subject`.

The authorizer's claims stay authoritative. Only a request they leave without a subject is
answered by verifying its `Authorization: Bearer` token in process, against the issuer,
audience and keys the `IDENTITY_` environment names, and only when the dependency opts in.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from webbpulse.identity import KmsSigner, build_jwks, mint_test_token, public_jwk_from_kms
from webbpulse.identity.claims import (
    AUDIENCE_ENV,
    ISSUER_ENV,
    JWKS_URL_ENV,
    SIGNING_KEY_ARNS_ENV,
    VerifyToken,
    caller_subject,
    reset_subject_verifier,
    subject_dependency,
    subject_verifier,
    verify_bearer_subject,
)
from webbpulse.testing import FakeKms

pytest.importorskip("cryptography")

HEADER = "x-amzn-request-context"
KEY_ID = "arn:aws:kms:us-west-2:111122223333:key/11111111-2222-3333-4444-555555555555"
ISSUER = "https://api.staging.example.com/api/auth"
AUDIENCE = "webbpulse-staging"
SUBJECT = "01234567-89ab-7def-8123-456789abcdef"
FUTURE = 4102444800


def make_request(headers: dict[str, str]) -> Any:
    """Build a minimal Starlette GET request carrying the given headers."""
    raw = [(name.lower().encode(), value.encode()) for name, value in headers.items()]
    return Request({"type": "http", "method": "GET", "path": "/", "headers": raw})


def native_header(subject: str) -> dict[str, str]:
    """The request-context header a JWT authorizer produces for `subject`."""
    return {HEADER: json.dumps({"authorizer": {"jwt": {"claims": {"sub": subject, "exp": FUTURE}}}})}


def bearer(token: str) -> dict[str, str]:
    """An `Authorization` header presenting `token`."""
    return {"authorization": f"Bearer {token}"}


def fixed_verifier(claims_by_token: Mapping[str, Mapping[str, Any]]) -> VerifyToken:
    """A verifier accepting exactly the tokens in `claims_by_token`, refusing every other."""

    def verify(token: str) -> Mapping[str, Any]:
        """Return the token's claims, or raise as a refused token does."""
        if token not in claims_by_token:
            msg = "refused"
            raise ValueError(msg)
        return claims_by_token[token]

    return verify


STUB = fixed_verifier({"good": {"sub": "bearer-user"}, "subless": {"aud": AUDIENCE}})


def stub_source() -> VerifyToken:
    """A verifier source answering the stub verifier."""
    return STUB


def no_verifier() -> None:
    """A verifier source for a function with no identity environment."""


def mounted(dependency: Any) -> TestClient:
    """A one-route app returning whatever `dependency` resolved."""
    app = FastAPI()

    @app.get("/who")
    def who(subject: str = Depends(dependency)) -> dict[str, str]:
        """Echo the resolved subject."""
        return {"subject": subject}

    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Start each test with no identity environment and no memoised verifier."""
    for name in (ISSUER_ENV, AUDIENCE_ENV, JWKS_URL_ENV, SIGNING_KEY_ARNS_ENV, "IDENTITY_ENVIRONMENT"):
        monkeypatch.delenv(name, raising=False)
    reset_subject_verifier()
    yield
    reset_subject_verifier()


def test_the_authorizer_subject_wins_over_a_bearer_token() -> None:
    """With both present the authorizer's subject is returned and no token is verified."""
    calls: list[str] = []

    def source() -> VerifyToken:
        """Record that a verifier was asked for."""
        calls.append("asked")
        return STUB

    dependency = subject_dependency(bearer_fallback=True, verifier=source)
    request = make_request({**native_header("authorizer-user"), **bearer("good")})
    assert asyncio.run(dependency(request)) == "authorizer-user"
    assert calls == []


def test_the_bearer_fallback_answers_when_no_authorizer_ran() -> None:
    """A verified Bearer token supplies the subject when the authorizer supplied none."""
    response = mounted(subject_dependency(bearer_fallback=True, verifier=stub_source)).get(
        "/who", headers=bearer("good")
    )
    assert response.status_code == 200
    assert response.json() == {"subject": "bearer-user"}


@pytest.mark.parametrize("headers", [{}, bearer("forged"), bearer("subless"), {"authorization": "Basic Z29vZA=="}])
def test_a_required_fallback_refuses_without_a_verified_subject(headers: dict[str, str]) -> None:
    """No token, a refused token, a token without `sub` and another scheme all answer 401."""
    response = mounted(subject_dependency(bearer_fallback=True, verifier=stub_source)).get("/who", headers=headers)
    assert response.status_code == 401
    assert response.json() == {"detail": "Not authenticated."}
    assert response.headers["www-authenticate"] == "Bearer"


def test_an_optional_fallback_answers_empty_for_a_refused_token() -> None:
    """With `required=False` a token that does not verify is an anonymous caller."""
    dependency = subject_dependency(required=False, bearer_fallback=True, verifier=stub_source)
    assert asyncio.run(dependency(make_request(bearer("forged")))) == ""


def test_missing_identity_environment_gives_a_401() -> None:
    """With no issuer or audience configured no verifier is built and the request is refused."""
    assert subject_verifier() is None
    response = mounted(subject_dependency(bearer_fallback=True)).get("/who", headers=bearer("anything"))
    assert response.status_code == 401


def test_the_fallback_is_off_by_default() -> None:
    """A dependency built without `bearer_fallback` ignores a token a verifier would accept."""
    response = mounted(subject_dependency()).get("/who", headers=bearer("good"))
    assert response.status_code == 401


def test_a_verifier_without_the_fallback_is_refused_at_construction() -> None:
    """A verifier that would never be called is a mistake, raised when the router is built."""
    with pytest.raises(ValueError, match="bearer_fallback"):
        subject_dependency(verifier=stub_source)


def test_the_refusal_detail_is_the_products_own() -> None:
    """`detail` replaces the 401 body, so a product keeps the error shape its clients read."""
    detail = {"error_code": "NOT_AUTHENTICATED", "message": "Sign in first."}
    response = mounted(subject_dependency(bearer_fallback=True, verifier=no_verifier, detail=detail)).get("/who")
    assert response.status_code == 401
    assert response.json() == {"detail": detail}


def test_caller_subject_prefers_the_authorizer_then_the_token() -> None:
    """`caller_subject` reads the authorizer first, then the token, and never raises."""
    assert caller_subject(make_request(native_header("authorizer-user")), verifier=stub_source) == "authorizer-user"
    assert caller_subject(make_request(bearer("good")), verifier=stub_source) == "bearer-user"
    assert caller_subject(make_request(bearer("forged")), verifier=stub_source) == ""
    assert caller_subject(make_request(bearer("good")), verifier=no_verifier) == ""


def test_no_verifier_is_built_for_a_request_without_a_token() -> None:
    """A request carrying no Bearer credential never asks for a verifier."""

    def source() -> VerifyToken:
        """Fail the test if a verifier is asked for."""
        msg = "a verifier was built for a request with no token"
        raise AssertionError(msg)

    assert verify_bearer_subject(make_request({}), verifier=source) == ""


class _JwksHandler(BaseHTTPRequestHandler):
    """Serves `body` as the issuer's key set."""

    body: ClassVar[bytes] = b""

    def do_GET(self) -> None:
        """Answer with the key set."""
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the test output quiet."""


@pytest.fixture
def jwks_url(fake_kms: FakeKms) -> Iterator[str]:
    """The URL of a local key set endpoint serving the signer's public key."""
    handler = type(
        "Handler",
        (_JwksHandler,),
        {"body": json.dumps(build_jwks([public_jwk_from_kms(fake_kms, KEY_ID)])).encode()},
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/.well-known/jwks.json"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def signed_token(fake_kms: FakeKms, **overrides: Any) -> str:
    """An access token for `SUBJECT`, signed for real by the shared key."""
    params: dict[str, Any] = {
        "enabled": True,
        "environment": "staging",
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "subject": SUBJECT,
    }
    params.update(overrides)
    return mint_test_token(KmsSigner(fake_kms, KEY_ID), **params)


def test_the_environment_verifier_checks_the_published_key_set(
    monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKms, jwks_url: str
) -> None:
    """With only the issuer, audience and key set URL, a real token verifies over JWKS."""
    monkeypatch.setenv(ISSUER_ENV, ISSUER)
    monkeypatch.setenv(AUDIENCE_ENV, AUDIENCE)
    monkeypatch.setenv(JWKS_URL_ENV, jwks_url)
    client = mounted(subject_dependency(bearer_fallback=True))

    accepted = client.get("/who", headers=bearer(signed_token(fake_kms)))
    assert accepted.status_code == 200
    assert accepted.json() == {"subject": SUBJECT}

    other_audience = client.get("/who", headers=bearer(signed_token(fake_kms, audience="someone-elses-api")))
    assert other_audience.status_code == 401
    other_issuer = client.get("/who", headers=bearer(signed_token(fake_kms, issuer="https://evil.example.com")))
    assert other_issuer.status_code == 401


def test_the_environment_verifier_uses_the_signing_keys_where_present(
    monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKms
) -> None:
    """Where the signing key ARNs are set the token service verifies, with no key set fetch."""
    monkeypatch.setenv(ISSUER_ENV, ISSUER)
    monkeypatch.setenv(AUDIENCE_ENV, AUDIENCE)
    monkeypatch.setenv(SIGNING_KEY_ARNS_ENV, json.dumps([KEY_ID]))
    monkeypatch.setenv("IDENTITY_ENVIRONMENT", "staging")
    monkeypatch.setattr("webbpulse.identity.local_signer.signing_client", lambda _settings: fake_kms)

    assert verify_bearer_subject(make_request(bearer(signed_token(fake_kms)))) == SUBJECT
    refused = signed_token(fake_kms, audience="someone-elses-api")
    assert verify_bearer_subject(make_request(bearer(refused))) == ""


def test_a_failed_build_is_remembered_until_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    """A function without the environment pays for the attempt once, and a reset retries."""
    assert subject_verifier() is None
    monkeypatch.setenv(ISSUER_ENV, ISSUER)
    monkeypatch.setenv(AUDIENCE_ENV, AUDIENCE)
    assert subject_verifier() is None
    reset_subject_verifier()
    assert subject_verifier() is not None
