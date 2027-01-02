"""Tests for the in-function request token check, its three modes and the readers behind it."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import time
from collections.abc import Callable
from typing import Any

import jwt
import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from webbpulse.http import create_app
from webbpulse.identity import request_token
from webbpulse.identity.claims import (
    GATE_CLAIMS_KEY,
    REQUEST_TOKEN_CHECK_ENV,
    gate_claims,
    identity_claims,
    identity_subject,
    read_authorizer_claims,
    request_token_mode,
    subject_dependency,
)
from webbpulse.identity.request_token import (
    PACKAGED_KEYS_ENV,
    REQUEST_TOKEN_EXPIRED,
    REQUEST_TOKEN_REFUSED,
    REQUEST_TOKEN_UNAVAILABLE,
    RequestTokenCheckMiddleware,
    RequestTokenUnchecked,
)
from webbpulse.identity.scopes import claims_or_api_key
from webbpulse.identity.signing_keys import packaged_signing_keys

ISSUER = "https://api.staging.example.com/api/auth"
AUDIENCE = "webbpulse-staging"
HEADER = "x-amzn-request-context"
ROUTE_KEY = "GET /whoami"

Shape = Callable[[dict[str, Any]], dict[str, Any]]


def _pem(key: rsa.RSAPrivateKey) -> str:
    """The public half of `key` in PEM form."""
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = _pem(KEY)
KID = packaged_signing_keys(PEM)[0]["kid"]


def _claims(**changes: Any) -> dict[str, Any]:
    """A valid access token's claims, with `changes` applied and `None` values removed."""
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "user-private-1",
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + 600,
        "jti": "token-private-1",
        "sid": "session-private-1",
        "typ": "access",
        "roles": ["member"],
        **changes,
    }
    return {name: value for name, value in claims.items() if value is not None}


def _sign(claims: dict[str, Any], *, key: rsa.RSAPrivateKey = KEY, kid: str | None = KID) -> str:
    """Sign `claims` with RS256 under `kid`."""
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid} if kid else None)


def _part(value: object) -> str:
    """One unpadded base64url JSON segment of a token."""
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def _confused(claims: dict[str, Any], algorithm: str) -> str:
    """A token using `none`, or HS256 keyed with the public key."""
    unsigned = f"{_part({'alg': algorithm, 'typ': 'JWT', 'kid': KID})}.{_part(claims)}"
    if algorithm == "none":
        return f"{unsigned}."
    digest = hmac.new(PEM.encode(), unsigned.encode(), hashlib.sha256).digest()
    return f"{unsigned}.{base64.urlsafe_b64encode(digest).rstrip(b'=').decode()}"


def _native(claims: dict[str, Any]) -> dict[str, Any]:
    """A native JWT authorizer's section, with its string values."""
    return {"jwt": {"claims": {k: v if isinstance(v, str) else json.dumps(v) for k, v in claims.items()}}}


def _gate(claims: dict[str, Any]) -> dict[str, Any]:
    """The staging gate's section."""
    return {"lambda": {GATE_CLAIMS_KEY: json.dumps(claims)}}


def _headers(token: str | None, authorizer: dict[str, Any] | None) -> dict[str, str]:
    """Request headers carrying `token` and the gateway's context."""
    context: dict[str, Any] = {"routeKey": ROUTE_KEY}
    if authorizer is not None:
        context["authorizer"] = authorizer
    headers = {HEADER: json.dumps(context)}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """The issuer, audience and packaged key, with the published key set out of reach."""
    monkeypatch.setenv("IDENTITY_ISSUER", ISSUER)
    monkeypatch.setenv("IDENTITY_AUDIENCE", AUDIENCE)
    monkeypatch.setenv(PACKAGED_KEYS_ENV, PEM)
    monkeypatch.delenv("IDENTITY_JWKS_URL", raising=False)
    monkeypatch.delenv(REQUEST_TOKEN_CHECK_ENV, raising=False)

    def unreachable(url: str) -> list[dict[str, Any]]:
        """Fail as an unreachable issuer does."""
        raise OSError(url)

    monkeypatch.setattr(request_token, "fetch_signing_jwks", unreachable)


def _client(
    monkeypatch: pytest.MonkeyPatch, mode: str, *, installed: bool = True, **options: Any
) -> tuple[TestClient, list[str]]:
    """A client over a small service in `mode`, and the list of handlers that ran."""
    monkeypatch.setenv(REQUEST_TOKEN_CHECK_ENV, mode)
    ran: list[str] = []
    app: FastAPI = create_app(cors_allow_origins=["https://app.example.com"], instrument=False)

    @app.get("/whoami")
    def whoami(request: Request) -> dict[str, Any]:
        """The caller's claims as a tolerant route reads them."""
        ran.append("whoami")
        claims = identity_claims(request)
        return {"sub": identity_subject(request), "roles": None if claims is None else claims.get("roles")}

    @app.get("/required")
    def required(subject: str = Depends(subject_dependency())) -> str:
        """A route that needs a caller."""
        ran.append("required")
        return subject

    @app.get("/either")
    def either(claims: Any = Depends(claims_or_api_key())) -> str:
        """A route that takes a session or an API key."""
        ran.append("either")
        return str(claims["sub"])

    if installed:
        app.add_middleware(RequestTokenCheckMiddleware, **options)
    return TestClient(app, raise_server_exceptions=False), ran


def _checks(caplog: pytest.LogCaptureFixture) -> list[Any]:
    """The outcome records logged so far."""
    return [r for r in caplog.records if getattr(r, "event", "") == "identity.request_token_checked"]


REFUSED: dict[str, tuple[str, dict[str, Any], str]] = {
    "signature": (_sign(_claims(), key=OTHER_KEY), _claims(), "signature"),
    "issuer": (_sign(_claims(iss="https://elsewhere.example.com")), _claims(), "issuer"),
    "audience": (_sign(_claims(aud="another")), _claims(), "audience"),
    "audience type": (_sign(_claims(aud={"a": 1})), _claims(), "audience"),
    "type": (_sign(_claims(typ="refresh")), _claims(), "type"),
    "no kid": (_sign(_claims(), kid=None), _claims(), "kid_missing"),
    "none": (_confused(_claims(), "none"), _claims(), "algorithm"),
    "hs256 with the public key": (_confused(_claims(), "HS256"), _claims(), "algorithm"),
    "iat text": (_sign(_claims(iat="soon")), _claims(), "issued_at"),
    "iat missing": (_sign(_claims(iat=None)), _claims(), "claim_missing"),
    "garbage": ("not-a-token", _claims(), "malformed"),
    "sub": (_sign(_claims()), _claims(sub="user-2"), "mismatch_sub"),
    "gateway has no sub": (_sign(_claims()), _claims(sub=None), "mismatch_sub"),
    "sid": (_sign(_claims()), _claims(sid="session-2"), "mismatch_sid"),
    "jti": (_sign(_claims()), _claims(jti="token-2"), "mismatch_jti"),
    "exp": (_sign(_claims()), _claims(exp=4102444800), "mismatch_exp"),
}


@pytest.mark.parametrize("shape", [_native, _gate])
@pytest.mark.parametrize("case", REFUSED)
def test_enforce_refuses_a_bad_token_with_its_own_code(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, shape: Shape, case: str
) -> None:
    """A refused token is a 403 a client can tell from a permission refusal and from a 401."""
    token, gateway, reason = REFUSED[case]
    client, ran = _client(monkeypatch, "enforce")
    with caplog.at_level(logging.INFO):
        answer = client.get("/either", headers=_headers(token, shape(gateway)))
    assert answer.status_code == 403
    body = answer.json()
    assert body["error_code"] == REQUEST_TOKEN_REFUSED
    assert body["message"] != "Forbidden"
    assert body["request_id"] == answer.headers["x-request-id"] != "-"
    assert ran == []
    assert [(r.check_outcome, r.check_reason) for r in _checks(caplog)] == [("refused", reason)]


def test_enforce_refuses_claims_that_came_with_no_bearer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Gateway claims with no token behind them are refused."""
    client, ran = _client(monkeypatch, "enforce")
    answer = client.get("/whoami", headers=_headers(None, _native(_claims())))
    assert (answer.status_code, answer.json()["error_code"], ran) == (403, REQUEST_TOKEN_REFUSED, [])


def test_an_expired_token_is_a_401_so_the_client_renews(monkeypatch: pytest.MonkeyPatch) -> None:
    """Expiry past the allowed clock difference is a 401 with the bearer challenge."""
    claims = _claims(exp=int(time.time()) - 120)
    client, ran = _client(monkeypatch, "enforce")
    answer = client.get(
        "/required", headers={**_headers(_sign(claims), _native(claims)), "Origin": "https://app.example.com"}
    )
    assert (answer.status_code, answer.json()["error_code"]) == (401, REQUEST_TOKEN_EXPIRED)
    assert answer.headers["www-authenticate"] == "Bearer"
    assert answer.headers["access-control-allow-origin"] == "https://app.example.com"
    assert ran == []


def test_a_just_expired_token_keeps_todays_401(monkeypatch: pytest.MonkeyPatch) -> None:
    """Within the clock difference the readers' own expiry rule still answers 401."""
    claims = _claims(exp=int(time.time()) - 10)
    client, ran = _client(monkeypatch, "enforce")
    answer = client.get("/required", headers=_headers(_sign(claims), _native(claims)))
    assert (answer.status_code, ran) == (401, [])


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        (_sign(_claims(), key=OTHER_KEY, kid="unknown"), "keys_unavailable"),
        (_sign(_claims(nbf=int(time.time()) + 3600)), "not_yet_valid"),
    ],
)
def test_a_token_that_cannot_be_judged_is_a_503(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, token: str, reason: str
) -> None:
    """No key, or a token from the future, asks the client to retry and is logged as an error."""
    client, ran = _client(monkeypatch, "enforce")
    answer = client.get("/whoami", headers=_headers(token, _native(_claims())))
    assert (answer.status_code, answer.json()["error_code"], ran) == (503, REQUEST_TOKEN_UNAVAILABLE, [])
    assert int(answer.headers["retry-after"]) > 0
    (record,) = _checks(caplog)
    assert (record.check_reason, record.levelno) == (reason, logging.ERROR)


@pytest.mark.parametrize("shape", [_native, _gate])
def test_enforce_serves_only_the_verified_claims(monkeypatch: pytest.MonkeyPatch, shape: Shape) -> None:
    """A claim the gateway sent that is not in the token never reaches a route."""
    claims = _claims()
    client, _ = _client(monkeypatch, "enforce")
    answer = client.get("/whoami", headers=_headers(_sign(claims), shape({**claims, "roles": ["admin"]})))
    assert answer.json() == {"sub": "user-private-1", "roles": ["member"]}


@pytest.mark.parametrize("missing", ["sid", "jti"])
@pytest.mark.parametrize("side", ["token", "gateway"])
def test_a_missing_session_or_token_id_is_noted_and_accepted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, missing: str, side: str
) -> None:
    """Not every valid token carries both ids, so an absent one is counted, not refused."""
    whole, partial = _claims(), _claims(**{missing: None})
    token, gateway = (partial, whole) if side == "token" else (whole, partial)
    client, _ = _client(monkeypatch, "enforce")
    with caplog.at_level(logging.INFO):
        answer = client.get("/whoami", headers=_headers(_sign(token), _native(gateway)))
    assert answer.status_code == 200
    assert _checks(caplog)[0].check_notes == [f"{missing}_missing"]


def test_a_token_issued_ahead_of_this_clock_is_accepted_and_noted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A slow clock here must not sign anyone out."""
    claims = _claims(iat=int(time.time()) + 300)
    client, _ = _client(monkeypatch, "enforce")
    with caplog.at_level(logging.INFO):
        answer = client.get("/whoami", headers=_headers(_sign(claims), _native(claims)))
    assert answer.json()["sub"] == "user-private-1"
    assert _checks(caplog)[0].check_notes == ["iat_future"]


@pytest.mark.parametrize("token", [None, "wpk_an-api-key", "not-a-token"])
def test_a_request_without_gateway_claims_is_left_alone(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, token: str | None
) -> None:
    """A public route, a refresh and an API key carry no gateway claims, so nothing is checked."""
    client, ran = _client(monkeypatch, "enforce")
    with caplog.at_level(logging.INFO):
        for authorizer in (None, {"lambda": {"auth_source": "api_key"}}):
            assert client.get("/whoami", headers=_headers(token, authorizer)).json()["sub"] == ""
    assert ran == ["whoami", "whoami"]
    assert _checks(caplog) == []


@pytest.mark.parametrize("case", [*REFUSED, "good"])
def test_report_changes_no_answer_and_logs_every_check(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, case: str
) -> None:
    """In `report` a request gets the answer it gets with the check off, passes logged too."""
    token, gateway, reason = REFUSED.get(case, (_sign(_claims()), _claims(), ""))
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "example-issues")
    headers = _headers(token, _native(gateway))
    before = _client(monkeypatch, "off")[0].get("/whoami", headers=headers)
    client, _ = _client(monkeypatch, "report")
    with caplog.at_level(logging.INFO):
        after = client.get("/whoami", headers=headers)
    assert (after.status_code, after.json()) == (before.status_code, before.json())
    (record,) = _checks(caplog)
    assert (record.check_reason, record.check_mode) == (reason, "report")
    assert (record.route_key, record.function) == (ROUTE_KEY, "example-issues")
    assert record.request_id == after.headers["x-request-id"]


def test_an_unexpected_fault_passes_in_report_and_stops_in_enforce(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A bug in the check never changes an answer in `report`, nor lets a request by in `enforce`."""

    def broken(_token: str) -> dict[str, Any]:
        """Fail in a way no token explains."""
        raise RuntimeError

    headers = _headers(_sign(_claims()), _native(_claims()))
    client, _ = _client(monkeypatch, "report", verify=broken)
    assert client.get("/whoami", headers=headers).json()["sub"] == "user-private-1"
    client, ran = _client(monkeypatch, "enforce", verify=broken)
    assert (client.get("/whoami", headers=headers).status_code, ran) == (503, [])
    assert {r.check_reason for r in _checks(caplog)} == {"error_RuntimeError"}


def test_a_function_without_an_issuer_answers_503(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing setting is this service's fault, so it never reads as a bad token."""
    monkeypatch.delenv("IDENTITY_ISSUER")
    client, ran = _client(monkeypatch, "enforce")
    answer = client.get("/whoami", headers=_headers(_sign(_claims()), _native(_claims())))
    assert (answer.status_code, ran) == (503, [])


def test_unreadable_packaged_keys_fall_back_to_the_published_ones(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A bad key setting is logged and the issuer's own key set still serves."""
    monkeypatch.setenv(PACKAGED_KEYS_ENV, "not a key")
    monkeypatch.setattr(request_token, "fetch_signing_jwks", lambda _url: packaged_signing_keys(PEM))
    client, _ = _client(monkeypatch, "enforce")
    claims = _claims()
    assert client.get("/whoami", headers=_headers(_sign(claims), _native(claims))).status_code == 200
    assert "identity.packaged_signing_keys_invalid" in {getattr(r, "event", "") for r in caplog.records}


def test_several_accepted_audiences_can_be_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """A gateway that also accepts a second audience is matched here."""
    monkeypatch.setenv(request_token.AUDIENCES_ENV, f"{AUDIENCE}, device-audience")
    claims = _claims(aud="device-audience")
    client, _ = _client(monkeypatch, "enforce")
    assert client.get("/whoami", headers=_headers(_sign(claims), _native(claims))).status_code == 200


@pytest.mark.parametrize("path", ["/whoami", "/required", "/either"])
@pytest.mark.parametrize("shape", [_native, _gate])
def test_a_forgotten_middleware_is_a_503_in_enforce(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, shape: Shape, path: str
) -> None:
    """Gateway claims nothing verified are never used, nor read as no caller."""
    client, _ = _client(monkeypatch, "enforce", installed=False)
    claims = _claims()
    answer = client.get(path, headers=_headers(_sign(claims), shape(claims)))
    assert answer.status_code == 503
    assert "retry-after" in answer.headers
    assert "identity.request_token_unchecked" in {getattr(r, "event", "") for r in caplog.records}


def test_every_reader_fails_closed_without_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each public reader raises in `enforce` and answers as before in `report`, with a log line."""
    claims = _claims()

    def request(shape: Shape) -> Any:
        """A bare request with the gateway context in `shape`."""
        raw = [(k.lower().encode(), v.encode()) for k, v in _headers(None, shape(claims)).items()]
        return Request({"type": "http", "method": "GET", "path": "/", "headers": raw})

    readers: list[tuple[Callable[[Any], Any], Shape]] = [
        (read_authorizer_claims, _native),
        (identity_claims, _native),
        (identity_claims, _gate),
        (gate_claims, _gate),
        (identity_subject, _gate),
    ]
    for reader, shape in readers:
        monkeypatch.setenv(REQUEST_TOKEN_CHECK_ENV, "enforce")
        with pytest.raises(RequestTokenUnchecked):
            reader(request(shape))
        monkeypatch.setenv(REQUEST_TOKEN_CHECK_ENV, "report")
        assert reader(request(shape))


def test_logs_carry_no_token_claim_or_user_id(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Nothing that identifies a person or could be replayed is logged."""
    client, _ = _client(monkeypatch, "report")
    with caplog.at_level(logging.DEBUG):
        for token, gateway, _reason in REFUSED.values():
            client.get("/whoami", headers=_headers(token, _native(gateway)))
    records = [json.dumps(r.__dict__, default=str) for r in caplog.records if r.name.startswith("webbpulse.identity")]
    assert len(records) >= len(REFUSED)
    for text in records:
        assert "private-1" not in text
        assert "eyJ" not in text


def test_an_unknown_mode_is_refused_rather_than_read_as_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """A typing mistake in the setting must not quietly turn the check off."""
    monkeypatch.setenv(REQUEST_TOKEN_CHECK_ENV, "enforced")
    with pytest.raises(ValueError, match="off, report or enforce"):
        request_token_mode()
