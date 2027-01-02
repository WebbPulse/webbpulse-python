"""Tests for the limits on `POST /refresh`, with rate limiting on."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

import pytest

import webbpulse.ratelimit as ratelimit
from webbpulse.http import register_error_handlers
from webbpulse.identity import (
    BaseIdentityHooks,
    IdentitySettings,
    IdentityStores,
    InMemoryCredentialStore,
    InMemoryRefreshTokenStore,
    SessionService,
    TokenService,
    build_identity_router,
    hash_token,
)
from webbpulse.identity.router import REFRESH_IP_LIMIT, REFRESH_SESSION_LIMIT
from webbpulse.ratelimit import FAILED_CLOSED_RETRY_SECONDS, RateLimitDecision, RateLimiter

pytest.importorskip("cryptography")
pytest.importorskip("fastapi")

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

KEY_ID = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"

OFFICE = "198.51.100.7"

WINDOW_START = 1_800_000_000 // 900 * 900

SESSION_LIMIT = REFRESH_SESSION_LIMIT[0]


class FakeKms:
    """A KMS client signing with a local private key."""

    def __init__(self) -> None:
        """Generate the key."""
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def get_public_key(self, *, KeyId: str) -> dict[str, Any]:
        """Return a `kms:GetPublicKey` shaped response."""
        der = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {"KeyId": KeyId, "PublicKey": der, "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}

    def sign(self, *, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
        """Return a PKCS #1 v1.5 signature over the digest."""
        signature = self._key.sign(Message, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        return {"KeyId": KeyId, "Signature": signature, "SigningAlgorithm": SigningAlgorithm}


class AnyoneHooks(BaseIdentityHooks):
    """Identity hooks for which every user id exists and may sign in."""

    def load_user_by_id(self, user_id: str) -> Mapping[str, Any] | None:
        """Return a user with this id."""
        return {"id": user_id, "email": f"{user_id}@example.com"}

    def may_authenticate(self, user: Mapping[str, Any]) -> None:
        """Refuse nobody."""

    def claims_for(self, user: Mapping[str, Any]) -> Mapping[str, Any]:
        """Add no claims."""
        return {}


class CountingStore(InMemoryRefreshTokenStore):
    """A refresh token store that counts its reads."""

    def __init__(self) -> None:
        """Start with no reads."""
        super().__init__()
        self.reads = 0

    def get(self, token_hash: str) -> Any:
        """Count and serve one read."""
        self.reads += 1
        return super().get(token_hash)


class MemoryLimiter:
    """A limiter counting in a dict, for a test that needs thousands of requests."""

    def __init__(self, *, namespace: str, **_: Any) -> None:
        """Start one namespace at zero."""
        self.namespace = namespace
        self.counts: Counter[str] = Counter()

    def check(self, identity: str, *, limit: int, window_seconds: int) -> RateLimitDecision:
        """Count one request in a window that never ends."""
        self.counts[identity] += 1
        count = self.counts[identity]
        return RateLimitDecision(
            allowed=count <= limit,
            limit=limit,
            remaining=max(limit - count, 0),
            reset_after=window_seconds,
            window_seconds=window_seconds,
        )


@dataclass
class Service:
    """An app with the identity router mounted and its limits on."""

    app: FastAPI
    store: CountingStore
    sessions: SessionService
    cookie_name: str
    clock: list[float] = field(default_factory=lambda: [float(WINDOW_START)])

    def refresh(
        self, token: str | None, *, address: str = OFFICE, headers: Mapping[str, str] | None = None
    ) -> Response:
        """Send one refresh from an address, with the cookie when a token is given."""
        cookie = {"Cookie": f"{self.cookie_name}={token}"} if token is not None else {}
        client = TestClient(self.app, base_url="https://api.example.com", client=(address, 50000))
        return client.post("/api/auth/refresh", headers={**cookie, **(headers or {})})

    def rotated(self, response: Response) -> str:
        """The token a successful refresh set."""
        assert response.status_code == 200, response.text
        return response.cookies[self.cookie_name]

    def spend_session(self, token: str) -> str:
        """Refresh until the session's limit is reached, following each new cookie."""
        for _ in range(SESSION_LIMIT):
            token = self.rotated(self.refresh(token))
        return token

    def spend_backstop(self, address: str, *, leaving: int = 0) -> None:
        """Record an address as having all but `leaving` of its refreshes used."""
        limiter = RateLimiter(namespace="refresh", prefix="", region_name="us-west-2")
        count = REFRESH_IP_LIMIT[0] - leaving
        limiter.put({"pk": limiter._key(address, WINDOW_START), "count": count, "expires_at": 2**31})


@pytest.fixture(scope="module")
def kms() -> FakeKms:
    """One signing key for the module."""
    return FakeKms()


def _service(kms: FakeKms, clock: list[float] | None = None) -> Service:
    """Build the app under whatever `RateLimiter` the module holds now."""
    settings = IdentitySettings(
        environment="test",
        issuer="https://api.example.com/api/auth",
        audience="webbpulse-test",
        signing_key_arns=[KEY_ID],
        email_verification_required=False,
    )
    store = CountingStore()
    stores = IdentityStores(credentials=InMemoryCredentialStore(), refresh_tokens=store)
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    app.include_router(
        build_identity_router(
            settings, AnyoneHooks(), stores, tokens=TokenService(settings, kms), kms_client=kms, limiter_enabled=True
        )
    )
    service = Service(app, store, SessionService(settings, store), settings.cookie_name)
    if clock is not None:
        service.clock = clock
    return service


@pytest.fixture
def service(kms: FakeKms, rate_limit_table: Any, monkeypatch: pytest.MonkeyPatch) -> Service:
    """The app counting in the moto table, on a clock the test moves."""
    assert rate_limit_table is not None
    clock = [float(WINDOW_START)]
    built = partial(RateLimiter, prefix="", region_name="us-west-2", clock=lambda: clock[0])
    monkeypatch.setattr(ratelimit, "RateLimiter", built)
    return _service(kms, clock)


def _assert_limited(response: Response, retry_after: int) -> None:
    """Check a 429 says when to retry and leaves the cookie alone."""
    assert response.status_code == 429
    assert response.headers["Retry-After"] == str(retry_after)
    assert "set-cookie" not in response.headers
    assert response.headers["Cache-Control"] == "no-store"


def test_an_office_of_fifty_behind_one_address_is_never_limited(kms: FakeKms, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fifty people refresh 26 times each: three tabs' timers plus twenty page loads."""
    monkeypatch.setattr(ratelimit, "RateLimiter", MemoryLimiter)
    service = _service(kms)
    for person in range(50):
        token = service.sessions.start_family(f"user-{person}").token
        for _ in range(26):
            token = service.rotated(service.refresh(token))


def test_a_session_over_its_limit_waits_and_then_refreshes_with_the_same_cookie(service: Service) -> None:
    """The 429 neither spends the cookie nor ends the session."""
    token = service.spend_session(service.sessions.start_family("user-1").token)
    service.clock[0] += 100

    _assert_limited(service.refresh(token), 800)

    service.clock[0] += 800
    service.rotated(service.refresh(token))


def test_a_session_cannot_dodge_its_limit_with_headers_or_another_address(service: Service) -> None:
    """The count follows the stored family, whatever the request claims about itself."""
    token = service.spend_session(service.sessions.start_family("user-1").token)
    spoofed = {"X-Forwarded-For": "203.0.113.9", "CloudFront-Viewer-Address": "203.0.113.9:1", "User-Agent": "other"}

    _assert_limited(service.refresh(token, headers=spoofed), 900)
    _assert_limited(service.refresh(token, address="203.0.113.10"), 900)


def test_one_session_at_its_limit_does_not_limit_another(service: Service) -> None:
    """A colleague at the same address, and the same person's other session, still refresh."""
    service.spend_session(service.sessions.start_family("user-1").token)

    service.rotated(service.refresh(service.sessions.start_family("user-1").token))
    service.rotated(service.refresh(service.sessions.start_family("user-2").token))


def _made_up(service: Service) -> str:
    """A token no store holds."""
    return "made-up"


def _revoked(service: Service) -> str:
    """A token whose family has been signed out."""
    issued = service.sessions.start_family("user-1")
    service.sessions.revoke_family(issued.family_id)
    return issued.token


def _expired(service: Service) -> str:
    """A token past its expiry."""
    token = service.sessions.start_family("user-1").token
    record = service.store.get(hash_token(token))
    service.store.put(replace(record, expires_at=1))
    return token


@pytest.mark.parametrize("make", [_made_up, _revoked, _expired])
def test_a_dead_cookie_is_always_a_401_that_clears_it(service: Service, make: Any) -> None:
    """Someone signed out reaches sign-in however many dead cookies their address has sent."""
    dead = make(service)
    for _ in range(SESSION_LIMIT + 1):
        response = service.refresh(dead)
        assert response.status_code == 401
        assert f'{service.cookie_name}=""' in response.headers["set-cookie"]
        assert "Max-Age=0" in response.headers["set-cookie"]

    service.rotated(service.refresh(service.sessions.start_family("user-2").token))


def test_a_request_with_no_cookie_is_told_to_sign_in_and_reads_nothing(service: Service) -> None:
    """A signed-out visitor gets a 401 that costs no session read."""
    assert service.refresh(None).status_code == 401
    assert service.store.reads == 0


@pytest.mark.parametrize("make", [_made_up, _revoked, _expired])
def test_a_flood_of_dead_cookies_meets_the_address_backstop(service: Service, make: Any) -> None:
    """Past the backstop a dead cookie is refused too, whatever `X-Forwarded-For` says."""
    dead = make(service)
    service.spend_backstop(OFFICE, leaving=1)

    assert service.refresh(dead).status_code == 401
    _assert_limited(service.refresh(dead, headers={"X-Forwarded-For": "203.0.113.9"}), 900)


def test_one_ipv6_network_shares_a_backstop(service: Service) -> None:
    """A host cannot rotate through its own /64 to start a new count."""
    service.spend_backstop("2001:db8::/64")

    _assert_limited(service.refresh("made-up", address="2001:db8::ffff"), 900)
    assert service.refresh("made-up", address="2001:db8:0:1::1").status_code == 401


@pytest.mark.parametrize("token", [None, "made-up"])
def test_the_address_backstop_refuses_before_reading_the_token(service: Service, token: str | None) -> None:
    """Past the backstop a refusal costs one counter write and no session read."""
    service.spend_backstop(OFFICE)

    _assert_limited(service.refresh(token), 900)
    assert service.store.reads == 0


def test_a_refresh_reads_the_token_once(service: Service) -> None:
    """Counting by session adds no read to an accepted refresh."""
    token = service.sessions.start_family("user-1").token

    service.rotated(service.refresh(token))

    assert service.store.reads == 1


def test_reuse_revokes_the_family_even_when_its_limit_is_spent(service: Service) -> None:
    """A stolen, already spent token ends the session rather than waiting out a limit."""
    first = service.sessions.start_family("user-1")
    latest = service.spend_session(first.token)
    record = service.store.get(hash_token(first.token))
    long_ago = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    service.store.put(replace(record, consumed_at=long_ago))

    assert service.refresh(first.token).status_code == 401
    assert service.store.get(hash_token(latest)).revoked is True


@pytest.mark.parametrize("namespace", ["refresh", "refresh-session"])
def test_a_counter_that_cannot_be_reached_refuses_briefly_and_keeps_the_session(
    service: Service, monkeypatch: pytest.MonkeyPatch, namespace: str
) -> None:
    """A failed count is a 429 with a short wait, and the cookie works once counting does."""
    token = service.sessions.start_family("user-1").token
    original = RateLimiter.update

    def failing(self: RateLimiter, *args: Any, **kwargs: Any) -> Any:
        """Fail the named limiter's writes and pass the others through."""
        if self.namespace == namespace:
            msg = "unreachable"
            raise ConnectionError(msg)
        return original(self, *args, **kwargs)

    with monkeypatch.context() as broken:
        broken.setattr(RateLimiter, "update", failing)
        _assert_limited(service.refresh(token), FAILED_CLOSED_RETRY_SECONDS)

    service.rotated(service.refresh(token))
