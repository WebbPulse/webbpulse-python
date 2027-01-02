"""Tests for signing out when the tab's token and the refresh cookie may name different accounts."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import pytest

from webbpulse.http import register_error_handlers
from webbpulse.identity import (
    BaseIdentityHooks,
    IdentitySettings,
    IdentityStores,
    InMemoryCredentialStore,
    InMemoryRefreshTokenStore,
    IssuedRefresh,
    RefreshTokenRecord,
    SessionService,
    TokenService,
    build_identity_router,
    hash_token,
)
from webbpulse.identity.service import SIGN_OUT_KEY_RETRY_SECONDS

pytest.importorskip("cryptography")
pytest.importorskip("fastapi")

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

KEY_ID = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"

RETIRED_KEY_ID = "arn:aws:kms:us-west-2:111122223333:key/bbbbbbbb-2222-2222-2222-bbbbbbbbbbbb"

ISSUER = "https://api.example.com/api/auth"

AUDIENCE = "webbpulse-test"

ROUTES = ["/logout", "/logout-all"]


class FakeKms:
    """A KMS client signing with a local private key, counting key loads."""

    def __init__(self) -> None:
        """Generate the key. While `broken` is set, every key load fails."""
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.broken = False
        self.unloadable: set[str] = set()
        self.loads = 0

    def get_public_key(self, *, KeyId: str) -> dict[str, Any]:
        """Return a `kms:GetPublicKey` shaped response."""
        self.loads += 1
        if self.broken or KeyId in self.unloadable:
            msg = "KMS is unreachable"
            raise RuntimeError(msg)
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {"KeyId": KeyId, "PublicKey": der, "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}

    def sign(self, *, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
        """Return a PKCS #1 v1.5 signature over the digest."""
        signature = self.key.sign(Message, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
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


class RefreshStore(InMemoryRefreshTokenStore):
    """A refresh token store that counts reads by token and can fail to revoke."""

    def __init__(self) -> None:
        """Start healthy, with no reads."""
        super().__init__()
        self.reads = 0
        self.failing = False
        self.failing_families: set[str] = set()
        self.lists_users = True

    def latest_by_family_for_user(self, user_id: str) -> list[RefreshTokenRecord]:
        """List a user's families, or refuse as a table without a user index does."""
        if not self.lists_users:
            raise NotImplementedError
        return super().latest_by_family_for_user(user_id)

    def get(self, token_hash: str) -> Any:
        """Count and serve one read."""
        self.reads += 1
        return super().get(token_hash)

    def revoke_family(self, family_id: str) -> int:
        """Revoke a family, or fail when told to."""
        if self.failing or family_id in self.failing_families:
            msg = "the table is unreachable"
            raise RuntimeError(msg)
        return super().revoke_family(family_id)


@dataclass
class Service:
    """An app with the identity router mounted."""

    app: FastAPI
    kms: FakeKms
    store: RefreshStore
    sessions: SessionService
    tokens: TokenService
    cookie_name: str

    def post(self, path: str, *, cookie: str = "", bearer: str = "") -> Response:
        """Send one request with a refresh cookie, a bearer token, or both."""
        headers = {"Cookie": f"{self.cookie_name}={cookie}"} if cookie else {}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        client = TestClient(self.app, base_url="https://api.example.com", raise_server_exceptions=False)
        return client.post(f"/api/auth{path}", headers=headers)

    def token(self, user_id: str, session: IssuedRefresh | None = None, *, age: int = 0, **claims: str) -> str:
        """An access token minted `age` seconds ago."""
        return self.tokens.mint_access_token(
            user_id,
            claims=claims,
            session_id=session.family_id if session else None,
            now=int(time.time()) - age,
        )

    def signed(self, key: rsa.RSAPrivateKey | None = None, *, kid: str = "", **claims: Any) -> str:
        """A token for `alice` with any claim replaced, signed by this service's key by default."""
        now = int(time.time())
        body = {"iss": ISSUER, "aud": AUDIENCE, "sub": "alice", "iat": now, "exp": now + 300, "typ": "access"}
        return jwt.encode(
            {**body, **claims}, key or self.kms.key, algorithm="RS256", headers={"kid": kid or self.tokens.active_kid}
        )

    def live(self, session: IssuedRefresh) -> bool:
        """Whether a session has not been revoked."""
        record = self.store.get(hash_token(session.token))
        assert record is not None
        return not record.revoked


def build(kms: FakeKms, signing_key_arns: Sequence[str] = (KEY_ID,)) -> Service:
    """Build the app over fresh stores."""
    settings = IdentitySettings(
        environment="test",
        issuer=ISSUER,
        audience=AUDIENCE,
        signing_key_arns=list(signing_key_arns),
        email_verification_required=False,
    )
    store = RefreshStore()
    stores = IdentityStores(credentials=InMemoryCredentialStore(), refresh_tokens=store)
    tokens = TokenService(settings, kms)
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    app.include_router(
        build_identity_router(settings, AnyoneHooks(), stores, tokens=tokens, kms_client=kms, limiter_enabled=False)
    )
    return Service(app, kms, store, SessionService(settings, store), tokens, settings.cookie_name)


@pytest.fixture
def service() -> Service:
    """The app with a working signing key."""
    return build(FakeKms())


def assert_left_alone(response: Response) -> None:
    """Check a sign-out succeeded without touching the cookie."""
    assert response.status_code == 200, response.text
    assert response.json()["signed_out"] is True
    assert response.json().get("partial", False) is False
    assert "set-cookie" not in response.headers


def assert_cleared(response: Response) -> None:
    """Check a sign-out succeeded and cleared the cookie."""
    assert response.status_code == 200, response.text
    assert response.json()["signed_out"] is True
    assert response.json().get("partial", False) is False
    assert "Max-Age=0" in response.headers["set-cookie"]


def assert_unfinished(response: Response) -> None:
    """Check a sign-out reported its failure and kept the cookie for a repeat."""
    assert response.status_code == 503, response.text
    assert response.json()["error_code"] == "SIGN_OUT_INCOMPLETE"
    assert "signed_out" not in response.text
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("route", ROUTES)
def test_another_accounts_cookie_and_session_survive(service: Service, route: str) -> None:
    """Alice's tab ends her own session, and Bob can still refresh."""
    alice, bob = service.sessions.start_family("alice"), service.sessions.start_family("bob")
    assert_left_alone(service.post(route, cookie=bob.token, bearer=service.token("alice", alice)))
    assert not service.live(alice)
    assert service.post("/refresh", cookie=bob.token).status_code == 200


def test_an_expired_token_still_says_whose_tab_it_is(service: Service) -> None:
    """A tab left open past its token's life ends only its own session."""
    alice, bob = service.sessions.start_family("alice"), service.sessions.start_family("bob")
    expired = service.token("alice", alice, age=86_400)
    assert_left_alone(service.post("/logout", cookie=bob.token, bearer=expired))
    assert not service.live(alice)
    assert service.live(bob)


def test_sign_out_everywhere_still_needs_an_unexpired_token(service: Service) -> None:
    """An expired token authorises nothing."""
    alice, bob = service.sessions.start_family("alice"), service.sessions.start_family("bob")
    response = service.post("/logout-all", cookie=bob.token, bearer=service.token("alice", alice, age=86_400))
    assert response.status_code == 401
    assert service.live(alice)
    assert service.live(bob)


@pytest.mark.parametrize("route", ROUTES)
def test_another_accounts_revoked_cookie_is_still_not_cleared(service: Service, route: str) -> None:
    """Whose cookie it is does not depend on whether its session is live."""
    bob = service.sessions.start_family("bob")
    service.sessions.revoke_presented(bob.token)
    assert_left_alone(service.post(route, cookie=bob.token, bearer=service.token("alice")))


@pytest.mark.parametrize("age", [0, 86_400])
def test_the_tabs_older_session_ends_with_the_cookies(service: Service, age: int) -> None:
    """Signing out ends both sessions the request names, and no other session of the account."""
    tab, cookie, phone = (service.sessions.start_family("alice") for _ in range(3))
    assert_cleared(service.post("/logout", cookie=cookie.token, bearer=service.token("alice", tab, age=age)))
    assert not service.live(cookie)
    assert not service.live(tab)
    assert service.live(phone)


def test_sign_out_everywhere_ends_every_session_of_the_account(service: Service) -> None:
    """Another account's cookie changes neither what ends nor who stays signed in."""
    tab, phone, bob = (service.sessions.start_family(user) for user in ("alice", "alice", "bob"))
    assert_left_alone(service.post("/logout-all", cookie=bob.token, bearer=service.token("alice", tab)))
    assert not service.live(tab)
    assert not service.live(phone)
    assert service.live(bob)


@pytest.mark.parametrize(("failing", "keeps_cookie"), [("tab", True), ("tab", False), ("cookie", True)])
def test_a_half_finished_sign_out_is_a_503_that_can_be_repeated(
    service: Service, failing: str, keeps_cookie: bool
) -> None:
    """One failure stops neither the other session from ending nor a repeat from finishing."""
    sessions = {name: service.sessions.start_family("alice") for name in ("tab", "cookie")}
    other = "cookie" if failing == "tab" else "tab"
    service.store.failing_families = {sessions[failing].family_id}

    first = service.post("/logout", cookie=sessions["cookie"].token, bearer=service.token("alice", sessions["tab"]))

    assert_unfinished(first)
    assert service.live(sessions[failing])
    assert not service.live(sessions[other])

    service.store.failing_families = set()
    expired = service.token("alice", sessions["tab"], age=86_400)
    assert_cleared(service.post("/logout", cookie=sessions["cookie"].token if keeps_cookie else "", bearer=expired))
    assert not service.live(sessions[failing])


def test_signing_out_twice_succeeds_twice(service: Service) -> None:
    """A session that has already ended counts as signed out."""
    alice = service.sessions.start_family("alice")
    bearer = service.token("alice", alice)
    for cookie in (alice.token, alice.token, ""):
        assert_cleared(service.post("/logout", cookie=cookie, bearer=bearer))
    assert not service.live(alice)


def test_a_store_that_cannot_look_the_session_up_is_a_503(service: Service) -> None:
    """Being unable to check whose session it is does not read as having ended it."""
    alice, bob = service.sessions.start_family("alice"), service.sessions.start_family("bob")
    service.store.lists_users = False
    assert_unfinished(service.post("/logout", cookie=bob.token, bearer=service.token("alice", alice)))
    assert service.live(alice)
    assert_cleared(service.post("/logout", cookie=alice.token, bearer=service.token("alice", alice)))
    assert not service.live(alice)


@pytest.mark.parametrize("route", ROUTES)
def test_an_unknown_cookie_is_cleared(service: Service, route: str) -> None:
    """A cookie nobody owns is not another account's."""
    assert_cleared(service.post(route, cookie="unknown", bearer=service.token("alice")))


def test_tokens_that_name_no_browser_session_count_as_signed_out(service: Service) -> None:
    """Without a trustworthy account the cookie decides, as it always has."""
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    bearers = {
        "missing": "",
        "malformed": "not-a-token",
        "badly signed": service.signed(stranger),
        "unknown kid": service.signed(stranger, kid="forged"),
        "other type": service.signed(typ="mfa_ticket"),
        "no type": service.signed(typ=None),
        "other issuer": service.signed(iss="https://other.example.com"),
        "other audience": service.signed(aud="other"),
        "not yet valid": service.signed(nbf=now + 3600),
        "device": service.token("alice", grant="device", client_id="cli"),
        "client": service.token("alice", client_id="cli"),
    }
    assert service.tokens.identify_expired_session_for_sign_out(service.signed())["sub"] == "alice"
    for name, bearer in bearers.items():
        bob = service.sessions.start_family("bob")
        assert_cleared(service.post("/logout", cookie=bob.token, bearer=bearer))
        assert not service.live(bob), name


def test_a_token_naming_someone_elses_session_ends_nothing(service: Service) -> None:
    """The session a token names is ended only when it belongs to the token's account."""
    bob, carol = service.sessions.start_family("bob"), service.sessions.start_family("carol")
    assert_left_alone(service.post("/logout", cookie=bob.token, bearer=service.token("alice", carol)))
    assert service.live(bob)
    assert service.live(carol)


@pytest.mark.parametrize(("route", "status"), [("/logout", 503), ("/logout-all", 500)])
def test_a_failed_revocation_is_not_reported_as_signed_out(service: Service, route: str, status: int) -> None:
    """A store that cannot revoke answers an error."""
    alice, bob = service.sessions.start_family("alice"), service.sessions.start_family("bob")
    service.store.failing = True
    response = service.post(route, cookie=bob.token, bearer=service.token("alice", alice))
    assert response.status_code == status
    assert "signed_out" not in response.text
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("route", ROUTES)
def test_the_cookies_record_is_read_once(service: Service, route: str) -> None:
    """Comparing accounts and revoking share one read."""
    cookie = service.sessions.start_family("alice")
    bearer = service.token("alice")
    service.store.reads = 0
    service.post(route, cookie=cookie.token, bearer=bearer)
    assert service.store.reads == 1


def test_forged_key_ids_load_each_signing_key_once(service: Service) -> None:
    """Made-up key ids cannot make the route call KMS for every request."""
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    service.kms.loads = 0
    for number in range(5):
        assert_cleared(service.post("/logout", bearer=service.signed(stranger, kid=f"forged-{number}")))
    assert service.kms.loads <= 1


def test_a_key_that_will_not_load_is_a_503_until_it_does(monkeypatch: pytest.MonkeyPatch) -> None:
    """A token that cannot be checked ends nothing, and the repeat ends its own session only."""
    service = build(FakeKms())
    clock = [1000.0]
    monkeypatch.setattr("webbpulse.identity.service.time.monotonic", lambda: clock[0])
    alice, bob = service.sessions.start_family("alice"), service.sessions.start_family("bob")
    bearer = service.token("alice", alice)
    service.kms.broken = True
    service.kms.loads = 0
    for _ in range(3):
        assert_unfinished(service.post("/logout", cookie=bob.token, bearer=bearer))
    service.kms.broken = False
    assert_unfinished(service.post("/logout", cookie=bob.token, bearer=bearer))
    assert service.kms.loads == 1
    assert service.live(alice)
    assert service.live(bob)

    clock[0] += SIGN_OUT_KEY_RETRY_SECONDS
    assert_left_alone(service.post("/logout", cookie=bob.token, bearer=bearer))
    assert not service.live(alice)
    assert service.live(bob)


def test_an_unreadable_bearer_still_signs_the_cookie_out_while_no_key_loads() -> None:
    """Only a token that might be this service's own waits for the key."""
    service = build(FakeKms())
    service.kms.broken = True
    wrong_algorithm = jwt.encode({"sub": "alice"}, "k" * 32, algorithm="HS256", headers={"kid": "any"})
    for bearer in ("", "not-a-token", wrong_algorithm):
        bob = service.sessions.start_family("bob")
        assert_cleared(service.post("/logout", cookie=bob.token, bearer=bearer))
        assert not service.live(bob)


def test_a_loaded_key_still_answers_while_another_will_not_load() -> None:
    """The active key's tokens are checked as usual when a retired key cannot load."""
    service = build(FakeKms(), signing_key_arns=[KEY_ID, RETIRED_KEY_ID])
    service.kms.unloadable = {RETIRED_KEY_ID}
    alice, bob = service.sessions.start_family("alice"), service.sessions.start_family("bob")

    assert_left_alone(service.post("/logout", cookie=bob.token, bearer=service.token("alice", alice)))
    assert not service.live(alice)

    assert_unfinished(service.post("/logout", cookie=bob.token, bearer=service.signed(kid="retired")))
    assert service.live(bob)
