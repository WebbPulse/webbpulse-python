"""Every identity token response forbids caching, as RFC 6749 section 5.1 requires (PLAT-785).

Each route that answers with a token sends `Cache-Control: no-store` and `Pragma: no-cache`
on its success and on every refusal, including the 422 FastAPI renders for a body it
cannot read.
"""

from __future__ import annotations

import base64
import time
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

import webbpulse.identity.passwords as passwords
import webbpulse.security as security
from webbpulse.identity import (
    DESKTOP_HANDOFF_EXCHANGE_PATH,
    DESKTOP_HANDOFF_PATH,
    LOGIN_PATH,
    LOGIN_TOTP_PATH,
    REFRESH_PATH,
    REGISTER_PATH,
    STEP_UP_PATH,
    BaseIdentityHooks,
    CredentialRecord,
    IdentitySettings,
    IdentityStores,
    InMemoryCredentialStore,
    InMemoryIdentityTokenStore,
    InMemoryRecoveryCodeStore,
    InMemoryRefreshTokenStore,
    InMemoryTotpFactorStore,
    TokenService,
    build_identity_router,
    identity_prefix,
    normalise_password,
)
from webbpulse.identity import totp as totp_module
from webbpulse.identity.flows import PASSWORD_CREDENTIAL_TYPE
from webbpulse.identity.mfa import AMR_PASSWORD, MfaService
from webbpulse.identity.no_store import no_store_route
from webbpulse.identity.oauth import new_pkce_verifier, pkce_challenge
from webbpulse.identity.sessions import SessionService

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    import httpx2

    from webbpulse.testing import FakeKms

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
ISSUER = "https://api.staging.example.com/api/auth"
AUDIENCE = "webbpulse-staging"
SCHEME = "exampleapp"
MASTER_KEY = base64.b64encode(bytes(range(32))).decode("ascii")
PASSWORD = "correct horse battery staple"
EMAIL = "person@example.com"
USER_ID = "user-0001"


@pytest.fixture(autouse=True)
def cheap_bcrypt(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin bcrypt to its minimum cost for the whole module, so hashing does not dominate.

    Args:
        monkeypatch: Pytest's monkeypatch fixture.

    Yields:
        Nothing; the patch holds for the test.
    """
    real_hash = security.hash_password
    real_needs = security.needs_rehash

    def cheap(password: str, *, rounds: int = 4) -> str:
        """Hash a password at the pinned minimum cost."""
        return real_hash(password, rounds=rounds)

    def needs(hashed: str, *, rounds: int = 4) -> bool:
        """Report whether a hash needs rehashing at the pinned minimum cost."""
        return real_needs(hashed, rounds=rounds)

    monkeypatch.setattr(security, "hash_password", cheap)
    monkeypatch.setattr(security, "needs_rehash", needs)
    monkeypatch.setattr(passwords, "_DUMMY_HASH", None)
    yield


def assert_no_store(response: httpx2.Response) -> None:
    """Assert a response forbids caching with exactly one value for each header.

    Args:
        response: The response under test.
    """
    assert response.headers.get_list("cache-control") == ["no-store"]
    assert response.headers.get_list("pragma") == ["no-cache"]


class Hooks(BaseIdentityHooks):
    """An in-memory product with one seedable user."""

    def __init__(self) -> None:
        """Start with no users."""
        self.users: dict[str, dict[str, Any]] = {}

    def add(self, email: str, *, user_id: str) -> dict[str, Any]:
        """Store a user and return it.

        Args:
            email: The user's address.
            user_id: The user's immutable id.

        Returns:
            The stored user row.
        """
        user: dict[str, Any] = {"id": user_id, "email": email, "email_verified": True, "name": "Person"}
        self.users[user_id] = user
        return user

    def load_user_by_id(self, user_id: str) -> Mapping[str, Any] | None:
        """The user with this id, or None."""
        return self.users.get(user_id)

    def load_user_by_email(self, email: str) -> Mapping[str, Any] | None:
        """The user with this address, case insensitively, or None."""
        return next((user for user in self.users.values() if user["email"] == email.lower()), None)

    def may_authenticate(self, user: Mapping[str, Any]) -> None:
        """Let every user sign in."""

    def create_user(self, *, email: str, attributes: Mapping[str, Any]) -> Mapping[str, Any]:
        """Create a user for a registration."""
        return self.add(email, user_id=f"user-{len(self.users) + 1:04d}")


class Harness:
    """An app with the password, TOTP, step-up and desktop handoff routes over in-memory stores."""

    def __init__(self, fake_kms: FakeKms) -> None:
        """Mount the identity router with TOTP and the desktop handoff enabled.

        Args:
            fake_kms: The shared fake KMS client.
        """
        self.settings = IdentitySettings(
            environment="test",
            issuer=ISSUER,
            audience=AUDIENCE,
            signing_key_arns=[KEY_A],
            email_verification_required=False,
            totp_cipher="secret",
            totp_master_key=MASTER_KEY,
            desktop_handoff_schemes=[SCHEME],
        )
        self.hooks = Hooks()
        self.refresh_tokens = InMemoryRefreshTokenStore()
        self.stores = IdentityStores(
            credentials=InMemoryCredentialStore(),
            refresh_tokens=self.refresh_tokens,
            identity_tokens=InMemoryIdentityTokenStore(),
            totp_factors=InMemoryTotpFactorStore(),
            recovery_codes=InMemoryRecoveryCodeStore(),
        )
        self.tokens = TokenService(self.settings, fake_kms)
        self.prefix = identity_prefix(self.settings)
        app = FastAPI()
        app.include_router(
            build_identity_router(
                self.settings,
                self.hooks,
                self.stores,
                tokens=self.tokens,
                kms_client=fake_kms,
                limiter_enabled=False,
            )
        )
        self.client = TestClient(app, base_url="https://api.example.com")

    def url(self, path: str) -> str:
        """The mounted path.

        Args:
            path: The route's path below the prefix.

        Returns:
            The full path.
        """
        return f"{self.prefix}{path}"

    def seed(self) -> None:
        """An existing account with a stored password."""
        self.hooks.add(EMAIL, user_id=USER_ID)
        self.stores.require_credentials().put(
            CredentialRecord(
                user_id=USER_ID,
                credential_type=PASSWORD_CREDENTIAL_TYPE,
                secret=security.hash_password(normalise_password(PASSWORD)),
            )
        )

    def login(self, password: str = PASSWORD) -> httpx2.Response:
        """Sign in as the seeded user.

        Args:
            password: The password to present.

        Returns:
            The login response.
        """
        return self.client.post(self.url(LOGIN_PATH), json={"email": EMAIL, "password": password})

    def enrol_totp(self) -> str:
        """Enrol and activate a TOTP factor for the seeded user.

        Returns:
            The factor's seed.
        """
        service = MfaService(self.settings, self.stores, self.tokens)
        enrolment = service.begin_enrolment(USER_ID, account_name=EMAIL)
        service.confirm_enrolment(USER_ID, totp_module.generate_code(enrolment.secret, step=totp_module.current_step()))
        return enrolment.secret

    def browser_headers(self) -> dict[str, str]:
        """A signed-in browser's bearer over a real refresh family.

        Returns:
            The `Authorization` header.
        """
        moment = int(time.time()) - 60
        family = SessionService(self.settings, self.refresh_tokens).start_family(
            USER_ID, amr=(AMR_PASSWORD,), auth_time=moment
        )
        token = self.tokens.mint_access_token(
            USER_ID, claims={"auth_time": moment, "amr": [AMR_PASSWORD]}, session_id=family.family_id
        )
        return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def harness(fake_kms: FakeKms) -> Harness:
    """A fresh harness.

    Args:
        fake_kms: The shared fake KMS client.

    Returns:
        The harness.
    """
    return Harness(fake_kms)


class TestSuccessResponses:
    """Each response that carries a token forbids caching."""

    def test_registration(self, harness: Harness) -> None:
        """A sign-up that returns tokens forbids caching."""
        response = harness.client.post(harness.url(REGISTER_PATH), json={"email": EMAIL, "password": PASSWORD})
        assert response.status_code == 201, response.text
        assert response.json()["access_token"]
        assert_no_store(response)

    def test_login(self, harness: Harness) -> None:
        """A password login forbids caching."""
        harness.seed()
        response = harness.login()
        assert response.status_code == 200, response.text
        assert response.json()["access_token"]
        assert_no_store(response)

    def test_refresh(self, harness: Harness) -> None:
        """A refresh that rotates the cookie forbids caching."""
        harness.seed()
        assert harness.login().status_code == 200
        response = harness.client.post(harness.url(REFRESH_PATH))
        assert response.status_code == 200, response.text
        assert response.json()["access_token"]
        assert_no_store(response)

    def test_mfa_challenge_and_completion(self, harness: Harness) -> None:
        """The challenge carrying the MFA ticket and the second leg carrying tokens both forbid caching."""
        harness.seed()
        seed = harness.enrol_totp()
        challenge = harness.login()
        assert challenge.status_code == 200, challenge.text
        assert challenge.json()["mfa_required"] is True
        assert_no_store(challenge)

        code = totp_module.generate_code(seed, step=totp_module.current_step() + 1)
        response = harness.client.post(
            harness.url(LOGIN_TOTP_PATH), json={"mfa_ticket": challenge.json()["mfa_ticket"], "code": code}
        )
        assert response.status_code == 200, response.text
        assert response.json()["access_token"]
        assert_no_store(response)

    def test_step_up(self, harness: Harness) -> None:
        """A password step-up that returns a fresher token forbids caching."""
        harness.seed()
        response = harness.client.post(
            harness.url(STEP_UP_PATH), json={"password": PASSWORD}, headers=harness.browser_headers()
        )
        assert response.status_code == 200, response.text
        assert response.json()["access_token"]
        assert_no_store(response)

    def test_desktop_handoff_mint_and_exchange(self, harness: Harness) -> None:
        """The minted handoff code and the exchange that returns tokens both forbid caching."""
        harness.seed()
        verifier = new_pkce_verifier()
        minted = harness.client.post(
            harness.url(DESKTOP_HANDOFF_PATH),
            json={"code_challenge": pkce_challenge(verifier), "code_challenge_method": "S256", "scheme": SCHEME},
            headers=harness.browser_headers(),
        )
        assert minted.status_code == 200, minted.text
        assert_no_store(minted)

        response = harness.client.post(
            harness.url(DESKTOP_HANDOFF_EXCHANGE_PATH),
            json={"code": minted.json()["code"], "code_verifier": verifier, "scheme": SCHEME},
        )
        assert response.status_code == 200, response.text
        assert response.json()["access_token"]
        assert_no_store(response)


class TestRefusals:
    """A token route forbids caching on its refusals too."""

    def test_a_wrong_password(self, harness: Harness) -> None:
        """A refused login forbids caching."""
        harness.seed()
        response = harness.login("wrong password")
        assert response.status_code == 401, response.text
        assert_no_store(response)

    def test_a_refresh_with_no_cookie(self, harness: Harness) -> None:
        """A refused refresh forbids caching."""
        response = harness.client.post(harness.url(REFRESH_PATH))
        assert response.status_code == 401, response.text
        assert_no_store(response)

    def test_a_step_up_with_no_session(self, harness: Harness) -> None:
        """A step-up with no bearer forbids caching."""
        response = harness.client.post(harness.url(STEP_UP_PATH), json={"password": PASSWORD})
        assert response.status_code == 401, response.text
        assert_no_store(response)

    def test_a_body_fastapi_cannot_read(self, harness: Harness) -> None:
        """The 422 FastAPI renders before the route runs forbids caching."""
        response = harness.client.post(
            harness.url(LOGIN_PATH), content=b"not json", headers={"content-type": "application/json"}
        )
        assert response.status_code == 422, response.text
        assert_no_store(response)


class TestNoStoreRoute:
    """`no_store_route` overrides whatever caching headers the endpoint set."""

    @staticmethod
    def router() -> APIRouter:
        """A router with one no-store route that sets its own, weaker caching headers.

        Returns:
            The router.
        """
        router = APIRouter()

        @no_store_route(router, "/token", methods=("GET",))
        async def token() -> JSONResponse:
            """Answer with a caching header the route must replace."""
            return JSONResponse({"access_token": "t"}, headers={"Cache-Control": "max-age=60", "Pragma": "cache"})

        _ = token
        return router

    def test_an_included_router_replaces_the_endpoint_headers(self) -> None:
        """The route's own caching headers are replaced, not doubled."""
        app = FastAPI()
        app.include_router(self.router(), prefix="/auth")
        response = TestClient(app).get("/auth/token")
        assert response.status_code == 200
        assert_no_store(response)
