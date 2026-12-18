"""Tests for the `session_payload` hook: a product's `user` and `boot` data on token responses (PLAT-780).

Each success path that sets the refresh cookie carries the payload: sign-up, login, the
MFA second leg, refresh and the desktop handoff exchange. A refused request carries none,
and a payload with any key but `user` and `boot` fails loudly.
"""

from __future__ import annotations

import base64
import time
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import FastAPI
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
    SESSION_PAYLOAD_KEYS,
    AuthenticationRefused,
    BaseIdentityHooks,
    CredentialRecord,
    IdentitySettings,
    IdentityStores,
    InMemoryCredentialStore,
    InMemoryIdentityTokenStore,
    InMemoryRecoveryCodeStore,
    InMemoryRefreshTokenStore,
    InMemoryTotpFactorStore,
    SessionPayload,
    SessionPayloadHooks,
    SessionPayloadRejected,
    TokenService,
    build_identity_router,
    identity_prefix,
    merge_session_payload,
    normalise_password,
)
from webbpulse.identity import totp as totp_module
from webbpulse.identity.flows import PASSWORD_CREDENTIAL_TYPE
from webbpulse.identity.mfa import AMR_PASSWORD, MfaService
from webbpulse.identity.oauth import new_pkce_verifier, pkce_challenge
from webbpulse.identity.sessions import SessionService

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from pydantic import JsonValue

    from webbpulse.testing import FakeKms

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
ISSUER = "https://api.staging.example.com/api/auth"
AUDIENCE = "webbpulse-staging"
SCHEME = "exampleapp"
MASTER_KEY = base64.b64encode(bytes(range(32))).decode("ascii")
PASSWORD = "correct horse battery staple"
EMAIL = "person@example.com"
USER_ID = "user-0001"
TOKEN_KEYS = ["access_token", "token_type", "expires_in"]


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


class PlainHooks(BaseIdentityHooks):
    """An in-memory product with no `session_payload` of its own."""

    def __init__(self) -> None:
        """Start with no users and nobody refused."""
        self.users: dict[str, dict[str, Any]] = {}
        self.refused: set[str] = set()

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
        """Refuse a user the test marked as refused."""
        if user["id"] in self.refused:
            msg = "This account is disabled."
            raise AuthenticationRefused(msg, error_code="ACCOUNT_DISABLED")

    def create_user(self, *, email: str, attributes: Mapping[str, Any]) -> Mapping[str, Any]:
        """Create a user for a registration."""
        return self.add(email, user_id=f"user-{len(self.users) + 1:04d}")


class PayloadHooks(PlainHooks):
    """A product that returns its user and boot data, counting each call."""

    def __init__(self) -> None:
        """Start with no calls and the default payload."""
        super().__init__()
        self.calls: list[str] = []
        self.override: dict[str, JsonValue] | None = None
        self.failure: Exception | None = None

    def session_payload(self, user: Mapping[str, Any]) -> SessionPayload | None:
        """The user's own profile and a boot blob, the test's override, or the test's failure."""
        self.calls.append(str(user["id"]))
        if self.failure is not None:
            raise self.failure
        if self.override is not None:
            return self.override  # type: ignore[return-value]
        return {"user": {"id": user["id"], "name": user["name"]}, "boot": {"teams": ["core"], "flags": {"beta": True}}}


def expected_payload(user_id: str) -> dict[str, Any]:
    """The `user` and `boot` keys `PayloadHooks` adds for a user.

    Args:
        user_id: The signed-in user's id.

    Returns:
        The two keys as they appear in the response body.
    """
    return {"user": {"id": user_id, "name": "Person"}, "boot": {"teams": ["core"], "flags": {"beta": True}}}


class Harness:
    """An app with every token-issuing route mounted over in-memory stores."""

    def __init__(self, fake_kms: FakeKms, hooks: PlainHooks) -> None:
        """Mount the identity router with TOTP and the desktop handoff enabled.

        Args:
            fake_kms: The shared fake KMS client.
            hooks: The product hooks under test.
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
        self.hooks = hooks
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
                hooks,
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

    def login(self) -> Any:
        """Sign in with the seeded password.

        Returns:
            The login response.
        """
        return self.client.post(self.url(LOGIN_PATH), json={"email": EMAIL, "password": PASSWORD})

    def enrol_totp(self) -> str:
        """Enrol and activate a TOTP factor for the seeded user.

        Returns:
            The factor's seed.
        """
        service = MfaService(self.settings, self.stores, self.tokens)
        enrolment = service.begin_enrolment(USER_ID, account_name=EMAIL)
        service.confirm_enrolment(USER_ID, totp_module.generate_code(enrolment.secret, step=totp_module.current_step()))
        return enrolment.secret

    def families(self, user_id: str = USER_ID) -> set[str]:
        """The ids of the user's live session families.

        Args:
            user_id: The user whose families to list.

        Returns:
            Every family id the session list would show.
        """
        sessions = SessionService(self.settings, self.refresh_tokens).list_for_user(user_id)
        return {session.family_id for session in sessions}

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

    def handoff(self) -> Any:
        """Mint a desktop handoff code from a browser session and exchange it.

        Returns:
            The exchange response.
        """
        verifier = new_pkce_verifier()
        minted = self.client.post(
            self.url(DESKTOP_HANDOFF_PATH),
            json={"code_challenge": pkce_challenge(verifier), "code_challenge_method": "S256", "scheme": SCHEME},
            headers=self.browser_headers(),
        )
        assert minted.status_code == 200, minted.text
        return self.client.post(
            self.url(DESKTOP_HANDOFF_EXCHANGE_PATH),
            json={"code": minted.json()["code"], "code_verifier": verifier, "scheme": SCHEME},
        )


@pytest.fixture
def plain(fake_kms: FakeKms) -> Harness:
    """A harness whose hooks have no payload.

    Args:
        fake_kms: The shared fake KMS client.

    Returns:
        The harness.
    """
    return Harness(fake_kms, PlainHooks())


@pytest.fixture
def harness(fake_kms: FakeKms) -> Harness:
    """A harness whose hooks return `user` and `boot`.

    Args:
        fake_kms: The shared fake KMS client.

    Returns:
        The harness.
    """
    return Harness(fake_kms, PayloadHooks())


def payload_hooks(harness: Harness) -> PayloadHooks:
    """The harness's hooks, narrowed to the payload fake.

    Args:
        harness: A harness built with `PayloadHooks`.

    Returns:
        The hooks.
    """
    assert isinstance(harness.hooks, PayloadHooks)
    return harness.hooks


class TestWithoutTheHook:
    """A product that returns no payload gets the token body it always had."""

    def test_login_and_refresh_bodies_hold_the_tokens_alone(self, plain: Harness) -> None:
        """The keys, in order, are exactly the token envelope."""
        plain.seed()
        login = plain.login()
        assert login.status_code == 200, login.text
        assert list(login.json()) == TOKEN_KEYS
        refreshed = plain.client.post(plain.url(REFRESH_PATH))
        assert refreshed.status_code == 200, refreshed.text
        assert list(refreshed.json()) == TOKEN_KEYS

    def test_registration_body_is_unchanged(self, plain: Harness) -> None:
        """Sign-up keeps `registered` and the flow's own `user_id`, and nothing more."""
        response = plain.client.post(plain.url(REGISTER_PATH), json={"email": EMAIL, "password": PASSWORD})
        assert response.status_code == 201, response.text
        assert list(response.json()) == ["registered", *TOKEN_KEYS, "user_id"]

    def test_merging_no_payload_returns_an_equal_body_in_the_same_order(self) -> None:
        """`None` and an empty payload leave the body exactly as it was."""
        body = {"access_token": "a", "token_type": "Bearer", "expires_in": 900}
        payloads: tuple[Mapping[str, Any] | None, ...] = (None, {})
        for payload in payloads:
            merged = merge_session_payload(body, payload)
            assert merged == body
            assert list(merged) == list(body)
            assert merged is not body

    def test_the_base_class_satisfies_the_protocol_with_no_payload(self) -> None:
        """`BaseIdentityHooks` answers the hook with `None`, so upgrading changes nothing."""
        hooks = PlainHooks()
        assert isinstance(hooks, SessionPayloadHooks)
        assert hooks.session_payload({"id": USER_ID}) is None


class TestWithTheHook:
    """Every accepted token response carries `user` and `boot`, built once."""

    def test_login_carries_the_payload(self, harness: Harness) -> None:
        """The token keys come first and are untouched; `user` and `boot` follow."""
        harness.seed()
        response = harness.login()
        assert response.status_code == 200, response.text
        body = response.json()
        assert list(body) == [*TOKEN_KEYS, "user", "boot"]
        assert {key: body[key] for key in SESSION_PAYLOAD_KEYS} == expected_payload(USER_ID)
        assert body["token_type"] == "Bearer"
        assert harness.tokens.verify_access_token(body["access_token"], audience=AUDIENCE)["sub"] == USER_ID
        assert payload_hooks(harness).calls == [USER_ID]

    def test_refresh_carries_the_payload(self, harness: Harness) -> None:
        """One round trip restores the session, the user and the boot data."""
        harness.seed()
        assert harness.login().status_code == 200
        payload_hooks(harness).calls.clear()
        response = harness.client.post(harness.url(REFRESH_PATH))
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["user"] == expected_payload(USER_ID)["user"]
        assert body["boot"] == expected_payload(USER_ID)["boot"]
        assert "refresh_token" not in body
        assert payload_hooks(harness).calls == [USER_ID]

    def test_registration_carries_the_payload(self, harness: Harness) -> None:
        """Sign-up's body keeps `registered` and `user_id` and adds `user` and `boot`."""
        response = harness.client.post(harness.url(REGISTER_PATH), json={"email": EMAIL, "password": PASSWORD})
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["registered"] is True
        assert body["user"] == {"id": body["user_id"], "name": "Person"}
        assert body["boot"] == expected_payload(USER_ID)["boot"]
        assert len(payload_hooks(harness).calls) == 1

    def test_mfa_completion_carries_the_payload_and_the_challenge_does_not(self, harness: Harness) -> None:
        """The challenge leg holds no payload; the accepted second leg does."""
        harness.seed()
        seed = harness.enrol_totp()
        challenge = harness.login()
        assert challenge.status_code == 200, challenge.text
        assert challenge.json()["mfa_required"] is True
        assert "user" not in challenge.json()
        assert "boot" not in challenge.json()
        assert payload_hooks(harness).calls == []

        code = totp_module.generate_code(seed, step=totp_module.current_step() + 1)
        response = harness.client.post(
            harness.url(LOGIN_TOTP_PATH), json={"mfa_ticket": challenge.json()["mfa_ticket"], "code": code}
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert {key: body[key] for key in SESSION_PAYLOAD_KEYS} == expected_payload(USER_ID)
        assert body["access_token"]
        assert payload_hooks(harness).calls == [USER_ID]

    def test_desktop_handoff_carries_the_payload(self, harness: Harness) -> None:
        """The exchange answers like a login, payload included."""
        harness.seed()
        response = harness.handoff()
        assert response.status_code == 200, response.text
        body = response.json()
        assert {key: body[key] for key in SESSION_PAYLOAD_KEYS} == expected_payload(USER_ID)
        assert payload_hooks(harness).calls == [USER_ID]

    def test_an_empty_payload_leaves_the_body_unchanged(self, harness: Harness) -> None:
        """A product with nothing to add for a user leaves the token body as it was."""
        harness.seed()
        hooks = payload_hooks(harness)
        hooks.override = {}
        response = harness.login()
        assert response.status_code == 200, response.text
        assert list(response.json()) == TOKEN_KEYS


class TestRefusedRequests:
    """A refused refresh or login never reaches the hook and carries nothing."""

    def test_a_refresh_with_no_cookie_carries_no_payload(self, harness: Harness) -> None:
        """No session, a 401, and no hook call."""
        response = harness.client.post(harness.url(REFRESH_PATH))
        assert response.status_code == 401
        assert "user" not in response.json()
        assert "boot" not in response.json()
        assert payload_hooks(harness).calls == []

    def test_a_refresh_with_an_unknown_token_carries_no_payload(self, harness: Harness) -> None:
        """A forged or revoked cookie is refused before the hook runs."""
        harness.client.cookies.set(harness.settings.cookie_name, "not-a-real-token")
        response = harness.client.post(harness.url(REFRESH_PATH))
        assert response.status_code == 401
        assert "user" not in response.json()
        assert payload_hooks(harness).calls == []

    def test_a_refresh_refused_by_policy_carries_no_payload(self, harness: Harness) -> None:
        """`may_authenticate` refusing on refresh revokes the family and adds nothing."""
        harness.seed()
        assert harness.login().status_code == 200
        hooks = payload_hooks(harness)
        hooks.calls.clear()
        hooks.refused.add(USER_ID)
        response = harness.client.post(harness.url(REFRESH_PATH))
        assert response.status_code == 401
        assert "user" not in response.json()
        assert hooks.calls == []

    def test_a_wrong_password_carries_no_payload(self, harness: Harness) -> None:
        """A refused login never reaches the hook."""
        harness.seed()
        response = harness.client.post(harness.url(LOGIN_PATH), json={"email": EMAIL, "password": "wrong password"})
        assert response.status_code == 401
        assert "user" not in response.json()
        assert payload_hooks(harness).calls == []


class TestRefusedKeys:
    """Only `user` and `boot` are accepted, and nothing the body holds can be replaced."""

    @pytest.mark.parametrize(
        "key",
        ["access_token", "token_type", "expires_in", "refresh_token", "mfa_ticket", "mfa_required", "factors", "theme"],
    )
    def test_a_reserved_or_unknown_key_is_refused_at_merge(self, key: str) -> None:
        """Any key but `user` and `boot` raises, naming the key."""
        body = {"access_token": "a", "token_type": "Bearer", "expires_in": 900}
        with pytest.raises(SessionPayloadRejected, match=key):
            merge_session_payload(body, {"user": {}, key: "x"})

    def test_a_payload_key_the_body_already_holds_is_refused(self) -> None:
        """Even an accepted key may not replace one the flow already put in the body."""
        with pytest.raises(SessionPayloadRejected, match="user"):
            merge_session_payload({"access_token": "a", "user": "flow"}, {"user": "product"})

    def test_an_unknown_key_fails_the_login_rather_than_reaching_the_caller(self, harness: Harness) -> None:
        """A hook that tries to replace the token is a product bug and fails the request."""
        harness.seed()
        payload_hooks(harness).override = {"user": {}, "access_token": "forged"}
        with pytest.raises(SessionPayloadRejected, match="access_token"):
            harness.login()

    def test_an_unknown_key_fails_the_refresh(self, harness: Harness) -> None:
        """The same refusal applies on refresh."""
        harness.seed()
        assert harness.login().status_code == 200
        payload_hooks(harness).override = {"boot": {}, "settings": {"x": 1}}
        with pytest.raises(SessionPayloadRejected, match="settings"):
            harness.client.post(harness.url(REFRESH_PATH))


class HookBroken(RuntimeError):
    """The failure a broken `session_payload` hook raises in these tests."""


def break_hook(harness: Harness, failure: str) -> type[Exception]:
    """Make the harness's hook fail the way a test names.

    Args:
        harness: A harness built with `PayloadHooks`.
        failure: `raises` for a hook that throws, `rejected` for one that returns a refused key.

    Returns:
        The exception the request is expected to raise.
    """
    hooks = payload_hooks(harness)
    if failure == "raises":
        hooks.failure = HookBroken("product bug")
        return HookBroken
    hooks.override = {"user": {}, "theme": "dark"}
    return SessionPayloadRejected


class TestNoOrphanedFamily:
    """A failing hook leaves no session family that nobody holds the token for (PLAT-784)."""

    @pytest.mark.parametrize("failure", ["raises", "rejected"])
    def test_a_failed_login_starts_no_family(self, harness: Harness, failure: str) -> None:
        """The hook runs before the family is stored, so the login leaves nothing behind."""
        harness.seed()
        expected = break_hook(harness, failure)
        with pytest.raises(expected):
            harness.login()
        assert harness.families() == set()

    @pytest.mark.parametrize("failure", ["raises", "rejected"])
    def test_a_failed_registration_starts_no_family(self, harness: Harness, failure: str) -> None:
        """Sign-up's first session is never stored when the hook fails."""
        expected = break_hook(harness, failure)
        with pytest.raises(expected):
            harness.client.post(harness.url(REGISTER_PATH), json={"email": EMAIL, "password": PASSWORD})
        assert harness.families() == set()

    @pytest.mark.parametrize("failure", ["raises", "rejected"])
    def test_a_failed_mfa_completion_starts_no_family(self, harness: Harness, failure: str) -> None:
        """The second leg stores no family when the hook fails."""
        harness.seed()
        seed = harness.enrol_totp()
        challenge = harness.login()
        assert challenge.status_code == 200, challenge.text
        expected = break_hook(harness, failure)
        code = totp_module.generate_code(seed, step=totp_module.current_step() + 1)
        with pytest.raises(expected):
            harness.client.post(
                harness.url(LOGIN_TOTP_PATH), json={"mfa_ticket": challenge.json()["mfa_ticket"], "code": code}
            )
        assert harness.families() == set()

    @pytest.mark.parametrize("failure", ["raises", "rejected"])
    def test_a_failed_desktop_handoff_starts_no_family(self, harness: Harness, failure: str) -> None:
        """Only the browser's own family survives an exchange whose hook fails."""
        harness.seed()
        expected = break_hook(harness, failure)
        with pytest.raises(expected):
            harness.handoff()
        assert len(harness.families()) == 1

    @pytest.mark.parametrize("failure", ["raises", "rejected"])
    def test_a_failed_refresh_revokes_the_family(self, harness: Harness, failure: str) -> None:
        """The rotation already happened, so the family whose new token was lost is revoked."""
        harness.seed()
        assert harness.login().status_code == 200
        assert len(harness.families()) == 1
        expected = break_hook(harness, failure)
        with pytest.raises(expected):
            harness.client.post(harness.url(REFRESH_PATH))
        assert harness.families() == set()
