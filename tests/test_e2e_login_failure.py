"""Tests for how a refused e2e login fails: at once, naming the user it signed in as."""

from __future__ import annotations

import base64
import json

import httpx
import pytest

from webbpulse.e2e import E2EEnvironment, user_session
from webbpulse.e2e.client import E2EClient
from webbpulse.e2e.ephemeral import Credentials
from webbpulse.e2e.identity import IdentitySession, LoginFailed, login

PASSWORD = "Sup3r-secret-value"
EPHEMERAL = Credentials(email="e2e-run1-gw0@e2e.invalid", password=PASSWORD, user_id="u1", ephemeral=True)
DURABLE = Credentials(email="durable@example.com", password=PASSWORD)


def access_token() -> str:
    """An unsigned JWT naming a subject, which is all the session reads."""
    parts = ({"alg": "RS256"}, {"sub": "u1"})
    encoded = [base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=").decode() for part in parts]
    return ".".join([*encoded, "signature"])


class LoginRoute:
    """A login route answering each attempt with the next status, repeating the last one."""

    def __init__(self, *statuses: int) -> None:
        """Queue the statuses, with no attempt made and nothing slept."""
        self.statuses = list(statuses)
        self.attempts = 0
        self.slept: list[float] = []

    def handle(self, _request: httpx.Request) -> httpx.Response:
        """Answer one login, with a token when the status is 200."""
        status = self.statuses[min(self.attempts, len(self.statuses) - 1)]
        self.attempts += 1
        return httpx.Response(status, json={"access_token": access_token()} if status == 200 else {})

    def client(self) -> E2EClient:
        """An anonymous client over this route that records its waits."""
        return E2EClient(
            base_url="https://api.example.invalid",
            transport=httpx.MockTransport(self.handle),
            per_minute=0,
            sleeper=self.slept.append,
        )


@pytest.fixture
def environment(monkeypatch: pytest.MonkeyPatch) -> E2EEnvironment:
    """A writable environment, which is one that signs in."""
    monkeypatch.setattr(E2EEnvironment, "signs_in", property(lambda _self: True))
    return object.__new__(E2EEnvironment)


def sign_in(environment: E2EEnvironment, route: LoginRoute, credentials: Credentials) -> IdentitySession:
    """Run the `user_session` fixture's body against `route`."""
    return user_session.__wrapped__(environment, route.client(), credentials)  # type: ignore[attr-defined,no-any-return]


class TestEphemeralLogin:
    """A user this run has just created."""

    def test_a_refusal_fails_at_once_naming_the_user(self, environment: E2EEnvironment) -> None:
        """The error names the ephemeral user, not the durable secret, and nothing is retried."""
        route = LoginRoute(401, 200)
        with pytest.raises(LoginFailed) as raised:
            sign_in(environment, route, EPHEMERAL)
        assert route.attempts == 1
        assert route.slept == []
        message = str(raised.value)
        assert f"the ephemeral e2e user {EPHEMERAL.email}" in message
        assert "E2E_USER_PASSWORD" not in message
        assert PASSWORD not in message

    def test_an_accepted_login_opens_the_session(self, environment: E2EEnvironment) -> None:
        """A 200 yields the session of the user the token names."""
        assert sign_in(environment, LoginRoute(200), EPHEMERAL).user_id == "u1"


class TestDurableLogin:
    """A user that existed before the run."""

    def test_a_401_fails_at_once(self, environment: E2EEnvironment) -> None:
        """The refusal names the durable user and the secret to check."""
        route = LoginRoute(401, 200)
        with pytest.raises(LoginFailed) as raised:
            sign_in(environment, route, DURABLE)
        assert route.attempts == 1
        assert route.slept == []
        message = str(raised.value)
        assert "the durable e2e user" in message
        assert "E2E_USER_PASSWORD" in message
        assert PASSWORD not in message

    def test_login_treats_a_user_as_durable_by_default(self) -> None:
        """A direct caller that says nothing about the user gets the durable message."""
        route = LoginRoute(401, 200)
        with pytest.raises(LoginFailed, match="durable e2e user"):
            login(route.client(), DURABLE.email, DURABLE.password)
        assert route.attempts == 1
