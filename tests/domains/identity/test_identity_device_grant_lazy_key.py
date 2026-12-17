"""Building the device grant router reads no secret; the first device request resolves the key once."""

from __future__ import annotations

import base64
import json
import logging
import os
from typing import TYPE_CHECKING, Any

import botocore.client
import botocore.session
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from webbpulse.identity import (
    DEVICE_CODE_PATH,
    DEVICE_GRANTS_PATH,
    DEVICE_TOKEN_PATH,
    BaseIdentityHooks,
    DeviceGrantStores,
    IdentitySettings,
    IdentityStores,
    InMemoryCredentialStore,
    InMemoryDeviceCodeStore,
    InMemoryDeviceGrantStore,
    InMemoryRefreshTokenStore,
    TokenService,
    build_identity_router,
    identity_prefix,
)
from webbpulse.security import reset_secret_cache

if TYPE_CHECKING:
    from collections.abc import Iterator

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
ISSUER = "https://api.staging.example.com/api/auth"
SECRET_ARN = "arn:aws:secretsmanager:us-west-2:111122223333:secret:app-secrets"
CLIENT = "wp-tf"
MASTER_KEY = base64.b64encode(os.urandom(32)).decode("ascii")


class AwsRecorder:
    """Stands in for every botocore API call and client build, recording each one."""

    def __init__(self, secret: dict[str, str]) -> None:
        """Serve `secret` as the app secret.

        Args:
            secret: The JSON object `GetSecretValue` answers with.
        """
        self.secret = secret
        self.calls: list[str] = []
        self.clients: list[str] = []

    def make_api_call(self, operation: str, params: dict[str, Any]) -> dict[str, Any]:
        """Record one API call and answer it.

        Args:
            operation: The botocore operation name.
            params: The call's parameters.

        Returns:
            A `GetSecretValue` shaped response.
        """
        self.calls.append(operation)
        return {"ARN": params.get("SecretId", ""), "SecretString": json.dumps(self.secret)}


class Hooks(BaseIdentityHooks):
    """Hooks whose one user may sign in."""

    def load_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        """Every user id resolves.

        Args:
            user_id: The user to load.

        Returns:
            A minimal verified user.
        """
        return {"id": user_id, "email": "person@example.com", "email_verified": True}

    def may_authenticate(self, user: Any) -> None:
        """Every user who loads may sign in.

        Args:
            user: The loaded user.
        """


@pytest.fixture
def recorder(aws_credentials: None, monkeypatch: pytest.MonkeyPatch) -> Iterator[AwsRecorder]:
    """Route every botocore call and client build through a recorder, with an app secret ARN set.

    Args:
        aws_credentials: Fake credentials, so no real account is reachable.
        monkeypatch: Patches botocore and the environment for the test.

    Yields:
        The recorder, serving an app secret that holds the master key.
    """
    recorded = AwsRecorder({"mfa_master_key": MASTER_KEY})
    real_create_client = botocore.session.Session.create_client

    def create_client(session: botocore.session.Session, service_name: str, *args: Any, **kwargs: Any) -> Any:
        """Record the client build, then build it."""
        recorded.clients.append(service_name)
        return real_create_client(session, service_name, *args, **kwargs)

    def make_api_call(_client: Any, operation: str, params: dict[str, Any]) -> dict[str, Any]:
        """Send the call to the recorder."""
        return recorded.make_api_call(operation, params)

    monkeypatch.setattr(botocore.session.Session, "create_client", create_client)
    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", make_api_call)
    monkeypatch.setenv("APP_SECRETS_ARN", SECRET_ARN)
    monkeypatch.delenv("IDENTITY_TOTP_MASTER_KEY", raising=False)
    reset_secret_cache()
    yield recorded
    reset_secret_cache()


def _settings() -> IdentitySettings:
    """Settings with the device grant on and no master key configured, as deployed products run.

    Returns:
        The identity settings.
    """
    return IdentitySettings(
        environment="test",
        issuer=ISSUER,
        audience="webbpulse-staging",
        signing_key_arns=[KEY_A],
        product_name="Terraform",
        device_grant_enabled=True,
        device_clients={CLIENT: "wp-tf CLI"},
        device_scopes_supported=["runs:read"],
        device_login_url="https://app.staging.example.com/login",
        totp_master_key="",
    )


def _build_app(fake_kms: Any) -> tuple[FastAPI, str]:
    """Build the identity router with the device grant mounted.

    Args:
        fake_kms: A locally signing KMS stand-in.

    Returns:
        The app and the prefix the identity routes are mounted under.
    """
    settings = _settings()
    app = FastAPI()
    app.include_router(
        build_identity_router(
            settings,
            Hooks(),
            IdentityStores(credentials=InMemoryCredentialStore(), refresh_tokens=InMemoryRefreshTokenStore()),
            tokens=TokenService(settings, fake_kms),
            device_grant_stores=DeviceGrantStores(codes=InMemoryDeviceCodeStore(), grants=InMemoryDeviceGrantStore()),
            limiter_enabled=False,
        )
    )
    return app, identity_prefix(settings)


def test_building_the_router_makes_no_aws_call(recorder: AwsRecorder, fake_kms: Any) -> None:
    """Router build reads no secret and builds no client, so a cold start pays nothing for it."""
    _build_app(fake_kms)
    assert recorder.calls == []
    assert recorder.clients == []


def test_the_first_request_resolves_the_key_exactly_once(recorder: AwsRecorder, fake_kms: Any) -> None:
    """The first device request reads the app secret once, and later requests reuse the key."""
    app, prefix = _build_app(fake_kms)
    client = TestClient(app)
    first = client.post(f"{prefix}{DEVICE_CODE_PATH}", data={"client_id": CLIENT})
    assert first.status_code == 200, first.text
    assert recorder.calls == ["GetSecretValue"]
    second = client.post(f"{prefix}{DEVICE_CODE_PATH}", data={"client_id": CLIENT})
    assert second.status_code == 200, second.text
    assert recorder.calls == ["GetSecretValue"]


def test_a_missing_key_fails_the_first_request_clearly(
    recorder: AwsRecorder, fake_kms: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """With no master key the router still builds, and the first request answers 500 and logs why."""
    recorder.secret = {"OTHER": "value"}
    app, prefix = _build_app(fake_kms)
    assert recorder.calls == []
    client = TestClient(app)
    with caplog.at_level(logging.ERROR, logger="webbpulse.identity.device_grant"):
        response = client.post(f"{prefix}{DEVICE_CODE_PATH}", data={"client_id": CLIENT})
    assert response.status_code == 500
    assert response.json() == {
        "error": "server_error",
        "error_description": "Device login is not configured on this server.",
    }
    assert any("no master key was found" in record.getMessage() for record in caplog.records)
    polled = client.post(f"{prefix}{DEVICE_TOKEN_PATH}", data={"grant_type": "refresh_token", "refresh_token": "x"})
    assert polled.status_code == 500


def test_routes_that_need_no_key_still_answer_without_one(recorder: AwsRecorder, fake_kms: Any) -> None:
    """Listing device logins needs no master key, so a missing one does not take it down."""
    recorder.secret = {}
    app, prefix = _build_app(fake_kms)
    response = TestClient(app).get(f"{prefix}{DEVICE_GRANTS_PATH}")
    assert response.status_code == 401
    assert recorder.calls == []
