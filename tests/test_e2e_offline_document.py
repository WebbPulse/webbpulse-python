"""Tests for building a product's OpenAPI document offline, identity package included.

The builder replaces three product copies of the same environment block, so the contract
is what those copies relied on: the identity routes mount, no KMS client is built, the
production document leaves out the ephemeral user routes, and nothing is left behind in the
environment once the document is built.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator, Mapping
from typing import Any

import pytest
from fastapi import FastAPI

from webbpulse.e2e import build_openapi_document, identity_document_environment
from webbpulse.e2e.document import (
    OFFLINE_ENVIRONMENT_SUFFIX,
    PLACEHOLDER_API_BASE_URL,
    identity_document_settings,
)
from webbpulse.identity import (
    BaseIdentityHooks,
    IdentitySettings,
    IdentityStores,
    InMemoryCredentialStore,
    InMemoryRefreshTokenStore,
    build_identity_router,
    signing_client,
)

STAGING = {"E2E_ENVIRONMENT": "staging", "E2E_API_BASE_URL": "https://api.staging.example.com/"}


@pytest.fixture
def clean_environment(e2e_environment_isolated: None) -> Iterator[None]:
    """Clear `E2E_*` and the variables the builder sets, restoring everything after.

    Args:
        e2e_environment_isolated: The shared fixture that restores the whole environment.

    Yields:
        Nothing; the test runs with none of those variables set.
    """
    for name in identity_document_settings({}):
        os.environ.pop(name, None)
    yield


def identity_app() -> FastAPI:
    """A product app factory that reads its identity settings from the environment.

    Returns:
        An app mounting the identity router, as a product's root does.
    """
    settings = IdentitySettings()  # type: ignore[call-arg]
    stores = IdentityStores(credentials=InMemoryCredentialStore(), refresh_tokens=InMemoryRefreshTokenStore())
    app = FastAPI()
    app.include_router(
        build_identity_router(
            settings,
            BaseIdentityHooks(),
            stores,
            kms_client=signing_client(settings),
            limiter_enabled=False,
        )
    )
    return app


def paths(document: Mapping[str, Any]) -> set[str]:
    """The document's paths.

    Args:
        document: An OpenAPI document.

    Returns:
        Every path it declares.
    """
    return set(document["paths"])


class ExplodingBoto3:
    """A boto3 stand-in that raises on any use, so a hidden KMS client is a loud failure."""

    @staticmethod
    def client(*args: Any, **kwargs: Any) -> Any:
        """Refuse, naming the client asked for.

        Args:
            *args: The client's positional arguments.
            **kwargs: The client's keyword arguments.

        Raises:
            AssertionError: Always.
        """
        msg = f"the offline document build constructed a boto3 client: {args} {sorted(kwargs)}"
        raise AssertionError(msg)


@pytest.mark.usefixtures("clean_environment")
class TestSettings:
    """Tests for the variables the offline build sets."""

    def test_the_issuer_comes_from_the_api_base_url(self) -> None:
        """The issuer is the stage's own, derived the way Terraform renders it."""
        settings = identity_document_settings(STAGING)
        assert settings["IDENTITY_ISSUER"] == "https://api.staging.example.com/api/auth"
        assert settings["IDENTITY_MCP_RESOURCE_URL"] == "https://api.staging.example.com/api/mcp"

    def test_an_explicit_issuer_and_audience_win(self) -> None:
        """`E2E_ISSUER` and `E2E_AUDIENCE` name what the stage actually uses."""
        settings = identity_document_settings(
            {**STAGING, "E2E_ISSUER": "https://auth.example.com/", "E2E_AUDIENCE": "product-staging-api"}
        )
        assert settings["IDENTITY_ISSUER"] == "https://auth.example.com"
        assert settings["IDENTITY_AUDIENCE"] == "product-staging-api"

    def test_no_environment_falls_back_to_a_placeholder_host(self) -> None:
        """A collection with no `E2E_*` still builds, against a host that cannot resolve."""
        settings = identity_document_settings({})
        assert settings["IDENTITY_ISSUER"] == f"{PLACEHOLDER_API_BASE_URL}/api/auth"
        assert settings["APP_ENVIRONMENT"] == "staging"

    def test_the_signer_is_local(self) -> None:
        """A local signer builds no KMS client, so the build needs no AWS credentials."""
        assert identity_document_settings(STAGING)["IDENTITY_SIGNER"] == "local"

    @pytest.mark.parametrize("environment", ["staging", "production"])
    def test_a_deployed_environment_is_suffixed(self, environment: str) -> None:
        """The identity settings refuse the local signer in production, so the name is suffixed.

        Args:
            environment: The stage under test.
        """
        settings = identity_document_settings({**STAGING, "E2E_ENVIRONMENT": environment})
        assert settings["IDENTITY_ENVIRONMENT"] == f"{environment}{OFFLINE_ENVIRONMENT_SUFFIX}"
        assert settings["APP_ENVIRONMENT"] == environment

    @pytest.mark.parametrize("environment", ["local", "test"])
    def test_local_and_test_keep_their_name(self, environment: str) -> None:
        """Only those two allow the plaintext issuer a local stack serves.

        Args:
            environment: The stage under test.
        """
        settings = identity_document_settings({**STAGING, "E2E_ENVIRONMENT": environment})
        assert settings["IDENTITY_ENVIRONMENT"] == environment

    def test_production_turns_the_ephemeral_routes_off(self) -> None:
        """The suffix lifts the router's own production refusal, so the build turns them off."""
        production = identity_document_settings({**STAGING, "E2E_ENVIRONMENT": "production"})
        staging = identity_document_settings(STAGING)
        assert production["IDENTITY_EPHEMERAL_USERS_ENABLED"] == "false"
        assert staging["IDENTITY_EPHEMERAL_USERS_ENABLED"] == "true"

    def test_overrides_win_over_every_default(self) -> None:
        """Product flags come in as overrides and replace a default of the same name."""
        settings = identity_document_settings(
            STAGING,
            IDENTITY_PASSKEYS_ENABLED="true",
            IDENTITY_EPHEMERAL_USERS_ENABLED="false",
        )
        assert settings["IDENTITY_PASSKEYS_ENABLED"] == "true"
        assert settings["IDENTITY_EPHEMERAL_USERS_ENABLED"] == "false"


@pytest.mark.usefixtures("clean_environment")
class TestEnvironment:
    """Tests for the context manager that applies the settings."""

    def test_it_sets_the_variables_inside_the_block(self) -> None:
        """The app factory sees every variable while the block runs."""
        environ = dict(STAGING)
        with identity_document_environment(environ) as applied:
            assert environ["IDENTITY_SIGNER"] == "local"
            assert all(environ[name] == value for name, value in applied.items())

    def test_it_removes_what_was_unset_before(self) -> None:
        """A variable the block introduced is gone afterwards."""
        environ = dict(STAGING)
        with identity_document_environment(environ):
            pass
        assert "IDENTITY_SIGNER" not in environ
        assert environ == STAGING

    def test_it_restores_what_was_set_before(self) -> None:
        """A variable the block replaced gets its old value back."""
        environ = {**STAGING, "IDENTITY_SIGNER": "kms"}
        with identity_document_environment(environ):
            assert environ["IDENTITY_SIGNER"] == "local"
        assert environ["IDENTITY_SIGNER"] == "kms"

    def test_it_restores_even_when_the_block_raises(self) -> None:
        """A factory that fails must not leave the offline settings behind."""
        environ = dict(STAGING)
        with pytest.raises(RuntimeError), identity_document_environment(environ):
            raise RuntimeError
        assert environ == STAGING

    def test_it_defaults_to_the_process_environment(self) -> None:
        """With no mapping passed, `os.environ` is what the block reads and writes."""
        os.environ.update(STAGING)
        with identity_document_environment():
            assert os.environ["IDENTITY_ISSUER"] == "https://api.staging.example.com/api/auth"
        assert "IDENTITY_ISSUER" not in os.environ


@pytest.mark.usefixtures("clean_environment")
class TestBuild:
    """Tests for building a real identity app's document offline."""

    def test_the_identity_routes_are_declared(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The `/api/auth` operations mount, with no AWS client built to do it.

        Args:
            monkeypatch: Replaces boto3 with one that refuses every client.
        """
        monkeypatch.setitem(sys.modules, "boto3", ExplodingBoto3)
        os.environ.update(STAGING)
        document = build_openapi_document(identity_app)
        assert any(path.endswith("/login") for path in paths(document))

    @pytest.mark.parametrize(("environment", "enabled"), [("staging", True), ("production", False)])
    def test_the_factory_sees_the_stage_s_ephemeral_switch(self, environment: str, *, enabled: bool) -> None:
        """Production never serves the e2e user routes, so its build has them switched off.

        Args:
            environment: The stage under test.
            enabled: Whether that stage serves the ephemeral user routes.
        """
        seen: list[IdentitySettings] = []

        def factory() -> FastAPI:
            """Record the settings the build ran with, then build the app.

            Returns:
                The identity app.
            """
            seen.append(IdentitySettings())  # type: ignore[call-arg]
            return identity_app()

        os.environ.update({**STAGING, "E2E_ENVIRONMENT": environment})
        build_openapi_document(factory)
        assert seen[0].ephemeral_users_enabled is enabled

    def test_nothing_is_left_behind(self) -> None:
        """Tests collected after the build see the environment they started with."""
        os.environ.update(STAGING)
        build_openapi_document(identity_app)
        assert "IDENTITY_ISSUER" not in os.environ
        assert "IDENTITY_SIGNER" not in os.environ

    def test_the_document_is_a_plain_dict(self) -> None:
        """The builder hands back a dict, whatever mapping the app factory returned."""
        os.environ.update(STAGING)
        document = build_openapi_document(identity_app)
        assert isinstance(document, dict)
        assert "paths" in document
