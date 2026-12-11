"""Tests for the configurations `IdentitySettings` refuses at startup, and the values it derives."""

from __future__ import annotations

import base64
from datetime import timedelta
from typing import Any

import pytest

from webbpulse.identity import IdentitySettings

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
ISSUER = "https://api.staging.example.com/api/auth"
AUDIENCE = "webbpulse-staging"
RESOURCE = "https://api.staging.example.com/mcp"
REDIRECT = "http://127.0.0.1:33418/callback"
LOGIN = "https://app.staging.example.com/login"
MASTER_KEY = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")


def build_settings(**overrides: Any) -> IdentitySettings:
    """An `IdentitySettings` with only the required fields set, plus `overrides`.

    Args:
        overrides: Field values that replace or extend the minimal configuration.

    Returns:
        The validated settings.
    """
    values: dict[str, Any] = {
        "environment": "test",
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "signing_key_arns": [KEY_A],
    }
    values.update(overrides)
    return IdentitySettings(**values)


def build_mcp_settings(**overrides: Any) -> IdentitySettings:
    """An `IdentitySettings` with the MCP authorization server turned on.

    Args:
        overrides: Field values that replace or extend the authorization server configuration.

    Returns:
        The validated settings.
    """
    values: dict[str, Any] = {
        "mcp_oauth_enabled": True,
        "mcp_resource_url": RESOURCE,
        "mcp_clients": [{"client_id": "first-party", "redirect_uris": [REDIRECT]}],
    }
    values.update(overrides)
    return build_settings(**values)


def build_device_settings(**overrides: Any) -> IdentitySettings:
    """An `IdentitySettings` with the device grant turned on.

    Args:
        overrides: Field values that replace or extend the device grant configuration.

    Returns:
        The validated settings.
    """
    values: dict[str, Any] = {
        "device_grant_enabled": True,
        "device_clients": {"wp-tf": "wp-tf CLI"},
        "device_scopes_supported": ["runs:read"],
        "device_login_url": LOGIN,
        "totp_master_key": MASTER_KEY,
    }
    values.update(overrides)
    return build_settings(**values)


class TestMcpRefusals:
    """The authorization server settings that would leave it unable to issue a safe token."""

    @pytest.mark.parametrize(
        ("overrides", "match"),
        [
            ({"mcp_resource_url": "ftp://api.example.com/mcp"}, "absolute http"),
            ({"mcp_resource_url": "https://api.example.com/mcp#part"}, "no fragment"),
            ({"mcp_scopes_supported": []}, "mcp_scopes_supported is empty"),
            ({"mcp_clients": [{"client_id": "", "redirect_uris": [REDIRECT]}]}, "non-empty `client_id`"),
            ({"mcp_clients": [{"client_id": "cli", "redirect_uris": []}]}, "lists no redirect_uris"),
            ({"mcp_tenant_claim": ""}, "mcp_tenant_claim must name"),
            ({"mcp_authorization_code_ttl": timedelta(0)}, "must be positive"),
            ({"email_change_max_age": timedelta(seconds=-1)}, "email_change_max_age"),
        ],
    )
    def test_is_refused(self, overrides: dict[str, Any], match: str) -> None:
        """Each misconfiguration fails at startup with a message naming the field.

        Args:
            overrides: The misconfigured fields.
            match: A fragment of the expected error message.
        """
        with pytest.raises(ValueError, match=match):
            build_mcp_settings(**overrides)


class TestDeviceGrantRefusals:
    """The device grant settings that would break or weaken a CLI sign-in."""

    @pytest.mark.parametrize(
        ("overrides", "match"),
        [
            (
                {"device_access_token_ttl": timedelta(minutes=10), "device_session_ttl": timedelta(minutes=5)},
                "shorter than device_access_token_ttl",
            ),
            ({"device_poll_interval": 0}, "between 1 and 60"),
            ({"device_login_return_param": " "}, "return parameter for device_login_url"),
            ({"device_login_url": "ftp://app.example.com/login"}, "absolute http"),
            ({"device_login_url": f"{LOGIN}#part"}, "no fragment"),
            ({"device_login_url": f"{LOGIN}?prompt=login"}, "already carries"),
            ({"totp_master_key": "not base64!"}, "not valid base64"),
            ({"totp_master_key": base64.b64encode(b"short").decode("ascii")}, "decodes to 5 bytes"),
        ],
    )
    def test_is_refused(self, overrides: dict[str, Any], match: str) -> None:
        """Each misconfiguration fails at startup with a message naming the field.

        Args:
            overrides: The misconfigured fields.
            match: A fragment of the expected error message.
        """
        with pytest.raises(ValueError, match=match):
            build_device_settings(**overrides)


class TestCookieAndLifetimeRefusals:
    """Cookie attributes a browser would drop, and lifetimes that cannot work."""

    @pytest.mark.parametrize(
        ("overrides", "match"),
        [
            ({"cookie_domain": ".example.com"}, "leading dot"),
            ({"cookie_domain": "example"}, "single label"),
            ({"cookie_path": "api/auth"}, "cookie_path must be absolute"),
            ({"access_token_ttl": timedelta(0)}, "access_token_ttl must be positive"),
            ({"refresh_reuse_grace": timedelta(seconds=-1)}, "refresh_reuse_grace cannot be negative"),
            ({"signing_key_arns": [f"{KEY_A}-{index}" for index in range(5)]}, "more than the 4"),
        ],
    )
    def test_is_refused(self, overrides: dict[str, Any], match: str) -> None:
        """Each misconfiguration fails at startup with a message naming the field.

        Args:
            overrides: The misconfigured fields.
            match: A fragment of the expected error message.
        """
        with pytest.raises(ValueError, match=match):
            build_settings(**overrides)

    def test_localhost_is_an_accepted_single_label_domain(self) -> None:
        """A local cookie domain has no dot and is still a real host a browser accepts."""
        assert build_settings(cookie_domain="localhost").cookie_domain == "localhost"


class TestDerivedValues:
    """The values the settings hand to the code that uses them."""

    def test_an_unset_master_key_decodes_to_empty(self) -> None:
        """No key configured means no key bytes, rather than an error."""
        assert build_settings().totp_master_key_bytes == b""

    def test_a_set_master_key_decodes_to_its_bytes(self) -> None:
        """A configured key comes back as the raw bytes it encodes."""
        assert build_settings(totp_master_key=MASTER_KEY).totp_master_key_bytes == base64.b64decode(MASTER_KEY)

    def test_a_cookie_domain_reaches_the_cookie(self) -> None:
        """A configured domain is passed to `set_cookie`."""
        assert build_settings(cookie_domain="example.com").cookie_kwargs()["domain"] == "example.com"

    def test_no_cookie_domain_leaves_the_cookie_host_only(self) -> None:
        """Without a domain the cookie stays on the host that set it."""
        assert "domain" not in build_settings().cookie_kwargs()
