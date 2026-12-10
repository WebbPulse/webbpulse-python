"""Building the identity router reads no app secret; the first OAuth or SSO use reads it once."""

from __future__ import annotations

import base64
import json
import os
from typing import TYPE_CHECKING, Any

import pytest

from webbpulse.identity import (
    BaseIdentityHooks,
    IdentitySettings,
    IdentityStores,
    InMemoryCredentialStore,
    InMemoryOAuthLinkStore,
    InMemoryOAuthStateStore,
    InMemoryRefreshTokenStore,
    LazyCipher,
    SecretMasterKeyCipher,
    SsoConnection,
    SsoHooks,
    SsoService,
    build_identity_router,
    identity_prefix,
    open_oidc_client_secret,
    seal_oidc_client_secret,
)
from webbpulse.identity.crypto import resolve_totp_master_key
from webbpulse.security import LazySecrets, app_secrets

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Mapping

cryptography = pytest.importorskip("cryptography")
fastapi = pytest.importorskip("fastapi")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
ISSUER = "https://api.staging.example.com/api/auth"
SECRET_ARN = "arn:aws:secretsmanager:us-west-2:111122223333:secret:app-secrets"
GOOGLE_CLIENT_ID = "1234567890-abcdefg.apps.googleusercontent.com"
GOOGLE_SECRET = "google-client-secret-value"
MASTER_KEY = os.urandom(32)


class CountingSecretsManager:
    """A Secrets Manager client that serves one JSON secret and counts every read."""

    def __init__(self) -> None:
        """Start with no reads."""
        self.reads = 0

    def get_secret_value(self, *, SecretId: str) -> dict[str, Any]:
        """Return the app secret and count the call.

        Args:
            SecretId: The secret's ARN.

        Returns:
            A `GetSecretValue` shaped response.
        """
        self.reads += 1
        payload = {"GOOGLE_CLIENT_SECRET": GOOGLE_SECRET, "mfa_master_key": base64.b64encode(MASTER_KEY).decode()}
        return {"ARN": SecretId, "SecretString": json.dumps(payload)}


class FakeKms:
    """A KMS client signing for real with a local private key."""

    def __init__(self, key: rsa.RSAPrivateKey) -> None:
        """Hold the one private key.

        Args:
            key: The key every `KeyId` signs with.
        """
        self._key = key

    def get_public_key(self, *, KeyId: str) -> dict[str, Any]:
        """Return a `kms:GetPublicKey` shaped response.

        Args:
            KeyId: The key's ARN.

        Returns:
            The DER public key and its signing metadata.
        """
        der = self._key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "KeyId": KeyId,
            "PublicKey": der,
            "KeySpec": "RSA_2048",
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": ["RSASSA_PKCS1_V1_5_SHA_256"],
        }

    def sign(self, *, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
        """Return a real PKCS #1 v1.5 signature over the digest.

        Args:
            KeyId: The key's ARN.
            Message: The SHA-256 digest.
            MessageType: Always `DIGEST` here.
            SigningAlgorithm: The algorithm name, echoed back.

        Returns:
            A `kms:Sign` shaped response.
        """
        signature = self._key.sign(Message, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        return {"KeyId": KeyId, "Signature": signature, "SigningAlgorithm": SigningAlgorithm}


class NoSsoConnections(SsoHooks):
    """A product with no single sign-on connection configured yet."""

    def load_connection(self, connection_id: str) -> SsoConnection | None:
        """Find nothing.

        Args:
            connection_id: Ignored.

        Returns:
            Always `None`.
        """
        return None

    def find_connection(self, *, email: str = "", tenant_hint: str = "") -> SsoConnection | None:
        """Find nothing.

        Args:
            email: Ignored.
            tenant_hint: Ignored.

        Returns:
            Always `None`.
        """
        return None


@pytest.fixture(scope="module")
def kms() -> FakeKms:
    """A locally signing KMS stand-in."""
    return FakeKms(rsa.generate_private_key(public_exponent=65537, key_size=2048))


@pytest.fixture
def secretsmanager() -> CountingSecretsManager:
    """A fresh counting Secrets Manager client."""
    return CountingSecretsManager()


def make_settings() -> IdentitySettings:
    """Identity settings with Google sign-in switched on.

    Returns:
        The settings.
    """
    return IdentitySettings(
        environment="test",
        issuer=ISSUER,
        audience="webbpulse-staging",
        signing_key_arns=[KEY_A],
        email_verification_required=False,
        frontend_base_url="https://app.staging.example.com",
        product_name="Example",
        support_email="support@example.com",
        google_client_id=GOOGLE_CLIENT_ID,
    )


def oauth_secrets(secretsmanager: CountingSecretsManager) -> LazySecrets:
    """OAuth client secrets read from the app secret on first use, as a product supplies them.

    Args:
        secretsmanager: The client every read goes through.

    Returns:
        The lazy map of provider name to client secret.
    """

    def load() -> Mapping[str, str]:
        """Pick the Google client secret out of the app secret."""
        return {"google": app_secrets(SECRET_ARN, client=secretsmanager)["GOOGLE_CLIENT_SECRET"]}

    return LazySecrets(load)


def sso_cipher(secretsmanager: CountingSecretsManager) -> LazyCipher:
    """The SSO cipher keyed from the app secret's master key on first use.

    Args:
        secretsmanager: The client every read goes through.

    Returns:
        The lazy cipher.
    """

    def build() -> SecretMasterKeyCipher:
        """Resolve the master key and build the real cipher."""
        resolved = resolve_totp_master_key(secret_arn=SECRET_ARN, client=secretsmanager)
        return SecretMasterKeyCipher(base64.b64decode(resolved))

    return LazyCipher(build)


def build_app(kms: FakeKms, secretsmanager: CountingSecretsManager) -> FastAPI:
    """Build the identity application the way a product's composition root does.

    Args:
        kms: The signing client.
        secretsmanager: The client every secret read goes through.

    Returns:
        The application with the identity router, OAuth and SSO included.
    """
    settings = make_settings()
    hooks = BaseIdentityHooks()
    stores = IdentityStores(
        credentials=InMemoryCredentialStore(),
        refresh_tokens=InMemoryRefreshTokenStore(),
        oauth_states=InMemoryOAuthStateStore(),
        oauth_links=InMemoryOAuthLinkStore(),
    )
    sso = SsoService(
        settings,
        hooks,
        NoSsoConnections(),
        states=stores.require_oauth_states(),
        links=stores.require_oauth_links(),
        cipher=sso_cipher(secretsmanager),
    )
    app = FastAPI()
    app.include_router(
        build_identity_router(
            settings,
            hooks,
            stores,
            kms_client=kms,
            limiter_enabled=False,
            oauth_client_secrets=oauth_secrets(secretsmanager),
            sso=sso,
        )
    )
    return app


def test_building_the_app_reads_no_secret(kms: FakeKms, secretsmanager: CountingSecretsManager) -> None:
    """Router, OAuth service and SSO service are all built without a Secrets Manager call."""
    build_app(kms, secretsmanager)
    assert secretsmanager.reads == 0


def test_a_request_that_needs_no_secret_reads_none(kms: FakeKms, secretsmanager: CountingSecretsManager) -> None:
    """Health and discovery never touch OAuth or SSO, so they never read the app secret."""
    prefix = identity_prefix(make_settings())
    with TestClient(build_app(kms, secretsmanager)) as client:
        assert client.get(f"{prefix}/health").status_code == 200
        assert client.get(f"{prefix}/.well-known/openid-configuration").status_code == 200
    assert secretsmanager.reads == 0


def test_the_first_oauth_use_reads_once_and_later_uses_do_not(
    kms: FakeKms, secretsmanager: CountingSecretsManager
) -> None:
    """The provider list needs the client secret: one read, shared by every later request."""
    prefix = identity_prefix(make_settings())
    with TestClient(build_app(kms, secretsmanager), follow_redirects=False) as client:
        first = client.get(f"{prefix}/oauth/providers")
        second = client.get(f"{prefix}/oauth/providers")
        started = client.get(f"{prefix}/oauth/google/start")
    assert [entry["id"] for entry in first.json()["providers"]] == ["google"]
    assert second.json() == first.json()
    assert started.status_code in {302, 303, 307}
    assert secretsmanager.reads == 1


def test_the_first_sso_use_reads_once_and_later_uses_do_not(secretsmanager: CountingSecretsManager) -> None:
    """Sealing and opening a connection's client secret builds the cipher once."""
    cipher = sso_cipher(secretsmanager)
    assert not cipher.built
    sealed = seal_oidc_client_secret(cipher, connection_id="conn-1", client_secret="idp-secret")
    assert open_oidc_client_secret(cipher, connection_id="conn-1", sealed=sealed) == "idp-secret"
    assert open_oidc_client_secret(cipher, connection_id="conn-1", sealed=sealed) == "idp-secret"
    assert cipher.built
    assert secretsmanager.reads == 1


def test_a_failing_loader_is_retried_rather_than_cached() -> None:
    """A transient Secrets Manager failure must not poison the process for its whole life."""
    calls: list[int] = []

    def flaky() -> Mapping[str, str]:
        """Fail the first time, then succeed."""
        calls.append(1)
        if len(calls) == 1:
            msg = "throttled"
            raise RuntimeError(msg)
        return {"google": GOOGLE_SECRET}

    lazy = LazySecrets(flaky)
    with pytest.raises(RuntimeError):
        lazy.get("google")
    assert not lazy.loaded
    assert lazy.get("google") == GOOGLE_SECRET
    assert lazy["google"] == GOOGLE_SECRET
    assert len(calls) == 2


def test_a_lazy_map_never_shows_its_values() -> None:
    """The `repr` names the state, never a secret."""
    lazy = LazySecrets(lambda: {"google": GOOGLE_SECRET})
    assert dict(lazy) == {"google": GOOGLE_SECRET}
    assert GOOGLE_SECRET not in repr(lazy)
    assert repr(lazy) == "LazySecrets(loaded=True)"
