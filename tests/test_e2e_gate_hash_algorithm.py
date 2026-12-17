"""Tests for choosing the digest the staging gate cookies are signed over.

CloudFront reads the digest from an optional `CloudFront-Hash-Algorithm` cookie and assumes
SHA1 without it, so a SHA256 session must carry that cookie and a SHA1 session must keep the
original three cookies exactly, which is all a gate that verifies only RSA-SHA1 understands.
The fixture key is generated in-process and no signed value is printed.
"""

from __future__ import annotations

import base64
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from webbpulse.e2e import E2EEnvironment
from webbpulse.e2e.gate import (
    COOKIE_NAMES,
    DEFAULT_HASH_ALGORITHM,
    FIXTURE_HASH_ALGORITHM,
    HASH_ALGORITHM_COOKIE,
    GateCookies,
    GateHashAlgorithm,
    gate_cookies,
    gate_policy,
    mint_gate_cookies,
    sign_gate_policy,
)

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

DOMAIN = "staging.example.invalid"
EXPIRES = 1758000000
DIGESTS: dict[GateHashAlgorithm, hashes.HashAlgorithm] = {"SHA256": hashes.SHA256(), "SHA1": hashes.SHA1()}


@pytest.fixture(scope="module")
def signing_key() -> rsa.RSAPrivateKey:
    """One RSA 2048 key for the module, matching the key size the gate parameter holds."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def signing_pem(signing_key: rsa.RSAPrivateKey) -> str:
    """The fixture key as an unencrypted PKCS8 PEM, the parameter's own shape."""
    return signing_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def decode_safe_base64(value: str) -> bytes:
    """Decode CloudFront's safe alphabet back to bytes.

    Args:
        value: The safe-base64 text.

    Returns:
        The decoded bytes.
    """
    return base64.b64decode(value.replace("-", "+").replace("_", "=").replace("~", "/"))


def verify(key: rsa.RSAPrivateKey, policy: str, signature: str, algorithm: GateHashAlgorithm) -> None:
    """Verify an encoded signature over an encoded policy the way CloudFront does.

    Args:
        key: The signing key, whose public half verifies.
        policy: The safe-base64 policy.
        signature: The safe-base64 signature.
        algorithm: The digest to verify with.
    """
    key.public_key().verify(
        decode_safe_base64(signature), decode_safe_base64(policy), padding.PKCS1v15(), DIGESTS[algorithm]
    )


class FakeSsm:
    """An SSM client that answers one parameter."""

    def __init__(self, value: str) -> None:
        """Hold the value this fake returns.

        Args:
            value: The parameter value to answer.
        """
        self.value = value

    def get_parameter(self, **_: object) -> dict[str, dict[str, str]]:
        """Answer the parameter.

        Returns:
            The SSM response shape with the held value.
        """
        return {"Parameter": {"Value": self.value}}


class FakeSession:
    """A boto3 session stand-in that hands out the fake SSM client."""

    def __init__(self, ssm: FakeSsm) -> None:
        """Hold the SSM client to hand out.

        Args:
            ssm: The fake SSM client.
        """
        self.ssm = ssm

    def client(self, _name: str) -> FakeSsm:
        """Return the fake SSM client.

        Returns:
            The held SSM client.
        """
        return self.ssm


class FakeRequest:
    """A pytest request stand-in that answers `boto3_session`."""

    def __init__(self, session: FakeSession) -> None:
        """Hold the session to answer.

        Args:
            session: The fake boto3 session.
        """
        self.session = session

    def getfixturevalue(self, _name: str) -> FakeSession:
        """Return the fake session.

        Returns:
            The held session.
        """
        return self.session


class TestSigning:
    """Tests for the digest `sign_gate_policy` signs over."""

    def test_the_default_is_sha256(self) -> None:
        """New sessions sign with SHA256 unless a caller asks for SHA1."""
        assert DEFAULT_HASH_ALGORITHM == "SHA256"

    @pytest.mark.parametrize("algorithm", ["SHA256", "SHA1"])
    def test_each_algorithm_verifies_with_its_own_digest(
        self, signing_pem: str, signing_key: rsa.RSAPrivateKey, algorithm: GateHashAlgorithm
    ) -> None:
        """The signature verifies under the digest it was asked for."""
        policy, signature = sign_gate_policy(signing_pem, DOMAIN, EXPIRES, hash_algorithm=algorithm)
        verify(signing_key, policy, signature, algorithm)

    def test_a_sha256_signature_does_not_verify_as_sha1(self, signing_pem: str, signing_key: rsa.RSAPrivateKey) -> None:
        """The digests really differ, so a gate verifying only SHA1 would refuse the default."""
        policy, signature = sign_gate_policy(signing_pem, DOMAIN, EXPIRES)
        with pytest.raises(InvalidSignature):
            verify(signing_key, policy, signature, "SHA1")

    def test_the_policy_bytes_are_the_same_for_either_algorithm(self, signing_pem: str) -> None:
        """Only the signature changes; the gate function's regex sees the same policy."""
        sha256_policy, _ = sign_gate_policy(signing_pem, DOMAIN, EXPIRES, hash_algorithm="SHA256")
        sha1_policy, _ = sign_gate_policy(signing_pem, DOMAIN, EXPIRES, hash_algorithm="SHA1")
        assert sha256_policy == sha1_policy
        assert decode_safe_base64(sha256_policy).decode("utf-8") == gate_policy(DOMAIN, EXPIRES)

    def test_an_unknown_algorithm_is_refused_without_naming_the_key(self, signing_pem: str) -> None:
        """A value outside the two CloudFront accepts is refused before the key is loaded."""
        algorithm: Any = "MD5"
        with pytest.raises(ValueError, match="SHA256 or SHA1") as error:
            sign_gate_policy(signing_pem, DOMAIN, EXPIRES, hash_algorithm=algorithm)
        assert "BEGIN" not in str(error.value)


class TestCookies:
    """Tests for the cookies each algorithm produces."""

    def test_a_sha256_session_adds_the_hash_algorithm_cookie(self) -> None:
        """CloudFront assumes SHA1 without it, so SHA256 must announce itself."""
        cookies = GateCookies(policy="p", signature="s", key_pair_id="K1", domain=DOMAIN, expires=EXPIRES)
        assert tuple(cookies.values) == (*COOKIE_NAMES, HASH_ALGORITHM_COOKIE)
        assert cookies.values[HASH_ALGORITHM_COOKIE] == "SHA256"

    def test_a_sha1_session_keeps_the_original_three_cookies(self) -> None:
        """A gate that verifies only RSA-SHA1 sees exactly what it always has."""
        cookies = GateCookies(
            policy="p", signature="s", key_pair_id="K1", domain=DOMAIN, expires=EXPIRES, hash_algorithm="SHA1"
        )
        assert HASH_ALGORITHM_COOKIE not in cookies.as_httpx_cookies()
        assert [entry["name"] for entry in cookies.as_playwright_cookies()] == list(COOKIE_NAMES)

    def test_the_playwright_hash_algorithm_cookie_is_scoped_like_the_rest(self) -> None:
        """The fourth cookie reaches every host under the apex alongside the other three."""
        cookies = GateCookies(policy="p", signature="s", key_pair_id="K1", domain=DOMAIN, expires=EXPIRES)
        entry = next(e for e in cookies.as_playwright_cookies() if e["name"] == HASH_ALGORITHM_COOKIE)
        assert entry["value"] == "SHA256"
        assert entry["domain"] == f".{DOMAIN}"
        assert entry["secure"] is True
        assert entry["httpOnly"] is True


class TestMinting:
    """Tests for `mint_gate_cookies` and the fixture choosing an algorithm."""

    @pytest.mark.parametrize("algorithm", ["SHA256", "SHA1"])
    def test_the_minted_session_records_and_verifies_its_algorithm(
        self, signing_pem: str, signing_key: rsa.RSAPrivateKey, algorithm: GateHashAlgorithm
    ) -> None:
        """What the session claims is the digest its signature was made over."""
        cookies = mint_gate_cookies(
            ssm_client=FakeSsm(signing_pem),
            parameter_name="/p",
            key_pair_id="K1",
            domain=DOMAIN,
            environment="staging",
            now=EXPIRES,
            hash_algorithm=algorithm,
        )
        assert cookies.hash_algorithm == algorithm
        verify(signing_key, cookies.policy, cookies.signature, algorithm)

    def test_minting_defaults_to_sha256(self, signing_pem: str, signing_key: rsa.RSAPrivateKey) -> None:
        """A caller that names no algorithm gets a SHA256 session with the fourth cookie."""
        cookies = mint_gate_cookies(
            ssm_client=FakeSsm(signing_pem),
            parameter_name="/p",
            key_pair_id="K1",
            domain=DOMAIN,
            environment="staging",
            now=EXPIRES,
        )
        assert cookies.values[HASH_ALGORITHM_COOKIE] == "SHA256"
        verify(signing_key, cookies.policy, cookies.signature, "SHA256")

    def test_the_fixture_signs_with_the_fixture_algorithm(
        self, signing_pem: str, signing_key: rsa.RSAPrivateKey
    ) -> None:
        """The suite fixture follows `FIXTURE_HASH_ALGORITHM`, which the API authorizer verifies."""
        env = E2EEnvironment.from_environ(
            {
                "E2E_ENVIRONMENT": "staging",
                "E2E_API_BASE_URL": "https://api.staging.example.invalid",
                "E2E_WEB_BASE_URL": "https://staging.example.invalid",
                "E2E_AWS_REGION": "us-west-2",
                "E2E_API_ID": "stage123",
                "E2E_ACCESS_LOG_GROUP": "/aws/apigateway/example-staging-api",
                "E2E_RUN_ID": "1234567890",
                "E2E_USER_EMAIL": "e2e@example.invalid",
                "E2E_USER_PASSWORD": "not-a-real-password",
                "E2E_GATE_SIGNING_KEY_SSM_PARAMETER": "/example/access-gate/signing-private-key",
                "E2E_GATE_KEY_PAIR_ID": "K1EXAMPLE",
                "E2E_GATE_COOKIE_DOMAIN": DOMAIN,
            }
        )
        generator: Iterator[GateCookies | None] = gate_cookies.__wrapped__(  # type: ignore[attr-defined]
            env, FakeRequest(FakeSession(FakeSsm(signing_pem)))
        )
        cookies = next(generator)
        assert cookies is not None
        assert cookies.hash_algorithm == "SHA256"
        assert FIXTURE_HASH_ALGORITHM == "SHA256"
        verify(signing_key, cookies.policy, cookies.signature, "SHA256")
