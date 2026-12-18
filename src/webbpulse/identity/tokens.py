"""KMS-backed RS256 token signing, plus the JWKS and OIDC discovery documents.

RS256 is forced: the API Gateway HTTP API JWT authorizer supports only RSA-based
algorithms. The signer holds no key material and derives `kid` from the public key unless
one is given. The JWK, JWKS and discovery builders live in the dependency-free
`webbpulse.jose` and are re-exported here.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final, Protocol

from webbpulse.jose import (
    DISCOVERY_PATH,
    JWKS_PATH,
    JWS_ALGORITHM,
    b64url,
    build_discovery_document,
    build_jwks,
    jwk,
    kid_for_der,
    require_kid,
    rsa_public_numbers,
)

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import APIRouter

__all__ = [
    "DIGEST_MESSAGE_TYPE",
    "DISCOVERY_PATH",
    "JWKS_PATH",
    "JWS_ALGORITHM",
    "KMS_KEY_SPEC",
    "KMS_SIGNING_ALGORITHM",
    "KmsSigner",
    "TokenMintingDisabled",
    "b64url",
    "build_discovery_document",
    "build_jwks",
    "identity_router",
    "jwk",
    "kid_for_der",
    "mint_test_token",
    "public_jwk_from_kms",
    "rsa_public_numbers",
]

KMS_SIGNING_ALGORITHM: Final = "RSASSA_PKCS1_V1_5_SHA_256"

DIGEST_MESSAGE_TYPE: Final = "DIGEST"

KMS_KEY_SPEC: Final = "RSA_2048"

_REFUSED_ENVIRONMENTS: Final = frozenset({"production", "prod"})


def _b64u_json(value: Mapping[str, Any]) -> str:
    """Encode one JWS header or payload segment.

    No canonicalisation: JWS signs the exact bytes of the segment, and the same string is
    used for signing and sending.
    """
    return b64url(json.dumps(value, separators=(",", ":")).encode("utf-8"))


class TokenMintingDisabled(RuntimeError):
    """`mint_test_token` was called without being explicitly enabled.

    A distinct type so a service can 404 this while still turning a genuine internal error
    into a 500. Named for the condition, since a `Test` prefix would be collected by pytest.
    """


class KmsClient(Protocol):
    """The two KMS calls this module makes, typed structurally.

    A protocol rather than boto3's client, so the base install does not depend on boto3 and a
    test can pass a fake without a stubber.
    """

    def sign(
        self,
        *,
        KeyId: str,
        Message: bytes,
        MessageType: str,
        SigningAlgorithm: str,
    ) -> Mapping[str, Any]:
        """Sign a message with the KMS private half and return the signature."""
        ...

    def get_public_key(self, *, KeyId: str) -> Mapping[str, Any]:
        """Fetch the public half, used to derive `kid` and serve the JWKS."""
        ...


class KmsSigner:
    """Signs a JWS with a KMS asymmetric key, holding no key material.

    The private half never leaves KMS. By default `kid` is derived from the public key, so
    the token header and a JWKS built by `public_jwk_from_kms` cannot disagree. A caller whose
    relying parties already trust another value, such as the KMS key id, passes it as `kid`
    and must publish the same value in its JWKS. An explicit kid must be unique per key
    material: use the KMS key id, never an alias name or alias ARN. If a key rotates behind a
    reused kid, verifiers' cached JWKS keep the old key and reject every new token until the
    cache expires.
    """

    def __init__(self, client: KmsClient, key_id: str, *, kid: str | None = None) -> None:
        """Bind the signer to one KMS key id and a client, deferring any `kid` lookup.

        Args:
            client: The KMS client that signs and serves the public key.
            key_id: The KMS key id or ARN to sign with.
            kid: The `kid` to put in every token header. Defaults to `kid_for_der` of the
                key's public half, fetched on first use.

        Raises:
            ValueError: `kid` is the empty string.
        """
        require_kid(kid)
        self._client = client
        self._key_id = key_id
        self._kid: str | None = kid

    @property
    def key_id(self) -> str:
        """The KMS key id this signer signs with."""
        return self._key_id

    @property
    def kid(self) -> str:
        """The `kid` for this key: the explicit one, or computed once and held.

        The computed value is a pure function of key material, which cannot change under one
        KMS key id because signing keys are rotated by adding a second key rather than in
        place.
        """
        if self._kid is None:
            self._kid = kid_for_der(self._der_public_key())
        return self._kid

    def _der_public_key(self) -> bytes:
        """Fetch the DER SubjectPublicKeyInfo, insisting on bytes rather than base64.

        Hashing a base64 string instead would yield a `kid` nothing else computes.
        """
        response = self._client.get_public_key(KeyId=self._key_id)
        der = response["PublicKey"]
        if not isinstance(der, bytes):  # pragma: no cover
            msg = "kms:GetPublicKey returned a non-bytes PublicKey; expected the DER SubjectPublicKeyInfo as bytes."
            raise TypeError(msg)
        return der

    def sign(self, signing_input: bytes) -> bytes:
        """The raw signature over `signing_input`, hashed here and sent as a digest."""
        digest = hashlib.sha256(signing_input).digest()
        response = self._client.sign(
            KeyId=self._key_id,
            Message=digest,
            MessageType=DIGEST_MESSAGE_TYPE,
            SigningAlgorithm=KMS_SIGNING_ALGORITHM,
        )
        signature = response["Signature"]
        if not isinstance(signature, bytes):  # pragma: no cover
            msg = "kms:Sign returned a non-bytes Signature; expected the raw PKCS #1 signature as bytes."
            raise TypeError(msg)
        return signature

    def encode(self, claims: Mapping[str, Any]) -> str:
        """Build a complete compact-serialised JWS for `claims`.

        Encoded here rather than through PyJWT, which signs with an algorithm object holding
        a key this signer cannot hold. The output is an ordinary RS256 JWS.
        """
        header = {"alg": JWS_ALGORITHM, "typ": "JWT", "kid": self.kid}
        signing_input = f"{_b64u_json(header)}.{_b64u_json(claims)}".encode("ascii")
        return f"{signing_input.decode('ascii')}.{b64url(self.sign(signing_input))}"


def public_jwk_from_kms(client: KmsClient, key_id: str, *, kid: str | None = None) -> dict[str, str]:
    """Build the public JWK for a KMS RSA signing key, as it appears in the JWKS.

    The key spec is checked rather than trusted, so a key of the wrong spec fails loudly
    instead of producing a JWK claiming `RS256` that verifies nothing. An explicit kid must
    be unique per key material: use the KMS key id, never an alias name or alias ARN. If a
    key rotates behind a reused kid, verifiers' cached JWKS keep the old key and reject every
    new token until the cache expires.

    Args:
        client: The KMS client to fetch the public key with.
        key_id: The KMS key id or ARN.
        kid: The `kid` to publish. Defaults to `kid_for_der` of the public key; pass the
            same value a `KmsSigner` was given.

    Returns:
        The JWK.

    Raises:
        ValueError: `kid` is empty, the key is not `RSA_2048`, or its public key is not
            RSA.
    """
    require_kid(kid)
    response = client.get_public_key(KeyId=key_id)
    spec = response.get("KeySpec")
    if spec is not None and spec != KMS_KEY_SPEC:
        msg = (
            f"Signing key {key_id} has KeySpec {spec!r}, but the identity standard "
            f"requires {KMS_KEY_SPEC!r}: the HTTP API JWT authorizer supports only "
            "RSA-based algorithms."
        )
        raise ValueError(msg)
    return jwk(response["PublicKey"], kid=kid)


def mint_test_token(
    signer: KmsSigner,
    *,
    enabled: bool,
    environment: str,
    issuer: str,
    audience: str,
    subject: str,
    expires_in: int = 600,
    extra_claims: Mapping[str, Any] | None = None,
    now: int | None = None,
) -> str:
    """Mint a signed access token without a login, for exercising an authorizer.

    Not a login, and it must never be reachable in production: `enabled` has no default and
    `environment` is refused independently, so one editing mistake is not sufficient. `typ`
    is always `"access"`, so this can never be presented as a ticket or a reset link.
    """
    if not enabled:
        msg = (
            "mint_test_token is disabled. It mints a signed access token without "
            "authenticating anybody and must be enabled explicitly, per environment."
        )
        raise TokenMintingDisabled(msg)
    if environment.lower() in _REFUSED_ENVIRONMENTS:
        msg = f"mint_test_token is refused in environment {environment!r}, whatever the enable flag says."
        raise TokenMintingDisabled(msg)
    issued_at = int(time.time()) if now is None else now
    claims: dict[str, Any] = {
        "typ": "access",
        "sub": subject,
        "iss": issuer.rstrip("/"),
        "aud": audience,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + expires_in,
        "jti": uuid.uuid4().hex,
    }
    if extra_claims:
        claims = {**dict(extra_claims), **claims}
    return signer.encode(claims)


def identity_router(
    *,
    issuer: str,
    jwks: object,
) -> APIRouter:
    """Build the mountable router serving the two documents a relying party fetches.

    `jwks` is a zero-argument callable, so the caller owns the caching. Both routes must be
    reachable with no authorizer and no access gate, or API Gateway cannot fetch the key and
    every authorized route fails closed. The paths are absolute and take no prefix.
    """
    from fastapi import APIRouter  # noqa: PLC0415

    if not callable(jwks):
        msg = "jwks must be a zero-argument callable returning a list of JWKs."
        raise TypeError(msg)

    router = APIRouter(tags=["identity"])
    discovery = build_discovery_document(issuer)

    @router.get(JWKS_PATH, include_in_schema=False)
    async def jwks_document() -> dict[str, Any]:
        """Serve the current JWKS."""
        return build_jwks(jwks())

    @router.get(DISCOVERY_PATH, include_in_schema=False)
    async def discovery_document() -> dict[str, Any]:
        """Serve the discovery document, built once at router construction."""
        return discovery

    return router
