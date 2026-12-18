"""JWK, JWKS and OIDC discovery builders that import nothing outside the standard library.

A cold-start-sensitive issuer, such as an OIDC issuer Lambda that cloud verifiers fetch with
a timeout of a few seconds, imports this module without paying for `webbpulse.identity`,
boto3, FastAPI or `cryptography`. The module is self-contained, so a deployment that ships
no site-packages can vendor it as one file. `webbpulse.identity.tokens` re-exports the
builders, so the older import paths keep working.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping, Sequence
from typing import Any, Final

__all__ = [
    "DISCOVERY_PATH",
    "JWKS_PATH",
    "JWS_ALGORITHM",
    "b64url",
    "build_discovery_document",
    "build_jwks",
    "jwk",
    "kid_for_der",
    "require_kid",
    "rsa_public_numbers",
]

JWS_ALGORITHM: Final = "RS256"

DISCOVERY_PATH: Final = "/.well-known/openid-configuration"

JWKS_PATH: Final = "/.well-known/jwks.json"

_SEQUENCE: Final = 0x30
_INTEGER: Final = 0x02
_BIT_STRING: Final = 0x03
_OBJECT_IDENTIFIER: Final = 0x06
_NULL: Final = 0x05
_RSA_ENCRYPTION_OID: Final = bytes.fromhex("2a864886f70d010101")
_MAX_LENGTH_OCTETS: Final = 4
_LONG_FORM: Final = 0x80
_DERIVED_DISCOVERY_MEMBERS: Final = frozenset({"issuer", "jwks_uri"})


def require_kid(kid: str | None) -> None:
    """Refuse an explicit `kid` that is empty.

    An empty `kid` would put `""` in every token header and JWKS entry, which a verifier
    cannot use to select a key.

    Args:
        kid: The explicit key id, or None for the default.

    Raises:
        ValueError: `kid` is the empty string.
    """
    if kid == "":
        msg = "An explicit kid must not be empty; leave it out to use kid_for_der."
        raise ValueError(msg)


def b64url(raw: bytes) -> str:
    """Encode bytes as unpadded base64url, which every JWS and JWK field uses.

    Args:
        raw: The bytes to encode.

    Returns:
        The base64url text with its `=` padding removed.
    """
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def kid_for_der(der_spki: bytes) -> str:
    """Compute the default `kid` for a DER SubjectPublicKeyInfo: base64url of its SHA-256.

    Args:
        der_spki: The DER-encoded SubjectPublicKeyInfo of the public key.

    Returns:
        The key id, a pure function of the key material.
    """
    return b64url(hashlib.sha256(der_spki).digest())


def _int_to_b64url(value: int) -> str:
    """Encode a JWK integer field: big-endian, minimum length, unpadded base64url.

    RFC 7518 requires the minimum-length octet sequence, so the leading zero byte DER adds
    to a modulus with its high bit set is not carried into `n`.

    Args:
        value: The non-negative integer to encode.

    Returns:
        The base64url text of the integer's minimal big-endian bytes.
    """
    length = max(1, (value.bit_length() + 7) // 8)
    return b64url(value.to_bytes(length, "big"))


def _read_element(data: bytes, offset: int, tag: int) -> tuple[bytes, int]:
    """Read one DER element of the expected tag, refusing anything that overruns `data`.

    Args:
        data: The buffer holding the element.
        offset: Where the element's tag byte sits.
        tag: The tag the element must carry.

    Returns:
        The element's content and the offset just past it.

    Raises:
        ValueError: The tag differs, the length is malformed, or the element overruns
            the buffer.
    """
    if offset + 2 > len(data):
        msg = f"DER element truncated at offset {offset}."
        raise ValueError(msg)
    if data[offset] != tag:
        msg = f"Expected DER tag {tag:#04x} at offset {offset}, found {data[offset]:#04x}."
        raise ValueError(msg)
    length = data[offset + 1]
    offset += 2
    if length & _LONG_FORM:
        count = length & ~_LONG_FORM
        if count == 0 or count > _MAX_LENGTH_OCTETS or offset + count > len(data):
            msg = "DER element has a malformed long-form length."
            raise ValueError(msg)
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        msg = "DER element length overruns its container."
        raise ValueError(msg)
    return data[offset:end], end


def _read_positive_integer(data: bytes, offset: int) -> tuple[int, int]:
    """Read one DER INTEGER that must be positive.

    Args:
        data: The buffer holding the INTEGER.
        offset: Where the INTEGER's tag byte sits.

    Returns:
        The integer's value and the offset just past it.

    Raises:
        ValueError: The element is not an INTEGER, is empty, or is not positive.
    """
    content, end = _read_element(data, offset, _INTEGER)
    if not content or content[0] & _LONG_FORM:
        msg = "RSA public key component is not a positive DER INTEGER."
        raise ValueError(msg)
    value = int.from_bytes(content, "big")
    if value == 0:
        msg = "RSA public key component is zero."
        raise ValueError(msg)
    return value, end


def rsa_public_numbers(der: bytes) -> tuple[int, int]:
    """Read the RSA modulus and public exponent from a DER SubjectPublicKeyInfo.

    The parse is strict: the algorithm must be `rsaEncryption`, every element must fill
    its container exactly, and both numbers must be positive.

    Args:
        der: The DER-encoded SubjectPublicKeyInfo, as `kms:GetPublicKey` returns it.

    Returns:
        The pair `(n, e)`.

    Raises:
        ValueError: The bytes are not a well-formed RSA SubjectPublicKeyInfo.
    """
    spki, end = _read_element(der, 0, _SEQUENCE)
    if end != len(der):
        msg = "Trailing bytes after the SubjectPublicKeyInfo."
        raise ValueError(msg)
    algorithm, offset = _read_element(spki, 0, _SEQUENCE)
    oid, oid_end = _read_element(algorithm, 0, _OBJECT_IDENTIFIER)
    if oid != _RSA_ENCRYPTION_OID:
        msg = "The SubjectPublicKeyInfo is not an RSA key: its algorithm is not rsaEncryption."
        raise ValueError(msg)
    if oid_end != len(algorithm):
        _, parameters_end = _read_element(algorithm, oid_end, _NULL)
        if parameters_end != len(algorithm):
            msg = "Unexpected parameters in the rsaEncryption AlgorithmIdentifier."
            raise ValueError(msg)
    bits, bits_end = _read_element(spki, offset, _BIT_STRING)
    if bits_end != len(spki):
        msg = "Trailing bytes inside the SubjectPublicKeyInfo."
        raise ValueError(msg)
    if not bits or bits[0] != 0:
        msg = "The public key BIT STRING has unused bits."
        raise ValueError(msg)
    key, key_end = _read_element(bits, 1, _SEQUENCE)
    if key_end != len(bits):
        msg = "Trailing bytes after the RSAPublicKey."
        raise ValueError(msg)
    modulus, offset = _read_positive_integer(key, 0)
    exponent, offset = _read_positive_integer(key, offset)
    if offset != len(key):
        msg = "Trailing bytes inside the RSAPublicKey."
        raise ValueError(msg)
    return modulus, exponent


def jwk(der: bytes, *, kid: str | None = None) -> dict[str, str]:
    """Build the public RS256 signing JWK for a DER SubjectPublicKeyInfo.

    Args:
        der: The DER-encoded SubjectPublicKeyInfo of an RSA public key.
        kid: The key id to publish. Defaults to `kid_for_der(der)`; pass one explicitly
            when relying parties already trust another value, such as a KMS key id. An
            explicit `kid` must be unique per key material.

    Returns:
        The JWK, with `kty`, `use`, `alg`, `kid`, `n` and `e`.

    Raises:
        ValueError: `kid` is empty, or `der` is not a well-formed RSA
            SubjectPublicKeyInfo.
    """
    require_kid(kid)
    modulus, exponent = rsa_public_numbers(der)
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": JWS_ALGORITHM,
        "kid": kid_for_der(der) if kid is None else kid,
        "n": _int_to_b64url(modulus),
        "e": _int_to_b64url(exponent),
    }


def build_jwks(keys: Sequence[Mapping[str, str]]) -> dict[str, Any]:
    """Build the JWKS document body: a `keys` array, per RFC 7517.

    Takes a sequence because rotation serves two keys at once; order is convention only,
    since a verifier selects by `kid`.

    Args:
        keys: The JWKs to publish, each as `jwk` builds it.

    Returns:
        The JWKS document.
    """
    return {"keys": list(keys)}


def build_discovery_document(issuer: str, /, **extra: object) -> dict[str, Any]:
    """Build the OIDC discovery document body.

    `issuer` is normalised because it must be byte-identical to the `iss` claim and to the
    authorizer's configured issuer; a stray trailing slash denies every request.

    Args:
        issuer: The issuer URL. A trailing slash is removed.
        **extra: Further metadata members, such as `claims_supported`. A member named here
            replaces the default of the same name, except `issuer` and `jwks_uri`, which
            are derived from `issuer` and refused.

    Returns:
        The discovery document.

    Raises:
        ValueError: `extra` names `issuer` or `jwks_uri`.
    """
    refused = _DERIVED_DISCOVERY_MEMBERS.intersection(extra)
    if refused:
        msg = f"build_discovery_document derives {', '.join(sorted(refused))} from issuer; do not pass them as extras."
        raise ValueError(msg)
    normalised = issuer.rstrip("/")
    document: dict[str, Any] = {
        "issuer": normalised,
        "jwks_uri": f"{normalised}{JWKS_PATH}",
        "response_types_supported": ["token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [JWS_ALGORITHM],
    }
    document.update(extra)
    return document
