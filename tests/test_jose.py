"""Tests for `webbpulse.jose`, the dependency-free JWK, JWKS and discovery builders.

The import checks run in a fresh interpreter, because this test session has already
imported most of the package.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

import webbpulse.identity
import webbpulse.jose
from webbpulse.identity import tokens
from webbpulse.identity.tokens import KmsSigner, public_jwk_from_kms
from webbpulse.jose import (
    DISCOVERY_PATH,
    JWKS_PATH,
    b64url,
    build_discovery_document,
    build_jwks,
    jwk,
    kid_for_der,
    rsa_public_numbers,
)
from webbpulse.testing import FakeKms

cryptography = pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402

KEY_ARN: Final = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
EXPLICIT_KID: Final = "aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
FORBIDDEN_MODULES: Final[tuple[str, ...]] = (
    "boto3",
    "botocore",
    "fastapi",
    "pydantic",
    "cryptography",
    "jwt",
    "webbpulse.identity",
)


def _der_of(key: rsa.RSAPrivateKey) -> bytes:
    """Return the DER SubjectPublicKeyInfo of a key's public half.

    Args:
        key: The private key whose public half is encoded.

    Returns:
        The DER bytes `kms:GetPublicKey` would return for it.
    """
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _unpadded(value: int) -> str:
    """Encode an integer as JOSE does, through `cryptography`'s view of the key.

    Args:
        value: The integer to encode.

    Returns:
        Unpadded base64url of its minimal big-endian bytes.
    """
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_importing_jose_loads_no_heavy_dependency() -> None:
    """The module imports without boto3, FastAPI, pydantic, cryptography or the identity package."""
    script = "import json, sys\nimport webbpulse.jose\nprint(json.dumps(sorted(sys.modules)))\n"
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    loaded = set(json.loads(result.stdout))

    assert "webbpulse.jose" in loaded
    assert not {
        name
        for name in loaded
        for forbidden in FORBIDDEN_MODULES
        if name == forbidden or name.startswith(f"{forbidden}.")
    }


def test_the_module_runs_vendored_as_one_file_without_site_packages(tmp_path: Path, rsa_key: rsa.RSAPrivateKey) -> None:
    """Copied alone into a directory, the module builds the same JWK with only the stdlib."""
    shutil.copy(webbpulse.jose.__file__, tmp_path / "jose_vendored.py")
    der = _der_of(rsa_key)
    script = (
        "import base64, json, sys\n"
        f"sys.path.insert(0, {str(tmp_path)!r})\n"
        "import jose_vendored\n"
        "der = base64.b64decode(sys.stdin.read())\n"
        f"print(json.dumps(jose_vendored.jwk(der, kid={EXPLICIT_KID!r})))\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", script],
        input=base64.b64encode(der).decode("ascii"),
        capture_output=True,
        text=True,
        check=True,
    )

    assert json.loads(result.stdout) == jwk(der, kid=EXPLICIT_KID)


def test_rsa_public_numbers_match_cryptography(rsa_key: rsa.RSAPrivateKey) -> None:
    """The stdlib DER walk reads the same modulus and exponent `cryptography` does."""
    numbers = rsa_key.public_key().public_numbers()

    assert rsa_public_numbers(_der_of(rsa_key)) == (numbers.n, numbers.e)


def test_jwk_defaults_its_kid_to_the_der_hash(rsa_key: rsa.RSAPrivateKey) -> None:
    """Without a `kid`, the JWK carries `kid_for_der` and the minimal `n` and `e` encodings."""
    der = _der_of(rsa_key)
    numbers = rsa_key.public_key().public_numbers()

    assert jwk(der) == {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid_for_der(der),
        "n": _unpadded(numbers.n),
        "e": _unpadded(numbers.e),
    }
    assert jwk(der)["e"] == "AQAB"


def test_jwk_publishes_an_explicit_kid_unchanged(rsa_key: rsa.RSAPrivateKey) -> None:
    """An explicit `kid` replaces the hash, and the key material is untouched."""
    der = _der_of(rsa_key)

    entry = jwk(der, kid=EXPLICIT_KID)

    assert entry["kid"] == EXPLICIT_KID
    assert {k: v for k, v in entry.items() if k != "kid"} == {k: v for k, v in jwk(der).items() if k != "kid"}


def test_kid_for_der_is_base64url_sha256() -> None:
    """The default `kid` is the unpadded base64url SHA-256 of the DER bytes."""
    assert kid_for_der(b"abc") == "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    assert b64url(b"\xfb\xff") == "-_8"


def test_a_non_rsa_key_is_refused() -> None:
    """An EC SubjectPublicKeyInfo fails loudly rather than yielding a bogus RS256 JWK."""
    ec_der = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    )

    with pytest.raises(ValueError, match="not an RSA key"):
        jwk(ec_der)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda der: der[:-1], "overruns"),
        (lambda der: der + b"\x00", "Trailing bytes"),
        (lambda der: b"\x31" + der[1:], "Expected DER tag"),
        (lambda _der: b"\x30", "truncated"),
    ],
)
def test_malformed_der_is_refused(rsa_key: rsa.RSAPrivateKey, mutate: Callable[[bytes], bytes], message: str) -> None:
    """Truncated, padded or mistagged input raises instead of reading past the buffer."""
    with pytest.raises(ValueError, match=message):
        rsa_public_numbers(mutate(_der_of(rsa_key)))


def test_build_jwks_lists_the_keys_in_order(rsa_key: rsa.RSAPrivateKey) -> None:
    """The JWKS is a `keys` array holding each JWK as given."""
    der = _der_of(rsa_key)
    first = jwk(der, kid="new")
    second = jwk(der, kid="old")

    assert build_jwks([first, second]) == {"keys": [first, second]}
    assert build_jwks([]) == {"keys": []}


def test_discovery_document_normalises_the_issuer() -> None:
    """A trailing slash is dropped from both `issuer` and `jwks_uri`."""
    document = build_discovery_document("https://issuer.example/")

    assert document == {
        "issuer": "https://issuer.example",
        "jwks_uri": f"https://issuer.example{JWKS_PATH}",
        "response_types_supported": ["token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }


def test_discovery_document_takes_extra_members_over_the_defaults() -> None:
    """Extra members are added, and one sharing a default's name replaces it."""
    document = build_discovery_document(
        "https://issuer.example",
        response_types_supported=["id_token"],
        scopes_supported=["openid"],
        claims_supported=["sub", "aud"],
    )

    assert document["response_types_supported"] == ["id_token"]
    assert document["scopes_supported"] == ["openid"]
    assert document["claims_supported"] == ["sub", "aud"]
    assert document["issuer"] == "https://issuer.example"


def test_the_old_import_paths_re_export_the_same_objects() -> None:
    """`webbpulse.identity.tokens` and `webbpulse.identity` hand out the `jose` builders."""
    assert tokens.build_jwks is build_jwks
    assert tokens.build_discovery_document is build_discovery_document
    assert tokens.kid_for_der is kid_for_der
    assert tokens.jwk is jwk
    assert tokens.JWKS_PATH == JWKS_PATH
    assert tokens.DISCOVERY_PATH == DISCOVERY_PATH
    assert webbpulse.identity.build_jwks is build_jwks
    assert webbpulse.identity.build_discovery_document is build_discovery_document
    assert webbpulse.identity.kid_for_der is kid_for_der


def test_signer_puts_an_explicit_kid_in_the_header_without_fetching_the_key(rsa_key: rsa.RSAPrivateKey) -> None:
    """An explicit `kid` lands in the JWS header, and no `kms:GetPublicKey` is spent on it."""
    fake_kms = FakeKms(rsa_key)
    signer = KmsSigner(fake_kms, KEY_ARN, kid=EXPLICIT_KID)

    token = signer.encode({"sub": "run-1"})
    header_segment = token.split(".", 1)[0]
    header = json.loads(base64.urlsafe_b64decode(header_segment + "=" * (-len(header_segment) % 4)))

    assert signer.kid == EXPLICIT_KID
    assert header["kid"] == EXPLICIT_KID
    assert fake_kms.get_public_key_calls == []


def test_signer_defaults_to_the_der_hash_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    """Without a `kid`, the signer derives the same value the default JWK publishes."""
    fake_kms = FakeKms(rsa_key)

    assert KmsSigner(fake_kms, KEY_ARN).kid == kid_for_der(_der_of(rsa_key))


def test_a_token_with_an_explicit_kid_verifies_against_the_matching_jwks_entry(rsa_key: rsa.RSAPrivateKey) -> None:
    """End to end: the explicit `kid` selects the JWKS entry, and the token verifies with it."""
    jwt = pytest.importorskip("jwt")
    fake_kms = FakeKms(rsa_key)
    signer = KmsSigner(fake_kms, KEY_ARN, kid=EXPLICIT_KID)
    document = build_jwks([public_jwk_from_kms(fake_kms, KEY_ARN, kid=EXPLICIT_KID)])
    token = signer.encode({"sub": "run-1", "iss": "https://issuer.example", "aud": "sts.amazonaws.com"})

    kid = jwt.get_unverified_header(token)["kid"]
    entry = next(key for key in document["keys"] if key["kid"] == kid)
    claims = jwt.decode(
        token,
        jwt.PyJWK.from_dict(entry).key,
        algorithms=["RS256"],
        issuer="https://issuer.example",
        audience="sts.amazonaws.com",
    )

    assert entry["kid"] == EXPLICIT_KID
    assert claims["sub"] == "run-1"


def test_public_jwk_from_kms_defaults_to_the_der_hash_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    """The KMS JWK keeps its existing `kid` when none is given, so current consumers are unaffected."""
    fake_kms = FakeKms(rsa_key)

    assert public_jwk_from_kms(fake_kms, KEY_ARN) == jwk(_der_of(rsa_key))


def test_jwk_refuses_an_empty_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    """An empty explicit `kid` raises rather than publishing a key nothing can select."""
    with pytest.raises(ValueError, match="must not be empty"):
        jwk(_der_of(rsa_key), kid="")


def test_signer_refuses_an_empty_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    """`KmsSigner` refuses an empty `kid` at construction, before any token is signed."""
    fake_kms = FakeKms(rsa_key)

    with pytest.raises(ValueError, match="must not be empty"):
        KmsSigner(fake_kms, KEY_ARN, kid="")
    assert fake_kms.get_public_key_calls == []


def test_public_jwk_from_kms_refuses_an_empty_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    """`public_jwk_from_kms` refuses an empty `kid` without calling KMS."""
    fake_kms = FakeKms(rsa_key)

    with pytest.raises(ValueError, match="must not be empty"):
        public_jwk_from_kms(fake_kms, KEY_ARN, kid="")
    assert fake_kms.get_public_key_calls == []


@pytest.mark.parametrize("member", ["issuer", "jwks_uri"])
def test_discovery_document_refuses_derived_members_as_extras(member: str) -> None:
    """`issuer` and `jwks_uri` come from the issuer argument and cannot be overridden."""
    extra: dict[str, object] = {member: "https://elsewhere.example"}

    with pytest.raises(ValueError, match=member):
        build_discovery_document("https://issuer.example", **extra)
