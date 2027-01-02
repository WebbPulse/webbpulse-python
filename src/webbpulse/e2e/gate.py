"""Signed CloudFront session cookies for the web gate.

Both staging sites, and a production that declares `E2E_PRODUCTION_GATED`, sit behind a
CloudFront viewer-request function that admits a non-API request only when
`CloudFront-Policy`, `CloudFront-Signature` and `CloudFront-Key-Pair-Id` are present and
the policy's `AWS:EpochTime` is more than thirty seconds in the future; without them it
redirects to the Cognito hosted UI, and a request under the site's `/api/` prefix is
answered 401. The API host's authorizer admits either the `x-origin-verify` header or these
same cookies, which is how a browser-driven suite reaches the API.

The policy this module signs must be byte identical to the one the gate's login Lambda
issues, because the CloudFront function regex-matches the decoded policy text: no spaces
in the JSON, and the keys in the order `Statement`, `Resource`, `Condition`,
`DateLessThan`, `AWS:EpochTime`. The base64 uses CloudFront's own safe alphabet, where
`+` becomes `-`, `=` becomes `_` and `/` becomes `~`.

The signature is RSA PKCS1 v1.5 over SHA256 by default, announced to CloudFront with a
fourth `CloudFront-Hash-Algorithm=SHA256` cookie; CloudFront assumes SHA1 when that cookie
is absent, and needs no distribution or key group setting to accept either, since the
algorithm travels with each cookie set. SHA1 stays available for a gate whose login Lambda
and API authorizer still verify only RSA-SHA1, and a SHA1 session keeps the original three
cookies exactly. The `gate_cookies` fixture signs with `FIXTURE_HASH_ALGORITHM`, SHA256, so a
product must run `staging-access-gate` 2.89.0 or later, whose API authorizer verifies both
algorithms, before it takes this release.

Nothing here puts a PEM or a cookie value into an error message, but other libraries do: a
failed Playwright request quotes its `cookie` header. So the policy and the signature are
registered with the GitHub Actions runner as masked values when they are minted. The key
pair id is public and stays unmasked, because the shared e2e workflow hands it to a later
job and GitHub drops a job output that holds a masked value.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal

import pytest

from .masking import mask_in_runner_log

__all__ = [
    "COOKIE_NAMES",
    "DEFAULT_HASH_ALGORITHM",
    "DEFAULT_SESSION_SECONDS",
    "FIXTURE_HASH_ALGORITHM",
    "HASH_ALGORITHM_COOKIE",
    "GateCookies",
    "GateHashAlgorithm",
    "cloudfront_safe_base64",
    "gate_policy",
    "mint_gate_cookies",
    "sign_gate_policy",
]

COOKIE_NAMES = ("CloudFront-Policy", "CloudFront-Signature", "CloudFront-Key-Pair-Id")
DEFAULT_SESSION_SECONDS = 3600
HASH_ALGORITHM_COOKIE = "CloudFront-Hash-Algorithm"

GateHashAlgorithm = Literal["SHA256", "SHA1"]

DEFAULT_HASH_ALGORITHM: Final[GateHashAlgorithm] = "SHA256"
FIXTURE_HASH_ALGORITHM: Final[GateHashAlgorithm] = "SHA256"


def cloudfront_safe_base64(payload: bytes) -> str:
    """Encode bytes in CloudFront's URL-safe base64 alphabet.

    Standard base64 with `+` replaced by `-`, `=` by `_` and `/` by `~`, which is what the
    gate function decodes and what CloudFront itself verifies against.

    Args:
        payload: The bytes to encode.

    Returns:
        The encoded text.
    """
    return base64.b64encode(payload).decode("ascii").replace("+", "-").replace("=", "_").replace("/", "~")


def gate_policy(domain: str, expires: float) -> str:
    """Build the custom policy JSON for a cookie domain and an expiry.

    Serialised with no whitespace and in a fixed key order, because the CloudFront viewer
    function reads the expiry back out with a regular expression over the decoded text
    rather than by parsing it.

    Args:
        domain: The cookie domain the policy's resource wildcard covers.
        expires: The expiry as Unix epoch seconds; any fraction is dropped.

    Returns:
        The policy JSON text.
    """
    document = {
        "Statement": [
            {
                "Resource": f"https://*{domain}/*",
                "Condition": {"DateLessThan": {"AWS:EpochTime": int(expires)}},
            }
        ]
    }
    return json.dumps(document, separators=(",", ":"))


def sign_gate_policy(
    private_key_pem: str,
    domain: str,
    expires: int,
    *,
    hash_algorithm: GateHashAlgorithm = DEFAULT_HASH_ALGORITHM,
) -> tuple[str, str]:
    """Sign the gate policy with an RSA private key, returning the encoded pair.

    The signature is RSA PKCS1 v1.5 over the policy bytes, hashed with `hash_algorithm`.
    SHA256 is the default; SHA1 is for a gate whose login Lambda and API authorizer still
    verify only RSA-SHA1. The policy bytes are the same for either algorithm. The PEM never
    appears in a return value or a raised message.

    Args:
        private_key_pem: The unencrypted PEM of the gate's RSA signing key.
        domain: The cookie domain the policy covers.
        expires: The session expiry as Unix epoch seconds.
        hash_algorithm: The digest the signature is made over, `SHA256` or `SHA1`.

    Returns:
        The safe-base64 policy and the safe-base64 signature, in that order.

    Raises:
        TypeError: The key is not an RSA private key.
        ValueError: The hash algorithm is neither `SHA256` nor `SHA1`.
    """
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: PLC0415

    digests: dict[str, hashes.HashAlgorithm] = {"SHA256": hashes.SHA256(), "SHA1": hashes.SHA1()}
    digest = digests.get(hash_algorithm)
    if digest is None:
        msg = f"the gate hash algorithm must be SHA256 or SHA1, not {hash_algorithm!r}"
        raise ValueError(msg)
    key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        msg = "the gate signing key is not an RSA private key, which CloudFront signed cookies require"
        raise TypeError(msg)
    policy = gate_policy(domain, expires).encode("utf-8")
    signature = key.sign(policy, padding.PKCS1v15(), digest)
    return cloudfront_safe_base64(policy), cloudfront_safe_base64(signature)


@dataclass(frozen=True)
class GateCookies:
    """One minted staging session, in the shape each client wants it.

    `policy` and `signature` are already safe-base64 encoded. Both are excluded from the
    repr, since a dataclass repr reaches a pytest failure report.

    Attributes:
        policy: The safe-base64 policy.
        signature: The safe-base64 signature over the policy.
        key_pair_id: The CloudFront public key id the signature verifies against.
        domain: The cookie domain.
        expires: The session expiry as Unix epoch seconds.
        hash_algorithm: The digest the signature was made over.
    """

    policy: str = field(repr=False)
    signature: str = field(repr=False)
    key_pair_id: str
    domain: str
    expires: int
    hash_algorithm: GateHashAlgorithm = DEFAULT_HASH_ALGORITHM

    @property
    def values(self) -> Mapping[str, str]:
        """The cookie names mapped to their values, in the gate's own order.

        Returns:
            The three `COOKIE_NAMES`, followed by `CloudFront-Hash-Algorithm` when the
            signature is not SHA1, the algorithm CloudFront assumes without it.
        """
        cookies = {
            "CloudFront-Policy": self.policy,
            "CloudFront-Signature": self.signature,
            "CloudFront-Key-Pair-Id": self.key_pair_id,
        }
        if self.hash_algorithm != "SHA1":
            cookies[HASH_ALGORITHM_COOKIE] = self.hash_algorithm
        return cookies

    def as_httpx_cookies(self) -> Mapping[str, str]:
        """The cookies as the name to value mapping httpx's `cookies=` takes.

        Returns:
            A copy of `values`.
        """
        return dict(self.values)

    def as_playwright_cookies(self) -> list[dict[str, Any]]:
        """The cookies as the dicts `BrowserContext.add_cookies` takes.

        Scoped to the cookie domain with a leading dot so every host under the staging
        apex sends them, which is what the login Lambda's `Domain=` attribute produces.

        Returns:
            One cookie dict per entry in `values`.
        """
        domain = self.domain if self.domain.startswith(".") else f".{self.domain}"
        return [
            {
                "name": name,
                "value": value,
                "domain": domain,
                "path": "/",
                "expires": float(self.expires),
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            }
            for name, value in self.values.items()
        ]


def mint_gate_cookies(
    *,
    ssm_client: Any,
    parameter_name: str,
    key_pair_id: str,
    domain: str,
    environment: str,
    session_seconds: int = DEFAULT_SESSION_SECONDS,
    now: int | None = None,
    production_gated: bool = False,
    hash_algorithm: GateHashAlgorithm = DEFAULT_HASH_ALGORITHM,
) -> GateCookies:
    """Read the signing PEM from SSM and mint one web gate session.

    Refuses production the way `mint_test_token` does, because a production with no web
    gate holds no signing key that should be readable. `production_gated` lifts that only
    for a production the environment has declared gated, and the fixture passes it only on
    the anonymous read-only smoke. The parameter is read with decryption through the
    caller's own credentials and its value is never returned, logged or interpolated into
    a message. Under GitHub Actions the signed policy and signature are masked in the
    runner's log before they are returned.

    Args:
        ssm_client: A boto3 SSM client, or anything with its `get_parameter`.
        parameter_name: The SecureString parameter holding the signing PEM.
        key_pair_id: The CloudFront public key id for `CloudFront-Key-Pair-Id`.
        domain: The cookie domain.
        environment: The stage name; `production` is refused unless gated.
        session_seconds: How long the session lasts.
        now: The current Unix epoch seconds, for tests; the clock when None.
        production_gated: Whether this production is declared gated.
        hash_algorithm: The digest to sign with, `SHA256` or `SHA1`.

    Returns:
        The minted session.

    Raises:
        RuntimeError: The environment is an ungated production.
    """
    if environment.strip().lower() == "production" and not production_gated:
        msg = (
            "mint_gate_cookies refuses production. Production has no web gate, so there is "
            "no session to mint and no signing key that should be readable there."
        )
        raise RuntimeError(msg)
    response = ssm_client.get_parameter(Name=parameter_name, WithDecryption=True)
    pem = str(response["Parameter"]["Value"])
    expires = int(time.time() if now is None else now) + int(session_seconds)
    policy, signature = sign_gate_policy(pem, domain, expires, hash_algorithm=hash_algorithm)
    mask_in_runner_log(policy, signature)
    return GateCookies(
        policy=policy,
        signature=signature,
        key_pair_id=key_pair_id,
        domain=domain,
        expires=expires,
        hash_algorithm=hash_algorithm,
    )


@pytest.fixture(scope="session")
def gate_cookies(e2e_env: Any, request: Any) -> Iterator[GateCookies | None]:
    """The minted web gate session cookies, or None where no web gate is configured.

    The three `E2E_GATE_*` web gate variables are all set or all empty; the environment
    parse refuses a mix, so by here an empty parameter name means an ungated production, a
    local stack, or a deliberately gate-less stage. `boto3_session` is requested only after
    that check, so a run with no gate constructs no AWS client. Production mints only when
    `E2E_PRODUCTION_GATED` is declared on a read-only run, and is refused otherwise. It
    signs with `FIXTURE_HASH_ALGORITHM`, since these cookies also reach the API authorizer.

    Args:
        e2e_env: The parsed `E2EEnvironment`.
        request: The pytest fixture request.

    Yields:
        The minted session, or None where no web gate is configured.
    """
    if not e2e_env.gate_signing_key_ssm_parameter:
        yield None
        return
    boto3_session = request.getfixturevalue("boto3_session")
    yield mint_gate_cookies(
        ssm_client=boto3_session.client("ssm"),
        parameter_name=e2e_env.gate_signing_key_ssm_parameter,
        key_pair_id=e2e_env.gate_key_pair_id,
        domain=e2e_env.gate_cookie_domain,
        environment=e2e_env.environment,
        production_gated=e2e_env.production_gated and e2e_env.read_only,
        hash_algorithm=FIXTURE_HASH_ALGORITHM,
    )
