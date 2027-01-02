"""Verify an access token against the issuer's published JWKS, with no KMS grant.

`TokenService.verify_access_token` reads its keys through `kms:GetPublicKey`, so it is
available only where the signing key ARNs and that grant are, which is the identity
function alone. This module is the reader's half of the same contract: it fetches the
public key set over HTTPS from the issuer's discovery document and verifies RS256 with
`iss`, `aud`, `exp` and `nbf`, so any function holding only the issuer and audience can
resolve a bearer token in process.

The key set is cached across invocations. An unknown `kid` triggers at most one refetch
per `cooldown`, which is what lets a signing key rotation be picked up without turning an
unknown `kid` into an unbounded fetch loop.

`cached_verifier` hands out one verifier per issuer, audience, JWKS URI and fetch timeout
for the life of the process, and `verified_bearer_subject` is the optional-auth read on top of it: the
`sub` of a verified Bearer token, or `""` for anything else.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Final

from webbpulse.identity.service import ACCESS_TOKEN_TYPE, InvalidToken
from webbpulse.identity.tokens import DISCOVERY_PATH, JWKS_PATH, JWS_ALGORITHM

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import Request

    from webbpulse.identity.settings import IdentitySettings

__all__ = [
    "DEFAULT_CACHE_LIFESPAN",
    "DEFAULT_COOLDOWN",
    "DEFAULT_TIMEOUT",
    "JwksVerifier",
    "cached_verifier",
    "clear_verifier_cache",
    "discovery_jwks_uri",
    "verified_bearer_subject",
]

DEFAULT_CACHE_LIFESPAN: Final = 600.0

DEFAULT_COOLDOWN: Final = 30.0

DEFAULT_TIMEOUT: Final = 10.0

_REQUIRED_CLAIMS: Final[list[str]] = ["exp", "iat", "iss", "sub"]

_log = logging.getLogger(__name__)


def _failure_code(exc: Exception) -> str:
    """The fixed word for a PyJWT decoding error, which never quotes the token.

    Args:
        exc: What `jwt.decode` raised.

    Returns:
        The code of the first matching error, `"invalid"` for any other PyJWT refusal, and
        `"error"` for a fault that is not about the token.
    """
    import jwt  # noqa: PLC0415

    codes: tuple[tuple[type[Exception], str], ...] = (
        (jwt.ExpiredSignatureError, "expired"),
        (jwt.InvalidSignatureError, "signature"),
        (jwt.InvalidIssuerError, "issuer"),
        (jwt.InvalidAudienceError, "audience"),
        (jwt.InvalidIssuedAtError, "issued_at"),
        (jwt.ImmatureSignatureError, "not_yet_valid"),
        (jwt.MissingRequiredClaimError, "claim_missing"),
    )
    fallback = "invalid" if isinstance(exc, jwt.PyJWTError) else "error"
    return next((code for kind, code in codes if isinstance(exc, kind)), fallback)


def discovery_jwks_uri(issuer: str, *, timeout: float = DEFAULT_TIMEOUT) -> str:
    """The `jwks_uri` the issuer's discovery document advertises.

    Read once at construction rather than per request. A discovery document that omits
    `jwks_uri`, or advertises one for a different issuer, is refused rather than guessed.
    """
    from urllib.request import urlopen  # noqa: PLC0415

    normalised = issuer.rstrip("/")
    url = f"{normalised}{DISCOVERY_PATH}"
    with urlopen(url, timeout=timeout) as response:
        document = json.loads(response.read())

    if not isinstance(document, dict):
        msg = f"discovery document at {url} is not a JSON object"
        raise InvalidToken(msg)

    jwks_uri = document.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri:
        msg = f"discovery document at {url} advertises no jwks_uri"
        raise InvalidToken(msg)
    if not jwks_uri.startswith(f"{normalised}/"):
        msg = f"discovery document at {url} advertises a foreign jwks_uri"
        raise InvalidToken(msg)
    return jwks_uri


class JwksVerifier:
    """Verifies access tokens against the issuer's JWKS, caching the key set.

    Construct one per execution environment and reuse it: the cache lives on the
    instance, so a per-request instance would fetch the key set on every request.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Sequence[str],
        jwks_uri: str | None = None,
        leeway: float = 30.0,
        cache_lifespan: float = DEFAULT_CACHE_LIFESPAN,
        cooldown: float = DEFAULT_COOLDOWN,
        timeout: float = DEFAULT_TIMEOUT,
        client: Any | None = None,
        key_source: Callable[[str], Any] | None = None,
        accept_future_iat: bool = False,
    ) -> None:
        """Resolve the JWKS URI and build the cached key client.

        `jwks_uri` skips the discovery fetch, which is what a caller holding the URL
        directly should pass. `client` is for tests and is used as given.

        `key_source` takes a `kid` and returns its public key, such as `SigningKeyStore.get`,
        and replaces the key client. It is called without this verifier's lock, so it must be
        safe to call from several threads. `accept_future_iat` accepts a token whose `iat` is
        ahead of this clock, which must still be a number; the caller decides what to do.
        """
        if not issuer.strip():
            msg = "issuer is required"
            raise ValueError(msg)
        if not audience:
            msg = "audience is required"
            raise ValueError(msg)

        self._issuer = issuer.rstrip("/")
        self._audience = audience
        self._leeway = leeway
        self._lock = threading.Lock()
        self._key_source = key_source
        self._accept_future_iat = accept_future_iat

        if key_source is not None:
            self._client: Any = None
            self._jwks_uri = jwks_uri or ""
            return

        if client is not None:
            self._client = client
            self._jwks_uri = jwks_uri or ""
            return

        self._jwks_uri = jwks_uri or f"{self._issuer}{JWKS_PATH}"

        from jwt import PyJWKClient  # noqa: PLC0415

        self._client = PyJWKClient(
            self._jwks_uri,
            cache_jwk_set=True,
            lifespan=cache_lifespan,
            cooldown_duration=cooldown,
            timeout=timeout,
        )

    @classmethod
    def from_settings(
        cls, settings: IdentitySettings, *, accept_device_tokens: bool = False, **overrides: Any
    ) -> JwksVerifier:
        """A verifier for the issuer and audience these settings name.

        Reads no signing key ARN, so it builds on a function that has none.
        `accept_device_tokens` also accepts the device login audience
        (`settings.device_token_audience`), which a resource server serving a CLI opts into;
        such a server must also check `device_grant_is_live` for tokens carrying
        `grant: "device"`. Identity's own session routes never accept them.
        """
        audience: str | list[str] = settings.audience
        if accept_device_tokens:
            audience = [settings.audience, settings.device_token_audience]
        return cls(issuer=settings.issuer, audience=audience, **overrides)

    @property
    def jwks_uri(self) -> str:
        """The URL the key set is fetched from."""
        return self._jwks_uri

    def verify(self, token: str, *, expected_type: str | None = ACCESS_TOKEN_TYPE) -> dict[str, Any]:
        """Verify `token` and return its claims, or raise `InvalidToken`.

        RS256 only, and `alg` is checked against the header before any key is fetched so
        an `alg` confusion token is refused without a network call.
        """
        import jwt  # noqa: PLC0415

        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:
            msg = f"malformed token header: {exc}"
            raise InvalidToken(msg, code="malformed") from exc

        if header.get("alg") != JWS_ALGORITHM:
            msg = f"unexpected alg {header.get('alg')!r}"
            raise InvalidToken(msg, code="algorithm")
        if not header.get("kid"):
            msg = "token header carries no kid"
            raise InvalidToken(msg, code="kid_missing")

        key = self._signing_key(token) if self._key_source is None else self._key_source(header["kid"])

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=[JWS_ALGORITHM],
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={
                    "require": _REQUIRED_CLAIMS,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": not self._accept_future_iat,
                    "verify_aud": True,
                    "verify_iss": True,
                    "verify_signature": True,
                },
            )
        except Exception as exc:
            raise InvalidToken(str(exc), code=_failure_code(exc)) from exc

        issued_at = claims["iat"]
        if self._accept_future_iat and (isinstance(issued_at, bool) or not isinstance(issued_at, int | float)):
            msg = "iat is not a number"
            raise InvalidToken(msg, code="issued_at")
        if expected_type is not None and claims.get("typ") != expected_type:
            msg = f"expected typ {expected_type!r}, got {claims.get('typ')!r}"
            raise InvalidToken(msg, code="type")
        return claims

    def _signing_key(self, token: str) -> Any:
        """The public key for this token's `kid`, from the cache or a bounded refetch."""
        with self._lock:
            try:
                return self._client.get_signing_key_from_jwt(token).key
            except Exception as exc:
                _log.debug("No JWKS signing key matched the token's kid.", exc_info=True)
                msg = f"no signing key for the token's kid: {exc}"
                raise InvalidToken(msg) from exc


_VERIFIERS: dict[tuple[str, tuple[str, ...], str, float], JwksVerifier] = {}

_VERIFIERS_LOCK = threading.Lock()


def _audiences(audience: str | Sequence[str]) -> tuple[str, ...]:
    """The non-blank audiences, stripped and de-duplicated in order."""
    values = [audience] if isinstance(audience, str) else list(audience)
    cleaned: list[str] = []
    for value in values:
        stripped = value.strip()
        if stripped and stripped not in cleaned:
            cleaned.append(stripped)
    return tuple(cleaned)


def cached_verifier(
    issuer: str,
    audience: str | Sequence[str],
    *,
    jwks_uri: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> JwksVerifier | None:
    """The process-wide `JwksVerifier` for this issuer, audience, JWKS URI and timeout.

    None when the issuer or every audience is blank, which is how a function without the
    identity environment reads, and when the verifier cannot be built. Blank `jwks_uri`
    means the issuer's default. One instance per key, so its key set cache is shared by
    every caller in the execution environment. `timeout` is part of the key, so a caller
    never receives a verifier built with another caller's key set fetch timeout.

    Args:
        issuer: The token issuer; surrounding blanks and a trailing slash are ignored.
        audience: One audience or several; blank entries are dropped.
        jwks_uri: The key set URL, or None or blank for the issuer's default path.
        timeout: Seconds allowed for each key set fetch. The default covers a cold start
            of the issuer's own Lambda.

    Returns:
        The shared verifier, or None when the inputs are blank or it cannot be built.
    """
    normalised = issuer.strip().rstrip("/")
    audiences = _audiences(audience)
    if not normalised or not audiences:
        return None
    uri = (jwks_uri or "").strip()
    key = (normalised, audiences, uri, timeout)
    with _VERIFIERS_LOCK:
        verifier = _VERIFIERS.get(key)
        if verifier is not None:
            return verifier
        try:
            verifier = JwksVerifier(
                issuer=normalised,
                audience=audiences[0] if len(audiences) == 1 else list(audiences),
                jwks_uri=uri or None,
                timeout=timeout,
            )
        except Exception:
            _log.debug("Could not build a JWKS verifier for %s.", normalised, exc_info=True)
            return None
        _VERIFIERS[key] = verifier
        return verifier


def clear_verifier_cache() -> None:
    """Drop every verifier `cached_verifier` built. For tests that change the environment."""
    with _VERIFIERS_LOCK:
        _VERIFIERS.clear()


def verified_bearer_subject(
    request: Request,
    verifier: JwksVerifier | Callable[[str], Mapping[str, Any]] | None,
) -> str:
    """The `sub` of the request's Bearer token verified in process, or `""`.

    `verifier` is a `JwksVerifier` or any callable returning claims, such as
    `TokenService.verify_access_token`. No Bearer header, no verifier, or a token that does
    not verify all answer `""` rather than raise, so a bad or expired token on an optional
    auth route reads as an anonymous caller.
    """
    if verifier is None:
        return ""

    from webbpulse.identity.scopes import bearer_credential  # noqa: PLC0415

    presented = bearer_credential(request)
    if not presented:
        return ""
    verify = verifier.verify if isinstance(verifier, JwksVerifier) else verifier
    try:
        claims = verify(presented)
    except Exception:
        _log.debug("A Bearer token did not verify.", exc_info=True)
        return ""
    subject = claims.get("sub")
    return subject if isinstance(subject, str) else ""
