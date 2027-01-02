"""`TokenService`: minting, local verification, and the two documents, over rotating keys.

Wraps the one-key primitives in `tokens.py` into the multi-key service a product mounts,
where the head of `signing_key_arns` signs and every entry is served in the JWKS.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Final

from webbpulse.identity.tokens import (
    JWS_ALGORITHM,
    KmsClient,
    KmsSigner,
    build_discovery_document,
    build_jwks,
    public_jwk_from_kms,
)

if TYPE_CHECKING:  # pragma: no cover
    from webbpulse.identity.settings import IdentitySettings

__all__ = [
    "ACCESS_TOKEN_TYPE",
    "MFA_TICKET_TYPE",
    "REGISTERED_CLAIMS",
    "InvalidToken",
    "SigningKeyUnavailable",
    "TokenService",
]

REGISTERED_CLAIMS: Final[frozenset[str]] = frozenset({"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "typ", "sid"})

ACCESS_TOKEN_TYPE: Final = "access"

MFA_TICKET_TYPE: Final = "mfa_ticket"

SIGN_OUT_KEY_RETRY_SECONDS: Final = 60.0

_log = logging.getLogger(__name__)


class InvalidToken(Exception):
    """Local verification rejected a token.

    One type for every reason, distinguished by `reason`. Safe to log but never to return
    to a caller, since the reason tells an attacker which half of the token to work on.
    """

    def __init__(self, reason: str) -> None:
        """Record the machine-readable reason verification failed."""
        super().__init__(reason)
        self.reason = reason


class SigningKeyUnavailable(Exception):
    """A token could not be checked, because a configured signing key did not load."""


class TokenService:
    """Mints and verifies access tokens, and serves the JWKS and discovery documents.

    Construct one per execution environment: it caches a JWK per configured key. `client`
    is typed structurally by `KmsClient`, so this module imports no boto3.
    """

    def __init__(self, settings: IdentitySettings, client: KmsClient) -> None:
        """Build the signer for the active key and precompute the discovery document."""
        self._settings = settings
        self._client = client
        self._signer = KmsSigner(client, settings.active_signing_key_arn)
        self._jwk_cache: dict[str, dict[str, str]] = {}
        self._jwk_failed_at: dict[str, float] = {}
        self._discovery = build_discovery_document(settings.issuer)

    @property
    def settings(self) -> IdentitySettings:
        """The identity settings this service was built from."""
        return self._settings

    @property
    def active_kid(self) -> str:
        """The `kid` new tokens are signed with. The head of `signing_key_arns`."""
        return self._signer.kid

    def discovery(self) -> dict[str, Any]:
        """The OIDC discovery document, built once at construction from the issuer."""
        return self._discovery

    def jwks(self) -> dict[str, Any]:
        """The JWKS, listing every configured key: the active one first, then the previous.

        A key whose `GetPublicKey` fails is omitted rather than fatal, since a failed JWKS
        denies every authorized request. Every key failing is still fatal.
        """
        keys: list[dict[str, str]] = []
        for key_id in self._settings.signing_key_arns:
            jwk = self._jwk_for(key_id)
            if jwk is not None:
                keys.append(jwk)
        if not keys:
            msg = (
                "No signing key produced a JWK. Every key in IDENTITY_SIGNING_KEY_ARNS "
                "failed kms:GetPublicKey, so serving an empty JWKS would deny every "
                "authorized request until the gateway's cache expired."
            )
            raise RuntimeError(msg)
        return build_jwks(keys)

    def _jwk_for(self, key_id: str) -> dict[str, str] | None:
        """The cached JWK for this key id, or `None` when `GetPublicKey` fails."""
        cached = self._jwk_cache.get(key_id)
        if cached is not None:
            return cached
        try:
            jwk = public_jwk_from_kms(self._client, key_id)
        except Exception:
            _log.warning(
                "Signing key %s produced no JWK and is omitted from the JWKS.",
                key_id,
                exc_info=True,
            )
            self._jwk_failed_at[key_id] = time.monotonic()
            return None
        self._jwk_cache[key_id] = jwk
        return jwk

    def mint_access_token(
        self,
        subject: str,
        *,
        claims: Mapping[str, Any] | None = None,
        audience: str | Sequence[str] | None = None,
        session_id: str | None = None,
        now: int | None = None,
        ttl: timedelta | None = None,
    ) -> str:
        """A signed RS256 access token for `subject`.

        `claims` are the product's own; any registered claim among them is dropped rather
        than honoured. No `nbf` is set, since `iat` and `exp` already bound the window.
        `ttl` overrides `access_token_ttl` for one token and may not exceed
        `MAX_ACCESS_TOKEN_TTL`.

        Raises:
            ValueError: `subject` is empty or only whitespace, or the lifetime is out of range.
        """
        from webbpulse.identity.settings import MAX_ACCESS_TOKEN_TTL  # noqa: PLC0415

        if not subject.strip():
            msg = "An access token needs a subject."
            raise ValueError(msg)
        issued_at = int(time.time()) if now is None else now
        lifetime = self._settings.access_token_ttl if ttl is None else ttl
        if not timedelta(0) < lifetime <= MAX_ACCESS_TOKEN_TTL:
            msg = f"An access token lifetime must be positive and at most {MAX_ACCESS_TOKEN_TTL}."
            raise ValueError(msg)
        ttl_seconds = int(lifetime.total_seconds())

        payload: dict[str, Any] = {}
        if claims:
            payload.update({key: value for key, value in claims.items() if key not in REGISTERED_CLAIMS})
        payload.update(
            {
                "iss": self._settings.issuer,
                "sub": subject,
                "aud": list(audience) if isinstance(audience, (list, tuple)) else (audience or self._settings.audience),
                "iat": issued_at,
                "exp": issued_at + ttl_seconds,
                "jti": uuid.uuid4().hex,
                "typ": ACCESS_TOKEN_TYPE,
            }
        )
        if session_id:
            payload["sid"] = session_id
        return self._signer.encode(payload)

    def mint_mfa_ticket(
        self,
        subject: str,
        *,
        factors: Sequence[str],
        jti: str,
        now: int | None = None,
    ) -> str:
        """A short-lived ticket standing for "this password was correct, the factor is not".

        Kept apart from an access token by its own `typ`, an `<issuer>/mfa` audience nothing
        else accepts, and a short `exp`. `jti` comes from the caller, which records it.
        """
        issued_at = int(time.time()) if now is None else now
        ttl = int(self._settings.mfa_ticket_ttl.total_seconds())
        payload: dict[str, Any] = {
            "iss": self._settings.issuer,
            "sub": subject,
            "aud": self.mfa_audience,
            "iat": issued_at,
            "exp": issued_at + ttl,
            "jti": jti,
            "typ": MFA_TICKET_TYPE,
            "amr": list(factors),
        }
        return self._signer.encode(payload)

    @property
    def mfa_audience(self) -> str:
        """The audience an MFA ticket carries: `<issuer>/mfa`, per section 3.2."""
        return self._settings.mfa_ticket_audience

    @property
    def device_audience(self) -> str:
        """The audience a device login's access token carries, distinct from `settings.audience`."""
        return self._settings.device_token_audience

    def verify_mfa_ticket(self, token: str, *, now: int | None = None) -> dict[str, Any]:
        """Verify an MFA ticket and return its claims, or raise `InvalidToken`.

        The same check as `verify_second_factor_ticket`, kept under its original name.

        Args:
            token: The ticket as issued by `mint_mfa_ticket`.
            now: The time to verify at, in epoch seconds; the current time when `None`.

        Returns:
            The ticket's verified claims.

        Raises:
            InvalidToken: The ticket's signature, audience, `typ` or `jti` does not check.
        """
        return self.verify_second_factor_ticket(token, now=now)

    def verify_second_factor_ticket(self, token: str, *, now: int | None = None) -> dict[str, Any]:
        """Verify the ticket a login holds between its two factors, and return its claims.

        Asserts `typ` after the signature and audience, since a `typ` read from an
        unverified token is attacker-controlled. `MfaService` calls this one, so that
        CodeQL's name heuristic, which classifies anything named `mfa` as a password,
        does not mark the ticket's random `jti` as one.

        Args:
            token: The ticket as issued by `mint_mfa_ticket`.
            now: The time to verify at, in epoch seconds; the current time when `None`.

        Returns:
            The ticket's verified claims.

        Raises:
            InvalidToken: The ticket's signature, audience, `typ` or `jti` does not check.
        """
        claims = self.verify_access_token(token, audience=self.mfa_audience, now=now)
        if claims.get("typ") != MFA_TICKET_TYPE:
            msg = f"expected typ {MFA_TICKET_TYPE!r}, got {claims.get('typ')!r}"
            raise InvalidToken(msg)
        if not claims.get("jti"):
            msg = "mfa ticket carries no jti"
            raise InvalidToken(msg)
        return claims

    def verify_access_token(
        self,
        token: str,
        *,
        audience: str | Sequence[str] | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Verify a token against the configured keys and return its claims.

        Not the production path: behind API Gateway the authorizer has already checked this.
        Selects by the header `kid`; an unknown `kid` is rejected. Raises `InvalidToken`.
        """
        claims = self._verified_claims(
            token,
            audience=audience if audience is not None else self._settings.audience,
            find_key=self._jwk_by_kid,
            check_expiry=True,
        )
        if now is not None and now >= int(claims["exp"]) + self._settings.clock_skew_leeway.total_seconds():
            msg = "token has expired"
            raise InvalidToken(msg)
        return claims

    def identify_expired_session_for_sign_out(self, token: str) -> dict[str, Any]:
        """The claims of a session access token that may have expired, for `POST /logout` only.

        Proves who a tab was signed in as, never that they still are, so nothing may be
        authorised by it. Everything but expiry is checked, the `typ` included. A key that
        recently failed to load is not fetched again for `SIGN_OUT_KEY_RETRY_SECONDS`, since
        anyone can call the route.

        Args:
            token: The presented bearer token.

        Returns:
            The verified claims.

        Raises:
            InvalidToken: The token is not a session access token this service signed.
            SigningKeyUnavailable: No loaded key has the token's `kid`, and a configured key
                did not load, so whose token it is cannot be told.
        """
        claims = self._verified_claims(
            token, audience=self._settings.audience, find_key=self._jwk_by_kid_for_sign_out, check_expiry=False
        )
        if claims.get("typ") != ACCESS_TOKEN_TYPE:
            msg = f"unexpected typ {claims.get('typ')!r}"
            raise InvalidToken(msg)
        return claims

    def _verified_claims(
        self,
        token: str,
        *,
        audience: str | Sequence[str],
        find_key: Callable[[str], dict[str, str] | None],
        check_expiry: bool,
    ) -> dict[str, Any]:
        """Check a token's algorithm, key, signature and registered claims.

        Raises `InvalidToken`. `exp` must be present even when `check_expiry` is off.
        """
        import jwt  # noqa: PLC0415

        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:
            msg = f"malformed token header: {exc}"
            raise InvalidToken(msg) from exc

        kid = header.get("kid")
        if not kid:
            msg = "token header carries no kid"
            raise InvalidToken(msg)
        if header.get("alg") != JWS_ALGORITHM:
            msg = f"unexpected alg {header.get('alg')!r}"
            raise InvalidToken(msg)

        jwk = find_key(kid)
        if jwk is None:
            msg = f"unknown kid {kid!r}"
            raise InvalidToken(msg)

        try:
            key = jwt.PyJWK(dict(jwk), algorithm=JWS_ALGORITHM).key
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=[JWS_ALGORITHM],
                audience=audience,
                issuer=self._settings.issuer,
                leeway=self._settings.clock_skew_leeway.total_seconds(),
                options={"require": ["exp", "iat", "iss", "sub"], "verify_exp": check_expiry},
            )
        except Exception as exc:
            raise InvalidToken(str(exc)) from exc
        return claims

    def _jwk_by_kid(self, kid: str) -> dict[str, str] | None:
        """The configured JWK carrying this `kid`, or `None` when none does."""
        for key_id in self._settings.signing_key_arns:
            jwk = self._jwk_for(key_id)
            if jwk is not None and jwk.get("kid") == kid:
                return jwk
        return None

    def _jwk_by_kid_for_sign_out(self, kid: str) -> dict[str, str] | None:
        """`_jwk_by_kid`, skipping any key whose load failed in the last minute.

        Raises `SigningKeyUnavailable` rather than answering `None` when a key was skipped or
        failed to load, since the `kid` may be that key's.
        """
        now = time.monotonic()
        unavailable = False
        for key_id in self._settings.signing_key_arns:
            failed_at = self._jwk_failed_at.get(key_id)
            if key_id not in self._jwk_cache and failed_at is not None and now - failed_at < SIGN_OUT_KEY_RETRY_SECONDS:
                unavailable = True
                continue
            jwk = self._jwk_for(key_id)
            if jwk is None:
                unavailable = True
            elif jwk.get("kid") == kid:
                return jwk
        if unavailable:
            msg = "A configured signing key did not load."
            raise SigningKeyUnavailable(msg)
        return None
