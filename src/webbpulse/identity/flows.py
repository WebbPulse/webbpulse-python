"""The flows: register, login, change password, verification, reset, refresh, logout.

The service layer behind `router.py`, holding every decision about whether something is
allowed. Imports no web framework, so each path is reachable from a plain unit test.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping as RuntimeMapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, NoReturn, cast

from webbpulse.dynamodb import now_iso
from webbpulse.identity.hooks import (
    AuthenticationRefused,
    BaseIdentityHooks,
    SessionPayloadHooks,
    merge_session_payload,
)
from webbpulse.identity.lockout import (
    LOCKOUT_UNREADABLE_DELAY,
    LockoutState,
    LoginAttemptStore,
    email_key,
    emit_failed_closed,
    ip_key,
    lockout_state,
    mfa_key,
    new_attempt,
)
from webbpulse.identity.mfa import (
    AMR_PASSWORD,
    PASSKEY_FACTOR,
    Enrolment,
    MfaChallenge,
    MfaRejected,
    MfaService,
    RecoveryCodeSet,
    access_token_amr,
)
from webbpulse.identity.oauth import AMR_OAUTH, ProviderTokens
from webbpulse.identity.passwords import (
    check_password,
    equalise_password_timing,
    normalise_password,
)
from webbpulse.identity.sessions import SessionService
from webbpulse.identity.sso import SSO_CONNECTION_CLAIM, sso_connection_from_amr, sso_session_amr
from webbpulse.identity.storage import CredentialRecord, PurgeCoveredByTtl
from webbpulse.messages import rate_limited

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Callable, Mapping, Sequence

    from webbpulse.identity.desktop_handoff import DesktopHandoffService, MintedHandoff
    from webbpulse.identity.email import EmailMessage, EmailSender
    from webbpulse.identity.hooks import IdentityHooks, SessionPayload
    from webbpulse.identity.passkeys import PasskeyService, RegistrationChallenge
    from webbpulse.identity.service import TokenService
    from webbpulse.identity.sessions import SessionSummary, SignedOutEverywhere
    from webbpulse.identity.settings import IdentitySettings
    from webbpulse.identity.storage import IdentityStores, IdentityTokenPurpose, IdentityTokenRecord, PasskeyRecord
    from webbpulse.identity.verification import LinkService

__all__ = [
    "E2E_USER_ATTRIBUTE",
    "EMAIL_SEND_FAILED_METRIC",
    "EMAIL_UNAVAILABLE_MESSAGE",
    "EPHEMERAL_VIA",
    "INVALID_CREDENTIALS_MESSAGE",
    "PASSWORD_CREDENTIAL_TYPE",
    "AuthResult",
    "IdentityFlows",
    "LoginRejected",
    "MfaChallengeRequired",
    "PurgeResult",
    "RateLimited",
    "SignOutResult",
    "is_e2e_user",
]

_log = logging.getLogger(__name__)

INVALID_CREDENTIALS_MESSAGE: Final = "Invalid email or password."

PASSWORD_CREDENTIAL_TYPE: Final = "password"

EMAIL_SEND_FAILED_METRIC: Final = "IdentityEmailSendFailed"
EMAIL_UNAVAILABLE_MESSAGE: Final = "Email could not be sent right now. Try again in a few minutes."
"""The 503 body for a send that failed on a path that reports one.

Fixed text, naming neither the address nor the provider's reason, so the response is the
same shape and the same words whatever account was asked about.
"""

REGISTRATION_VIA: Final = "password"

EPHEMERAL_VIA: Final = "e2e-ephemeral"

E2E_USER_ATTRIBUTE: Final = "e2e_user"
"""The reserved user attribute that marks an account the ephemeral e2e route created.

Only `create_ephemeral_user` sets it, as `True`, after every other attribute so the admin's
`attributes` cannot unset it. Registration drops it from client input even when an adopter's
`registration_attributes` names it, and OAuth, SSO and SCIM provisioning never pass it. Read
it through `is_e2e_user`, which also honours the durable id list and refuses production.
"""

_E2E_REFUSED_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"production", "prod"})


class LoginRejected(Exception):
    """A login, registration or password change was refused.

    Carries the message the caller renders and an `error_code` the frontend branches on,
    matching `AuthenticationRefused` and `PasswordRejected`.
    """

    def __init__(
        self,
        message: str = INVALID_CREDENTIALS_MESSAGE,
        *,
        error_code: str = "INVALID_CREDENTIALS",
        status_code: int = 401,
    ) -> None:
        """Record the message, error code and status the router will render."""
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code


class RateLimited(LoginRejected):
    """Progressive lockout is in effect for this account. Section 5.1.

    Protects one account against guessing, unlike a `webbpulse.ratelimit` refusal, which
    protects the service. Answers 429 with `Retry-After`.
    """

    def __init__(self, retry_after: int) -> None:
        """Build the 429 refusal, carrying the seconds until the lockout decays."""
        super().__init__(
            rate_limited(scope="failed attempts"),
            error_code="TOO_MANY_ATTEMPTS",
            status_code=429,
        )
        self.retry_after = retry_after


class MfaChallengeRequired(Exception):
    """The password was correct and a second factor is enrolled.

    Raised rather than returned so a product that has not handled MFA gets a loud failure.
    Not a `LoginRejected`: nothing was refused, and it answers 200 carrying the challenge.
    """

    def __init__(self, challenge: MfaChallenge) -> None:
        """Carry the challenge the router renders as an `mfa_required` body."""
        super().__init__("Multi-factor authentication is required.")
        self.challenge = challenge


@dataclass(frozen=True, slots=True)
class SignOutResult:
    """What a sign-out did, and whether its refresh cookie is the caller's to clear.

    Attributes:
        revoked: How many refresh records were revoked.
        clear_cookie: `False` when the cookie holds another account's session.
    """

    revoked: int
    clear_cookie: bool = True


@dataclass(frozen=True, slots=True)
class AuthResult:
    """A successful authentication: the access token and the refresh cookie to set.

    `refresh_token` is the plaintext and exists only to be written into a `Set-Cookie`.
    Nothing stores it and nothing logs it. `session_payload` is the product's
    `session_payload` hook result, set only on a sign-in, refresh or handoff it ran for.
    """

    access_token: str
    expires_in: int
    user: Mapping[str, Any]
    refresh_token: str
    family_id: str
    extra: Mapping[str, Any] = field(default_factory=dict)
    session_payload: SessionPayload | None = None


@dataclass(frozen=True, slots=True)
class PurgeResult:
    """How many rows each identity table gave up for one purged user.

    `ttl_covered` names the tables whose store has no user index but needs none, because
    every row is short-lived session state its TTL reclaims; see `PurgeCoveredByTtl`.
    `unsupported` names any other table whose store could not enumerate the user's rows,
    which is a table missing an index it should have rather than a failure.
    `provider_tokens_revoked` counts calls to a provider rather than rows, so it stays out
    of `total` and `counts`.
    """

    user_id: str
    refresh_tokens: int = 0
    credentials: int = 0
    passkeys: int = 0
    totp_factors: int = 0
    recovery_codes: int = 0
    oauth_links: int = 0
    identity_tokens: int = 0
    webauthn_challenges: int = 0
    api_keys: int = 0
    device_grants: int = 0
    device_codes: int = 0
    unsupported: tuple[str, ...] = ()
    ttl_covered: tuple[str, ...] = ()
    provider_tokens_revoked: int = 0

    @property
    def total(self) -> int:
        """Every row this purge deleted, across every table."""
        return (
            self.refresh_tokens
            + self.credentials
            + self.passkeys
            + self.totp_factors
            + self.recovery_codes
            + self.oauth_links
            + self.identity_tokens
            + self.webauthn_challenges
            + self.api_keys
            + self.device_grants
            + self.device_codes
        )

    def counts(self) -> dict[str, int]:
        """The per-table counts, for the structured log line."""
        return {
            "refresh_tokens": self.refresh_tokens,
            "credentials": self.credentials,
            "passkeys": self.passkeys,
            "totp_factors": self.totp_factors,
            "recovery_codes": self.recovery_codes,
            "oauth_links": self.oauth_links,
            "identity_tokens": self.identity_tokens,
            "webauthn_challenges": self.webauthn_challenges,
            "api_keys": self.api_keys,
            "device_grants": self.device_grants,
            "device_codes": self.device_codes,
        }


class IdentityFlows:
    """The flow logic for one product.

    Built once per execution environment and holds no request state, so every method takes
    the request's IP and user agent explicitly. `now` is a parameter where time is behaviour.
    """

    def __init__(
        self,
        settings: IdentitySettings,
        hooks: IdentityHooks,
        stores: IdentityStores,
        tokens: TokenService,
        *,
        attempts: LoginAttemptStore | None = None,
        email_sender: EmailSender | None = None,
        kms_client: Any = None,
        oauth_client_secrets: Mapping[str, str] | None = None,
    ) -> None:
        """Wire the flows to their settings, hooks, stores and token service.

        The MFA, passkey and link services are built only when their stores and settings are
        present, so an unconfigured capability is absent rather than broken.
        `oauth_client_secrets` lets `purge_user` revoke stored provider tokens.
        """
        self._settings = settings
        self._hooks = hooks
        self._stores = stores
        self._tokens = tokens
        self._attempts = attempts
        self._email = email_sender
        self._sessions = SessionService(settings, stores.require_refresh_tokens())
        self._provider_tokens: ProviderTokens | None = None
        if stores.oauth_links is not None:
            self._provider_tokens = ProviderTokens(
                settings,
                links=stores.oauth_links,
                client_secrets=oauth_client_secrets,
                kms_client=kms_client,
            )
        self._links: LinkService | None = None
        if email_sender is not None and stores.identity_tokens is not None:
            from webbpulse.identity.verification import LinkService  # noqa: PLC0415

            self._links = LinkService(settings, stores.identity_tokens)

        self.mfa: MfaService | None = None
        if (
            settings.totp_enabled
            and stores.totp_factors is not None
            and stores.recovery_codes is not None
            and stores.identity_tokens is not None
        ):
            self.mfa = MfaService(settings, stores, tokens, kms_client=kms_client)

        self.passkeys: PasskeyService | None = None
        if settings.passkeys_enabled and stores.passkeys is not None and stores.webauthn_challenges is not None:
            from webbpulse.identity.passkeys import PasskeyService  # noqa: PLC0415

            self.passkeys = PasskeyService(settings, stores)

        self.desktop_handoff: DesktopHandoffService | None = None
        if settings.desktop_handoff_schemes and stores.identity_tokens is not None:
            from webbpulse.identity.desktop_handoff import DesktopHandoffService  # noqa: PLC0415

            self.desktop_handoff = DesktopHandoffService(settings, stores.identity_tokens)

    @property
    def passkey_second_factor_enabled(self) -> bool:
        """Whether a passkey can answer the login MFA challenge.

        Needs `passkeys_second_factor`, the MFA service for the ticket, and the passkey service.
        """
        return self._settings.passkeys_second_factor and self.mfa is not None and self.passkeys is not None

    @property
    def sessions(self) -> SessionService:
        """The session service, for a caller that needs the family lifecycle directly."""
        return self._sessions

    @property
    def email_enabled(self) -> bool:
        """Whether the email flows can run: a sender and an `identity-tokens` store.

        The router asks this rather than re-deriving the condition, so the routes that mount
        and the flows that work are decided by one expression.
        """
        return self._links is not None and self._email is not None

    def register(
        self,
        *,
        email: str,
        password: str,
        ip: str = "",
        user_agent: str = "",
        attributes: Mapping[str, Any] | None = None,
    ) -> AuthResult | None:
        """Create an account and sign it in, or pretend to when the email is taken.

        Returns `None` when the address already exists, which the router renders as the same
        200 a real registration gets. Raises `LoginRejected` when registration is disabled.
        When verification is required and unverified sessions are off, a taken address raises
        the same `EMAIL_VERIFICATION_REQUIRED` rejection a new one does, after the same
        password-hash work, so neither the answer nor its timing discloses the account.

        In that same mode the one mail each path sends is the only way in, so a send failure
        is reported instead of answered with "check your email": a new address gets its
        account created and then the 503 `EMAIL_UNAVAILABLE` the resend flow gives, and a
        taken address whose notice fails gets the identical 503. Both paths send one message
        to the same address, so the answer still depends on the mail, not on the account.
        Where a session is issued instead, the send stays best effort.

        `attributes` comes from an anonymous request, so only the keys named in
        `settings.registration_attributes` reach `create_user`, a value that is not a mapping
        is dropped whole, and `email_verified` is always the server's.
        """
        if not self._settings.registration_enabled:
            msg = "Registration is not open."
            raise LoginRejected(
                msg,
                error_code="REGISTRATION_DISABLED",
                status_code=403,
            )
        if not self._settings.passwords_enabled:
            msg = "Password registration is not available."
            raise LoginRejected(
                msg,
                error_code="PASSWORDS_DISABLED",
                status_code=403,
            )

        normalised_email = _normalise_email(email)
        if not normalised_email:
            msg = "An email address is required."
            raise LoginRejected(
                msg,
                error_code="EMAIL_REQUIRED",
                status_code=400,
            )

        checked = check_password(password, breach_check=self._settings.password_breach_check)

        from webbpulse.security import hash_password  # noqa: PLC0415

        report_send_failure = self._refuses_unverified() and self.email_enabled
        existing = self._hooks.load_user_by_email(normalised_email)
        if existing is not None:
            hash_password(checked)
            self._send_registration_notice(existing, normalised_email, best_effort=not report_send_failure)
            _log.info(
                "Registration attempted for an address that already has an account.",
                extra={
                    "event": "register.duplicate",
                    "ip": ip,
                    "user_agent": _device_class(user_agent),
                },
            )
            self._refuse_until_verified()
            return None

        secret = hash_password(checked)
        user = self._hooks.create_user(
            email=normalised_email,
            attributes=_client_registration_attributes(attributes, self._settings.registration_attributes)
            | {"email_verified": False},
        )
        user_id = _user_id(user)

        self._stores.require_credentials().put(
            CredentialRecord(
                user_id=user_id,
                credential_type=PASSWORD_CREDENTIAL_TYPE,
                secret=secret,
                created_at=now_iso(),
                updated_at=now_iso(),
            )
        )
        self._hooks.on_user_created(user, REGISTRATION_VIA)

        _log.info(
            "Account registered.",
            extra={"event": "register.success", "user_id": user_id, "ip": ip},
        )

        self._send_verification(user_id, normalised_email, best_effort=not report_send_failure)

        self._refuse_until_verified()
        return self._issue(user, ip=ip, user_agent=user_agent, extra={"user_id": user_id})

    def _refuses_unverified(self) -> bool:
        """Whether a registration must confirm its address before it gets a session."""
        return self._settings.email_verification_required and not self._settings.unverified_sessions

    def _refuse_until_verified(self) -> None:
        """Refuse a session to a registration that must confirm its address first.

        Shared by the new-address and taken-address paths of `register`, so both answer with
        the identical rejection.

        Raises:
            LoginRejected: `EMAIL_VERIFICATION_REQUIRED` with status 403 when verification is
                required and unverified sessions are off.
        """
        if self._refuses_unverified():
            msg = "Check your email to confirm your address before signing in."
            raise LoginRejected(
                msg,
                error_code="EMAIL_VERIFICATION_REQUIRED",
                status_code=403,
            )

    def login(
        self,
        *,
        email: str,
        password: str,
        ip: str = "",
        user_agent: str = "",
        now: datetime | None = None,
    ) -> AuthResult:
        """Authenticate an email and password, or raise the one indistinguishable refusal.

        Checks lockout, loads the user, always verifies against a real or dummy hash, asks the
        product, then records the attempt. Every refusal raises the same `LoginRejected`.

        An empty address is refused before lockout and records no attempt: lockout protects
        one account, and the empty key names none, so counting it would only let anonymous
        probes lock every later empty submission out for up to fifteen minutes.
        """
        moment = now or datetime.now(UTC)
        if not self._settings.passwords_enabled:
            msg = "Password sign-in is not available."
            raise LoginRejected(
                msg,
                error_code="PASSWORDS_DISABLED",
                status_code=403,
            )

        normalised_email = _normalise_email(email)
        if not normalised_email:
            raise LoginRejected()
        identity = email_key(normalised_email)

        self._refuse_when_locked(identity, ip=ip, user_agent=user_agent, now=moment)
        user = self._hooks.load_user_by_email(normalised_email) if normalised_email else None
        user = self._check_password(identity, user, password, ip=ip, user_agent=user_agent)
        _log.info(
            "Login succeeded.",
            extra={
                "event": "login.success",
                "user_id": _user_id(user),
                "ip": ip,
                "user_agent": _device_class(user_agent),
            },
        )

        challenge = self._challenge_for(user, amr=[AMR_PASSWORD])
        if challenge is not None:
            raise MfaChallengeRequired(challenge)

        return self._issue(user, ip=ip, user_agent=user_agent)

    def issue_for_oauth(
        self,
        user: Mapping[str, Any],
        *,
        provider: str,
        ip: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """Issue the same token pair a password login gets, for a completed OAuth callback.

        MFA is honoured exactly as it is for a password, and `may_authenticate` is consulted,
        so a second front door cannot reach a disabled account. `amr` records the provider.
        """
        self._refuse_barred(user)

        amr = [AMR_OAUTH, provider]
        challenge = self._challenge_for(user, amr=amr)
        if challenge is not None:
            raise MfaChallengeRequired(challenge)

        return self._issue(user, ip=ip, user_agent=user_agent, amr=amr)

    def issue_for_sso(
        self,
        user: Mapping[str, Any],
        *,
        connection_id: str,
        protocol: str,
        ip: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """Issue the same token pair a password login gets, for a completed single sign-on.

        Protocol-neutral, so an OIDC and a SAML connection issue alike. MFA and
        `may_authenticate` are honoured as for OAuth. `amr` carries `sso` and the protocol,
        and the access token names the connection in `sso_connection`, through every refresh.
        """
        self._refuse_barred(user)

        amr = list(sso_session_amr(protocol, connection_id))
        challenge = self._challenge_for(user, amr=amr)
        if challenge is not None:
            raise MfaChallengeRequired(challenge)

        return self._issue(user, ip=ip, user_agent=user_agent, amr=amr)

    def mint_desktop_handoff(
        self,
        *,
        user_id: str,
        session_id: str,
        token_amr: Sequence[str],
        auth_time: int,
        code_challenge: str,
        code_challenge_method: str,
        scheme: str,
        ip: str = "",
    ) -> MintedHandoff:
        """Mint a desktop handoff code for a signed-in browser session.

        The code carries the session's sign-in `amr`, read from its family and falling back
        to the access token's, and the original `auth_time`, so the desktop session has the
        same MFA level and no fresher sign-in than the browser had.
        """
        from webbpulse.identity.desktop_handoff import HandoffRejected, normalise_scheme  # noqa: PLC0415

        service = self._require_desktop_handoff()
        amr = self._sessions.family_amr(session_id) or tuple(m for m in token_amr if m != "mfa") or (AMR_PASSWORD,)
        try:
            minted = service.mint(
                user_id,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scheme=scheme,
                amr=amr,
                auth_time=auth_time,
                family_id=session_id,
            )
        except HandoffRejected as refused:
            _log.info(
                "Desktop handoff mint refused.",
                extra={
                    "event": "session.handoff_mint_failed",
                    "user_id": user_id,
                    "family_id": session_id,
                    "error_code": refused.error_code,
                    "ip": ip,
                },
            )
            raise LoginRejected(
                refused.message, error_code=refused.error_code, status_code=refused.status_code
            ) from None
        _log.info(
            "Desktop handoff minted.",
            extra={
                "event": "session.handoff_minted",
                "user_id": user_id,
                "family_id": session_id,
                "scheme": normalise_scheme(scheme),
                "ip": ip,
            },
        )
        return minted

    def exchange_desktop_handoff(
        self,
        *,
        code: str,
        code_verifier: str,
        scheme: str,
        ip: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """Spend a desktop handoff code and start the desktop app's own session.

        The session is exactly what a sign-in issues: a new refresh family and an access
        token for the browser audience, carrying the browser session's `amr` and `auth_time`.
        `may_authenticate` is consulted again, so a disabled account cannot redeem a code.
        """
        from webbpulse.identity.desktop_handoff import HANDOFF_INVALID_MESSAGE, HandoffRejected  # noqa: PLC0415

        service = self._require_desktop_handoff()
        try:
            redeemed = service.redeem(code, code_verifier=code_verifier, scheme=scheme)
        except HandoffRejected as refused:
            _log.info(
                "Desktop handoff exchange refused.",
                extra={"event": "session.handoff_exchange_failed", "error_code": refused.error_code, "ip": ip},
            )
            raise LoginRejected(
                refused.message, error_code=refused.error_code, status_code=refused.status_code
            ) from None

        user = self._hooks.load_user_by_id(redeemed.user_id)
        if user is None:
            raise LoginRejected(HANDOFF_INVALID_MESSAGE, error_code="HANDOFF_INVALID", status_code=400)
        try:
            self._hooks.may_authenticate(user)
        except AuthenticationRefused as refused:
            _log.info(
                "Desktop handoff refused by the product's may_authenticate hook.",
                extra={"event": "session.handoff_exchange_failed", "user_id": redeemed.user_id, "ip": ip},
            )
            raise LoginRejected(refused.message, error_code=refused.error_code, status_code=403) from refused

        amr = redeemed.amr or (AMR_PASSWORD,)
        session_payload = self._session_payload(user)
        issued = self._sessions.start_family(
            redeemed.user_id,
            device=_device_class(user_agent),
            ip=ip,
            user_agent=user_agent,
            auth_time=redeemed.auth_time or None,
            amr=amr,
        )
        access = self._mint_access(user, session_id=issued.family_id, amr=amr, auth_time=issued.auth_time)
        _log.info(
            "Desktop handoff exchanged.",
            extra={
                "event": "session.handoff_exchanged",
                "user_id": redeemed.user_id,
                "family_id": issued.family_id,
                "source_family_id": redeemed.source_family_id,
                "scheme": redeemed.scheme,
                "ip": ip,
            },
        )
        return AuthResult(
            access_token=access,
            expires_in=int(self._settings.access_token_ttl.total_seconds()),
            user=user,
            refresh_token=issued.token,
            family_id=issued.family_id,
            session_payload=session_payload,
        )

    def _require_desktop_handoff(self) -> DesktopHandoffService:
        """The handoff service, or a 404 refusal when no scheme is allowlisted."""
        if self.desktop_handoff is None:
            msg = "Desktop sign-in handoff is not enabled."
            raise LoginRejected(
                msg,
                error_code="HANDOFF_DISABLED",
                status_code=404,
            )
        return self.desktop_handoff

    def _challenge_for(
        self,
        user: Mapping[str, Any],
        *,
        amr: Sequence[str],
        passkey_factor: bool = True,
    ) -> MfaChallenge | None:
        """The challenge this user must answer, or `None` to issue tokens directly.

        Returns `None` when MFA is not configured at all, so a product that never wired the
        stores keeps its previous behaviour. `amr` is the first factor's and rides in the
        ticket. With `passkeys_second_factor` on, a registered passkey is offered as the
        `passkey` factor unless `passkey_factor` is false, as when a passkey was the first.
        """
        if self.mfa is None:
            return None
        user_id = _user_id(user)
        factors = self.mfa.factors_for(user_id)
        if passkey_factor and self.passkey_second_factor_enabled and self._has_passkey(user_id):
            factors = [*factors, PASSKEY_FACTOR]
        if not factors:
            return None
        return self.mfa.issue_challenge(user_id, factors=factors, amr=amr)

    def _has_passkey(self, user_id: str) -> bool:
        """Whether the user has at least one registered passkey."""
        return self.passkeys is not None and bool(self.passkeys.list_passkeys(user_id))

    def complete_mfa(
        self,
        *,
        ticket: str,
        code: str,
        ip: str = "",
        user_agent: str = "",
        now: datetime | None = None,
    ) -> AuthResult:
        """The second leg of login: spend a ticket, satisfy a factor, issue the session.

        The ticket is consumed before the code is checked, so a stolen ticket cannot be used
        to grind codes, and the code is checked under the account's MFA lockout, so neither
        can fresh tickets from a known password spread across addresses. `may_authenticate`
        is consulted again, so an account disabled after the first leg gets no session.
        """
        service = self._require_mfa()
        spent = service.redeem_ticket(ticket)
        user_id = spent.user_id

        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            msg = "That sign-in attempt has expired. Start again."
            raise MfaRejected(
                msg,
                error_code="MFA_TICKET_INVALID",
            )

        self._refuse_barred(user)
        method = self._verify_factor(service, user_id, code, ip=ip, user_agent=user_agent, now=now, purpose="mfa")
        _log.info(
            "MFA login completed.",
            extra={"event": "mfa.success", "user_id": user_id, "method": method},
        )
        return self._issue(user, ip=ip, user_agent=user_agent, amr=[*spent.amr, method])

    def begin_mfa_passkey(self, *, ticket: str) -> RegistrationChallenge:
        """Options for answering a login MFA challenge with a passkey.

        The ticket's signature names the user and is not spent here, so the challenge is
        scoped to that user and demands user verification, as a step-up does. Refused with
        403 `PASSKEY_FACTOR_DISABLED` unless `passkey_second_factor_enabled`.
        """
        service, passkeys = self._require_passkey_factor()
        return passkeys.begin_step_up(service.ticket_subject(ticket))

    def complete_mfa_with_passkey(
        self,
        *,
        ticket: str,
        challenge_id: str,
        credential: Mapping[str, Any],
        ip: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """The second leg of login answered with a passkey assertion instead of a code.

        The ticket is spent before the assertion is checked, as in `complete_mfa`, and the
        session's `amr` is the first factor's plus `swk`, which adds `mfa`.
        """
        from webbpulse.identity.passkeys import AMR_PASSKEY  # noqa: PLC0415

        service, passkeys = self._require_passkey_factor()
        spent = service.redeem_ticket(ticket)
        user = self._hooks.load_user_by_id(spent.user_id)
        if user is None:
            msg = "That sign-in attempt has expired. Start again."
            raise MfaRejected(
                msg,
                error_code="MFA_TICKET_INVALID",
            )
        self._refuse_barred(user)
        passkeys.finish_step_up(spent.user_id, challenge_id=challenge_id, credential=credential)
        _log.info(
            "MFA login completed.",
            extra={"event": "mfa.success", "user_id": spent.user_id, "method": AMR_PASSKEY},
        )
        return self._issue(user, ip=ip, user_agent=user_agent, amr=[*spent.amr, AMR_PASSKEY])

    def _require_passkey_factor(self) -> tuple[MfaService, PasskeyService]:
        """The MFA and passkey services, or 403 `PASSKEY_FACTOR_DISABLED`."""
        if not self.passkey_second_factor_enabled or self.mfa is None or self.passkeys is None:
            msg = "Passkeys cannot complete this sign-in."
            raise MfaRejected(
                msg,
                error_code="PASSKEY_FACTOR_DISABLED",
                status_code=403,
            )
        return self.mfa, self.passkeys

    def step_up(
        self,
        *,
        user_id: str,
        session_id: str,
        code: str,
        ip: str = "",
        user_agent: str = "",
        now: datetime | None = None,
    ) -> AuthResult:
        """Re-authenticate inside an existing session with a TOTP or recovery code.

        No new refresh family and no cookie change: what changes is `auth_time` and `amr`.
        The result carries an empty `refresh_token` and the caller's existing `family_id`.
        `amr` is the family's sign-in `amr` plus the step-up factor, or `pwd` plus the factor
        for a family that recorded none.
        `step_up_with_passkey` is the same step taken with a WebAuthn assertion instead.
        The code counts toward the same MFA lockout as the second leg of login.
        """
        service = self._require_mfa()
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            raise MfaRejected()

        self._refuse_barred(user)
        method = self._verify_factor(
            service, user_id, code, ip=ip, user_agent=user_agent, now=now, purpose="mfa_step_up"
        )
        auth_time = int(time.time())
        self._sessions.record_reauthentication(session_id, auth_time)
        access = self._mint_access(
            user,
            session_id=session_id,
            amr=[*self._sign_in_amr(session_id), method],
            auth_time=auth_time,
        )
        _log.info(
            "Step-up authentication succeeded.",
            extra={"event": "mfa.step_up", "user_id": user_id, "method": method},
        )
        return AuthResult(
            access_token=access,
            expires_in=int(self._settings.access_token_ttl.total_seconds()),
            user=user,
            refresh_token="",
            family_id=session_id,
        )

    def begin_passkey_step_up(self, *, user_id: str) -> RegistrationChallenge:
        """Options for re-authenticating inside a session with a registered passkey.

        Not gated on `passkeys_passwordless`: that flag decides whether a passkey is a way
        into an account, while this is re-authentication by a caller who is already in one.
        The challenge is scoped to the subject and demands user verification.
        """
        service = self._require_passkeys()
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            msg = "No such account."
            raise LoginRejected(msg, error_code="USER_NOT_FOUND", status_code=404)
        self._refuse_barred(user)
        return service.begin_step_up(user_id)

    def step_up_with_passkey(
        self,
        *,
        user_id: str,
        session_id: str,
        challenge_id: str,
        credential: Mapping[str, Any],
    ) -> AuthResult:
        """Re-authenticate inside an existing session with a passkey assertion.

        The same result as `step_up`: no new refresh family and no cookie change, a fresher
        `auth_time`, and an `amr` naming the factors the gesture proved. The assertion must
        answer a challenge minted for this subject, with this subject's own credential, and
        must report user verification.
        """
        service = self._require_passkeys()
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            from webbpulse.identity.passkeys import PasskeyRejected  # noqa: PLC0415

            raise PasskeyRejected()

        self._refuse_barred(user)
        from webbpulse.identity.passkeys import AMR_PASSKEY  # noqa: PLC0415

        service.finish_step_up(user_id, challenge_id=challenge_id, credential=credential)
        auth_time = int(time.time())
        self._sessions.record_reauthentication(session_id, auth_time)
        access = self._mint_access(
            user,
            session_id=session_id,
            amr=[*self._sign_in_amr(session_id), AMR_PASSKEY],
            auth_time=auth_time,
        )
        _log.info(
            "Step-up authentication succeeded.",
            extra={"event": "mfa.step_up", "user_id": user_id, "method": AMR_PASSKEY},
        )
        return AuthResult(
            access_token=access,
            expires_in=int(self._settings.access_token_ttl.total_seconds()),
            user=user,
            refresh_token="",
            family_id=session_id,
        )

    def step_up_with_password(
        self,
        *,
        user_id: str,
        session_id: str,
        password: str,
        ip: str = "",
        user_agent: str = "",
        now: datetime | None = None,
    ) -> AuthResult:
        """Re-authenticate inside an existing session with the account password.

        The same result as `step_up`, with `pwd` as the step-up factor. The password goes through the check
        login uses, under the same lockout key, so a wrong password here gives login's
        refusal and counts toward the account's lockout. A password alone is enough even
        when the user has MFA, as in GitHub sudo mode. A user with neither a password nor a
        second factor gets the 503 `MFA_NOT_CONFIGURED`.
        """
        moment = now or datetime.now(UTC)
        if not self._settings.passwords_enabled:
            msg = "Password sign-in is not available."
            raise LoginRejected(
                msg,
                error_code="PASSWORDS_DISABLED",
                status_code=403,
            )
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            raise LoginRejected()

        if not self._has_password(user_id) and not self._has_second_factor(user_id):
            msg = "Multi-factor authentication is not available."
            raise MfaRejected(
                msg,
                error_code="MFA_NOT_CONFIGURED",
                status_code=503,
            )

        identity = _password_identity(user, user_id)
        self._refuse_when_locked(identity, ip=ip, user_agent=user_agent, now=moment, purpose="step_up")
        self._check_password(identity, user, password, ip=ip, user_agent=user_agent, purpose="step_up")

        auth_time = int(time.time())
        self._sessions.record_reauthentication(session_id, auth_time)
        access = self._mint_access(
            user, session_id=session_id, amr=[*self._sign_in_amr(session_id), AMR_PASSWORD], auth_time=auth_time
        )
        _log.info(
            "Step-up authentication succeeded.",
            extra={"event": "mfa.step_up", "user_id": user_id, "method": AMR_PASSWORD},
        )
        return AuthResult(
            access_token=access,
            expires_in=int(self._settings.access_token_ttl.total_seconds()),
            user=user,
            refresh_token="",
            family_id=session_id,
        )

    def _has_password(self, user_id: str) -> bool:
        """Whether the user has a stored password hash."""
        credential = self._stores.require_credentials().get(user_id, PASSWORD_CREDENTIAL_TYPE)
        return credential is not None and bool(credential.secret)

    def _has_second_factor(self, user_id: str) -> bool:
        """Whether the user has an active TOTP factor or a registered passkey."""
        if self.mfa is not None and self.mfa.factors_for(user_id):
            return True
        passkeys = self.passkeys
        return passkeys is not None and bool(passkeys.list_passkeys(user_id))

    def begin_totp_enrolment(self, *, user_id: str, account_name: str) -> Enrolment:
        """Begin TOTP enrolment for a signed-in caller, returning the seed exactly once.

        `may_authenticate` is consulted, so a disabled account cannot grow a second factor
        while a valid token is still in hand. An unverified account may still enrol.

        Args:
            user_id: The caller's `sub`.
            account_name: The label an authenticator app shows for the account.

        Returns:
            The plaintext seed and its provisioning URI.

        Raises:
            LoginRejected: The account is gone, or the hook refused it.
            MfaRejected: MFA is not configured, or a factor is already active.
        """
        service = self._require_mfa()
        self._refuse_barred_id(user_id)
        return service.begin_enrolment(user_id, account_name=account_name)

    def activate_totp(self, *, user_id: str, code: str) -> RecoveryCodeSet:
        """Activate a pending TOTP factor with its first code, returning the recovery codes.

        `may_authenticate` is consulted again, so an account disabled since the enrolment
        began cannot finish it.

        Args:
            user_id: The caller's `sub`.
            code: The first code from the authenticator app.

        Returns:
            The recovery codes, in plaintext exactly once.

        Raises:
            LoginRejected: The account is gone, or the hook refused it.
            MfaRejected: MFA is not configured, nothing is pending, or the code is wrong.
        """
        service = self._require_mfa()
        self._refuse_barred_id(user_id)
        return service.confirm_enrolment(user_id, code)

    def disable_totp(
        self,
        *,
        user_id: str,
        code: str,
        ip: str = "",
        user_agent: str = "",
        now: datetime | None = None,
    ) -> None:
        """Remove the factor and every recovery code, after proving possession of the factor.

        The code is checked before anything is deleted, and under the MFA lockout, so a stolen
        access token alone cannot turn off the control that bounds its value. A recovery code
        presented here is spent.
        """
        service = self._require_mfa()
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            raise MfaRejected()

        self._refuse_barred(user, address_proven=True)
        method = self._verify_factor(
            service, user_id, code, ip=ip, user_agent=user_agent, now=now, purpose="totp_disable"
        )
        service.disable_totp(user_id)
        _log.info(
            "TOTP disabled after re-authentication.",
            extra={"event": "totp.disabled", "user_id": user_id, "method": method},
        )

    def regenerate_recovery_codes(
        self,
        *,
        user_id: str,
        code: str,
        ip: str = "",
        user_agent: str = "",
        now: datetime | None = None,
    ) -> RecoveryCodeSet:
        """Replace every recovery code, after proving possession of the factor.

        Verification happens before the old set is deleted, and under the MFA lockout, so a
        refused attempt leaves the user's existing codes intact.
        """
        service = self._require_mfa()
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            raise MfaRejected()

        self._refuse_barred(user, address_proven=True)
        method = self._verify_factor(
            service, user_id, code, ip=ip, user_agent=user_agent, now=now, purpose="recovery_regenerate"
        )
        codes = service.regenerate_recovery_codes(user_id)
        _log.info(
            "Recovery codes regenerated after re-authentication.",
            extra={"event": "recovery.regenerated", "user_id": user_id, "method": method},
        )
        return codes

    def _refuse_barred(self, user: Mapping[str, Any], *, address_proven: bool = False) -> None:
        """Refuse an account the product's `may_authenticate` bars, as login refuses it.

        Args:
            user: The account, freshly loaded.
            address_proven: Judge the account as if its address were confirmed, for a step
                that an unverified account may take but a disabled one may not.

        Raises:
            LoginRejected: The hook refused, with the hook's own message and code.
        """
        judged = {**user, "email_verified": True} if address_proven else user
        try:
            self._hooks.may_authenticate(judged)
        except AuthenticationRefused as refused:
            _log.info(
                "Account refused by the product's may_authenticate hook.",
                extra={"event": "account.refused", "user_id": _user_id(user), "error_code": refused.error_code},
            )
            raise LoginRejected(refused.message, error_code=refused.error_code) from refused

    def _refuse_barred_id(self, user_id: str) -> None:
        """Load a signed-in caller's account and refuse it when it is gone or barred.

        Args:
            user_id: The caller's `sub`.

        Raises:
            LoginRejected: `USER_NOT_FOUND` with status 404, or the hook's own refusal.
        """
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            msg = "No such account."
            raise LoginRejected(msg, error_code="USER_NOT_FOUND", status_code=404)
        self._refuse_barred(user, address_proven=True)

    def _refuse_barred_link(self, record: IdentityTokenRecord) -> None:
        """Refuse a link whose account is gone or barred, exactly as a dead link is refused.

        The answer never says why, so a link holder cannot tell a disabled account from an
        expired link.

        Args:
            record: The consumed link.

        Raises:
            ConfirmationFailed: The account no longer exists or `may_authenticate` bars it.
        """
        from webbpulse.identity.verification import ConfirmationFailed  # noqa: PLC0415

        user = self._hooks.load_user_by_id(record.user_id)
        try:
            if user is not None:
                self._refuse_barred(user, address_proven=True)
                return
        except LoginRejected:
            refusal = ConfirmationFailed("account_refused")
        else:
            refusal = ConfirmationFailed("account_missing")
        self._require_links().log_refusal(refusal, record.purpose)
        raise refusal

    def _require_mfa(self) -> MfaService:
        """The MFA service, or a 503 saying it is not configured."""
        service = self.mfa
        if service is None:
            msg = "Multi-factor authentication is not available."
            raise MfaRejected(
                msg,
                error_code="MFA_NOT_CONFIGURED",
                status_code=503,
            )
        return service

    def change_password(
        self,
        *,
        user_id: str,
        current_password: str,
        new_password: str,
        ip: str = "",
        user_agent: str = "",
        keep_family_id: str = "",
        now: datetime | None = None,
    ) -> int:
        """Change a signed-in user's password and revoke their other sessions.

        Requires the current password, because a token proves the session and not the person.
        The current password is checked under the same lockout key as login and step-up, so a
        stolen token cannot guess it faster than a sign-in form could, and a wrong one counts
        toward the account's lockout.
        `keep_family_id` spares the caller's own family, and every other one the store finds is
        revoked. A store whose table carries no user index finds none, which is logged.
        Returns the number of records revoked. An account `may_authenticate` bars is refused
        once the current password is proven, as login refuses it.
        """
        user = self._hooks.load_user_by_id(user_id)
        identity = _password_identity(user, user_id)
        moment = now or datetime.now(UTC)
        self._refuse_when_locked(identity, ip=ip, user_agent=user_agent, now=moment, purpose="password_change")
        self._reserve(identity, user_id=user_id, ip=ip, user_agent=user_agent, purpose="password_change")
        credential = self._stores.require_credentials().get(user_id, PASSWORD_CREDENTIAL_TYPE)
        presented = normalise_password(current_password)

        from webbpulse.security import verify_password  # noqa: PLC0415

        if credential is None or not credential.secret:
            equalise_password_timing(presented)
        if credential is None or not credential.secret or not verify_password(presented, credential.secret):
            self._fail(
                identity,
                ip=ip,
                user_agent=user_agent,
                user_id=user_id,
                reason="wrong_current_password",
                message="Your current password is not correct.",
                purpose="password_change",
            )
        self._record(identity, "success", user_id=user_id, ip=ip, user_agent=user_agent)
        if user is None:
            raise LoginRejected()
        self._refuse_barred(user, address_proven=True)

        checked = check_password(new_password, breach_check=self._settings.password_breach_check)

        from webbpulse.security import hash_password  # noqa: PLC0415

        self._stores.require_credentials().put(
            CredentialRecord(
                user_id=user_id,
                credential_type=PASSWORD_CREDENTIAL_TYPE,
                secret=hash_password(checked),
                created_at=credential.created_at,
                updated_at=now_iso(),
                attributes=credential.attributes,
            )
        )

        ended = self._sessions.sign_out_everywhere(user_id, except_family_id=keep_family_id)
        revoked = ended.revoked + self._revoke_device_grants(user_id)
        _log.info(
            "Password changed.",
            extra={
                "event": "password.changed",
                "user_id": user_id,
                "ip": ip,
                "revoked_records": revoked,
            },
        )
        self._send_password_changed(user_id, sessions_ended=ended.complete)
        return revoked

    def request_verification(self, email: str, *, ip: str = "") -> None:
        """Send a verification link to an address, on demand. Always succeeds.

        Returns `None` on every path, so an unknown address, an already verified one and one
        that gets a link are the same outcome from outside, including while the provider is
        refusing mail: a failed send is logged and counted, never reported to the caller.
        Every path also takes at least `settings.email_request_min_seconds`, so the time a
        send takes does not mark the address that needed one.

        Args:
            email: The address to send a verification link to.
            ip: The caller's address, for the log.

        Raises:
            LoginRejected: `EMAIL_NOT_CONFIGURED` when this service sends no email.
        """
        self._require_email()
        started = time.monotonic()
        try:
            self._request_verification(email, ip=ip)
        finally:
            self._hold_until_floor(started)

    def _request_verification(self, email: str, *, ip: str) -> None:
        """Send a verification link if the address has an unverified account."""
        normalised = _normalise_email(email)
        if not normalised:
            return
        user = self._hooks.load_user_by_email(normalised)
        if user is None:
            _log.info(
                "Verification requested for an address with no account.",
                extra={"event": "email.verification_requested", "found": False, "ip": ip},
            )
            return
        if _is_verified(user):
            _log.info(
                "Verification requested for an address that is already verified.",
                extra={"event": "email.verification_requested", "found": True, "ip": ip},
            )
            return
        self._send_verification(_user_id(user), normalised, best_effort=True)

    def _hold_until_floor(self, started: float) -> None:
        """Sleep out what is left of `settings.email_request_min_seconds` since `started`.

        Args:
            started: The `time.monotonic()` reading taken when the request began.
        """
        remaining = self._settings.email_request_min_seconds - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)

    def confirm_verification(self, token: str, *, ip: str = "") -> str:
        """Consume a verification link and mark the address verified. Returns the user id.

        Raises `ConfirmationFailed` for an unknown, expired, used or wrong-purpose token, all
        with the same message. The hook runs after the link is consumed.
        """
        links = self._require_links()
        from webbpulse.identity.verification import ConfirmationFailed  # noqa: PLC0415

        try:
            record = links.confirm(token, "verify_email")
        except ConfirmationFailed as exc:
            links.log_refusal(exc, "verify_email")
            raise
        self._refuse_moved_address(record)

        self._hooks.mark_email_verified(record.user_id)
        _log.info(
            "Email address verified.",
            extra={"event": "email.verified", "user_id": record.user_id, "ip": ip},
        )
        return record.user_id

    def request_password_reset(self, email: str, *, ip: str = "") -> None:
        """Send a reset link. Always succeeds, whatever the address is.

        Returns `None` on every path, so no caller can branch on whether the address exists,
        including while the provider is refusing mail: a failed send is logged and counted,
        never reported to the caller. Every path takes at least
        `settings.email_request_min_seconds`, so a send's latency does not mark an account.
        A link is issued whether or not the address is verified, but never to an account
        `may_authenticate` bars for any other reason, such as a disabled one.

        Args:
            email: The address to send a reset link to.
            ip: The caller's address, for the log.

        Raises:
            LoginRejected: `EMAIL_NOT_CONFIGURED` when this service sends no email.
        """
        self._require_email()
        started = time.monotonic()
        try:
            self._request_password_reset(email, ip=ip)
        finally:
            self._hold_until_floor(started)

    def _request_password_reset(self, email: str, *, ip: str) -> None:
        """Send a reset link if the address has an account that may still sign in."""
        normalised = _normalise_email(email)
        if not normalised:
            return
        user = self._hooks.load_user_by_email(normalised)
        if user is None:
            _log.info(
                "Password reset requested for an address with no account.",
                extra={"event": "password.reset_requested", "found": False, "ip": ip},
            )
            return

        try:
            self._refuse_barred(user, address_proven=True)
        except LoginRejected:
            return

        links = self._require_links()
        issued = links.issue(_user_id(user), "reset_password", attributes={"email": normalised}, mailed=False)
        from webbpulse.identity.email import render_password_reset  # noqa: PLC0415
        from webbpulse.identity.verification import describe_expiry  # noqa: PLC0415

        if self._send(
            render_password_reset(
                self._settings,
                to=normalised,
                link=issued.url,
                expiry=describe_expiry(links.ttl_for("reset_password")),
            ),
            best_effort=True,
        ):
            links.log_mailed(issued)

    def confirm_password_reset(
        self,
        *,
        token: str,
        new_password: str,
        ip: str = "",
    ) -> str:
        """Consume a reset link, set a new password, and end every session. Returns the id.

        Nothing is kept, unlike `change_password`: a reset is the remedy for a compromise.
        The link is consumed before the policy is checked, which makes it genuinely single use.
        A disabled or missing account is refused as an invalid link and nothing is written.
        """
        links = self._require_links()
        from webbpulse.identity.verification import ConfirmationFailed  # noqa: PLC0415

        try:
            record = links.confirm(token, "reset_password")
        except ConfirmationFailed as exc:
            links.log_refusal(exc, "reset_password")
            raise
        self._refuse_moved_address(record)
        self._refuse_barred_link(record)

        checked = check_password(new_password, breach_check=self._settings.password_breach_check)

        from webbpulse.security import hash_password  # noqa: PLC0415

        credentials = self._stores.require_credentials()
        existing = credentials.get(record.user_id, PASSWORD_CREDENTIAL_TYPE)
        credentials.put(
            CredentialRecord(
                user_id=record.user_id,
                credential_type=PASSWORD_CREDENTIAL_TYPE,
                secret=hash_password(checked),
                created_at=existing.created_at if existing else now_iso(),
                updated_at=now_iso(),
                attributes=existing.attributes if existing else {},
            )
        )

        ended = self._sessions.sign_out_everywhere(record.user_id)
        revoked = ended.revoked + self._revoke_device_grants(record.user_id)

        try:
            self._hooks.mark_email_verified(record.user_id)
        except Exception:
            _log.info(
                "Password reset did not mark the address verified.",
                extra={"event": "password.reset_completed", "user_id": record.user_id},
            )

        self._send_password_changed(record.user_id, sessions_ended=ended.complete)
        _log.info(
            "Password reset completed.",
            extra={
                "event": "password.reset_completed",
                "user_id": record.user_id,
                "revoked_records": revoked,
                "ip": ip,
            },
        )
        return record.user_id

    def refresh(
        self,
        presented: str,
        *,
        ip: str = "",
        user_agent: str = "",
        now: datetime | None = None,
        admit: Callable[[str], None] | None = None,
    ) -> AuthResult:
        """Rotate a refresh token and mint a new access token.

        Every refusal is the same 401, whatever the outcome. Re-reads the user and re-runs
        `may_authenticate` on each rotation, which is the only revocation the design has.
        `admit` is `SessionService.rotate`'s, and is not called for a token that is missing or dead.
        """
        if not presented:
            msg = "Your session has ended. Sign in again."
            raise LoginRejected(msg, error_code="NO_SESSION")

        result = self._sessions.rotate(presented, ip=ip, user_agent=user_agent, now=now, admit=admit)
        if result.issued is None:
            _log.info(
                "Refresh refused.",
                extra={
                    "event": "session.refresh_failed",
                    "outcome": result.outcome,
                    "family_id": result.family_id,
                    "user_id": result.user_id,
                    "ip": ip,
                },
            )
            msg = "Your session has ended. Sign in again."
            raise LoginRejected(msg, error_code="NO_SESSION")

        user = self._hooks.load_user_by_id(result.issued.user_id)
        if user is None:
            self._sessions.revoke_family(result.issued.family_id)
            msg = "Your session has ended. Sign in again."
            raise LoginRejected(msg, error_code="NO_SESSION")

        try:
            self._hooks.may_authenticate(user)
        except AuthenticationRefused as refused:
            self._sessions.revoke_family(result.issued.family_id)
            _log.info(
                "Refresh refused by the product's may_authenticate hook; family revoked.",
                extra={
                    "event": "session.revoked",
                    "user_id": result.issued.user_id,
                    "family_id": result.issued.family_id,
                },
            )
            raise LoginRejected(refused.message, error_code=refused.error_code) from refused

        try:
            session_payload = self._session_payload(user)
        except Exception:
            self._sessions.revoke_family(result.issued.family_id)
            _log.warning(
                "Refresh failed in the product's session_payload hook; family revoked.",
                extra={
                    "event": "session.revoked",
                    "user_id": result.issued.user_id,
                    "family_id": result.issued.family_id,
                },
            )
            raise

        access = self._mint_access(
            user,
            session_id=result.issued.family_id,
            amr=result.issued.amr or (AMR_PASSWORD,),
            auth_time=result.issued.auth_time or None,
        )
        _log.info(
            "Session refreshed.",
            extra={
                "event": "session.refreshed",
                "user_id": result.issued.user_id,
                "family_id": result.issued.family_id,
                "generation": result.issued.generation,
                "replayed": result.outcome == "replayed",
                "ip": ip,
            },
        )
        return AuthResult(
            access_token=access,
            expires_in=int(self._settings.access_token_ttl.total_seconds()),
            user=user,
            refresh_token=result.issued.token,
            family_id=result.issued.family_id,
            session_payload=session_payload,
        )

    def logout(self, presented: str, *, ip: str = "", account: str = "", session_id: str = "") -> SignOutResult:
        """End the presented cookie's session and the session the caller's own token names.

        Tolerant of an unknown, expired or already-revoked token or session, because the
        caller's intent is to end up signed out, so a repeat after a failure is safe. Both
        sessions are attempted even when the first one fails.

        Args:
            presented: The refresh cookie's value, empty when there is none.
            ip: The caller's address, for the log.
            account: Who the caller's token says they are. Another user's cookie is left alone.
            session_id: The session that token names, ended only when it is `account`'s.

        Returns:
            What was revoked, and whether the cookie is the caller's to clear.

        Raises:
            LoginRejected: A 503, when a session that should have ended may still be live.
        """
        revoked = 0
        clear_cookie = True
        failed = False
        cookie_family = ""
        if presented:
            try:
                result = self._sessions.revoke_presented(presented, account=account)
            except Exception:
                failed = True
                self._log_failed_sign_out("cookie", ip=ip)
            else:
                clear_cookie = result.outcome != "other_account"
                if clear_cookie:
                    cookie_family = result.family_id
                    revoked = result.revoked
                    _log.info(
                        "Logout.",
                        extra={
                            "event": "session.revoked",
                            "user_id": result.user_id,
                            "family_id": result.family_id,
                            "revoked_records": result.revoked,
                            "ip": ip,
                        },
                    )
        if account and session_id and session_id != cookie_family:
            try:
                revoked += int(self.revoke_session(account, session_id, ip=ip, require_listing=True))
            except Exception:
                failed = True
                self._log_failed_sign_out("bearer", ip=ip)
        if failed:
            msg = "Signing out did not finish. Try again."
            raise LoginRejected(msg, error_code="SIGN_OUT_INCOMPLETE", status_code=503)
        return SignOutResult(revoked=revoked, clear_cookie=clear_cookie)

    @staticmethod
    def _log_failed_sign_out(source: str, *, ip: str) -> None:
        """Log the exception that stopped the session named by `source` from ending."""
        _log.warning(
            "A session could not be ended at sign-out.",
            extra={"event": "session.sign_out_failed", "source": source, "ip": ip},
            exc_info=True,
        )

    def logout_all(
        self,
        user_id: str,
        *,
        ip: str = "",
        family_ids: list[str] | None = None,
        presented: str = "",
    ) -> SignedOutEverywhere:
        """Revoke every family for a user. The sign-out-everywhere button.

        `family_ids` are revoked as well as, never instead of, the ones the store finds. They
        are all that ends on a store whose table carries no user index, and the result then
        says it is not complete. `presented` is a refresh token whose own family is resolved
        through the store and revoked too, unless it belongs to another user.
        """
        owner, family = self._sessions.owner_of(presented)
        others_cookie = bool(family) and owner != user_id
        targets = [*(family_ids or []), "" if others_cookie else family]
        result = self._sessions.sign_out_everywhere(user_id, family_ids=targets)
        _log.info(
            "Signed out of every session." if result.complete else "Signed out of the sessions that were named.",
            extra={
                "event": "session.logout_all",
                "user_id": user_id,
                "revoked_records": result.revoked,
                "complete": result.complete,
                "ip": ip,
            },
        )
        return replace(result, clear_cookie=not others_cookie)

    def create_ephemeral_user(
        self,
        *,
        email: str,
        password: str,
        attributes: Mapping[str, Any] | None = None,
        verified: bool = True,
    ) -> dict[str, str]:
        """Create one account for a single e2e run, bypassing registration.

        Distinct from `register` on three points, each of which is why the ordinary route
        cannot serve a test run: the address is marked verified at creation so no mail has
        to be collected, `email_verification_required` never blocks the caller, and a taken
        address is an error rather than the silent 200 registration answers with, because a
        run that quietly reuses somebody else's account would mutate it.

        `verified=False` creates the account unverified instead, for a suite proving the
        pending-verification journey; `issue_ephemeral_verification_link` then hands it the
        token a mailed link would have carried.

        The password is hashed and handed to the credential store, and is never logged,
        returned or put in an exception message. Returns the new user's id and email only.
        """
        if not self._settings.ephemeral_users_enabled:
            msg = "Ephemeral e2e users are not enabled in this environment."
            raise LoginRejected(
                msg,
                error_code="EPHEMERAL_USERS_DISABLED",
                status_code=403,
            )

        normalised_email = _normalise_email(email)
        if not normalised_email:
            msg = "An email address is required."
            raise LoginRejected(
                msg,
                error_code="EMAIL_REQUIRED",
                status_code=400,
            )
        from webbpulse.identity.ephemeral_sweep import is_ephemeral_email  # noqa: PLC0415

        if not is_ephemeral_email(normalised_email):
            msg = "Ephemeral e2e users must use an e2e-<run>@e2e.invalid address."
            raise LoginRejected(
                msg,
                error_code="EPHEMERAL_EMAIL_REQUIRED",
                status_code=400,
            )
        checked = check_password(password, breach_check=False)

        if self._hooks.load_user_by_email(normalised_email) is not None:
            msg = "That address already has an account, so this run would mutate it."
            raise LoginRejected(
                msg,
                error_code="EPHEMERAL_USER_EXISTS",
                status_code=409,
            )

        from webbpulse.security import hash_password  # noqa: PLC0415

        secret = hash_password(checked)
        user = self._hooks.create_user(
            email=normalised_email,
            attributes=dict(attributes or {}) | {"email_verified": bool(verified), E2E_USER_ATTRIBUTE: True},
        )
        user_id = _user_id(user)

        self._stores.require_credentials().put(
            CredentialRecord(
                user_id=user_id,
                credential_type=PASSWORD_CREDENTIAL_TYPE,
                secret=secret,
                created_at=now_iso(),
                updated_at=now_iso(),
            )
        )
        self._hooks.on_user_created(user, EPHEMERAL_VIA)
        _log.info(
            "Created an ephemeral e2e user.",
            extra={"event": "identity.ephemeral_user_created", "user_id": user_id},
        )
        return {"user_id": user_id, "email": normalised_email}

    def issue_ephemeral_verification_link(self, user_id: str) -> dict[str, str]:
        """Issue a verification link for one unverified ephemeral user and return its token.

        Nothing is mailed: the reserved `e2e.invalid` address could never receive it, and a
        suite proving verification needs the token itself. The token is the same one a mailed
        link carries, so confirming it exercises the production confirm path. Only an
        ephemeral user is served, so no real account's link can leave the server this way.

        Refuses with 404 `USER_NOT_FOUND`, 403 `NOT_EPHEMERAL_USER`, 409
        `EMAIL_ALREADY_VERIFIED`, or 503 `EMAIL_NOT_CONFIGURED` where no link store exists.
        The token is never logged.
        """
        if not self._settings.ephemeral_users_enabled:
            msg = "Ephemeral e2e users are not enabled in this environment."
            raise LoginRejected(
                msg,
                error_code="EPHEMERAL_USERS_DISABLED",
                status_code=403,
            )
        cleaned = user_id.strip()
        if not cleaned:
            msg = "A user id is required."
            raise LoginRejected(
                msg,
                error_code="USER_ID_REQUIRED",
                status_code=400,
            )
        from webbpulse.identity.ephemeral_sweep import is_ephemeral_email  # noqa: PLC0415

        current = self._hooks.load_user_by_id(cleaned)
        if current is None:
            msg = "No user has that id."
            raise LoginRejected(
                msg,
                error_code="USER_NOT_FOUND",
                status_code=404,
            )
        email = str(current.get("email") or current.get("email_lower") or "")
        if not is_ephemeral_email(email):
            msg = "Only ephemeral e2e users can be issued a link through this route."
            raise LoginRejected(
                msg,
                error_code="NOT_EPHEMERAL_USER",
                status_code=403,
            )
        if _is_verified(current):
            msg = "This user's email address is already verified."
            raise LoginRejected(
                msg,
                error_code="EMAIL_ALREADY_VERIFIED",
                status_code=409,
            )
        links = self._require_links()
        issued = links.issue(cleaned, "verify_email", attributes={"email": _normalise_email(email)}, mailed=False)
        _log.info(
            "Issued a verification link for an ephemeral e2e user.",
            extra={"event": "identity.ephemeral_verification_link_issued", "user_id": cleaned},
        )
        return {"user_id": cleaned, "token": issued.token}

    def delete_ephemeral_user(self, user_id: str) -> bool:
        """Delete one ephemeral e2e user through the product's own deletion hook.

        Deleting the product's users row is the whole cleanup: that row's stream carries a
        REMOVE to `purge_user`, which deletes every identity row keyed on the id. The purge
        is deliberately not run inline, so the one path that cleans up after a deleted user
        is the same one production uses and stays exercised.

        Returns whether a row was there to delete, so a retry of an already-cleaned run is
        a `False` rather than an error. A user whose address is not an
        `e2e-<run>@e2e.invalid` one is refused with a 403 and left in place, so the route
        can never remove a real account.
        """
        if not self._settings.ephemeral_users_enabled:
            msg = "Ephemeral e2e users are not enabled in this environment."
            raise LoginRejected(
                msg,
                error_code="EPHEMERAL_USERS_DISABLED",
                status_code=403,
            )
        cleaned = user_id.strip()
        if not cleaned:
            msg = "A user id is required."
            raise LoginRejected(
                msg,
                error_code="USER_ID_REQUIRED",
                status_code=400,
            )
        from webbpulse.identity.ephemeral_sweep import is_ephemeral_email  # noqa: PLC0415

        current = self._hooks.load_user_by_id(cleaned)
        if current is None:
            return False
        if not is_ephemeral_email(current.get("email") or current.get("email_lower")):
            msg = "Only ephemeral e2e users can be deleted through this route."
            raise LoginRejected(
                msg,
                error_code="NOT_EPHEMERAL_USER",
                status_code=403,
            )
        deleted = bool(self._hooks.delete_user(cleaned))
        _log.info(
            "Deleted an ephemeral e2e user.",
            extra={
                "event": "identity.ephemeral_user_deleted",
                "user_id": cleaned,
                "deleted": deleted,
            },
        )
        return deleted

    def sweep_ephemeral_users(
        self,
        *,
        older_than: timedelta | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Delete the ephemeral e2e users an earlier run left behind, returning what went.

        A user qualifies only when its address carries the ephemeral marker,
        `e2e-<run>@e2e.invalid`, and its `created_at` is older than `older_than`, which
        defaults to `EPHEMERAL_SWEEP_DEFAULT_AGE` and is never shorter than
        `EPHEMERAL_SWEEP_MINIMUM_AGE`, so a live run keeps its own user. Each candidate is
        re-read through `load_user_by_id` and re-checked before `delete_user` runs, and the
        deletion takes the same stream purge path `delete_ephemeral_user` does. At most
        `EPHEMERAL_SWEEP_LIMIT` users go per call.

        Raises `LoginRejected` with a 403 when ephemeral users are disabled, and a 501 when
        the product's users table cannot be enumerated.
        """
        from webbpulse.identity.ephemeral_sweep import (  # noqa: PLC0415
            EPHEMERAL_SWEEP_DEFAULT_AGE,
            EPHEMERAL_SWEEP_LIMIT,
            EPHEMERAL_SWEEP_MINIMUM_AGE,
            EphemeralSweepUnsupported,
            ephemeral_candidates,
            is_ephemeral_email,
        )

        if not self._settings.ephemeral_users_enabled:
            msg = "Ephemeral e2e users are not enabled in this environment."
            raise LoginRejected(
                msg,
                error_code="EPHEMERAL_USERS_DISABLED",
                status_code=403,
            )
        age = max(older_than if older_than is not None else EPHEMERAL_SWEEP_DEFAULT_AGE, EPHEMERAL_SWEEP_MINIMUM_AGE)
        cutoff = (now or datetime.now(UTC)) - age

        deleted: list[str] = []
        try:
            for row in ephemeral_candidates(self._hooks, created_before=cutoff):
                if len(deleted) >= EPHEMERAL_SWEEP_LIMIT:
                    break
                user_id = str(row.get("id", "")).strip()
                current = self._hooks.load_user_by_id(user_id)
                if current is None or not is_ephemeral_email(current.get("email") or current.get("email_lower")):
                    continue
                if self._hooks.delete_user(user_id):
                    deleted.append(user_id)
        except EphemeralSweepUnsupported as exc:
            raise LoginRejected(
                str(exc),
                error_code="EPHEMERAL_SWEEP_UNSUPPORTED",
                status_code=501,
            ) from exc

        _log.info(
            "Swept leftover ephemeral e2e users.",
            extra={
                "event": "identity.ephemeral_users_swept",
                "deleted_count": len(deleted),
                "user_ids": deleted,
                "cutoff": cutoff.isoformat(),
            },
        )
        return {"deleted": deleted, "deleted_count": len(deleted), "cutoff": cutoff.isoformat()}

    def _revoke_device_grants(self, user_id: str) -> int:
        """Revoke every CLI login this user holds, when the device grant store is configured.

        A password change or reset is the remedy for a compromise, and a device login is a
        session like any other, so it ends with the rest.
        """
        grants = self._stores.device_grants
        if grants is None:
            return 0
        return grants.revoke_all_for_user(user_id)

    def purge_user(self, user_id: str) -> PurgeResult:
        """Delete every identity row for a user the product has already deleted.

        The asynchronous half of account deletion: the product's `users` Lambda hard-deletes
        the users row, and this runs from that table's stream. Deletes rather than revokes,
        since nothing is left to replay a token against. Idempotent, so the stream's
        at-least-once delivery and any retry of a partially applied purge both converge; a
        user with no rows succeeds with zero counts.

        A store whose table needs no user index, because a short TTL reclaims every row,
        raises `PurgeCoveredByTtl`, which is recorded in `ttl_covered` and logged at INFO:
        `identity-tokens` and `webauthn-challenges` are such tables. Any other
        `NotImplementedError` is a table missing an index it should have, recorded in
        `unsupported` and logged as a WARNING, and neither fails the purge. Any other error
        propagates, so the stream retries that record.

        The user's API keys go too when `IdentityStores.api_keys` is set. That table has no
        TTL, so a failed key delete raises and is retried rather than leaving keys behind
        forever. Only rows whose `user_id` is this user's are touched, so a key minted for a
        non-user subject, such as a run or registry token, is never reached. The user's device
        logins go too when `IdentityStores.device_grants` is set, and the device requests they
        decided and their failed lookup counters when `IdentityStores.device_codes` is.

        A provider token stored on a link is revoked first, one best-effort attempt per link.
        A failure there logs and the purge carries on: raising would hold the stream shard for
        as long as the provider is down, and the deletion matters more than the revoke.
        """
        cleaned = user_id.strip()
        if not cleaned:
            msg = "purge_user needs a user id, and was given an empty one."
            raise ValueError(msg)

        unsupported: list[str] = []
        ttl_covered: list[str] = []

        def counted(table: str, delete: Callable[[], int]) -> int:
            """Run one table's delete, recording a TTL-covered or unsupported table instead of failing."""
            try:
                return delete()
            except PurgeCoveredByTtl:
                ttl_covered.append(table)
                _log.info(
                    "A table was left to its TTL, which reclaims a purged user's short-lived rows.",
                    extra={"event": "identity.purge_covered_by_ttl", "user_id": cleaned, "table": table},
                )
                return 0
            except NotImplementedError:
                unsupported.append(table)
                _log.warning(
                    "A table could not be purged because its store cannot enumerate a user's rows.",
                    extra={"event": "identity.purge_unsupported", "user_id": cleaned, "table": table},
                )
                return 0

        stores = self._stores
        device_grants = stores.device_grants
        device_codes = stores.device_codes
        provider_tokens_revoked = (
            self._provider_tokens.revoke_for_user(cleaned) if self._provider_tokens is not None else 0
        )
        result = PurgeResult(
            user_id=cleaned,
            provider_tokens_revoked=provider_tokens_revoked,
            refresh_tokens=counted(
                "refresh_tokens",
                lambda: stores.require_refresh_tokens().delete_all_for_user(cleaned),
            ),
            credentials=(
                counted("credentials", lambda: stores.require_credentials().delete_all_for_user(cleaned))
                if stores.credentials is not None
                else 0
            ),
            passkeys=(
                counted("passkeys", lambda: stores.require_passkeys().delete_all_for_user(cleaned))
                if stores.passkeys is not None
                else 0
            ),
            totp_factors=(self._purge_totp_factor(cleaned) if stores.totp_factors is not None else 0),
            recovery_codes=(
                counted("recovery_codes", lambda: stores.require_recovery_codes().delete_for_user(cleaned))
                if stores.recovery_codes is not None
                else 0
            ),
            oauth_links=(
                counted("oauth_links", lambda: stores.require_oauth_links().delete_all_for_user(cleaned))
                if stores.oauth_links is not None
                else 0
            ),
            identity_tokens=(
                counted("identity_tokens", lambda: stores.require_identity_tokens().delete_all_for_user(cleaned))
                if stores.identity_tokens is not None
                else 0
            ),
            webauthn_challenges=(
                counted(
                    "webauthn_challenges",
                    lambda: stores.require_webauthn_challenges().delete_all_for_user(cleaned),
                )
                if stores.webauthn_challenges is not None
                else 0
            ),
            api_keys=(
                counted("api_keys", lambda: stores.require_api_keys().delete_all_for_user(cleaned))
                if stores.api_keys is not None
                else 0
            ),
            device_grants=(
                counted("device_grants", lambda: device_grants.delete_all_for_user(cleaned))
                if device_grants is not None
                else 0
            ),
            device_codes=(
                counted("device_codes", lambda: _purge_device_codes(device_codes, cleaned))
                if device_codes is not None
                else 0
            ),
            unsupported=tuple(unsupported),
            ttl_covered=tuple(ttl_covered),
        )

        _log.info(
            "Purged every identity row for a deleted user.",
            extra={
                "event": "identity.user_purged",
                "user_id": cleaned,
                "total_rows": result.total,
                "unsupported_tables": list(result.unsupported),
                "ttl_covered_tables": list(result.ttl_covered),
                "provider_tokens_revoked": result.provider_tokens_revoked,
                **result.counts(),
            },
        )
        return result

    def _purge_totp_factor(self, user_id: str) -> int:
        """Delete the user's TOTP factor, returning 1 when there was one and 0 otherwise.

        `TotpFactorStore.delete` is already idempotent and returns nothing, so the count
        comes from the read that precedes it.
        """
        store = self._stores.require_totp_factors()
        present = store.get(user_id) is not None
        store.delete(user_id)
        return 1 if present else 0

    def list_sessions(self, user_id: str) -> list[SessionSummary]:
        """The caller's live sign-in sessions, most recently active first."""
        return self._sessions.list_for_user(user_id)

    def revoke_session(self, user_id: str, family_id: str, *, ip: str = "", require_listing: bool = False) -> bool:
        """Sign one of the caller's own sessions out. `False` when no such session is theirs.

        Scoped to `user_id`, so another user's session id answers exactly as an unknown one.
        `require_listing` raises `NotImplementedError` on a store that cannot list a user's
        sessions, where `False` would hide a session that is still live.
        """
        revoked = self._sessions.revoke_owned_family(user_id, family_id, require_listing=require_listing)
        if revoked is None:
            return False
        _log.info(
            "Session revoked by its owner.",
            extra={
                "event": "session.revoked_by_owner",
                "user_id": user_id,
                "family_id": family_id,
                "revoked_records": revoked,
                "ip": ip,
            },
        )
        return True

    def revoke_other_sessions(self, user_id: str, current_family_id: str, *, ip: str = "") -> int:
        """Sign every one of the caller's own sessions out except `current_family_id`.

        Returns how many sessions ended. Scoped to `user_id` through the live session list,
        so another user's families are never touched, and a store that cannot enumerate a
        user's families ends none.
        """
        others = [
            session.family_id
            for session in self._sessions.list_for_user(user_id)
            if session.family_id != current_family_id
        ]
        if others:
            self._revoke_families(user_id, keep_family_id=current_family_id, family_ids=others)
        revoked = len(others)
        _log.info(
            "Other sessions revoked by their owner.",
            extra={
                "event": "session.revoked_others",
                "user_id": user_id,
                "family_id": current_family_id,
                "revoked_sessions": revoked,
                "ip": ip,
            },
        )
        return revoked

    def request_email_change(self, *, user_id: str, new_email: str, family_id: str = "", ip: str = "") -> None:
        """Mail a confirmation link to the address a signed-in user wants to sign in with.

        Nothing changes until the link is confirmed, so the new mailbox is proven before it
        can sign in. `family_id` is the requesting session, spared when the change lands.
        Raises `LoginRejected` for a malformed, unchanged or already used address, and with
        501 when the product's hooks cannot change an address.
        """
        links = self._require_links()
        self._require_email_change_hook()
        normalised = _normalise_email(new_email)
        if not _looks_like_email(normalised):
            msg = "Enter a valid email address."
            raise LoginRejected(msg, error_code="INVALID_EMAIL", status_code=400)
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            msg = "Sign in to change your email address."
            raise LoginRejected(
                msg,
                error_code="NOT_AUTHENTICATED",
                status_code=401,
            )
        self._refuse_barred(user, address_proven=True)
        if _normalise_email(str(user.get("email", ""))) == normalised:
            msg = "That is already your sign-in address."
            raise LoginRejected(
                msg,
                error_code="EMAIL_UNCHANGED",
                status_code=400,
            )
        self._refuse_taken_address(normalised, user_id)
        issued = links.issue(
            user_id,
            "change_email",
            attributes={
                "new_email": normalised,
                "family_id": family_id,
                "email": _normalise_email(str(user.get("email", ""))),
            },
            mailed=False,
        )
        from webbpulse.identity.email import render_email_change  # noqa: PLC0415
        from webbpulse.identity.verification import describe_expiry  # noqa: PLC0415

        self._send(
            render_email_change(
                self._settings,
                to=normalised,
                link=issued.url,
                expiry=describe_expiry(links.ttl_for("change_email")),
            ),
            best_effort=False,
        )
        _log.info(
            "Email change requested.",
            extra={"event": "email.change_requested", "user_id": user_id, "ip": ip},
        )

    def confirm_email_change(self, token: str, *, ip: str = "") -> str:
        """Consume an email change link, move the address and end the other sessions.

        The link was mailed to the new address, so consuming it proves that mailbox and the
        address is marked verified. The address is checked as unused again, since another
        account may have claimed it since the request. Every session but the requesting one
        is revoked, along with device logins, and the old address is told. Returns the user id.
        """
        links = self._require_links()
        hook = self._require_email_change_hook()
        from webbpulse.identity.verification import ConfirmationFailed  # noqa: PLC0415

        try:
            record = links.confirm(token, "change_email")
        except ConfirmationFailed as exc:
            links.log_refusal(exc, "change_email")
            raise
        self._refuse_moved_address(record)
        self._refuse_barred_link(record)

        new_email = _normalise_email(str(record.attributes.get("new_email", "")))
        if not _looks_like_email(new_email):
            msg = "no_address"
            raise ConfirmationFailed(msg)
        self._refuse_taken_address(new_email, record.user_id)
        previous = self._hooks.load_user_by_id(record.user_id)
        old_email = str((previous or {}).get("email", "")).strip()

        hook(record.user_id, new_email)
        self._revoke_outstanding_links(record.user_id)
        revoked = self._revoke_families(record.user_id, keep_family_id=str(record.attributes.get("family_id", "")))
        revoked += self._revoke_device_grants(record.user_id)
        _log.info(
            "Email address changed.",
            extra={
                "event": "email.changed",
                "user_id": record.user_id,
                "revoked_records": revoked,
                "ip": ip,
            },
        )
        if old_email and _normalise_email(old_email) != new_email:
            self._send_email_changed(old_email, new_email)
        return record.user_id

    def _refuse_moved_address(self, record: IdentityTokenRecord) -> None:
        """Refuse a link mailed to an address the account no longer signs in with.

        Links carry the address they were mailed to, so a reset or verification link that
        reached the old mailbox stops working once the address changes, on every token store.
        A link with no recorded address predates the binding and is judged on expiry alone, as
        is a user the hooks return with no address.
        """
        bound = str(record.attributes.get("email", "") or "")
        if not bound:
            return
        user = self._hooks.load_user_by_id(record.user_id)
        current = _normalise_email(str((user or {}).get("email", "")))
        if current and current != _normalise_email(bound):
            from webbpulse.identity.verification import ConfirmationFailed  # noqa: PLC0415

            refusal = ConfirmationFailed("address_changed")
            self._require_links().log_refusal(refusal, record.purpose)
            raise refusal

    def _revoke_outstanding_links(self, user_id: str) -> None:
        """Spend every outstanding email link for a user, where the token store can find them.

        A store with no user index cannot, and the address binding checked on confirm
        covers it instead.
        """
        tokens = self._stores.identity_tokens
        if tokens is None:
            return
        purposes: tuple[IdentityTokenPurpose, ...] = ("reset_password", "verify_email", "change_email")
        for purpose in purposes:
            try:
                tokens.revoke_for_user(user_id, purpose)
            except NotImplementedError:
                return

    def _require_email_change_hook(self) -> Callable[[str, str], None]:
        """The product's `change_email` hook, or a 501 when it offers none.

        Checked before a link is issued or spent, so a product without the hook never mails
        a link that cannot land. The base class's refusing default counts as no hook.
        """
        hook = getattr(self._hooks, "change_email", None)
        inherited = isinstance(self._hooks, BaseIdentityHooks) and (
            getattr(type(self._hooks), "change_email", None) is BaseIdentityHooks.change_email
        )
        if not callable(hook) or inherited:
            msg = "Changing the sign-in address is not available here."
            raise LoginRejected(
                msg,
                error_code="EMAIL_CHANGE_UNSUPPORTED",
                status_code=501,
            )
        return cast("Callable[[str, str], None]", hook)

    def _refuse_taken_address(self, email: str, user_id: str) -> None:
        """Raise a 409 when another account already signs in with this address."""
        holder = self._hooks.load_user_by_email(email)
        if holder is not None and _user_id(holder) != user_id:
            msg = "Another account already uses that email address."
            raise LoginRejected(
                msg,
                error_code="EMAIL_TAKEN",
                status_code=409,
            )

    def _send_email_changed(self, old_email: str, new_email: str) -> None:
        """Tell the old address the sign-in address moved. Always best effort."""
        from webbpulse.identity.email import render_email_changed  # noqa: PLC0415
        from webbpulse.ops.admin import mask_email  # noqa: PLC0415

        self._send(
            render_email_changed(self._settings, to=old_email, new_address=mask_email(new_email)),
            best_effort=True,
        )

    def _require_email(self) -> None:
        """Raise a 503 unless a sender and an `identity-tokens` store are both present."""
        if not self.email_enabled:
            msg = "This service is not configured to send email, so this flow is not available."
            raise LoginRejected(
                msg,
                error_code="EMAIL_NOT_CONFIGURED",
                status_code=503,
            )

    def _require_links(self) -> LinkService:
        """The link service, after checking email is configured."""
        self._require_email()
        assert self._links is not None
        return self._links

    def _send(self, message: EmailMessage, *, best_effort: bool) -> bool:
        """Send one rendered message, returning whether the provider accepted it.

        `best_effort` separates the paths that tolerate a send failure from the paths that
        report one. A best-effort failure is logged and the flow continues; a reported one
        becomes a 503 carrying `EMAIL_UNAVAILABLE`, which is the honest, retryable status for
        a provider that is down. A flow reports only where every branch sends, so the 503
        cannot tell one address from another: the anonymous resend and reset flows skip the
        send for an unknown address and so stay best effort. Either way the failure is
        counted as `IdentityEmailSendFailed`, so an outage alerts even when nobody sees it.

        The refusal is built from nothing but the failure. Its message, `error_code` and
        status are fixed strings, so the body is identical whichever address was asked for
        and a caller cannot read an account's existence out of a mail outage. The provider's
        own reason stays in the log.

        Args:
            message: The rendered message to send.
            best_effort: Whether a failure is logged and tolerated rather than reported.

        Returns:
            `True` when the message was sent, `False` when a best-effort send failed or the
            sender skipped the recipient. A skip is not a failure: it is neither reported nor
            counted, so the flow answers as it does for a sent message.

        Raises:
            LoginRejected: `EMAIL_UNAVAILABLE` with status 503 when a reported send fails.
        """
        from webbpulse.identity.email import EmailSendFailed  # noqa: PLC0415

        assert self._email is not None
        purpose = message.tags.get("purpose", "unknown")
        try:
            message_id = self._email.send(message)
        except EmailSendFailed as exc:
            self._count_send_failure(purpose)
            if not best_effort:
                _log.warning(
                    "Could not send an identity email; the flow refused.",
                    extra={"event": "email.send_failed", "purpose": purpose, "reported": True},
                )
                raise LoginRejected(
                    EMAIL_UNAVAILABLE_MESSAGE,
                    error_code="EMAIL_UNAVAILABLE",
                    status_code=503,
                ) from exc
            _log.warning(
                "Could not send an identity email; the flow continued.",
                extra={
                    "event": "email.send_failed",
                    "purpose": purpose,
                },
            )
            return False
        return bool(message_id)

    def _count_send_failure(self, purpose: str) -> None:
        """Emit one `IdentityEmailSendFailed` count, logging and swallowing any failure.

        Args:
            purpose: The message's `purpose` tag, the metric's one dimension.
        """
        from webbpulse.email_cap import EMAIL_METRICS_NAMESPACE  # noqa: PLC0415
        from webbpulse.metrics import emit, metrics_enabled_from_env  # noqa: PLC0415

        try:
            emit(
                namespace=EMAIL_METRICS_NAMESPACE,
                metrics={EMAIL_SEND_FAILED_METRIC: 1},
                dimensions={"Purpose": purpose},
                enabled=metrics_enabled_from_env(self._settings.environment),
            )
        except Exception as exc:
            _log.warning(
                "Failed to emit the identity email failure metric.",
                extra={"metric": EMAIL_SEND_FAILED_METRIC, "error_type": type(exc).__name__},
            )

    def _send_verification(self, user_id: str, email: str, *, best_effort: bool) -> None:
        """Issue a verification link and mail it, when email is configured.

        Silently does nothing when it is not, and only on the `best_effort` path, so a product
        with no email sender still registers accounts. `email.verification_sent` is logged
        only after the provider accepts the message, so it never records a failed send.

        Args:
            user_id: The account the link confirms.
            email: The address to confirm and mail.
            best_effort: Whether a send failure is tolerated rather than reported as a 503.
        """
        if not self.email_enabled:
            if not best_effort:
                self._require_email()
            return
        links = self._require_links()
        issued = links.issue(user_id, "verify_email", attributes={"email": _normalise_email(email)}, mailed=False)
        from webbpulse.identity.email import render_verification  # noqa: PLC0415
        from webbpulse.identity.verification import describe_expiry  # noqa: PLC0415

        if self._send(
            render_verification(
                self._settings,
                to=email,
                link=issued.url,
                expiry=describe_expiry(links.ttl_for("verify_email")),
            ),
            best_effort=best_effort,
        ):
            links.log_mailed(issued)

    def _send_registration_notice(self, user: Mapping[str, Any], email: str, *, best_effort: bool) -> None:
        """Section 5.4's notice to an address somebody tried to register again.

        `register` passes the same `best_effort` it gives a new address's verification send,
        so a failure here answers with exactly the refusal, or the silence, a failure there
        does, and the outcome never tells a taken address from a new one.

        Args:
            user: The account that already holds the address.
            email: The address to notify.
            best_effort: Whether a send failure is tolerated rather than reported as a 503.
        """
        if not self.email_enabled:
            return
        from webbpulse.identity.email import render_registration_notice  # noqa: PLC0415

        del user
        self._send(
            render_registration_notice(
                self._settings,
                to=email,
                link=self._require_links().page_for("reset_password"),
            ),
            best_effort=best_effort,
        )

    def _send_password_changed(self, user_id: str, *, sessions_ended: bool) -> None:
        """Tell a user their password changed. Always best effort.

        A notification, not a control: the password is already changed, so failing the request
        would undo nothing. No address on the user record means no notice. The notice says the
        other sessions ended only when `sessions_ended` is true.
        """
        if not self.email_enabled:
            return
        try:
            user = self._hooks.load_user_by_id(user_id)
        except Exception:
            return
        address = str((user or {}).get("email", "")).strip()
        if not address:
            return
        from webbpulse.identity.email import render_password_changed  # noqa: PLC0415

        self._send(
            render_password_changed(
                self._settings,
                to=address,
                link=self._require_links().page_for("reset_password"),
                sessions_ended=sessions_ended,
            ),
            best_effort=True,
        )

    def _require_passkeys(self) -> PasskeyService:
        """The passkey service, or a refusal naming the reason it is absent.

        A 501 rather than a 500: the tables are absent or `passkeys_enabled` is false, which
        is a configuration state and not a fault.
        """
        if self.passkeys is None:
            msg = "Passkeys are not available."
            raise LoginRejected(
                msg,
                error_code="PASSKEYS_DISABLED",
                status_code=501,
            )
        return self.passkeys

    def begin_passkey_registration(self, *, user_id: str) -> RegistrationChallenge:
        """Options for enrolling a new passkey on an already-authenticated account.

        `may_authenticate` is consulted, so a disabled account cannot grow new credentials
        while a valid token is still in hand.
        """
        service = self._require_passkeys()
        user = self._hooks.load_user_by_id(user_id)
        if user is None:
            msg = "No such account."
            raise LoginRejected(msg, error_code="USER_NOT_FOUND", status_code=404)
        self._refuse_barred(user)
        email = str(user.get("email", "")).strip()
        return service.begin_registration(
            user_id,
            user_name=email or user_id,
            display_name=str(user.get("name", "")).strip() or email or user_id,
        )

    def finish_passkey_registration(
        self,
        *,
        user_id: str,
        challenge_id: str,
        credential: Mapping[str, Any],
        name: str = "",
    ) -> PasskeyRecord:
        """Verify the attestation and store the credential against the caller's account.

        `may_authenticate` is consulted again, so an account disabled since the options were
        issued cannot finish enrolling.
        """
        service = self._require_passkeys()
        self._refuse_barred_id(user_id)
        record = service.finish_registration(user_id, challenge_id=challenge_id, credential=credential, name=name)
        _log.info(
            "Passkey registered.",
            extra={"event": "passkey.register.success", "user_id": user_id},
        )
        return record

    def begin_passkey_login(self, *, email: str = "") -> RegistrationChallenge:
        """Options for signing in with a passkey.

        Refused unless `passkeys_passwordless` is on. An unknown or absent address produces a
        discoverable-credential challenge, so this route is not an account oracle.
        """
        service = self._require_passkeys()
        if not self._settings.passkeys_passwordless:
            msg = "Passwordless sign-in is not available."
            raise LoginRejected(
                msg,
                error_code="PASSKEY_LOGIN_DISABLED",
                status_code=403,
            )
        user_id = ""
        normalised = _normalise_email(email)
        if normalised:
            try:
                user = self._hooks.load_user_by_email(normalised)
            except Exception:  # pragma: no cover
                user = None
            if user is not None:
                user_id = _user_id(user)
        return service.begin_login(user_id=user_id)

    def login_with_passkey(
        self,
        *,
        challenge_id: str,
        credential: Mapping[str, Any],
        ip: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """The passwordless login leg: verify an assertion, issue the same token pair.

        Identical output to `login` but for `amr`. A user-verified passkey is not challenged
        for TOTP; one reporting no user verification still is. Lockout does not apply.
        """
        service = self._require_passkeys()
        if not self._settings.passkeys_passwordless:
            msg = "Passwordless sign-in is not available."
            raise LoginRejected(
                msg,
                error_code="PASSKEY_LOGIN_DISABLED",
                status_code=403,
            )
        result = service.finish_login(challenge_id=challenge_id, credential=credential)

        user = self._hooks.load_user_by_id(result.user_id)
        if user is None:
            from webbpulse.identity.passkeys import PasskeyRejected  # noqa: PLC0415

            raise PasskeyRejected()

        self._refuse_barred(user)

        if not result.user_verified and self.mfa is not None:
            challenge = self._challenge_for(user, amr=result.amr, passkey_factor=False)
            if challenge is not None:
                raise MfaChallengeRequired(challenge)

        self._record(
            str(user.get("email", "")) or result.user_id,
            "success",
            user_id=result.user_id,
            ip=ip,
            user_agent=user_agent,
        )
        _log.info(
            "Passkey login succeeded.",
            extra={
                "event": "passkey.login.success",
                "user_id": result.user_id,
                "ip": ip,
                "user_agent": _device_class(user_agent),
                "user_verified": result.user_verified,
            },
        )
        return self._issue(user, ip=ip, user_agent=user_agent, amr=result.amr)

    def list_passkeys(self, *, user_id: str) -> list[PasskeyRecord]:
        """Every passkey on the caller's own account."""
        return self._require_passkeys().list_passkeys(user_id)

    def rename_passkey(self, *, user_id: str, credential_id: str, name: str) -> PasskeyRecord:
        """Relabel one of the caller's own passkeys."""
        return self._require_passkeys().rename_passkey(user_id, credential_id, name=name)

    def delete_passkey(self, *, user_id: str, credential_id: str) -> None:
        """Remove one of the caller's own passkeys, unless it is the only way in.

        "Has a password" is read from the `credentials` store, so M5 needed no new hook. A
        disabled account is refused, since its credentials are frozen.
        """
        service = self._require_passkeys()
        self._refuse_barred_id(user_id)
        credential = self._stores.require_credentials().get(user_id, PASSWORD_CREDENTIAL_TYPE)
        service.delete_passkey(user_id, credential_id, has_password=credential is not None and bool(credential.secret))

    def _issue(
        self,
        user: Mapping[str, Any],
        *,
        ip: str,
        user_agent: str,
        extra: Mapping[str, Any] | None = None,
        amr: Sequence[str] = (AMR_PASSWORD,),
    ) -> AuthResult:
        """Start a family that records `amr`, and mint the first access token for it."""
        user_id = _user_id(user)
        session_payload = self._session_payload(user, extra=extra)
        issued = self._sessions.start_family(
            user_id, device=_device_class(user_agent), ip=ip, user_agent=user_agent, amr=amr
        )
        access = self._mint_access(user, session_id=issued.family_id, amr=amr, auth_time=issued.auth_time)
        return AuthResult(
            access_token=access,
            expires_in=int(self._settings.access_token_ttl.total_seconds()),
            user=user,
            refresh_token=issued.token,
            family_id=issued.family_id,
            extra=dict(extra or {}),
            session_payload=session_payload,
        )

    def _session_payload(
        self, user: Mapping[str, Any], *, extra: Mapping[str, Any] | None = None
    ) -> SessionPayload | None:
        """The product's checked `session_payload` for an accepted sign-in, or `None` without the hook.

        Called before the session family is started or its rotation is answered, so a hook
        that raises or returns a refused key fails the request without leaving a family
        behind that nobody holds the token for.

        Args:
            user: The user the sign-in or refresh was accepted for.
            extra: The keys the flow adds to the token response body, which the payload
                may not replace.

        Returns:
            What the hook returned, already checked against the token response body.

        Raises:
            SessionPayloadRejected: The payload holds a key other than `user` and `boot`, or
                one of `extra`'s keys.
        """
        if not isinstance(self._hooks, SessionPayloadHooks):
            return None
        payload = self._hooks.session_payload(user)
        merge_session_payload(extra or {}, payload)
        return payload

    def _sign_in_amr(self, session_id: str) -> tuple[str, ...]:
        """The `amr` the session signed in with, or `pwd` for a family that recorded none.

        What a step-up builds on, so the token keeps saying how the session began, as a
        refresh of the same family does.
        """
        return self._sessions.family_amr(session_id) or (AMR_PASSWORD,)

    def _mint_access(
        self,
        user: Mapping[str, Any],
        *,
        session_id: str,
        amr: Sequence[str] = (AMR_PASSWORD,),
        auth_time: int | None = None,
    ) -> str:
        """The single place an access token is minted, and so the single place `amr` is set.

        `amr`, `auth_time`, `sso_connection` and `email_verified` are applied after
        `claims_for`, so a product hook cannot overwrite them. `mfa` is added alongside the
        specific factor when more than one was used.
        """
        from webbpulse.identity.claims import stamp_email_verified  # noqa: PLC0415

        claims = stamp_email_verified(self._hooks.claims_for(user), user)
        claims["amr"] = list(access_token_amr(amr))
        claims.pop(SSO_CONNECTION_CLAIM, None)
        connection_id = sso_connection_from_amr(amr)
        if connection_id:
            claims[SSO_CONNECTION_CLAIM] = connection_id
        claims["auth_time"] = int(time.time()) if auth_time is None else auth_time
        return self._tokens.mint_access_token(
            _user_id(user),
            claims=claims,
            session_id=session_id,
        )

    def _revoke_families(
        self,
        user_id: str,
        *,
        keep_family_id: str = "",
        family_ids: list[str] | None = None,
    ) -> int:
        """Revoke a user's families, using `family_ids` when the caller supplied them."""
        if family_ids is not None:
            targets = [family for family in family_ids if family]
            return self._sessions.revoke_all_for_user(user_id, family_ids=targets, except_family_id=keep_family_id)
        return self._sessions.revoke_all_for_user(user_id, except_family_id=keep_family_id)

    def _lockout_state(self, identity: str, *, now: datetime) -> LockoutState:
        """The lockout state for an identity, locked for `LOCKOUT_UNREADABLE_DELAY` when unreadable.

        A store that raises from `recent`, rather than answering an `unreadable` attempt as the
        contract asks, is treated the same way: the failures it hides cannot be ruled out.
        """
        if self._attempts is None:
            return LockoutState(failures=0)
        try:
            recent = self._attempts.recent(identity)
        except Exception as exc:
            _log.warning(
                "Could not read login attempts; refusing the attempt.",
                extra={
                    "event": "login.lockout_failed_closed",
                    "lockout_failed_closed": True,
                    "error_type": type(exc).__name__,
                },
            )
            emit_failed_closed()
            return LockoutState(failures=0, retry_at=now + LOCKOUT_UNREADABLE_DELAY)
        return lockout_state(recent, now=now)

    def _reserve(self, identity: str, *, user_id: str = "", ip: str, user_agent: str, purpose: str) -> None:
        """Write a `pending` row for an attempt before its credential is checked.

        The row counts as a failure until a later `failure` or `success` row resolves it, so a
        failure whose own row cannot be written is still counted. When the `pending` row itself
        cannot be written the attempt is refused with `RateLimited` before anything is checked,
        and no answer about the credential is given.

        Raises:
            RateLimited: The store refused the write.
        """
        if self._attempts is None:
            return
        try:
            self._attempts.record(
                new_attempt(identity, "pending", user_id=user_id, ip=ip, user_agent=_device_class(user_agent))
            )
        except Exception as exc:
            _log.warning(
                "Could not record an attempt before checking it; refusing the attempt.",
                extra={
                    "event": f"{purpose}.lockout_failed_closed",
                    "lockout_failed_closed": True,
                    "error_type": type(exc).__name__,
                },
            )
            emit_failed_closed()
            raise RateLimited(int(LOCKOUT_UNREADABLE_DELAY.total_seconds())) from exc

    def _record(
        self,
        identity: str,
        outcome: str,
        *,
        user_id: str = "",
        ip: str = "",
        user_agent: str = "",
    ) -> None:
        """Write one attempt row, best effort. Never raises.

        Written under both the email key and the IP key, which is what makes section 5.2's
        anomaly query a `Query` rather than a scan.
        """
        if self._attempts is None:
            return
        for key in (identity, ip_key(ip) if ip else ""):
            if not key:
                continue
            try:
                self._attempts.record(
                    new_attempt(
                        key,
                        outcome,  # type: ignore[arg-type]
                        user_id=user_id,
                        ip=ip,
                        user_agent=_device_class(user_agent),
                    )
                )
            except Exception:  # pragma: no cover
                _log.warning(
                    "Could not record a login attempt.",
                    extra={"event": "login.attempt_write_failed", "outcome": outcome},
                )

    def _refuse_when_locked(
        self, identity: str, *, ip: str, user_agent: str, now: datetime, purpose: str = "login"
    ) -> None:
        """Raise `RateLimited` when progressive lockout is in effect for `identity`."""
        state = self._lockout_state(identity, now=now)
        if state.locked:
            self._record(identity, "locked", ip=ip, user_agent=user_agent)
            _log.warning(
                "Attempt refused by progressive lockout.",
                extra={"event": f"{purpose}.locked", "ip": ip, "failures": state.failures},
            )
            raise RateLimited(state.retry_after_seconds(now=now))

    def _verify_factor(
        self,
        service: MfaService,
        user_id: str,
        code: str,
        *,
        ip: str,
        user_agent: str,
        now: datetime | None,
        purpose: str,
    ) -> str:
        """Satisfy a factor under the user's MFA lockout, returning the `amr` value.

        Refuses with `RateLimited` while the lockout is in force, records every refused code as
        a failure under `mfa_key(user_id)` whichever address sent it, and records a success,
        which clears the count as a correct password clears the password count.
        """
        identity = mfa_key(user_id)
        self._refuse_when_locked(identity, ip=ip, user_agent=user_agent, now=now or datetime.now(UTC), purpose=purpose)
        self._reserve(identity, user_id=user_id, ip=ip, user_agent=user_agent, purpose=purpose)
        try:
            method = service.verify_challenge(user_id, code)
        except MfaRejected:
            self._record(identity, "failure", user_id=user_id, ip=ip, user_agent=user_agent)
            _log.info(
                "Second factor attempt failed.",
                extra={
                    "event": f"{purpose}.failure",
                    "user_id": user_id,
                    "ip": ip,
                    "user_agent": _device_class(user_agent),
                },
            )
            raise
        self._record(identity, "success", user_id=user_id, ip=ip, user_agent=user_agent)
        return method

    def _check_password(
        self,
        identity: str,
        user: Mapping[str, Any] | None,
        password: str,
        *,
        ip: str,
        user_agent: str,
        purpose: str = "login",
    ) -> Mapping[str, Any]:
        """Verify a password against the stored hash, the one check login and step-up share.

        Always verifies against a real or dummy hash, asks the product, rehashes a stale hash
        and records the attempt under `identity`, so a failure here counts toward the same
        lockout whichever route it came through. Every refusal raises the same
        `LoginRejected` that login gives a wrong password. Returns the verified user.

        A `pending` row is written under `identity` before anything is checked, and a store
        that refuses it refuses the attempt with `RateLimited`.
        """
        self._reserve(
            identity, user_id=_user_id(user) if user is not None else "", ip=ip, user_agent=user_agent, purpose=purpose
        )
        presented = normalise_password(password)
        credential = None
        if user is not None:
            credential = self._stores.require_credentials().get(_user_id(user), PASSWORD_CREDENTIAL_TYPE)

        if user is None or credential is None or not credential.secret:
            equalise_password_timing(presented)
            self._fail(
                identity,
                ip=ip,
                user_agent=user_agent,
                reason="unknown_or_no_credential",
                purpose=purpose,
            )

        from webbpulse.security import needs_rehash, verify_password  # noqa: PLC0415

        if not verify_password(presented, credential.secret):
            self._fail(
                identity,
                ip=ip,
                user_agent=user_agent,
                user_id=_user_id(user),
                reason="wrong_password",
                purpose=purpose,
            )

        try:
            self._hooks.may_authenticate(user)
        except AuthenticationRefused as refused:
            self._fail(
                identity,
                ip=ip,
                user_agent=user_agent,
                user_id=_user_id(user),
                reason="refused_by_hook",
                message=refused.message,
                error_code=refused.error_code,
                purpose=purpose,
            )

        if needs_rehash(credential.secret):
            from webbpulse.security import hash_password  # noqa: PLC0415

            self._stores.require_credentials().put(
                CredentialRecord(
                    user_id=_user_id(user),
                    credential_type=PASSWORD_CREDENTIAL_TYPE,
                    secret=hash_password(presented),
                    created_at=credential.created_at,
                    updated_at=now_iso(),
                    attributes=credential.attributes,
                )
            )

        self._record(identity, "success", user_id=_user_id(user), ip=ip, user_agent=user_agent)
        return user

    def _fail(
        self,
        identity: str,
        *,
        ip: str,
        user_agent: str,
        user_id: str = "",
        reason: str,
        message: str = INVALID_CREDENTIALS_MESSAGE,
        error_code: str = "INVALID_CREDENTIALS",
        purpose: str = "login",
    ) -> NoReturn:
        """Record a failed password attempt and raise. Never returns.

        `NoReturn` so the type checker narrows after each call site. `reason` reaches the log
        and never the response. `purpose` names the route in the log event.
        """
        self._record(identity, "failure", user_id=user_id, ip=ip, user_agent=user_agent)
        _log.info(
            "Password attempt failed.",
            extra={
                "event": f"{purpose}.failure",
                "reason": reason,
                "user_id": user_id,
                "ip": ip,
                "user_agent": _device_class(user_agent),
            },
        )
        raise LoginRejected(message, error_code=error_code)


def _client_registration_attributes(raw: object, allowed: Sequence[str]) -> dict[str, Any]:
    """The keys of a register request's `attributes` the adopter lets a client set.

    A value that is not a mapping is dropped whole, and so is every key not in `allowed`,
    so an anonymous caller cannot write `is_admin` or a billing field onto the new row.
    """
    if not allowed or not isinstance(raw, RuntimeMapping):
        return {}
    permitted = set(allowed) - {E2E_USER_ATTRIBUTE}
    return {key: value for key, value in raw.items() if isinstance(key, str) and key in permitted}


def is_e2e_user(user: Mapping[str, Any] | object, settings: IdentitySettings) -> bool:
    """Whether `user` is an e2e test account, which is always `False` in production.

    True for a user carrying `E2E_USER_ATTRIBUTE` set to exactly `True`, or whose id is in
    `settings.e2e_user_ids`. `user` is the hooks' mapping or a user model with the same
    fields. The environment is checked first and on every call, so a marker or a listed id
    that reaches a production deployment changes nothing. What an e2e user is exempt from is
    the product's policy, not this package's.
    """
    if settings.environment.strip().lower() in _E2E_REFUSED_ENVIRONMENTS:
        return False

    if isinstance(user, RuntimeMapping):
        marker = user.get(E2E_USER_ATTRIBUTE)
        user_id = user.get("id") or user.get("user_id") or ""
    else:
        marker = getattr(user, E2E_USER_ATTRIBUTE, None)
        user_id = getattr(user, "id", None) or getattr(user, "user_id", None) or ""
    if marker is True:
        return True
    return bool(user_id) and str(user_id) in settings.e2e_user_ids


def _normalise_email(email: str) -> str:
    """Lower case and strip. The form every lookup and every attempt key uses.

    Must be done identically at registration and at login, or an account becomes
    unreachable.
    """
    return email.strip().lower()


def _user_id(user: Mapping[str, Any]) -> str:
    """The immutable id from a product's user mapping.

    Section 3.3: `sub` is the immutable id, never the username or the email, because both
    change and a `sub` that changes breaks every row keyed on it.
    """
    value = user.get("id") or user.get("user_id") or ""
    if not value:
        msg = "The product's user record has no id, so no token can be minted for it."
        raise LoginRejected(
            msg,
            error_code="USER_ID_MISSING",
            status_code=500,
        )
    return str(value)


def _is_verified(user: Mapping[str, Any]) -> bool:
    """Whether the product's user record already says this address is confirmed.

    Absent means not verified, which is the safe reading: the cost is a redundant link,
    where the other reading would strand a user who genuinely needs one.
    """
    return bool(user.get("email_verified", False))


def _looks_like_email(email: str) -> bool:
    """Whether a normalised address has one `@`, a local part and a dotted domain."""
    local, at, domain = email.partition("@")
    return bool(at and local and "." in domain.strip(".") and "@" not in domain and " " not in email)


def _device_class(user_agent: str) -> str:
    """A coarse device class, never a fingerprint. Section 4.2 and section 5.7.

    Enough to make an audit line readable, and deliberately not enough to identify a
    browser.
    """
    if not user_agent:
        return "unknown"
    lowered = user_agent.lower()
    if "bot" in lowered or "crawler" in lowered or "spider" in lowered:
        return "bot"
    if "mobile" in lowered or "android" in lowered or "iphone" in lowered:
        return "mobile"
    if "mozilla" in lowered or "safari" in lowered or "chrome" in lowered:
        return "desktop"
    return "other"


def _purge_device_codes(codes: Any, user_id: str) -> int:
    """Delete a user's decided device requests and the failure counters of the current windows."""
    from webbpulse.identity.device_grant import DEVICE_USER_CODE_FAILURE_LIMIT  # noqa: PLC0415

    return int(codes.delete_all_for_user(user_id, window=DEVICE_USER_CODE_FAILURE_LIMIT[1]))


def _password_identity(user: Mapping[str, Any] | None, user_id: str) -> str:
    """The lockout key a signed-in user's password is checked under.

    The email key login uses, so login, step-up and password change share one count, or a
    `user#` key when the user has no address.
    """
    email = _normalise_email(str(user.get("email", ""))) if user is not None else ""
    return email_key(email) if email else f"user#{user_id}"
