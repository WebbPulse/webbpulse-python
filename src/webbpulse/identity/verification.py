"""The single-use link primitive behind email verification and password reset.

One implementation for both flows, which differ only in purpose, TTL and template. Only
the token hash is stored, expiry is checked against the clock, and consumption is atomic.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import quote, urlencode

from webbpulse.dynamodb import now_iso
from webbpulse.identity.storage import (
    IdentityTokenRecord,
    hash_token,
    is_expired,
    new_token,
)

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Mapping

    from webbpulse.identity.settings import IdentitySettings
    from webbpulse.identity.storage import IdentityTokenPurpose, IdentityTokenStore

__all__ = [
    "CONFIRMATION_FAILED_MESSAGE",
    "EMAIL_CHANGE_LINK_PATH",
    "RESET_LINK_PATH",
    "VERIFY_LINK_PATH",
    "ConfirmationFailed",
    "IssuedLink",
    "LinkService",
    "describe_expiry",
]

_log = logging.getLogger(__name__)

CONFIRMATION_FAILED_MESSAGE: Final = "This link is no longer valid. Request a new one."

VERIFY_LINK_PATH: Final = "/verify-email"
RESET_LINK_PATH: Final = "/reset-password"
EMAIL_CHANGE_LINK_PATH: Final = "/verify-email-change"

_ISSUED_EVENTS: Final[dict[str, str]] = {
    "verify_email": "email.verification_sent",
    "change_email": "email.change_requested",
}
_CONFIRMED_EVENTS: Final[dict[str, str]] = {
    "verify_email": "email.verified",
    "change_email": "email.change_confirmed",
}
_LINK_PATHS: Final[dict[str, str]] = {
    "verify_email": VERIFY_LINK_PATH,
    "change_email": EMAIL_CHANGE_LINK_PATH,
}

TOKEN_PARAM: Final = "token"

_CURRENT_LINK_ATTRIBUTE: Final = "current_token_hash"


class ConfirmationFailed(Exception):
    """A presented link is unknown, expired, already used, or of the wrong purpose.

    One exception for all four, carrying one message. `reason` is for the log and is never
    rendered, since "already used" would confirm that a guessed value was a real token.
    """

    def __init__(self, reason: str) -> None:
        """Record the log-only reason behind the fixed caller-facing message."""
        super().__init__(CONFIRMATION_FAILED_MESSAGE)
        self.message = CONFIRMATION_FAILED_MESSAGE
        self.error_code = "INVALID_LINK"
        self.status_code = 400
        self.reason = reason


@dataclass(frozen=True, slots=True)
class IssuedLink:
    """A freshly minted link: the plaintext token and the URL to mail.

    `token` exists only to be mailed; the stored record holds its hash.
    """

    token: str
    url: str
    purpose: IdentityTokenPurpose
    user_id: str
    expires_at: int

    def expires_at_datetime(self) -> datetime:
        """The expiry as an aware UTC datetime."""
        return datetime.fromtimestamp(self.expires_at, tz=UTC)


class LinkService:
    """Issue and confirm the single-use links both email flows are built on.

    Holds no request state, so one instance per execution environment is correct.
    """

    def __init__(self, settings: IdentitySettings, store: IdentityTokenStore) -> None:
        """Bind the service to its settings and the `identity-tokens` store."""
        self._settings = settings
        self._store = store

    def issue(
        self,
        user_id: str,
        purpose: IdentityTokenPurpose,
        *,
        now: datetime | None = None,
        attributes: Mapping[str, Any] | None = None,
        mailed: bool = True,
    ) -> IssuedLink:
        """Mint a link for a user, write its hash, and revoke their earlier links of this purpose.

        `identity-tokens` carries no user index to find the earlier links by, so one more row,
        keyed on the user and purpose, names the newest link and `confirm` refuses any other.
        It is written after the link, so a failure between the two writes leaves the earlier
        link working rather than none, and its TTL is the newest link's.

        `attributes` is stored on the record for the confirming flow, such as the address an
        email change moves to.

        `mailed=False` is for a link handed to the caller rather than sent. It logs no issued
        event, since those events say a mail went out, and the caller logs its own.
        """
        moment = now or datetime.now(UTC)
        ttl = self.ttl_for(purpose)
        token = new_token()
        token_hash = hash_token(token)
        expires_at = int((moment + ttl).timestamp())

        self._store.put(
            IdentityTokenRecord(
                token_hash=token_hash,
                purpose=purpose,
                user_id=user_id,
                created_at=now_iso(),
                expires_at=expires_at,
                attributes=dict(attributes or {}),
            )
        )
        self._store.put(
            IdentityTokenRecord(
                token_hash=_current_link_key(user_id, purpose),
                purpose=purpose,
                user_id=user_id,
                created_at=now_iso(),
                expires_at=expires_at,
                attributes={_CURRENT_LINK_ATTRIBUTE: token_hash},
            )
        )
        issued = IssuedLink(
            token=token,
            url=self.link_for(purpose, token),
            purpose=purpose,
            user_id=user_id,
            expires_at=expires_at,
        )
        if mailed:
            self.log_mailed(issued)
        return issued

    def log_mailed(self, issued: IssuedLink) -> None:
        """Log the event that says a link's mail went out.

        For a caller that issued the link with `mailed=False` and has since sent it, so the
        event is written only once the provider accepted the message and never for a send
        that failed.

        Args:
            issued: The link that was mailed.
        """
        _log.info(
            "Identity link mailed.",
            extra={
                "event": _ISSUED_EVENTS.get(issued.purpose, "password.reset_requested"),
                "user_id": issued.user_id,
                "purpose": issued.purpose,
            },
        )

    def ttl_for(self, purpose: IdentityTokenPurpose) -> timedelta:
        """The lifetime for a purpose: 24 hours to verify, 1 hour to reset or change an address.

        A reset link is the credential that changes a password, so its window is the window
        in which a compromised mailbox is a compromised account. An email change link moves
        the sign-in address, so it is short lived for the same reason.
        """
        if purpose == "verify_email":
            return self._settings.email_verification_ttl
        if purpose == "change_email":
            return self._settings.email_change_ttl
        return self._settings.password_reset_ttl

    def link_for(self, purpose: IdentityTokenPurpose, token: str) -> str:
        """Build the URL to mail, pointing at the frontend rather than at the API.

        A page rather than a state-changing `GET`, so a mail scanner prefetching the link
        cannot burn it, and so a reset can land on a form that collects the new password.
        """
        base = self._settings.frontend_base_url.rstrip("/")
        path = _LINK_PATHS.get(purpose, RESET_LINK_PATH)
        if not token:
            return f"{base}{path}"
        query = urlencode({TOKEN_PARAM: token}, quote_via=quote)
        return f"{base}{path}?{query}"

    def page_for(self, purpose: IdentityTokenPurpose) -> str:
        """Build the bare frontend page URL for a purpose, carrying no token.

        For notification emails: mailing a live reset token to somebody who did not ask for
        one would make every "your password changed" notice a working password reset.
        """
        return self.link_for(purpose, "")

    def confirm(
        self,
        presented: str,
        purpose: IdentityTokenPurpose,
        *,
        now: datetime | None = None,
    ) -> IdentityTokenRecord:
        """Consume a presented link and return its record, or raise `ConfirmationFailed`.

        The order is the control: look up by hash, check purpose, expiry and that no newer link
        replaced this one before consuming, so a misdirected link is not burned, consume
        atomically, then re-check on the consumed record. Every failure raises the same exception with the same message.
        """
        moment = now or datetime.now(UTC)
        if not presented:
            msg = "empty"
            raise ConfirmationFailed(msg)

        token_hash = hash_token(presented)
        existing = self._store.get(token_hash)
        if existing is None:
            msg = "unknown"
            raise ConfirmationFailed(msg)
        if existing.purpose != purpose:
            msg = "wrong_purpose"
            raise ConfirmationFailed(msg)
        if existing.consumed_at:
            msg = "already_consumed"
            raise ConfirmationFailed(msg)
        if is_expired(existing.expires_at, now=moment):
            msg = "expired"
            raise ConfirmationFailed(msg)
        if self._is_superseded(existing):
            msg = "superseded"
            raise ConfirmationFailed(msg)

        consumed = self._store.consume(token_hash, consumed_at=now_iso())
        if consumed is None:
            msg = "consumed_concurrently"
            raise ConfirmationFailed(msg)
        if consumed.purpose != purpose:  # pragma: no cover
            msg = "wrong_purpose"
            raise ConfirmationFailed(msg)
        if is_expired(consumed.expires_at, now=moment):  # pragma: no cover
            msg = "expired"
            raise ConfirmationFailed(msg)

        _log.info(
            "Identity link confirmed.",
            extra={
                "event": _CONFIRMED_EVENTS.get(purpose, "password.reset_used"),
                "user_id": consumed.user_id,
                "purpose": purpose,
            },
        )
        return consumed

    def _is_superseded(self, record: IdentityTokenRecord) -> bool:
        """Whether a newer link of the same purpose was issued to this link's user.

        A link with no current-link row was issued before those rows existed and nothing has
        replaced it since, so it still works.

        Args:
            record: The stored link being confirmed.

        Returns:
            True when the user's current link of this purpose is a different one.
        """
        current = self._store.get(_current_link_key(record.user_id, record.purpose))
        return current is not None and current.attributes.get(_CURRENT_LINK_ATTRIBUTE) != record.token_hash

    def log_refusal(self, exc: ConfirmationFailed, purpose: IdentityTokenPurpose) -> None:
        """Log why a confirmation was refused, at the one place the reason is allowed out."""
        _log.info(
            "Identity link refused.",
            extra={"event": "email.link_refused", "purpose": purpose, "reason": exc.reason},
        )


def _current_link_key(user_id: str, purpose: IdentityTokenPurpose) -> str:
    """The `token_hash` key of the row naming a user's newest link of a purpose.

    Never the hash of a presented token, since a hash is bare hexadecimal and this is not.

    Args:
        user_id: The user the links belong to.
        purpose: The purpose the links share.

    Returns:
        The row's key.
    """
    return f"current#{purpose}#{user_id}"


def describe_expiry(ttl: timedelta) -> str:
    """Render a link's lifetime as a human phrase for the email body.

    Relative rather than absolute, so no timezone is implied, and hours are preferred right
    up to two days so a 24 hour window reads back as "24 hours".
    """
    seconds = int(ttl.total_seconds())
    if seconds >= 172800 and seconds % 86400 == 0:
        return f"{seconds // 86400} days"
    if seconds >= 3600:
        hours = seconds // 3600
        return "1 hour" if hours == 1 else f"{hours} hours"
    minutes = max(1, seconds // 60)
    return "1 minute" if minutes == 1 else f"{minutes} minutes"


def constant_time_token_compare(left: str, right: str) -> bool:
    """Compare two token hashes in constant time, via `secrets.compare_digest`.

    The lookup path is keyed by hash and has no comparison to make; this exists so a caller
    holding both hashes finds the right primitive rather than reaching for `==`.
    """
    return secrets.compare_digest(left, right)
