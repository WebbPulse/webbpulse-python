"""The audit-on-write hook of the Dynamo identity stores.

A product that records identity events (a sign-in, a session ended, a failed sign-in, a
connected app authorized or revoked, a device grant opened) passes an `IdentityEventSink`
as the `events` keyword of the store that writes them, instead of subclassing the store
and auditing after `super()`. The store calls the sink only after its own write has
succeeded, and through `deliver`, which logs a sink failure and never raises it, so an
audit problem can never fail the sign-in or the grant it describes.

`IgnoreIdentityEvents` answers every event with nothing, for a sink that cares about only
some of them.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Callable

    from webbpulse.identity.device_grant_storage import DeviceGrantRecord
    from webbpulse.identity.lockout import LoginAttempt
    from webbpulse.identity.oauth_server_storage import ConsentRecord
    from webbpulse.identity.storage import RefreshTokenRecord

__all__ = [
    "IdentityEventName",
    "IdentityEventSink",
    "IgnoreIdentityEvents",
    "deliver",
]

_log = logging.getLogger(__name__)

IdentityEventName = Literal[
    "refresh_token_issued",
    "refresh_token_revoked",
    "login_attempt_failed",
    "consent_granted",
    "consent_revoked",
    "device_grant_opened",
]
"""The name `deliver` logs a failed event under, one per `IdentityEventSink` method."""


class IdentityEventSink(Protocol):
    """What the Dynamo identity stores tell a product after each write it may audit.

    Every method is called after the write succeeded and never when it raised. A method
    may raise; the store logs it and carries on.
    """

    def on_refresh_token_issued(self, record: RefreshTokenRecord) -> None:
        """A refresh token generation was written.

        Generation `1` starts a family, which is a sign-in; a higher generation is a
        rotation of a session that already exists.

        Args:
            record: The generation as it was written.
        """
        ...

    def on_refresh_token_revoked(self, record: RefreshTokenRecord) -> None:
        """A live refresh family was revoked by this call, once per family.

        A family that was already revoked or had expired is not reported.

        Args:
            record: The family's newest generation as it was before the revocation.
        """
        ...

    def on_login_attempt_failed(self, attempt: LoginAttempt) -> None:
        """A failed login attempt row was written.

        One sign-in can write a row under several keys (the address, the source IP, the
        second factor), and each is reported, so a sink that counts sign-ins filters on
        `identity_key`. Throttling what is recorded is the sink's own policy.

        Args:
            attempt: The attempt as it was passed to the store.
        """
        ...

    def on_consent_granted(self, record: ConsentRecord, *, first_grant: bool) -> None:
        """A consent grant was written.

        Args:
            record: The grant as it was passed to the store.
            first_grant: Whether no consent existed under this id before the write; false
                for a re-authorization or a widened grant replacing an existing one.
        """
        ...

    def on_consent_revoked(self, record: ConsentRecord) -> None:
        """A consent grant was deleted by this call.

        Deleting a consent that was already gone is not reported.

        Args:
            record: The grant as it was stored before the delete.
        """
        ...

    def on_device_grant_opened(self, record: DeviceGrantRecord) -> None:
        """A device grant was written, which is the moment a device gains a session.

        Args:
            record: The grant as it was written.
        """
        ...


class IgnoreIdentityEvents:
    """An `IdentityEventSink` that does nothing, for a sink to extend with the events it wants."""

    def on_refresh_token_issued(self, record: RefreshTokenRecord) -> None:
        """Ignore an issued refresh token.

        Args:
            record: The generation as it was written.
        """

    def on_refresh_token_revoked(self, record: RefreshTokenRecord) -> None:
        """Ignore a revoked refresh family.

        Args:
            record: The family's newest generation as it was before the revocation.
        """

    def on_login_attempt_failed(self, attempt: LoginAttempt) -> None:
        """Ignore a failed login attempt.

        Args:
            attempt: The attempt as it was passed to the store.
        """

    def on_consent_granted(self, record: ConsentRecord, *, first_grant: bool) -> None:
        """Ignore a consent grant.

        Args:
            record: The grant as it was passed to the store.
            first_grant: Whether no consent existed under this id before the write.
        """

    def on_consent_revoked(self, record: ConsentRecord) -> None:
        """Ignore a revoked consent.

        Args:
            record: The grant as it was stored before the delete.
        """

    def on_device_grant_opened(self, record: DeviceGrantRecord) -> None:
        """Ignore an opened device grant.

        Args:
            record: The grant as it was written.
        """


def deliver(event: IdentityEventName, call: Callable[[], object]) -> None:
    """Run one sink call best effort, logging its failure instead of raising it.

    Args:
        event: The event being delivered, named in the log line when the call fails.
        call: The sink call, with its arguments already bound.
    """
    try:
        call()
    except Exception:
        _log.warning("identity_event_sink_failed", extra={"identity_event": event}, exc_info=True)
