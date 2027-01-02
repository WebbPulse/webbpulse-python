"""Sending the two emails identity owns: a verification link and a reset link.

An abstract sender with an SES v2 implementation and a recording one, plus
`CappedEmailSender`, which puts any sender behind a `webbpulse.email_cap.EmailSendCap`.
Bodies are built from `webbpulse.email_layout` blocks, which escape every value and render
the HTML and plain-text parts from the same content.
"""

from __future__ import annotations

import logging
import random
import time
import unicodedata
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from email.utils import formataddr, parseaddr
from typing import TYPE_CHECKING, Any, Final, Protocol, runtime_checkable

from webbpulse.email_layout import (
    DEFAULT_ACCENT,
    DEFAULT_THEME,
    Button,
    EmailBlock,
    EmailBrand,
    EmailLink,
    Heading,
    Paragraph,
    render_email,
)
from webbpulse.identity.ephemeral_sweep import is_ephemeral_email

if TYPE_CHECKING:  # pragma: no cover
    from webbpulse.email_cap import EmailCapDecision, EmailCategory, EmailSendCap
    from webbpulse.identity.settings import IdentitySettings

__all__ = [
    "RESERVED_HEADER_NAMES",
    "TRANSACTIONAL_PURPOSES",
    "BoundedSesClient",
    "CappedEmailSender",
    "EmailCapExceeded",
    "EmailMessage",
    "EmailSendFailed",
    "EmailSendResult",
    "EmailSender",
    "EmailSenderSettings",
    "RecipientGate",
    "RecipientNotAllowed",
    "RecordingEmailSender",
    "SesV2Client",
    "SesV2EmailSender",
    "build_email_sender",
    "build_ses_client",
    "deliver",
    "email_brand",
    "is_safe_to_resend",
    "render_branded",
    "render_email_change",
    "render_email_changed",
    "render_password_changed",
    "render_password_reset",
    "render_registration_notice",
    "render_verification",
]

_log = logging.getLogger(__name__)

CHARSET: Final = "UTF-8"

TRANSACTIONAL_PURPOSES: Final[frozenset[str]] = frozenset(
    {"verify_email", "reset_password", "password_changed", "registration_notice", "change_email", "email_changed"}
)
"""The `purpose` tags `CappedEmailSender` counts as transactional, besides any `mfa` prefix."""

_UNSAFE_NAME_CATEGORIES: Final[frozenset[str]] = frozenset({"Cc", "Zl", "Zp"})
"""The Unicode categories a from name may not hold: control characters and line separators."""

RESERVED_HEADER_NAMES: Final[frozenset[str]] = frozenset(
    {
        "from",
        "to",
        "cc",
        "bcc",
        "subject",
        "reply-to",
        "return-path",
        "sender",
        "message-id",
        "date",
        "mime-version",
        "content-type",
    }
)
"""Lowercased header names `EmailMessage.headers` refuses, since the sender or SES owns them."""

SES_CONNECT_TIMEOUT: Final[float] = 2.0
"""Seconds a `build_ses_client` client waits for each address SES resolves to."""

SES_READ_TIMEOUT: Final[float] = 8.0
"""Seconds a `build_ses_client` client waits for SES to answer a request it has sent."""

SES_MAX_ATTEMPTS: Final = 3
"""The most times `BoundedSesClient` tries one message."""

SES_RETRY_WINDOW: Final[float] = 4.0
"""Seconds after the first try began in which `BoundedSesClient` may start another."""

SES_RETRY_BASE_DELAY: Final[float] = 0.25
"""Seconds the first retry waits at most; each later one doubles it."""

SES_IDLE_LIMIT: Final[float] = 5.0
"""Seconds without a send after which `BoundedSesClient` opens a new connection."""

_RESENDABLE_CODES: Final[frozenset[str]] = frozenset(
    {
        "ConnectTimeoutError",
        "EndpointConnectionError",
        "Throttling",
        "ThrottlingException",
        "TooManyRequestsException",
    }
)
"""The error codes and botocore exception names that prove SES did not take the message."""


class EmailSendFailed(Exception):
    """SES refused a message, or the client raised on the way to it.

    A distinct type rather than the underlying `ClientError`, so a flow can decide what a
    send failure means without importing botocore.
    """


@dataclass(frozen=True, slots=True)
class EmailMessage:
    """One rendered message, ready for any sender.

    Rendered before a sender is chosen. `to` is a single address: identity never sends to
    more than one recipient. `headers` are extra message headers, such as
    `List-Unsubscribe`, checked at construction: a name in `RESERVED_HEADER_NAMES`
    (compared case-insensitively), an empty name, a name with a colon, or a CR or LF in a
    name or value raises `ValueError`. `reply_to` names the addresses a reply goes to and
    is empty for mail nobody should answer; it must be a tuple, and an empty entry or one
    with a CR or LF raises `ValueError`.
    """

    to: str
    subject: str
    text: str
    html: str
    tags: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    reply_to: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Refuse headers and reply addresses that are malformed or could inject a header.

        Raises:
            TypeError: When `reply_to` is not a tuple, such as a bare string.
            ValueError: When a header or a reply address is malformed.
        """
        for name, value in self.headers.items():
            _check_header(name, value)
        if not isinstance(self.reply_to, tuple):
            msg = "EmailMessage.reply_to must be a tuple of addresses, not a single string."
            raise TypeError(msg)
        for address in self.reply_to:
            _check_reply_to(address)


def _check_reply_to(address: str) -> None:
    """Raise `ValueError` when one reply address is empty or carries CR or LF.

    Args:
        address: One entry of `EmailMessage.reply_to`.

    Raises:
        ValueError: When the address is blank or contains a CR or LF.
    """
    if not address.strip():
        msg = "An email reply-to address must not be empty."
        raise ValueError(msg)
    if any(ch in address for ch in "\r\n"):
        msg = "An email reply-to address must not contain a CR or LF."
        raise ValueError(msg)


def _check_header(name: str, value: str) -> None:
    """Raise `ValueError` when one custom header is reserved, malformed or carries CR or LF."""
    if not name.strip():
        msg = "An email header needs a non-empty name."
        raise ValueError(msg)
    if any(ch in name for ch in "\r\n:"):
        msg = f"Email header name {name!r} must not contain a colon, CR or LF."
        raise ValueError(msg)
    if any(ch in value for ch in "\r\n"):
        msg = f"Email header {name!r} has a CR or LF in its value."
        raise ValueError(msg)
    if name.strip().lower() in RESERVED_HEADER_NAMES:
        msg = f"Email header {name!r} is reserved and is set by the sender."
        raise ValueError(msg)


def _from_header(address: str, name: str) -> str:
    """Build the From header value for one sender.

    The name is quoted when it holds characters an address header reserves, and sent as an
    RFC 2047 encoded word when it is not ASCII, which SES requires of a display name.

    Args:
        address: The verified from address, bare or already carrying a name.
        name: The name shown beside it; blank for none.

    Returns:
        `address` unchanged when `name` is blank or the address already carries a name,
        and otherwise both as one header value.

    Raises:
        ValueError: When the name holds a line break or another control character.
    """
    if any(unicodedata.category(ch) in _UNSAFE_NAME_CATEGORIES for ch in name):
        msg = "An email from name must not contain a line break or control character."
        raise ValueError(msg)
    existing, bare = parseaddr(address)
    if existing or not name.strip():
        return address
    return formataddr((name.strip(), bare or address))


class EmailSender(ABC):
    """Send one message: the whole seam.

    One method, because identity sends one message at a time and batching belongs to a
    product's own notification path.
    """

    @abstractmethod
    def send(self, message: EmailMessage) -> str:
        """Send one message and return a provider message id, or an empty string when skipped.

        Raises `EmailSendFailed` when the provider refuses. An empty id tells the caller no
        mail went out, so it must not record one; the id is otherwise for the log line only.
        """


class RecipientNotAllowed(EmailSendFailed):
    """A send dropped by a `RecipientGate`, raised only by one built with `raise_on_block`.

    A subclass of `EmailSendFailed`, so identity's flows treat it as any other send failure.
    """


class EmailSenderSettings(Protocol):
    """The settings `SesV2EmailSender.from_settings` and `build_email_sender` read.

    `IdentitySettings` satisfies it, and so does any object with these two attributes.
    """

    @property
    def email_from(self) -> str:
        """The verified SES identity mail is sent from; empty means this environment sends none."""
        ...

    @property
    def ses_configuration_set(self) -> str | None:
        """The SES configuration set every send names, or `None` for none."""
        ...


@runtime_checkable
class _NamedProduct(Protocol):
    """Settings that also name the product, as `IdentitySettings` does."""

    @property
    def product_name(self) -> str:
        """The product's name as a person reads it; empty when unset."""
        ...


class SesV2Client(Protocol):
    """The one SES v2 call this module makes, as a structural type.

    A protocol rather than a boto3 import, so the `identity` extra does not depend on boto3.
    """

    def send_email(self, **kwargs: Any) -> Any:
        """Send one message through SES v2."""
        ...


class _ClosableSesClient(SesV2Client, Protocol):
    """An SES v2 client whose pooled connections can be dropped, as a boto3 client's can."""

    def close(self) -> None:
        """Close the pooled connections; the next call opens new ones."""
        ...


class BoundedSesClient:
    """An SES v2 client that retries only a send SES certainly did not take.

    botocore's own retries also repeat a send whose answer was lost, which can deliver the
    message twice, so the client given here should have them off. `build_ses_client` builds
    that pair.

    A connection left idle is dropped before the next send. A paused Lambda can wake holding
    one that SES has already closed, and a send on it fails in a way that cannot be told from
    a lost answer.
    """

    def __init__(
        self,
        client: _ClosableSesClient,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Wrap a client.

        Args:
            client: The SES v2 client, with its own retries off.
            sleep: Waits between tries.
            clock: Reads the time in seconds. It has to keep running while a Lambda is paused.
        """
        self._client = client
        self._sleep = sleep
        self._clock = clock
        self._last_used: float | None = None

    def send_email(self, **kwargs: Any) -> Any:
        """Send one message, trying again only when `is_safe_to_resend` allows it.

        Args:
            **kwargs: The SES v2 `SendEmail` request.

        Returns:
            The SES response.

        Raises:
            Exception: The client's last error, once it is not safe to resend or the tries or
                the retry window have run out.
        """
        started = self._clock()
        if self._last_used is not None and started - self._last_used >= SES_IDLE_LIMIT:
            self._client.close()
        attempt = 1
        while True:
            try:
                return self._client.send_email(**kwargs)
            except Exception as exc:
                if attempt >= SES_MAX_ATTEMPTS or not is_safe_to_resend(exc):
                    raise
                delay = SES_RETRY_BASE_DELAY * 2 ** (attempt - 1) * random.uniform(0.5, 1)
                if self._clock() + delay - started >= SES_RETRY_WINDOW:
                    raise
            finally:
                self._last_used = self._clock()
            self._sleep(delay)
            attempt += 1


def build_ses_client(region_name: str | None = None) -> SesV2Client:
    """Build an SES v2 client that gives up well before a 29 second function is stopped.

    boto3's defaults wait 60 seconds to connect and 60 for an answer, and then try again, so
    a stalled send outlives the function and no error is ever handled. This one waits
    `SES_CONNECT_TIMEOUT` for each address and `SES_READ_TIMEOUT` for the answer. No try
    starts more than `SES_RETRY_WINDOW` after the first, so a stalled send gives up after
    about 14 seconds, plus one connect wait for each further address SES resolves to.

    A timed out answer is never retried, because SES may already have taken the message and a
    second try could deliver it twice. See `BoundedSesClient`.

    Args:
        region_name: The region; `None` lets boto3 resolve it.

    Returns:
        The client, for `SesV2EmailSender` or `build_email_sender`.
    """
    import boto3  # noqa: PLC0415
    from botocore.config import Config  # noqa: PLC0415

    config = Config(
        connect_timeout=SES_CONNECT_TIMEOUT,
        read_timeout=SES_READ_TIMEOUT,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )
    return BoundedSesClient(boto3.client("sesv2", region_name=region_name, config=config))


class SesV2EmailSender(EmailSender):
    """`EmailSender` over SES v2 `SendEmail`.

    Takes a client rather than building one, so no AWS call happens at import. The
    configuration set is omitted from the call when unset, since a missing one fails a send.

    A recipient `is_ephemeral_email` matches is skipped before the call. The address is on
    a reserved domain that can never receive mail, so SES would either refuse it or accept it
    and count a hard bounce against the account.
    """

    def __init__(
        self,
        client: SesV2Client,
        *,
        from_address: str,
        configuration_set: str | None = None,
        from_name: str = "",
    ) -> None:
        """Bind the sender to a client, a verified from address and an optional config set.

        Args:
            client: The SES v2 client every send goes through.
            from_address: The verified address mail is sent from.
            configuration_set: The SES configuration set to name, or `None` for none.
            from_name: The name shown beside the address, such as the product's. Blank
                sends the address as given, and so does an address that already has a name.

        Raises:
            ValueError: When the address is empty or the name holds a line break or
                control character.
        """
        if not from_address:
            msg = (
                "SesV2EmailSender needs a from_address. It is `IdentitySettings.email_from`, "
                "and SES refuses a send from an unverified or empty identity."
            )
            raise ValueError(msg)
        self._client = client
        self._from = _from_header(from_address, from_name)
        self._configuration_set = configuration_set or None

    @classmethod
    def from_settings(
        cls, settings: EmailSenderSettings, client: SesV2Client, *, from_name: str | None = None
    ) -> SesV2EmailSender:
        """Build one from the settings fields that already name the address and config set.

        Args:
            settings: Names the from address and the optional SES configuration set.
            client: The SES v2 client every send goes through.
            from_name: The name shown beside the address. `None` uses the settings'
                `product_name` when they have one; an empty string sends the bare address.

        Returns:
            The sender.
        """
        if from_name is None:
            from_name = settings.product_name if isinstance(settings, _NamedProduct) else ""
        return cls(
            client,
            from_address=settings.email_from,
            configuration_set=settings.ses_configuration_set,
            from_name=from_name,
        )

    def send(self, message: EmailMessage) -> str:
        """Send one message through SES v2, unless its recipient is an ephemeral e2e address.

        Args:
            message: The rendered message.

        Returns:
            The SES `MessageId`, or an empty string when the recipient is skipped.

        Raises:
            EmailSendFailed: When SES refuses the message or the client raises.
        """
        if is_ephemeral_email(message.to):
            _log.info(
                "Email recipient is an ephemeral e2e address; send skipped.",
                extra={"event": "email.ephemeral_skipped", "purpose": message.tags.get("purpose", "unknown")},
            )
            return ""
        request: dict[str, Any] = {
            "FromEmailAddress": self._from,
            "Destination": {"ToAddresses": [message.to]},
            "Content": {
                "Simple": {
                    "Subject": {"Data": message.subject, "Charset": CHARSET},
                    "Body": {
                        "Text": {"Data": message.text, "Charset": CHARSET},
                        "Html": {"Data": message.html, "Charset": CHARSET},
                    },
                }
            },
        }
        if self._configuration_set:
            request["ConfigurationSetName"] = self._configuration_set
        if message.headers:
            request["Content"]["Simple"]["Headers"] = [
                {"Name": name, "Value": value} for name, value in message.headers.items()
            ]
        if message.reply_to:
            request["ReplyToAddresses"] = list(message.reply_to)
        if message.tags:
            request["EmailTags"] = [{"Name": name, "Value": value} for name, value in sorted(message.tags.items())]

        try:
            response = self._client.send_email(**request)
        except Exception as exc:
            msg = f"SES refused the message ({_error_code(exc)})."
            raise EmailSendFailed(msg) from exc

        message_id = str(response.get("MessageId", "")) if isinstance(response, dict) else ""
        _log.info(
            "Identity email sent.",
            extra={
                "event": "email.sent",
                "purpose": message.tags.get("purpose", "unknown"),
                "message_id": message_id,
            },
        )
        return message_id


class EmailCapExceeded(EmailSendFailed):
    """A send refused by the cap, raised only by a `CappedEmailSender` built with `raise_on_cap`.

    A subclass of `EmailSendFailed`, so identity's flows treat it as any other send failure.
    """

    def __init__(self, decision: EmailCapDecision) -> None:
        """Keep the decision that refused the send."""
        self.decision = decision
        super().__init__(f"Email send cap reached: {', '.join(decision.exceeded) or 'unknown'}.")


@dataclass(frozen=True, slots=True)
class EmailSendResult:
    """What `CappedEmailSender.send_checked` did: `sent`, the provider id, and the decision.

    `sent` is false for a capped send and for one the wrapped sender skipped.
    """

    sent: bool
    message_id: str
    decision: EmailCapDecision


class CappedEmailSender(EmailSender):
    """An `EmailSender` that checks an `EmailSendCap` before delegating to another sender.

    A capped send is skipped: `send` returns an empty message id and `send_checked` returns
    a result with `sent=False`. Pass `raise_on_cap=True` to raise `EmailCapExceeded`
    instead. A message is transactional when its `purpose` tag is in
    `transactional_purposes` or starts with `mfa`, and counts against the transactional
    limits.
    """

    def __init__(
        self,
        sender: EmailSender,
        cap: EmailSendCap,
        *,
        default_tenant: str = "-",
        raise_on_cap: bool = False,
        transactional_purposes: frozenset[str] = TRANSACTIONAL_PURPOSES,
    ) -> None:
        """Wrap `sender` with `cap`, using `default_tenant` when a send names none."""
        self.sender = sender
        self.cap = cap
        self.default_tenant = default_tenant
        self.raise_on_cap = raise_on_cap
        self.transactional_purposes = transactional_purposes

    def category_of(self, message: EmailMessage) -> EmailCategory:
        """Classify a message by its `purpose` tag."""
        purpose = message.tags.get("purpose", "")
        if purpose in self.transactional_purposes or purpose.startswith("mfa"):
            return "transactional"
        return "standard"

    def send(self, message: EmailMessage) -> str:
        """Send under the cap and return the provider id, or an empty string when capped."""
        return self.send_checked(message).message_id

    def send_checked(
        self,
        message: EmailMessage,
        *,
        tenant: str | None = None,
        transactional: bool | None = None,
        now: float | None = None,
    ) -> EmailSendResult:
        """Check the cap, send when allowed, and report what happened.

        `transactional` overrides the purpose classification. Raises `EmailSendFailed` when
        the wrapped sender does, and `EmailCapExceeded` for a capped send only with
        `raise_on_cap`.
        """
        if transactional is None:
            category = self.category_of(message)
        else:
            category = "transactional" if transactional else "standard"
        decision = self.cap.check(
            message.to,
            tenant=self.default_tenant if tenant is None else tenant,
            category=category,
            purpose=message.tags.get("purpose", "unknown"),
            now=now,
        )
        if not decision.allowed:
            if self.raise_on_cap:
                raise EmailCapExceeded(decision)
            return EmailSendResult(sent=False, message_id="", decision=decision)
        message_id = self.sender.send(message)
        return EmailSendResult(sent=bool(message_id), message_id=message_id, decision=decision)


class RecordingEmailSender(EmailSender):
    """An `EmailSender` that keeps every message in a list instead of sending it.

    The test double, and the right sender for a local run with no SES identity: the link is
    in `sent[-1].text`. Keeps the whole `EmailMessage` so a test can assert on the body.
    """

    def __init__(self, *, fail: bool = False) -> None:
        """Start with no recorded messages; `fail` makes every send raise."""
        self.sent: list[EmailMessage] = []
        self.fail = fail

    def send(self, message: EmailMessage) -> str:
        """Record the message and return a synthetic id, or raise when configured to fail."""
        if self.fail:
            msg = "RecordingEmailSender is configured to fail."
            raise EmailSendFailed(msg)
        self.sent.append(message)
        return f"recorded-{len(self.sent)}"

    def last_for(self, address: str) -> EmailMessage | None:
        """Return the most recent message sent to one address, or `None`."""
        for message in reversed(self.sent):
            if message.to == address:
                return message
        return None

    def clear(self) -> None:
        """Discard every recorded message."""
        self.sent.clear()


class RecipientGate(EmailSender):
    """An `EmailSender` that drops recipients outside an allow-list before delegating.

    For an SES sandbox, which refuses mail to any unverified address: rather than learn
    that one refusal at a time, the verified addresses are named and anything else is
    dropped before the call. `verified` is called on every send and compared
    case-insensitively; an empty set means unrestricted, so leaving the sandbox is a
    configuration change rather than a code change. A dropped send returns an empty
    message id, as a capped one does, unless `raise_on_block` is set. The gate never
    catches the wrapped sender's errors, so a real refusal such as `AccessDenied` for an
    allow-listed address still raises.
    """

    def __init__(
        self,
        sender: EmailSender,
        verified: Callable[[], AbstractSet[str]],
        *,
        raise_on_block: bool = False,
    ) -> None:
        """Wrap `sender` behind the allow-list `verified` returns.

        Args:
            sender: The sender an allowed message is passed to.
            verified: Returns the addresses this environment may mail; empty allows all.
            raise_on_block: Raise `RecipientNotAllowed` instead of returning an empty id.
        """
        self.sender = sender
        self.verified = verified
        self.raise_on_block = raise_on_block

    def allows(self, address: str) -> bool:
        """Whether this environment may mail `address`.

        Args:
            address: The recipient, compared trimmed and lowercased.

        Returns:
            True when the allow-list is empty or names the address; False for a blank one.
        """
        candidate = address.strip().lower()
        if not candidate:
            return False
        allowed = self.verified()
        if not allowed:
            return True
        return candidate in {entry.strip().lower() for entry in allowed}

    def send(self, message: EmailMessage) -> str:
        """Send an allowed message, or drop it without naming the recipient in the log.

        Args:
            message: The rendered message.

        Returns:
            The wrapped sender's message id, or an empty string when the recipient is dropped.

        Raises:
            RecipientNotAllowed: When the recipient is dropped and `raise_on_block` is set.
            EmailSendFailed: When the wrapped sender refuses an allowed message.
        """
        if self.allows(message.to):
            return self.sender.send(message)
        _log.info(
            "Email recipient is not allowed in this environment; send skipped.",
            extra={"event": "email.recipient_blocked", "purpose": message.tags.get("purpose", "unknown")},
        )
        if self.raise_on_block:
            msg = "The recipient is not on this environment's allow-list."
            raise RecipientNotAllowed(msg)
        return ""


def build_email_sender(
    settings: EmailSenderSettings,
    *,
    client: SesV2Client | None = None,
    cap: EmailSendCap | None = None,
    verified_recipients: Callable[[], AbstractSet[str]] | None = None,
    region_name: str | None = None,
    from_name: str | None = None,
) -> EmailSender | None:
    """Compose the product's sender: SES v2, then a send cap, then a recipient gate.

    The gate is outermost, so a dropped recipient never counts against the cap. `None`
    is a supported state for an environment with no `email_from`: local runs and test
    suites send no mail, and the identity router then declares no email route.

    Args:
        settings: Names the from address and the optional SES configuration set.
        client: An SES v2 client; `build_ses_client` builds one on the call when omitted,
            never at import.
        cap: Wraps the sender in a `CappedEmailSender` when given.
        verified_recipients: Wraps the sender in a `RecipientGate` when given.
        region_name: The region for a client built here; `None` lets boto3 resolve it.
        from_name: The name shown beside the from address. `None` uses the settings'
            `product_name` when they have one; an empty string sends the bare address.

    Returns:
        The composed sender, or `None` when `settings.email_from` is empty.
    """
    if not settings.email_from:
        return None
    if client is None:
        client = build_ses_client(region_name)
    sender: EmailSender = SesV2EmailSender.from_settings(settings, client, from_name=from_name)
    if cap is not None:
        sender = CappedEmailSender(sender, cap)
    if verified_recipients is not None:
        sender = RecipientGate(sender, verified_recipients)
    return sender


def deliver(sender: EmailSender | None, message: EmailMessage, *, event: str) -> bool:
    """Send one message, answering whether it went, and never raising.

    For mail that is not the thing the caller is doing, such as a notification sent after
    its row is written. No sender, a dropped or capped send, a provider refusal and any
    other exception all answer `False`. Each is logged with `event`, the `purpose` tag and
    a reason, plus the provider's error code for a refusal; never the recipient address,
    the subject or the exception message, which SES can fill with the address.

    Args:
        sender: The sender to use, or `None` when this environment sends no mail.
        message: The rendered message.
        event: A short name for the send, used only in log lines.

    Returns:
        True when the provider accepted the message.
    """
    purpose = message.tags.get("purpose", "unknown")
    if sender is None:
        _log.debug("Email disabled; send skipped.", extra={"event": event, "purpose": purpose, "reason": "disabled"})
        return False
    try:
        message_id = sender.send(message)
    except EmailCapExceeded:
        _not_delivered(event, purpose, "capped")
        return False
    except RecipientNotAllowed:
        _not_delivered(event, purpose, "recipient_not_allowed")
        return False
    except EmailSendFailed as exc:
        _not_delivered(event, purpose, "send_failed", _error_code(exc))
        return False
    except Exception as exc:
        _not_delivered(event, purpose, "error", _error_code(exc), level=logging.WARNING)
        return False
    if not message_id:
        _not_delivered(event, purpose, "skipped")
        return False
    return True


def _not_delivered(
    event: str,
    purpose: str,
    reason: str,
    error_code: str | None = None,
    *,
    level: int = logging.INFO,
) -> None:
    """Log one undelivered send with no recipient, subject or exception text.

    Args:
        event: The caller's name for the send.
        purpose: The message's `purpose` tag.
        reason: Why it did not go.
        error_code: The provider's error code or the exception type, when there is one.
        level: The log level.
    """
    extra: dict[str, str] = {"event": event, "purpose": purpose, "reason": reason}
    if error_code is not None:
        extra["error_code"] = error_code
    _log.log(level, "An email was not delivered.", extra=extra)


def is_safe_to_resend(exc: BaseException) -> bool:
    """Whether a failed send is worth repeating and cannot deliver the message twice.

    True for throttling and for a connection that was never made. False for a refusal that
    would only be repeated, and for a lost or late answer and a server error, after which SES
    may already have taken the message.

    Args:
        exc: The client's error, or the `EmailSendFailed` wrapping it.

    Returns:
        True when the same message may be sent again.
    """
    return _error_code(exc) in _RESENDABLE_CODES


def _error_code(exc: BaseException) -> str:
    """The provider's error code behind a failure, never its message.

    SES messages can quote the recipient address, so only the botocore `ClientError` code,
    or the exception's type name, is ever surfaced. An `EmailSendFailed` is looked through
    to the exception that caused it.

    Args:
        exc: The failure, or an `EmailSendFailed` wrapping it.

    Returns:
        The error code, or the type name of the innermost exception known.
    """
    cause: BaseException = exc
    if isinstance(exc, EmailSendFailed) and exc.__cause__ is not None:
        cause = exc.__cause__
    response = getattr(cause, "response", None)
    if isinstance(response, dict):
        error = response.get("Error")
        if isinstance(error, dict):
            code = error.get("Code")
            if isinstance(code, str) and code:
                return code
    return type(cause).__name__


def email_brand(settings: IdentitySettings) -> EmailBrand:
    """The `EmailBrand` the identity emails render with, from the settings that already name it.

    A product that sets none of the branding fields still gets the shell, headed by its
    product name in the default accent and theme, with its support address in the footer.
    """
    links: tuple[EmailLink, ...] = ()
    if settings.support_email:
        links = (EmailLink("Contact support", f"mailto:{settings.support_email}"),)
    home = settings.frontend_base_url
    return EmailBrand(
        product_name=settings.product_name,
        logo_url=settings.logo_url or "",
        accent_color=settings.email_accent_color or DEFAULT_ACCENT,
        home_url=home if home.startswith(("http://", "https://")) else "",
        footer_links=links,
        legal_line=settings.email_legal_line,
        dark_accent_color=settings.email_dark_accent_color,
        theme=settings.email_theme or DEFAULT_THEME,
    )


def render_branded(
    brand: EmailBrand,
    *,
    to: str,
    subject: str,
    blocks: Sequence[EmailBlock],
    preheader: str = "",
    footer_note: Paragraph | None = None,
    footer_links: Sequence[EmailLink] = (),
    tags: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    reply_to: Sequence[str] = (),
) -> EmailMessage:
    """Render blocks through `webbpulse.email_layout` into an `EmailMessage` ready for any sender.

    The product-side entry point for every non-identity email, so a product's invites and
    notifications share the identity emails' layout. `headers` pass through to
    `EmailMessage.headers` and `reply_to` to `EmailMessage.reply_to`.
    """
    rendered = render_email(
        brand,
        subject=subject,
        blocks=blocks,
        preheader=preheader,
        footer_note=footer_note,
        footer_links=footer_links,
    )
    return EmailMessage(
        to=to,
        subject=subject,
        text=rendered.text,
        html=rendered.html,
        tags=dict(tags or {}),
        headers=dict(headers or {}),
        reply_to=tuple(reply_to),
    )


def _product(settings: IdentitySettings) -> str:
    """The product name a sentence uses, with a neutral phrase when none is configured."""
    return settings.product_name or "your account"


def _support(settings: IdentitySettings) -> list[EmailBlock]:
    """The closing line naming the support address, or nothing when there is none."""
    if not settings.support_email:
        return []
    address = settings.support_email
    return [Paragraph("Questions? Write to ", EmailLink(address, f"mailto:{address}"), ".", muted=True)]


def render_verification(settings: IdentitySettings, *, to: str, link: str, expiry: str) -> EmailMessage:
    """Render the email verification message."""
    product = _product(settings)
    return render_branded(
        email_brand(settings),
        to=to,
        subject=f"Confirm your email address for {settings.product_name}".strip(),
        preheader=f"Confirm your address to finish creating your {product} account.",
        blocks=[
            Heading("Confirm your email address"),
            Paragraph(f"Someone created a {product} account with this address. Confirm it to activate the account."),
            Button("Confirm your email address", link, show_url=True),
            Paragraph(f"The link works once and expires in {expiry}."),
            Paragraph("If this was not you, you can ignore this message and no account will be activated.", muted=True),
            *_support(settings),
        ],
        tags={"purpose": "verify_email"},
    )


def render_password_reset(settings: IdentitySettings, *, to: str, link: str, expiry: str) -> EmailMessage:
    """Render the password reset message."""
    product = _product(settings)
    return render_branded(
        email_brand(settings),
        to=to,
        subject=f"Reset your {settings.product_name} password".strip(),
        preheader=f"Choose a new password for your {product} account.",
        blocks=[
            Heading("Reset your password"),
            Paragraph(
                f"Someone asked to reset the password on the {product} account for this address. "
                "Choose a new one with the link below."
            ),
            Button("Reset your password", link, show_url=True),
            Paragraph(f"The link works once and expires in {expiry}."),
            Paragraph(
                "If this was not you, you can ignore this message. Your password has not changed, and "
                "nobody can use this link without opening your mailbox.",
                muted=True,
            ),
            *_support(settings),
        ],
        tags={"purpose": "reset_password"},
    )


def render_registration_notice(settings: IdentitySettings, *, to: str, link: str) -> EmailMessage:
    """Render the notice sent to an address somebody tried to register again.

    Carries a reset link rather than a verification link, because the account already exists.
    """
    product = _product(settings)
    return render_branded(
        email_brand(settings),
        to=to,
        subject=f"Someone tried to create a {settings.product_name} account".strip(),
        preheader="Nothing was created and nothing has changed.",
        blocks=[
            Heading("Someone tried to create an account with your address"),
            Paragraph(f"Your address already has a {product} account, so nothing was created and nothing has changed."),
            Paragraph("If it was you, sign in as usual, or reset your password if you have forgotten it."),
            Button("Reset your password", link),
            Paragraph(
                "If it was not you, no action is needed. Nobody can see that this address has an account, "
                "and no account was created.",
                muted=True,
            ),
            *_support(settings),
        ],
        tags={"purpose": "registration_notice"},
    )


def render_password_changed(
    settings: IdentitySettings, *, to: str, link: str, sessions_ended: bool = True
) -> EmailMessage:
    """Render the notice sent after a password is changed or reset.

    A change notification is the one signal a user has that a takeover happened, and the link
    is the reset link, which is the remedy. `sessions_ended` is `False` when the other sessions
    could not be found to end, and the notice then does not say they were.
    """
    product = _product(settings)
    changed = f"The password on your {product} account was just changed"
    return render_branded(
        email_brand(settings),
        to=to,
        subject=f"Your {settings.product_name} password was changed".strip(),
        preheader="Every other signed-in session was ended." if sessions_ended else "If it was not you, act now.",
        blocks=[
            Heading("Your password was changed"),
            Paragraph(f"{changed}, and every other signed-in session was ended." if sessions_ended else f"{changed}."),
            Paragraph("If this was you, there is nothing to do."),
            Paragraph("If it was not you, reset your password immediately and then contact us."),
            Button("Reset your password", link),
            *_support(settings),
        ],
        tags={"purpose": "password_changed"},
    )


def render_email_change(settings: IdentitySettings, *, to: str, link: str, expiry: str) -> EmailMessage:
    """Render the confirmation sent to the address a user asked to move their sign-in to."""
    product = _product(settings)
    return render_branded(
        email_brand(settings),
        to=to,
        subject=f"Confirm your new email address for {settings.product_name}".strip(),
        preheader=f"Confirm this address to start signing in to {product} with it.",
        blocks=[
            Heading("Confirm your new email address"),
            Paragraph(
                f"Someone asked to change the sign-in address on a {product} account to this one. "
                "Confirm it to finish the change."
            ),
            Button("Confirm your new address", link, show_url=True),
            Paragraph(f"The link works once and expires in {expiry}."),
            Paragraph("If this was not you, you can ignore this message and nothing will change.", muted=True),
            *_support(settings),
        ],
        tags={"purpose": "change_email"},
    )


def render_email_changed(settings: IdentitySettings, *, to: str, new_address: str) -> EmailMessage:
    """Render the notice sent to the old address once the sign-in address has moved.

    `new_address` arrives masked, so the old mailbox learns where the account went without
    the full address of whoever took it. There is no reset link: it would mail the new
    address, so the remedy is the support contact.
    """
    product = _product(settings)
    return render_branded(
        email_brand(settings),
        to=to,
        subject=f"Your {settings.product_name} sign-in address was changed".strip(),
        preheader="Every other signed-in session was ended.",
        blocks=[
            Heading("Your sign-in address was changed"),
            Paragraph(
                f"The sign-in address on your {product} account was just changed to {new_address}, "
                "and every other signed-in session was ended. This address no longer signs in."
            ),
            Paragraph("If this was you, there is nothing to do."),
            Paragraph("If it was not you, contact us right away so we can secure the account."),
            *_support(settings),
        ],
        tags={"purpose": "email_changed"},
    )
