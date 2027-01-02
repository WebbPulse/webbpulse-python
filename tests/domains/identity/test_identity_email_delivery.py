"""Tests for reply-to, the recipient gate, the sender builder and the never-raise `deliver`."""

from __future__ import annotations

import logging
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from email.header import decode_header, make_header
from email.utils import parseaddr
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError

from webbpulse.email_cap import EmailCapLimits, EmailCapPolicy, EmailSendCap
from webbpulse.email_layout import EmailBrand, Paragraph
from webbpulse.identity import (
    CappedEmailSender,
    EmailCapExceeded,
    EmailMessage,
    EmailSender,
    EmailSendFailed,
    RecipientGate,
    RecipientNotAllowed,
    RecordingEmailSender,
    SesV2EmailSender,
    build_email_sender,
    deliver,
    render_branded,
)

ADDRESS = "Private.Person@example.com"
ALLOWED = "allowed@example.com"


class CapturingSesClient:
    """Records each request and answers with a fixed id. For asserting the request shape."""

    def __init__(self) -> None:
        """Start with no recorded requests."""
        self.requests: list[dict[str, Any]] = []

    def send_email(self, **kwargs: Any) -> Any:
        """Record the request and return a fixed message id."""
        self.requests.append(kwargs)
        return {"MessageId": "msg-1"}


class RefusingSesClient:
    """Raises the `ClientError` SES raises for a sandbox refusal, address in the message."""

    def __init__(self, code: str = "MessageRejected") -> None:
        """Refuse with `code`."""
        self.code = code

    def send_email(self, **kwargs: Any) -> Any:
        """Raise the refusal, quoting the recipient the way SES does."""
        recipient = kwargs["Destination"]["ToAddresses"][0]
        raise ClientError(
            {"Error": {"Code": self.code, "Message": f"Email address is not verified: {recipient}"}},
            "SendEmail",
        )


class ExplodingSender(EmailSender):
    """A sender whose `send` raises an unexpected error that quotes the recipient."""

    def send(self, message: EmailMessage) -> str:
        """Raise a non-`EmailSendFailed` error."""
        msg = f"connection reset while sending to {message.to}"
        raise RuntimeError(msg)


@dataclass(frozen=True)
class Settings:
    """The two settings `build_email_sender` reads."""

    email_from: str
    ses_configuration_set: str | None = None


@dataclass(frozen=True)
class NamedSettings(Settings):
    """Sender settings that also name the product, as `IdentitySettings` does."""

    product_name: str = ""


def message(to: str = ADDRESS, reply_to: tuple[str, ...] = (), purpose: str = "price_alert") -> EmailMessage:
    """A minimal message tagged with `purpose`."""
    return EmailMessage(
        to=to,
        subject="Your part dropped in price",
        text="hi",
        html="<p>hi</p>",
        tags={"purpose": purpose},
        reply_to=reply_to,
    )


def allow(*addresses: str) -> Any:
    """An allow-list callable over `addresses`."""
    allowed: AbstractSet[str] = frozenset(addresses)
    return lambda: allowed


def assert_no_address_logged(caplog: pytest.LogCaptureFixture) -> None:
    """Fail when any captured record, message or extra field, mentions the recipient."""
    for record in caplog.records:
        flattened = " ".join(f"{key}={value}" for key, value in vars(record).items()).lower()
        assert ADDRESS.lower() not in flattened
        assert "private.person" not in flattened


def test_reply_to_defaults_to_empty_and_is_omitted_from_the_request() -> None:
    """A plain message sends exactly as before: no `ReplyToAddresses` key."""
    client = CapturingSesClient()

    SesV2EmailSender(client, from_address="noreply@example.com").send(message())

    assert message().reply_to == ()
    assert "ReplyToAddresses" not in client.requests[0]


def test_reply_to_is_passed_to_ses() -> None:
    """Every reply address reaches SES as `ReplyToAddresses`, in order."""
    client = CapturingSesClient()

    SesV2EmailSender(client, from_address="noreply@example.com").send(
        message(reply_to=("support@example.com", "owner@example.com"))
    )

    assert client.requests[0]["ReplyToAddresses"] == ["support@example.com", "owner@example.com"]


@pytest.mark.parametrize("bad", ["", "  ", "a@example.com\r\nBcc: x@example.com", "a@example.com\n"])
def test_a_blank_or_injecting_reply_address_is_refused(bad: str) -> None:
    """A reply address that is blank or carries CR or LF raises at construction."""
    with pytest.raises(ValueError, match="reply-to"):
        message(reply_to=(bad,))


def test_a_bare_string_reply_to_is_refused() -> None:
    """A string is not silently split into one address per character."""
    with pytest.raises(TypeError, match="tuple"):
        EmailMessage(to=ADDRESS, subject="s", text="t", html="h", reply_to="support@example.com")  # type: ignore[arg-type]


def test_render_branded_passes_reply_to_through() -> None:
    """The product-side renderer sets `reply_to` on the message it returns."""
    rendered = render_branded(
        EmailBrand(product_name="Example"),
        to=ADDRESS,
        subject="Hi",
        blocks=[Paragraph("Hi")],
        reply_to=["support@example.com"],
    )

    assert rendered.reply_to == ("support@example.com",)


def test_ses_failure_message_carries_the_code_not_the_address() -> None:
    """`EmailSendFailed`'s own text names the SES code and never quotes the recipient."""
    sender = SesV2EmailSender(RefusingSesClient(), from_address="noreply@example.com")

    with pytest.raises(EmailSendFailed) as caught:
        sender.send(message())

    assert "MessageRejected" in str(caught.value)
    assert ADDRESS.lower() not in str(caught.value).lower()


def test_the_gate_passes_an_allow_listed_recipient_case_insensitively() -> None:
    """An address on the list goes through, whatever its case or padding."""
    recorder = RecordingEmailSender()
    gate = RecipientGate(recorder, allow(" ALLOWED@example.com "))

    assert gate.send(message(to="Allowed@Example.com")) == "recorded-1"
    assert len(recorder.sent) == 1


def test_the_gate_drops_a_recipient_off_the_list_without_logging_it(caplog: pytest.LogCaptureFixture) -> None:
    """A dropped send returns an empty id, never reaches the sender, and logs no address."""
    recorder = RecordingEmailSender()
    gate = RecipientGate(recorder, allow(ALLOWED))

    with caplog.at_level(logging.INFO, logger="webbpulse.identity.email"):
        assert gate.send(message()) == ""

    assert recorder.sent == []
    assert any(getattr(r, "event", None) == "email.recipient_blocked" for r in caplog.records)
    assert_no_address_logged(caplog)


def test_an_empty_allow_list_is_unrestricted() -> None:
    """Leaving the sandbox empties the list, and then every address passes."""
    recorder = RecordingEmailSender()

    RecipientGate(recorder, allow()).send(message())

    assert len(recorder.sent) == 1


def test_the_allow_list_is_read_on_every_send() -> None:
    """A changed list takes effect on the next send, without rebuilding the gate."""
    allowed: set[str] = set()
    recorder = RecordingEmailSender()
    gate = RecipientGate(recorder, lambda: allowed)
    allowed.add(ALLOWED)

    assert gate.send(message()) == ""
    assert gate.send(message(to=ALLOWED)) == "recorded-1"


def test_a_blank_recipient_is_never_allowed() -> None:
    """A blank address is dropped even with no allow-list."""
    assert not RecipientGate(RecordingEmailSender(), allow()).allows("  ")


def test_the_gate_raises_when_asked() -> None:
    """With `raise_on_block` a dropped send raises a subclass of `EmailSendFailed`."""
    gate = RecipientGate(RecordingEmailSender(), allow(ALLOWED), raise_on_block=True)

    with pytest.raises(RecipientNotAllowed):
        gate.send(message())


def test_the_gate_does_not_mask_a_real_access_denied() -> None:
    """An allow-listed recipient refused by SES still raises with the SES code."""
    ses = SesV2EmailSender(RefusingSesClient("AccessDenied"), from_address="noreply@example.com")
    gate = RecipientGate(ses, allow(ALLOWED))

    with pytest.raises(EmailSendFailed, match="AccessDenied"):
        gate.send(message(to=ALLOWED))


def test_deliver_answers_true_for_a_sent_message() -> None:
    """A message the provider accepts answers True."""
    recorder = RecordingEmailSender()

    assert deliver(recorder, message(), event="price_alert") is True
    assert len(recorder.sent) == 1


def test_deliver_with_no_sender_answers_false() -> None:
    """An environment that sends no mail answers False rather than raising."""
    assert deliver(None, message(), event="price_alert") is False


def test_deliver_logs_the_ses_code_and_never_the_address(caplog: pytest.LogCaptureFixture) -> None:
    """A refusal logs the event, purpose and SES error code, and nothing naming the recipient."""
    sender = SesV2EmailSender(RefusingSesClient(), from_address="noreply@example.com")

    with caplog.at_level(logging.DEBUG):
        assert deliver(sender, message(), event="price_alert") is False

    records = [r for r in caplog.records if getattr(r, "reason", None) == "send_failed"]
    assert len(records) == 1
    record = records[0]
    assert getattr(record, "event", None) == "price_alert"
    assert getattr(record, "purpose", None) == "price_alert"
    assert getattr(record, "error_code", None) == "MessageRejected"
    assert record.exc_info is None
    assert_no_address_logged(caplog)


def test_deliver_never_raises_on_an_unexpected_error(caplog: pytest.LogCaptureFixture) -> None:
    """Any exception answers False, logged by type name rather than by its message."""
    with caplog.at_level(logging.DEBUG):
        assert deliver(ExplodingSender(), message(), event="price_alert") is False

    record = next(r for r in caplog.records if getattr(r, "reason", None) == "error")
    assert record.levelno == logging.WARNING
    assert getattr(record, "error_code", None) == "RuntimeError"
    assert_no_address_logged(caplog)


def test_deliver_reports_a_gated_recipient(caplog: pytest.LogCaptureFixture) -> None:
    """A dropped recipient answers False with a reason, both returned and raised."""
    with caplog.at_level(logging.INFO):
        assert deliver(RecipientGate(RecordingEmailSender(), allow(ALLOWED)), message(), event="e") is False
        assert (
            deliver(RecipientGate(RecordingEmailSender(), allow(ALLOWED), raise_on_block=True), message(), event="e")
            is False
        )

    reasons = [getattr(r, "reason", None) for r in caplog.records if getattr(r, "event", None) == "e"]
    assert reasons == ["skipped", "recipient_not_allowed"]
    assert_no_address_logged(caplog)


def test_deliver_reports_a_capped_send(rate_limit_table: Any, caplog: pytest.LogCaptureFixture) -> None:
    """A send over the cap answers False, whether the cap returns or raises."""
    assert rate_limit_table is not None
    policy = EmailCapPolicy(standard=EmailCapLimits(per_recipient=1))
    cap = EmailSendCap(policy, prefix="", region_name="us-west-2", metrics_enabled=False)
    quiet = CappedEmailSender(RecordingEmailSender(), cap)
    loud = CappedEmailSender(RecordingEmailSender(), cap, raise_on_cap=True)

    with caplog.at_level(logging.INFO):
        assert deliver(quiet, message(), event="e") is True
        assert deliver(quiet, message(), event="e") is False
        assert deliver(loud, message(), event="e") is False

    reasons = [getattr(r, "reason", None) for r in caplog.records if getattr(r, "event", None) == "e"]
    assert reasons == ["skipped", "capped"]
    assert issubclass(EmailCapExceeded, EmailSendFailed)
    assert_no_address_logged(caplog)


def test_build_email_sender_answers_none_without_a_from_address() -> None:
    """No `email_from` means this environment sends no mail."""
    assert build_email_sender(Settings(email_from=""), client=CapturingSesClient()) is None


def test_build_email_sender_with_only_a_client_is_plain_ses() -> None:
    """No cap and no allow-list gives the SES sender, with the configured set."""
    client = CapturingSesClient()

    sender = build_email_sender(Settings("noreply@example.com", "transactional"), client=client)

    assert isinstance(sender, SesV2EmailSender)
    sender.send(message())
    assert client.requests[0]["FromEmailAddress"] == "noreply@example.com"
    assert client.requests[0]["ConfigurationSetName"] == "transactional"


def test_build_email_sender_puts_the_gate_outside_the_cap(rate_limit_table: Any) -> None:
    """The gate wraps the cap, so a dropped recipient is never counted against it."""
    assert rate_limit_table is not None
    client = CapturingSesClient()
    cap = EmailSendCap(
        EmailCapPolicy(standard=EmailCapLimits(daily=1)), prefix="", region_name="us-west-2", metrics_enabled=False
    )

    sender = build_email_sender(
        Settings("noreply@example.com"), client=client, cap=cap, verified_recipients=allow(ALLOWED)
    )

    assert isinstance(sender, RecipientGate)
    assert isinstance(sender.sender, CappedEmailSender)
    assert sender.send(message()) == ""
    assert sender.send(message(to=ALLOWED)) == "msg-1"
    assert len(client.requests) == 1


def test_build_email_sender_builds_a_client_when_none_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no client, one SES v2 client is built on the call, in the region asked for."""
    built: list[tuple[str, str | None]] = []
    client = CapturingSesClient()

    def fake_client(service: str, region_name: str | None = None, config: object = None) -> CapturingSesClient:
        """Record the client request and hand back the capturing client."""
        built.append((service, region_name))
        return client

    monkeypatch.setattr(boto3, "client", fake_client)

    sender = build_email_sender(Settings("noreply@example.com"), region_name="us-west-2")

    assert built == [("sesv2", "us-west-2")]
    assert sender is not None
    sender.send(message())
    assert len(client.requests) == 1


EPHEMERAL = "e2e-run-123@e2e.invalid"


@pytest.mark.parametrize(
    "purpose", ["verify_email", "reset_password", "change_email", "email_changed", "password_changed", "invite"]
)
def test_ses_is_never_called_for_an_ephemeral_recipient(purpose: str, caplog: pytest.LogCaptureFixture) -> None:
    """Every kind of mail to an e2e address is skipped, logged once and without the address."""
    client = CapturingSesClient()

    with caplog.at_level(logging.INFO, logger="webbpulse.identity.email"):
        sent = SesV2EmailSender(client, from_address="noreply@example.com").send(
            message(to=f" {EPHEMERAL.upper()} ", purpose=purpose)
        )

    assert sent == ""
    assert client.requests == []
    assert [(getattr(r, "event", ""), getattr(r, "purpose", "")) for r in caplog.records] == [
        ("email.ephemeral_skipped", purpose)
    ]
    assert all("e2e.invalid" not in repr(vars(record)).lower() for record in caplog.records)


@pytest.mark.parametrize("address", ["owner@example.com", "e2e-run@example.com", "e2e-run@e2e.invalid.example.com"])
def test_an_address_that_only_resembles_an_ephemeral_one_is_sent(address: str) -> None:
    """Only the exact reserved shape is skipped, so no deliverable address loses its mail."""
    client = CapturingSesClient()

    assert SesV2EmailSender(client, from_address="noreply@example.com").send(message(to=address)) == "msg-1"
    assert client.requests[0]["Destination"] == {"ToAddresses": [address]}


def test_deliver_answers_false_for_an_ephemeral_recipient() -> None:
    """A skipped send is not reported to the caller as delivered."""
    sender = SesV2EmailSender(CapturingSesClient(), from_address="noreply@example.com")

    assert deliver(sender, message(to=EPHEMERAL), event="invite") is False


def test_a_capped_sender_reports_a_skipped_send_as_not_sent(rate_limit_table: Any) -> None:
    """`send_checked` allows the send under the cap but does not claim it went out."""
    assert rate_limit_table is not None
    client = CapturingSesClient()
    policy = EmailCapPolicy(standard=EmailCapLimits(per_recipient=1))
    cap = EmailSendCap(policy, prefix="", region_name="us-west-2", metrics_enabled=False)
    sender = CappedEmailSender(SesV2EmailSender(client, from_address="noreply@example.com"), cap)

    result = sender.send_checked(message(to=EPHEMERAL))

    assert result.decision.allowed is True
    assert (result.sent, result.message_id) == (False, "")
    assert client.requests == []


@pytest.mark.parametrize(
    ("name", "address", "expected"),
    [
        ("Example", "no-reply@example.com", "Example <no-reply@example.com>"),
        ("  Example  ", "no-reply@example.com", "Example <no-reply@example.com>"),
        ("Example, Inc.", "no-reply@example.com", '"Example, Inc." <no-reply@example.com>'),
        ('The "Best" App', "no-reply@example.com", '"The \\"Best\\" App" <no-reply@example.com>'),
        ("", "no-reply@example.com", "no-reply@example.com"),
        ("   ", "no-reply@example.com", "no-reply@example.com"),
        ("Example", "Alerts <alerts@example.com>", "Alerts <alerts@example.com>"),
        ("Example", "<no-reply@example.com>", "Example <no-reply@example.com>"),
    ],
)
def test_the_from_name_is_shown_beside_the_address(name: str, address: str, expected: str) -> None:
    """A name is quoted as needed, left off when blank, and never wrapped round another."""
    client = CapturingSesClient()

    SesV2EmailSender(client, from_address=address, from_name=name).send(message())

    assert client.requests[0]["FromEmailAddress"] == expected


def test_a_non_ascii_from_name_is_sent_as_an_encoded_word() -> None:
    """SES takes only ASCII in a from header, so the name is encoded and reads back whole."""
    client = CapturingSesClient()

    SesV2EmailSender(client, from_address="no-reply@example.com", from_name="Café Ünïted").send(message())

    header = client.requests[0]["FromEmailAddress"]
    assert header.isascii()
    encoded, address = parseaddr(header)
    assert str(make_header(decode_header(encoded))) == "Café Ünïted"
    assert address == "no-reply@example.com"


@pytest.mark.parametrize("bad", ["Example\r\nBcc: x@example.com", "Example\n", "Exam\x00ple", "Exam\u2028ple"])
def test_a_from_name_with_a_line_break_is_refused(bad: str) -> None:
    """A name that could start another header raises, even when the address has its own name."""
    with pytest.raises(ValueError, match="from name"):
        SesV2EmailSender(CapturingSesClient(), from_address="no-reply@example.com", from_name=bad)
    with pytest.raises(ValueError, match="from name"):
        SesV2EmailSender(CapturingSesClient(), from_address="Alerts <alerts@example.com>", from_name=bad)


@pytest.mark.parametrize(
    ("from_name", "expected"),
    [
        (None, "Example <no-reply@example.com>"),
        ("Example Alerts", "Example Alerts <no-reply@example.com>"),
        ("", "no-reply@example.com"),
    ],
)
def test_build_email_sender_names_the_product_unless_told_otherwise(from_name: str | None, expected: str) -> None:
    """Settings with a `product_name` name the sender, and `from_name` overrides or clears it."""
    client = CapturingSesClient()
    settings = NamedSettings("no-reply@example.com", product_name="Example")

    sender = build_email_sender(settings, client=client, from_name=from_name)

    assert sender is not None
    sender.send(message())
    assert client.requests[0]["FromEmailAddress"] == expected
