"""Tests for the M3 identity flows: email verification, password reset, and the SES sender.

Covers the link state machine, enumeration-resistant request routes, template escaping, and
the SES v2 sender against both hand fakes and moto.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

import pytest

import webbpulse.identity.passwords as passwords
import webbpulse.security as security
from webbpulse.email_layout import DEFAULT_ACCENT, EmailPalette, EmailTheme
from webbpulse.http import register_error_handlers
from webbpulse.identity import (
    CONFIRMATION_FAILED_MESSAGE,
    EMAIL_SEND_FAILED_METRIC,
    EMAIL_UNAVAILABLE_MESSAGE,
    RESET_CONFIRM_PATH,
    RESET_EMAIL_LIMIT,
    RESET_IP_LIMIT,
    RESET_LINK_PATH,
    RESET_REQUEST_PATH,
    RESET_REQUESTED_MESSAGE,
    VERIFY_CONFIRM_PATH,
    VERIFY_EMAIL_LIMIT,
    VERIFY_IP_LIMIT,
    VERIFY_LINK_PATH,
    VERIFY_REQUEST_PATH,
    AuthenticationRefused,
    BaseIdentityHooks,
    ConfirmationFailed,
    EmailMessage,
    EmailSender,
    EmailSendFailed,
    IdentitySettings,
    IdentityStores,
    IdentityTokenRecord,
    InMemoryCredentialStore,
    InMemoryIdentityTokenStore,
    InMemoryLoginAttemptStore,
    InMemoryRefreshTokenStore,
    LinkService,
    PasswordRejected,
    RecordingEmailSender,
    SessionService,
    SesV2EmailSender,
    TokenService,
    build_identity_router,
    describe_expiry,
    hash_token,
    identity_prefix,
    new_token,
    normalise_password,
    render_password_changed,
    render_password_reset,
    render_registration_notice,
    render_verification,
)
from webbpulse.identity.flows import (
    E2E_USER_ATTRIBUTE,
    PASSWORD_CREDENTIAL_TYPE,
    IdentityFlows,
    LoginRejected,
)
from webbpulse.identity.storage import CredentialRecord

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Iterator, Mapping

cryptography = pytest.importorskip("cryptography")
fastapi = pytest.importorskip("fastapi")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
ISSUER = "https://api.staging.example.com/api/auth"
AUDIENCE = "webbpulse-staging"
FRONTEND = "https://staging.example.com"

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "an entirely different passphrase"
EMAIL = "person@example.com"
OTHER_EMAIL = "nobody@example.com"
USER_ID = "user-0001"


class FakeKms:
    """A KMS client signing for real with a local private key. M2's fake, unchanged."""

    def __init__(self, keys: dict[str, rsa.RSAPrivateKey]) -> None:
        """Hold the key id to private key mapping the fake signs with."""
        self._keys = keys

    def get_public_key(self, *, KeyId: str) -> dict[str, Any]:
        """Return the DER public key and signing metadata for a key id."""
        der = (
            self._keys[KeyId]
            .public_key()
            .public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        return {
            "KeyId": KeyId,
            "PublicKey": der,
            "KeySpec": "RSA_2048",
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": ["RSASSA_PKCS1_V1_5_SHA_256"],
        }

    def sign(self, *, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
        """Sign a prehashed message with the local private key for a key id."""
        signature = self._keys[KeyId].sign(Message, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        return {"KeyId": KeyId, "Signature": signature, "SigningAlgorithm": SigningAlgorithm}


@pytest.fixture(autouse=True)
def cheap_bcrypt(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin bcrypt to its minimum cost for the whole module, so hashing does not dominate."""
    real_hash = security.hash_password
    real_needs = security.needs_rehash

    def cheap(password: str, *, rounds: int = 4) -> str:
        """Hash a password at the pinned minimum cost."""
        return real_hash(password, rounds=rounds)

    def needs(hashed: str, *, rounds: int = 4) -> bool:
        """Report whether a hash needs rehashing at the pinned minimum cost."""
        return real_needs(hashed, rounds=rounds)

    monkeypatch.setattr(security, "hash_password", cheap)
    monkeypatch.setattr(security, "needs_rehash", needs)

    monkeypatch.setattr(passwords, "_DUMMY_HASH", None)
    yield


@pytest.fixture(scope="module")
def module_key() -> rsa.RSAPrivateKey:
    """One 2048-bit key for the module. Generation is slow enough to be worth sharing."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def kms(module_key: rsa.RSAPrivateKey) -> FakeKms:
    """A fake KMS client holding the module key under KEY_A."""
    return FakeKms({KEY_A: module_key})


def make_settings(**overrides: Any) -> IdentitySettings:
    """Identity settings for this suite, with email verification off unless overridden."""
    base: dict[str, Any] = {
        "environment": "test",
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "signing_key_arns": [KEY_A],
        "email_verification_required": False,
        "email_request_min_seconds": 0.0,
        "frontend_base_url": FRONTEND,
        "email_from": "no-reply@example.com",
        "product_name": "Example",
        "support_email": "support@example.com",
    }
    base.update(overrides)
    return IdentitySettings(**base)


class FakeHooks(BaseIdentityHooks):
    """A product's policy, in memory. M2's fake plus `mark_email_verified`."""

    def __init__(self, *, refuse: str = "", verify_raises: bool = False) -> None:
        """Start with no users and empty call and verification logs."""
        self.users: dict[str, dict[str, Any]] = {}
        self.by_email: dict[str, str] = {}
        self.refuse = refuse
        self.verify_raises = verify_raises
        self.calls: list[str] = []
        self.verified: list[str] = []
        self._next = 1

    def add(self, email: str, *, user_id: str = "", **attributes: Any) -> dict[str, Any]:
        """Register a user in the fake store and return it."""
        identifier = user_id or f"user-{self._next:04d}"
        self._next += 1
        user = {"id": identifier, "email": email, **attributes}
        self.users[identifier] = user
        self.by_email[email.lower()] = identifier
        return user

    def load_user_by_id(self, user_id: str) -> Mapping[str, Any] | None:
        """Return the user with this id, or None."""
        self.calls.append("load_user_by_id")
        return self.users.get(user_id)

    def load_user_by_email(self, email: str) -> Mapping[str, Any] | None:
        """Return the user with this address, case insensitively, or None."""
        self.calls.append("load_user_by_email")
        identifier = self.by_email.get(email.lower())
        return self.users.get(identifier) if identifier else None

    def may_authenticate(self, user: Mapping[str, Any]) -> None:
        """Refuse the login when the fake is configured to refuse."""
        self.calls.append("may_authenticate")
        if self.refuse:
            raise AuthenticationRefused(self.refuse, error_code="ACCOUNT_DISABLED")

    def claims_for(self, user: Mapping[str, Any]) -> Mapping[str, Any]:
        """Return no extra claims."""
        self.calls.append("claims_for")
        return {}

    def create_user(self, *, email: str, attributes: Mapping[str, Any]) -> Mapping[str, Any]:
        """Create and record a user from an address and attributes."""
        self.calls.append("create_user")
        return self.add(email, **dict(attributes))

    def on_user_created(self, user: Mapping[str, Any], via: str) -> None:
        """Record that the creation hook ran."""
        self.calls.append("on_user_created")

    def mark_email_verified(self, user_id: str) -> None:
        """Record the verified id, or raise when the fake is set to fail."""
        self.calls.append("mark_email_verified")
        if self.verify_raises:
            msg = "the product's users table refused the write"
            raise RuntimeError(msg)
        self.verified.append(user_id)
        user = self.users.get(user_id)
        if user is not None:
            user["email_verified"] = True


@pytest.fixture
def hooks() -> FakeHooks:
    """A fresh `FakeHooks` per test."""
    return FakeHooks()


@pytest.fixture
def stores() -> IdentityStores:
    """In-memory credential, refresh token and identity token stores."""
    return IdentityStores(
        credentials=InMemoryCredentialStore(),
        refresh_tokens=InMemoryRefreshTokenStore(),
        identity_tokens=InMemoryIdentityTokenStore(),
    )


@pytest.fixture
def attempts() -> InMemoryLoginAttemptStore:
    """An in-memory login attempt store."""
    return InMemoryLoginAttemptStore()


@pytest.fixture
def sender() -> RecordingEmailSender:
    """A recording email sender that keeps every message instead of sending it."""
    return RecordingEmailSender()


@pytest.fixture
def settings() -> IdentitySettings:
    """The default identity settings for this suite."""
    return make_settings()


@pytest.fixture
def links(settings: IdentitySettings, stores: IdentityStores) -> LinkService:
    """A `LinkService` over the suite's settings and identity token store."""
    return LinkService(settings, stores.require_identity_tokens())


@pytest.fixture
def flows(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    sender: RecordingEmailSender,
) -> IdentityFlows:
    """Identity flows wired to the fakes, with the recording email sender attached."""
    settings = make_settings()
    return IdentityFlows(
        settings,
        hooks,
        stores,
        TokenService(settings, kms),
        attempts=attempts,
        email_sender=sender,
    )


def seed_account(
    hooks: FakeHooks,
    stores: IdentityStores,
    *,
    email: str = EMAIL,
    password: str = PASSWORD,
    user_id: str = USER_ID,
    **attributes: Any,
) -> dict[str, Any]:
    """An existing account with a stored bcrypt password, as a login would have left it."""
    user = hooks.add(email, user_id=user_id, **attributes)
    stores.require_credentials().put(
        CredentialRecord(
            user_id=user_id,
            credential_type=PASSWORD_CREDENTIAL_TYPE,
            secret=security.hash_password(normalise_password(password)),
        )
    )
    return user


def token_from(sender: RecordingEmailSender, address: str = EMAIL) -> str:
    """The token out of the most recent link mailed to an address, read from the message body."""
    message = sender.last_for(address)
    assert message is not None, f"no message was sent to {address}"

    for line in message.text.splitlines():
        if line.startswith("http"):
            query = parse_qs(urlsplit(line).query)
            return query["token"][0]
    msg = "the message body carried no link"
    raise AssertionError(msg)


def test_every_message_carries_both_a_text_and_an_html_part(settings: IdentitySettings) -> None:
    """Every rendered message has a non-empty text part, an HTML part, a subject and a purpose tag."""
    messages = [
        render_verification(settings, to=EMAIL, link="https://x/y?token=t", expiry="24 hours"),
        render_password_reset(settings, to=EMAIL, link="https://x/y?token=t", expiry="1 hour"),
        render_registration_notice(settings, to=EMAIL, link="https://x/y"),
        render_password_changed(settings, to=EMAIL, link="https://x/y"),
    ]
    for message in messages:
        assert message.text.strip()
        assert message.html.strip().startswith("<!doctype html>")
        assert message.to == EMAIL
        assert message.subject
        assert message.tags["purpose"]


def test_markup_in_a_setting_is_escaped_in_the_html_part_and_raw_in_the_text() -> None:
    """A product name containing markup is escaped in the HTML part and left raw in the text part."""
    hostile = 'Example<script>alert("x")</script>'
    settings = make_settings(product_name=hostile)
    message = render_verification(settings, to=EMAIL, link="https://x/y", expiry="24 hours")

    assert "<script>" not in message.html
    assert "&lt;script&gt;" in message.html
    assert "<script>" in message.text


def test_a_link_with_query_characters_survives_both_parts(settings: IdentitySettings) -> None:
    """A link with a query string survives raw in the text part and ampersand-escaped in the HTML."""
    link = "https://staging.example.com/verify-email?token=abc&next=%2Fdash"
    message = render_verification(settings, to=EMAIL, link=link, expiry="24 hours")

    assert link in message.text
    assert "token=abc&amp;next=%2Fdash" in message.html
    assert "token=abc&next" not in message.html


def test_the_logo_is_included_only_when_it_is_configured() -> None:
    """The HTML part carries an `img` tag only when `logo_url` is set."""
    with_logo = make_settings(logo_url="https://cdn.example.com/logo.png")
    without = make_settings()

    assert "<img" in render_verification(with_logo, to=EMAIL, link="https://x", expiry="1 hour").html
    assert "<img" not in render_verification(without, to=EMAIL, link="https://x", expiry="1 hour").html


def test_no_message_uses_an_em_dash_or_the_word_developer(settings: IdentitySettings) -> None:
    """No subject, text or HTML part contains an em dash or the word developer."""
    messages = [
        render_verification(settings, to=EMAIL, link="https://x", expiry="24 hours"),
        render_password_reset(settings, to=EMAIL, link="https://x", expiry="1 hour"),
        render_registration_notice(settings, to=EMAIL, link="https://x"),
        render_password_changed(settings, to=EMAIL, link="https://x"),
    ]
    for message in messages:
        for part in (message.subject, message.text, message.html):
            assert "—" not in part
            assert "developer" not in part.lower()


def test_the_identity_emails_use_the_branded_shell_with_the_configured_accent() -> None:
    """The shell carries the configured accent on the button, and the default accent when none is set."""
    branded = make_settings(email_accent_color="#B8451A", logo_url="https://cdn.example.com/logo.png")
    plain = make_settings()

    assert branded.email_accent_color == "#b8451a"
    assert 'bgcolor="#b8451a"' in render_verification(branded, to=EMAIL, link="https://x", expiry="1 hour").html
    assert f'bgcolor="{DEFAULT_ACCENT}"' in render_verification(plain, to=EMAIL, link="https://x", expiry="1 hour").html


def test_the_identity_emails_use_the_configured_theme_and_dark_accent() -> None:
    """A product's theme and dark accent reach the identity emails, so they match its own messages."""
    light = EmailPalette(
        page="#f7f7f8",
        card="#ffffff",
        line="#e5e5ea",
        text="#1b1c20",
        muted="#62646f",
        quote="#efeff2",
        quote_text="#1b1c20",
    )
    theme = EmailTheme(light=light, font_stack="Inter, sans-serif", card_radius=8)
    settings = make_settings(email_accent_color="#b8451a", email_dark_accent_color="#F2703A", email_theme=theme)

    html = render_verification(settings, to=EMAIL, link="https://x", expiry="1 hour").html

    assert settings.email_dark_accent_color == "#f2703a"
    assert "font-family:Inter, sans-serif;" in html
    assert "border:1px solid #e5e5ea;border-radius:8px;" in html
    assert ".wp-button{background-color:#f2703a !important;}" in html


def test_an_accent_that_is_not_a_colour_is_refused_at_startup() -> None:
    """`email_accent_color` must be a hex colour, so a typo fails settings validation rather than a send."""
    with pytest.raises(ValueError, match="email_accent_color"):
        make_settings(email_accent_color="orange")


def test_each_message_carries_a_distinct_purpose_tag(settings: IdentitySettings) -> None:
    """The four templates carry four distinct purpose tags."""
    purposes = {
        render_verification(settings, to=EMAIL, link="https://x", expiry="1 hour").tags["purpose"],
        render_password_reset(settings, to=EMAIL, link="https://x", expiry="1 hour").tags["purpose"],
        render_registration_notice(settings, to=EMAIL, link="https://x").tags["purpose"],
        render_password_changed(settings, to=EMAIL, link="https://x").tags["purpose"],
    }
    assert len(purposes) == 4


class RaisingSesClient:
    """A client that refuses every send, the way botocore does for an unverified identity."""

    def send_email(self, **kwargs: Any) -> Any:
        """Raise a plain `RuntimeError` for every send."""
        msg = "MessageRejected: Email address is not verified."
        raise RuntimeError(msg)


class CapturingSesClient:
    """Records the request instead of sending it. For asserting the request shape."""

    def __init__(self) -> None:
        """Start with no recorded requests."""
        self.requests: list[dict[str, Any]] = []

    def send_email(self, **kwargs: Any) -> Any:
        """Record the request and return a fixed message id."""
        self.requests.append(kwargs)
        return {"MessageId": "0100000000000000-aaaa-bbbb-cccc-000000"}


def test_the_ses_sender_builds_a_simple_content_with_both_parts() -> None:
    """The SES request carries the from address, destination, subject and both body parts as UTF-8."""
    client = CapturingSesClient()
    sender = SesV2EmailSender(client, from_address="no-reply@example.com")
    message = EmailMessage(to=EMAIL, subject="Subject", text="text body", html="<p>html body</p>")

    message_id = sender.send(message)

    assert message_id == "0100000000000000-aaaa-bbbb-cccc-000000"
    request = client.requests[0]
    assert request["FromEmailAddress"] == "no-reply@example.com"
    assert request["Destination"] == {"ToAddresses": [EMAIL]}
    simple = request["Content"]["Simple"]
    assert simple["Subject"]["Data"] == "Subject"
    assert simple["Body"]["Text"]["Data"] == "text body"
    assert simple["Body"]["Html"]["Data"] == "<p>html body</p>"
    assert simple["Subject"]["Charset"] == "UTF-8"


def test_the_configuration_set_key_is_omitted_when_it_is_unset() -> None:
    """`ConfigurationSetName` is absent, not empty, when unset or set to an empty string."""
    client = CapturingSesClient()
    SesV2EmailSender(client, from_address="a@b.c").send(EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>"))
    assert "ConfigurationSetName" not in client.requests[0]

    client2 = CapturingSesClient()
    SesV2EmailSender(client2, from_address="a@b.c", configuration_set="").send(
        EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>")
    )
    assert "ConfigurationSetName" not in client2.requests[0]


def test_the_configuration_set_is_sent_when_it_is_configured() -> None:
    """`ConfigurationSetName` is sent when the sender is built with a configuration set."""
    client = CapturingSesClient()
    SesV2EmailSender(client, from_address="a@b.c", configuration_set="identity-events").send(
        EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>")
    )
    assert client.requests[0]["ConfigurationSetName"] == "identity-events"


def test_tags_become_email_tags_and_are_omitted_when_there_are_none() -> None:
    """Message tags become `EmailTags`, and the key is omitted when there are none."""
    client = CapturingSesClient()
    sender = SesV2EmailSender(client, from_address="a@b.c")

    sender.send(EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>"))
    assert "EmailTags" not in client.requests[0]

    sender.send(EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>", tags={"purpose": "verify_email"}))
    assert client.requests[1]["EmailTags"] == [{"Name": "purpose", "Value": "verify_email"}]


def test_from_settings_reads_the_two_fields_section_6_1_specifies() -> None:
    """`from_settings` reads `email_from` and `ses_configuration_set` into the request."""
    settings = make_settings(email_from="sender@example.com", ses_configuration_set="identity-events")
    client = CapturingSesClient()
    SesV2EmailSender.from_settings(settings, client).send(
        EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>")
    )
    assert client.requests[0]["FromEmailAddress"] == "Example <sender@example.com>"
    assert client.requests[0]["ConfigurationSetName"] == "identity-events"


def test_an_empty_from_address_is_refused_at_construction() -> None:
    """An empty from address raises `ValueError` at construction rather than on every send."""
    with pytest.raises(ValueError, match="from_address"):
        SesV2EmailSender(CapturingSesClient(), from_address="")


def test_any_client_exception_becomes_email_send_failed() -> None:
    """Any exception from the client surfaces as `EmailSendFailed`."""
    sender = SesV2EmailSender(RaisingSesClient(), from_address="a@b.c")
    with pytest.raises(EmailSendFailed):
        sender.send(EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>"))


def test_the_ses_sender_works_against_moto() -> None:
    """A real sesv2 client under moto accepts the request shape the sender builds."""
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")

    with moto.mock_aws():
        client = boto3.client("sesv2", region_name="us-west-2")
        client.create_email_identity(EmailIdentity="no-reply@example.com")
        sender = SesV2EmailSender(client, from_address="no-reply@example.com")
        message_id = sender.send(
            render_verification(make_settings(), to=EMAIL, link=f"{FRONTEND}/verify-email?token=x", expiry="1 hour")
        )

    assert message_id


def test_the_recording_sender_records_and_can_be_made_to_fail() -> None:
    """The recording sender tracks sends per address, clears, and raises when built with `fail=True`."""
    sender = RecordingEmailSender()
    assert sender.last_for(EMAIL) is None

    sender.send(EmailMessage(to=EMAIL, subject="first", text="t", html="<p>h</p>"))
    sender.send(EmailMessage(to=OTHER_EMAIL, subject="other", text="t", html="<p>h</p>"))
    sender.send(EmailMessage(to=EMAIL, subject="second", text="t", html="<p>h</p>"))

    last = sender.last_for(EMAIL)
    assert last is not None
    assert last.subject == "second"
    assert len(sender.sent) == 3

    sender.clear()
    assert sender.sent == []

    failing = RecordingEmailSender(fail=True)
    with pytest.raises(EmailSendFailed):
        failing.send(EmailMessage(to=EMAIL, subject="s", text="t", html="<p>h</p>"))


def test_issuing_a_link_stores_only_the_hash(links: LinkService, stores: IdentityStores) -> None:
    """Issuing stores the token hash, never the token itself, against the user and purpose."""
    issued = links.issue(USER_ID, "verify_email")

    store = stores.require_identity_tokens()
    assert store.get(issued.token) is None
    record = store.get(hash_token(issued.token))
    assert record is not None
    assert record.user_id == USER_ID
    assert record.purpose == "verify_email"
    assert issued.token not in record.token_hash


def _logged_events(caplog: pytest.LogCaptureFixture) -> set[str]:
    """The structured `event` of every captured log record."""
    return {str(getattr(log_record, "event", "")) for log_record in caplog.records}


def test_a_link_issued_for_mailing_logs_its_sent_event(links: LinkService, caplog: pytest.LogCaptureFixture) -> None:
    """The default keeps `email.verification_sent` for the links that are mailed."""
    with caplog.at_level("INFO"):
        links.issue(USER_ID, "verify_email")
    assert "email.verification_sent" in _logged_events(caplog)


@pytest.mark.parametrize("purpose", ["verify_email", "change_email", "reset_password"])
def test_a_link_not_mailed_logs_no_issued_event(
    links: LinkService, caplog: pytest.LogCaptureFixture, purpose: Any
) -> None:
    """`mailed=False` still mints the link, and no event claims a mail went out."""
    with caplog.at_level("INFO"):
        issued = links.issue(USER_ID, purpose, mailed=False)
    assert issued.token
    assert _logged_events(caplog).isdisjoint(
        {"email.verification_sent", "email.change_requested", "password.reset_requested"}
    )


def test_registering_logs_the_sent_event(
    flows: IdentityFlows, sender: RecordingEmailSender, caplog: pytest.LogCaptureFixture
) -> None:
    """The mailed registration path keeps its event."""
    with caplog.at_level("INFO"):
        flows.register(email=EMAIL, password=PASSWORD)
    assert sender.last_for(EMAIL) is not None
    assert "email.verification_sent" in _logged_events(caplog)


def test_requesting_verification_logs_the_sent_event(
    flows: IdentityFlows,
    hooks: FakeHooks,
    stores: IdentityStores,
    sender: RecordingEmailSender,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The mailed resend path keeps its event."""
    seed_account(hooks, stores)
    sender.clear()
    with caplog.at_level("INFO"):
        flows.request_verification(EMAIL)
    assert sender.last_for(EMAIL) is not None
    assert "email.verification_sent" in _logged_events(caplog)


def test_the_two_purposes_get_the_two_ttls_section_4_3_specifies(links: LinkService) -> None:
    """Verification links live 24 hours and reset links 1 hour."""
    assert links.ttl_for("verify_email") == timedelta(hours=24)
    assert links.ttl_for("reset_password") == timedelta(hours=1)


def test_the_url_points_at_the_frontend_with_the_token_in_the_query(links: LinkService) -> None:
    """The issued URL is the frontend link path for the purpose, with the token in the query."""
    issued = links.issue(USER_ID, "reset_password")
    assert issued.url.startswith(f"{FRONTEND}{RESET_LINK_PATH}?token=")
    assert issued.token in issued.url

    verify = links.issue(USER_ID, "verify_email")
    assert verify.url.startswith(f"{FRONTEND}{VERIFY_LINK_PATH}?token=")


def test_the_bare_page_carries_no_token_and_no_empty_query(links: LinkService) -> None:
    """`page_for` returns the bare frontend path with no token and no query string."""
    page = links.page_for("reset_password")
    assert page == f"{FRONTEND}{RESET_LINK_PATH}"
    assert "?" not in page


def test_two_links_for_one_user_are_both_live(links: LinkService) -> None:
    """Issuing a second link of the same purpose does not revoke the first: both confirm."""
    first = links.issue(USER_ID, "reset_password")
    second = links.issue(USER_ID, "reset_password")

    assert links.confirm(first.token, "reset_password").user_id == USER_ID
    assert links.confirm(second.token, "reset_password").user_id == USER_ID


def test_confirming_a_live_link_returns_the_record_and_marks_it_consumed(
    links: LinkService, stores: IdentityStores
) -> None:
    """Confirming a live link returns its record and stamps `consumed_at` on the stored row."""
    issued = links.issue(USER_ID, "verify_email")
    record = links.confirm(issued.token, "verify_email")

    assert record.user_id == USER_ID
    stored = stores.require_identity_tokens().get(hash_token(issued.token))
    assert stored is not None
    assert stored.consumed_at


def test_confirming_an_unknown_token_is_refused(links: LinkService) -> None:
    """An unknown token is refused with reason `unknown`."""
    with pytest.raises(ConfirmationFailed) as caught:
        links.confirm(new_token(), "verify_email")
    assert caught.value.reason == "unknown"


def test_confirming_an_empty_token_is_refused_without_touching_the_store(
    links: LinkService,
) -> None:
    """An empty token is refused with reason `empty` before any store lookup."""
    with pytest.raises(ConfirmationFailed) as caught:
        links.confirm("", "verify_email")
    assert caught.value.reason == "empty"


def test_confirming_an_expired_link_is_refused(links: LinkService) -> None:
    """Expiry is re-checked in code, so a link issued in the past is refused with reason `expired`."""
    past = datetime.now(UTC) - timedelta(hours=48)
    issued = links.issue(USER_ID, "verify_email", now=past)

    with pytest.raises(ConfirmationFailed) as caught:
        links.confirm(issued.token, "verify_email")
    assert caught.value.reason == "expired"


def test_confirming_a_spent_link_a_second_time_is_refused(links: LinkService) -> None:
    """A second confirmation of the same link is refused with reason `already_consumed`."""
    issued = links.issue(USER_ID, "verify_email")
    links.confirm(issued.token, "verify_email")

    with pytest.raises(ConfirmationFailed) as caught:
        links.confirm(issued.token, "verify_email")
    assert caught.value.reason == "already_consumed"


def test_a_verification_link_presented_to_the_reset_flow_is_refused_unspent(
    links: LinkService,
) -> None:
    """A wrong-purpose confirmation is refused before the consume, leaving the link usable."""
    issued = links.issue(USER_ID, "verify_email")

    with pytest.raises(ConfirmationFailed) as caught:
        links.confirm(issued.token, "reset_password")
    assert caught.value.reason == "wrong_purpose"

    assert links.confirm(issued.token, "verify_email").user_id == USER_ID


def test_a_link_consumed_between_the_read_and_the_write_is_refused(
    settings: IdentitySettings, stores: IdentityStores
) -> None:
    """A `consume` that returns None, as a failed conditional write does, is refused as `consumed_concurrently`."""
    store = stores.require_identity_tokens()
    links = LinkService(settings, store)
    issued = links.issue(USER_ID, "reset_password")

    def already_gone(token_hash: str, *, consumed_at: str | None = None) -> IdentityTokenRecord | None:
        """Stand in for a conditional write that lost the race by returning None."""
        return None

    store.consume = already_gone  # type: ignore[method-assign]

    with pytest.raises(ConfirmationFailed) as caught:
        links.confirm(issued.token, "reset_password")
    assert caught.value.reason == "consumed_concurrently"


def test_every_refusal_carries_the_same_message_and_code(links: LinkService) -> None:
    """Every refusal reason shares one message, error code and status, whatever went wrong."""
    expired = links.issue(USER_ID, "verify_email", now=datetime.now(UTC) - timedelta(days=2))
    spent = links.issue(USER_ID, "verify_email")
    links.confirm(spent.token, "verify_email")

    refusals = []
    for token in (new_token(), expired.token, spent.token, ""):
        with pytest.raises(ConfirmationFailed) as caught:
            links.confirm(token, "verify_email")
        refusals.append((caught.value.message, caught.value.error_code, caught.value.status_code))

    assert set(refusals) == {(CONFIRMATION_FAILED_MESSAGE, "INVALID_LINK", 400)}


def test_describe_expiry_reads_like_a_sentence() -> None:
    """`describe_expiry` renders hours and minutes with correct singulars."""
    assert describe_expiry(timedelta(hours=24)) == "24 hours"
    assert describe_expiry(timedelta(hours=1)) == "1 hour"
    assert describe_expiry(timedelta(minutes=30)) == "30 minutes"
    assert describe_expiry(timedelta(minutes=1)) == "1 minute"


def test_the_issued_link_expiry_is_readable_as_a_datetime(links: LinkService) -> None:
    """`expires_at_datetime` returns a timezone-aware moment about an hour out for a reset link."""
    issued = links.issue(USER_ID, "reset_password")
    moment = issued.expires_at_datetime()
    assert moment.tzinfo is not None
    assert timedelta(minutes=59) < moment - datetime.now(UTC) <= timedelta(hours=1)


def test_registering_sends_a_verification_link(flows: IdentityFlows, sender: RecordingEmailSender) -> None:
    """Registering mails a verification link at the frontend verify path."""
    flows.register(email=EMAIL, password=PASSWORD)

    message = sender.last_for(EMAIL)
    assert message is not None
    assert message.tags["purpose"] == "verify_email"
    assert f"{FRONTEND}{VERIFY_LINK_PATH}?token=" in message.text


def test_registering_still_creates_the_account_when_the_send_fails(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
) -> None:
    """A failing sender does not fail the registration: the account is still created."""
    settings = make_settings()
    failing = RecordingEmailSender(fail=True)
    flows = IdentityFlows(
        settings,
        hooks,
        stores,
        TokenService(settings, kms),
        attempts=attempts,
        email_sender=failing,
    )

    result = flows.register(email=EMAIL, password=PASSWORD)

    assert result is not None
    assert hooks.by_email[EMAIL]


def test_registering_a_taken_address_mails_the_existing_address_a_notice(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """Registering a taken address returns None and mails the owner a registration notice."""
    seed_account(hooks, stores)
    sender.clear()

    assert flows.register(email=EMAIL, password="a completely different password") is None

    message = sender.last_for(EMAIL)
    assert message is not None
    assert message.tags["purpose"] == "registration_notice"


def test_the_registration_notice_carries_no_live_token(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """The registration notice carries the bare reset page, no token, and writes nothing to the token store."""
    seed_account(hooks, stores)
    sender.clear()
    flows.register(email=EMAIL, password="a completely different password")

    message = sender.last_for(EMAIL)
    assert message is not None
    assert "token=" not in message.text
    assert f"{FRONTEND}{RESET_LINK_PATH}" in message.text
    assert stores.require_identity_tokens().get(hash_token(EMAIL)) is None


def test_requesting_verification_sends_a_link(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """`request_verification` mails a verification link and returns nothing."""
    seed_account(hooks, stores)
    sender.clear()

    flows.request_verification(EMAIL)

    message = sender.last_for(EMAIL)
    assert message is not None
    assert message.tags["purpose"] == "verify_email"


def test_requesting_verification_for_an_unknown_address_returns_none_and_sends_nothing(
    flows: IdentityFlows, sender: RecordingEmailSender
) -> None:
    """An unknown address sends no mail."""
    flows.request_verification(OTHER_EMAIL)
    assert sender.sent == []


def test_requesting_verification_for_an_already_verified_address_sends_nothing(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """An already verified address sends no mail."""
    seed_account(hooks, stores, email_verified=True)
    sender.clear()

    flows.request_verification(EMAIL)
    assert sender.sent == []


def test_requesting_verification_for_a_blank_address_does_nothing(
    flows: IdentityFlows, sender: RecordingEmailSender
) -> None:
    """A blank address sends no mail."""
    flows.request_verification("   ")
    assert sender.sent == []


def test_confirming_verification_marks_the_address_verified(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """Confirming a verification link returns the user id and calls `mark_email_verified`."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_verification(EMAIL)

    user_id = flows.confirm_verification(token_from(sender))

    assert user_id == USER_ID
    assert hooks.verified == [USER_ID]


def test_the_hook_is_called_after_the_link_is_consumed(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A raising verification hook still leaves the link spent, proving the consume happens first."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_verification(EMAIL)
    token = token_from(sender)
    hooks.verify_raises = True

    with pytest.raises(RuntimeError):
        flows.confirm_verification(token)

    record = stores.require_identity_tokens().get(hash_token(token))
    assert record is not None
    assert record.consumed_at


def test_a_verification_link_cannot_be_confirmed_twice(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A second confirmation of the same verification link raises `ConfirmationFailed`."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_verification(EMAIL)
    token = token_from(sender)

    flows.confirm_verification(token)
    with pytest.raises(ConfirmationFailed):
        flows.confirm_verification(token)


def test_a_verified_address_can_then_sign_in_under_a_product_that_requires_it(
    kms: FakeKms,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    sender: RecordingEmailSender,
) -> None:
    """A product requiring verification refuses login until the link is confirmed, then admits it."""

    class StrictHooks(FakeHooks):
        """Hooks that refuse authentication until `email_verified` is set."""

        def may_authenticate(self, user: Mapping[str, Any]) -> None:
            """Refuse the login unless the user's address is verified."""
            self.calls.append("may_authenticate")
            if not user.get("email_verified"):
                msg = "Confirm your email address first."
                raise AuthenticationRefused(msg, error_code="EMAIL_NOT_VERIFIED")

    hooks = StrictHooks()
    settings = make_settings(email_verification_required=True)
    flows = IdentityFlows(
        settings,
        hooks,
        stores,
        TokenService(settings, kms),
        attempts=attempts,
        email_sender=sender,
    )

    with pytest.raises(LoginRejected) as registered:
        flows.register(email=EMAIL, password=PASSWORD)
    assert registered.value.error_code == "EMAIL_VERIFICATION_REQUIRED"

    with pytest.raises(LoginRejected):
        flows.login(email=EMAIL, password=PASSWORD)

    flows.confirm_verification(token_from(sender))

    result = flows.login(email=EMAIL, password=PASSWORD)
    assert result.access_token


def test_requesting_a_reset_sends_a_link(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """`request_password_reset` mails a reset link quoting the one hour expiry."""
    seed_account(hooks, stores)
    sender.clear()

    flows.request_password_reset(EMAIL)

    message = sender.last_for(EMAIL)
    assert message is not None
    assert message.tags["purpose"] == "reset_password"
    assert "1 hour" in message.text


def test_requesting_a_reset_for_an_unknown_address_returns_none_and_sends_nothing(
    flows: IdentityFlows, sender: RecordingEmailSender
) -> None:
    """An unknown address sends no reset mail."""
    flows.request_password_reset(OTHER_EMAIL)
    assert sender.sent == []


def test_an_unverified_account_can_still_reset(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """An unverified account still gets a reset link, so verification is not a lockout."""
    seed_account(hooks, stores, email_verified=False)
    sender.clear()

    flows.request_password_reset(EMAIL)
    assert sender.last_for(EMAIL) is not None


def test_confirming_a_reset_writes_the_new_password_and_revokes_everything(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A confirmed reset replaces the password and revokes every refresh family, keeping none."""
    seed_account(hooks, stores)
    first = flows.login(email=EMAIL, password=PASSWORD)
    second = flows.login(email=EMAIL, password=PASSWORD)
    sender.clear()

    flows.request_password_reset(EMAIL)
    user_id = flows.confirm_password_reset(token=token_from(sender), new_password=NEW_PASSWORD)

    assert user_id == USER_ID
    with pytest.raises(LoginRejected):
        flows.login(email=EMAIL, password=PASSWORD)
    assert flows.login(email=EMAIL, password=NEW_PASSWORD).access_token
    for issued in (first, second):
        with pytest.raises(LoginRejected):
            flows.refresh(issued.refresh_token)


def test_a_reset_marks_the_address_verified(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A completed reset also marks the address verified, since it proves mailbox control."""
    seed_account(hooks, stores)
    flows.login(email=EMAIL, password=PASSWORD)
    sender.clear()

    flows.request_password_reset(EMAIL)
    flows.confirm_password_reset(token=token_from(sender), new_password=NEW_PASSWORD)

    assert hooks.verified == [USER_ID]


def test_a_reset_succeeds_even_when_marking_verified_raises(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A raising `mark_email_verified` does not fail the reset: the new password works."""
    seed_account(hooks, stores)
    flows.login(email=EMAIL, password=PASSWORD)
    sender.clear()
    flows.request_password_reset(EMAIL)
    hooks.verify_raises = True

    user_id = flows.confirm_password_reset(token=token_from(sender), new_password=NEW_PASSWORD)

    assert user_id == USER_ID
    assert flows.login(email=EMAIL, password=NEW_PASSWORD).access_token


def test_the_password_changed_notice_claims_ended_sessions_only_when_they_were_found(
    flows: IdentityFlows,
    hooks: FakeHooks,
    stores: IdentityStores,
    sender: RecordingEmailSender,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A store that cannot list an account's sessions gets a notice that does not say they ended."""
    seed_account(hooks, stores)
    texts: list[str] = []
    for listable in (True, False):
        if not listable:
            monkeypatch.setattr(stores.refresh_tokens, "revoke_all_for_user", _cannot_list)
        sender.clear()
        flows.request_password_reset(EMAIL)
        flows.confirm_password_reset(token=token_from(sender), new_password=NEW_PASSWORD)
        message = sender.last_for(EMAIL)
        assert message is not None
        texts.append(message.text + message.html)

    assert "session was ended" in texts[0]
    assert "session was ended" not in texts[1]
    assert "password" in texts[1]


def _cannot_list(user_id: str, *, except_family_id: str = "") -> int:
    """Refuse the way a store with no user index does."""
    raise NotImplementedError


def test_a_reset_sends_the_password_changed_notice(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A completed reset mails a password changed notice carrying no token."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_password_reset(EMAIL)
    flows.confirm_password_reset(token=token_from(sender), new_password=NEW_PASSWORD)

    message = sender.last_for(EMAIL)
    assert message is not None
    assert message.tags["purpose"] == "password_changed"
    assert "token=" not in message.text


def test_changing_a_password_also_sends_the_notice(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """`change_password` mails the same password changed notice."""
    seed_account(hooks, stores)
    login = flows.login(email=EMAIL, password=PASSWORD)
    sender.clear()

    flows.change_password(
        user_id=USER_ID,
        current_password=PASSWORD,
        new_password=NEW_PASSWORD,
        keep_family_id=login.family_id,
    )

    message = sender.last_for(EMAIL)
    assert message is not None
    assert message.tags["purpose"] == "password_changed"


def test_the_link_is_spent_even_when_the_new_password_is_refused(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A password refused by policy still spends the link, and the old password keeps working."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_password_reset(EMAIL)
    token = token_from(sender)

    with pytest.raises(PasswordRejected):
        flows.confirm_password_reset(token=token, new_password="short")

    with pytest.raises(ConfirmationFailed):
        flows.confirm_password_reset(token=token, new_password=NEW_PASSWORD)
    assert flows.login(email=EMAIL, password=PASSWORD).access_token


def test_a_reset_link_cannot_be_used_for_verification(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A reset link refused by the verification flow is left unspent and still resets."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_password_reset(EMAIL)
    token = token_from(sender)

    with pytest.raises(ConfirmationFailed):
        flows.confirm_verification(token)
    flows.confirm_password_reset(token=token, new_password=NEW_PASSWORD)


@pytest.fixture
def mailless_flows(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
) -> IdentityFlows:
    """Identity flows built with no email sender attached."""
    settings = make_settings()
    return IdentityFlows(settings, hooks, stores, TokenService(settings, kms), attempts=attempts)


def test_email_enabled_needs_both_a_sender_and_a_token_store(
    kms: FakeKms, hooks: FakeHooks, attempts: InMemoryLoginAttemptStore
) -> None:
    """`email_enabled` is true only when both an email sender and an identity token store are wired."""
    settings = make_settings()
    tokens = TokenService(settings, kms)

    no_store = IdentityStores(credentials=InMemoryCredentialStore(), refresh_tokens=InMemoryRefreshTokenStore())
    assert not IdentityFlows(
        settings, hooks, no_store, tokens, attempts=attempts, email_sender=RecordingEmailSender()
    ).email_enabled

    with_store = IdentityStores(
        credentials=InMemoryCredentialStore(),
        refresh_tokens=InMemoryRefreshTokenStore(),
        identity_tokens=InMemoryIdentityTokenStore(),
    )
    assert not IdentityFlows(settings, hooks, with_store, tokens, attempts=attempts).email_enabled
    assert IdentityFlows(
        settings, hooks, with_store, tokens, attempts=attempts, email_sender=RecordingEmailSender()
    ).email_enabled


def test_registering_without_email_configured_still_works(mailless_flows: IdentityFlows, hooks: FakeHooks) -> None:
    """Registration succeeds with no email configured; only the email routes check first."""
    assert mailless_flows.register(email=EMAIL, password=PASSWORD) is not None
    assert hooks.by_email[EMAIL]


def test_the_email_flows_refuse_with_503_when_no_sender_is_configured(
    mailless_flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores
) -> None:
    """All four email flows raise a 503 `EMAIL_NOT_CONFIGURED` when no sender is wired."""
    seed_account(hooks, stores)

    for call in (
        lambda: mailless_flows.request_verification(EMAIL),
        lambda: mailless_flows.request_password_reset(EMAIL),
        lambda: mailless_flows.confirm_verification("anything"),
        lambda: mailless_flows.confirm_password_reset(token="x", new_password=NEW_PASSWORD),
    ):
        with pytest.raises(LoginRejected) as caught:
            call()
        assert caught.value.status_code == 503
        assert caught.value.error_code == "EMAIL_NOT_CONFIGURED"


@pytest.fixture
def client(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    sender: RecordingEmailSender,
) -> Iterator[TestClient]:
    """A `TestClient` over an app mounting the identity router with the limiter off."""
    settings = make_settings()
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    app.include_router(
        build_identity_router(
            settings,
            hooks,
            stores,
            kms_client=kms,
            attempts=attempts,
            email_sender=sender,
            limiter_enabled=False,
        )
    )
    with TestClient(app, base_url="https://api.example.com") as test_client:
        yield test_client


def prefix() -> str:
    """The identity router path prefix for the suite's settings."""
    return identity_prefix(make_settings())


def router_paths(**kwargs: Any) -> set[str]:
    """The paths one built router declares, read off the router rather than off an app."""
    router = build_identity_router(make_settings(), limiter_enabled=False, **kwargs)
    return {route.path for route in router.routes}  # type: ignore[attr-defined]


def test_the_four_routes_are_mounted_when_a_sender_and_a_token_store_are_supplied(
    kms: FakeKms, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """All four email routes are declared when a sender and a token store are supplied."""
    mounted = router_paths(hooks=hooks, stores=stores, kms_client=kms, email_sender=sender)
    for suffix in (
        VERIFY_REQUEST_PATH,
        VERIFY_CONFIRM_PATH,
        RESET_REQUEST_PATH,
        RESET_CONFIRM_PATH,
    ):
        assert f"{prefix()}{suffix}" in mounted


def test_the_four_routes_are_absent_without_a_sender(kms: FakeKms, hooks: FakeHooks, stores: IdentityStores) -> None:
    """Without a sender the four email routes are absent, while the M2 login route remains."""
    mounted = router_paths(hooks=hooks, stores=stores, kms_client=kms)

    assert f"{prefix()}{VERIFY_REQUEST_PATH}" not in mounted
    assert f"{prefix()}{RESET_CONFIRM_PATH}" not in mounted
    assert f"{prefix()}/login" in mounted


def test_the_four_routes_are_absent_without_a_token_store(
    kms: FakeKms, hooks: FakeHooks, sender: RecordingEmailSender
) -> None:
    """Without an identity token store the email routes are absent, while login remains."""
    stores = IdentityStores(credentials=InMemoryCredentialStore(), refresh_tokens=InMemoryRefreshTokenStore())
    mounted = router_paths(hooks=hooks, stores=stores, kms_client=kms, email_sender=sender)

    assert f"{prefix()}{RESET_REQUEST_PATH}" not in mounted
    assert f"{prefix()}/login" in mounted


def test_the_reset_request_route_answers_identically_for_a_known_and_unknown_address(
    client: TestClient, hooks: FakeHooks, stores: IdentityStores
) -> None:
    """The reset request route returns byte-identical responses for a known and an unknown address."""
    seed_account(hooks, stores)

    known = client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": EMAIL})
    unknown = client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": OTHER_EMAIL})

    assert known.status_code == unknown.status_code == 200
    assert known.content == unknown.content
    assert known.json()["detail"] == RESET_REQUESTED_MESSAGE


def test_the_verification_request_route_answers_identically_in_all_three_cases(
    client: TestClient, hooks: FakeHooks, stores: IdentityStores
) -> None:
    """Unknown, already verified, and freshly sent are one response from outside."""
    seed_account(hooks, stores)
    hooks.add("verified@example.com", user_id="user-9999", email_verified=True)

    responses = [
        client.post(f"{prefix()}{VERIFY_REQUEST_PATH}", json={"email": EMAIL}),
        client.post(f"{prefix()}{VERIFY_REQUEST_PATH}", json={"email": OTHER_EMAIL}),
        client.post(f"{prefix()}{VERIFY_REQUEST_PATH}", json={"email": "verified@example.com"}),
    ]

    assert {response.status_code for response in responses} == {200}
    assert len({response.content for response in responses}) == 1


def test_the_verification_confirm_route_returns_the_user_id(
    client: TestClient, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """The verification confirm route returns the user id and marks the address verified."""
    seed_account(hooks, stores)
    sender.clear()
    client.post(f"{prefix()}{VERIFY_REQUEST_PATH}", json={"email": EMAIL})

    response = client.post(f"{prefix()}{VERIFY_CONFIRM_PATH}", json={"token": token_from(sender)})

    assert response.status_code == 200
    assert response.json() == {"verified": True, "user_id": USER_ID}
    assert hooks.verified == [USER_ID]


def test_a_bad_token_is_a_400_in_the_shared_error_envelope(client: TestClient) -> None:
    """A bad token is a 400 carrying `INVALID_LINK` in the shared error envelope."""
    response = client.post(f"{prefix()}{VERIFY_CONFIRM_PATH}", json={"token": new_token()})

    assert response.status_code == 400
    body = response.json()
    assert body["success"] is False
    assert body["status"] == 400
    assert body["error_code"] == "INVALID_LINK"
    assert body["message"] == CONFIRMATION_FAILED_MESSAGE


def test_every_kind_of_bad_token_produces_the_same_body(
    client: TestClient, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """Unknown, spent and wrong-purpose are indistinguishable to the caller."""
    seed_account(hooks, stores)
    sender.clear()
    client.post(f"{prefix()}{VERIFY_REQUEST_PATH}", json={"email": EMAIL})
    spent = token_from(sender)
    client.post(f"{prefix()}{VERIFY_CONFIRM_PATH}", json={"token": spent})
    client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": EMAIL})
    wrong_purpose = token_from(sender)

    bodies = set()
    for token in (new_token(), spent, wrong_purpose, ""):
        response = client.post(f"{prefix()}{VERIFY_CONFIRM_PATH}", json={"token": token})
        assert response.status_code == 400
        bodies.add(response.json()["message"])

    assert bodies == {CONFIRMATION_FAILED_MESSAGE}


def test_the_reset_confirm_route_clears_the_refresh_cookie(
    client: TestClient, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """The reset confirm route clears the refresh cookie and the new password then logs in."""
    seed_account(hooks, stores)
    login = client.post(f"{prefix()}/login", json={"email": EMAIL, "password": PASSWORD})
    assert login.status_code == 200
    sender.clear()

    client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": EMAIL})
    response = client.post(
        f"{prefix()}{RESET_CONFIRM_PATH}",
        json={
            "token": token_from(sender),
            "new_password": NEW_PASSWORD,
            "family_ids": [],
        },
    )

    assert response.status_code == 200
    assert response.json() == {"reset": True}
    assert "wp_refresh=" in response.headers.get("set-cookie", "")
    assert client.post(f"{prefix()}/login", json={"email": EMAIL, "password": NEW_PASSWORD}).status_code == 200


def test_a_reset_with_a_refused_password_is_a_422(
    client: TestClient, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A reset whose new password fails policy is a 422 carrying an error code."""
    seed_account(hooks, stores)
    sender.clear()
    client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": EMAIL})

    response = client.post(
        f"{prefix()}{RESET_CONFIRM_PATH}",
        json={"token": token_from(sender), "new_password": "short", "family_ids": []},
    )

    assert response.status_code == 422
    assert response.json()["error_code"]


def test_a_request_with_no_email_field_is_still_a_200(client: TestClient) -> None:
    """A request body with no email field still answers 200, so validation is not an oracle."""
    response = client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={})
    assert response.status_code == 200


def test_the_rate_limits_match_section_5_1() -> None:
    """The reset and verification rate limit constants match the values the standard fixes."""
    assert RESET_EMAIL_LIMIT == (3, 3600)
    assert RESET_IP_LIMIT == (10, 3600)
    assert VERIFY_EMAIL_LIMIT == (3, 3600)
    assert VERIFY_IP_LIMIT == (10, 3600)


@pytest.fixture
def failing_sender() -> RecordingEmailSender:
    """A recording sender whose every send raises `EmailSendFailed`, as a provider outage does."""
    return RecordingEmailSender(fail=True)


@pytest.fixture
def failing_flows(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    failing_sender: RecordingEmailSender,
) -> IdentityFlows:
    """Identity flows wired to a sender that cannot send."""
    settings = make_settings()
    return IdentityFlows(
        settings,
        hooks,
        stores,
        TokenService(settings, kms),
        attempts=attempts,
        email_sender=failing_sender,
    )


@pytest.fixture
def failing_client(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    failing_sender: RecordingEmailSender,
) -> Iterator[TestClient]:
    """A `TestClient` over the identity router with a sender that cannot send."""
    settings = make_settings()
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    app.include_router(
        build_identity_router(
            settings,
            hooks,
            stores,
            kms_client=kms,
            attempts=attempts,
            email_sender=failing_sender,
            limiter_enabled=False,
        )
    )
    with TestClient(app, base_url="https://api.example.com") as test_client:
        yield test_client


def test_registration_still_tolerates_a_send_failure(failing_flows: IdentityFlows, hooks: FakeHooks) -> None:
    """Sending stays best effort where it already was: a failed welcome mail still registers."""
    assert failing_flows.register(email=EMAIL, password=PASSWORD) is not None
    assert hooks.by_email[EMAIL]


def test_a_password_change_still_tolerates_a_send_failure(
    failing_flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores
) -> None:
    """The password changed notice is best effort, so a send failure does not undo the change."""
    seed_account(hooks, stores)
    login = failing_flows.login(email=EMAIL, password=PASSWORD)

    failing_flows.change_password(
        user_id=USER_ID,
        current_password=PASSWORD,
        new_password=NEW_PASSWORD,
        keep_family_id=login.family_id,
    )

    assert failing_flows.login(email=EMAIL, password=NEW_PASSWORD).access_token


def registration_flows(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    **overrides: Any,
) -> IdentityFlows:
    """Identity flows over the fakes with these settings overrides and no email sender."""
    settings = make_settings(**overrides)
    return IdentityFlows(settings, hooks, stores, TokenService(settings, kms), attempts=attempts)


def registration_client(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    **overrides: Any,
) -> TestClient:
    """A `TestClient` over the identity router with these settings overrides and the limiter off."""
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    app.include_router(
        build_identity_router(
            make_settings(**overrides),
            hooks,
            stores,
            kms_client=kms,
            attempts=attempts,
            limiter_enabled=False,
        )
    )
    return TestClient(app, base_url="https://api.example.com")


def created_user(hooks: FakeHooks, email: str = EMAIL) -> dict[str, Any]:
    """The row `create_user` stored for an address."""
    return hooks.users[hooks.by_email[email]]


def test_the_register_route_drops_attributes_by_default(
    kms: FakeKms, hooks: FakeHooks, stores: IdentityStores, attempts: InMemoryLoginAttemptStore
) -> None:
    """With no allowlist, a register body's `is_admin` and billing keys never reach `create_user`."""
    with registration_client(kms, hooks, stores, attempts) as client:
        response = client.post(
            f"{prefix()}/register",
            json={
                "email": EMAIL,
                "password": PASSWORD,
                "attributes": {
                    "is_admin": True,
                    "is_superuser": True,
                    "subscription_tier": "enterprise",
                    "stripe_customer_id": "cus_attacker",
                    "display_name": "Mallory",
                },
            },
        )

    assert response.status_code == 201
    user = created_user(hooks)
    for key in ("is_admin", "is_superuser", "subscription_tier", "stripe_customer_id", "display_name"):
        assert key not in user
    assert user["email_verified"] is False


def test_the_register_route_passes_only_allowlisted_attributes(
    kms: FakeKms, hooks: FakeHooks, stores: IdentityStores, attempts: InMemoryLoginAttemptStore
) -> None:
    """An allowlisted key passes through and every other key is dropped."""
    with registration_client(kms, hooks, stores, attempts, registration_attributes=["display_name"]) as client:
        response = client.post(
            f"{prefix()}/register",
            json={
                "email": EMAIL,
                "password": PASSWORD,
                "attributes": {"display_name": "Pat", "is_admin": True},
            },
        )

    assert response.status_code == 201
    user = created_user(hooks)
    assert user["display_name"] == "Pat"
    assert "is_admin" not in user


@pytest.mark.parametrize("raw", [["is_admin"], "is_admin", 1, True])
def test_the_register_route_drops_a_non_object_attributes_value(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    raw: Any,
) -> None:
    """A non-object `attributes` value is dropped whole and the registration still succeeds."""
    with registration_client(kms, hooks, stores, attempts, registration_attributes=["display_name"]) as client:
        response = client.post(
            f"{prefix()}/register",
            json={"email": EMAIL, "password": PASSWORD, "attributes": raw},
        )

    assert response.status_code == 201
    assert set(created_user(hooks)) == {"id", "email", "email_verified"}


def test_a_client_cannot_override_email_verified_even_when_allowlisted(
    kms: FakeKms, hooks: FakeHooks, stores: IdentityStores, attempts: InMemoryLoginAttemptStore
) -> None:
    """`email_verified` is the server's even when an adopter puts it on the allowlist."""
    flows = registration_flows(kms, hooks, stores, attempts, registration_attributes=["email_verified"])

    flows.register(email=EMAIL, password=PASSWORD, attributes={"email_verified": True})

    assert created_user(hooks)["email_verified"] is False


def test_flows_register_filters_attributes_without_the_router(
    kms: FakeKms, hooks: FakeHooks, stores: IdentityStores, attempts: InMemoryLoginAttemptStore
) -> None:
    """`IdentityFlows.register` applies the allowlist itself, so a direct caller is covered too."""
    flows = registration_flows(kms, hooks, stores, attempts, registration_attributes=["display_name"])

    flows.register(
        email=EMAIL,
        password=PASSWORD,
        attributes={"display_name": "Pat", "is_service_account": True},
    )

    user = created_user(hooks)
    assert user["display_name"] == "Pat"
    assert "is_service_account" not in user


def test_the_register_route_never_passes_the_e2e_marker_even_when_allowlisted(
    kms: FakeKms, hooks: FakeHooks, stores: IdentityStores, attempts: InMemoryLoginAttemptStore
) -> None:
    """`e2e_user` is reserved: an adopter allowlisting it still cannot let a client set it."""
    with registration_client(
        kms, hooks, stores, attempts, registration_attributes=["display_name", E2E_USER_ATTRIBUTE]
    ) as client:
        response = client.post(
            f"{prefix()}/register",
            json={
                "email": EMAIL,
                "password": PASSWORD,
                "attributes": {"display_name": "Pat", E2E_USER_ATTRIBUTE: True},
            },
        )

    assert response.status_code == 201
    user = created_user(hooks)
    assert user["display_name"] == "Pat"
    assert E2E_USER_ATTRIBUTE not in user


def test_flows_register_never_passes_the_e2e_marker(
    kms: FakeKms, hooks: FakeHooks, stores: IdentityStores, attempts: InMemoryLoginAttemptStore
) -> None:
    """A direct `register` caller is held to the same reservation as the route."""
    flows = registration_flows(kms, hooks, stores, attempts, registration_attributes=[E2E_USER_ATTRIBUTE])

    flows.register(email=EMAIL, password=PASSWORD, attributes={E2E_USER_ATTRIBUTE: True})

    assert E2E_USER_ATTRIBUTE not in created_user(hooks)


def test_registration_attributes_default_to_empty() -> None:
    """The allowlist is empty unless the adopter declares one."""
    assert make_settings().registration_attributes == []


def verification_required_flows(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    sender: EmailSender,
) -> IdentityFlows:
    """Identity flows that refuse a session until the address is confirmed."""
    settings = make_settings(email_verification_required=True)
    return IdentityFlows(
        settings,
        hooks,
        stores,
        TokenService(settings, kms),
        attempts=attempts,
        email_sender=sender,
    )


def register_refusal(flows: IdentityFlows, email: str = EMAIL) -> tuple[str, str, int]:
    """The message, code and status a registration is refused with."""
    with pytest.raises(LoginRejected) as caught:
        flows.register(email=email, password=PASSWORD)
    return caught.value.message, caught.value.error_code, caught.value.status_code


def test_a_registration_that_must_verify_reports_a_failed_send_as_503(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    failing_sender: RecordingEmailSender,
) -> None:
    """With no mail sent the user is not told to check their email, and the account remains."""
    flows = verification_required_flows(kms, hooks, stores, attempts, failing_sender)

    refusal = register_refusal(flows)

    assert refusal == (EMAIL_UNAVAILABLE_MESSAGE, "EMAIL_UNAVAILABLE", 503)
    assert hooks.by_email[EMAIL]


def test_a_registration_whose_send_failed_can_resend_verification_once_mail_recovers(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    failing_sender: RecordingEmailSender,
) -> None:
    """The account the failed registration created is reachable through the resend flow."""
    flows = verification_required_flows(kms, hooks, stores, attempts, failing_sender)
    register_refusal(flows)
    failing_sender.fail = False

    flows.request_verification(EMAIL)
    flows.confirm_verification(token_from(failing_sender))

    assert created_user(hooks)["email_verified"] is True


def test_a_taken_address_gets_the_identical_503_when_sending_fails(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    failing_sender: RecordingEmailSender,
) -> None:
    """A repeat sign-up during an outage is refused exactly as a new one, so it discloses nothing."""
    seed_account(hooks, stores)
    flows = verification_required_flows(kms, hooks, stores, attempts, failing_sender)

    assert register_refusal(flows, EMAIL) == register_refusal(flows, OTHER_EMAIL)


def test_a_taken_address_and_a_new_one_still_match_while_mail_works(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    sender: RecordingEmailSender,
) -> None:
    """With a working sender both paths still answer "check your email" and each gets one mail."""
    seed_account(hooks, stores)
    sender.clear()
    flows = verification_required_flows(kms, hooks, stores, attempts, sender)

    taken = register_refusal(flows, EMAIL)
    fresh = register_refusal(flows, OTHER_EMAIL)

    assert taken == fresh
    assert taken[1] == "EMAIL_VERIFICATION_REQUIRED"
    assert sender.last_for(EMAIL) is not None
    assert sender.last_for(OTHER_EMAIL) is not None


def test_a_registration_with_a_session_still_tolerates_a_failed_send(
    failing_flows: IdentityFlows, hooks: FakeHooks
) -> None:
    """Where registering signs the user in, a failed verification mail does not refuse them."""
    assert failing_flows.register(email=EMAIL, password=PASSWORD) is not None
    assert hooks.by_email[EMAIL]


def test_the_register_route_renders_the_failed_send_as_the_503_envelope(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    failing_sender: RecordingEmailSender,
) -> None:
    """The register route answers a failed verification send with the shared 503 body."""
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    app.include_router(
        build_identity_router(
            make_settings(email_verification_required=True),
            hooks,
            stores,
            kms_client=kms,
            attempts=attempts,
            email_sender=failing_sender,
            limiter_enabled=False,
        )
    )
    with TestClient(app, base_url="https://api.example.com") as client:
        response = client.post(f"{prefix()}/register", json={"email": EMAIL, "password": PASSWORD})

    assert response.status_code == 503
    body = response.json()
    assert body["error_code"] == "EMAIL_UNAVAILABLE"
    assert body["message"] == EMAIL_UNAVAILABLE_MESSAGE


def test_a_failed_verification_send_logs_no_sent_event(
    failing_flows: IdentityFlows, caplog: pytest.LogCaptureFixture
) -> None:
    """`email.verification_sent` is written only once the provider accepted the mail."""
    with caplog.at_level("INFO"):
        failing_flows.register(email=EMAIL, password=PASSWORD)

    events = _logged_events(caplog)
    assert "email.send_failed" in events
    assert "email.verification_sent" not in events


def test_a_failed_reset_send_logs_no_requested_event(
    failing_flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, caplog: pytest.LogCaptureFixture
) -> None:
    """A reset whose mail failed is not recorded as a reset that went out."""
    seed_account(hooks, stores)

    with caplog.at_level("INFO"):
        failing_flows.request_password_reset(EMAIL)

    assert "password.reset_requested" not in _logged_events(caplog)


def test_a_sent_reset_logs_its_requested_event(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, caplog: pytest.LogCaptureFixture
) -> None:
    """A reset that went out keeps its event."""
    seed_account(hooks, stores)

    with caplog.at_level("INFO"):
        flows.request_password_reset(EMAIL)

    assert "password.reset_requested" in _logged_events(caplog)


VERIFIED_EMAIL = "verified@example.com"


def _bodies_while_sending_fails(client: TestClient, path: str, addresses: tuple[str, ...]) -> list[tuple[int, Any]]:
    """The status and body, minus the per-request id, that each address gets from `path`."""
    answers: list[tuple[int, Any]] = []
    for address in addresses:
        response = client.post(f"{prefix()}{path}", json={"email": address})
        body = response.json()
        if isinstance(body, dict):
            body.pop("request_id", None)
        answers.append((response.status_code, body))
    return answers


def test_resend_verification_answers_every_address_alike_while_sending_fails(
    failing_client: TestClient, hooks: FakeHooks, stores: IdentityStores, failing_sender: RecordingEmailSender
) -> None:
    """Unknown, unverified and verified addresses get one status and body during an outage."""
    seed_account(hooks, stores)
    seed_account(hooks, stores, email=VERIFIED_EMAIL, user_id="user-verified", email_verified=True)

    answers = _bodies_while_sending_fails(failing_client, VERIFY_REQUEST_PATH, (OTHER_EMAIL, EMAIL, VERIFIED_EMAIL))

    assert answers[0][0] == 200
    assert answers[0] == answers[1] == answers[2]
    assert failing_sender.sent == []


def test_password_reset_answers_every_address_alike_while_sending_fails(
    failing_client: TestClient, hooks: FakeHooks, stores: IdentityStores
) -> None:
    """Unknown, unverified and verified addresses get one status and body during an outage."""
    seed_account(hooks, stores)
    seed_account(hooks, stores, email=VERIFIED_EMAIL, user_id="user-verified", email_verified=True)

    answers = _bodies_while_sending_fails(failing_client, RESET_REQUEST_PATH, (OTHER_EMAIL, EMAIL, VERIFIED_EMAIL))

    assert answers[0] == (200, {"sent": True, "detail": RESET_REQUESTED_MESSAGE})
    assert answers[0] == answers[1] == answers[2]


def test_a_failed_resend_is_logged_as_a_send_failure(
    failing_flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, caplog: pytest.LogCaptureFixture
) -> None:
    """The caller is not told, but the log still records the failed send and no sent event."""
    seed_account(hooks, stores)

    with caplog.at_level("INFO"):
        failing_flows.request_verification(EMAIL)

    events = _logged_events(caplog)
    assert "email.send_failed" in events
    assert "email.verification_sent" not in events


def test_a_failed_send_is_counted_as_a_metric(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    failing_sender: RecordingEmailSender,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """In a deployed environment a failed send writes an `IdentityEmailSendFailed` count."""
    monkeypatch.delenv("TESTING", raising=False)
    settings = make_settings(environment="production")
    flows = IdentityFlows(
        settings, hooks, stores, TokenService(settings, kms), attempts=attempts, email_sender=failing_sender
    )
    seed_account(hooks, stores)

    flows.request_password_reset(EMAIL)

    documents = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    counted = [document for document in documents if EMAIL_SEND_FAILED_METRIC in document]
    assert len(counted) == 1
    assert counted[0]["Purpose"] == "reset_password"
    assert counted[0]["_aws"]["CloudWatchMetrics"][0]["Namespace"] == "WebbPulse/Email"


@pytest.mark.parametrize("address", [OTHER_EMAIL, EMAIL, VERIFIED_EMAIL])
def test_every_resend_and_reset_takes_at_least_the_floor(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    sender: RecordingEmailSender,
    address: str,
) -> None:
    """The unknown-address branch, which sends nothing, is held to the same minimum time."""
    floor = 0.05
    settings = make_settings(email_request_min_seconds=floor)
    flows = IdentityFlows(settings, hooks, stores, TokenService(settings, kms), attempts=attempts, email_sender=sender)
    seed_account(hooks, stores)
    seed_account(hooks, stores, email=VERIFIED_EMAIL, user_id="user-verified", email_verified=True)

    for request in (flows.request_verification, flows.request_password_reset):
        started = time.monotonic()
        request(address)
        assert time.monotonic() - started >= floor


def test_the_floor_defaults_to_one_second() -> None:
    """A product that sets nothing gets the one second floor."""
    assert (
        IdentitySettings(
            environment="test", issuer=ISSUER, audience=AUDIENCE, signing_key_arns=[KEY_A]
        ).email_request_min_seconds
        == 1.0
    )


def test_a_disabled_account_is_never_sent_a_reset_link(
    flows: IdentityFlows,
    hooks: FakeHooks,
    stores: IdentityStores,
    sender: RecordingEmailSender,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A reset request for a barred account mails nothing, raises nothing and is logged."""
    seed_account(hooks, stores)
    sender.clear()
    hooks.refuse = "This account is disabled."

    with caplog.at_level("INFO"):
        flows.request_password_reset(EMAIL)

    assert sender.last_for(EMAIL) is None
    assert "account.refused" in _logged_events(caplog)


def test_the_reset_request_route_answers_identically_for_a_disabled_account(
    client: TestClient, hooks: FakeHooks, stores: IdentityStores
) -> None:
    """The reset request route does not reveal that an address belongs to a disabled account."""
    seed_account(hooks, stores)
    hooks.refuse = "This account is disabled."

    disabled = client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": EMAIL})
    unknown = client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": OTHER_EMAIL})

    assert disabled.status_code == unknown.status_code == 200
    assert disabled.content == unknown.content


def test_an_account_disabled_after_the_link_was_mailed_cannot_reset(
    client: TestClient, flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A live link for a barred account answers exactly as a dead one, is spent, and writes nothing."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_password_reset(EMAIL)
    token = token_from(sender)
    sender.clear()
    path = f"{prefix()}{RESET_CONFIRM_PATH}"
    hooks.refuse = "This account is disabled."

    disabled = client.post(path, json={"token": token, "new_password": "short"})
    unknown = client.post(path, json={"token": "no-such-token", "new_password": "short"})

    assert disabled.status_code == unknown.status_code == 400
    assert disabled.json()["error_code"] == unknown.json()["error_code"] == "INVALID_LINK"
    assert disabled.json()["message"] == unknown.json()["message"]
    assert hooks.verified == []
    assert sender.last_for(EMAIL) is None

    hooks.refuse = ""
    assert flows.login(email=EMAIL, password=PASSWORD).access_token
    with pytest.raises(ConfirmationFailed):
        flows.confirm_password_reset(token=token, new_password=NEW_PASSWORD)


def test_a_reset_link_for_a_deleted_account_is_refused(
    flows: IdentityFlows, hooks: FakeHooks, stores: IdentityStores, sender: RecordingEmailSender
) -> None:
    """A link that outlives its account writes no credential."""
    seed_account(hooks, stores)
    sender.clear()
    flows.request_password_reset(EMAIL)
    before = stores.require_credentials().get(USER_ID, PASSWORD_CREDENTIAL_TYPE)
    hooks.users.clear()

    with pytest.raises(ConfirmationFailed) as caught:
        flows.confirm_password_reset(token=token_from(sender), new_password=NEW_PASSWORD)

    assert caught.value.reason == "account_missing"
    assert stores.require_credentials().get(USER_ID, PASSWORD_CREDENTIAL_TYPE) == before


def test_an_unverified_account_can_reset_where_login_demands_verification(
    hooks: FakeHooks,
    stores: IdentityStores,
    sender: RecordingEmailSender,
    flows: IdentityFlows,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A product that bars unverified logins still lets such an account reset."""

    def verified_only(user: Mapping[str, Any]) -> None:
        """Refuse an account whose address is unverified."""
        if not user.get("email_verified"):
            msg = "Confirm your address first."
            raise AuthenticationRefused(msg, error_code="EMAIL_NOT_VERIFIED")

    seed_account(hooks, stores)
    sender.clear()
    monkeypatch.setattr(hooks, "may_authenticate", verified_only)

    flows.request_password_reset(EMAIL)

    assert flows.confirm_password_reset(token=token_from(sender), new_password=NEW_PASSWORD) == USER_ID


EPHEMERAL_EMAIL = "e2e-run-123@e2e.invalid"


@pytest.mark.parametrize("purpose", ["verify_email", "registration_notice"])
def test_registering_an_ephemeral_address_answers_403_and_never_calls_ses(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    caplog: pytest.LogCaptureFixture,
    purpose: str,
) -> None:
    """A new and a taken e2e address both get the ordinary refusal, one skip event and no send."""
    if purpose == "registration_notice":
        seed_account(hooks, stores, email=EPHEMERAL_EMAIL)
    ses = CapturingSesClient()
    app = FastAPI()
    register_error_handlers(app, error_codes=True)
    app.include_router(
        build_identity_router(
            make_settings(email_verification_required=True),
            hooks,
            stores,
            kms_client=kms,
            attempts=attempts,
            email_sender=SesV2EmailSender(ses, from_address="no-reply@example.com"),
            limiter_enabled=False,
        )
    )
    with caplog.at_level("INFO"), TestClient(app, base_url="https://api.example.com") as client:
        response = client.post(f"{prefix()}/register", json={"email": EPHEMERAL_EMAIL, "password": PASSWORD})

    assert response.status_code == 403
    assert response.json()["error_code"] == "EMAIL_VERIFICATION_REQUIRED"
    assert ses.requests == []
    events = _logged_events(caplog)
    assert "email.ephemeral_skipped" in events
    assert "email.verification_sent" not in events
    assert "email.send_failed" not in events
    skips = [record for record in caplog.records if getattr(record, "event", "") == "email.ephemeral_skipped"]
    assert [getattr(record, "purpose", "") for record in skips] == [purpose]
    assert all(EPHEMERAL_EMAIL not in repr(record.__dict__) for record in skips)


def test_a_reset_for_an_ephemeral_address_never_calls_ses(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The reset mail is skipped and not recorded as one that went out."""
    seed_account(hooks, stores, email=EPHEMERAL_EMAIL)
    ses = CapturingSesClient()
    sender = SesV2EmailSender(ses, from_address="no-reply@example.com")
    flows = verification_required_flows(kms, hooks, stores, attempts, sender)

    with caplog.at_level("INFO"):
        flows.request_password_reset(EPHEMERAL_EMAIL)

    assert ses.requests == []
    events = _logged_events(caplog)
    assert "email.ephemeral_skipped" in events
    assert "password.reset_requested" not in events


def test_an_ordinary_registration_still_reaches_ses(
    kms: FakeKms,
    hooks: FakeHooks,
    stores: IdentityStores,
    attempts: InMemoryLoginAttemptStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A real address is mailed and its sent event is logged."""
    ses = CapturingSesClient()
    sender = SesV2EmailSender(ses, from_address="no-reply@example.com")
    flows = verification_required_flows(kms, hooks, stores, attempts, sender)

    with caplog.at_level("INFO"):
        refusal = register_refusal(flows)

    assert refusal[1] == "EMAIL_VERIFICATION_REQUIRED"
    assert len(ses.requests) == 1
    assert "email.verification_sent" in _logged_events(caplog)


@pytest.mark.parametrize("listed", [None, [], ["unknown"], ["bystander"], ["own"]], ids=str)
@pytest.mark.parametrize("route", ["change", "reset"])
def test_a_new_password_ends_the_accounts_sessions_whatever_the_body_lists(
    client: TestClient,
    hooks: FakeHooks,
    stores: IdentityStores,
    sender: RecordingEmailSender,
    route: str,
    listed: list[str] | None,
) -> None:
    """A change spares only the session it came from, a reset spares none, and no one else is touched."""
    seed_account(hooks, stores)
    refresh_store = stores.refresh_tokens
    assert refresh_store is not None
    sessions = SessionService(make_settings(), refresh_store)
    own, other = (sign_in(client) for _ in range(2))
    bystander = sessions.start_family("someone-else")
    named = {"bystander": bystander.family_id, "own": sessions.family_of(own[1])}
    body: dict[str, object] = {"new_password": NEW_PASSWORD}
    if listed is not None:
        body["family_ids"] = [named.get(name, name) for name in listed]

    if route == "change":
        body["current_password"] = PASSWORD
        answer = client.post(f"{prefix()}/password", json=body, headers={"Authorization": f"Bearer {own[0]}"})
    else:
        sender.clear()
        client.post(f"{prefix()}{RESET_REQUEST_PATH}", json={"email": EMAIL})
        answer = client.post(f"{prefix()}{RESET_CONFIRM_PATH}", json={**body, "token": token_from(sender)})
    assert answer.status_code == 200, answer.text

    still_valid = client.get(f"{prefix()}/sessions", headers={"Authorization": f"Bearer {other[0]}"})
    assert still_valid.status_code == 200, "an access token already issued lasts until it expires"
    refreshes = {
        name: client.post(f"{prefix()}/refresh", headers={"Cookie": f"wp_refresh={token}"}).status_code
        for name, token in (("own", own[1]), ("other", other[1]))
    }
    assert refreshes == {"own": 200 if route == "change" else 401, "other": 401}
    assert sessions.rotate(bystander.token).outcome == "rotated"


def sign_in(client: TestClient) -> tuple[str, str]:
    """Sign in over HTTP, returning the access token and refresh cookie and keeping neither."""
    answer = client.post(f"{prefix()}/login", json={"email": EMAIL, "password": PASSWORD})
    assert answer.status_code == 200, answer.text
    cookie = answer.cookies["wp_refresh"]
    client.cookies.clear()
    return str(answer.json()["access_token"]), cookie
