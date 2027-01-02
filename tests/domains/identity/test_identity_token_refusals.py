"""Tests for the tokens `TokenService` refuses to mint or verify, and the hooks a product must supply."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import jwt
import pytest

from webbpulse.identity import (
    BaseIdentityHooks,
    HookNotImplemented,
    IdentitySettings,
    InvalidToken,
    KmsSigner,
    TokenService,
)
from webbpulse.testing import FakeKms

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
ISSUER = "https://api.staging.example.com/api/auth"
AUDIENCE = "webbpulse-staging"
SUBJECT = "user-abc"
HMAC_KEY = "an-hmac-key-long-enough-for-hs256-use"


@pytest.fixture
def settings() -> IdentitySettings:
    """The minimal identity settings for a staging issuer.

    Returns:
        The settings.
    """
    return IdentitySettings(environment="test", issuer=ISSUER, audience=AUDIENCE, signing_key_arns=[KEY_A])


@pytest.fixture
def tokens(settings: IdentitySettings, fake_kms: FakeKms) -> TokenService:
    """A token service signing through a local KMS stand-in.

    Args:
        settings: The identity settings.
        fake_kms: The KMS stand-in.

    Returns:
        The token service.
    """
    return TokenService(settings, fake_kms)


class TestMinting:
    """Subjects and lifetimes a token may not be minted with."""

    @pytest.mark.parametrize("subject", ["", "   ", "\t\n"])
    def test_a_blank_subject_is_refused_before_signing(
        self, tokens: TokenService, fake_kms: FakeKms, monkeypatch: pytest.MonkeyPatch, subject: str
    ) -> None:
        """A token that names nobody is never signed.

        Args:
            tokens: The token service.
            fake_kms: The KMS stand-in behind it.
            monkeypatch: Replaces the signing call.
            subject: The blank subject to request.
        """
        signed: list[dict[str, Any]] = []
        monkeypatch.setattr(fake_kms, "sign", lambda **kwargs: signed.append(kwargs))

        with pytest.raises(ValueError, match="needs a subject"):
            tokens.mint_access_token(subject)
        assert signed == []

    def test_a_subject_is_signed_as_given(self, tokens: TokenService) -> None:
        """An ordinary subject comes back as the token's `sub`."""
        assert tokens.verify_access_token(tokens.mint_access_token(SUBJECT))["sub"] == SUBJECT

    @pytest.mark.parametrize("ttl", [timedelta(0), timedelta(days=1)])
    def test_an_out_of_range_lifetime_is_refused(self, tokens: TokenService, ttl: timedelta) -> None:
        """A token must live for some time and no longer than the cap a logout relies on.

        Args:
            tokens: The token service.
            ttl: The lifetime to request.
        """
        with pytest.raises(ValueError, match="access token lifetime must be positive"):
            tokens.mint_access_token(SUBJECT, ttl=ttl)


class TestVerification:
    """Tokens `verify_access_token`, `verify_mfa_ticket` and `verify_second_factor_ticket` refuse."""

    def test_a_token_with_no_kid_is_refused(self, tokens: TokenService) -> None:
        """Without a `kid` there is no key to select."""
        token = jwt.encode({"sub": SUBJECT}, HMAC_KEY, algorithm="HS256")
        with pytest.raises(InvalidToken, match="carries no kid"):
            tokens.verify_access_token(token)

    def test_a_token_with_another_algorithm_is_refused(self, tokens: TokenService) -> None:
        """Only RS256 is accepted, so an HMAC token cannot pose as one signed by the key."""
        token = jwt.encode({"sub": SUBJECT}, HMAC_KEY, algorithm="HS256", headers={"kid": "any"})
        with pytest.raises(InvalidToken, match="unexpected alg 'HS256'"):
            tokens.verify_access_token(token)

    def test_a_token_past_its_expiry_at_the_given_time_is_refused(self, tokens: TokenService) -> None:
        """A caller's clock is honoured, so a replayed check at a later instant fails."""
        issued_at = int(time.time())
        token = tokens.mint_access_token(SUBJECT, now=issued_at)
        later = issued_at + int(timedelta(hours=2).total_seconds())
        with pytest.raises(InvalidToken, match="token has expired"):
            tokens.verify_access_token(token, now=later)

    def test_an_mfa_ticket_with_no_jti_is_refused(self, tokens: TokenService) -> None:
        """A ticket with no `jti` could be redeemed more than once."""
        ticket = tokens.mint_mfa_ticket(SUBJECT, factors=["pwd"], jti="")
        with pytest.raises(InvalidToken, match="carries no jti"):
            tokens.verify_mfa_ticket(ticket)

    def test_an_mfa_audience_token_of_another_type_is_refused(
        self, tokens: TokenService, settings: IdentitySettings, fake_kms: FakeKms
    ) -> None:
        """A token is a ticket only when its `typ` says so, whatever its audience.

        Args:
            tokens: The token service.
            settings: The identity settings.
            fake_kms: The KMS stand-in that holds the signing key.
        """
        issued_at = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "sub": SUBJECT,
            "aud": settings.mfa_ticket_audience,
            "iat": issued_at,
            "exp": issued_at + 60,
            "jti": "ticket-1",
            "typ": "at+jwt",
        }
        token = KmsSigner(fake_kms, KEY_A).encode(claims)
        with pytest.raises(InvalidToken, match="expected typ"):
            tokens.verify_mfa_ticket(token)

    def test_both_ticket_verifiers_return_the_same_claims(self, tokens: TokenService) -> None:
        """`verify_second_factor_ticket` and `verify_mfa_ticket` accept a ticket alike."""
        ticket = tokens.mint_mfa_ticket(SUBJECT, factors=["pwd"], jti="ticket-2")
        claims = tokens.verify_second_factor_ticket(ticket)
        assert claims["jti"] == "ticket-2"
        assert claims["sub"] == SUBJECT
        assert tokens.verify_mfa_ticket(ticket) == claims

    def test_the_second_factor_verifier_refuses_an_access_token(self, tokens: TokenService) -> None:
        """An access token is not a ticket under either name."""
        with pytest.raises(InvalidToken):
            tokens.verify_second_factor_ticket(tokens.mint_access_token(SUBJECT))


@pytest.mark.parametrize(
    ("hook", "call"),
    [
        ("load_user_by_id", lambda hooks: hooks.load_user_by_id(SUBJECT)),
        ("load_user_by_email", lambda hooks: hooks.load_user_by_email("person@example.com")),
        ("may_authenticate", lambda hooks: hooks.may_authenticate({"id": SUBJECT})),
        ("create_user", lambda hooks: hooks.create_user(email="person@example.com", attributes={})),
        ("mark_email_verified", lambda hooks: hooks.mark_email_verified(SUBJECT)),
        ("delete_user", lambda hooks: hooks.delete_user(SUBJECT)),
        ("user_repository", lambda hooks: hooks.user_repository()),
        ("change_email", lambda hooks: hooks.change_email(SUBJECT, "new@example.com")),
    ],
)
def test_an_unimplemented_hook_names_itself(hook: str, call: Callable[[BaseIdentityHooks], object]) -> None:
    """A flow that reaches a hook the product never wrote fails naming that hook.

    Args:
        hook: The hook's name.
        call: Invokes the hook on a bare hooks object.
    """
    with pytest.raises(HookNotImplemented, match=repr(hook)):
        call(BaseIdentityHooks())
