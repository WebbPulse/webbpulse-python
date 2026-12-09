"""Tests for audience-bound unsubscribe tokens and the one-click unsubscribe headers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from webbpulse.email_unsubscribe import (
    LIST_ID_CLAIM,
    ONE_CLICK_POST,
    UNSUBSCRIBE_AUDIENCE,
    ClaimValue,
    UnsubscribeGrant,
    UnsubscribeTokenError,
    UnsubscribeTokenExpired,
    UnsubscribeTokenInvalid,
    list_unsubscribe_headers,
    mint_unsubscribe_token,
    read_unsubscribe_token,
)
from webbpulse.security import ExpiredToken, InvalidToken, TokenError, create_token, decode_token

SECRET = "test-signing-key-of-a-sensible-length-0123456789"
TTL = timedelta(days=60)


def _mint() -> str:
    """A token for `user-1` on `price-alerts`, signed with `SECRET`."""
    return mint_unsubscribe_token("user-1", "price-alerts", secret=SECRET, ttl=TTL)


def test_a_minted_token_round_trips_to_its_grant() -> None:
    grant = read_unsubscribe_token(_mint(), secret=SECRET)
    assert isinstance(grant, UnsubscribeGrant)
    assert grant.subject == "user-1"
    assert grant.list_id == "price-alerts"
    assert grant.claims == {}
    assert grant.expires_at > datetime.now(UTC)


def test_the_expiry_is_the_issue_time_plus_the_ttl() -> None:
    issued = datetime.now(UTC).replace(microsecond=0)
    token = mint_unsubscribe_token("user-1", "digest", secret=SECRET, ttl=TTL, now=issued)
    assert read_unsubscribe_token(token, secret=SECRET).expires_at == issued + TTL


def test_extra_claims_round_trip() -> None:
    extra: dict[str, ClaimValue] = {"ws": "workspace-9", "rst": {"labels": ["a", "b"], "on": True}}
    token = mint_unsubscribe_token("user-1", "issue-updates", secret=SECRET, ttl=TTL, claims=extra)
    assert read_unsubscribe_token(token, secret=SECRET).claims == extra


def test_the_token_carries_the_fixed_audience_and_the_list_claim() -> None:
    claims = decode_token(_mint(), SECRET, audience=UNSUBSCRIBE_AUDIENCE)
    assert claims["aud"] == UNSUBSCRIBE_AUDIENCE
    assert claims[LIST_ID_CLAIM] == "price-alerts"
    assert claims["sub"] == "user-1"


def test_an_access_token_without_an_audience_is_refused() -> None:
    access = create_token({"sub": "user-1", "purpose": "price_alert_unsubscribe"}, SECRET, expires_in=TTL)
    with pytest.raises(UnsubscribeTokenInvalid):
        read_unsubscribe_token(access, secret=SECRET)


def test_an_access_token_with_a_product_audience_is_refused() -> None:
    access = create_token(
        {"sub": "user-1", LIST_ID_CLAIM: "price-alerts"}, SECRET, expires_in=TTL, audience="carmodpicker"
    )
    with pytest.raises(UnsubscribeTokenInvalid):
        read_unsubscribe_token(access, secret=SECRET)


def test_an_unsubscribe_token_is_refused_by_an_access_decoder_with_no_audience() -> None:
    with pytest.raises(InvalidToken):
        decode_token(_mint(), SECRET)


def test_an_unsubscribe_token_is_refused_by_an_access_decoder_with_a_product_audience() -> None:
    with pytest.raises(InvalidToken):
        decode_token(_mint(), SECRET, audience="standupless")


def test_an_expired_token_raises_the_expired_error() -> None:
    issued = datetime.now(UTC) - timedelta(days=61)
    token = mint_unsubscribe_token("user-1", "price-alerts", secret=SECRET, ttl=TTL, now=issued)
    with pytest.raises(UnsubscribeTokenExpired) as caught:
        read_unsubscribe_token(token, secret=SECRET)
    assert isinstance(caught.value, ExpiredToken)
    assert isinstance(caught.value, UnsubscribeTokenError)


def test_a_tampered_token_is_refused() -> None:
    header, payload, signature = _mint().split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    with pytest.raises(UnsubscribeTokenInvalid):
        read_unsubscribe_token(f"{header}.{payload}.{flipped}", secret=SECRET)


def test_a_token_signed_with_another_key_is_refused() -> None:
    token = mint_unsubscribe_token("user-1", "price-alerts", secret="another-key-entirely-0123456789abcdef", ttl=TTL)
    with pytest.raises(UnsubscribeTokenInvalid):
        read_unsubscribe_token(token, secret=SECRET)


def test_a_token_missing_the_list_claim_is_refused() -> None:
    token = create_token({"sub": "user-1"}, SECRET, expires_in=TTL, audience=UNSUBSCRIBE_AUDIENCE)
    with pytest.raises(UnsubscribeTokenInvalid):
        read_unsubscribe_token(token, secret=SECRET)


def test_a_token_with_a_non_string_list_claim_is_refused() -> None:
    token = create_token({"sub": "user-1", LIST_ID_CLAIM: 7}, SECRET, expires_in=TTL, audience=UNSUBSCRIBE_AUDIENCE)
    with pytest.raises(UnsubscribeTokenInvalid):
        read_unsubscribe_token(token, secret=SECRET)


def test_garbage_is_refused_as_a_token_error() -> None:
    with pytest.raises(TokenError):
        read_unsubscribe_token("not-a-jwt", secret=SECRET)


@pytest.mark.parametrize("subject, list_id", [("", "price-alerts"), ("user-1", "")])
def test_minting_requires_a_subject_and_a_list(subject: str, list_id: str) -> None:
    with pytest.raises(ValueError):
        mint_unsubscribe_token(subject, list_id, secret=SECRET, ttl=TTL)


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1)])
def test_minting_requires_a_positive_ttl(ttl: timedelta) -> None:
    with pytest.raises(ValueError):
        mint_unsubscribe_token("user-1", "price-alerts", secret=SECRET, ttl=ttl)


@pytest.mark.parametrize("name", ["aud", "sub", "exp", LIST_ID_CLAIM])
def test_extra_claims_cannot_override_reserved_ones(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        mint_unsubscribe_token("user-1", "price-alerts", secret=SECRET, ttl=TTL, claims={name: "x"})


def test_one_click_headers_bracket_the_url_and_mark_it_one_click() -> None:
    url = "https://api.example.com/unsubscribe?token=abc.def.ghi"
    assert list_unsubscribe_headers(url) == {
        "List-Unsubscribe": f"<{url}>",
        "List-Unsubscribe-Post": ONE_CLICK_POST,
    }
    assert ONE_CLICK_POST == "List-Unsubscribe=One-Click"


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com/unsubscribe",
        "mailto:unsubscribe@example.com",
        "/unsubscribe?token=x",
        "https:///unsubscribe",
        "https://api.example.com/u?t=x>, <https://evil.example",
        "https://api.example.com/u\r\nBcc: victim@example.com",
    ],
)
def test_one_click_headers_refuse_a_url_that_is_not_plain_https(url: str) -> None:
    with pytest.raises(ValueError):
        list_unsubscribe_headers(url)
