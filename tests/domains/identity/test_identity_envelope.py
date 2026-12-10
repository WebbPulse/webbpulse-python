"""Tests for `PurposeEnvelope`, the purpose-scoped secret envelope.

The pinned fixtures were sealed by the code products run today: a Standupless builder of
the form `SecretMasterKeyCipher(expand_key(sha256(master), KEY_INFO, 32))`, and the
WebbPulse-Terraform variable cipher around a base64 master key. They must keep opening
unchanged, because those values are at rest in production and are never re-encrypted.
"""

from __future__ import annotations

import base64
import hashlib

import pytest
from pydantic import SecretStr

from webbpulse.identity.crypto import (
    SCHEME_PURPOSE_HKDF,
    SCHEME_SECRET_HKDF,
    EnvelopeDecryptionFailed,
    LegacyExpandedKey,
    LegacyRawKey,
    MasterKeyUnavailable,
    PurposeEnvelope,
    PurposeKey,
    SealedSecret,
    SecretEnvelope,
    SecretMasterKeyCipher,
)
from webbpulse.security import derive_key, expand_key

STUP_MASTER = SecretStr("test-webhook-signing-key")
"""A stand-in for Standupless's `WEBHOOK_SIGNING_KEY`."""

STUP_SLACK = LegacyExpandedKey(key_info=b"standupless.slack-bot-token.v1", seal_purpose="slack_bot_token")
"""The Slack bot token builder's derivation."""

STUP_SEALED = SealedSecret(
    ciphertext="E6qeVs0Rv7Jfe7w4KLF0sGZqhGQvHIbhoTDDqSSC3S4q1A==",
    nonce="z/LV+M52YzSSXae0",
    wrapped_key="6X8d8grrslcvXfnm7K+zUQ==",
    scheme=SCHEME_SECRET_HKDF,
)
"""`xoxb-fixture-token` sealed by the Standupless Slack builder for context `ws1:T123`."""

TF_MASTER = SecretStr(base64.b64encode(bytes(range(32))).decode("ascii"))
"""A stand-in for WebbPulse-Terraform's base64 `variables_master_key`."""

TF_VARIABLES = LegacyRawKey(seal_purpose="terraform-variable")
"""The Terraform variable cipher's derivation."""

TF_ITEM = {
    "secret_ciphertext": "sZWkXx8FoT7U67NIf+F2YhgXvRf2LbUIiywemmzcxVfWIdjZok0=",
    "secret_nonce": "haWHHIrMH5yTDRIR",
    "wrapped_data_key": "lvzXZyEBYeQiiSv7atNdCg==",
    "secret_scheme": SCHEME_SECRET_HKDF,
}
"""`fixture-variable-value` sealed by the Terraform cipher for context `ws-abc#db_password`."""

CURRENT_SEALED = SealedSecret(
    ciphertext="NPb+sQxCrAhBNHSIP0DTbTq8wqOmdErY7w21bJUPOYxP7Q==",
    nonce="McTKYkpr2lgdQnrG",
    wrapped_key="4teYMceZ/71loQakQbRCfw==",
    scheme=SCHEME_PURPOSE_HKDF,
)
"""`xoxb-fixture-token` sealed by the current scheme for purpose `slack-bot-token`, `ws1:T123`."""


def _envelope(info: str = "slack-bot-token") -> PurposeEnvelope:
    """A current-scheme envelope over the Standupless stand-in master key."""
    return PurposeEnvelope.for_purpose(STUP_MASTER, info)


def test_round_trip() -> None:
    """A sealed value opens to the same bytes under the same context."""
    envelope = _envelope()
    sealed = envelope.seal(b"secret-value", context="ws1:conn1")
    assert sealed.scheme == SCHEME_PURPOSE_HKDF
    assert envelope.open(sealed, context="ws1:conn1") == b"secret-value"


def test_each_seal_uses_a_fresh_salt_and_nonce() -> None:
    """Sealing the same plaintext twice gives two different ciphertexts."""
    envelope = _envelope()
    first = envelope.seal(b"same", context="ctx")
    second = envelope.seal(b"same", context="ctx")
    assert first.wrapped_key != second.wrapped_key
    assert first.ciphertext != second.ciphertext


def test_wrong_context_fails() -> None:
    """A value moved to another row does not open."""
    envelope = _envelope()
    sealed = envelope.seal(b"secret-value", context="ws1:conn1")
    with pytest.raises(EnvelopeDecryptionFailed):
        envelope.open(sealed, context="ws1:conn2")


def test_wrong_purpose_fails() -> None:
    """A value sealed for one purpose does not open as another."""
    sealed = _envelope("slack-bot-token").seal(b"secret-value", context="ctx")
    with pytest.raises(EnvelopeDecryptionFailed):
        _envelope("gitlab-access-token").open(sealed, context="ctx")


def test_wrong_prefix_fails() -> None:
    """The info prefix is part of the key, so two products' envelopes never share one."""
    sealed = PurposeEnvelope.for_purpose(STUP_MASTER, "webhook", prefix="webbpulse-terraform/").seal(
        b"secret-value", context="ctx"
    )
    with pytest.raises(EnvelopeDecryptionFailed):
        _envelope("webhook").open(sealed, context="ctx")


def test_wrong_master_fails() -> None:
    """A value does not open under another master key."""
    sealed = _envelope().seal(b"secret-value", context="ctx")
    other = PurposeEnvelope.for_purpose(SecretStr("another-master"), "slack-bot-token")
    with pytest.raises(EnvelopeDecryptionFailed):
        other.open(sealed, context="ctx")


def test_tampered_ciphertext_fails() -> None:
    """A flipped ciphertext byte fails to authenticate."""
    envelope = _envelope()
    sealed = envelope.seal(b"secret-value", context="ctx")
    raw = bytearray(base64.b64decode(sealed.ciphertext))
    raw[0] ^= 1
    tampered = SealedSecret(
        ciphertext=base64.b64encode(bytes(raw)).decode("ascii"),
        nonce=sealed.nonce,
        wrapped_key=sealed.wrapped_key,
        scheme=sealed.scheme,
    )
    with pytest.raises(EnvelopeDecryptionFailed):
        envelope.open(tampered, context="ctx")


def test_current_scheme_is_pinned() -> None:
    """A value sealed by the current scheme today keeps opening in every later release."""
    assert _envelope().open(CURRENT_SEALED, context="ws1:T123") == b"xoxb-fixture-token"


def test_current_scheme_root_key_is_hkdf_of_the_master_not_a_bare_hash() -> None:
    """The root key is HKDF-SHA256 over the master's bytes with info `webbpulse/<purpose>`."""
    root = PurposeKey("webbpulse/slack-bot-token").root_key(STUP_MASTER)
    assert root == derive_key(b"test-webhook-signing-key", "webbpulse/slack-bot-token")
    assert root != STUP_SLACK.root_key(STUP_MASTER)


def test_standupless_ciphertext_opens_unchanged() -> None:
    """A value the current Standupless builder sealed opens through the legacy envelope."""
    envelope = PurposeEnvelope.legacy(STUP_MASTER, STUP_SLACK)
    assert envelope.open(STUP_SEALED, context="ws1:T123") == b"xoxb-fixture-token"


def test_standupless_legacy_envelope_writes_what_the_builder_reads() -> None:
    """A legacy envelope's output opens with the product's own builder, so a rollback is safe."""
    sealed = PurposeEnvelope.legacy(STUP_MASTER, STUP_SLACK).seal(b"new-token", context="ws2:T9")
    builder = SecretMasterKeyCipher(
        expand_key(hashlib.sha256(b"test-webhook-signing-key").digest(), b"standupless.slack-bot-token.v1", 32)
    )
    assert sealed.scheme == SCHEME_SECRET_HKDF
    assert builder.open(sealed, user_id="ws2:T9", purpose="slack_bot_token") == b"new-token"


def test_standupless_legacy_rejects_another_seal_purpose() -> None:
    """The builder's `purpose` stays bound, so a Slack token does not open as a GitLab one."""
    gitlab = LegacyExpandedKey(key_info=b"standupless.slack-bot-token.v1", seal_purpose="gitlab_access_token")
    with pytest.raises(EnvelopeDecryptionFailed):
        PurposeEnvelope.legacy(STUP_MASTER, gitlab).open(STUP_SEALED, context="ws1:T123")


def test_terraform_ciphertext_opens_unchanged() -> None:
    """A variable the current Terraform cipher sealed opens through the legacy envelope."""
    sealed = SealedSecret.from_item(TF_ITEM)
    assert sealed is not None
    envelope = PurposeEnvelope.legacy(TF_MASTER, TF_VARIABLES)
    assert envelope.open(sealed, context="ws-abc#db_password") == b"fixture-variable-value"


def test_terraform_legacy_envelope_writes_what_the_cipher_reads() -> None:
    """A legacy envelope's output opens with `SecretMasterKeyCipher` around the raw master."""
    sealed = PurposeEnvelope.legacy(TF_MASTER, TF_VARIABLES).seal(b"value", context="ws#k")
    cipher = SecretMasterKeyCipher(bytes(range(32)))
    assert cipher.open(sealed, user_id="ws#k", purpose="terraform-variable") == b"value"


def test_read_old_write_new() -> None:
    """With a legacy derivation, old values still open and new ones use the current scheme."""
    envelope = PurposeEnvelope.for_purpose(STUP_MASTER, "slack-bot-token", legacy=STUP_SLACK)
    assert envelope.open(STUP_SEALED, context="ws1:T123") == b"xoxb-fixture-token"
    fresh = envelope.seal(b"rotated", context="ws1:T123")
    assert fresh.scheme == SCHEME_PURPOSE_HKDF
    assert envelope.open(fresh, context="ws1:T123") == b"rotated"


def test_scheme_not_readable_fails() -> None:
    """An envelope without the legacy derivation refuses a legacy value, and the reverse."""
    with pytest.raises(EnvelopeDecryptionFailed, match="scheme"):
        _envelope().open(STUP_SEALED, context="ws1:T123")
    with pytest.raises(EnvelopeDecryptionFailed, match="scheme"):
        PurposeEnvelope.legacy(STUP_MASTER, STUP_SLACK).open(CURRENT_SEALED, context="ws1:T123")


def test_master_source_is_read_on_use_not_construction() -> None:
    """Building an envelope reads no key, and each call reads the current one."""
    calls: list[int] = []

    def source() -> SecretStr | None:
        """Count the read and return the master key."""
        calls.append(1)
        return STUP_MASTER

    envelope = PurposeEnvelope.for_purpose(source, "slack-bot-token")
    assert calls == []
    sealed = envelope.seal(b"v", context="ctx")
    assert envelope.open(sealed, context="ctx") == b"v"
    assert len(calls) == 2


@pytest.mark.parametrize("missing", [None, SecretStr("")])
def test_missing_master_raises_a_named_error(missing: SecretStr | None) -> None:
    """No master key fails by name on both seal and open, never falling back to plaintext."""
    envelope = PurposeEnvelope.for_purpose(lambda: missing, "slack-bot-token")
    with pytest.raises(MasterKeyUnavailable):
        envelope.seal(b"v", context="ctx")
    with pytest.raises(MasterKeyUnavailable):
        envelope.open(CURRENT_SEALED, context="ws1:T123")


@pytest.mark.parametrize("master", ["not base64!", base64.b64encode(b"short").decode("ascii")])
def test_unusable_raw_master_raises_a_named_error(master: str) -> None:
    """A raw master key that is not 32 base64-encoded bytes is unavailable, not a crash."""
    envelope = PurposeEnvelope.legacy(SecretStr(master), TF_VARIABLES)
    with pytest.raises(MasterKeyUnavailable):
        envelope.seal(b"v", context="ctx")


def test_empty_context_is_refused() -> None:
    """A value bound to nothing is a caller bug."""
    envelope = _envelope()
    with pytest.raises(ValueError, match="context"):
        envelope.seal(b"v", context="")
    with pytest.raises(ValueError, match="context"):
        envelope.open(CURRENT_SEALED, context="")


def test_empty_purpose_is_refused() -> None:
    """An envelope with no purpose would share the prefix's key with every other."""
    with pytest.raises(ValueError, match="purpose"):
        PurposeEnvelope.for_purpose(STUP_MASTER, "")


def test_duplicate_schemes_are_refused() -> None:
    """Two readable derivations for one stored scheme would make open ambiguous."""
    with pytest.raises(ValueError, match="scheme"):
        PurposeEnvelope(STUP_MASTER, write=STUP_SLACK, read=[TF_VARIABLES])


def test_envelope_meets_the_secret_envelope_interface() -> None:
    """A caller can hold the key-source-agnostic interface rather than the class."""
    envelope: SecretEnvelope = _envelope()
    assert envelope.open(envelope.seal(b"v", context="ctx"), context="ctx") == b"v"


def test_fields_round_trip() -> None:
    """`to_fields` writes the prefixed attribute set and `from_fields` reads it back."""
    fields = STUP_SEALED.to_fields("token")
    assert fields == {
        "token_ciphertext": STUP_SEALED.ciphertext,
        "token_nonce": STUP_SEALED.nonce,
        "token_salt": STUP_SEALED.wrapped_key,
        "token_scheme": SCHEME_SECRET_HKDF,
    }
    assert SealedSecret.from_fields(fields, "token") == STUP_SEALED


@pytest.mark.parametrize("dropped", ["token_ciphertext", "token_nonce", "token_salt", "token_scheme"])
def test_from_fields_with_a_missing_part_is_none(dropped: str) -> None:
    """A half-written row reads as no sealed value rather than raising."""
    fields = STUP_SEALED.to_fields("token")
    del fields[dropped]
    assert SealedSecret.from_fields(fields, "token") is None


def test_fields_refuse_an_empty_prefix() -> None:
    """An empty stem would write bare `_ciphertext` attributes."""
    with pytest.raises(ValueError, match="prefix"):
        STUP_SEALED.to_fields("")
    with pytest.raises(ValueError, match="prefix"):
        SealedSecret.from_fields({}, "")
