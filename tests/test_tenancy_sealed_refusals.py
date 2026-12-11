"""Tests for the malformed envelopes, sealed secrets and sealed objects `webbpulse.tenancy.sealed` refuses."""

from __future__ import annotations

import json
from decimal import Decimal

import pytest

from webbpulse.tenancy.sealed import (
    Envelope,
    InvalidEnvelope,
    LocalKeyProvider,
    SealedObject,
    SealedSecret,
    encryption_context,
    kek_key_id,
    seal_object,
    seal_secret,
)

ORG = "01M9CSTD79807C31CYYGK897N9"
OTHER_ORG = "01M9CXXND7YSGM5B902176N6F0"
KEK = bytes(range(64, 96))
NONCE = bytes(12)
TAG = bytes(16)
CONTEXT = encryption_context(ORG, product="watchlamp", purpose="vcs_token")


@pytest.fixture
def kek() -> LocalKeyProvider:
    """A data-key provider over a fixed KEK, version 1.

    Returns:
        The provider.
    """
    return LocalKeyProvider(KEK, key_id=kek_key_id(ORG, 1))


@pytest.fixture
def stored_item(kek: LocalKeyProvider) -> dict[str, object]:
    """A freshly sealed secret in its DynamoDB map form.

    Args:
        kek: The provider to seal under.

    Returns:
        The item.
    """
    return seal_secret(kek, ORG, b"value", context=CONTEXT).to_item()


def test_an_envelope_with_no_wrapped_key_is_refused() -> None:
    """No provider can open a value whose data key was never stored."""
    with pytest.raises(InvalidEnvelope, match="wrapped key is empty"):
        Envelope(key_id="kek", wrapped_key=b"", nonce=NONCE, ciphertext=TAG)


@pytest.mark.parametrize("value", ["v1.A.A.A.A", "v1.$$.AA.AA.AA"])
def test_an_envelope_attribute_that_is_not_url_safe_base64_is_refused(value: str) -> None:
    """A stored attribute that cannot be decoded is reported as an invalid envelope.

    Args:
        value: The malformed attribute.
    """
    with pytest.raises(InvalidEnvelope, match="not URL-safe base64"):
        Envelope.from_attribute(value)


def test_a_kek_key_id_refuses_an_org_with_a_slash() -> None:
    """A slash in the org would make the key id parse back to a different org."""
    with pytest.raises(ValueError, match="must not contain '/'"):
        kek_key_id("org/evil", 1)


@pytest.mark.parametrize(
    ("kid", "wk", "match"),
    [("", b"wrapped", "kid is empty"), ("kek", b"", "wk is empty")],
)
def test_a_sealed_secret_header_with_an_empty_field_is_refused(kid: str, wk: bytes, match: str) -> None:
    """A secret with no key id or no wrapped key could never be opened.

    Args:
        kid: The key id to build with.
        wk: The wrapped key to build with.
        match: A fragment of the expected error message.
    """
    with pytest.raises(InvalidEnvelope, match=match):
        SealedSecret(kid=kid, wk=wk, iv=NONCE, ct=TAG, ctx=CONTEXT)


def test_a_sealed_secret_shorter_than_its_tag_is_refused() -> None:
    """A ciphertext with no room for the GCM tag cannot authenticate."""
    with pytest.raises(InvalidEnvelope, match="shorter than a GCM tag"):
        SealedSecret(kid="kek", wk=b"wrapped", iv=NONCE, ct=b"short", ctx=CONTEXT)


def test_a_sealed_secret_names_the_org_its_context_binds() -> None:
    """The org a secret belongs to is read from its encryption context."""
    assert SealedSecret(kid="kek", wk=b"wrapped", iv=NONCE, ct=TAG, ctx=CONTEXT).org_id == ORG


def test_sealing_under_a_context_for_another_org_is_refused(kek: LocalKeyProvider) -> None:
    """A caller cannot seal a value for one org under another org's context."""
    with pytest.raises(ValueError, match="must carry org_id"):
        seal_secret(kek, OTHER_ORG, b"value", context=CONTEXT)


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("wk", "not-binary", "field 'wk' is not binary"),
        ("v", True, "field 'v' is not an integer"),
        ("v", Decimal("1.5"), "field 'v' is not an integer"),
        ("ctx", "not-a-map", "field 'ctx' is not a map"),
        ("ctx", {"org_id": 7}, "must map strings to strings"),
    ],
)
def test_a_malformed_stored_item_is_refused(
    stored_item: dict[str, object], field: str, value: object, match: str
) -> None:
    """Each field read back from DynamoDB is checked for its type.

    Args:
        stored_item: A well-formed stored item to corrupt.
        field: The field to replace.
        value: The malformed value.
        match: A fragment of the expected error message.
    """
    stored_item[field] = value
    with pytest.raises(InvalidEnvelope, match=match):
        SealedSecret.from_item(stored_item)


def test_non_canonical_base64_in_json_is_refused(kek: LocalKeyProvider) -> None:
    """Two spellings of one value would let a stored secret change without its bytes changing."""
    decoded = json.loads(seal_secret(kek, ORG, b"value", context=CONTEXT).to_json())
    decoded["wk"] = "AB=="
    with pytest.raises(InvalidEnvelope, match="not canonical base64"):
        SealedSecret.from_json(json.dumps(decoded))


def test_a_sealed_object_shorter_than_a_nonce_and_tag_is_refused() -> None:
    """A body with no room for its nonce and tag cannot be opened."""
    with pytest.raises(InvalidEnvelope, match="shorter than a nonce and a GCM tag"):
        SealedObject(kid="kek", wk=b"wrapped", body=b"short", ctx=CONTEXT)


def test_a_sealed_object_names_the_org_its_context_binds(kek: LocalKeyProvider) -> None:
    """The org an object belongs to is read from its encryption context."""
    assert seal_object(kek, ORG, b"body", context=CONTEXT).org_id == ORG


def test_a_non_ascii_object_header_is_refused() -> None:
    """S3 user metadata is ASCII, so a header that is not cannot be uploaded."""
    sealed = SealedObject(kid="kek", wk=b"wrapped", body=NONCE + TAG, ctx={**CONTEXT, "purpose": "café"})
    with pytest.raises(InvalidEnvelope, match="must be ASCII"):
        sealed.metadata()
