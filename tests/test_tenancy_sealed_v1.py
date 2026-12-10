"""Tests for SealedSecret v1 and `SealedObject` in `webbpulse.tenancy.sealed`.

The pinned vectors fix the SealedSecret v1 and sealed-object encodings. Every product and
Omnissiah's vendored copy must read the same bytes, so a change that breaks a vector is a
wire-format break, not a test to update.
"""

from __future__ import annotations

import base64
import json
from dataclasses import replace
from decimal import Decimal

import pytest
from boto3.dynamodb.types import Binary

from webbpulse.tenancy.sealed import (
    SEALED_OBJECT_METADATA_KEY,
    EnvelopeOpenFailed,
    InvalidEnvelope,
    LocalKeyProvider,
    SealedObject,
    SealedSecret,
    check_key_id_org,
    encryption_context,
    kek_key_id,
    open_object,
    open_secret,
    parse_kek_key_id,
    seal_object,
    seal_secret,
)

ORG = "01M9CSTD79807C31CYYGK897N9"
OTHER_ORG = "01M9CXXND7YSGM5B902176N6F0"
PRODUCT = "watchlamp"

VECTOR_KEK = bytes(range(64, 96))
"""The fixed org KEK, version 1, both vectors were sealed under."""

VECTOR_SECRET_PLAINTEXT = b"ghp_vector-token"
VECTOR_SECRET_CONTEXT = {"org_id": ORG, "product": PRODUCT, "purpose": "vcs_token"}
VECTOR_SECRET_JSON = (
    '{"alg":"AES-256-GCM","ct":"3xGXiZYK9OtgxM0nWlr13lh5d64U2ZfnDFDTgX4gyDk=",'
    '"ctx":{"org_id":"01M9CSTD79807C31CYYGK897N9","product":"watchlamp","purpose":"vcs_token"},'
    '"iv":"SktMTU5PUFFSU1RV","kid":"kek/01M9CSTD79807C31CYYGK897N9/1","v":1,'
    '"wk":"JSYnKCkqKywtLi8wpWzz1qhnkz0EsyxGennzMET+/tkZj8Z4tvjS9lc+cjVPHGdiCBHyqr5NGqKuGflJ"}'
)
"""`VECTOR_SECRET_PLAINTEXT` as SealedSecret v1 JSON, sealed for `ORG` under `VECTOR_KEK`."""

VECTOR_OBJECT_PLAINTEXT = b"archive-bytes"
VECTOR_OBJECT_CONTEXT = {"org_id": ORG, "product": PRODUCT, "purpose": "archive"}
VECTOR_OBJECT_BODY = bytes.fromhex("b9babbbcbdbebfc0c1c2c3c477e6eeb62dfda33ae8fb47dafaa70bb832499d85e6f4cdfd2e7fd655bd")
VECTOR_OBJECT_HEADER = (
    '{"alg":"AES-256-GCM",'
    '"ctx":{"org_id":"01M9CSTD79807C31CYYGK897N9","product":"watchlamp","purpose":"archive"},'
    '"kid":"kek/01M9CSTD79807C31CYYGK897N9/1","v":1,'
    '"wk":"lJWWl5iZmpucnZ6fMPzLagzlcc2gKjWYTdTEdCx1NyhR66FnncTjKuXU4fmOcd+UApo6BqqsUHhM0dmZ"}'
)
"""The `x-amz-meta-wp-sealed` header of `VECTOR_OBJECT_PLAINTEXT` sealed under `VECTOR_KEK`."""


@pytest.fixture
def kek() -> LocalKeyProvider:
    """A data-key provider over the vector KEK, version 1."""
    return LocalKeyProvider(VECTOR_KEK, key_id=kek_key_id(ORG, 1))


def context(purpose: str = "vcs_token", org_id: str = ORG) -> dict[str, str]:
    """A product encryption context."""
    return encryption_context(org_id, product=PRODUCT, purpose=purpose)


def test_secret_vector_opens(kek: LocalKeyProvider) -> None:
    """The pinned SealedSecret v1 opens to its plaintext."""
    sealed = SealedSecret.from_json(VECTOR_SECRET_JSON)
    assert open_secret(kek, ORG, sealed, context=VECTOR_SECRET_CONTEXT) == VECTOR_SECRET_PLAINTEXT


def test_secret_vector_encoding_is_pinned() -> None:
    """Decoding and re-encoding the vector reproduces it byte for byte."""
    sealed = SealedSecret.from_json(VECTOR_SECRET_JSON)
    assert (sealed.v, sealed.alg, sealed.kid) == (1, "AES-256-GCM", f"kek/{ORG}/1")
    assert len(sealed.iv) == 12
    assert sealed.to_json() == VECTOR_SECRET_JSON


def test_object_vector_opens(kek: LocalKeyProvider) -> None:
    """The pinned sealed object opens from its body and metadata."""
    obj = SealedObject.from_metadata(VECTOR_OBJECT_BODY, {SEALED_OBJECT_METADATA_KEY: VECTOR_OBJECT_HEADER})
    assert obj.metadata() == {SEALED_OBJECT_METADATA_KEY: VECTOR_OBJECT_HEADER}
    assert open_object(kek, ORG, obj, context=VECTOR_OBJECT_CONTEXT) == VECTOR_OBJECT_PLAINTEXT


def test_secrets_round_trip(kek: LocalKeyProvider) -> None:
    """A fresh seal opens, through JSON and through a DynamoDB item."""
    sealed = seal_secret(kek, ORG, b"v", context=context())
    assert open_secret(kek, ORG, SealedSecret.from_json(sealed.to_json()), context=context()) == b"v"
    assert open_secret(kek, ORG, SealedSecret.from_item(sealed.to_item()), context=context()) == b"v"


def test_items_read_back_from_dynamodb_types(kek: LocalKeyProvider) -> None:
    """Items read from DynamoDB carry `Binary` bytes and a `Decimal` version."""
    sealed = seal_secret(kek, ORG, b"v", context=context())
    item = sealed.to_item()
    stored: dict[str, object] = {
        name: Binary(value) if isinstance(value, bytes) else value for name, value in item.items()
    }
    stored["v"] = Decimal(sealed.v)
    assert SealedSecret.from_item(stored) == sealed


def test_each_seal_is_fresh(kek: LocalKeyProvider) -> None:
    """Two seals of one value share no data key wrap, nonce or ciphertext."""
    first = seal_secret(kek, ORG, b"v", context=context())
    second = seal_secret(kek, ORG, b"v", context=context())
    assert first.wk != second.wk
    assert first.iv != second.iv
    assert first.ct != second.ct


def test_another_org_is_refused(kek: LocalKeyProvider) -> None:
    """Another org cannot open, whether by its own context or by relabelling the value."""
    sealed = seal_secret(kek, ORG, b"v", context=context())
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(kek, OTHER_ORG, sealed, context=context(org_id=OTHER_ORG))
    relabelled = replace(sealed, ctx=context(org_id=OTHER_ORG))
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(kek, OTHER_ORG, relabelled, context=context(org_id=OTHER_ORG))


def test_a_stored_context_that_differs_is_refused(kek: LocalKeyProvider) -> None:
    """The caller's context must equal the stored one."""
    sealed = seal_secret(kek, ORG, b"v", context=context())
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(kek, ORG, sealed, context=context("webhook_secret"))
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(kek, ORG, replace(sealed, ctx=context("webhook_secret")), context=context("webhook_secret"))


def test_tampering_is_refused(kek: LocalKeyProvider) -> None:
    """A changed ciphertext or wrapped key does not open."""
    sealed = seal_secret(kek, ORG, b"value", context=context())
    flipped = bytes([sealed.ct[0] ^ 1]) + sealed.ct[1:]
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(kek, ORG, replace(sealed, ct=flipped), context=context())
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(kek, ORG, replace(sealed, wk=sealed.wk[:-1] + bytes([sealed.wk[-1] ^ 1])), context=context())


def test_an_unknown_version_is_refused() -> None:
    """Readers reject any version but 1, at construction and from storage."""
    with pytest.raises(InvalidEnvelope):
        SealedSecret.from_json(VECTOR_SECRET_JSON.replace('"v":1', '"v":2'))
    sealed = SealedSecret.from_json(VECTOR_SECRET_JSON)
    with pytest.raises(InvalidEnvelope):
        replace(sealed, v=2)
    with pytest.raises(InvalidEnvelope):
        replace(sealed, alg="AES-128-GCM")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "[]",
        "not json",
        VECTOR_SECRET_JSON.replace('"iv":"SktMTU5PUFFSU1RV"', '"iv":"SktM"'),
        VECTOR_SECRET_JSON.replace('"kid":"kek/01M9CSTD79807C31CYYGK897N9/1",', ""),
        VECTOR_SECRET_JSON.replace('"ctx":{"org_id":"01M9CSTD79807C31CYYGK897N9",', '"ctx":{'),
        VECTOR_SECRET_JSON.replace('"v":1', '"v":true'),
        VECTOR_SECRET_JSON.replace('"wk":"', '"wk":"*'),
    ],
)
def test_malformed_json_is_refused(value: str) -> None:
    """Anything but a complete, well-typed v1 document is `InvalidEnvelope`."""
    with pytest.raises(InvalidEnvelope):
        SealedSecret.from_json(value)


def test_objects_round_trip(kek: LocalKeyProvider) -> None:
    """A sealed object opens from what S3 hands back."""
    obj = seal_object(kek, ORG, b"body", context=context("archive"))
    back = SealedObject.from_metadata(obj.body, obj.metadata())
    assert open_object(kek, ORG, back, context=context("archive")) == b"body"
    with pytest.raises(EnvelopeOpenFailed):
        open_object(kek, OTHER_ORG, back, context=context("archive", OTHER_ORG))


def test_object_metadata_must_be_present() -> None:
    """A body without its header is not a sealed object."""
    with pytest.raises(InvalidEnvelope):
        SealedObject.from_metadata(VECTOR_OBJECT_BODY, {})


def test_kek_key_ids_round_trip() -> None:
    """`kek/<org_id>/<version>` names one org's KEK version."""
    assert kek_key_id(ORG, 3) == f"kek/{ORG}/3"
    assert parse_kek_key_id(f"kek/{ORG}/3") == (ORG, 3)
    for bad in ("kek/", f"kek/{ORG}/0", f"kek/{ORG}/x", f"kek/{ORG}", "local"):
        with pytest.raises(InvalidEnvelope):
            parse_kek_key_id(bad)


def test_kek_key_ids_stay_within_four_digits() -> None:
    """Versions run 1 to 9999, as the key store pads them; longer ones are refused, not crashed on."""
    assert parse_kek_key_id(f"kek/{ORG}/9999") == (ORG, 9999)
    for bad in (f"kek/{ORG}/10000", f"kek/{ORG}/{'9' * 5000}"):
        with pytest.raises(InvalidEnvelope):
            parse_kek_key_id(bad)
        with pytest.raises(EnvelopeOpenFailed):
            check_key_id_org(ORG, bad)
    with pytest.raises(ValueError, match="9999"):
        kek_key_id(ORG, 10000)


def test_a_kid_for_another_org_is_refused() -> None:
    """A KEK id naming another org, or a malformed one, fails the org check."""
    check_key_id_org(ORG, f"kek/{ORG}/1")
    check_key_id_org(ORG, "local")
    with pytest.raises(EnvelopeOpenFailed):
        check_key_id_org(ORG, f"kek/{OTHER_ORG}/1")
    with pytest.raises(EnvelopeOpenFailed):
        check_key_id_org(ORG, "kek/broken")


def test_json_is_canonical_with_standard_base64() -> None:
    """The JSON has sorted keys, no whitespace and padded standard base64."""
    document = json.loads(VECTOR_SECRET_JSON)
    assert list(document) == sorted(document)
    assert " " not in VECTOR_SECRET_JSON
    assert base64.b64decode(document["wk"], validate=True)
