"""Org-bound envelope encryption that does not care where its keys come from.

`seal` encrypts a value with AES-256-GCM under a fresh data key from a `KeyProvider` and
binds the ciphertext to one org and to caller-supplied additional data. `open_` reverses it
and refuses a ciphertext moved to another org, opened with other additional data, or
tampered with. The `Envelope` it produces encodes to one compact string, so it fits in a
single DynamoDB string attribute.

A `KeyProvider` decides how data keys are wrapped, and is handed the envelope's whole
encryption context to bind the wrap to. `LocalKeyProvider` wraps them with AES-256-GCM
under one 32-byte key, the context as AAD: under a fixed in-memory key for tests and
local development, or under an org's unwrapped KEK, whose `kek/<org_id>/<version>` id it
then stamps, for the PLAT-241 pooled design. `webbpulse.tenancy.kms` wraps them with the
product's shared KMS key.

This module imports only the standard library, pydantic and `cryptography`, because
Omnissiah vendors it verbatim. Envelope v1 encoding, pinned by test vectors:

    v1.<key_id>.<wrapped_key>.<nonce>.<ciphertext>

Each field after the version is unpadded URL-safe base64: `key_id` of its UTF-8 bytes,
`nonce` of the 12-byte GCM nonce, `ciphertext` of the ciphertext followed by the 16-byte
GCM tag. The encryption context is the caller's additional data with `org_id` added; the
PLAT-241 context is `{"org_id", "product", "purpose"}`, built by `encryption_context`.
Its canonical JSON (sorted keys, no whitespace, UTF-8) is the GCM additional data of the
value and of a local wrap. The fields map onto SealedSecret v1: `key_id` is `kid`,
`wrapped_key` is `wk`, `nonce` is `iv`, `ciphertext` is `ct`, and the context is `ctx`.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final, Protocol

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Mapping

__all__ = [
    "DATA_KEY_BYTES",
    "ENVELOPE_VERSION",
    "GCM_NONCE_BYTES",
    "GCM_TAG_BYTES",
    "LOCAL_KEY_ID",
    "ORG_ID_FIELD",
    "PRODUCT_FIELD",
    "PURPOSE_FIELD",
    "DataKey",
    "Envelope",
    "EnvelopeOpenFailed",
    "InvalidEnvelope",
    "KeyProvider",
    "LocalKeyProvider",
    "canonical_json",
    "encryption_context",
    "envelope_aad",
    "envelope_context",
    "open_",
    "seal",
]

DATA_KEY_BYTES: Final = 32
"""AES-256 data key length."""

GCM_NONCE_BYTES: Final = 12
"""AES-GCM nonce length."""

GCM_TAG_BYTES: Final = 16
"""AES-GCM authentication tag length, appended to the ciphertext."""

ENVELOPE_VERSION: Final = 1
"""The only envelope encoding this module reads and writes."""

LOCAL_KEY_ID: Final = "local"
"""The default key id `LocalKeyProvider` stamps on its data keys."""

ORG_ID_FIELD: Final = "org_id"
"""The additional-data field every envelope is bound to, always set from the org."""

PRODUCT_FIELD: Final = "product"
"""The encryption-context field naming the product that owns the key."""

PURPOSE_FIELD: Final = "purpose"
"""The encryption-context field naming what the sealed value is."""

_VERSION_PREFIX: Final = f"v{ENVELOPE_VERSION}"
_FIELD_COUNT: Final = 5
_B64URL: Final = re.compile(r"[A-Za-z0-9_-]*")


class EnvelopeOpenFailed(Exception):
    """An envelope would not open for this org and additional data.

    One type for every cause, so a caller cannot tell a wrong org from a failed tag.
    `reason` carries the detail for a log and must not be returned to a caller.
    """

    def __init__(self, reason: str) -> None:
        """Record the log-only reason the envelope would not open.

        Args:
            reason: Why it failed, for logs only.
        """
        super().__init__(reason)
        self.reason = reason


class InvalidEnvelope(ValueError):
    """A value is not a well-formed envelope of a version this module reads."""


@dataclass(frozen=True, slots=True)
class DataKey:
    """A fresh data key: its plaintext for one seal, and the wrapped copy to store.

    Attributes:
        plaintext: The raw 32-byte AES key. Never stored, logged or shown in a repr.
        wrapped: The data key encrypted by the provider, safe to store.
        key_id: Which provider key wrapped it, passed back to `KeyProvider.unwrap`.
    """

    plaintext: bytes = field(repr=False)
    wrapped: bytes
    key_id: str


class KeyProvider(Protocol):
    """Issues data keys bound to one org and unwraps them again for that org only.

    A provider binds the encryption context into the wrapping itself (a KMS encryption
    context, or the AAD of a local wrap), so a wrapped key copied to another org's row,
    or to another purpose, will not unwrap.
    """

    def generate_data_key(self, org_id: str, context: Mapping[str, str]) -> DataKey:
        """Return a fresh 32-byte data key for `org_id`, with its wrapped copy.

        Args:
            org_id: The org the key is bound to.
            context: The envelope's encryption context, whose `org_id` is `org_id`.

        Returns:
            The plaintext key, the wrapped key and the id of the wrapping key.
        """
        ...

    def unwrap(self, org_id: str, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
        """Return the plaintext data key from a wrapped copy issued for `org_id`.

        Args:
            org_id: The org the caller is acting for.
            wrapped: The wrapped key from the envelope.
            key_id: The wrapping key id from the envelope.
            context: The encryption context the caller expects, whose `org_id` is `org_id`.

        Returns:
            The 32-byte plaintext data key.

        Raises:
            EnvelopeOpenFailed: When the wrapped key was issued for another org or
                context, under another key, or was tampered with. Transient failures
                propagate as is.
        """
        ...


@dataclass(frozen=True, slots=True)
class Envelope:
    """One sealed value and what its provider needs to open it.

    No field is secret on its own. Construct one with `seal` or `from_attribute`.

    Attributes:
        key_id: Which provider key wrapped the data key.
        wrapped_key: The wrapped data key.
        nonce: The 12-byte GCM nonce.
        ciphertext: The ciphertext followed by the 16-byte GCM tag.
        version: The encoding version, always 1.
    """

    key_id: str
    wrapped_key: bytes
    nonce: bytes
    ciphertext: bytes
    version: int = ENVELOPE_VERSION

    def __post_init__(self) -> None:
        """Refuse an envelope no reader could open.

        Raises:
            InvalidEnvelope: When the version is unknown or a field is empty or the
                wrong length.
        """
        if self.version != ENVELOPE_VERSION:
            raise InvalidEnvelope(f"envelope version {self.version} is not supported")
        if not self.key_id:
            raise InvalidEnvelope("envelope key id is empty")
        if not self.wrapped_key:
            raise InvalidEnvelope("envelope wrapped key is empty")
        if len(self.nonce) != GCM_NONCE_BYTES:
            raise InvalidEnvelope(f"envelope nonce is {len(self.nonce)} bytes, expected {GCM_NONCE_BYTES}")
        if len(self.ciphertext) < GCM_TAG_BYTES:
            raise InvalidEnvelope("envelope ciphertext is shorter than a GCM tag")

    def to_attribute(self) -> str:
        """Encode the envelope as one compact, versioned string.

        Returns:
            `v1.<key_id>.<wrapped_key>.<nonce>.<ciphertext>`, each part unpadded
            URL-safe base64.
        """
        parts = (self.key_id.encode("utf-8"), self.wrapped_key, self.nonce, self.ciphertext)
        return ".".join([_VERSION_PREFIX, *(_b64url(part) for part in parts)])

    @classmethod
    def from_attribute(cls, value: str) -> Envelope:
        """Decode a string written by `to_attribute`.

        Args:
            value: The stored attribute.

        Returns:
            The envelope.

        Raises:
            InvalidEnvelope: When the value is not a well-formed v1 envelope.
        """
        parts = value.split(".")
        if len(parts) != _FIELD_COUNT:
            raise InvalidEnvelope(f"envelope has {len(parts)} parts, expected {_FIELD_COUNT}")
        version, key_id, wrapped, nonce, ciphertext = parts
        if version != _VERSION_PREFIX:
            raise InvalidEnvelope("envelope version is not supported")
        try:
            decoded_key_id = _unb64url(key_id).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidEnvelope("envelope key id is not UTF-8") from exc
        return cls(
            key_id=decoded_key_id,
            wrapped_key=_unb64url(wrapped),
            nonce=_unb64url(nonce),
            ciphertext=_unb64url(ciphertext),
        )


class LocalKeyProvider:
    """Wraps data keys with AES-256-GCM under one 32-byte key, the context as AAD.

    The wrapped key is the 12-byte nonce, then the ciphertext, then the 16-byte tag: the
    SealedSecret v1 `wk` format. Built around a fixed in-memory key it serves tests and
    local development, and anything it sealed is lost with the key. Built around an
    org's unwrapped KEK and its `kek/<org_id>/<version>` id it is the pooled design's
    per-value wrap.
    """

    def __init__(self, key: bytes, *, key_id: str = LOCAL_KEY_ID) -> None:
        """Hold the wrapping key.

        Args:
            key: The 32-byte wrapping key.
            key_id: The id stamped on every data key this provider issues.

        Raises:
            ValueError: When `key` is not 32 bytes or `key_id` is empty.
        """
        if len(key) != DATA_KEY_BYTES:
            raise ValueError(f"LocalKeyProvider needs a {DATA_KEY_BYTES}-byte key, got {len(key)} bytes.")
        if not key_id:
            raise ValueError("LocalKeyProvider needs a non-empty key id.")
        self._key = key
        self._key_id = key_id

    @classmethod
    def random(cls, *, key_id: str = LOCAL_KEY_ID) -> LocalKeyProvider:
        """Build a provider around a fresh random key.

        Args:
            key_id: The id stamped on every data key this provider issues.

        Returns:
            The provider.
        """
        return cls(os.urandom(DATA_KEY_BYTES), key_id=key_id)

    @property
    def key_id(self) -> str:
        """The id stamped on every data key this provider issues."""
        return self._key_id

    def generate_data_key(self, org_id: str, context: Mapping[str, str]) -> DataKey:
        """Return a fresh data key wrapped under the local key and bound to `context`.

        Args:
            org_id: The org the key is bound to.
            context: The envelope's encryption context, whose `org_id` is `org_id`.

        Returns:
            The data key, wrapped as the nonce followed by the GCM ciphertext.

        Raises:
            ValueError: When `org_id` is empty or `context` names another org.
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        associated = _context_for(org_id, context)
        plaintext = os.urandom(DATA_KEY_BYTES)
        nonce = os.urandom(GCM_NONCE_BYTES)
        wrapped = nonce + AESGCM(self._key).encrypt(nonce, plaintext, associated)
        return DataKey(plaintext=plaintext, wrapped=wrapped, key_id=self._key_id)

    def unwrap(self, org_id: str, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
        """Return the data key from a wrapped copy this provider issued for `context`.

        Args:
            org_id: The org the caller is acting for.
            wrapped: The wrapped key from the envelope.
            key_id: The wrapping key id from the envelope.
            context: The encryption context the caller expects, whose `org_id` is `org_id`.

        Returns:
            The plaintext data key.

        Raises:
            ValueError: When `org_id` is empty or `context` names another org.
            EnvelopeOpenFailed: When the key id is not this provider's, or the wrapped
                key was issued for another org or context or was tampered with.
        """
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        associated = _context_for(org_id, context)
        if key_id != self._key_id:
            raise EnvelopeOpenFailed(f"data key was wrapped by {key_id!r}, not {self._key_id!r}")
        nonce, body = wrapped[:GCM_NONCE_BYTES], wrapped[GCM_NONCE_BYTES:]
        if len(nonce) != GCM_NONCE_BYTES or len(body) < GCM_TAG_BYTES:
            raise EnvelopeOpenFailed("wrapped data key is too short")
        try:
            return AESGCM(self._key).decrypt(nonce, body, associated)
        except InvalidTag as exc:
            raise EnvelopeOpenFailed("wrapped data key did not authenticate for this org and context") from exc


def canonical_json(value: Mapping[str, str]) -> bytes:
    """Serialise a string map as canonical JSON: sorted keys, no whitespace, UTF-8.

    Args:
        value: The map to serialise.

    Returns:
        The UTF-8 bytes.
    """
    return json.dumps(dict(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def encryption_context(org_id: str, *, product: str, purpose: str) -> dict[str, str]:
    """Build the PLAT-241 encryption context for one org, product and purpose.

    Args:
        org_id: The org the value belongs to.
        product: The product that owns the key, such as `watchlamp`.
        purpose: What the sealed value is, such as `monitor_headers`.

    Returns:
        `{"org_id": ..., "product": ..., "purpose": ...}`.

    Raises:
        ValueError: When any argument is empty.
    """
    _require_org(org_id)
    if not product or not purpose:
        raise ValueError("An encryption context needs a non-empty product and purpose.")
    return {ORG_ID_FIELD: org_id, PRODUCT_FIELD: product, PURPOSE_FIELD: purpose}


def envelope_context(org_id: str, aad: Mapping[str, str]) -> dict[str, str]:
    """Build an envelope's encryption context: the caller's additional data plus the org.

    Args:
        org_id: The org the ciphertext belongs to.
        aad: The caller's additional data: `product` and `purpose`, plus any row
            bindings such as the table and field the value is stored in.

    Returns:
        `aad` with `org_id` added.

    Raises:
        ValueError: When `org_id` is empty or `aad` already names `org_id`.
    """
    _require_org(org_id)
    if ORG_ID_FIELD in aad:
        raise ValueError(f"Additional data must not set {ORG_ID_FIELD!r}; seal binds the org itself.")
    return {**aad, ORG_ID_FIELD: org_id}


def envelope_aad(org_id: str, aad: Mapping[str, str]) -> bytes:
    """Build the GCM additional data binding a ciphertext to one org and the caller's fields.

    Args:
        org_id: The org the ciphertext belongs to.
        aad: The caller's additional data, as for `envelope_context`.

    Returns:
        The canonical JSON of the envelope's encryption context.

    Raises:
        ValueError: When `org_id` is empty or `aad` already names `org_id`.
    """
    return canonical_json(envelope_context(org_id, aad))


def seal(provider: KeyProvider, org_id: str, plaintext: bytes, *, aad: Mapping[str, str]) -> Envelope:
    """Encrypt `plaintext` for one org under a fresh data key from `provider`.

    One data key per call: a data key is never reused, and its plaintext does not outlive
    the call.

    Args:
        provider: Where the data key comes from.
        org_id: The org the value belongs to, always bound into the additional data.
        plaintext: The bytes to encrypt.
        aad: Additional data the value is bound to: `product` and `purpose`, which a
            KMS provider requires, plus any row bindings. `open_` must be given the same
            map.

    Returns:
        The envelope.

    Raises:
        ValueError: When `org_id` is empty, `aad` sets `org_id`, or the provider returns
            a data key that is not 32 bytes.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    context = envelope_context(org_id, aad)
    associated = canonical_json(context)
    data_key = provider.generate_data_key(org_id, context)
    if len(data_key.plaintext) != DATA_KEY_BYTES:
        raise ValueError(f"KeyProvider returned a {len(data_key.plaintext)}-byte data key, expected {DATA_KEY_BYTES}.")
    nonce = os.urandom(GCM_NONCE_BYTES)
    ciphertext = AESGCM(data_key.plaintext).encrypt(nonce, plaintext, associated)
    return Envelope(key_id=data_key.key_id, wrapped_key=data_key.wrapped, nonce=nonce, ciphertext=ciphertext)


def open_(provider: KeyProvider, org_id: str, envelope: Envelope, *, aad: Mapping[str, str]) -> bytes:
    """Decrypt an envelope sealed for `org_id` with the same additional data.

    Args:
        provider: The provider that issued the envelope's data key.
        org_id: The org the caller is acting for, never read from the stored row.
        envelope: The envelope to open.
        aad: The additional data it was sealed with.

    Returns:
        The plaintext.

    Raises:
        ValueError: When `org_id` is empty or `aad` sets `org_id`.
        EnvelopeOpenFailed: When the envelope belongs to another org, the additional data
            differs, or any part was tampered with.
    """
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    context = envelope_context(org_id, aad)
    associated = canonical_json(context)
    data_key = provider.unwrap(org_id, envelope.wrapped_key, envelope.key_id, context)
    if len(data_key) != DATA_KEY_BYTES:
        raise EnvelopeOpenFailed(f"unwrapped data key is {len(data_key)} bytes, expected {DATA_KEY_BYTES}")
    try:
        return AESGCM(data_key).decrypt(envelope.nonce, envelope.ciphertext, associated)
    except InvalidTag as exc:
        raise EnvelopeOpenFailed("the ciphertext did not authenticate for this org and additional data") from exc


def _context_for(org_id: str, context: Mapping[str, str]) -> bytes:
    """The additional data a local wrap binds a data key to.

    Args:
        org_id: The org the key is bound to.
        context: The envelope's encryption context.

    Returns:
        The canonical JSON of `context`.

    Raises:
        ValueError: When `org_id` is empty or `context` does not name it.
    """
    _require_org(org_id)
    if context.get(ORG_ID_FIELD) != org_id:
        raise ValueError(f"The encryption context must carry {ORG_ID_FIELD}={org_id!r}.")
    return canonical_json(context)


def _require_org(org_id: str) -> None:
    """Refuse an empty org id.

    Args:
        org_id: The org id to check.

    Raises:
        ValueError: When `org_id` is empty.
    """
    if not org_id:
        raise ValueError("An envelope must be bound to a non-empty org_id.")


def _b64url(raw: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64.

    Args:
        raw: The bytes to encode.

    Returns:
        The ASCII text.
    """
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(value: str) -> bytes:
    """Decode strict unpadded URL-safe base64, refusing any non-canonical form.

    Args:
        value: The text to decode.

    Returns:
        The bytes.

    Raises:
        InvalidEnvelope: When `value` is not canonical unpadded URL-safe base64.
    """
    if not _B64URL.fullmatch(value):
        raise InvalidEnvelope("envelope field is not URL-safe base64")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError as exc:
        raise InvalidEnvelope("envelope field is not URL-safe base64") from exc
    if _b64url(raw) != value:
        raise InvalidEnvelope("envelope field is not canonical URL-safe base64")
    return raw
