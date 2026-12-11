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

`SealedSecret` is the SealedSecret v1 record of the PLAT-241 interface, stored as a
DynamoDB map or as canonical JSON with standard base64 bytes: `v`, `alg`, `kid`
(`kek/<org_id>/<version>` in pooled mode), `wk` (the data key wrapped under that KEK),
`iv`, `ct` and `ctx`. `SealedObject` carries the same fields for a client-side sealed S3
object: the body is the nonce, ciphertext and tag, and the rest travels as the user
metadata `x-amz-meta-wp-sealed`. `seal_secret`, `open_secret`, `seal_object` and
`open_object` produce and open them; a reader refuses an unknown `v`, a stored context that
is not the caller's, and a `kid` naming another org's KEK.

This module imports only the standard library and `cryptography`, because Omnissiah
vendors it verbatim. Envelope v1 encoding, pinned by test vectors:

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
from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Final, Protocol

__all__ = [
    "DATA_KEY_BYTES",
    "ENVELOPE_VERSION",
    "GCM_NONCE_BYTES",
    "GCM_TAG_BYTES",
    "KEK_KEY_ID_PREFIX",
    "KEK_PURPOSE",
    "LOCAL_KEY_ID",
    "ORG_ID_FIELD",
    "PRODUCT_FIELD",
    "PURPOSE_FIELD",
    "SEALED_ALGORITHM",
    "SEALED_OBJECT_METADATA_KEY",
    "SEALED_SECRET_VERSION",
    "DataKey",
    "Envelope",
    "EnvelopeOpenFailed",
    "InvalidEnvelope",
    "KeyProvider",
    "LocalKeyProvider",
    "SealedObject",
    "SealedSecret",
    "canonical_json",
    "check_key_id_org",
    "encryption_context",
    "envelope_aad",
    "envelope_context",
    "kek_key_id",
    "open_",
    "open_object",
    "open_secret",
    "parse_kek_key_id",
    "seal",
    "seal_object",
    "seal_secret",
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

SEALED_SECRET_VERSION: Final = 1
"""The only SealedSecret format version this module reads and writes."""

SEALED_ALGORITHM: Final = "AES-256-GCM"
"""The only SealedSecret algorithm."""

SEALED_OBJECT_METADATA_KEY: Final = "wp-sealed"
"""The S3 user-metadata key a sealed object's header travels under (`x-amz-meta-wp-sealed`)."""

KEK_KEY_ID_PREFIX: Final = "kek/"
"""The prefix of a pooled-mode key id, `kek/<org_id>/<version>`."""

KEK_PURPOSE: Final = "kek"
"""The encryption-context purpose under which the shared CMK wraps an org's KEK."""

_VERSION_PREFIX: Final = f"v{ENVELOPE_VERSION}"
_FIELD_COUNT: Final = 5
_B64URL: Final = re.compile(r"[A-Za-z0-9_-]*")
_KEK_KEY_ID: Final = re.compile(r"kek/([^/]+)/([1-9][0-9]{0,3})")
_MAX_KEK_VERSION: Final = 9999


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
            msg = f"envelope version {self.version} is not supported"
            raise InvalidEnvelope(msg)
        if not self.key_id:
            msg = "envelope key id is empty"
            raise InvalidEnvelope(msg)
        if not self.wrapped_key:
            msg = "envelope wrapped key is empty"
            raise InvalidEnvelope(msg)
        if len(self.nonce) != GCM_NONCE_BYTES:
            msg = f"envelope nonce is {len(self.nonce)} bytes, expected {GCM_NONCE_BYTES}"
            raise InvalidEnvelope(msg)
        if len(self.ciphertext) < GCM_TAG_BYTES:
            msg = "envelope ciphertext is shorter than a GCM tag"
            raise InvalidEnvelope(msg)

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
            msg = f"envelope has {len(parts)} parts, expected {_FIELD_COUNT}"
            raise InvalidEnvelope(msg)
        version, key_id, wrapped, nonce, ciphertext = parts
        if version != _VERSION_PREFIX:
            msg = "envelope version is not supported"
            raise InvalidEnvelope(msg)
        try:
            decoded_key_id = _unb64url(key_id).decode("utf-8")
        except UnicodeDecodeError as exc:
            msg = "envelope key id is not UTF-8"
            raise InvalidEnvelope(msg) from exc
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
            msg = f"LocalKeyProvider needs a {DATA_KEY_BYTES}-byte key, got {len(key)} bytes."
            raise ValueError(msg)
        if not key_id:
            msg = "LocalKeyProvider needs a non-empty key id."
            raise ValueError(msg)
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
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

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
        from cryptography.exceptions import InvalidTag  # noqa: PLC0415
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

        associated = _context_for(org_id, context)
        if key_id != self._key_id:
            msg = f"data key was wrapped by {key_id!r}, not {self._key_id!r}"
            raise EnvelopeOpenFailed(msg)
        nonce, body = wrapped[:GCM_NONCE_BYTES], wrapped[GCM_NONCE_BYTES:]
        if len(nonce) != GCM_NONCE_BYTES or len(body) < GCM_TAG_BYTES:
            msg = "wrapped data key is too short"
            raise EnvelopeOpenFailed(msg)
        try:
            return AESGCM(self._key).decrypt(nonce, body, associated)
        except InvalidTag as exc:
            msg = "wrapped data key did not authenticate for this org and context"
            raise EnvelopeOpenFailed(msg) from exc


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
        msg = "An encryption context needs a non-empty product and purpose."
        raise ValueError(msg)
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
        msg = f"Additional data must not set {ORG_ID_FIELD!r}; seal binds the org itself."
        raise ValueError(msg)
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
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

    context = envelope_context(org_id, aad)
    associated = canonical_json(context)
    data_key = provider.generate_data_key(org_id, context)
    if len(data_key.plaintext) != DATA_KEY_BYTES:
        msg = f"KeyProvider returned a {len(data_key.plaintext)}-byte data key, expected {DATA_KEY_BYTES}."
        raise ValueError(msg)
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
    from cryptography.exceptions import InvalidTag  # noqa: PLC0415
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

    context = envelope_context(org_id, aad)
    associated = canonical_json(context)
    data_key = provider.unwrap(org_id, envelope.wrapped_key, envelope.key_id, context)
    if len(data_key) != DATA_KEY_BYTES:
        msg = f"unwrapped data key is {len(data_key)} bytes, expected {DATA_KEY_BYTES}"
        raise EnvelopeOpenFailed(msg)
    try:
        return AESGCM(data_key).decrypt(envelope.nonce, envelope.ciphertext, associated)
    except InvalidTag as exc:
        msg = "the ciphertext did not authenticate for this org and additional data"
        raise EnvelopeOpenFailed(msg) from exc


def kek_key_id(org_id: str, version: int) -> str:
    """Name one KEK version of an org: the SealedSecret v1 `kid` in pooled mode.

    Args:
        org_id: The org the KEK belongs to.
        version: The KEK version, from 1.

    Returns:
        `kek/<org_id>/<version>`.

    Raises:
        ValueError: When `org_id` is empty or contains `/`, or `version` is not between 1
            and 9999.
    """
    _require_org(org_id)
    if "/" in org_id:
        msg = "A KEK key id's org_id must not contain '/'."
        raise ValueError(msg)
    if not 1 <= version <= _MAX_KEK_VERSION:
        msg = f"A KEK version is between 1 and {_MAX_KEK_VERSION}."
        raise ValueError(msg)
    return f"{KEK_KEY_ID_PREFIX}{org_id}/{version}"


def parse_kek_key_id(kid: str) -> tuple[str, int]:
    """Split a pooled-mode `kid` into its org and KEK version.

    Args:
        kid: A key id of the form `kek/<org_id>/<version>`, the version 1 to 9999.

    Returns:
        The org id and the version.

    Raises:
        InvalidEnvelope: When `kid` is not a well-formed KEK key id.
    """
    match = _KEK_KEY_ID.fullmatch(kid)
    if match is None:
        msg = "key id is not a KEK key id"
        raise InvalidEnvelope(msg)
    return match.group(1), int(match.group(2))


def check_key_id_org(org_id: str, kid: str) -> None:
    """Refuse a `kid` that names another org's KEK.

    A KMS key ARN, reserved for dedicated mode, carries no org and passes; the KMS
    encryption context fences it instead.

    Args:
        org_id: The org the caller is acting for.
        kid: The key id from a sealed value.

    Raises:
        EnvelopeOpenFailed: When `kid` is a KEK key id for another org, or a malformed
            one.
    """
    if not kid.startswith(KEK_KEY_ID_PREFIX):
        return
    try:
        kid_org, _ = parse_kek_key_id(kid)
    except InvalidEnvelope as exc:
        msg = "sealed value names a malformed KEK key id"
        raise EnvelopeOpenFailed(msg) from exc
    if kid_org != org_id:
        msg = "sealed value names another org's KEK"
        raise EnvelopeOpenFailed(msg)


@dataclass(frozen=True, slots=True)
class SealedSecret:
    """One SealedSecret v1: a field or secret sealed for one org, stored as a map or JSON.

    The data key is wrapped under the key `kid` names, the org's KEK in pooled mode, and
    `ctx` is both the encryption context and, as canonical JSON, the GCM additional data of
    the value and of the wrap. No field is secret on its own.

    Attributes:
        kid: `kek/<org_id>/<version>` in pooled mode; a KMS key ARN is reserved for
            dedicated mode.
        wk: The data key wrapped under `kid`: 12-byte nonce, ciphertext, 16-byte tag.
        iv: The 12-byte GCM nonce of the value.
        ct: The value's ciphertext followed by the 16-byte GCM tag.
        ctx: The encryption context, `{org_id, product, purpose}` from `encryption_context`.
        v: The format version, always 1.
        alg: The algorithm, always `AES-256-GCM`.
    """

    kid: str
    wk: bytes
    iv: bytes
    ct: bytes
    ctx: Mapping[str, str]
    v: int = SEALED_SECRET_VERSION
    alg: str = SEALED_ALGORITHM

    def __post_init__(self) -> None:
        """Refuse a sealed secret no reader could open.

        Raises:
            InvalidEnvelope: When the version or algorithm is unknown, or a field is
                empty or the wrong length.
        """
        _check_header(self.v, self.alg, self.kid, self.wk, self.ctx)
        if len(self.iv) != GCM_NONCE_BYTES:
            msg = f"sealed secret iv is {len(self.iv)} bytes, expected {GCM_NONCE_BYTES}"
            raise InvalidEnvelope(msg)
        if len(self.ct) < GCM_TAG_BYTES:
            msg = "sealed secret ct is shorter than a GCM tag"
            raise InvalidEnvelope(msg)

    @property
    def org_id(self) -> str:
        """The org the context binds the value to."""
        return self.ctx[ORG_ID_FIELD]

    def to_item(self) -> dict[str, object]:
        """The DynamoDB map form, bytes as binary attributes.

        Returns:
            `{"v", "alg", "kid", "wk", "iv", "ct", "ctx"}`.
        """
        return {
            "v": self.v,
            "alg": self.alg,
            "kid": self.kid,
            "wk": self.wk,
            "iv": self.iv,
            "ct": self.ct,
            "ctx": dict(self.ctx),
        }

    @classmethod
    def from_item(cls, item: Mapping[str, object]) -> SealedSecret:
        """Read the DynamoDB map form back, as boto3 or a JSON-free store returns it.

        Args:
            item: The stored map. Binary fields may be `bytes`, `bytearray` or boto3's
                `Binary`; `v` may be an `int` or an integral `Decimal`.

        Returns:
            The sealed secret.

        Raises:
            InvalidEnvelope: When the map is not a well-formed SealedSecret v1.
        """
        return cls(
            kid=_text(item, "kid"),
            wk=_binary(item, "wk"),
            iv=_binary(item, "iv"),
            ct=_binary(item, "ct"),
            ctx=_context_field(item),
            v=_version(item),
            alg=_text(item, "alg"),
        )

    def to_json(self) -> str:
        """The JSON form: canonical JSON with every bytes field standard base64.

        Returns:
            The JSON text.
        """
        return _canonical_object(
            {
                "v": self.v,
                "alg": self.alg,
                "kid": self.kid,
                "wk": _b64(self.wk),
                "iv": _b64(self.iv),
                "ct": _b64(self.ct),
                "ctx": dict(self.ctx),
            }
        )

    @classmethod
    def from_json(cls, value: str) -> SealedSecret:
        """Read the JSON form back.

        Args:
            value: Text written by `to_json`.

        Returns:
            The sealed secret.

        Raises:
            InvalidEnvelope: When the text is not a well-formed SealedSecret v1.
        """
        decoded = _json_object(value)
        return cls(
            kid=_text(decoded, "kid"),
            wk=_unb64(_text(decoded, "wk")),
            iv=_unb64(_text(decoded, "iv")),
            ct=_unb64(_text(decoded, "ct")),
            ctx=_context_field(decoded),
            v=_version(decoded),
            alg=_text(decoded, "alg"),
        )

    def to_envelope(self) -> Envelope:
        """The same sealed value as an Envelope v1, which `open_` reads.

        Returns:
            The envelope.
        """
        return Envelope(key_id=self.kid, wrapped_key=self.wk, nonce=self.iv, ciphertext=self.ct)


@dataclass(frozen=True, slots=True)
class SealedObject:
    """An S3 object sealed client-side for one org, before `PutObject`.

    The body is the nonce, the ciphertext and the GCM tag of the object bytes. The other
    SealedSecret v1 fields travel as the S3 user metadata `x-amz-meta-wp-sealed`.
    Shreddable objects must be sealed this way: SSE-KMS under the shared key alone does
    not meet the erasure commitment, because a shared key cannot be destroyed per org.

    Attributes:
        kid: As for `SealedSecret`.
        wk: As for `SealedSecret`.
        body: The object body to upload: 12-byte nonce, ciphertext, 16-byte tag.
        ctx: As for `SealedSecret`.
        v: The format version, always 1.
        alg: The algorithm, always `AES-256-GCM`.
    """

    kid: str
    wk: bytes
    body: bytes
    ctx: Mapping[str, str]
    v: int = SEALED_SECRET_VERSION
    alg: str = SEALED_ALGORITHM

    def __post_init__(self) -> None:
        """Refuse a sealed object no reader could open.

        Raises:
            InvalidEnvelope: When the version or algorithm is unknown, or a field is
                empty or too short.
        """
        _check_header(self.v, self.alg, self.kid, self.wk, self.ctx)
        if len(self.body) < GCM_NONCE_BYTES + GCM_TAG_BYTES:
            msg = "sealed object body is shorter than a nonce and a GCM tag"
            raise InvalidEnvelope(msg)

    @property
    def org_id(self) -> str:
        """The org the context binds the object to."""
        return self.ctx[ORG_ID_FIELD]

    def metadata(self) -> dict[str, str]:
        """The S3 user metadata to upload with `body`, as boto3's `Metadata` argument.

        Returns:
            `{"wp-sealed": <canonical JSON of v, alg, kid, wk (base64) and ctx>}`.

        Raises:
            InvalidEnvelope: When the header is not ASCII, which S3 metadata requires.
        """
        header = _canonical_object(
            {"v": self.v, "alg": self.alg, "kid": self.kid, "wk": _b64(self.wk), "ctx": dict(self.ctx)}
        )
        if not header.isascii():
            msg = "sealed object header must be ASCII to travel as S3 metadata"
            raise InvalidEnvelope(msg)
        return {SEALED_OBJECT_METADATA_KEY: header}

    @classmethod
    def from_metadata(cls, body: bytes, metadata: Mapping[str, str]) -> SealedObject:
        """Rebuild a sealed object from a `GetObject` body and its user metadata.

        Args:
            body: The object body.
            metadata: boto3's `Metadata` from `GetObject` or `HeadObject`.

        Returns:
            The sealed object.

        Raises:
            InvalidEnvelope: When the metadata is missing or not a well-formed header.
        """
        header = metadata.get(SEALED_OBJECT_METADATA_KEY)
        if header is None:
            msg = f"object has no {SEALED_OBJECT_METADATA_KEY!r} metadata"
            raise InvalidEnvelope(msg)
        decoded = _json_object(header)
        return cls(
            kid=_text(decoded, "kid"),
            wk=_unb64(_text(decoded, "wk")),
            body=body,
            ctx=_context_field(decoded),
            v=_version(decoded),
            alg=_text(decoded, "alg"),
        )


def seal_secret(provider: KeyProvider, org_id: str, plaintext: bytes, *, context: Mapping[str, str]) -> SealedSecret:
    """Seal a field or secret for one org as a SealedSecret v1.

    Args:
        provider: Where the data key comes from: in pooled mode a `LocalKeyProvider` over
            the org's KEK, stamped with its `kek/<org_id>/<version>` id.
        org_id: The org the value belongs to.
        plaintext: The bytes to seal.
        context: The encryption context, `encryption_context(org_id, ...)`.

    Returns:
        The sealed secret.

    Raises:
        ValueError: When `org_id` is empty or `context` does not name it.
    """
    envelope = seal(provider, org_id, plaintext, aad=_aad_of(org_id, context))
    return SealedSecret(
        kid=envelope.key_id, wk=envelope.wrapped_key, iv=envelope.nonce, ct=envelope.ciphertext, ctx=dict(context)
    )


def open_secret(provider: KeyProvider, org_id: str, sealed: SealedSecret, *, context: Mapping[str, str]) -> bytes:
    """Open a SealedSecret v1 for the org it was sealed for.

    The context is the caller's, never the stored one: a value sealed for another org,
    product or purpose, or naming another org's KEK, will not open.

    Args:
        provider: The provider that issued the data key.
        org_id: The org the caller is acting for.
        sealed: The sealed secret.
        context: The encryption context the caller expects.

    Returns:
        The plaintext.

    Raises:
        ValueError: When `org_id` is empty or `context` does not name it.
        EnvelopeOpenFailed: When the stored context or `kid` names another org, product
            or purpose, or any part was tampered with.
    """
    aad = _aad_of(org_id, context)
    _check_sealed(org_id, sealed.kid, sealed.ctx, context)
    return open_(provider, org_id, sealed.to_envelope(), aad=aad)


def seal_object(provider: KeyProvider, org_id: str, body: bytes, *, context: Mapping[str, str]) -> SealedObject:
    """Seal an S3 object body for one org, client-side, before it is uploaded.

    Args:
        provider: As for `seal_secret`.
        org_id: The org the object belongs to.
        body: The object bytes.
        context: The encryption context, `encryption_context(org_id, ...)`.

    Returns:
        The sealed object: upload its `body` with its `metadata()`.

    Raises:
        ValueError: When `org_id` is empty or `context` does not name it.
    """
    envelope = seal(provider, org_id, body, aad=_aad_of(org_id, context))
    return SealedObject(
        kid=envelope.key_id, wk=envelope.wrapped_key, body=envelope.nonce + envelope.ciphertext, ctx=dict(context)
    )


def open_object(provider: KeyProvider, org_id: str, sealed: SealedObject, *, context: Mapping[str, str]) -> bytes:
    """Open a sealed S3 object for the org it was sealed for.

    Args:
        provider: The provider that issued the data key.
        org_id: The org the caller is acting for.
        sealed: The sealed object.
        context: The encryption context the caller expects.

    Returns:
        The object bytes.

    Raises:
        ValueError: When `org_id` is empty or `context` does not name it.
        EnvelopeOpenFailed: As for `open_secret`.
    """
    aad = _aad_of(org_id, context)
    _check_sealed(org_id, sealed.kid, sealed.ctx, context)
    envelope = Envelope(
        key_id=sealed.kid,
        wrapped_key=sealed.wk,
        nonce=sealed.body[:GCM_NONCE_BYTES],
        ciphertext=sealed.body[GCM_NONCE_BYTES:],
    )
    return open_(provider, org_id, envelope, aad=aad)


def _aad_of(org_id: str, context: Mapping[str, str]) -> dict[str, str]:
    """The additional data `seal` takes for a context: the context without its org.

    Args:
        org_id: The org the caller is acting for.
        context: The encryption context.

    Returns:
        `context` without `org_id`.

    Raises:
        ValueError: When `org_id` is empty or `context` does not name it.
    """
    _require_org(org_id)
    if context.get(ORG_ID_FIELD) != org_id:
        msg = f"The encryption context must carry {ORG_ID_FIELD}={org_id!r}."
        raise ValueError(msg)
    return {name: value for name, value in context.items() if name != ORG_ID_FIELD}


def _check_sealed(org_id: str, kid: str, stored: Mapping[str, str], expected: Mapping[str, str]) -> None:
    """Refuse a sealed value whose stored context or key id is not the caller's.

    Args:
        org_id: The org the caller is acting for.
        kid: The stored key id.
        stored: The stored encryption context.
        expected: The caller's encryption context.

    Raises:
        EnvelopeOpenFailed: When the contexts differ or `kid` names another org.
    """
    if dict(stored) != dict(expected):
        msg = "sealed value's encryption context is not the caller's"
        raise EnvelopeOpenFailed(msg)
    check_key_id_org(org_id, kid)


def _check_header(v: int, alg: str, kid: str, wk: bytes, ctx: Mapping[str, str]) -> None:
    """Refuse a SealedSecret v1 header no reader could use.

    Args:
        v: The format version.
        alg: The algorithm.
        kid: The key id.
        wk: The wrapped data key.
        ctx: The encryption context.

    Raises:
        InvalidEnvelope: When `v` or `alg` is unknown, `kid` or `wk` is empty, or `ctx`
            names no org.
    """
    if isinstance(v, bool) or v != SEALED_SECRET_VERSION:
        msg = f"sealed secret version {v!r} is not supported"
        raise InvalidEnvelope(msg)
    if alg != SEALED_ALGORITHM:
        msg = f"sealed secret algorithm {alg!r} is not supported"
        raise InvalidEnvelope(msg)
    if not kid:
        msg = "sealed secret kid is empty"
        raise InvalidEnvelope(msg)
    if not wk:
        msg = "sealed secret wk is empty"
        raise InvalidEnvelope(msg)
    if not ctx.get(ORG_ID_FIELD):
        msg = "sealed secret ctx names no org"
        raise InvalidEnvelope(msg)


def _canonical_object(value: Mapping[str, object]) -> str:
    """Serialise a JSON object canonically: sorted keys, no whitespace.

    Args:
        value: The object.

    Returns:
        The JSON text.
    """
    return json.dumps(dict(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _json_object(value: str) -> dict[str, object]:
    """Parse JSON text that must be an object.

    Args:
        value: The text.

    Returns:
        The object.

    Raises:
        InvalidEnvelope: When the text is not JSON or not an object.
    """
    try:
        decoded: object = json.loads(value)
    except ValueError as exc:
        msg = "sealed value is not JSON"
        raise InvalidEnvelope(msg) from exc
    if not isinstance(decoded, dict):
        msg = "sealed value is not a JSON object"
        raise InvalidEnvelope(msg)
    return {str(name): field_value for name, field_value in decoded.items()}


def _text(item: Mapping[str, object], name: str) -> str:
    """Read a string field.

    Args:
        item: The stored map.
        name: The field.

    Returns:
        The string.

    Raises:
        InvalidEnvelope: When the field is absent or not a string.
    """
    value = item.get(name)
    if not isinstance(value, str):
        msg = f"sealed value field {name!r} is not a string"
        raise InvalidEnvelope(msg)
    return value


def _binary(item: Mapping[str, object], name: str) -> bytes:
    """Read a binary field as boto3, a fake or a JSON-free store returns it.

    Args:
        item: The stored map.
        name: The field.

    Returns:
        The bytes.

    Raises:
        InvalidEnvelope: When the field is absent or not binary.
    """
    value = item.get(name)
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value)
    raw = getattr(value, "value", None)
    if isinstance(raw, bytes | bytearray):
        return bytes(raw)
    msg = f"sealed value field {name!r} is not binary"
    raise InvalidEnvelope(msg)


def _version(item: Mapping[str, object]) -> int:
    """Read the `v` field, which DynamoDB returns as a `Decimal`.

    Args:
        item: The stored map.

    Returns:
        The version.

    Raises:
        InvalidEnvelope: When `v` is absent or not an integer.
    """
    value = item.get("v")
    if isinstance(value, bool):
        msg = "sealed value field 'v' is not an integer"
        raise InvalidEnvelope(msg)
    if isinstance(value, int):
        return value
    if isinstance(value, Decimal) and value == value.to_integral_value():
        return int(value)
    msg = "sealed value field 'v' is not an integer"
    raise InvalidEnvelope(msg)


def _context_field(item: Mapping[str, object]) -> dict[str, str]:
    """Read the `ctx` field as a string map.

    Args:
        item: The stored map.

    Returns:
        The encryption context.

    Raises:
        InvalidEnvelope: When `ctx` is absent or not a map of strings.
    """
    value = item.get("ctx")
    if not isinstance(value, Mapping):
        msg = "sealed value field 'ctx' is not a map"
        raise InvalidEnvelope(msg)
    context: dict[str, str] = {}
    for name, field_value in value.items():
        if not isinstance(name, str) or not isinstance(field_value, str):
            msg = "sealed value field 'ctx' must map strings to strings"
            raise InvalidEnvelope(msg)
        context[name] = field_value
    return context


def _b64(raw: bytes) -> str:
    """Encode bytes as standard padded base64.

    Args:
        raw: The bytes.

    Returns:
        The ASCII text.
    """
    return base64.b64encode(raw).decode("ascii")


def _unb64(value: str) -> bytes:
    """Decode strict standard padded base64.

    Args:
        value: The text.

    Returns:
        The bytes.

    Raises:
        InvalidEnvelope: When `value` is not canonical standard base64.
    """
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as exc:
        msg = "sealed value field is not base64"
        raise InvalidEnvelope(msg) from exc
    if _b64(raw) != value:
        msg = "sealed value field is not canonical base64"
        raise InvalidEnvelope(msg)
    return raw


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
        msg = f"The encryption context must carry {ORG_ID_FIELD}={org_id!r}."
        raise ValueError(msg)
    return canonical_json(context)


def _require_org(org_id: str) -> None:
    """Refuse an empty org id.

    Args:
        org_id: The org id to check.

    Raises:
        ValueError: When `org_id` is empty.
    """
    if not org_id:
        msg = "An envelope must be bound to a non-empty org_id."
        raise ValueError(msg)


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
        msg = "envelope field is not URL-safe base64"
        raise InvalidEnvelope(msg)
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError as exc:
        msg = "envelope field is not URL-safe base64"
        raise InvalidEnvelope(msg) from exc
    if _b64url(raw) != value:
        msg = "envelope field is not canonical URL-safe base64"
        raise InvalidEnvelope(msg)
    return raw
