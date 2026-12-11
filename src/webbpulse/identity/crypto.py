"""Encryption at rest for secrets that cannot be hashed.

A TOTP seed is a symmetric shared secret, so it cannot be hashed. Two ciphers seal it,
both with AES-256-GCM and both binding the ciphertext to one user: `EnvelopeCipher` wraps
a per-secret KMS data key, and `SecretMasterKeyCipher` derives a per-secret key with
HKDF-SHA256 from a master key held in the environment's app secret.

A product secret, such as an integration token, a webhook URL or an API key, is sealed
with `PurposeEnvelope`: one envelope per named purpose, its key derived from a master key
source, each ciphertext bound to a caller-supplied context. `SecretEnvelope` is the
interface every envelope meets, whatever its key source.
"""

from __future__ import annotations

import base64
import hashlib
import os
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Protocol

from pydantic import SecretStr

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Callable, Mapping, Sequence

__all__ = [
    "AES_KEY_BYTES",
    "GCM_NONCE_BYTES",
    "HKDF_INFO",
    "HKDF_SALT_BYTES",
    "MASTER_KEY_BYTES",
    "MASTER_KEY_SECRET_ENTRY",
    "PURPOSE_ENVELOPE_INFO",
    "PURPOSE_INFO_PREFIX",
    "SCHEME_KMS_ENVELOPE",
    "SCHEME_PURPOSE_HKDF",
    "SCHEME_SECRET_HKDF",
    "TOTP_ENCRYPTION_PURPOSE",
    "EnvelopeCipher",
    "EnvelopeDecryptionFailed",
    "KeyDerivation",
    "KmsDataKeyClient",
    "LazyCipher",
    "LegacyExpandedKey",
    "LegacyRawKey",
    "MasterKeySource",
    "MasterKeyUnavailable",
    "PurposeEnvelope",
    "PurposeKey",
    "SealedSecret",
    "SecretEnvelope",
    "SecretMasterKeyCipher",
    "TotpCipher",
    "encryption_context",
    "resolve_totp_master_key",
]

AES_KEY_BYTES: Final = 32

GCM_NONCE_BYTES: Final = 12

TOTP_ENCRYPTION_PURPOSE: Final = "totp"

MASTER_KEY_BYTES: Final = 32

HKDF_SALT_BYTES: Final = 16

HKDF_INFO: Final = b"webbpulse-totp-seed-v1"

SCHEME_KMS_ENVELOPE: Final = "kms-envelope"

SCHEME_SECRET_HKDF: Final = "secret-hkdf-v1"

SCHEME_PURPOSE_HKDF: Final = "purpose-hkdf-v1"

PURPOSE_INFO_PREFIX: Final = "webbpulse/"

PURPOSE_ENVELOPE_INFO: Final = b"webbpulse-purpose-envelope-v1"


class EnvelopeDecryptionFailed(Exception):
    """A sealed secret would not open.

    One type for every cause, so a caller cannot tell a wrong encryption context from a
    failed tag. `reason` carries the detail for a log and must not be returned to a caller.
    """

    def __init__(self, reason: str) -> None:
        """Record the log-only reason this envelope would not open."""
        super().__init__(reason)
        self.reason = reason


class KmsDataKeyClient(Protocol):
    """The two KMS calls the envelope needs, typed structurally.

    Signatures are boto3's, PascalCase keywords included, so a real client satisfies the
    protocol with no adapter and a test can pass a two-method fake.
    """

    def generate_data_key(
        self,
        *,
        KeyId: str,
        NumberOfBytes: int,
        EncryptionContext: Mapping[str, str],
    ) -> Mapping[str, Any]:
        """Return a fresh data key, plaintext and encrypted under `KeyId`."""
        ...

    def decrypt(
        self,
        *,
        CiphertextBlob: bytes,
        EncryptionContext: Mapping[str, str],
    ) -> Mapping[str, Any]:
        """Unwrap a data key, rejecting a mismatched encryption context."""
        ...


def encryption_context(user_id: str, *, purpose: str = TOTP_ENCRYPTION_PURPOSE) -> dict[str, str]:
    """Build the authenticated additional data binding a ciphertext to one user and one use.

    `user_id` stops a ciphertext being moved between rows and `purpose` stops one sealed for
    another feature being replayed as a TOTP seed.
    """
    return {"user_id": user_id, "purpose": purpose}


@dataclass(frozen=True, slots=True)
class SealedSecret:
    """A sealed secret and whatever the cipher that sealed it needs to open it again.

    All fields are safe to store: none is a secret on its own. `wrapped_key` holds a
    KMS-encrypted data key in the envelope format and an HKDF salt in the master key
    format, and `scheme` says which, so a stored row is self describing.
    """

    ciphertext: str
    nonce: str
    wrapped_key: str
    scheme: str = SCHEME_KMS_ENVELOPE

    def as_item(self) -> dict[str, str]:
        """The stored fields under the attribute names the table uses.

        The envelope format writes no `secret_scheme`, so a row written before the
        master key cipher existed reads back as the envelope scheme by default.
        """
        item = {
            "secret_ciphertext": self.ciphertext,
            "secret_nonce": self.nonce,
            "wrapped_data_key": self.wrapped_key,
        }
        if self.scheme != SCHEME_KMS_ENVELOPE:
            item["secret_scheme"] = self.scheme
        return item

    @classmethod
    def from_item(cls, item: Mapping[str, Any]) -> SealedSecret | None:
        """Read one back from a stored item, or `None` when any part is missing.

        A half-written row is reported as "no usable factor" rather than raising on the
        login path.
        """
        ciphertext = str(item.get("secret_ciphertext", ""))
        nonce = str(item.get("secret_nonce", ""))
        wrapped = str(item.get("wrapped_data_key", ""))
        scheme = str(item.get("secret_scheme", "") or SCHEME_KMS_ENVELOPE)
        if not ciphertext or not nonce or not wrapped:
            return None
        return cls(ciphertext=ciphertext, nonce=nonce, wrapped_key=wrapped, scheme=scheme)

    def to_fields(self, prefix: str) -> dict[str, str]:
        """The four stored attributes of one sealed value, each named behind `prefix`.

        Args:
            prefix: The attribute stem, such as `token` for `token_ciphertext`.

        Returns:
            `<prefix>_ciphertext`, `<prefix>_nonce`, `<prefix>_salt` and `<prefix>_scheme`.

        Raises:
            ValueError: When `prefix` is empty.
        """
        _require_prefix(prefix)
        return {
            f"{prefix}_ciphertext": self.ciphertext,
            f"{prefix}_nonce": self.nonce,
            f"{prefix}_salt": self.wrapped_key,
            f"{prefix}_scheme": self.scheme,
        }

    @classmethod
    def from_fields(cls, item: Mapping[str, object], prefix: str) -> SealedSecret | None:
        """Read back what `to_fields` wrote, or `None` when any of the four is missing.

        Args:
            item: The stored row.
            prefix: The attribute stem the row was written with.

        Returns:
            The sealed secret, or `None` for a row with no complete sealed value.

        Raises:
            ValueError: When `prefix` is empty.
        """
        _require_prefix(prefix)
        values = [str(item.get(f"{prefix}_{name}", "") or "") for name in ("ciphertext", "nonce", "salt", "scheme")]
        ciphertext, nonce, salt, scheme = values
        if not all(values):
            return None
        return cls(ciphertext=ciphertext, nonce=nonce, wrapped_key=salt, scheme=scheme)


def _require_prefix(prefix: str) -> None:
    """Refuse an empty attribute stem.

    Args:
        prefix: The attribute stem to check.

    Raises:
        ValueError: When `prefix` is empty.
    """
    if not prefix:
        msg = "A sealed value's attribute prefix must not be empty."
        raise ValueError(msg)


class TotpCipher(Protocol):
    """What `MfaService` needs of whichever cipher seals TOTP seeds.

    Both ciphers bind a ciphertext to one user and one purpose, so a seed cannot be moved
    between rows or replayed as another feature's secret.
    """

    def seal(self, plaintext: bytes, *, user_id: str, purpose: str = ...) -> SealedSecret:
        """Encrypt `plaintext` for this user."""
        ...

    def open(self, sealed: SealedSecret, *, user_id: str, purpose: str = ...) -> bytes:
        """Decrypt a sealed secret, or raise `EnvelopeDecryptionFailed`."""
        ...


class SecretMasterKeyCipher:
    """Seals a secret under a key derived from a master key with HKDF-SHA256.

    The master key comes from the environment's app secret and never leaves the process.
    Every seal derives a fresh per-secret key from a random salt, so two seeds never share
    a key even though they share a master, and no KMS call is on the path.

    Deprecated for product secrets: build a `PurposeEnvelope` instead of constructing this
    cipher around a hand-derived key. `PurposeEnvelope.legacy` with `LegacyExpandedKey` or
    `LegacyRawKey` opens and writes exactly what this cipher does, so a product moves over
    with no stored value rewritten. It stays the cipher identity seals TOTP seeds with.
    """

    def __init__(self, master_key: bytes) -> None:
        """Bind the cipher to one master key, which must be exactly `MASTER_KEY_BYTES`."""
        if len(master_key) != MASTER_KEY_BYTES:
            msg = (
                f"SecretMasterKeyCipher needs a {MASTER_KEY_BYTES} byte master key, got "
                f"{len(master_key)}. Set IdentitySettings.totp_master_key to the base64 "
                "mfa_master_key from this environment's app secret."
            )
            raise ValueError(msg)
        self._master_key = master_key

    def _derive(self, salt: bytes, context: Mapping[str, str]) -> bytes:
        """Derive the per-secret key for one salt, binding the context into the info.

        `webbpulse.security` holds the one HKDF-SHA256 in the package, so this and a
        product's own derivation cannot drift apart. The output is byte for byte what the
        `cryptography` HKDF this used to call produced for the same master, salt and info,
        so no stored seed needs rewrapping.
        """
        return _per_secret_key(self._master_key, salt, _context_info(HKDF_INFO, context))

    def seal(
        self,
        plaintext: bytes,
        *,
        user_id: str,
        purpose: str = TOTP_ENCRYPTION_PURPOSE,
    ) -> SealedSecret:
        """Encrypt `plaintext` under a key derived for this user from a fresh salt."""
        info = _context_info(HKDF_INFO, encryption_context(user_id, purpose=purpose))
        return _seal_hkdf(self._master_key, info, plaintext, SCHEME_SECRET_HKDF)

    def open(self, sealed: SealedSecret, *, user_id: str, purpose: str = TOTP_ENCRYPTION_PURPOSE) -> bytes:
        """Decrypt a sealed secret, or raise `EnvelopeDecryptionFailed`.

        The context is rebuilt from the caller's `user_id`, never from the row, and it is
        bound into the derivation, so a ciphertext moved to another row derives a different
        key and fails to authenticate.
        """
        if sealed.scheme != SCHEME_SECRET_HKDF:
            msg = f"stored secret uses scheme {sealed.scheme!r}, which this cipher cannot open"
            raise EnvelopeDecryptionFailed(msg)
        info = _context_info(HKDF_INFO, encryption_context(user_id, purpose=purpose))
        return _open_hkdf(self._master_key, info, sealed)


class EnvelopeCipher:
    """Seals and opens a secret with a KMS data key and local AES-256-GCM.

    Holds no key material between calls: the plaintext data key exists only inside `seal`
    and `open`, and is never returned or stored.
    """

    def __init__(self, key_id: str, client: KmsDataKeyClient) -> None:
        """Bind the cipher to one KMS data key and a client that can call it."""
        if not key_id:
            msg = (
                "EnvelopeCipher needs a KMS key id. Set IdentitySettings.data_key_arn to "
                "the identity-data key for this environment. It must not be the signing "
                "key: a key that can both sign tokens and decrypt seeds makes the blast "
                "radius of either compromise the whole of both."
            )
            raise ValueError(msg)
        self._key_id = key_id
        self._client = client

    @property
    def key_id(self) -> str:
        """The KMS key data keys are generated under."""
        return self._key_id

    def seal(
        self,
        plaintext: bytes,
        *,
        user_id: str,
        purpose: str = TOTP_ENCRYPTION_PURPOSE,
    ) -> SealedSecret:
        """Encrypt `plaintext` under a fresh data key bound to this user.

        One `GenerateDataKey` per call: a data key is never reused across secrets, and the
        plaintext key does not outlive the call.
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

        context = encryption_context(user_id, purpose=purpose)
        response = self._client.generate_data_key(
            KeyId=self._key_id,
            NumberOfBytes=AES_KEY_BYTES,
            EncryptionContext=context,
        )
        data_key = bytes(response["Plaintext"])
        wrapped = bytes(response["CiphertextBlob"])

        nonce = os.urandom(GCM_NONCE_BYTES)
        ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, None)
        return SealedSecret(
            ciphertext=_b64(ciphertext),
            nonce=_b64(nonce),
            wrapped_key=_b64(wrapped),
        )

    def open(self, sealed: SealedSecret, *, user_id: str, purpose: str = TOTP_ENCRYPTION_PURPOSE) -> bytes:
        """Decrypt a sealed secret, or raise `EnvelopeDecryptionFailed`.

        The encryption context is rebuilt from the caller's `user_id`, never from the row, so
        a ciphertext moved to another user's row fails to open. Every failure is one type.
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

        if sealed.scheme != SCHEME_KMS_ENVELOPE:
            msg = f"stored secret uses scheme {sealed.scheme!r}, which this cipher cannot open"
            raise EnvelopeDecryptionFailed(msg)

        context = encryption_context(user_id, purpose=purpose)
        try:
            wrapped = _unb64(sealed.wrapped_key)
            nonce = _unb64(sealed.nonce)
            ciphertext = _unb64(sealed.ciphertext)
        except Exception as exc:
            msg = f"stored envelope is not valid base64: {exc}"
            raise EnvelopeDecryptionFailed(msg) from exc

        try:
            response = self._client.decrypt(CiphertextBlob=wrapped, EncryptionContext=context)
            data_key = bytes(response["Plaintext"])
        except Exception as exc:
            msg = f"KMS refused the wrapped data key: {exc}"
            raise EnvelopeDecryptionFailed(msg) from exc

        try:
            return AESGCM(data_key).decrypt(nonce, ciphertext, None)
        except Exception as exc:
            msg = f"the ciphertext did not authenticate: {exc}"
            raise EnvelopeDecryptionFailed(msg) from exc


class LazyCipher:
    """A `TotpCipher` built by its factory on the first seal or open, then kept.

    Lets a service such as `SsoService` be constructed without its master key, so building
    the application reads no app secret and a request that never seals or opens anything
    never reads it. A factory that raises is not cached, so the next use retries.
    """

    def __init__(self, factory: Callable[[], TotpCipher]) -> None:
        """Hold the factory without calling it.

        Args:
            factory: Builds the real cipher, typically by resolving the master key from the
                app secret and returning a `SecretMasterKeyCipher`.
        """
        self._factory = factory
        self._cipher: TotpCipher | None = None
        self._lock = threading.Lock()

    @property
    def built(self) -> bool:
        """Whether the factory has run successfully yet."""
        return self._cipher is not None

    def _resolve(self) -> TotpCipher:
        """The real cipher, calling the factory under a lock the first time.

        Returns:
            The cipher the factory built.
        """
        cipher = self._cipher
        if cipher is not None:
            return cipher
        with self._lock:
            if self._cipher is None:
                self._cipher = self._factory()
            return self._cipher

    def seal(self, plaintext: bytes, *, user_id: str, purpose: str = TOTP_ENCRYPTION_PURPOSE) -> SealedSecret:
        """Encrypt `plaintext` for this user with the real cipher.

        Args:
            plaintext: The bytes to seal.
            user_id: The user the ciphertext is bound to.
            purpose: The purpose the ciphertext is bound to.

        Returns:
            The sealed secret.
        """
        return self._resolve().seal(plaintext, user_id=user_id, purpose=purpose)

    def open(self, sealed: SealedSecret, *, user_id: str, purpose: str = TOTP_ENCRYPTION_PURPOSE) -> bytes:
        """Decrypt a sealed secret with the real cipher.

        Args:
            sealed: The sealed secret.
            user_id: The user it must be bound to.
            purpose: The purpose it must be bound to.

        Returns:
            The plaintext.

        Raises:
            EnvelopeDecryptionFailed: When the real cipher cannot open it.
        """
        return self._resolve().open(sealed, user_id=user_id, purpose=purpose)


class MasterKeyUnavailable(Exception):
    """No usable master key for an envelope.

    Raised on seal and on open, never as a fallback to plaintext, because a secret stored
    in the clear is indistinguishable from one that was never secret. The message names
    no key material.
    """


class MasterKeySource(Protocol):
    """Where an envelope reads its master key, on every seal and open.

    A settings accessor fits as is, so the key is read when it is used and never while the
    application is built. `None` or an empty value means the environment has no key.
    """

    def __call__(self) -> SecretStr | None:
        """Return the master key, or `None` when none is configured."""
        ...


class KeyDerivation(Protocol):
    """How one envelope scheme turns a master key into its keys.

    A scheme derives a root key from the master once per call, then a per-secret key from
    the root, a fresh salt and `secret_info(context)`. `scheme` is stored with every value
    it seals, so a reader picks the derivation that wrote it.
    """

    @property
    def scheme(self) -> str:
        """The scheme name stored in `SealedSecret.scheme`."""
        ...

    def root_key(self, master: SecretStr) -> bytes:
        """Derive the 32 byte root key from the master key.

        Raises:
            MasterKeyUnavailable: When the master key is unusable for this scheme.
        """
        ...

    def secret_info(self, context: str) -> bytes:
        """The HKDF info binding one secret to its context."""
        ...


class SecretEnvelope(Protocol):
    """Seals and opens one kind of secret, bound to a caller-supplied context.

    Independent of where the key comes from: a master-key envelope and a KMS-backed one
    both meet it, and a caller holds this type rather than either.
    """

    def seal(self, plaintext: bytes, *, context: str) -> SealedSecret:
        """Encrypt `plaintext`, bound to `context`.

        Raises:
            MasterKeyUnavailable: When no usable key is configured.
        """
        ...

    def open(self, sealed: SealedSecret, *, context: str) -> bytes:
        """Decrypt a sealed secret bound to `context`.

        Raises:
            MasterKeyUnavailable: When no usable key is configured.
            EnvelopeDecryptionFailed: When the value does not open under `context`.
        """
        ...


@dataclass(frozen=True, slots=True)
class PurposeKey:
    """The current scheme: a root key derived with HKDF-SHA256 for one named purpose.

    The root key is `derive_key(master, info)`, so the master's full bytes go through
    HKDF-Extract rather than a bare hash, and two purposes never share a root key. Each
    secret is then bound to the purpose and its context.

    Attributes:
        info: The full HKDF info, such as `webbpulse/slack-bot-token`.
    """

    info: str

    @property
    def scheme(self) -> str:
        """`SCHEME_PURPOSE_HKDF`."""
        return SCHEME_PURPOSE_HKDF

    def root_key(self, master: SecretStr) -> bytes:
        """Derive the purpose's root key from the master key's UTF-8 bytes.

        Args:
            master: The master key.

        Returns:
            The 32 byte root key.
        """
        from webbpulse.security import derive_key  # noqa: PLC0415

        return derive_key(master.get_secret_value().encode("utf-8"), self.info, AES_KEY_BYTES)

    def secret_info(self, context: str) -> bytes:
        """The per-secret info, binding the purpose and the context.

        Args:
            context: What the secret is bound to.

        Returns:
            The HKDF info bytes.
        """
        return _context_info(PURPOSE_ENVELOPE_INFO, {"context": context, "purpose": self.info})


@dataclass(frozen=True, slots=True)
class LegacyExpandedKey:
    """Reads and writes values sealed by a product's own `SecretMasterKeyCipher` builder.

    Reproduces `SecretMasterKeyCipher(expand_key(sha256(master).digest(), key_info, 32))`
    sealing with `user_id=context, purpose=seal_purpose`, byte for byte, so every value a
    builder of that shape stored still opens.

    Attributes:
        key_info: The builder's HKDF-Expand info, such as `b"standupless.slack-bot-token.v1"`.
        seal_purpose: The `purpose` the builder passed to `seal` and `open`.
    """

    key_info: bytes
    seal_purpose: str

    @property
    def scheme(self) -> str:
        """`SCHEME_SECRET_HKDF`, the scheme `SecretMasterKeyCipher` stores."""
        return SCHEME_SECRET_HKDF

    def root_key(self, master: SecretStr) -> bytes:
        """Expand the SHA-256 of the master key under `key_info`.

        Args:
            master: The master key.

        Returns:
            The 32 byte root key the builder handed to `SecretMasterKeyCipher`.
        """
        from webbpulse.security import expand_key  # noqa: PLC0415

        digest = hashlib.sha256(master.get_secret_value().encode()).digest()
        return expand_key(digest, self.key_info, AES_KEY_BYTES)

    def secret_info(self, context: str) -> bytes:
        """The info `SecretMasterKeyCipher` binds with `user_id=context`.

        Args:
            context: What the secret is bound to.

        Returns:
            The HKDF info bytes.
        """
        return _context_info(HKDF_INFO, encryption_context(context, purpose=self.seal_purpose))


@dataclass(frozen=True, slots=True)
class LegacyRawKey:
    """Reads and writes values sealed by `SecretMasterKeyCipher` around a base64 master key.

    Reproduces `SecretMasterKeyCipher(b64decode(master))` sealing with
    `user_id=context, purpose=seal_purpose`, byte for byte.

    Attributes:
        seal_purpose: The `purpose` the caller passed to `seal` and `open`.
    """

    seal_purpose: str

    @property
    def scheme(self) -> str:
        """`SCHEME_SECRET_HKDF`, the scheme `SecretMasterKeyCipher` stores."""
        return SCHEME_SECRET_HKDF

    def root_key(self, master: SecretStr) -> bytes:
        """Decode the base64 master key, which is the root key itself.

        Args:
            master: The base64 master key.

        Returns:
            The decoded 32 byte key.

        Raises:
            MasterKeyUnavailable: When it is not base64 or not `MASTER_KEY_BYTES` long.
        """
        try:
            raw = base64.b64decode(master.get_secret_value().encode("ascii"), validate=True)
        except ValueError as exc:
            msg = "The master key is not valid base64."
            raise MasterKeyUnavailable(msg) from exc
        if len(raw) != MASTER_KEY_BYTES:
            msg = f"The master key decodes to {len(raw)} bytes, expected {MASTER_KEY_BYTES}."
            raise MasterKeyUnavailable(msg)
        return raw

    def secret_info(self, context: str) -> bytes:
        """The info `SecretMasterKeyCipher` binds with `user_id=context`.

        Args:
            context: What the secret is bound to.

        Returns:
            The HKDF info bytes.
        """
        return _context_info(HKDF_INFO, encryption_context(context, purpose=self.seal_purpose))


class PurposeEnvelope:
    """Seals and opens one purpose's secrets under a key derived from a master key.

    Writes with one `KeyDerivation` and opens any value whose stored scheme matches it or
    one of the readable ones, so a product can move to a new derivation with every stored
    value still opening and none rewritten. The master key is read from its source on
    every call, never at construction.
    """

    def __init__(
        self,
        master: SecretStr | MasterKeySource,
        *,
        write: KeyDerivation,
        read: Sequence[KeyDerivation] = (),
    ) -> None:
        """Bind the envelope to a master key and the schemes it writes and reads.

        Args:
            master: The master key, or a source read on every seal and open.
            write: The derivation new values are sealed with; also readable.
            read: Further derivations accepted on open, one per stored scheme.

        Raises:
            ValueError: When two derivations share a scheme name.
        """
        derivations = [write, *read]
        schemes = [derivation.scheme for derivation in derivations]
        if len(set(schemes)) != len(schemes):
            msg = f"Each readable derivation needs its own scheme, got {schemes}."
            raise ValueError(msg)
        self._master = master
        self._write = write
        self._readable = {derivation.scheme: derivation for derivation in derivations}

    @classmethod
    def for_purpose(
        cls,
        master: SecretStr | MasterKeySource,
        info: str,
        *,
        prefix: str = PURPOSE_INFO_PREFIX,
        legacy: KeyDerivation | None = None,
    ) -> PurposeEnvelope:
        """An envelope writing the current scheme for one purpose.

        Once a value is sealed this way, code that only knows `legacy` cannot open it, so
        switch writes over only where a rollback past this release is not expected.

        Args:
            master: The master key, or a source read on every seal and open.
            info: The purpose name, such as `slack-bot-token`.
            prefix: Prepended to `info` to form the HKDF info.
            legacy: A derivation whose stored values must still open.

        Returns:
            The envelope.

        Raises:
            ValueError: When `info` is empty.
        """
        if not info:
            msg = "A purpose envelope needs a non-empty purpose."
            raise ValueError(msg)
        return cls(master, write=PurposeKey(f"{prefix}{info}"), read=(legacy,) if legacy is not None else ())

    @classmethod
    def legacy(cls, master: SecretStr | MasterKeySource, derivation: KeyDerivation) -> PurposeEnvelope:
        """An envelope that reads and writes one existing scheme, changing no stored byte.

        Args:
            master: The master key, or a source read on every seal and open.
            derivation: The existing scheme, usually `LegacyExpandedKey` or `LegacyRawKey`.

        Returns:
            The envelope.
        """
        return cls(master, write=derivation)

    def _master_key(self) -> SecretStr:
        """The master key from its source.

        Returns:
            The configured master key.

        Raises:
            MasterKeyUnavailable: When the source has none.
        """
        master = self._master if isinstance(self._master, SecretStr) else self._master()
        if master is None or not master.get_secret_value():
            msg = "No master key is configured for this secret envelope."
            raise MasterKeyUnavailable(msg)
        return master

    def seal(self, plaintext: bytes, *, context: str) -> SealedSecret:
        """Encrypt `plaintext` with the write scheme, bound to `context`.

        Args:
            plaintext: The bytes to seal.
            context: What the value belongs to, such as a workspace and a connection id.

        Returns:
            The sealed secret, its scheme recorded.

        Raises:
            ValueError: When `context` is empty.
            MasterKeyUnavailable: When no usable master key is configured.
        """
        _require_context(context)
        root = self._write.root_key(self._master_key())
        return _seal_hkdf(root, self._write.secret_info(context), plaintext, self._write.scheme)

    def open(self, sealed: SealedSecret, *, context: str) -> bytes:
        """Decrypt a sealed secret with the derivation its scheme names.

        The context comes from the caller, never the row, so a value copied to another row
        fails to open.

        Args:
            sealed: The sealed secret.
            context: What the value must belong to.

        Returns:
            The plaintext.

        Raises:
            ValueError: When `context` is empty.
            MasterKeyUnavailable: When no usable master key is configured.
            EnvelopeDecryptionFailed: When the scheme is not readable here or the value
                does not open under `context`.
        """
        _require_context(context)
        master = self._master_key()
        derivation = self._readable.get(sealed.scheme)
        if derivation is None:
            msg = f"stored secret uses scheme {sealed.scheme!r}, which this envelope cannot open"
            raise EnvelopeDecryptionFailed(msg)
        return _open_hkdf(derivation.root_key(master), derivation.secret_info(context), sealed)


def _require_context(context: str) -> None:
    """Refuse an empty context, which would bind a value to nothing.

    Args:
        context: The context to check.

    Raises:
        ValueError: When `context` is empty.
    """
    if not context:
        msg = "A sealed secret must be bound to a non-empty context."
        raise ValueError(msg)


def _context_info(base: bytes, context: Mapping[str, str]) -> bytes:
    """The HKDF info for one sealed secret: a base label, then each context field in key order.

    Args:
        base: The scheme's fixed info label.
        context: The fields the ciphertext is bound to.

    Returns:
        The NUL-joined info bytes.
    """
    return b"\x00".join([base, *(f"{k}={context[k]}".encode() for k in sorted(context))])


def _per_secret_key(root_key: bytes, salt: bytes, info: bytes) -> bytes:
    """Derive one secret's AES-256 key from a root key, its salt and its info.

    Args:
        root_key: The key every secret of one scheme is derived from.
        salt: The secret's own random salt.
        info: The context-bound HKDF info.

    Returns:
        The 32 byte AES key.
    """
    from webbpulse.security import expand_key, extract_key  # noqa: PLC0415

    return expand_key(extract_key(root_key, salt), info, AES_KEY_BYTES)


def _seal_hkdf(root_key: bytes, info: bytes, plaintext: bytes, scheme: str) -> SealedSecret:
    """Seal `plaintext` with AES-256-GCM under a per-secret key from a fresh salt.

    Args:
        root_key: The key the per-secret key is derived from.
        info: The context-bound HKDF info.
        plaintext: The bytes to seal.
        scheme: The scheme name stored with the result.

    Returns:
        The sealed secret, its salt in `wrapped_key`.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

    salt = os.urandom(HKDF_SALT_BYTES)
    nonce = os.urandom(GCM_NONCE_BYTES)
    ciphertext = AESGCM(_per_secret_key(root_key, salt, info)).encrypt(nonce, plaintext, None)
    return SealedSecret(
        ciphertext=_b64(ciphertext),
        nonce=_b64(nonce),
        wrapped_key=_b64(salt),
        scheme=scheme,
    )


def _open_hkdf(root_key: bytes, info: bytes, sealed: SealedSecret) -> bytes:
    """Open a secret sealed by `_seal_hkdf` under the same root key and info.

    Args:
        root_key: The key the per-secret key is derived from.
        info: The context-bound HKDF info, rebuilt by the caller.
        sealed: The sealed secret.

    Returns:
        The plaintext.

    Raises:
        EnvelopeDecryptionFailed: When a field is not base64, the salt is the wrong
            length, or the ciphertext does not authenticate.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

    try:
        salt = _unb64(sealed.wrapped_key)
        nonce = _unb64(sealed.nonce)
        ciphertext = _unb64(sealed.ciphertext)
    except Exception as exc:
        msg = f"stored secret is not valid base64: {exc}"
        raise EnvelopeDecryptionFailed(msg) from exc

    if len(salt) != HKDF_SALT_BYTES:
        msg = f"stored salt is {len(salt)} bytes, expected {HKDF_SALT_BYTES}"
        raise EnvelopeDecryptionFailed(msg)

    try:
        return AESGCM(_per_secret_key(root_key, salt, info)).decrypt(nonce, ciphertext, None)
    except Exception as exc:
        msg = f"the ciphertext did not authenticate: {exc}"
        raise EnvelopeDecryptionFailed(msg) from exc


def _b64(raw: bytes) -> str:
    """Encode bytes as an ASCII base64 string."""
    return base64.b64encode(raw).decode("ascii")


def _unb64(value: str) -> bytes:
    """Decode a strict ASCII base64 string back to bytes."""
    return base64.b64decode(value.encode("ascii"), validate=True)


MASTER_KEY_SECRET_ENTRY: Final = "mfa_master_key"


def resolve_totp_master_key(
    *,
    configured: str = "",
    secret_arn: str | None = None,
    client: Any = None,
) -> str:
    """The base64 TOTP master key, from the environment ahead of the app secret.

    Mirrors how a product resolves its OAuth client secrets: an explicit value wins, then
    `IDENTITY_TOTP_MASTER_KEY`, then the `mfa_master_key` entry of the app secret. Reading it
    from the secret at runtime is what keeps the key out of the Lambda's environment, where
    it would otherwise sit in plaintext configuration.

    Returns an empty string when no source has it, which lets a caller in `kms` mode skip the
    lookup entirely and a misconfigured `secret` mode fail settings validation by name.
    """
    from webbpulse.security import app_secrets  # noqa: PLC0415

    if configured:
        return configured

    from_env = os.environ.get("IDENTITY_TOTP_MASTER_KEY", "")
    if from_env:
        return from_env

    loaded = app_secrets(secret_arn, client=client)
    return str(loaded.get(MASTER_KEY_SECRET_ENTRY, "") or "")
