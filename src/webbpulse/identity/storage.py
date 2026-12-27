"""Storage interfaces for the identity flows, with DynamoDB and in-memory implementations.

Per-entity tables rather than single-table, because TTL is a table-level setting and the
expiring entities must never share a table with the permanent ones.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import logging
import os
import secrets
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from typing import TYPE_CHECKING, Any, Final, Literal, cast

from webbpulse.dynamodb import DEFAULT_BILLING_MODE, ConditionFailed, IndexSpec, KeyAttribute, TableSpec, now_iso
from webbpulse.identity.crypto import SCHEME_KMS_ENVELOPE
from webbpulse.identity.event_sink import deliver
from webbpulse.pagination import iter_all

if TYPE_CHECKING:  # pragma: no cover
    from webbpulse.dynamodb import Repository
    from webbpulse.identity.api_keys import ApiKeyStore
    from webbpulse.identity.device_grant_storage import DeviceCodeStore, DeviceGrantStore
    from webbpulse.identity.event_sink import IdentityEventSink
    from webbpulse.identity.oauth import OAuthLinkStore, OAuthStateStore

    TABLES: tuple[TableSpec, ...]

__all__ = [
    "BILLING_MODE",
    "CREDENTIALS_TABLE",
    "IDENTITY_TOKENS_TABLE",
    "IDENTITY_TTL_ATTRIBUTE",
    "PASSKEYS_TABLE",
    "PASSKEY_CREDENTIAL_INDEX",
    "RECOVERY_CODES_TABLE",
    "REFRESH_FAMILY_INDEX",
    "REFRESH_TOKENS_TABLE",
    "REFRESH_USER_INDEX",
    "REFRESH_USER_INDEX_ENV",
    "TABLES",
    "TOTP_FACTORS_TABLE",
    "USERS_TABLE",
    "WEBAUTHN_CHALLENGES_TABLE",
    "CredentialRecord",
    "CredentialStore",
    "DynamoCredentialStore",
    "DynamoIdentityTokenStore",
    "DynamoPasskeyStore",
    "DynamoRecoveryCodeStore",
    "DynamoRefreshTokenStore",
    "DynamoTotpFactorStore",
    "DynamoWebAuthnChallengeStore",
    "IdentityStores",
    "IdentityTokenPurpose",
    "IdentityTokenRecord",
    "IdentityTokenStore",
    "InMemoryCredentialStore",
    "InMemoryIdentityTokenStore",
    "InMemoryPasskeyStore",
    "InMemoryRecoveryCodeStore",
    "InMemoryRefreshTokenStore",
    "InMemoryTotpFactorStore",
    "InMemoryWebAuthnChallengeStore",
    "PasskeyRecord",
    "PasskeyStore",
    "PurgeCoveredByTtl",
    "RecoveryCodeRecord",
    "RecoveryCodeStore",
    "RefreshTokenRecord",
    "RefreshTokenStore",
    "TableAttribute",
    "TableIndex",
    "TableSpec",
    "TotpFactorRecord",
    "TotpFactorStore",
    "WebAuthnChallengeRecord",
    "WebAuthnChallengeStore",
    "constant_time_equals",
    "hash_token",
    "is_expired",
    "new_token",
]

_log = logging.getLogger(__name__)

USERS_TABLE: Final = "users"
CREDENTIALS_TABLE: Final = "credentials"
REFRESH_TOKENS_TABLE: Final = "refresh-tokens"
IDENTITY_TOKENS_TABLE: Final = "identity-tokens"
TOTP_FACTORS_TABLE: Final = "totp-factors"
RECOVERY_CODES_TABLE: Final = "recovery-codes"

PASSKEYS_TABLE: Final = "passkeys"
WEBAUTHN_CHALLENGES_TABLE: Final = "webauthn-challenges"

REFRESH_FAMILY_INDEX: Final = "family_id-generation-index"

REFRESH_USER_INDEX: Final = "user_id-family_id-index"

REFRESH_USER_INDEX_ENV: Final = "IDENTITY_REFRESH_USER_INDEX"

PASSKEY_CREDENTIAL_INDEX: Final = "credential_id-index"

IDENTITY_TTL_ATTRIBUTE: Final = "expires_at"
"""The TTL attribute on every identity table that has one. Only session state expires."""

BILLING_MODE: Final = DEFAULT_BILLING_MODE
"""On-demand billing, matching the platform module's default for every identity table."""

type IdentityTokenPurpose = Literal["verify_email", "reset_password", "mfa_ticket", "desktop_handoff", "change_email"]

type WebAuthnChallengePurpose = Literal["register", "login", "step_up"]

TOKEN_BYTES: Final = 32


class PurgeCoveredByTtl(NotImplementedError):
    """A store cannot enumerate a user's rows, and needs not: every row expires on its own.

    Raised by `delete_all_for_user` on a table with no user index whose rows are short-lived
    session state, never a long-lived secret, so the table's TTL is the purge. A subclass of
    `NotImplementedError`, so a caller catching that still catches this; `purge_user` tells
    the two apart, reporting this one in `PurgeResult.ttl_covered` at INFO rather than in
    `unsupported` at WARNING.
    """


def new_token() -> str:
    """A fresh 256-bit token, base64url without padding.

    `secrets.token_urlsafe` rather than `uuid4`, whose 122 bits and fixed version and
    variant characters are a poor shape for a value that only has to be unguessable.
    """
    return secrets.token_urlsafe(TOKEN_BYTES)


def hash_token(token: str) -> str:
    """The stored form of a token: hex SHA-256 of its UTF-8 bytes.

    SHA-256 and not bcrypt: these tokens carry 256 bits from a CSPRNG, so there is
    nothing to brute-force. Hex because the value is a DynamoDB partition key.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _now() -> datetime:
    """The current UTC time, as one seam every expiry check shares."""
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class CredentialRecord:
    """One credential for one user. In M2 this is the bcrypt password hash.

    `secret` is the stored form and never the presented one: for a password that is the
    bcrypt hash, and nothing that reads this record ever holds a plaintext.
    """

    user_id: str
    credential_type: str
    secret: str
    created_at: str = ""
    updated_at: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RefreshTokenRecord:
    """One generation of one refresh family.

    A family is one login. Rotation writes a new record and marks this one consumed,
    recording `successor_hash` so a replay inside the grace window gets that successor.
    `auth_time` is when the person last proved who they are in this family, in epoch
    seconds: the login, or a later step-up. Rotation copies it rather than bumping it, and
    `0` means a record written before the field existed. `amr` is the sign-in's `amr`,
    copied by rotation so every refreshed access token reports how the session began; empty
    means a record written before the field existed. `ip_last_seen` is the address the
    generation was minted from, so the newest generation says where the session was last
    used; empty for a record written before the field existed. `client`, `platform` and
    `browser` are the coarse client, operating system and browser family the family was
    started from, as `client_from_user_agent`, `platform_from_user_agent` and
    `browser_from_user_agent` read them.
    """

    token_hash: str
    family_id: str
    user_id: str
    generation: int
    created_at: str
    expires_at: int
    consumed_at: str = ""
    successor_hash: str = ""
    revoked: bool = False
    device: str = ""
    ip_first_seen: str = ""
    family_started_at: str = ""
    auth_time: int = 0
    amr: tuple[str, ...] = ()
    ip_last_seen: str = ""
    client: str = ""
    platform: str = ""
    browser: str = ""

    @property
    def is_consumed(self) -> bool:
        """Whether this generation has been rotated away."""
        return bool(self.consumed_at)


@dataclass(frozen=True, slots=True)
class IdentityTokenRecord:
    """A single-use, time-limited token: an email link, an MFA ticket or a desktop handoff code.

    `attributes` holds purpose-specific data the redeemer needs, such as the PKCE challenge
    and session state a desktop handoff code is bound to. It is empty for the email links.
    """

    token_hash: str
    purpose: IdentityTokenPurpose
    user_id: str
    created_at: str
    expires_at: int
    consumed_at: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TotpFactorRecord:
    """One user's TOTP factor: the sealed seed, its state, and the replay watermark.

    An empty `activated_at` means enrolled but not confirmed, and does not gate login.
    `last_used_step` is the highest step ever accepted, and is the whole replay defence.

    `secret_scheme` names the cipher that sealed the seed, because the two formats are not
    interchangeable and a row has to say which one it is. It defaults to the envelope
    scheme so a row written before the master key cipher existed reads back correctly.
    """

    user_id: str
    secret_ciphertext: str
    secret_nonce: str
    wrapped_data_key: str
    created_at: str
    activated_at: str = ""
    last_used_step: int = 0
    secret_scheme: str = SCHEME_KMS_ENVELOPE

    @property
    def is_active(self) -> bool:
        """Whether this factor gates login. Enrolled but unconfirmed factors do not."""
        return bool(self.activated_at)


@dataclass(frozen=True, slots=True)
class RecoveryCodeRecord:
    """One recovery code, stored as its hash, spent at most once.

    Hashed rather than sealed, because a recovery code is only ever compared. An empty
    `used_at` means unspent; rows are marked rather than deleted so they can be audited.
    """

    user_id: str
    code_hash: str
    created_at: str
    used_at: str = ""


@dataclass(frozen=True, slots=True)
class PasskeyRecord:
    """One WebAuthn credential: its public key, its signature counter, and its label.

    The stored half is public, so nothing here is hashed or encrypted. `sign_count`
    migrates as stored, since importing it as zero would disarm clone detection forever.
    """

    user_id: str
    credential_id: str
    public_key: str
    sign_count: int = 0
    name: str = ""
    created_at: str = ""
    last_used_at: str = ""
    transports: tuple[str, ...] = ()
    aaguid: str = ""
    backup_eligible: bool = False
    backup_state: bool = False
    user_verified: bool = False


@dataclass(frozen=True, slots=True)
class WebAuthnChallengeRecord:
    """One outstanding WebAuthn challenge, spent by the ceremony that follows it.

    A table rather than a signed token, because single use is a property of storage.
    `user_id` is empty for a passwordless login challenge, and set for a registration or a
    step-up challenge, both of which are scoped to one subject.
    """

    challenge_id: str
    challenge: str
    purpose: WebAuthnChallengePurpose
    created_at: str
    expires_at: int
    user_id: str = ""


class CredentialStore(ABC):
    """The `credentials` table: hash `user_id`, range `credential_type`, no TTL ever."""

    @abstractmethod
    def get(self, user_id: str, credential_type: str) -> CredentialRecord | None:
        """The credential, or `None`.

        Must cost the same whether or not it finds one, so far as the store controls that: a
        lookup that is slower when it succeeds is a timing oracle for whether an account exists.
        """

    @abstractmethod
    def put(self, record: CredentialRecord) -> None:
        """Write or replace a credential."""

    @abstractmethod
    def delete(self, user_id: str, credential_type: str) -> None:
        """Remove a credential. Idempotent: removing an absent one is not an error."""

    @abstractmethod
    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every credential a user holds, returning how many rows went.

        For the account deletion purge, where no credential type survives. Idempotent: a
        user with none returns zero.
        """


class RefreshTokenStore(ABC):
    """The `refresh-tokens` table: hash `token_hash`, GSI on the family, TTL `expires_at`."""

    @abstractmethod
    def get(self, token_hash: str) -> RefreshTokenRecord | None:
        """The record for a presented token, expired ones included.

        Expired records are returned rather than hidden, because the caller has to tell
        "expired" from "never existed". `is_expired` is the caller's check.
        """

    @abstractmethod
    def put(self, record: RefreshTokenRecord) -> None:
        """Write a new generation."""

    @abstractmethod
    def consume(
        self, token_hash: str, *, successor_hash: str, consumed_at: str | None = None
    ) -> RefreshTokenRecord | None:
        """Atomically mark this token consumed, returning the record as it was before.

        The check and the consume must be one operation, or two concurrent refreshes both
        succeed. Returns `None` when the condition failed, meaning already consumed or absent.
        """

    @abstractmethod
    def revoke_family(self, family_id: str) -> int:
        """Revoke every generation of a family. Returns how many were revoked.

        Queries `family_id-generation-index`. Revoking rather than deleting, because a
        revoked record still has to answer a later replay of the same token.
        """

    @abstractmethod
    def revoke_all_for_user(self, user_id: str, *, except_family_id: str = "") -> int:
        """Revoke every family for a user, sparing `except_family_id`.

        A password change spares the session it was made from, which has just re-proved the
        password. A reset passes nothing, because that session might be the attacker's.

        An implementation that cannot enumerate a user's families raises `NotImplementedError`
        rather than guessing. `SessionService.revoke_all_for_user` treats that as nothing
        revoked, so callers must pass `family_ids` to revoke anything on such a store.
        """

    def revoke_all_for_device(self, user_id: str, device: str) -> int:
        """Revoke every family of one user whose `device` label is exactly `device`.

        What revoking one authorized OAuth client calls, since the authorization server
        labels each family it starts `mcp:<client_id>`. Returns how many records changed.
        The base raises `NotImplementedError`, as an implementation that cannot enumerate a
        user's families does for `revoke_all_for_user`.
        """
        msg = "This store cannot enumerate a user's refresh families by device."
        raise NotImplementedError(msg)

    def latest_by_family_for_user(self, user_id: str) -> list[RefreshTokenRecord]:
        """The newest generation of every family a user holds, expired and revoked ones included.

        What the session list reads: one record per family, which carries the family's
        device label, first-seen address, start time and current expiry. The caller filters
        out what is no longer live. The base raises `NotImplementedError`, as a store that
        cannot enumerate a user's families does for `revoke_all_for_user`.
        """
        msg = "This store cannot enumerate a user's refresh families."
        raise NotImplementedError(msg)

    def set_family_auth_time(self, family_id: str, auth_time: int) -> int:
        """Record a step-up on every generation of a family. Returns how many rows changed.

        What keeps a step-up alive across the next refresh, since rotation copies `auth_time`
        from the generation it consumes. Never moves `auth_time` backwards. The base raises
        `NotImplementedError`, which `SessionService.record_reauthentication` reports as
        nothing recorded.
        """
        msg = "This store cannot update a refresh family's auth_time."
        raise NotImplementedError(msg)

    def family_amr(self, family_id: str) -> tuple[str, ...]:
        """The sign-in `amr` a family was started with, empty when none was recorded.

        Every generation carries the same `amr`, so any row of the family answers. The base
        raises `NotImplementedError`, which `SessionService.family_amr` reports as empty.
        """
        msg = "This store cannot read a refresh family by its id."
        raise NotImplementedError(msg)

    @abstractmethod
    def delete_all_for_user(self, user_id: str) -> int:
        """Delete every refresh row a user holds, returning how many rows went.

        The account deletion purge, and the one caller that deletes rather than revokes: a
        revoked row still has to answer a replay, and a purged user has nothing left to
        replay against. An implementation that cannot enumerate a user's rows raises
        `NotImplementedError`, exactly as `revoke_all_for_user` does.
        """


class IdentityTokenStore(ABC):
    """The `identity-tokens` table: hash `token_hash`, TTL `expires_at`, single use."""

    @abstractmethod
    def get(self, token_hash: str) -> IdentityTokenRecord | None:
        """The record, expired ones included, for the same reason `RefreshTokenStore` does."""

    @abstractmethod
    def put(self, record: IdentityTokenRecord) -> None:
        """Write a new link."""

    @abstractmethod
    def consume(self, token_hash: str, *, consumed_at: str | None = None) -> IdentityTokenRecord | None:
        """Atomically mark a link used, returning it as it was, or `None` if already used."""

    @abstractmethod
    def revoke_for_user(self, user_id: str, purpose: IdentityTokenPurpose) -> int:
        """Invalidate outstanding links of a purpose for a user, as issuing a new one does."""

    @abstractmethod
    def delete_all_for_user(self, user_id: str) -> int:
        """Delete every outstanding link for a user, of any purpose, returning how many went.

        The account deletion purge. An implementation whose table carries no user index
        raises `PurgeCoveredByTtl`, since every row expires within a day, which `purge_user`
        reports as nothing deleted.
        """


class TotpFactorStore(ABC):
    """The `totp-factors` table: hash `user_id`, no range, no TTL ever.

    One factor per user, so re-enrolment replaces the seed rather than adding a row. A TTL
    here would silently remove a user's second factor, so the table must never carry one.
    """

    @abstractmethod
    def get(self, user_id: str) -> TotpFactorRecord | None:
        """The factor, active or merely enrolled. The caller checks `is_active`."""

    @abstractmethod
    def put(self, record: TotpFactorRecord) -> None:
        """Write or replace a factor. Re-enrolment overwrites, per the class docstring."""

    @abstractmethod
    def activate(self, user_id: str, *, step: int, activated_at: str | None = None) -> bool:
        """Confirm a pending factor with its first verified code.

        Returns `False` when there is no factor or it is already active, so a replayed
        activation cannot reset `last_used_step` and reopen a spent code's window.
        """

    @abstractmethod
    def record_use(self, user_id: str, *, step: int) -> bool:
        """Advance the replay watermark, refusing anything not strictly newer.

        Returns `False` when `step` is not greater than the stored value. Must be one atomic
        conditional write, or two requests carrying the same captured code both accept.
        """

    @abstractmethod
    def delete(self, user_id: str) -> None:
        """Remove the factor entirely, for a user disabling TOTP."""


class RecoveryCodeStore(ABC):
    """The `recovery-codes` table: hash `user_id`, range `code_hash`, no TTL ever.

    The range key is the hash, so spending a code is a point write on the primary key with
    no index and no scan, and a whole set is one `Query` on the partition.
    """

    @abstractmethod
    def put_many(self, records: Iterable[RecoveryCodeRecord]) -> None:
        """Write a fresh set. Called only after `delete_for_user`, never to append."""

    @abstractmethod
    def list_for_user(self, user_id: str) -> list[RecoveryCodeRecord]:
        """Every code for a user, spent ones included, so remaining can be counted."""

    @abstractmethod
    def consume(self, user_id: str, code_hash: str, *, used_at: str | None = None) -> bool:
        """Atomically spend one code, returning `False` if unknown or already spent.

        Conditional because two requests presenting the same code concurrently must not both
        succeed, and only the database can settle that.
        """

    @abstractmethod
    def delete_for_user(self, user_id: str) -> int:
        """Remove every code for a user, for regeneration or for disabling MFA."""


class PasskeyStore(ABC):
    """The `passkeys` table: hash `user_id`, range `credential_id`, no TTL ever.

    The GSI settles the second access pattern, which wants the opposite key. No TTL: under
    `passkeys_passwordless` a passkey may be the only way a user signs in.
    """

    @abstractmethod
    def get(self, user_id: str, credential_id: str) -> PasskeyRecord | None:
        """One passkey by its primary key, for rename and delete."""

    @abstractmethod
    def find_by_credential_id(self, credential_id: str) -> PasskeyRecord | None:
        """The passkey with this credential id, whoever owns it, or `None`.

        The login path, and the only read that goes through the GSI. An unknown credential
        is an ordinary refusal rather than an error.
        """

    @abstractmethod
    def list_for_user(self, user_id: str) -> list[PasskeyRecord]:
        """Every passkey a user has, for the management list and for `exclude_credentials`."""

    @abstractmethod
    def put(self, record: PasskeyRecord) -> None:
        """Write a new passkey, refusing a credential id already registered to anyone.

        Conditional on the primary key not existing. The cross-account case is a separate
        check the caller makes, since this method can only condition on its own key.
        """

    @abstractmethod
    def record_use(self, user_id: str, credential_id: str, *, sign_count: int, used_at: str) -> None:
        """Advance the signature counter and the last-used stamp after a good assertion.

        Unconditional, unlike `TotpFactorStore.record_use`: the challenge is the replay
        defence here, and the counter detects a clone after the fact.
        """

    @abstractmethod
    def delete(self, user_id: str, credential_id: str) -> bool:
        """Remove one passkey, returning `False` if it was not there.

        Scoped by `user_id` as well as by credential, so a caller cannot delete a passkey it
        does not own even if it learns another user's credential id.
        """

    @abstractmethod
    def rename(self, user_id: str, credential_id: str, *, name: str) -> bool:
        """Set the label on one passkey, returning `False` if it was not there."""

    @abstractmethod
    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every passkey a user holds, returning how many rows went.

        The account deletion purge. Idempotent: a user with no passkeys returns zero.
        """


class WebAuthnChallengeStore(ABC):
    """The `webauthn-challenges` table: hash `challenge_id`, TTL `expires_at`, single use.

    The TTL is storage reclamation and never the access control: `consume` checks the
    deadline in code, because DynamoDB deletes on its own schedule.
    """

    @abstractmethod
    def put(self, record: WebAuthnChallengeRecord) -> None:
        """Write a freshly minted challenge."""

    @abstractmethod
    def consume(self, challenge_id: str) -> WebAuthnChallengeRecord | None:
        """Atomically spend a challenge, returning it, or `None` if unknown or already spent.

        Deletes rather than marks, because a spent challenge has nothing to audit and its
        only property is that it does not work twice. Expiry is checked here, not by the TTL.
        """

    @abstractmethod
    def delete_all_for_user(self, user_id: str) -> int:
        """Delete every outstanding challenge carrying this user id, returning how many went.

        A login challenge for a discoverable credential carries no user id and is therefore
        out of reach here; the TTL reclaims it within five minutes either way. An
        implementation whose table carries no user index raises `PurgeCoveredByTtl`.
        """


@dataclass(frozen=True, slots=True)
class IdentityStores:
    """The stores `build_identity_router` takes, in one object.

    One argument rather than one per milestone. Every field defaults to `None`, so a
    caller that mounts only the discovery routes passes nothing at all.
    """

    credentials: CredentialStore | None = None
    refresh_tokens: RefreshTokenStore | None = None
    identity_tokens: IdentityTokenStore | None = None
    totp_factors: TotpFactorStore | None = None
    recovery_codes: RecoveryCodeStore | None = None
    oauth_states: OAuthStateStore | None = None
    oauth_links: OAuthLinkStore | None = None
    passkeys: PasskeyStore | None = None
    webauthn_challenges: WebAuthnChallengeStore | None = None
    api_keys: ApiKeyStore | None = None
    """The `api-keys` table, set only by a product that has one, so `purge_user` deletes a
    deleted user's keys. Left `None`, the purge skips it, as it would any absent store."""
    device_grants: DeviceGrantStore | None = None
    """The `device-grants` table, for a product with the device grant on. Set, a password
    change or reset revokes the user's CLI logins and `purge_user` deletes them.
    `build_identity_router` fills it from `device_grant_stores`; a purge Lambda that builds
    its own `IdentityFlows` must set it."""
    device_codes: DeviceCodeStore | None = None
    """The `device-codes` table, so `purge_user` deletes the requests a deleted user decided
    and their failed lookup counters. Filled and required alongside `device_grants`."""

    def require_credentials(self) -> CredentialStore:
        """The credential store, or a `ValueError` if it was not configured."""
        return _require(self.credentials, "credentials")

    def require_refresh_tokens(self) -> RefreshTokenStore:
        """The refresh token store, or a `ValueError` if it was not configured."""
        return _require(self.refresh_tokens, "refresh_tokens")

    def require_identity_tokens(self) -> IdentityTokenStore:
        """The identity token store, or a `ValueError` if it was not configured."""
        return _require(self.identity_tokens, "identity_tokens")

    def require_totp_factors(self) -> TotpFactorStore:
        """The TOTP factor store, or a `ValueError` if it was not configured."""
        return _require(self.totp_factors, "totp_factors")

    def require_recovery_codes(self) -> RecoveryCodeStore:
        """The recovery code store, or a `ValueError` if it was not configured."""
        return _require(self.recovery_codes, "recovery_codes")

    def require_oauth_states(self) -> OAuthStateStore:
        """The OAuth state store, or a `ValueError` if it was not configured."""
        return _require(self.oauth_states, "oauth_states")

    def require_oauth_links(self) -> OAuthLinkStore:
        """The OAuth link store, or a `ValueError` if it was not configured."""
        return _require(self.oauth_links, "oauth_links")

    def require_passkeys(self) -> PasskeyStore:
        """The passkey store, or a `ValueError` if it was not configured."""
        return _require(self.passkeys, "passkeys")

    def require_webauthn_challenges(self) -> WebAuthnChallengeStore:
        """The WebAuthn challenge store, or a `ValueError` if it was not configured."""
        return _require(self.webauthn_challenges, "webauthn_challenges")

    def require_api_keys(self) -> ApiKeyStore:
        """The API key store, or a `ValueError` if it was not configured."""
        return _require(self.api_keys, "api_keys")


def _require[StoreT](store: StoreT | None, name: str) -> StoreT:
    """The store, or a `ValueError` naming the one that was not configured."""
    if store is None:
        msg = (
            f"IdentityStores.{name} is not configured, and a flow needed it. Pass a "
            f"Dynamo{name.title().replace('_', '')}Store in production, or the InMemory "
            "equivalent in a test."
        )
        raise ValueError(msg)
    return store


class InMemoryCredentialStore(CredentialStore):
    """Dict-backed `CredentialStore`, keyed as the table is."""

    def __init__(self) -> None:
        """Start with an empty backing dict."""
        self._items: dict[tuple[str, str], CredentialRecord] = {}

    def get(self, user_id: str, credential_type: str) -> CredentialRecord | None:
        """The credential, or `None`."""
        return self._items.get((user_id, credential_type))

    def put(self, record: CredentialRecord) -> None:
        """Write or replace a credential."""
        now = now_iso()
        existing = self._items.get((record.user_id, record.credential_type))
        self._items[(record.user_id, record.credential_type)] = CredentialRecord(
            user_id=record.user_id,
            credential_type=record.credential_type,
            secret=record.secret,
            created_at=record.created_at or (existing.created_at if existing else now),
            updated_at=record.updated_at or now,
            attributes=dict(record.attributes),
        )

    def delete(self, user_id: str, credential_type: str) -> None:
        """Remove a credential. Idempotent: removing an absent one is not an error."""
        self._items.pop((user_id, credential_type), None)

    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every credential a user holds, returning how many rows went."""
        keys = [key for key in self._items if key[0] == user_id]
        for key in keys:
            del self._items[key]
        return len(keys)


class InMemoryRefreshTokenStore(RefreshTokenStore):
    """Dict-backed `RefreshTokenStore` with the same atomicity and expiry semantics.

    `consume` has the same return contract as the DynamoDB one: the record as it was
    before the write, or `None` when the condition would have failed.
    """

    def __init__(self) -> None:
        """Start with an empty backing dict."""
        self._items: dict[str, RefreshTokenRecord] = {}

    def get(self, token_hash: str) -> RefreshTokenRecord | None:
        """The record for a presented token, expired ones included."""
        return self._items.get(token_hash)

    def put(self, record: RefreshTokenRecord) -> None:
        """Write a new generation."""
        self._items[record.token_hash] = record

    def consume(
        self, token_hash: str, *, successor_hash: str, consumed_at: str | None = None
    ) -> RefreshTokenRecord | None:
        """Atomically mark this token consumed, returning the record **as it was before**."""
        existing = self._items.get(token_hash)
        if existing is None or existing.is_consumed:
            return None
        self._items[token_hash] = dataclasses.replace(
            existing,
            consumed_at=consumed_at or now_iso(),
            successor_hash=successor_hash,
        )
        return existing

    def revoke_family(self, family_id: str) -> int:
        """Revoke every generation of a family. Returns how many were revoked."""
        count = 0
        for token_hash, record in list(self._items.items()):
            if record.family_id == family_id and not record.revoked:
                self._items[token_hash] = dataclasses.replace(record, revoked=True)
                count += 1
        return count

    def set_family_auth_time(self, family_id: str, auth_time: int) -> int:
        """Record a step-up on every generation of a family, never moving it backwards."""
        count = 0
        for token_hash, record in list(self._items.items()):
            if record.family_id == family_id and record.auth_time < auth_time:
                self._items[token_hash] = dataclasses.replace(record, auth_time=auth_time)
                count += 1
        return count

    def family_amr(self, family_id: str) -> tuple[str, ...]:
        """The sign-in `amr` a family was started with, empty when none was recorded."""
        for record in self._items.values():
            if record.family_id == family_id and record.amr:
                return record.amr
        return ()

    def revoke_all_for_user(self, user_id: str, *, except_family_id: str = "") -> int:
        """Revoke every family for a user. What a password reset and "sign out everywhere" call."""
        count = 0
        for token_hash, record in list(self._items.items()):
            if record.family_id == except_family_id:
                continue
            if record.user_id == user_id and not record.revoked:
                self._items[token_hash] = dataclasses.replace(record, revoked=True)
                count += 1
        return count

    def latest_by_family_for_user(self, user_id: str) -> list[RefreshTokenRecord]:
        """The newest generation of every family a user holds, expired and revoked ones included."""
        latest: dict[str, RefreshTokenRecord] = {}
        for record in self._items.values():
            if record.user_id != user_id:
                continue
            current = latest.get(record.family_id)
            if current is None or record.generation > current.generation:
                latest[record.family_id] = record
        return sorted(latest.values(), key=lambda record: record.family_id)

    def revoke_all_for_device(self, user_id: str, device: str) -> int:
        """Revoke every family of one user whose `device` label is exactly `device`."""
        families = {
            record.family_id for record in self._items.values() if record.user_id == user_id and record.device == device
        }
        return sum(self.revoke_family(family_id) for family_id in sorted(families))

    def delete_all_for_user(self, user_id: str) -> int:
        """Delete every refresh row a user holds, returning how many rows went."""
        hashes = [token_hash for token_hash, record in self._items.items() if record.user_id == user_id]
        for token_hash in hashes:
            del self._items[token_hash]
        return len(hashes)


class InMemoryIdentityTokenStore(IdentityTokenStore):
    """Dict-backed `IdentityTokenStore`."""

    def __init__(self) -> None:
        """Start with an empty backing dict."""
        self._items: dict[str, IdentityTokenRecord] = {}

    def get(self, token_hash: str) -> IdentityTokenRecord | None:
        """The record, expired ones included, for the same reason `RefreshTokenStore` does."""
        return self._items.get(token_hash)

    def put(self, record: IdentityTokenRecord) -> None:
        """Write a new link."""
        self._items[record.token_hash] = record

    def consume(self, token_hash: str, *, consumed_at: str | None = None) -> IdentityTokenRecord | None:
        """Atomically mark a link used, returning it as it was, or `None` if already used."""
        existing = self._items.get(token_hash)
        if existing is None or existing.consumed_at:
            return None
        self._items[token_hash] = dataclasses.replace(existing, consumed_at=consumed_at or now_iso())
        return existing

    def revoke_for_user(self, user_id: str, purpose: IdentityTokenPurpose) -> int:
        """Invalidate outstanding links of a purpose for a user, as issuing a new one does."""
        count = 0
        marker = now_iso()
        for token_hash, record in list(self._items.items()):
            if record.user_id == user_id and record.purpose == purpose and not record.consumed_at:
                self._items[token_hash] = dataclasses.replace(record, consumed_at=marker)
                count += 1
        return count

    def delete_all_for_user(self, user_id: str) -> int:
        """Delete every outstanding link for a user, of any purpose, returning how many went."""
        hashes = [token_hash for token_hash, record in self._items.items() if record.user_id == user_id]
        for token_hash in hashes:
            del self._items[token_hash]
        return len(hashes)


class InMemoryTotpFactorStore(TotpFactorStore):
    """Dict-backed `TotpFactorStore`, keyed as the table is."""

    def __init__(self) -> None:
        """Start with an empty backing dict."""
        self._items: dict[str, TotpFactorRecord] = {}

    def get(self, user_id: str) -> TotpFactorRecord | None:
        """The factor, active or merely enrolled. The caller checks `is_active`."""
        return self._items.get(user_id)

    def put(self, record: TotpFactorRecord) -> None:
        """Write or replace a factor. Re-enrolment overwrites, per the class docstring."""
        self._items[record.user_id] = record

    def activate(self, user_id: str, *, step: int, activated_at: str | None = None) -> bool:
        """Confirm a pending factor with its first verified code."""
        existing = self._items.get(user_id)
        if existing is None or existing.is_active:
            return False
        self._items[user_id] = dataclasses.replace(
            existing, activated_at=activated_at or now_iso(), last_used_step=step
        )
        return True

    def record_use(self, user_id: str, *, step: int) -> bool:
        """Advance the replay watermark, refusing anything not strictly newer."""
        existing = self._items.get(user_id)
        if existing is None or step <= existing.last_used_step:
            return False
        self._items[user_id] = dataclasses.replace(existing, last_used_step=step)
        return True

    def delete(self, user_id: str) -> None:
        """Remove the factor entirely, for a user disabling TOTP."""
        self._items.pop(user_id, None)


class InMemoryRecoveryCodeStore(RecoveryCodeStore):
    """Dict-backed `RecoveryCodeStore`, keyed by the table's composite key."""

    def __init__(self) -> None:
        """Start with an empty backing dict."""
        self._items: dict[tuple[str, str], RecoveryCodeRecord] = {}

    def put_many(self, records: Iterable[RecoveryCodeRecord]) -> None:
        """Write a fresh set. Called only after `delete_for_user`, never to append."""
        for record in records:
            self._items[(record.user_id, record.code_hash)] = record

    def list_for_user(self, user_id: str) -> list[RecoveryCodeRecord]:
        """Every code for a user, spent ones included, so remaining can be counted."""
        return [record for (owner, _), record in self._items.items() if owner == user_id]

    def consume(self, user_id: str, code_hash: str, *, used_at: str | None = None) -> bool:
        """Atomically spend one code, returning `False` if unknown or already spent."""
        existing = self._items.get((user_id, code_hash))
        if existing is None or existing.used_at:
            return False
        self._items[(user_id, code_hash)] = dataclasses.replace(existing, used_at=used_at or now_iso())
        return True

    def delete_for_user(self, user_id: str) -> int:
        """Remove every code for a user, for regeneration or for disabling MFA."""
        keys = [key for key in self._items if key[0] == user_id]
        for key in keys:
            del self._items[key]
        return len(keys)


class InMemoryPasskeyStore(PasskeyStore):
    """Dict-backed `PasskeyStore`, keyed by the table's composite key.

    `find_by_credential_id` walks the values rather than keeping a second dict, which
    cannot drift out of step the way two mappings would.
    """

    def __init__(self) -> None:
        """Start with an empty backing dict."""
        self._items: dict[tuple[str, str], PasskeyRecord] = {}

    def get(self, user_id: str, credential_id: str) -> PasskeyRecord | None:
        """One passkey by its primary key, for rename and delete."""
        return self._items.get((user_id, credential_id))

    def find_by_credential_id(self, credential_id: str) -> PasskeyRecord | None:
        """The passkey with this credential id, whoever owns it, or `None`."""
        for (_, stored_id), record in self._items.items():
            if stored_id == credential_id:
                return record
        return None

    def list_for_user(self, user_id: str) -> list[PasskeyRecord]:
        """Every passkey a user has, for the management list and for `exclude_credentials`."""
        return [record for (owner, _), record in self._items.items() if owner == user_id]

    def put(self, record: PasskeyRecord) -> None:
        """Write a new passkey, refusing a credential id already registered to anyone."""
        key = (record.user_id, record.credential_id)
        if key in self._items:
            msg = f"passkey {record.credential_id[:12]} is already registered"
            raise KeyError(msg)
        self._items[key] = dataclasses.replace(record, created_at=record.created_at or now_iso())

    def record_use(self, user_id: str, credential_id: str, *, sign_count: int, used_at: str) -> None:
        """Advance the signature counter and the last-used stamp after a good assertion."""
        existing = self._items.get((user_id, credential_id))
        if existing is None:
            return
        self._items[(user_id, credential_id)] = dataclasses.replace(
            existing, sign_count=sign_count, last_used_at=used_at
        )

    def delete(self, user_id: str, credential_id: str) -> bool:
        """Remove one passkey, returning `False` if it was not there."""
        return self._items.pop((user_id, credential_id), None) is not None

    def rename(self, user_id: str, credential_id: str, *, name: str) -> bool:
        """Set the label on one passkey, returning `False` if it was not there."""
        existing = self._items.get((user_id, credential_id))
        if existing is None:
            return False
        self._items[(user_id, credential_id)] = dataclasses.replace(existing, name=name)
        return True

    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every passkey a user holds, returning how many rows went."""
        keys = [key for key in self._items if key[0] == user_id]
        for key in keys:
            del self._items[key]
        return len(keys)


class InMemoryWebAuthnChallengeStore(WebAuthnChallengeStore):
    """Dict-backed `WebAuthnChallengeStore`, deleting on consumption as the real one does."""

    def __init__(self) -> None:
        """Start with an empty backing dict."""
        self._items: dict[str, WebAuthnChallengeRecord] = {}

    def put(self, record: WebAuthnChallengeRecord) -> None:
        """Write a freshly minted challenge."""
        self._items[record.challenge_id] = record

    def consume(self, challenge_id: str) -> WebAuthnChallengeRecord | None:
        """Atomically spend a challenge, returning it, or `None` if unknown or already spent."""
        existing = self._items.pop(challenge_id, None)
        if existing is None or is_expired(existing.expires_at):
            return None
        return existing

    def delete_all_for_user(self, user_id: str) -> int:
        """Delete every outstanding challenge carrying this user id, returning how many went."""
        if not user_id:
            return 0
        ids = [challenge_id for challenge_id, record in self._items.items() if record.user_id == user_id]
        for challenge_id in ids:
            del self._items[challenge_id]
        return len(ids)


class DynamoCredentialStore(CredentialStore):
    """`CredentialStore` over a `webbpulse.dynamodb.Repository`.

    Takes the repository rather than building one, so the caller owns the table name,
    prefix and region, and this module needs no boto3 at import.
    """

    def __init__(self, repository: Repository) -> None:
        """Bind this store to the repository holding its table."""
        self._repo = repository

    def get(self, user_id: str, credential_type: str) -> CredentialRecord | None:
        """The credential, or `None`.

        Read consistently, so a login straight after a registration or a password change
        finds the credential just written.
        """
        item = self._repo.get({"user_id": user_id, "credential_type": credential_type}, consistent=True)
        if item is None:
            return None
        return _credential_from_item(item)

    def put(self, record: CredentialRecord) -> None:
        """Write or replace a credential."""
        now = now_iso()
        self._repo.put(
            {
                **dict(record.attributes),
                "user_id": record.user_id,
                "credential_type": record.credential_type,
                "secret": record.secret,
                "created_at": record.created_at or now,
                "updated_at": record.updated_at or now,
            }
        )

    def delete(self, user_id: str, credential_type: str) -> None:
        """Remove a credential. Idempotent: removing an absent one is not an error."""
        self._repo.delete({"user_id": user_id, "credential_type": credential_type})

    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every credential a user holds, returning how many rows went.

        The partition is the user, so the enumeration is one query on the primary key with
        no index, and the deletes go out as a batch.
        """
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        keys = [
            {"user_id": user_id, "credential_type": str(item["credential_type"])}
            for item in iter_all(
                self._repo.query_pages(
                    KeyCondition("user_id").eq(user_id), consistent=True, projection="credential_type"
                ),
                reason="cleanup-sweep",
            )
        ]
        return self._repo.delete_many(keys)


class DynamoRefreshTokenStore(RefreshTokenStore):
    """`RefreshTokenStore` over a `webbpulse.dynamodb.Repository`.

    `consume` is a single `UpdateItem` with a condition and `ReturnValues="ALL_OLD"`.
    Anything else races, and the reuse detection never fires.

    With an event sink, a revocation first reads which families are still live, so the sink
    hears of each session this call ended and of none that had already ended.
    """

    def __init__(
        self,
        repository: Repository,
        *,
        user_index: str | None = None,
        events: IdentityEventSink | None = None,
    ) -> None:
        """Bind this store to the repository holding its table.

        `user_index` names the index keyed by `user_id` that `revoke_all_for_user` queries.
        It defaults to the `IDENTITY_REFRESH_USER_INDEX` environment variable, which the
        identity Terraform module sets, and falls back to `REFRESH_USER_INDEX`. Passing the
        empty string declares that the table carries no such index, which makes
        `revoke_all_for_user` raise `NotImplementedError` as it did before the index existed.

        Args:
            repository: The repository for the `refresh-tokens` table.
            user_index: The name of the index keyed by `user_id`, `None` for the default.
            events: Told of each generation written and each live family revoked, best effort.
        """
        self._repo = repository
        self._user_index = (
            os.environ.get(REFRESH_USER_INDEX_ENV, REFRESH_USER_INDEX) if user_index is None else user_index
        )
        self._events = events

    def get(self, token_hash: str) -> RefreshTokenRecord | None:
        """The record for a presented token, expired ones included."""
        item = self._repo.get({"token_hash": token_hash}, consistent=True)
        return _refresh_record_from_item(item) if item is not None else None

    def put(self, record: RefreshTokenRecord) -> None:
        """Write a new generation, leaving `amr` and the empty last-seen and client fields off the row."""
        item: dict[str, Any] = {
            "token_hash": record.token_hash,
            "family_id": record.family_id,
            "user_id": record.user_id,
            "generation": record.generation,
            "created_at": record.created_at,
            "expires_at": record.expires_at,
            "consumed_at": record.consumed_at,
            "successor_hash": record.successor_hash,
            "revoked": record.revoked,
            "device": record.device,
            "ip_first_seen": record.ip_first_seen,
            "family_started_at": record.family_started_at,
            "auth_time": record.auth_time,
        }
        if record.amr:
            item["amr"] = list(record.amr)
        for name in ("ip_last_seen", "client", "platform", "browser"):
            value = getattr(record, name)
            if value:
                item[name] = value
        self._repo.put(item)
        events = self._events
        if events is not None:
            deliver("refresh_token_issued", lambda: events.on_refresh_token_issued(record))

    def consume(
        self, token_hash: str, *, successor_hash: str, consumed_at: str | None = None
    ) -> RefreshTokenRecord | None:
        """Atomically mark this token consumed, returning the record **as it was before**."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            old = self._repo.update(
                {"token_hash": token_hash},
                update_expression="SET consumed_at = :now, successor_hash = :successor",
                expression_values={
                    ":now": consumed_at or now_iso(),
                    ":successor": successor_hash,
                },
                condition=(
                    Attr("token_hash").exists() & (Attr("consumed_at").not_exists() | Attr("consumed_at").eq(""))
                ),
                return_values="ALL_OLD",
            )
        except ConditionFailed:
            return None
        return _refresh_record_from_item(old) if old else None

    def revoke_family(self, family_id: str) -> int:
        """Revoke every generation of a family. Returns how many were revoked."""
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        events = self._events
        before = self._live_newest(family_id) if events is not None else None
        revoked = self._revoke(
            iter_all(
                self._repo.query_pages(Key("family_id").eq(family_id), index_name=REFRESH_FAMILY_INDEX),
                reason="bulk-edit",
            )
        )
        if events is not None and revoked and before is not None:
            deliver("refresh_token_revoked", lambda: events.on_refresh_token_revoked(before))
        return revoked

    def _live_newest(self, family_id: str) -> RefreshTokenRecord | None:
        """The newest generation of a family while it is still live, else `None`.

        Best effort: a failed read is logged and answers `None`, so the revocation it
        precedes still runs and only its event is lost.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        try:
            page = self._repo.query(
                Key("family_id").eq(family_id),
                index_name=REFRESH_FAMILY_INDEX,
                limit=1,
                ascending=False,
            )
            record = self.get(str(page.items[0]["token_hash"])) if page.items else None
        except Exception:
            _log.warning("identity_event_read_failed", extra={"identity_event": "refresh_token_revoked"}, exc_info=True)
            return None
        return record if record is not None and _is_live(record) else None

    def _live_families(self, user_id: str, except_family_id: str) -> list[RefreshTokenRecord]:
        """The newest generation of each live family a user holds but one, read best effort.

        A failed read is logged and answers no families, so the revocation still runs.
        """
        try:
            latest = self.latest_by_family_for_user(user_id)
        except Exception:
            _log.warning("identity_event_read_failed", extra={"identity_event": "refresh_token_revoked"}, exc_info=True)
            return []
        return [record for record in latest if record.family_id != except_family_id and _is_live(record)]

    def set_family_auth_time(self, family_id: str, auth_time: int) -> int:
        """Record a step-up on every generation of a family, never moving it backwards.

        Queries the family index for the keys, then makes one conditional point update per
        row, so a row that already carries a later `auth_time` or has gone is left alone.
        """
        from boto3.dynamodb.conditions import Attr, Key  # noqa: PLC0415

        count = 0
        for item in iter_all(
            self._repo.query_pages(Key("family_id").eq(family_id), index_name=REFRESH_FAMILY_INDEX),
            reason="bulk-edit",
        ):
            try:
                self._repo.update(
                    {"token_hash": item["token_hash"]},
                    update_expression="SET auth_time = :auth_time",
                    expression_values={":auth_time": auth_time},
                    condition=Attr("token_hash").exists()
                    & (Attr("auth_time").not_exists() | Attr("auth_time").lt(auth_time)),
                )
            except ConditionFailed:
                continue
            count += 1
        return count

    def family_amr(self, family_id: str) -> tuple[str, ...]:
        """The sign-in `amr` a family was started with, empty when none was recorded.

        Reads the family index, falling back to a consistent read of the first row's key
        when the index does not project `amr`.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        first_hash = ""
        for item in iter_all(
            self._repo.query_pages(Key("family_id").eq(family_id), index_name=REFRESH_FAMILY_INDEX),
            reason="lookup-without-index",
        ):
            if item.get("amr"):
                return tuple(str(method) for method in item["amr"])
            first_hash = first_hash or str(item.get("token_hash", ""))
        if not first_hash:
            return ()
        record = self.get(first_hash)
        return record.amr if record is not None else ()

    def revoke_all_for_user(self, user_id: str, *, except_family_id: str = "") -> int:
        """Revoke every family for a user. What a password reset and "sign out everywhere" call.

        Queries the user index and pages through it, sparing `except_family_id`. The index
        projects `KEYS_ONLY`, so a row carries the three key attributes and nothing else; the
        revoking write is a point update on `token_hash` exactly as `revoke_family` makes, and
        the already-revoked skip costs a read the projection cannot serve. Raises
        `NotImplementedError` when the store was built with no index, which
        `SessionService.revoke_all_for_user` reports as nothing revoked.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        if not self._user_index:
            msg = (
                "revoke_all_for_user needs a user index on `refresh-tokens`, and this store "
                f"was built with none. Set {REFRESH_USER_INDEX_ENV} to the index name, or "
                "pass the caller's family ids so each is revoked with revoke_family."
            )
            raise NotImplementedError(msg)

        events = self._events
        live = self._live_families(user_id, except_family_id) if events is not None else []
        revoked = self._revoke(
            item
            for item in iter_all(
                self._repo.query_pages(Key("user_id").eq(user_id), index_name=self._user_index),
                reason="bulk-edit",
            )
            if item.get("family_id") != except_family_id
        )
        if events is not None and revoked:
            for record in live:
                deliver("refresh_token_revoked", partial(events.on_refresh_token_revoked, record))
        return revoked

    def latest_by_family_for_user(self, user_id: str) -> list[RefreshTokenRecord]:
        """The newest generation of every family a user holds, expired and revoked ones included.

        Reads the distinct family ids off the `KEYS_ONLY` user index, then asks the family
        index for each family's highest generation and reads that row consistently. Raises
        `NotImplementedError` when the store was built with no user index.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        if not self._user_index:
            msg = (
                "latest_by_family_for_user needs a user index on `refresh-tokens`, and this store "
                f"was built with none. Set {REFRESH_USER_INDEX_ENV} to the index name."
            )
            raise NotImplementedError(msg)

        family_ids: list[str] = []
        for item in iter_all(
            self._repo.query_pages(Key("user_id").eq(user_id), index_name=self._user_index),
            reason="client-side-aggregate",
        ):
            family_id = str(item.get("family_id", ""))
            if family_id and family_id not in family_ids:
                family_ids.append(family_id)

        records: list[RefreshTokenRecord] = []
        for family_id in family_ids:
            page = self._repo.query(
                Key("family_id").eq(family_id),
                index_name=REFRESH_FAMILY_INDEX,
                limit=1,
                ascending=False,
            )
            if not page.items:
                continue
            record = self.get(str(page.items[0]["token_hash"]))
            if record is not None and record.user_id == user_id:
                records.append(record)
        return records

    def revoke_all_for_device(self, user_id: str, device: str) -> int:
        """Revoke every family of one user whose `device` label is exactly `device`.

        The user index projects `KEYS_ONLY`, so the label is not on the index row. One
        consistent read per family, of the first row the index returned for it, reads the
        label, which every generation of a family carries unchanged. Raises
        `NotImplementedError` when the store was built with no index.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        if not self._user_index:
            msg = (
                "revoke_all_for_device needs a user index on `refresh-tokens`, and this store "
                f"was built with none. Set {REFRESH_USER_INDEX_ENV} to the index name."
            )
            raise NotImplementedError(msg)

        first_hash_by_family: dict[str, str] = {}
        for item in iter_all(
            self._repo.query_pages(Key("user_id").eq(user_id), index_name=self._user_index),
            reason="bulk-edit",
        ):
            first_hash_by_family.setdefault(str(item.get("family_id", "")), str(item["token_hash"]))

        revoked = 0
        for family_id, token_hash in first_hash_by_family.items():
            record = self.get(token_hash)
            if record is not None and record.device == device:
                revoked += self.revoke_family(family_id)
        return revoked

    def delete_all_for_user(self, user_id: str) -> int:
        """Delete every refresh row a user holds, returning how many rows went.

        Queries the same user index `revoke_all_for_user` uses, whose `KEYS_ONLY` projection
        already carries `token_hash`, and batches the deletes. Raises `NotImplementedError`
        when the store was built with no index, which `purge_user` reports as nothing deleted.
        """
        from boto3.dynamodb.conditions import Key  # noqa: PLC0415

        if not self._user_index:
            msg = (
                "delete_all_for_user needs a user index on `refresh-tokens`, and this store "
                f"was built with none. Set {REFRESH_USER_INDEX_ENV} to the index name."
            )
            raise NotImplementedError(msg)

        keys = [
            {"token_hash": str(item["token_hash"])}
            for item in iter_all(
                self._repo.query_pages(Key("user_id").eq(user_id), index_name=self._user_index),
                reason="cleanup-sweep",
            )
        ]
        return self._repo.delete_many(keys)

    def _revoke(self, items: Iterable[Mapping[str, Any]]) -> int:
        """Mark each item revoked, skipping ones already revoked. Returns how many changed.

        A row read from a `KEYS_ONLY` index carries no `revoked` attribute, so the skip cannot
        be decided from the item alone. The write carries the same test as a condition, and a
        `ConditionalCheckFailedException` means another caller got there first and is not
        counted. The count is therefore how many this call changed, not how many it saw.
        """
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        count = 0
        for item in items:
            if item.get("revoked"):
                continue
            try:
                self._repo.update(
                    {"token_hash": item["token_hash"]},
                    update_expression="SET revoked = :true",
                    expression_values={":true": True},
                    condition=Attr("revoked").not_exists() | Attr("revoked").eq(False),
                )
            except ConditionFailed:
                continue
            count += 1
        return count


class DynamoIdentityTokenStore(IdentityTokenStore):
    """`IdentityTokenStore` over a `webbpulse.dynamodb.Repository`."""

    def __init__(self, repository: Repository) -> None:
        """Bind this store to the repository holding its table."""
        self._repo = repository

    def get(self, token_hash: str) -> IdentityTokenRecord | None:
        """The record, expired ones included, for the same reason `RefreshTokenStore` does."""
        item = self._repo.get({"token_hash": token_hash}, consistent=True)
        return _identity_token_from_item(item) if item is not None else None

    def put(self, record: IdentityTokenRecord) -> None:
        """Write a new link."""
        self._repo.put(
            {
                "token_hash": record.token_hash,
                "purpose": record.purpose,
                "user_id": record.user_id,
                "created_at": record.created_at,
                "expires_at": record.expires_at,
                "consumed_at": record.consumed_at,
                **({"attributes": dict(record.attributes)} if record.attributes else {}),
            }
        )

    def consume(self, token_hash: str, *, consumed_at: str | None = None) -> IdentityTokenRecord | None:
        """Atomically mark a link used, returning it as it was, or `None` if already used."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            old = self._repo.update(
                {"token_hash": token_hash},
                update_expression="SET consumed_at = :now",
                expression_values={":now": consumed_at or now_iso()},
                condition=(
                    Attr("token_hash").exists() & (Attr("consumed_at").not_exists() | Attr("consumed_at").eq(""))
                ),
                return_values="ALL_OLD",
            )
        except ConditionFailed:
            return None
        return _identity_token_from_item(old) if old else None

    def revoke_for_user(self, user_id: str, purpose: IdentityTokenPurpose) -> int:
        """Invalidate outstanding links of a purpose for a user, as issuing a new one does."""
        msg = (
            "revoke_for_user needs a user index on `identity-tokens`, which the table does "
            "not carry: the hot path is the token hash and outstanding links expire on "
            "their own within an hour or a day. M3 decides whether the index is worth it "
            "when it implements the reset flow."
        )
        raise NotImplementedError(msg)

    def delete_all_for_user(self, user_id: str) -> int:
        """Not available: `identity-tokens` carries no user index, and its TTL is the purge.

        Every row is a single-use link or ticket that `consume` refuses once expired: an
        email verification link lasts a day by default, a password reset or email change
        link an hour, an MFA ticket five minutes and a desktop handoff code at most two.
        Refresh tokens live in `refresh-tokens`, not here, so nothing long-lived outlives
        the user.

        Raises:
            PurgeCoveredByTtl: Always, which `purge_user` records in `ttl_covered`.
        """
        msg = (
            "`identity-tokens` carries no user index. Every row is a short-lived single-use "
            "link with a TTL, so a purged user's outstanding links expire without one."
        )
        raise PurgeCoveredByTtl(msg)


class DynamoTotpFactorStore(TotpFactorStore):
    """`TotpFactorStore` over a `webbpulse.dynamodb.Repository`.

    `activate` and `record_use` are conditional writes, because the replay watermark
    only works if the comparison happens inside the database.
    """

    def __init__(self, repository: Repository) -> None:
        """Bind this store to the repository holding its table."""
        self._repo = repository

    def get(self, user_id: str) -> TotpFactorRecord | None:
        """The factor, active or merely enrolled. The caller checks `is_active`."""
        item = self._repo.get({"user_id": user_id}, consistent=True)
        return _totp_factor_from_item(item) if item is not None else None

    def put(self, record: TotpFactorRecord) -> None:
        """Write or replace a factor. Re-enrolment overwrites, per the class docstring."""
        self._repo.put(
            {
                "user_id": record.user_id,
                "secret_ciphertext": record.secret_ciphertext,
                "secret_nonce": record.secret_nonce,
                "wrapped_data_key": record.wrapped_data_key,
                "created_at": record.created_at,
                "activated_at": record.activated_at,
                "last_used_step": record.last_used_step,
                "secret_scheme": record.secret_scheme,
            }
        )

    def activate(self, user_id: str, *, step: int, activated_at: str | None = None) -> bool:
        """Confirm a pending factor with its first verified code."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            self._repo.update(
                {"user_id": user_id},
                update_expression="SET activated_at = :at, last_used_step = :step",
                expression_values={":at": activated_at or now_iso(), ":step": step},
                condition=(
                    Attr("user_id").exists() & (Attr("activated_at").not_exists() | Attr("activated_at").eq(""))
                ),
            )
        except ConditionFailed:
            return False
        return True

    def record_use(self, user_id: str, *, step: int) -> bool:
        """Advance the replay watermark, refusing anything not strictly newer."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            self._repo.update(
                {"user_id": user_id},
                update_expression="SET last_used_step = :step",
                expression_values={":step": step},
                condition=(
                    Attr("user_id").exists() & (Attr("last_used_step").not_exists() | Attr("last_used_step").lt(step))
                ),
            )
        except ConditionFailed:
            return False
        return True

    def delete(self, user_id: str) -> None:
        """Remove the factor entirely, for a user disabling TOTP."""
        self._repo.delete({"user_id": user_id})


class DynamoRecoveryCodeStore(RecoveryCodeStore):
    """`RecoveryCodeStore` over a `webbpulse.dynamodb.Repository`."""

    def __init__(self, repository: Repository) -> None:
        """Bind this store to the repository holding its table."""
        self._repo = repository

    def put_many(self, records: Iterable[RecoveryCodeRecord]) -> None:
        """Write a fresh set. Called only after `delete_for_user`, never to append."""
        self._repo.put_many(
            [
                {
                    "user_id": record.user_id,
                    "code_hash": record.code_hash,
                    "created_at": record.created_at,
                    "used_at": record.used_at,
                }
                for record in records
            ]
        )

    def list_for_user(self, user_id: str) -> list[RecoveryCodeRecord]:
        """Every code for a user, spent ones included, so remaining can be counted."""
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        return [
            _recovery_code_from_item(item)
            for item in iter_all(
                self._repo.query_pages(KeyCondition("user_id").eq(user_id), consistent=True),
                reason="client-side-aggregate",
            )
        ]

    def consume(self, user_id: str, code_hash: str, *, used_at: str | None = None) -> bool:
        """Atomically spend one code, returning `False` if unknown or already spent."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            self._repo.update(
                {"user_id": user_id, "code_hash": code_hash},
                update_expression="SET used_at = :now",
                expression_values={":now": used_at or now_iso()},
                condition=(Attr("code_hash").exists() & (Attr("used_at").not_exists() | Attr("used_at").eq(""))),
            )
        except ConditionFailed:
            return False
        return True

    def delete_for_user(self, user_id: str) -> int:
        """Remove every code for a user, for regeneration or for disabling MFA."""
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        hashes = [
            str(item["code_hash"])
            for item in iter_all(
                self._repo.query_pages(KeyCondition("user_id").eq(user_id), consistent=True, projection="code_hash"),
                reason="cleanup-sweep",
            )
        ]
        return self._repo.delete_many([{"user_id": user_id, "code_hash": code_hash} for code_hash in hashes])


class DynamoPasskeyStore(PasskeyStore):
    """`PasskeyStore` over a `webbpulse.dynamodb.Repository`.

    `find_by_credential_id` is the one read that goes through `PASSKEY_CREDENTIAL_INDEX`.
    """

    def __init__(self, repository: Repository) -> None:
        """Bind this store to the repository holding its table."""
        self._repo = repository

    def get(self, user_id: str, credential_id: str) -> PasskeyRecord | None:
        """One passkey by its primary key, for rename and delete."""
        item = self._repo.get({"user_id": user_id, "credential_id": credential_id}, consistent=True)
        return _passkey_from_item(item) if item is not None else None

    def find_by_credential_id(self, credential_id: str) -> PasskeyRecord | None:
        """The passkey with this credential id, whoever owns it, or `None`."""
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        page = self._repo.query(
            KeyCondition("credential_id").eq(credential_id),
            index_name=PASSKEY_CREDENTIAL_INDEX,
            limit=1,
        )
        return _passkey_from_item(page.items[0]) if page.items else None

    def list_for_user(self, user_id: str) -> list[PasskeyRecord]:
        """Every passkey a user has, for the management list and for `exclude_credentials`."""
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        return [
            _passkey_from_item(item)
            for item in iter_all(
                self._repo.query_pages(KeyCondition("user_id").eq(user_id), consistent=True),
                reason="completeness-check",
            )
        ]

    def put(self, record: PasskeyRecord) -> None:
        """Write a new passkey, refusing a credential id already registered to anyone."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            self._repo.put(
                {
                    "user_id": record.user_id,
                    "credential_id": record.credential_id,
                    "public_key": record.public_key,
                    "sign_count": record.sign_count,
                    "name": record.name,
                    "created_at": record.created_at or now_iso(),
                    "last_used_at": record.last_used_at,
                    "transports": list(record.transports),
                    "aaguid": record.aaguid,
                    "backup_eligible": record.backup_eligible,
                    "backup_state": record.backup_state,
                    "user_verified": record.user_verified,
                },
                condition=Attr("credential_id").not_exists(),
            )
        except ConditionFailed as exc:
            msg = f"passkey {record.credential_id[:12]} is already registered"
            raise KeyError(msg) from exc

    def record_use(self, user_id: str, credential_id: str, *, sign_count: int, used_at: str) -> None:
        """Advance the signature counter and the last-used stamp after a good assertion."""
        self._repo.update(
            {"user_id": user_id, "credential_id": credential_id},
            update_expression="SET sign_count = :count, last_used_at = :at",
            expression_values={":count": sign_count, ":at": used_at},
        )

    def delete(self, user_id: str, credential_id: str) -> bool:
        """Remove one passkey, returning `False` if it was not there."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            self._repo.delete(
                {"user_id": user_id, "credential_id": credential_id},
                condition=Attr("credential_id").exists(),
            )
        except ConditionFailed:
            return False
        return True

    def rename(self, user_id: str, credential_id: str, *, name: str) -> bool:
        """Set the label on one passkey, returning `False` if it was not there."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            self._repo.update(
                {"user_id": user_id, "credential_id": credential_id},
                update_expression="SET #name = :name",
                expression_values={":name": name},
                expression_names={"#name": "name"},
                condition=Attr("credential_id").exists(),
            )
        except ConditionFailed:
            return False
        return True

    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every passkey a user holds, returning how many rows went.

        The user is the partition, so the enumeration is one query on the primary key and
        the deletes go out as a batch.
        """
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        keys = [
            {"user_id": user_id, "credential_id": str(item["credential_id"])}
            for item in iter_all(
                self._repo.query_pages(
                    KeyCondition("user_id").eq(user_id), consistent=True, projection="credential_id"
                ),
                reason="cleanup-sweep",
            )
        ]
        return self._repo.delete_many(keys)


class DynamoWebAuthnChallengeStore(WebAuthnChallengeStore):
    """`WebAuthnChallengeStore` over a `webbpulse.dynamodb.Repository`.

    `consume` deletes rather than marks, and checks expiry in code rather than trusting
    the table's TTL.
    """

    def __init__(self, repository: Repository) -> None:
        """Bind this store to the repository holding its table."""
        self._repo = repository

    def put(self, record: WebAuthnChallengeRecord) -> None:
        """Write a freshly minted challenge."""
        self._repo.put(
            {
                "challenge_id": record.challenge_id,
                "challenge": record.challenge,
                "purpose": record.purpose,
                "user_id": record.user_id,
                "created_at": record.created_at,
                "expires_at": record.expires_at,
            }
        )

    def consume(self, challenge_id: str) -> WebAuthnChallengeRecord | None:
        """Atomically spend a challenge, returning it, or `None` if unknown or already spent."""
        response = self._repo.table.delete_item(Key={"challenge_id": challenge_id}, ReturnValues="ALL_OLD")
        attributes = response.get("Attributes")
        if not attributes:
            return None
        record = _webauthn_challenge_from_item(attributes)
        return None if is_expired(record.expires_at) else record

    def delete_all_for_user(self, user_id: str) -> int:
        """Not available: `webauthn-challenges` carries no user index, and its TTL is the purge.

        Every row is a challenge that `consume` refuses five minutes after it was minted,
        and a challenge is a nonce rather than a secret, so nothing outlives the user.

        Raises:
            PurgeCoveredByTtl: Always, which `purge_user` records in `ttl_covered`.
        """
        msg = (
            "`webauthn-challenges` carries no user index. Every row expires within five "
            "minutes, so a purged user's outstanding challenges go without one."
        )
        raise PurgeCoveredByTtl(msg)


def _credential_from_item(item: Mapping[str, Any]) -> CredentialRecord:
    """Build a `CredentialRecord` from a DynamoDB item, keeping unreserved keys as attributes."""
    reserved = {"user_id", "credential_type", "secret", "created_at", "updated_at"}
    return CredentialRecord(
        user_id=str(item["user_id"]),
        credential_type=str(item["credential_type"]),
        secret=str(item.get("secret", "")),
        created_at=str(item.get("created_at", "")),
        updated_at=str(item.get("updated_at", "")),
        attributes={key: value for key, value in item.items() if key not in reserved},
    )


def _refresh_record_from_item(item: Mapping[str, Any]) -> RefreshTokenRecord:
    """Build a `RefreshTokenRecord` from a DynamoDB item."""
    return RefreshTokenRecord(
        token_hash=str(item["token_hash"]),
        family_id=str(item.get("family_id", "")),
        user_id=str(item.get("user_id", "")),
        generation=int(item.get("generation", 0)),
        created_at=str(item.get("created_at", "")),
        expires_at=int(item.get("expires_at", 0)),
        consumed_at=str(item.get("consumed_at", "")),
        successor_hash=str(item.get("successor_hash", "")),
        revoked=bool(item.get("revoked", False)),
        device=str(item.get("device", "")),
        ip_first_seen=str(item.get("ip_first_seen", "")),
        family_started_at=str(item.get("family_started_at", "")),
        auth_time=int(item.get("auth_time", 0) or 0),
        amr=tuple(str(method) for method in item.get("amr") or ()),
        ip_last_seen=str(item.get("ip_last_seen", "")),
        client=str(item.get("client", "")),
        platform=str(item.get("platform", "")),
        browser=str(item.get("browser", "")),
    )


def _identity_token_from_item(item: Mapping[str, Any]) -> IdentityTokenRecord:
    """Build an `IdentityTokenRecord` from a DynamoDB item, rejecting an unknown purpose."""
    purpose = str(item.get("purpose", ""))
    if purpose not in {"verify_email", "reset_password", "mfa_ticket", "desktop_handoff", "change_email"}:
        msg = f"Unknown identity token purpose {purpose!r} on token {str(item.get('token_hash', ''))[:8]}."
        raise ValueError(msg)
    return IdentityTokenRecord(
        token_hash=str(item["token_hash"]),
        purpose=cast("IdentityTokenPurpose", purpose),
        user_id=str(item.get("user_id", "")),
        created_at=str(item.get("created_at", "")),
        expires_at=int(item.get("expires_at", 0)),
        consumed_at=str(item.get("consumed_at", "")),
        attributes=dict(item.get("attributes") or {}),
    )


def _totp_factor_from_item(item: Mapping[str, Any]) -> TotpFactorRecord:
    """Build a `TotpFactorRecord` from a DynamoDB item."""
    return TotpFactorRecord(
        user_id=str(item["user_id"]),
        secret_ciphertext=str(item.get("secret_ciphertext", "")),
        secret_nonce=str(item.get("secret_nonce", "")),
        wrapped_data_key=str(item.get("wrapped_data_key", "")),
        created_at=str(item.get("created_at", "")),
        activated_at=str(item.get("activated_at", "")),
        last_used_step=int(item.get("last_used_step", 0)),
        secret_scheme=str(item.get("secret_scheme", "") or SCHEME_KMS_ENVELOPE),
    )


def _passkey_from_item(item: Mapping[str, Any]) -> PasskeyRecord:
    """Build a `PasskeyRecord` from a DynamoDB item."""
    raw_transports = item.get("transports")
    transports = tuple(str(value) for value in raw_transports) if isinstance(raw_transports, list) else ()
    return PasskeyRecord(
        user_id=str(item["user_id"]),
        credential_id=str(item["credential_id"]),
        public_key=str(item.get("public_key", "")),
        sign_count=int(item.get("sign_count", 0)),
        name=str(item.get("name", "")),
        created_at=str(item.get("created_at", "")),
        last_used_at=str(item.get("last_used_at", "")),
        transports=transports,
        aaguid=str(item.get("aaguid", "")),
        backup_eligible=bool(item.get("backup_eligible", False)),
        backup_state=bool(item.get("backup_state", False)),
        user_verified=bool(item.get("user_verified", False)),
    )


def _webauthn_challenge_from_item(item: Mapping[str, Any]) -> WebAuthnChallengeRecord:
    """Build a `WebAuthnChallengeRecord` from a DynamoDB item, rejecting an unknown purpose."""
    purpose = str(item.get("purpose", ""))
    if purpose not in {"register", "login", "step_up"}:
        msg = f"Unknown WebAuthn challenge purpose {purpose!r} on challenge {str(item.get('challenge_id', ''))[:8]}."
        raise ValueError(msg)
    return WebAuthnChallengeRecord(
        challenge_id=str(item["challenge_id"]),
        challenge=str(item.get("challenge", "")),
        purpose=cast("WebAuthnChallengePurpose", purpose),
        user_id=str(item.get("user_id", "")),
        created_at=str(item.get("created_at", "")),
        expires_at=int(item.get("expires_at", 0)),
    )


def _recovery_code_from_item(item: Mapping[str, Any]) -> RecoveryCodeRecord:
    """Build a `RecoveryCodeRecord` from a DynamoDB item."""
    return RecoveryCodeRecord(
        user_id=str(item["user_id"]),
        code_hash=str(item["code_hash"]),
        created_at=str(item.get("created_at", "")),
        used_at=str(item.get("used_at", "")),
    )


def is_expired(expires_at: int, *, now: datetime | None = None) -> bool:
    """Whether an epoch-seconds deadline has passed.

    Every store's caller checks this rather than trusting the table's TTL, because
    DynamoDB deletes on its own schedule. TTL is storage reclamation, not access control.
    """
    return int((now or _now()).timestamp()) >= expires_at


def _is_live(record: RefreshTokenRecord) -> bool:
    """Whether a refresh family is still signed in: neither revoked nor expired."""
    return not record.revoked and not is_expired(record.expires_at)


def constant_time_equals(left: str, right: str) -> bool:
    """`hmac.compare_digest` on two strings, for comparing a hash to a stored hash.

    A `==` on a token hash is a timing oracle, and both sides already being hashes does
    not remove it, because the attacker controls one of them.
    """
    return hmac.compare_digest(left, right)


TableAttribute = KeyAttribute
"""The identity name for `webbpulse.dynamodb.KeyAttribute`, kept so existing imports resolve."""

TableIndex = IndexSpec
"""The identity name for `webbpulse.dynamodb.IndexSpec`, kept so existing imports resolve."""


def _build_tables() -> tuple[TableSpec, ...]:
    """Build the twelve identity table specs, resolving the names each module owns.

    The authority is `platform-modules/aws//modules/identity`, whose `tables` default is this
    same set, so a local bootstrap built from these specs creates tables a deployed service
    would recognise.

    The API key, OAuth and lockout table names live in sibling modules that import this one,
    so they are resolved here rather than at import time.
    """
    from webbpulse.identity.api_keys import API_KEY_TABLE  # noqa: PLC0415
    from webbpulse.identity.lockout import LOGIN_ATTEMPTS_TABLE  # noqa: PLC0415
    from webbpulse.identity.oauth import OAUTH_LINK_USER_INDEX, OAUTH_LINKS_TABLE, OAUTH_STATES_TABLE  # noqa: PLC0415
    from webbpulse.identity.share_tokens import SHARE_TOKEN_TABLE  # noqa: PLC0415

    return (
        TableSpec(
            logical_name=CREDENTIALS_TABLE,
            partition_key=KeyAttribute("user_id"),
            sort_key=KeyAttribute("credential_type"),
        ),
        TableSpec(
            logical_name=REFRESH_TOKENS_TABLE,
            partition_key=KeyAttribute("token_hash"),
            gsis=(
                IndexSpec(
                    name=REFRESH_FAMILY_INDEX,
                    hash_key=KeyAttribute("family_id"),
                    range_key=KeyAttribute("generation", "N"),
                ),
                IndexSpec(
                    name=REFRESH_USER_INDEX,
                    hash_key=KeyAttribute("user_id"),
                    range_key=KeyAttribute("family_id"),
                    projection="KEYS_ONLY",
                ),
            ),
            ttl_attribute=IDENTITY_TTL_ATTRIBUTE,
        ),
        TableSpec(
            logical_name=LOGIN_ATTEMPTS_TABLE,
            partition_key=KeyAttribute("identity_key"),
            sort_key=KeyAttribute("attempted_at"),
            ttl_attribute=IDENTITY_TTL_ATTRIBUTE,
        ),
        TableSpec(
            logical_name=IDENTITY_TOKENS_TABLE,
            partition_key=KeyAttribute("token_hash"),
            ttl_attribute=IDENTITY_TTL_ATTRIBUTE,
        ),
        TableSpec(logical_name=TOTP_FACTORS_TABLE, partition_key=KeyAttribute("user_id")),
        TableSpec(
            logical_name=RECOVERY_CODES_TABLE, partition_key=KeyAttribute("user_id"), sort_key=KeyAttribute("code_hash")
        ),
        TableSpec(
            logical_name=PASSKEYS_TABLE,
            partition_key=KeyAttribute("user_id"),
            sort_key=KeyAttribute("credential_id"),
            gsis=(IndexSpec(name=PASSKEY_CREDENTIAL_INDEX, hash_key=KeyAttribute("credential_id")),),
        ),
        TableSpec(
            logical_name=WEBAUTHN_CHALLENGES_TABLE,
            partition_key=KeyAttribute("challenge_id"),
            ttl_attribute=IDENTITY_TTL_ATTRIBUTE,
        ),
        TableSpec(
            logical_name=OAUTH_STATES_TABLE, partition_key=KeyAttribute("state"), ttl_attribute=IDENTITY_TTL_ATTRIBUTE
        ),
        TableSpec(
            logical_name=OAUTH_LINKS_TABLE,
            partition_key=KeyAttribute("provider_subject"),
            gsis=(IndexSpec(name=OAUTH_LINK_USER_INDEX, hash_key=KeyAttribute("user_id")),),
        ),
        API_KEY_TABLE,
        SHARE_TOKEN_TABLE,
    )


def __getattr__(name: str) -> Any:
    """Resolve `TABLES` on first access, so the OAuth and lockout imports stay lazy.

    `oauth` imports this module at its top, so a module-level import of its table names
    here would be a cycle. Building the tuple on demand keeps the import graph one way.
    """
    if name == "TABLES":
        tables = _build_tables()
        globals()["TABLES"] = tables
        return tables
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
