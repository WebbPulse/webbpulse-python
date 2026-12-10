"""Tests for `webbpulse.tenancy.crypto`: pooled per-org KEKs, the keyring and crypto-shred.

A recording fake KMS stands in for the shared CMK so every call can be counted, and it
refuses every key-lifecycle call: the provider must never create, alias or delete a key.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

import boto3
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from moto import mock_aws

from webbpulse.tenancy.core import KekStore, KmsClient, OrgId, OrgKeyMissing, OrgShredded, WrappedKek
from webbpulse.tenancy.crypto import (
    DEFAULT_CACHE_TTL_SECONDS,
    PooledKeyProvider,
    ShreddableObjectError,
    TenantKeyring,
)
from webbpulse.tenancy.sealed import (
    DataKey,
    EnvelopeOpenFailed,
    LocalKeyProvider,
    SealedObject,
    SealedSecret,
    canonical_json,
    encryption_context,
    kek_key_id,
    open_secret,
)

if TYPE_CHECKING:
    from collections.abc import Coroutine, Iterator

    from mypy_boto3_kms import KMSClient

ORG = OrgId("01M9CSTD79807C31CYYGK897N9")
OTHER_ORG = OrgId("01M9CXXND7YSGM5B902176N6F0")
PRODUCT = "watchlamp"
CMK_ARN = "arn:aws:kms:us-east-1:111122223333:key/shared"
S3_CMK_ARN = "arn:aws:kms:us-east-1:111122223333:key/s3"
SHRED_AT = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
LIFECYCLE_CALLS = ("create_key", "create_alias", "delete_alias", "schedule_key_deletion")


def run[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run one coroutine to completion."""
    return asyncio.run(coroutine)


class KmsRefused(Exception):
    """A KMS error shaped like botocore's `ClientError`."""

    def __init__(self, code: str) -> None:
        """Carry the AWS error code where botocore puts it."""
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


@dataclass
class FakeKms:
    """A shared CMK that wraps with AES-GCM under its context, and records every call."""

    master: bytes = field(default_factory=lambda: os.urandom(32))
    calls: list[str] = field(default_factory=list)
    plaintexts: list[bytes] = field(default_factory=list)

    def generate_data_key_without_plaintext(
        self, *, KeyId: str, KeySpec: Literal["AES_256"], EncryptionContext: Mapping[str, str]
    ) -> Mapping[str, object]:
        """Make a 32-byte key and return only its wrapped form."""
        self.calls.append("generate_data_key_without_plaintext")
        plaintext = os.urandom(32)
        self.plaintexts.append(plaintext)
        nonce = os.urandom(12)
        aad = KeyId.encode() + canonical_json(EncryptionContext)
        return {"CiphertextBlob": nonce + AESGCM(self.master).encrypt(nonce, plaintext, aad), "KeyId": KeyId}

    def decrypt(
        self, *, CiphertextBlob: bytes, EncryptionContext: Mapping[str, str], KeyId: str
    ) -> Mapping[str, object]:
        """Unwrap a key, refusing any other context as KMS does."""
        self.calls.append("decrypt")
        aad = KeyId.encode() + canonical_json(EncryptionContext)
        try:
            plaintext = AESGCM(self.master).decrypt(CiphertextBlob[:12], CiphertextBlob[12:], aad)
        except Exception as exc:
            msg = "InvalidCiphertextException"
            raise KmsRefused(msg) from exc
        return {"Plaintext": plaintext, "KeyId": KeyId}

    def rotate_key_on_demand(self, *, KeyId: str) -> Mapping[str, object]:
        """Record an on-demand rotation of the shared CMK."""
        self.calls.append("rotate_key_on_demand")
        return {"KeyId": KeyId}

    def create_key(self, **kwargs: object) -> Mapping[str, object]:
        """Refuse: the provider never creates keys."""
        self.calls.append("create_key")
        msg = "create_key"
        raise AssertionError(msg)

    def create_alias(self, **kwargs: object) -> Mapping[str, object]:
        """Refuse: the provider never creates aliases."""
        self.calls.append("create_alias")
        msg = "create_alias"
        raise AssertionError(msg)

    def delete_alias(self, **kwargs: object) -> Mapping[str, object]:
        """Refuse: the provider never deletes aliases."""
        self.calls.append("delete_alias")
        msg = "delete_alias"
        raise AssertionError(msg)

    def schedule_key_deletion(self, **kwargs: object) -> Mapping[str, object]:
        """Refuse: the provider never deletes keys."""
        self.calls.append("schedule_key_deletion")
        msg = "schedule_key_deletion"
        raise AssertionError(msg)

    def count(self, call: str) -> int:
        """How many times `call` was made."""
        return self.calls.count(call)


@dataclass
class MemoryKekStore(KekStore):
    """An in-memory `KekStore` with shred tombstones."""

    items: dict[tuple[OrgId, int], WrappedKek] = field(default_factory=dict)
    shredded: set[OrgId] = field(default_factory=set)

    async def get(self, org_id: OrgId, version: int | None = None) -> WrappedKek | None:
        """The requested or latest version; the latest of a shredded org raises."""
        if version is not None:
            return self.items.get((org_id, version))
        if org_id in self.shredded:
            raise OrgShredded(org_id)
        versions = [kek for (org, _), kek in self.items.items() if org == org_id]
        return max(versions, key=lambda kek: kek.version, default=None)

    async def put_new(self, kek: WrappedKek) -> bool:
        """Write unless the version exists or the org is shredded."""
        if kek.org_id in self.shredded:
            raise OrgShredded(kek.org_id)
        if (kek.org_id, kek.version) in self.items:
            return False
        self.items[(kek.org_id, kek.version)] = kek
        return True

    async def delete_all(self, org_id: OrgId) -> int:
        """Tombstone the org and delete every version of it."""
        self.shredded.add(org_id)
        doomed = [key for key in self.items if key[0] == org_id]
        for key in doomed:
            del self.items[key]
        return len(doomed)


@dataclass
class Clock:
    """A settable monotonic clock."""

    now: float = 1000.0

    def __call__(self) -> float:
        """The current reading."""
        return self.now


@dataclass
class Rig:
    """One provider and keyring over a fake KMS and an in-memory key store."""

    kms: FakeKms
    store: MemoryKekStore
    clock: Clock
    provider: PooledKeyProvider
    keyring: TenantKeyring


def make_rig(kms: FakeKms | None = None, store: MemoryKekStore | None = None) -> Rig:
    """Build a rig, sharing a KMS or store with another container when given."""
    kms = kms or FakeKms()
    store = store or MemoryKekStore()
    clock = Clock()
    provider = PooledKeyProvider(kms, store, product=PRODUCT, cmk_arn=CMK_ARN, clock=clock, now=lambda: SHRED_AT)
    return Rig(kms, store, clock, provider, TenantKeyring(provider, product=PRODUCT, s3_cmk_arn=S3_CMK_ARN))


@pytest.fixture
def rig() -> Rig:
    """A fresh rig."""
    return make_rig()


def test_ensure_org_key_makes_one_kek_without_plaintext(rig: Rig) -> None:
    """The first KEK is version 1, wrapped under the shared CMK with the org's KEK context."""
    ref = run(rig.keyring.ensure_org_key(ORG))
    assert (ref.org_id, ref.version, ref.kid, ref.mode) == (ORG, 1, f"kek/{ORG}/1", "pooled")
    stored = rig.store.items[(ORG, 1)]
    assert stored.cmk_arn == CMK_ARN
    assert rig.kms.calls == ["generate_data_key_without_plaintext"]


def test_ensure_org_key_is_idempotent(rig: Rig) -> None:
    """A second call, in this container or a fresh one, returns the same KEK."""
    first = run(rig.keyring.ensure_org_key(ORG))
    assert run(rig.keyring.ensure_org_key(ORG)) == first
    other = make_rig(rig.kms, rig.store)
    assert run(other.keyring.ensure_org_key(ORG)) == first
    assert rig.kms.count("generate_data_key_without_plaintext") == 1
    assert len(rig.store.items) == 1


def test_concurrent_ensure_makes_one_kms_call(rig: Rig) -> None:
    """Concurrent first calls in one container share one KMS call and one KEK."""

    async def race() -> list[int]:
        refs = await asyncio.gather(*(rig.provider.ensure_org_key(ORG) for _ in range(8)))
        return [ref.version for ref in refs]

    assert run(race()) == [1] * 8
    assert rig.kms.count("generate_data_key_without_plaintext") == 1


@dataclass
class LosingStore(MemoryKekStore):
    """A store where another container wins the first conditional put."""

    winner: WrappedKek | None = None

    async def put_new(self, kek: WrappedKek) -> bool:
        """Let the winner land first, then refuse this write."""
        if self.winner is not None and (kek.org_id, kek.version) not in self.items:
            self.items[(self.winner.org_id, self.winner.version)] = self.winner
            self.winner = None
        return await super().put_new(kek)


def test_a_lost_cross_container_race_returns_the_winner() -> None:
    """When another container writes version 1 first, its KEK is used and ours discarded."""
    kms = FakeKms()
    winner_blob = kms.generate_data_key_without_plaintext(
        KeyId=CMK_ARN, KeySpec="AES_256", EncryptionContext=encryption_context(ORG, product=PRODUCT, purpose="kek")
    )["CiphertextBlob"]
    assert isinstance(winner_blob, bytes)
    winner = WrappedKek(org_id=ORG, version=1, wrapped=winner_blob, cmk_arn=CMK_ARN, created_at=SHRED_AT)
    rig = make_rig(kms, LosingStore(winner=winner))
    ref = run(rig.keyring.ensure_org_key(ORG))
    assert ref.version == 1
    assert rig.store.items[(ORG, 1)].wrapped == winner_blob
    _, plaintext = run(rig.provider.current(ORG))
    assert plaintext == kms.plaintexts[0]


def test_secrets_round_trip(rig: Rig) -> None:
    """A sealed secret opens for its org and purpose."""
    sealed = run(rig.keyring.encrypt(ORG, b"ghp_token", purpose="vcs_token"))
    assert sealed.kid == f"kek/{ORG}/1"
    assert dict(sealed.ctx) == {"org_id": ORG, "product": PRODUCT, "purpose": "vcs_token"}
    assert run(rig.keyring.decrypt(ORG, sealed, purpose="vcs_token")) == b"ghp_token"
    stored = SealedSecret.from_json(sealed.to_json())
    assert run(rig.keyring.decrypt(ORG, stored, purpose="vcs_token")) == b"ghp_token"


def test_objects_round_trip_through_metadata(rig: Rig) -> None:
    """A sealed object opens from its uploaded body and metadata."""
    obj = run(rig.keyring.seal_object(ORG, b"state-file", purpose="archive"))
    uploaded = SealedObject.from_metadata(obj.body, obj.metadata())
    assert run(rig.keyring.open_object(ORG, uploaded, purpose="archive")) == b"state-file"


def test_a_lazily_keyed_free_org_can_seal(rig: Rig) -> None:
    """An org that never had `ensure_org_key` called (a free org) still seals."""
    assert rig.store.items == {}
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="vcs_token"))
    assert (ORG, 1) in rig.store.items
    assert run(rig.keyring.decrypt(ORG, sealed, purpose="vcs_token")) == b"v"


def test_another_org_cannot_decrypt(rig: Rig) -> None:
    """Another org is refused by the stored context and by the KEK id."""
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="vcs_token"))
    run(rig.keyring.ensure_org_key(OTHER_ORG))
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.keyring.decrypt(OTHER_ORG, sealed, purpose="vcs_token"))
    relabelled = SealedSecret(
        kid=sealed.kid,
        wk=sealed.wk,
        iv=sealed.iv,
        ct=sealed.ct,
        ctx=encryption_context(OTHER_ORG, product=PRODUCT, purpose="vcs_token"),
    )
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.keyring.decrypt(OTHER_ORG, relabelled, purpose="vcs_token"))
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.provider.resolve(OTHER_ORG, sealed.kid))


def test_another_purpose_cannot_decrypt(rig: Rig) -> None:
    """A value sealed for one purpose does not open as another."""
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="vcs_token"))
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.keyring.decrypt(ORG, sealed, purpose="webhook_secret"))


def test_the_unwrapped_kek_is_cached_for_fifteen_minutes(rig: Rig) -> None:
    """One Decrypt serves every open within the cache lifetime; the next one after it."""
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    fresh = make_rig(rig.kms, rig.store)
    fresh.kms.calls.clear()
    for _ in range(3):
        assert run(fresh.keyring.decrypt(ORG, sealed, purpose="p")) == b"v"
    assert fresh.kms.count("decrypt") == 1
    fresh.clock.now += DEFAULT_CACHE_TTL_SECONDS - 1
    run(fresh.keyring.decrypt(ORG, sealed, purpose="p"))
    assert fresh.kms.count("decrypt") == 1
    fresh.clock.now += 2
    run(fresh.keyring.decrypt(ORG, sealed, purpose="p"))
    assert fresh.kms.count("decrypt") == 2


def test_the_cache_is_bounded() -> None:
    """Past its entry limit the cache evicts, so an evicted org unwraps again."""
    kms = FakeKms()
    store = MemoryKekStore()
    provider = PooledKeyProvider(kms, store, product=PRODUCT, cmk_arn=CMK_ARN, cache_max_entries=1)
    keyring = TenantKeyring(provider, product=PRODUCT, s3_cmk_arn=S3_CMK_ARN)
    first = run(keyring.encrypt(ORG, b"a", purpose="p"))
    run(keyring.encrypt(OTHER_ORG, b"b", purpose="p"))
    decrypts = kms.count("decrypt")
    assert run(keyring.decrypt(ORG, first, purpose="p")) == b"a"
    assert kms.count("decrypt") == decrypts + 1


def test_rotation_keeps_old_data_opening(rig: Rig) -> None:
    """After a rotation new data uses version 2 and version 1 data still opens."""
    old = run(rig.keyring.encrypt(ORG, b"old", purpose="p"))
    ref = run(rig.keyring.rotate_now(ORG))
    assert ref.version == 2
    new = run(rig.keyring.encrypt(ORG, b"new", purpose="p"))
    assert (old.kid, new.kid) == (f"kek/{ORG}/1", f"kek/{ORG}/2")
    assert run(rig.keyring.decrypt(ORG, old, purpose="p")) == b"old"
    assert run(rig.keyring.decrypt(ORG, new, purpose="p")) == b"new"
    assert set(rig.store.items) == {(ORG, 1), (ORG, 2)}


def test_rotating_an_unkeyed_org_makes_its_first_kek(rig: Rig) -> None:
    """Rotation on an org with no KEK writes version 1."""
    assert run(rig.keyring.rotate_now(ORG)).version == 1


def test_a_fresh_container_seals_under_the_rotated_kek(rig: Rig) -> None:
    """Another container reads the latest version from the store."""
    run(rig.keyring.ensure_org_key(ORG))
    run(rig.keyring.rotate_now(ORG))
    fresh = make_rig(rig.kms, rig.store)
    assert run(fresh.keyring.encrypt(ORG, b"v", purpose="p")).kid == f"kek/{ORG}/2"


def test_shred_makes_every_version_unopenable(rig: Rig) -> None:
    """Shredding deletes every version; nothing sealed under them opens, here or elsewhere."""
    v1 = run(rig.keyring.encrypt(ORG, b"one", purpose="p"))
    run(rig.keyring.rotate_now(ORG))
    v2 = run(rig.keyring.seal_object(ORG, b"two", purpose="p"))
    survivor = run(rig.keyring.encrypt(OTHER_ORG, b"other", purpose="p"))
    receipt = run(rig.keyring.shred(ORG))
    assert receipt.org_id == ORG
    assert receipt.mode == "pooled"
    assert receipt.versions_deleted == 2
    assert receipt.shredded_at == SHRED_AT
    assert receipt.unrecoverable_by == SHRED_AT + timedelta(days=7)
    assert all(org != ORG for org, _ in rig.store.items)
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.keyring.decrypt(ORG, v1, purpose="p"))
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.keyring.open_object(ORG, v2, purpose="p"))
    with pytest.raises(EnvelopeOpenFailed):
        run(make_rig(rig.kms, rig.store).keyring.decrypt(ORG, v1, purpose="p"))
    assert run(rig.keyring.decrypt(OTHER_ORG, survivor, purpose="p")) == b"other"


def test_a_shredded_org_cannot_seal_or_get_a_new_kek(rig: Rig) -> None:
    """After a shred, sealing, ensuring and rotating are refused, here and in a fresh container."""
    run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    run(rig.keyring.shred(ORG))
    for keyring in (rig.keyring, make_rig(rig.kms, rig.store).keyring):
        with pytest.raises(OrgShredded):
            run(keyring.encrypt(ORG, b"after", purpose="p"))
        with pytest.raises(OrgShredded):
            run(keyring.seal_object(ORG, b"after", purpose="p"))
        with pytest.raises(OrgShredded):
            run(keyring.ensure_org_key(ORG))
        with pytest.raises(OrgShredded):
            run(keyring.rotate_now(ORG))
    with pytest.raises(OrgKeyMissing):
        run(rig.provider.current(ORG))
    assert all(org != ORG for org, _ in rig.store.items)


@dataclass
class PausingStore(MemoryKekStore):
    """A store whose next read pauses after reading, until the test releases it."""

    pause_next: bool = False
    reading: asyncio.Event = field(default_factory=asyncio.Event)
    release: asyncio.Event = field(default_factory=asyncio.Event)

    async def get(self, org_id: OrgId, version: int | None = None) -> WrappedKek | None:
        """Read, then, when armed, signal and wait before returning what was read."""
        found = await super().get(org_id, version)
        if self.pause_next:
            self.pause_next = False
            self.reading.set()
            await self.release.wait()
        return found


@pytest.mark.parametrize("read", ["resolve", "current"])
def test_a_fetch_in_flight_during_a_shred_does_not_recache_the_kek(read: str) -> None:
    """A KEK read before a shred in this container and returned after it is not cached again."""
    store = PausingStore()
    sealer = make_rig(store=store)
    sealed = run(sealer.keyring.encrypt(ORG, b"v", purpose="p"))
    rig = make_rig(sealer.kms, store)

    def fetch() -> Coroutine[Any, Any, object]:
        """The uncached read under test."""
        if read == "resolve":
            return rig.provider.resolve(ORG, sealed.kid)
        return rig.provider.current(ORG)

    async def interleave() -> None:
        """Pause a fetch mid-read, shred the org, then let the fetch finish."""
        store.pause_next = True
        in_flight = asyncio.create_task(fetch())
        await store.reading.wait()
        await rig.provider.shred(ORG)
        store.release.set()
        await in_flight

    run(interleave())
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.keyring.decrypt(ORG, sealed, purpose="p"))
    with pytest.raises(OrgKeyMissing):
        run(rig.provider.current(ORG))


def test_an_out_of_range_kek_version_is_an_open_failure(rig: Rig) -> None:
    """A `kid` whose version no key store can hold fails to open rather than escaping as a ValueError."""
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    for version in ("10000", "9" * 5000):
        forged = SealedSecret(kid=f"kek/{ORG}/{version}", wk=sealed.wk, iv=sealed.iv, ct=sealed.ct, ctx=sealed.ctx)
        with pytest.raises(EnvelopeOpenFailed):
            run(rig.keyring.decrypt(ORG, forged, purpose="p"))
        with pytest.raises(EnvelopeOpenFailed):
            run(rig.provider.resolve(ORG, forged.kid))


@dataclass
class NarrowStore(MemoryKekStore):
    """A store that, like the DynamoDB one past 9999, refuses versions above 5."""

    async def get(self, org_id: OrgId, version: int | None = None) -> WrappedKek | None:
        """Refuse an out-of-range version as the real store does."""
        if version is not None and version > 5:
            msg = f"A KEK version is between 1 and 5, got {version}."
            raise ValueError(msg)
        return await super().get(org_id, version)


def test_a_key_store_range_error_is_an_open_failure() -> None:
    """The key store's range `ValueError` on a parsed version becomes `EnvelopeOpenFailed`."""
    rig = make_rig(store=NarrowStore())
    run(rig.keyring.ensure_org_key(ORG))
    with pytest.raises(EnvelopeOpenFailed):
        run(rig.provider.resolve(ORG, kek_key_id(ORG, 6)))


@dataclass
class OrgBlindKek:
    """A KEK that unwraps data keys under `ORG`'s wrap context whatever org asks: no wrap fence."""

    kek: LocalKeyProvider

    def generate_data_key(self, org_id: str, context: Mapping[str, str]) -> DataKey:
        """Issue a data key as the real KEK does."""
        return self.kek.generate_data_key(org_id, context)

    def unwrap(self, org_id: str, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
        """Unwrap as though the caller were `ORG`, ignoring `org_id`."""
        del org_id, key_id
        return self.kek.unwrap(ORG, wrapped, self.kek.key_id, {**context, "org_id": ORG})


def test_org_id_is_bound_into_the_wrap_and_the_payload(rig: Rig) -> None:
    """The same KEK bytes under another org's kid and context open neither the wrap nor the value."""
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    _, plaintext = run(rig.provider.current(ORG))
    other_ctx = encryption_context(OTHER_ORG, product=PRODUCT, purpose="p")
    other_kid = kek_key_id(OTHER_ORG, 1)
    relabelled = SealedSecret(kid=other_kid, wk=sealed.wk, iv=sealed.iv, ct=sealed.ct, ctx=other_ctx)
    same_bytes = LocalKeyProvider(plaintext, key_id=other_kid)
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(same_bytes, OTHER_ORG, relabelled, context=other_ctx)
    blind = OrgBlindKek(LocalKeyProvider(plaintext, key_id=sealed.kid))
    assert open_secret(blind, ORG, sealed, context=sealed.ctx) == b"v"
    with pytest.raises(EnvelopeOpenFailed):
        open_secret(blind, OTHER_ORG, relabelled, context=other_ctx)


def test_shredding_an_unkeyed_org_deletes_nothing(rig: Rig) -> None:
    """A shred is safe to repeat."""
    assert run(rig.keyring.shred(ORG)).versions_deleted == 0


def test_current_without_a_kek_raises(rig: Rig) -> None:
    """`current` does not provision: a missing KEK is an error."""
    with pytest.raises(OrgKeyMissing):
        run(rig.provider.current(ORG))


def test_a_kms_refusal_is_an_open_failure(rig: Rig) -> None:
    """A KEK wrapped under another CMK master cannot be unwrapped."""
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    stranger = make_rig(FakeKms(), rig.store)
    with pytest.raises(EnvelopeOpenFailed):
        run(stranger.keyring.decrypt(ORG, sealed, purpose="p"))


def test_a_transient_kms_error_propagates(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    """Throttling is not mistaken for a refusal."""
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    fresh = make_rig(rig.kms, rig.store)

    def throttled(**kwargs: object) -> Mapping[str, object]:
        """Fail as KMS does under load."""
        msg = "ThrottlingException"
        raise KmsRefused(msg)

    monkeypatch.setattr(fresh.kms, "decrypt", throttled)
    with pytest.raises(KmsRefused):
        run(fresh.keyring.decrypt(ORG, sealed, purpose="p"))


def test_s3_params_are_sse_kms_with_a_bucket_key(rig: Rig) -> None:
    """Non-shreddable objects get SSE-KMS under the shared CMK with a Bucket Key."""
    assert rig.keyring.s3_put_params() == {
        "ServerSideEncryption": "aws:kms",
        "SSEKMSKeyId": S3_CMK_ARN,
        "BucketKeyEnabled": True,
    }


def test_s3_params_refuse_shreddable_objects(rig: Rig) -> None:
    """SSE-KMS cannot be shredded per org, so shreddable objects are refused."""
    with pytest.raises(ShreddableObjectError):
        rig.keyring.s3_put_params(shreddable=True)


def test_rotate_shared_key_rotates_the_cmk_on_demand(rig: Rig) -> None:
    """The product-wide rotation is one RotateKeyOnDemand on the shared CMK."""
    rig.provider.rotate_shared_key()
    assert rig.kms.calls == ["rotate_key_on_demand"]


def test_no_flow_creates_aliases_or_deletes_a_kms_key(rig: Rig) -> None:
    """Across every flow, no CreateKey, CreateAlias, DeleteAlias or ScheduleKeyDeletion is made."""
    run(rig.keyring.ensure_org_key(ORG))
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    obj = run(rig.keyring.seal_object(OTHER_ORG, b"o", purpose="p"))
    run(make_rig(rig.kms, rig.store).keyring.decrypt(ORG, sealed, purpose="p"))
    run(rig.keyring.open_object(OTHER_ORG, obj, purpose="p"))
    run(rig.keyring.rotate_now(ORG))
    rig.provider.rotate_shared_key()
    rig.keyring.s3_put_params()
    run(rig.keyring.shred(ORG))
    run(rig.keyring.shred(OTHER_ORG))
    assert set(rig.kms.calls) == {"generate_data_key_without_plaintext", "decrypt", "rotate_key_on_demand"}
    assert not any(rig.kms.count(call) for call in LIFECYCLE_CALLS)


def test_no_plaintext_kek_is_logged_or_persisted(rig: Rig, caplog: pytest.LogCaptureFixture) -> None:
    """Neither the logs, the stored items nor a repr carry a plaintext KEK."""
    caplog.set_level(logging.DEBUG)
    sealed = run(rig.keyring.encrypt(ORG, b"v", purpose="p"))
    run(rig.keyring.decrypt(ORG, sealed, purpose="p"))
    run(rig.keyring.shred(ORG))
    for plaintext in rig.kms.plaintexts:
        assert plaintext.hex() not in caplog.text
        assert repr(plaintext) not in caplog.text
        assert plaintext not in sealed.to_json().encode()
        assert plaintext.hex() not in repr(rig.provider)
    run(rig.keyring.ensure_org_key(OTHER_ORG))
    for kek in rig.store.items.values():
        assert kek.wrapped not in rig.kms.plaintexts
        assert all(plaintext not in kek.wrapped for plaintext in rig.kms.plaintexts)


def test_constructors_refuse_empty_configuration() -> None:
    """A provider or keyring without its product or CMK is a configuration error."""
    with pytest.raises(ValueError, match="product"):
        PooledKeyProvider(FakeKms(), MemoryKekStore(), product="", cmk_arn=CMK_ARN)
    with pytest.raises(ValueError, match="positive"):
        PooledKeyProvider(FakeKms(), MemoryKekStore(), product=PRODUCT, cmk_arn=CMK_ARN, pitr_days=0)
    provider = PooledKeyProvider(FakeKms(), MemoryKekStore(), product=PRODUCT, cmk_arn=CMK_ARN)
    with pytest.raises(ValueError, match="S3 CMK"):
        TenantKeyring(provider, product=PRODUCT, s3_cmk_arn="")


def test_a_purpose_is_required(rig: Rig) -> None:
    """An empty purpose is refused before anything is sealed."""
    with pytest.raises(ValueError, match="purpose"):
        run(rig.keyring.encrypt(ORG, b"v", purpose=""))


@pytest.fixture
def moto_kms() -> Iterator[KMSClient]:
    """A moto KMS client."""
    with mock_aws():
        yield boto3.client("kms", region_name="us-east-1")


def test_a_boto3_kms_client_backs_the_provider(moto_kms: KMSClient) -> None:
    """The stub-typed boto3 client is a `KmsClient` and round-trips through moto KMS."""
    cmk = moto_kms.create_key()["KeyMetadata"]["KeyId"]
    client: KmsClient = moto_kms
    store = MemoryKekStore()

    def keyring() -> TenantKeyring:
        """A keyring as one container would build it."""
        return TenantKeyring(
            PooledKeyProvider(client, store, product=PRODUCT, cmk_arn=cmk), product=PRODUCT, s3_cmk_arn=cmk
        )

    sealed = run(keyring().encrypt(ORG, b"v", purpose="p"))
    assert run(keyring().decrypt(ORG, sealed, purpose="p")) == b"v"
    PooledKeyProvider(client, store, product=PRODUCT, cmk_arn=cmk).rotate_shared_key()
