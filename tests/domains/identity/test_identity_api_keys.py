"""`webbpulse.identity.api_keys` and `webbpulse.identity.scopes`.

The two properties worth stating once: a plaintext key exists only in the `mint` return
value, and a key never authorizes more than its minter currently holds.
"""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from webbpulse.dynamodb import Repository
from webbpulse.identity.api_keys import (
    ACTOR_API_KEY,
    ACTOR_CLAIM,
    API_KEY_PREFIX,
    API_KEY_TABLE,
    KIND_USER,
    PREFIX_DISPLAY_LENGTH,
    TENANT_CLAIM,
    ApiKeyRecord,
    ApiKeyStore,
    DynamoApiKeyStore,
    FakeApiKeyStore,
    KeyFormat,
    claims_for_key,
    effective_scopes,
    hash_key,
    is_api_key,
    mint,
    new_key,
    new_key_id,
    resolve,
    revoke,
    revoke_by_id,
    verify,
)
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.identity.scopes import (
    FORBIDDEN_ERROR_CODE,
    UNAUTHENTICATED_ERROR_CODE,
    claims_or_api_key,
    claims_scopes,
    has_scopes,
    is_api_key_actor,
    missing_scopes,
    require_scopes,
)
from webbpulse.testing import assert_api_key_store_contract


@pytest.fixture
def store() -> FakeApiKeyStore:
    """An empty in-memory key store."""
    return FakeApiKeyStore()


def test_a_minted_key_carries_the_prefix_and_fresh_entropy() -> None:
    """Every key starts with the scanner-visible prefix and no two are alike."""
    keys = {new_key() for _ in range(32)}
    assert len(keys) == 32
    assert all(key.startswith(API_KEY_PREFIX) for key in keys)
    assert all(is_api_key(key) for key in keys)


def test_the_store_never_holds_the_plaintext(store: FakeApiKeyStore) -> None:
    """The record carries a hash and a display prefix, and nothing that authenticates."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:write"], store=store)

    record = store.get(minted.record.key_hash)
    assert record is not None
    assert record.key_hash == hash_key(minted.plaintext)
    assert minted.plaintext not in str(dataclasses.asdict(record))
    assert record.prefix == minted.plaintext[:PREFIX_DISPLAY_LENGTH]
    assert len(record.prefix) < len(minted.plaintext)


def test_scopes_are_normalised_at_mint(store: FakeApiKeyStore) -> None:
    """Duplicates, blanks and ordering collapse, so a record compares the same every time."""
    minted = mint(
        user_id="u1",
        tenant_id="t1",
        scopes=["issues:write", " issues:read ", "issues:write", ""],
        store=store,
    )

    assert minted.record.scopes == ("issues:read", "issues:write")


def test_verify_resolves_a_good_key(store: FakeApiKeyStore) -> None:
    """A presented plaintext resolves to its own record."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:read"], store=store)

    resolved = verify(minted.plaintext, store)

    assert resolved is not None
    assert resolved.user_id == "u1"
    assert resolved.tenant_id == "t1"


@pytest.mark.parametrize(
    "presented",
    ["", "not-a-key", "Bearer wpk_x", f"{API_KEY_PREFIX}wrong-secret"],
)
def test_verify_refuses_anything_that_is_not_a_live_key(store: FakeApiKeyStore, presented: str) -> None:
    """A wrong shape and an unknown hash are the same `None`, telling a caller nothing."""
    mint(user_id="u1", tenant_id="t1", scopes=["issues:read"], store=store)

    assert verify(presented, store) is None


def test_verify_refuses_a_revoked_key(store: FakeApiKeyStore) -> None:
    """Revocation takes effect on the next request, with no cache to wait for."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:read"], store=store)
    assert verify(minted.plaintext, store) is not None

    assert revoke(minted.plaintext, store) is not None
    assert verify(minted.plaintext, store) is None


def test_revoking_twice_reports_nothing_left_to_do(store: FakeApiKeyStore) -> None:
    """The second revoke answers `None`, so a caller can tell it changed nothing."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], store=store)

    assert revoke(minted.record.key_hash, store) is not None
    assert revoke(minted.record.key_hash, store) is None


def test_verify_refuses_an_expired_key(store: FakeApiKeyStore) -> None:
    """Expiry is enforced on the read path, because the table has no TTL."""
    past = datetime.now(UTC) - timedelta(days=1)
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], expires_at=past, store=store)

    assert verify(minted.plaintext, store) is None


def test_a_key_with_no_expiry_keeps_working(store: FakeApiKeyStore) -> None:
    """A zero `expires_at` is "never", not "already expired"."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], store=store)

    assert minted.record.expires_at == 0
    assert verify(minted.plaintext, store) is not None


def test_verify_stamps_last_used(store: FakeApiKeyStore) -> None:
    """A successful verification records the use, for an operator auditing stale keys."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], store=store)
    assert minted.record.last_used_at == ""

    verify(minted.plaintext, store)

    stamped = store.get(minted.record.key_hash)
    assert stamped is not None
    assert stamped.last_used_at


def test_listing_and_purging_a_users_keys(store: FakeApiKeyStore) -> None:
    """The user index backs a settings page and the account deletion purge."""
    mint(user_id="u1", tenant_id="t1", scopes=[], store=store, created_at="2026-01-01T00:00:00Z")
    mint(user_id="u1", tenant_id="t1", scopes=[], store=store, created_at="2026-01-02T00:00:00Z")
    mint(user_id="u2", tenant_id="t1", scopes=[], store=store)

    assert len(store.list_for_user("u1")) == 2
    assert store.delete_all_for_user("u1") == 2
    assert store.list_for_user("u1") == []
    assert len(store.list_for_user("u2")) == 1


@pytest.mark.parametrize(
    ("key_scopes", "live_scopes", "expected"),
    [
        (["a", "b"], ["a", "b"], ("a", "b")),
        (["a", "b"], ["a"], ("a",)),
        (["a"], ["a", "b"], ("a",)),
        (["a"], [], ()),
        ([], ["a"], ()),
    ],
)
def test_effective_scopes_is_an_intersection(
    key_scopes: list[str], live_scopes: list[str], expected: tuple[str, ...]
) -> None:
    """A key is a delegation: neither side alone decides, and the narrower one wins."""
    assert effective_scopes(key_scopes, live_scopes) == expected


def test_a_key_does_not_outlive_the_role_it_was_minted_under() -> None:
    """The whole point of the intersection, stated as the case it defends against."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["admin:write"])

    assert effective_scopes(minted.record.scopes, ["issues:read"]) == ()


def test_claims_for_key_is_the_gateway_shape() -> None:
    """The adapter yields the claims a JWT would, so there is one authorization path."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:read", "issues:write"])

    claims = claims_for_key(minted.record)

    assert isinstance(claims, AuthorizerClaims)
    assert claims["sub"] == "u1"
    assert claims[TENANT_CLAIM] == "t1"
    assert claims[ACTOR_CLAIM] == ACTOR_API_KEY
    assert claims["scope"] == "issues:read issues:write"
    assert claims["scopes"] == ["issues:read", "issues:write"]
    assert is_api_key_actor(claims)


def test_claims_for_key_takes_the_intersected_scopes() -> None:
    """The claims carry what the key may spend now, not what it was minted with."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:read", "admin:write"])

    claims = claims_for_key(minted.record, scopes=effective_scopes(minted.record.scopes, ["issues:read"]))

    assert claims["scopes"] == ["issues:read"]


def test_a_jwt_caller_is_not_an_api_key_actor() -> None:
    """Claims with no actor marker read as a person, so a key-only refusal is precise."""
    assert not is_api_key_actor(AuthorizerClaims({"sub": "u1", "scope": "issues:read"}))


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"scope": "a b"}, ("a", "b")),
        ({"scopes": ["a", "b"]}, ("a", "b")),
        ({}, ()),
        ({"scope": ""}, ()),
    ],
)
def test_claims_scopes_reads_either_spelling(claims: dict[str, Any], expected: tuple[str, ...]) -> None:
    """Coerced and raw claims both answer, so the guard works either side of coercion."""
    assert claims_scopes(claims) == expected


def test_missing_scopes_requires_every_one() -> None:
    """Every named scope must be held, never any one of them."""
    claims = AuthorizerClaims({"sub": "u1", "scope": "issues:read"})

    assert has_scopes(claims, ["issues:read"])
    assert not has_scopes(claims, ["issues:read", "issues:write"])
    assert missing_scopes(claims, ["issues:read", "issues:write"]) == ("issues:write",)


def _app(**kwargs: Any) -> TestClient:
    """A one-route app guarded by `require_scopes`, returning a client for it."""
    app = FastAPI()
    guard = require_scopes("issues:write", claims_dependency=claims_or_api_key(**kwargs))

    @app.get("/issues")
    def read_issues(claims: AuthorizerClaims = Depends(guard)) -> dict[str, Any]:
        """Echo the subject the guard resolved."""
        return {"sub": claims["sub"], "scopes": claims_scopes(claims)}

    return TestClient(app, raise_server_exceptions=False)


def test_a_key_with_the_scope_reaches_the_route() -> None:
    """The end to end path: a bearer key becomes claims and satisfies the guard."""
    store = FakeApiKeyStore()
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:write"], store=store)

    response = _app(store=store).get("/issues", headers={"Authorization": f"Bearer {minted.plaintext}"})

    assert response.status_code == 200
    assert response.json() == {"sub": "u1", "scopes": ["issues:write"]}


def _gateway_headers(claims: dict[str, Any]) -> dict[str, str]:
    """The request-context header a JWT authorizer produces for exactly `claims`."""
    return {"x-amzn-request-context": json.dumps({"authorizer": {"jwt": {"claims": claims}}})}


def test_gateway_claims_with_a_live_exp_reach_the_route() -> None:
    """Unexpired authorizer claims carrying the scope satisfy the guard."""
    claims = {"sub": "u1", "scope": "issues:write", "exp": 4_102_444_800}

    response = _app(store=FakeApiKeyStore()).get("/issues", headers=_gateway_headers(claims))

    assert response.status_code == 200
    assert response.json()["sub"] == "u1"


@pytest.mark.parametrize("exp", [1_600_000_000, None, "later"])
def test_gateway_claims_without_a_live_exp_are_refused(exp: Any) -> None:
    """A cached authorizer result past its token's `exp`, or with none, answers 401."""
    claims: dict[str, Any] = {"sub": "u1", "scope": "issues:write"}
    if exp is not None:
        claims["exp"] = exp

    response = _app(store=FakeApiKeyStore()).get("/issues", headers=_gateway_headers(claims))

    assert response.status_code == 401


def test_a_key_without_the_scope_is_refused_with_the_envelope() -> None:
    """A 403 carrying the package's message and the narrower `INSUFFICIENT_SCOPE` code."""
    store = FakeApiKeyStore()
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:read"], store=store)

    response = _app(store=store).get("/issues", headers={"Authorization": f"Bearer {minted.plaintext}"})

    assert response.status_code == 403
    assert response.json()["detail"]["error_code"] == FORBIDDEN_ERROR_CODE
    assert "issues:write" not in response.text


def test_live_membership_narrows_what_a_key_may_spend() -> None:
    """A key minted broad is refused once its minter's membership no longer covers it."""
    store = FakeApiKeyStore()
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:write"], store=store)

    client = _app(store=store, live_scopes=lambda record: ["issues:read"])
    response = client.get("/issues", headers={"Authorization": f"Bearer {minted.plaintext}"})

    assert response.status_code == 403


def test_an_async_live_scopes_callable_is_awaited() -> None:
    """The membership loader is usually a database read, so it may be `async def`."""
    store = FakeApiKeyStore()
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:write"], store=store)

    async def live(record: ApiKeyRecord) -> list[str]:
        """Return the minter's live membership."""
        return ["issues:write"]

    response = _app(store=store, live_scopes=live).get(
        "/issues", headers={"Authorization": f"Bearer {minted.plaintext}"}
    )

    assert response.status_code == 200


def test_a_failing_live_scopes_callable_fails_closed() -> None:
    """A membership lookup that raises refuses the request rather than granting nothing."""
    store = FakeApiKeyStore()
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:write"], store=store)

    def live(record: ApiKeyRecord) -> list[str]:
        """Fail the way a database outage would."""
        msg = "membership unavailable"
        raise RuntimeError(msg)

    response = _app(store=store, live_scopes=live).get(
        "/issues", headers={"Authorization": f"Bearer {minted.plaintext}"}
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer not-a-key"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": f"Bearer {API_KEY_PREFIX}unknown"},
    ],
)
def test_no_usable_credential_is_a_401_and_never_anonymous(headers: dict[str, str]) -> None:
    """Every failed path is the same 401 body, so nothing distinguishes them to a caller."""
    store = FakeApiKeyStore()

    response = _app(store=store).get("/issues", headers=headers)

    assert response.status_code == 401
    assert response.json()["detail"]["error_code"] == UNAUTHENTICATED_ERROR_CODE
    assert response.headers["www-authenticate"] == "Bearer"


def test_a_revoked_key_is_refused_at_the_route() -> None:
    """Revocation is enforced by the dependency, not only by `verify`."""
    store = FakeApiKeyStore()
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:write"], store=store)
    revoke(minted.plaintext, store)

    response = _app(store=store).get("/issues", headers={"Authorization": f"Bearer {minted.plaintext}"})

    assert response.status_code == 401


def test_without_a_store_the_key_path_is_closed() -> None:
    """A dependency built with no store is authorizer-only and lets no key through."""
    store = FakeApiKeyStore()
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:write"], store=store)

    response = _app().get("/issues", headers={"Authorization": f"Bearer {minted.plaintext}"})

    assert response.status_code == 401


def test_mint_without_a_store_writes_nothing(store: FakeApiKeyStore) -> None:
    """A caller writing through its own transaction gets the record back unstored."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:read"])

    assert store.get(minted.record.key_hash) is None
    assert minted.record.user_id == "u1"


def test_an_expired_record_is_still_readable(store: FakeApiKeyStore) -> None:
    """No TTL: an expired key stays visible so an owner can see and delete it."""
    past = datetime.now(UTC) - timedelta(days=1)
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], expires_at=past, store=store)

    record = store.get(minted.record.key_hash)
    assert record is not None
    assert record.is_expired()
    assert not record.is_usable()


def test_a_record_reports_its_own_state() -> None:
    """`is_revoked`, `is_expired` and `is_usable` are the three questions a caller asks."""
    record = ApiKeyRecord(key_hash="h", user_id="u1", tenant_id="t1", prefix="wpk_abc")

    assert record.is_usable()
    assert not record.is_revoked
    assert dataclasses.replace(record, revoked_at="2026-01-01T00:00:00Z").is_revoked
    assert not dataclasses.replace(record, revoked_at="2026-01-01T00:00:00Z").is_usable()


def test_a_fresh_key_id_is_unique_and_is_not_the_secret() -> None:
    """The revoke handle is a name, never anything derived from the credential."""
    ids = {new_key_id() for _ in range(32)}

    assert len(ids) == 32
    assert all(not is_api_key(one) for one in ids)


def test_a_minted_key_carries_the_product_dimensions(store: FakeApiKeyStore) -> None:
    """`kind`, `created_by` and `metadata` reach the record and round trip through the store."""
    minted = mint(
        user_id="svc#t1",
        tenant_id="t1",
        scopes=["issues:read"],
        store=store,
        kind="workspace",
        created_by="u1",
        metadata={"label": "ci"},
    )

    assert minted.record.key_id
    assert minted.record.kind == "workspace"
    assert minted.record.created_by == "u1"
    assert minted.record.metadata == {"label": "ci"}

    stored = store.get(minted.record.key_hash)

    assert stored is not None
    assert stored.kind == "workspace"
    assert stored.created_by == "u1"
    assert stored.metadata == {"label": "ci"}


def test_minting_without_the_new_arguments_stays_exactly_as_it_was(store: FakeApiKeyStore) -> None:
    """Every new field is optional, so a caller written before them mints the same key."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=["issues:read"], store=store)

    assert minted.record.kind == KIND_USER
    assert minted.record.created_by is None
    assert minted.record.metadata == {}
    assert verify(minted.plaintext, store) is not None


def test_a_caller_may_adopt_an_id_it_allocated(store: FakeApiKeyStore) -> None:
    """A product writing the row in its own transaction passes the id it already chose."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], store=store, key_id="chosen")

    assert minted.record.key_id == "chosen"
    assert store.get_by_id("t1", "chosen") is not None


def test_a_record_without_a_key_id_falls_back_to_its_hash() -> None:
    """A row written before `key_id` existed is still revocable, through its hash."""
    record = ApiKeyRecord(key_hash="abc", user_id="u1", tenant_id="t1", prefix="wpk_abc")

    assert record.key_id == ""
    assert record.revoke_handle == "abc"
    assert dataclasses.replace(record, key_id="k1").revoke_handle == "k1"


def test_revoking_by_id_needs_no_secret(store: FakeApiKeyStore) -> None:
    """The settings-page verb: an id from a listing revokes, and never crosses a tenant."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], store=store)
    key_id = minted.record.key_id

    assert revoke_by_id("t2", key_id, store) is None, "A key id must not resolve in another tenant."
    assert verify(minted.plaintext, store) is not None

    assert revoke_by_id("t1", key_id, store) is not None
    assert revoke_by_id("t1", key_id, store) is None
    assert verify(minted.plaintext, store) is None


def test_counting_a_tenant_gates_a_create(store: FakeApiKeyStore) -> None:
    """The cap check counts every row of one tenant and nothing of another's."""
    assert store.count_for_tenant("t1") == 0

    for index in range(3):
        mint(user_id="u1", tenant_id="t1", scopes=[], store=store, created_at=f"2026-01-0{index + 1}T00:00:00Z")
    mint(user_id="u2", tenant_id="t2", scopes=[], store=store)

    assert store.count_for_tenant("t1") == 3
    assert store.count_for_tenant("t2") == 1
    assert store.count_for_tenant("missing") == 0

    store.revoke_all_for_tenant("t1")

    assert store.count_for_tenant("t1") == 3, "A revoked row still exists, so the count still counts it."


def test_the_in_memory_store_satisfies_the_api_key_contract(store: FakeApiKeyStore) -> None:
    """The reusable contract an adopting product runs against its own key store."""
    assert_api_key_store_contract(store)


def test_the_dynamo_key_store_answers_the_new_methods(dynamodb_resource: Any) -> None:
    """Id lookup, revoke by id and the counted query against a real DynamoDB, moto backed."""
    dynamodb_resource.meta.client.create_table(**API_KEY_TABLE.create_table_request("wp-local"))
    store = DynamoApiKeyStore(Repository(API_KEY_TABLE.logical_name, prefix="wp-local"))

    assert_api_key_store_contract(store)


def test_the_dynamo_key_store_touches_a_read_only_table_without_raising(dynamodb_resource: Any) -> None:
    """A read-only repository refuses the stamp the way AWS does, so `touch` stays best effort."""
    dynamodb_resource.meta.client.create_table(**API_KEY_TABLE.create_table_request("wp-local"))
    writable = DynamoApiKeyStore(Repository(API_KEY_TABLE.logical_name, prefix="wp-local"))
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], store=writable)
    reader = DynamoApiKeyStore(Repository(API_KEY_TABLE.logical_name, prefix="wp-local", read_only=True))

    reader.touch(minted.record.key_hash)

    stored = writable.get(minted.record.key_hash)

    assert stored is not None
    assert stored.last_used_at == minted.record.last_used_at


def test_the_dynamo_key_store_counts_past_one_page(dynamodb_resource: Any) -> None:
    """The counted query follows `LastEvaluatedKey`, so a cap cannot be walked past."""
    dynamodb_resource.meta.client.create_table(**API_KEY_TABLE.create_table_request("wp-local"))
    store = DynamoApiKeyStore(Repository(API_KEY_TABLE.logical_name, prefix="wp-local"))

    for index in range(30):
        mint(user_id="u1", tenant_id="t1", scopes=[], store=store, created_at=f"2026-01-01T00:00:{index:02d}Z")

    assert store.count_for_tenant("t1") == 30
    assert store.count_for_tenant("t2") == 0


def test_the_dynamo_key_store_purges_a_tenant_past_one_batch(dynamodb_resource: Any) -> None:
    """The tenant purge deletes more keys than one `BatchWriteItem` holds, and only that tenant's."""
    dynamodb_resource.meta.client.create_table(**API_KEY_TABLE.create_table_request("wp-local"))
    store = DynamoApiKeyStore(Repository(API_KEY_TABLE.logical_name, prefix="wp-local"))

    for index in range(30):
        mint(
            user_id=f"u{index % 3}", tenant_id="t1", scopes=[], store=store, created_at=f"2026-01-01T00:00:{index:02d}Z"
        )
    survivor = mint(user_id="u0", tenant_id="t2", scopes=[], store=store)
    store.revoke_all_for_tenant("t1")

    assert store.delete_all_for_tenant("t1") == 30
    assert store.count_for_tenant("t1") == 0
    assert store.delete_all_for_tenant("t1") == 0
    assert store.get(survivor.record.key_hash) is not None


def test_the_in_memory_store_purges_one_tenant_across_its_users(store: FakeApiKeyStore) -> None:
    """A tenant purge reaches every creator's keys in that tenant and none of the same users' keys elsewhere."""
    mint(user_id="u1", tenant_id="t1", scopes=[], store=store)
    mint(user_id="u2", tenant_id="t1", scopes=[], store=store)
    elsewhere = mint(user_id="u1", tenant_id="t2", scopes=[], store=store)

    assert store.delete_all_for_tenant("t1") == 2
    assert store.list_for_tenant("t1") == []
    assert [record.key_hash for record in store.list_for_user("u1")] == [elsewhere.record.key_hash]


class _ListingOnlyStore(ApiKeyStore):
    """A store that lists a tenant's keys but predates the tenant purge."""

    def __init__(self, rows: list[ApiKeyRecord]) -> None:
        """Hold fixed rows."""
        self._rows = rows

    def get(self, key_hash: str) -> ApiKeyRecord | None:
        """No lookups."""
        return None

    def put(self, record: ApiKeyRecord) -> None:
        """Discard."""

    def list_for_user(self, user_id: str) -> list[ApiKeyRecord]:
        """No rows."""
        return []

    def revoke(self, key_hash: str, *, revoked_at: str | None = None) -> ApiKeyRecord | None:
        """Nothing to revoke."""
        return None

    def touch(self, key_hash: str, *, used_at: str | None = None) -> None:
        """Discard."""

    def delete_all_for_user(self, user_id: str) -> int:
        """Nothing to delete."""
        return 0

    def list_for_tenant(self, tenant_id: str) -> list[ApiKeyRecord]:
        """The fixed rows of the tenant asked for."""
        return [row for row in self._rows if row.tenant_id == tenant_id]


def test_a_store_without_the_tenant_purge_refuses_rather_than_keeping_rows() -> None:
    """The default purge answers zero for an empty tenant and raises when there are rows it cannot delete."""
    row = ApiKeyRecord(key_hash="h1", user_id="u1", tenant_id="t1", prefix="wpk_h1", created_at="2026-01-01T00:00:00Z")
    store = _ListingOnlyStore([row])

    assert store.delete_all_for_tenant("t2") == 0
    assert store.delete_all_for_tenant("") == 0
    with pytest.raises(NotImplementedError, match="_ListingOnlyStore"):
        store.delete_all_for_tenant("t1")


def test_the_dynamo_key_store_round_trips_hex32_owner_and_supersede(dynamodb_resource: Any) -> None:
    """A hex key bound to an owner verifies, resolves, and supersedes exactly once, moto backed."""
    dynamodb_resource.meta.client.create_table(**API_KEY_TABLE.create_table_request("wp-local"))
    store = DynamoApiKeyStore(Repository(API_KEY_TABLE.logical_name, prefix="wp-local"))
    hex_only = frozenset({KeyFormat.HEX32})
    minted = mint(
        user_id="u1", tenant_id="t1", scopes=["ingest"], store=store, key_format=KeyFormat.HEX32, owner_id="p1"
    )
    resolved = resolve(minted.plaintext, store, formats=hex_only)
    assert resolved is not None
    assert (resolved.tenant_id, resolved.owner_id, resolved.key_id) == ("t1", "p1", minted.record.key_id)
    stored = store.get(minted.record.key_hash)
    assert stored is not None
    assert stored.key_format is KeyFormat.HEX32
    now = datetime.now(UTC)
    grace_end = int(now.timestamp()) + 60
    assert store.supersede(minted.record.key_hash, rotated_to="next", expires_at=grace_end) is not None
    assert store.supersede(minted.record.key_hash, rotated_to="other", expires_at=grace_end) is None
    superseded = store.get(minted.record.key_hash)
    assert superseded is not None
    assert (superseded.rotated_to, bool(superseded.superseded_at)) == ("next", True)
    assert resolve(minted.plaintext, store, formats=hex_only, now=now + timedelta(seconds=30)) is not None
    assert resolve(minted.plaintext, store, formats=hex_only, now=now + timedelta(seconds=61)) is None
    assert store.supersede("missing", rotated_to="x", expires_at=None) is None
    fresh = mint(user_id="u1", tenant_id="t1", scopes=["ingest"], store=store)
    assert store.supersede(fresh.record.key_hash, rotated_to="next", expires_at=None) is not None
    assert verify(fresh.plaintext, store) is None


def test_revoke_accepts_a_hex32_plaintext(store: FakeApiKeyStore) -> None:
    """A hex key's plaintext is hashed before revoking, as a prefixed key's is."""
    minted = mint(user_id="u1", tenant_id="t1", scopes=[], store=store, key_format=KeyFormat.HEX32)
    assert revoke(minted.plaintext, store) is not None
    assert verify(minted.plaintext, store, formats=frozenset(KeyFormat)) is None


def test_a_record_with_no_display_prefix_reads_as_prefixed() -> None:
    """Only a four-character hex prefix marks a hex key; anything else falls back to the default."""
    assert ApiKeyRecord(key_hash="h", user_id="u", tenant_id="t", prefix="").key_format is KeyFormat.PREFIXED
    assert ApiKeyRecord(key_hash="h", user_id="u", tenant_id="t", prefix="abc").key_format is KeyFormat.PREFIXED
    assert ApiKeyRecord(key_hash="h", user_id="u", tenant_id="t", prefix="0a9f").key_format is KeyFormat.HEX32
