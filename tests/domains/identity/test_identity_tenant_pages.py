"""Paged tenant listings of API keys and share tokens, and the paged `GET /api-keys` route.

The properties worth stating once: a walk of every page sees each record exactly once in
index order, a page never exceeds its `limit`, and a cursor only resumes the listing it was
minted for.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from webbpulse.dynamodb import InvalidStartKey, Repository
from webbpulse.identity.api_key_routes import ApiKeyPrincipal, router
from webbpulse.identity.api_keys import (
    API_KEY_TABLE,
    MAX_TENANT_PAGE_SIZE,
    ApiKeyRecord,
    ApiKeyStore,
    DynamoApiKeyStore,
    InMemoryApiKeyStore,
    mint,
)
from webbpulse.identity.share_tokens import (
    SHARE_TOKEN_TABLE,
    DynamoShareTokenStore,
    InMemoryShareTokenStore,
    ShareTokenRecord,
    ShareTokenStore,
    mint_share_token,
)
from webbpulse.pagination import PageResult

ADMIN = {"x-tenant": "t1", "x-user": "alice", "x-perms": "org:manage", "x-scopes": "ingest:write"}


def stamp(index: int) -> str:
    """A `created_at` that sorts by `index`.

    Args:
        index: The position.

    Returns:
        An ISO timestamp.
    """
    return f"2026-01-01T00:00:{index:02d}Z"


def walk_keys(store: ApiKeyStore, tenant_id: str, *, limit: int, owner_id: str | None = None) -> list[list[str]]:
    """Read every page of a tenant's keys by following each cursor.

    Args:
        store: The key store.
        tenant_id: The tenant.
        limit: The page size.
        owner_id: The owner filter.

    Returns:
        Each page's key ids, in order.
    """
    pages: list[list[str]] = []
    cursor: str | None = None
    while True:
        page = store.list_page_for_tenant(tenant_id, cursor=cursor, limit=limit, owner_id=owner_id)
        assert len(page.items) <= limit
        pages.append([record.key_id for record in page.items])
        if page.next_cursor is None:
            return pages
        cursor = page.next_cursor


def walk_tokens(store: ShareTokenStore, tenant_id: str, *, limit: int) -> list[list[str]]:
    """Read every page of a tenant's share tokens by following each cursor.

    Args:
        store: The share token store.
        tenant_id: The tenant.
        limit: The page size.

    Returns:
        Each page's token hashes, in order.
    """
    pages: list[list[str]] = []
    cursor: str | None = None
    while True:
        page = store.list_page_for_tenant(tenant_id, cursor=cursor, limit=limit)
        assert len(page.items) <= limit
        pages.append([record.token_hash for record in page.items])
        if page.next_cursor is None:
            return pages
        cursor = page.next_cursor


def mint_keys(store: ApiKeyStore, count: int, *, tenant_id: str = "t1", owner_id: str = "") -> list[str]:
    """Mint `count` keys in creation order.

    Args:
        store: The key store.
        count: How many.
        tenant_id: Their tenant.
        owner_id: Their owner.

    Returns:
        Their key ids, oldest first.
    """
    return [
        mint(
            user_id="u1", tenant_id=tenant_id, scopes=[], owner_id=owner_id, store=store, created_at=stamp(i)
        ).record.key_id
        for i in range(count)
    ]


def mint_tokens(store: ShareTokenStore, count: int, *, tenant_id: str = "t1") -> list[str]:
    """Mint `count` share tokens in creation order.

    Args:
        store: The share token store.
        count: How many.
        tenant_id: Their tenant.

    Returns:
        Their hashes, oldest first.
    """
    return [
        mint_share_token(tenant_id=tenant_id, store=store, created_at=stamp(i)).record.token_hash for i in range(count)
    ]


@pytest.fixture
def dynamo_keys(dynamodb_resource: Any) -> DynamoApiKeyStore:
    """A key store over a moto-backed `api-keys` table."""
    dynamodb_resource.meta.client.create_table(**API_KEY_TABLE.create_table_request("wp-local"))
    return DynamoApiKeyStore(Repository(API_KEY_TABLE.logical_name, prefix="wp-local"))


@pytest.fixture
def dynamo_tokens(dynamodb_resource: Any) -> DynamoShareTokenStore:
    """A share token store over a moto-backed `share-tokens` table."""
    dynamodb_resource.meta.client.create_table(**SHARE_TOKEN_TABLE.create_table_request("wp-local"))
    return DynamoShareTokenStore(Repository(SHARE_TOKEN_TABLE.logical_name, prefix="wp-local"))


class ListOnlyKeyStore(InMemoryApiKeyStore):
    """A product store written before paging existed: it overrides `list_for_tenant` only."""

    def __init__(self) -> None:
        """Start empty and count the full listings."""
        super().__init__()
        self.full_listings = 0

    def list_for_tenant(self, tenant_id: str) -> list[ApiKeyRecord]:
        """Every key of one tenant, counting the call.

        Args:
            tenant_id: The tenant.

        Returns:
            Its keys.
        """
        self.full_listings += 1
        return super().list_for_tenant(tenant_id)


class ListOnlyTokenStore(InMemoryShareTokenStore):
    """A share token store that overrides `list_for_tenant` only."""

    def list_for_tenant(self, tenant_id: str) -> list[ShareTokenRecord]:
        """Every token of one tenant.

        Args:
            tenant_id: The tenant.

        Returns:
            Its tokens.
        """
        return super().list_for_tenant(tenant_id)


@pytest.mark.parametrize("store_kind", ["memory", "dynamo"])
def test_api_key_pages_walk_every_key_once_in_order(store_kind: str, request: pytest.FixtureRequest) -> None:
    store: ApiKeyStore = InMemoryApiKeyStore() if store_kind == "memory" else request.getfixturevalue("dynamo_keys")
    ids = mint_keys(store, 7)
    mint_keys(store, 2, tenant_id="t2")

    pages = walk_keys(store, "t1", limit=3)

    assert pages[:3] == [ids[0:3], ids[3:6], ids[6:7]]
    assert [key_id for page in pages for key_id in page] == ids
    assert store.list_page_for_tenant("t1", limit=7).items == store.list_for_tenant("t1")


@pytest.mark.parametrize("store_kind", ["memory", "dynamo"])
def test_api_key_page_boundary_is_exact(store_kind: str, request: pytest.FixtureRequest) -> None:
    store: ApiKeyStore = InMemoryApiKeyStore() if store_kind == "memory" else request.getfixturevalue("dynamo_keys")
    ids = mint_keys(store, 4)

    first = store.list_page_for_tenant("t1", limit=2)
    second = store.list_page_for_tenant("t1", limit=2, cursor=first.next_cursor)

    assert [record.key_id for record in first.items] == ids[:2]
    assert first.has_more
    assert [record.key_id for record in second.items] == ids[2:]
    assert [key_id for page in walk_keys(store, "t1", limit=4) for key_id in page] == ids
    assert store.list_page_for_tenant("t1", limit=5).next_cursor is None


@pytest.mark.parametrize("store_kind", ["memory", "dynamo"])
def test_api_key_pages_filter_by_owner_and_fill_past_other_owners(
    store_kind: str, request: pytest.FixtureRequest
) -> None:
    store: ApiKeyStore = InMemoryApiKeyStore() if store_kind == "memory" else request.getfixturevalue("dynamo_keys")
    wanted: list[str] = []
    others: list[str] = []
    for index in range(9):
        owner = "p1" if index % 3 == 0 else "p2"
        record = mint(user_id="u1", tenant_id="t1", scopes=[], owner_id=owner, store=store, created_at=stamp(index))
        (wanted if owner == "p1" else others).append(record.record.key_id)
    own = mint(user_id="u1", tenant_id="t1", scopes=[], store=store, created_at=stamp(20)).record.key_id

    first = store.list_page_for_tenant("t1", limit=2, owner_id="p1")

    assert [record.key_id for record in first.items] == wanted[:2]
    assert [key_id for page in walk_keys(store, "t1", limit=2, owner_id="p1") for key_id in page] == wanted
    assert [key_id for page in walk_keys(store, "t1", limit=2, owner_id="") for key_id in page] == [own]
    assert len([key_id for page in walk_keys(store, "t1", limit=4) for key_id in page]) == len(wanted + others) + 1


@pytest.mark.parametrize("store_kind", ["memory", "dynamo"])
def test_an_api_key_cursor_only_resumes_its_own_listing(store_kind: str, request: pytest.FixtureRequest) -> None:
    store: ApiKeyStore = InMemoryApiKeyStore() if store_kind == "memory" else request.getfixturevalue("dynamo_keys")
    mint_keys(store, 3)
    mint_keys(store, 3, tenant_id="t2")
    cursor = store.list_page_for_tenant("t1", limit=1).next_cursor
    assert cursor is not None

    for tenant_id, owner_id, token in (("t2", None, cursor), ("t1", "p1", cursor), ("t1", None, "not-a-cursor")):
        with pytest.raises(InvalidStartKey):
            store.list_page_for_tenant(tenant_id, cursor=token, limit=1, owner_id=owner_id)


@pytest.mark.parametrize("limit", [0, MAX_TENANT_PAGE_SIZE + 1])
def test_an_api_key_page_size_out_of_range_is_refused(limit: int) -> None:
    with pytest.raises(ValueError, match="limit must be between"):
        InMemoryApiKeyStore().list_page_for_tenant("t1", limit=limit)


def test_an_empty_tenant_answers_an_empty_page(dynamo_keys: DynamoApiKeyStore) -> None:
    mint_keys(dynamo_keys, 2)

    assert dynamo_keys.list_page_for_tenant("") == PageResult(items=[], next_cursor=None)
    assert InMemoryApiKeyStore().list_page_for_tenant("") == PageResult(items=[], next_cursor=None)


def test_a_store_without_its_own_paging_pages_its_full_listing() -> None:
    store = ListOnlyKeyStore()
    ids = mint_keys(store, 5)

    assert [key_id for page in walk_keys(store, "t1", limit=2) for key_id in page] == ids
    assert store.full_listings == 3


def test_a_store_without_a_tenant_listing_answers_an_empty_page() -> None:
    class Legacy(ApiKeyStore):
        """Only the abstract methods, as a store written before tenant listings existed."""

        def get(self, key_hash: str) -> ApiKeyRecord | None:
            """Nothing.

            Args:
                key_hash: Unused.

            Returns:
                None.
            """
            del key_hash
            return None

        def put(self, record: ApiKeyRecord) -> None:
            """Drop the record.

            Args:
                record: Unused.
            """
            del record

        def list_for_user(self, user_id: str) -> list[ApiKeyRecord]:
            """Nothing.

            Args:
                user_id: Unused.

            Returns:
                Empty.
            """
            del user_id
            return []

        def revoke(self, key_hash: str, *, revoked_at: str | None = None) -> ApiKeyRecord | None:
            """Nothing.

            Args:
                key_hash: Unused.
                revoked_at: Unused.

            Returns:
                None.
            """
            del key_hash, revoked_at
            return None

        def touch(self, key_hash: str, *, used_at: str | None = None) -> None:
            """Nothing.

            Args:
                key_hash: Unused.
                used_at: Unused.
            """
            del key_hash, used_at

        def delete_all_for_user(self, user_id: str) -> int:
            """Nothing.

            Args:
                user_id: Unused.

            Returns:
                Zero.
            """
            del user_id
            return 0

    assert Legacy().list_page_for_tenant("t1") == PageResult(items=[], next_cursor=None)


@pytest.mark.parametrize("store_kind", ["memory", "dynamo", "list-only"])
def test_share_token_pages_walk_every_token_once_in_order(store_kind: str, request: pytest.FixtureRequest) -> None:
    stores: dict[str, Any] = {"memory": InMemoryShareTokenStore, "list-only": ListOnlyTokenStore}
    store: ShareTokenStore = stores[store_kind]() if store_kind in stores else request.getfixturevalue("dynamo_tokens")
    hashes = mint_tokens(store, 5)
    mint_tokens(store, 2, tenant_id="t2")

    first = store.list_page_for_tenant("t1", limit=2)

    assert [record.token_hash for record in first.items] == hashes[:2]
    assert first.has_more
    assert [token for page in walk_tokens(store, "t1", limit=2) for token in page] == hashes
    assert store.list_page_for_tenant("t1", limit=6).next_cursor is None


@pytest.mark.parametrize("store_kind", ["memory", "dynamo"])
def test_a_share_token_cursor_only_resumes_its_own_tenant(store_kind: str, request: pytest.FixtureRequest) -> None:
    store: ShareTokenStore = (
        InMemoryShareTokenStore() if store_kind == "memory" else request.getfixturevalue("dynamo_tokens")
    )
    mint_tokens(store, 3)
    mint_tokens(store, 3, tenant_id="t2")
    cursor = store.list_page_for_tenant("t1", limit=1).next_cursor
    assert cursor is not None

    with pytest.raises(InvalidStartKey):
        store.list_page_for_tenant("t2", cursor=cursor, limit=1)
    with pytest.raises(InvalidStartKey):
        store.list_page_for_tenant("t1", cursor="not-a-cursor", limit=1)
    with pytest.raises(ValueError, match="limit must be between"):
        store.list_page_for_tenant("t1", limit=0)
    assert store.list_page_for_tenant("") == PageResult(items=[], next_cursor=None)


def header_principal(request: Request) -> ApiKeyPrincipal:
    """Resolve a principal from test headers.

    Args:
        request: The request.

    Returns:
        The principal the headers describe.
    """
    return ApiKeyPrincipal(
        tenant_id=request.headers.get("x-tenant", ""),
        user_id=request.headers.get("x-user", ""),
        permissions=frozenset(request.headers.get("x-perms", "").split()),
        scopes=frozenset(request.headers.get("x-scopes", "").split()),
    )


def any_owner(principal: ApiKeyPrincipal, owner_id: str, /) -> bool:
    """Accept every owner.

    Args:
        principal: Unused.
        owner_id: Unused.

    Returns:
        True.
    """
    del principal, owner_id
    return True


def client_for(store: ApiKeyStore, *, owner: bool = False) -> TestClient:
    """Mount the router over `store`, bound to `project_id` when `owner` is set.

    Args:
        store: The key store.
        owner: Bind keys to the `project_id` path parameter.

    Returns:
        A client for the app.
    """
    app = FastAPI()
    app.include_router(
        router(
            store=store,
            principal=header_principal,
            scopes=frozenset({"ingest:write"}),
            owner_param="project_id" if owner else None,
            owner_check=any_owner if owner else None,
        ),
        prefix="/projects/{project_id}" if owner else "",
    )
    return TestClient(app)


@pytest.mark.parametrize("store_kind", ["memory", "dynamo"])
def test_the_list_route_answers_one_page_and_a_cursor(store_kind: str, request: pytest.FixtureRequest) -> None:
    store: ApiKeyStore = InMemoryApiKeyStore() if store_kind == "memory" else request.getfixturevalue("dynamo_keys")
    ids = mint_keys(store, 5)
    client = client_for(store)

    first = client.get("/api-keys", params={"limit": 2}, headers=ADMIN)
    assert first.status_code == 200
    body = first.json()
    assert [item["key_id"] for item in body["items"]] == ids[:2]
    assert isinstance(body["next_cursor"], str)

    seen: list[str] = []
    cursor: str | None = None
    while True:
        params: dict[str, Any] = {"limit": 2} if cursor is None else {"limit": 2, "cursor": cursor}
        page = client.get("/api-keys", params=params, headers=ADMIN).json()
        seen.extend(item["key_id"] for item in page["items"])
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == ids
    assert client.get("/api-keys", headers=ADMIN).json()["next_cursor"] is None


def test_the_list_route_pages_one_owner(dynamo_keys: DynamoApiKeyStore) -> None:
    wanted = mint_keys(dynamo_keys, 3, owner_id="p1")
    mint_keys(dynamo_keys, 3, owner_id="p2")
    client = client_for(dynamo_keys, owner=True)

    first = client.get("/projects/p1/api-keys", params={"limit": 2}, headers=ADMIN).json()
    rest = client.get("/projects/p1/api-keys", params={"limit": 2, "cursor": first["next_cursor"]}, headers=ADMIN)

    assert [item["key_id"] for item in first["items"] + rest.json()["items"]] == wanted
    assert rest.json()["next_cursor"] is None
    foreign = client.get("/projects/p2/api-keys", params={"cursor": first["next_cursor"]}, headers=ADMIN)
    assert foreign.status_code == 422
    assert foreign.json()["detail"]["error_code"] == "VALIDATION_ERROR"


def test_the_list_route_refuses_a_bad_cursor_or_limit() -> None:
    store = InMemoryApiKeyStore()
    mint_keys(store, 2)
    client = client_for(store)
    mint_keys(store, 2, tenant_id="t2")
    other_cursor = client.get("/api-keys", params={"limit": 1}, headers={**ADMIN, "x-tenant": "t2"}).json()[
        "next_cursor"
    ]

    assert client.get("/api-keys", params={"cursor": "garbage"}, headers=ADMIN).status_code == 422
    assert client.get("/api-keys", params={"cursor": other_cursor}, headers=ADMIN).status_code == 422
    assert client.get("/api-keys", params={"limit": 0}, headers=ADMIN).status_code == 422
    assert client.get("/api-keys", params={"limit": MAX_TENANT_PAGE_SIZE + 1}, headers=ADMIN).status_code == 422
    assert client.get("/api-keys", params={"cursor": ""}, headers=ADMIN).status_code == 200
