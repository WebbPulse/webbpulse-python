"""Tests for the API-key management router in `webbpulse.identity.api_key_routes`."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from webbpulse.identity.api_key_routes import (
    ApiKeyAction,
    ApiKeyEvent,
    ApiKeyPrincipal,
    principal_from_org_context,
    router,
)
from webbpulse.identity.api_keys import (
    API_KEY_PREFIX,
    InMemoryApiKeyStore,
    KeyFormat,
    hash_key,
    mint,
    resolve,
    verify,
)
from webbpulse.tenancy.core import Org, OrgContext, new_org_id

SCOPES = frozenset({"ingest:write", "ingest:read"})
ADMIN = {"x-tenant": "t1", "x-user": "alice", "x-perms": "org:manage", "x-scopes": "ingest:write ingest:read"}


class Clock:
    """A settable clock the router and the resolver share."""

    def __init__(self) -> None:
        """Start at a fixed instant."""
        self.now = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        """The current instant."""
        return self.now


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


def build(
    store: InMemoryApiKeyStore,
    *,
    owner: bool = False,
    clock: Clock | None = None,
    **kwargs: Any,
) -> TestClient:
    """Mount the router as a product would, under a tenant or a project prefix.

    Args:
        store: The key store.
        owner: Bind keys to the `project_id` path parameter.
        clock: The router's clock.
        kwargs: Further `router` arguments.

    Returns:
        A client for the app.
    """
    app = FastAPI()
    app.include_router(
        router(
            store=store,
            principal=header_principal,
            scopes=SCOPES,
            owner_param="project_id" if owner else None,
            clock=clock,
            **kwargs,
        ),
        prefix="/projects/{project_id}" if owner else "",
    )
    return TestClient(app)


@pytest.fixture
def store() -> InMemoryApiKeyStore:
    """An empty store."""
    return InMemoryApiKeyStore()


def create(client: TestClient, path: str = "/api-keys", headers: dict[str, str] | None = None, **body: Any) -> Any:
    """Create a key and return the response.

    Args:
        client: The client.
        path: The collection path.
        headers: The principal headers, defaulting to `ADMIN`.
        body: The request body, defaulting the scopes.

    Returns:
        The response.
    """
    body.setdefault("scopes", ["ingest:write"])
    return client.post(path, json=body, headers=headers or ADMIN)


def test_mounting_takes_under_ten_lines(store: InMemoryApiKeyStore) -> None:
    app = FastAPI()
    app.include_router(router(store=store, principal=header_principal, scopes=SCOPES))
    response = TestClient(app).post("/api-keys", json={"scopes": ["ingest:write"], "name": "ci"}, headers=ADMIN)
    assert response.status_code == 201


def test_create_shows_the_plaintext_once_and_stores_only_its_hash(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    created = create(client, name="ci").json()
    secret = created["secret"]
    assert secret.startswith(API_KEY_PREFIX)
    record = store.get(hash_key(secret))
    assert record is not None
    assert secret not in repr(record)
    listed = client.get("/api-keys", headers=ADMIN)
    assert listed.status_code == 200
    assert secret not in listed.text
    assert hash_key(secret) not in listed.text
    assert [item["key_id"] for item in listed.json()] == [created["key_id"]]
    assert listed.json()[0]["prefix"] == secret[:12]
    assert "secret" not in listed.json()[0]
    assert verify(secret, store) is not None


def test_an_unknown_scope_is_422(store: InMemoryApiKeyStore) -> None:
    response = create(build(store), scopes=["ingest:write", "admin:everything"])
    assert response.status_code == 422
    assert store.list_for_tenant("t1") == []


def test_a_scope_the_principal_does_not_hold_is_403(store: InMemoryApiKeyStore) -> None:
    headers = {**ADMIN, "x-scopes": "ingest:read"}
    assert create(build(store), headers=headers, scopes=["ingest:write"]).status_code == 403
    assert create(build(store, enforce_held_scopes=False), headers=headers).status_code == 201


def test_a_caller_without_the_manage_permission_is_refused_everything(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    key_id = create(client).json()["key_id"]
    member = {**ADMIN, "x-perms": "data:read data:write"}
    assert create(client, headers=member).status_code == 403
    assert client.get("/api-keys", headers=member).status_code == 403
    assert client.delete(f"/api-keys/{key_id}", headers=member).status_code == 403
    assert client.post(f"/api-keys/{key_id}/rotate", headers=member).status_code == 403


def test_an_injected_permission_check_sees_each_action(store: InMemoryApiKeyStore) -> None:
    seen: list[ApiKeyAction] = []

    async def read_only(principal: ApiKeyPrincipal, action: ApiKeyAction, /) -> bool:
        del principal
        seen.append(action)
        return action == "list"

    client = build(store, permission_check=read_only)
    assert client.get("/api-keys", headers=ADMIN).status_code == 200
    assert create(client).status_code == 403
    assert seen == ["list", "create"]


def test_another_tenant_cannot_list_or_revoke_or_rotate(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    created = create(client).json()
    intruder = {**ADMIN, "x-tenant": "t2"}
    assert client.get("/api-keys", headers=intruder).json() == []
    assert client.delete(f"/api-keys/{created['key_id']}", headers=intruder).status_code == 404
    assert client.post(f"/api-keys/{created['key_id']}/rotate", headers=intruder).status_code == 404
    assert verify(created["secret"], store) is not None


def test_another_owner_cannot_list_or_revoke_or_rotate(store: InMemoryApiKeyStore) -> None:
    client = build(store, owner=True)
    created = create(client, "/projects/p1/api-keys").json()
    assert created["owner_id"] == "p1"
    assert client.get("/projects/p2/api-keys", headers=ADMIN).json() == []
    assert client.delete(f"/projects/p2/api-keys/{created['key_id']}", headers=ADMIN).status_code == 404
    assert client.post(f"/projects/p2/api-keys/{created['key_id']}/rotate", headers=ADMIN).status_code == 404
    assert [item["key_id"] for item in client.get("/projects/p1/api-keys", headers=ADMIN).json()] == [created["key_id"]]
    resolved = resolve(created["secret"], store)
    assert resolved is not None
    assert (resolved.tenant_id, resolved.owner_id) == ("t1", "p1")


def test_an_owner_check_refusal_is_404(store: InMemoryApiKeyStore) -> None:
    def owns(principal: ApiKeyPrincipal, owner_id: str, /) -> bool:
        return principal.tenant_id == "t1" and owner_id == "p1"

    client = build(store, owner=True, owner_check=owns)
    assert create(client, "/projects/p1/api-keys").status_code == 201
    assert create(client, "/projects/other/api-keys").status_code == 404


def test_tenant_router_does_not_reach_owner_bound_keys(store: InMemoryApiKeyStore) -> None:
    owned = mint(user_id="alice", tenant_id="t1", scopes=["ingest:write"], owner_id="p1", store=store)
    client = build(store)
    assert client.get("/api-keys", headers=ADMIN).json() == []
    assert client.delete(f"/api-keys/{owned.record.key_id}", headers=ADMIN).status_code == 404


def test_revocation_is_effective_on_the_next_verify(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    created = create(client).json()
    assert resolve(created["secret"], store) is not None
    assert client.delete(f"/api-keys/{created['key_id']}", headers=ADMIN).status_code == 204
    assert verify(created["secret"], store) is None
    assert resolve(created["secret"], store) is None
    assert client.delete(f"/api-keys/{created['key_id']}", headers=ADMIN).status_code == 404
    assert client.delete("/api-keys/no-such-key", headers=ADMIN).status_code == 404
    assert client.get("/api-keys", headers=ADMIN).json()[0]["revoked_at"]


def test_hooks_fire_before_and_after_each_change(store: InMemoryApiKeyStore) -> None:
    before: list[ApiKeyEvent] = []
    after: list[ApiKeyEvent] = []

    async def record_before(event: ApiKeyEvent, /) -> None:
        before.append(event)

    async def record_after(event: ApiKeyEvent, /) -> None:
        after.append(event)

    client = build(store, before_change=record_before, on_change=record_after)
    created = create(client).json()
    rotated = client.post(f"/api-keys/{created['key_id']}/rotate", headers=ADMIN).json()
    client.delete(f"/api-keys/{rotated['key_id']}", headers=ADMIN)
    assert [event.change for event in before] == ["created", "rotated", "revoked"]
    assert [event.change for event in after] == ["created", "rotated", "revoked"]
    assert after[0].key_id == created["key_id"]
    assert after[0].principal.user_id == "alice"
    assert after[1].previous is not None
    assert after[1].previous.revoke_handle == created["key_id"]
    assert after[1].key_id == rotated["key_id"]
    assert after[2].record.is_revoked
    assert all(created["secret"] not in repr(event) for event in after)


def test_a_failing_before_hook_aborts_the_change(store: InMemoryApiKeyStore) -> None:
    async def busy(event: ApiKeyEvent, /) -> None:
        del event
        raise HTTPException(status_code=503, headers={"Retry-After": "1"})

    client = build(store, before_change=busy)
    response = create(client)
    assert response.status_code == 503
    assert response.headers["retry-after"] == "1"
    assert store.list_for_tenant("t1") == []


def test_a_failing_after_hook_still_returns_the_plaintext(store: InMemoryApiKeyStore) -> None:
    async def broken(event: ApiKeyEvent, /) -> None:
        del event
        raise RuntimeError("audit sink down")

    response = create(build(store, on_change=broken))
    assert response.status_code == 201
    assert verify(response.json()["secret"], store) is not None


def test_hex32_keys_mint_hash_and_verify(store: InMemoryApiKeyStore) -> None:
    client = build(store, allowed_formats=frozenset(KeyFormat))
    created = create(client, key_format="hex32").json()
    secret = created["secret"]
    assert len(secret) == 32
    assert all(char in "0123456789abcdef" for char in secret)
    assert created["key_format"] == "hex32"
    assert created["prefix"] == secret[:4]
    assert verify(secret, store) is not None
    resolved = resolve(secret, store)
    assert resolved is not None
    assert resolved.key_id == created["key_id"]
    assert resolve(secret.upper(), store) is None


def test_a_format_outside_the_allowed_set_is_422(store: InMemoryApiKeyStore) -> None:
    assert create(build(store), key_format="hex32").status_code == 422


def test_hex32_can_be_the_default_format(store: InMemoryApiKeyStore) -> None:
    created = create(build(store, default_format=KeyFormat.HEX32)).json()
    assert created["key_format"] == "hex32"
    assert len(created["secret"]) == 32


def test_rotation_without_grace_revokes_the_old_key_at_once(store: InMemoryApiKeyStore) -> None:
    client = build(store, owner=True, allowed_formats=frozenset(KeyFormat))
    created = create(client, "/projects/p1/api-keys", key_format="hex32", scopes=["ingest:write", "ingest:read"]).json()
    rotated = client.post(f"/projects/p1/api-keys/{created['key_id']}/rotate", headers=ADMIN)
    assert rotated.status_code == 201
    body = rotated.json()
    assert body["secret"] != created["secret"]
    assert (body["owner_id"], body["scopes"], body["key_format"]) == (
        "p1",
        ["ingest:read", "ingest:write"],
        "hex32",
    )
    assert resolve(created["secret"], store) is None
    assert resolve(body["secret"], store) is not None
    assert client.post(f"/projects/p1/api-keys/{created['key_id']}/rotate", headers=ADMIN).status_code == 404


def test_rotation_with_grace_keeps_the_old_key_until_the_grace_ends(store: InMemoryApiKeyStore) -> None:
    clock = Clock()
    client = build(store, clock=clock)
    created = create(client).json()
    rotated = client.post(f"/api-keys/{created['key_id']}/rotate", json={"grace_seconds": 60}, headers=ADMIN)
    assert rotated.status_code == 201
    assert resolve(created["secret"], store, now=clock.now + timedelta(seconds=59)) is not None
    assert resolve(created["secret"], store, now=clock.now + timedelta(seconds=60)) is None
    assert resolve(rotated.json()["secret"], store, now=clock.now + timedelta(days=1)) is not None


def test_rotation_grace_beyond_the_limit_is_422(store: InMemoryApiKeyStore) -> None:
    client = build(store, max_grace_seconds=30)
    key_id = create(client).json()["key_id"]
    assert client.post(f"/api-keys/{key_id}/rotate", json={"grace_seconds": 31}, headers=ADMIN).status_code == 422
    assert client.post(f"/api-keys/{key_id}/rotate", json={"grace_seconds": -1}, headers=ADMIN).status_code == 422


def test_expiry_is_enforced_and_a_past_expiry_is_422(store: InMemoryApiKeyStore) -> None:
    clock = Clock()
    client = build(store, clock=clock)
    assert create(client, expires_at=(clock.now - timedelta(seconds=1)).isoformat()).status_code == 422
    expiry = clock.now + timedelta(hours=1)
    created = create(client, expires_at=expiry.isoformat()).json()
    assert datetime.fromisoformat(created["expires_at"]) == expiry
    assert resolve(created["secret"], store, now=expiry - timedelta(seconds=1)) is not None
    assert resolve(created["secret"], store, now=expiry) is None
    assert verify(created["secret"], store, now=expiry) is None
    clock.now = expiry
    assert client.delete(f"/api-keys/{created['key_id']}", headers=ADMIN).status_code == 404


def test_resolve_refuses_malformed_and_unknown_keys(store: InMemoryApiKeyStore) -> None:
    assert resolve("", store) is None
    assert resolve("not-a-key", store) is None
    assert resolve(f"{API_KEY_PREFIX}unknown", store) is None
    assert resolve("0" * 32, store) is None


def test_principal_from_org_context_carries_the_role_permissions(store: InMemoryApiKeyStore) -> None:
    org = Org(org_id=new_org_id(), name="Acme", slug="acme", status="active", created_at=datetime.now(UTC))
    admin = principal_from_org_context(OrgContext(org=org, user_id="alice", role="admin"), scopes=SCOPES)
    member = principal_from_org_context(OrgContext(org=org, user_id="bob", role="member"), scopes=SCOPES)
    assert admin.tenant_id == str(org.org_id)
    assert "org:manage" in admin.permissions
    assert "org:manage" not in member.permissions
    with pytest.raises(TypeError):
        principal_from_org_context(object(), scopes=SCOPES)
