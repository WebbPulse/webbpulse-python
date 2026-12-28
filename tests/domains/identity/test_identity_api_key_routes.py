"""Tests for the API-key management router in `webbpulse.identity.api_key_routes`."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from webbpulse.identity.api_key_routes import (
    ApiKeyAction,
    ApiKeyEvent,
    ApiKeyPrincipal,
    ApiKeyView,
    principal_from_org_context,
    router,
)
from webbpulse.identity.api_keys import (
    API_KEY_PREFIX,
    ApiKeyRecord,
    InMemoryApiKeyStore,
    KeyFormat,
    hash_key,
    mint,
    resolve,
    verify,
)
from webbpulse.tenancy.core import Org, OrgContext, new_org_id

SCOPES = frozenset({"ingest:write", "ingest:read"})
HEX32_ONLY = frozenset({KeyFormat.HEX32})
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


def any_owner(principal: ApiKeyPrincipal, owner_id: str, /) -> bool:
    """An owner check accepting every owner, for tests that are not about owner membership.

    Args:
        principal: The resolved principal.
        owner_id: The owner the path names.

    Returns:
        Always True.
    """
    del principal, owner_id
    return True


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
    if owner:
        kwargs.setdefault("owner_check", any_owner)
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


def create(
    client: TestClient, path: str = "/api-keys", headers: dict[str, str] | None = None, **body: Any
) -> httpx2.Response:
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
    assert [item["key_id"] for item in listed.json()["items"]] == [created["key_id"]]
    assert listed.json()["items"][0]["prefix"] == secret[:12]
    assert "secret" not in listed.json()["items"][0]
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
    assert client.get("/api-keys", headers=intruder).json() == {"items": [], "next_cursor": None}
    assert client.delete(f"/api-keys/{created['key_id']}", headers=intruder).status_code == 404
    assert client.post(f"/api-keys/{created['key_id']}/rotate", headers=intruder).status_code == 404
    assert verify(created["secret"], store) is not None


def test_another_owner_cannot_list_or_revoke_or_rotate(store: InMemoryApiKeyStore) -> None:
    client = build(store, owner=True)
    created = create(client, "/projects/p1/api-keys").json()
    assert created["owner_id"] == "p1"
    assert client.get("/projects/p2/api-keys", headers=ADMIN).json()["items"] == []
    assert client.delete(f"/projects/p2/api-keys/{created['key_id']}", headers=ADMIN).status_code == 404
    assert client.post(f"/projects/p2/api-keys/{created['key_id']}/rotate", headers=ADMIN).status_code == 404
    assert [item["key_id"] for item in client.get("/projects/p1/api-keys", headers=ADMIN).json()["items"]] == [
        created["key_id"]
    ]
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
    assert client.get("/api-keys", headers=ADMIN).json()["items"] == []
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
    assert client.get("/api-keys", headers=ADMIN).json()["items"][0]["revoked_at"]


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
        msg = "audit sink down"
        raise RuntimeError(msg)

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
    assert verify(secret, store, formats=HEX32_ONLY) is not None
    resolved = resolve(secret, store, formats=HEX32_ONLY)
    assert resolved is not None
    assert resolved.key_id == created["key_id"]
    assert resolve(secret.upper(), store, formats=HEX32_ONLY) is None


def test_a_hex32_key_is_refused_unless_the_caller_accepts_that_format(store: InMemoryApiKeyStore) -> None:
    minted = mint(user_id="alice", tenant_id="t1", scopes=["ingest:write"], key_format=KeyFormat.HEX32, store=store)
    assert verify(minted.plaintext, store) is None
    assert resolve(minted.plaintext, store) is None
    assert resolve(minted.plaintext, store, formats=frozenset(KeyFormat)) is not None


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
    assert resolve(created["secret"], store, formats=HEX32_ONLY) is None
    assert resolve(body["secret"], store, formats=HEX32_ONLY) is not None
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


def test_principal_from_org_context_derives_permissions_and_scopes_from_the_role() -> None:
    org = Org(org_id=new_org_id(), name="Acme", slug="acme", status="active", created_at=datetime.now(UTC))
    by_role = {"admin": SCOPES, "member": frozenset({"ingest:read"})}
    admin = principal_from_org_context(OrgContext(org=org, user_id="alice", role="admin"), scopes_by_role=by_role)
    member = principal_from_org_context(OrgContext(org=org, user_id="bob", role="member"), scopes_by_role=by_role)
    viewer = principal_from_org_context(OrgContext(org=org, user_id="eve", role="viewer"), scopes_by_role=by_role)
    assert admin.tenant_id == str(org.org_id)
    assert "org:manage" in admin.permissions
    assert "org:manage" not in member.permissions
    assert admin.scopes == SCOPES
    assert member.scopes == frozenset({"ingest:read"})
    assert viewer.scopes == frozenset()


def test_owner_param_without_an_owner_check_is_refused(store: InMemoryApiKeyStore) -> None:
    with pytest.raises(ValueError, match="owner_check"):
        router(store=store, principal=header_principal, scopes=SCOPES, owner_param="project_id")


def test_the_permission_check_runs_before_the_owner_check(store: InMemoryApiKeyStore) -> None:
    owner_checks: list[str] = []

    def recording_owner_check(principal: ApiKeyPrincipal, owner_id: str, /) -> bool:
        del principal
        owner_checks.append(owner_id)
        return True

    client = build(store, owner=True, owner_check=recording_owner_check)
    member = {**ADMIN, "x-perms": "data:read"}
    assert client.get("/projects/p1/api-keys", headers=member).status_code == 403
    assert owner_checks == []


LIMITED = {**ADMIN, "x-user": "bob", "x-scopes": "ingest:read"}


def test_rotate_refuses_a_key_carrying_scopes_the_caller_does_not_hold(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    made = create(client, scopes=["ingest:write", "ingest:read"]).json()
    rotated = client.post(f"/api-keys/{made['key_id']}/rotate", json={}, headers=LIMITED)
    assert rotated.status_code == 403
    assert resolve(made["secret"], store) is not None
    assert len(store.list_for_tenant("t1")) == 1


def test_rotating_another_users_key_needs_the_rotate_others_permission(store: InMemoryApiKeyStore) -> None:
    seen: list[ApiKeyAction] = []

    def no_rotating_others(principal: ApiKeyPrincipal, action: ApiKeyAction, /) -> bool:
        del principal
        seen.append(action)
        return action != "rotate_others"

    client = build(store, permission_check=no_rotating_others)
    made = create(client, scopes=["ingest:read"]).json()
    peer = {**ADMIN, "x-user": "bob"}
    assert client.post(f"/api-keys/{made['key_id']}/rotate", json={}, headers=peer).status_code == 403
    assert "rotate_others" in seen
    assert resolve(made["secret"], store) is not None
    own = client.post(f"/api-keys/{made['key_id']}/rotate", json={}, headers=ADMIN)
    assert own.status_code == 201


def test_an_admin_rotating_another_users_key_keeps_its_subject(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    made = create(client, scopes=["ingest:read"]).json()
    peer = {**ADMIN, "x-user": "bob"}
    rotated = client.post(f"/api-keys/{made['key_id']}/rotate", json={}, headers=peer)
    assert rotated.status_code == 201
    record = store.get(hash_key(rotated.json()["secret"]))
    assert record is not None
    assert (record.user_id, record.created_by) == ("alice", "bob")


def test_every_answer_names_the_recorded_creator(store: InMemoryApiKeyStore) -> None:
    def service_principal(request: Request) -> ApiKeyPrincipal:
        """Act as the tenant's service, recording the person who asked."""
        return ApiKeyPrincipal(
            tenant_id="t1",
            user_id="service:t1",
            permissions=frozenset({"org:manage"}),
            scopes=SCOPES,
            created_by=request.headers["x-user"],
        )

    app = FastAPI()
    app.include_router(router(store=store, principal=service_principal, scopes=SCOPES))
    client = TestClient(app)
    made = create(client, headers={"x-user": "alice"}).json()
    rotated = client.post(f"/api-keys/{made['key_id']}/rotate", json={}, headers={"x-user": "bob"}).json()
    listed = client.get("/api-keys", headers={"x-user": "carol"}).json()["items"]

    assert (made["created_by"], rotated["created_by"]) == ("alice", "bob")
    assert {item["key_id"]: item["created_by"] for item in listed} == {
        made["key_id"]: "alice",
        rotated["key_id"]: "bob",
    }


def test_a_key_someone_makes_for_themselves_names_them(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    made = create(client).json()
    (listed,) = client.get("/api-keys", headers=ADMIN).json()["items"]

    (record,) = store.list_for_tenant("t1")
    assert record.created_by is None
    assert made["created_by"] == "alice"
    assert listed["created_by"] == "alice"


def test_a_view_saved_before_the_creator_was_shown_still_loads(store: InMemoryApiKeyStore) -> None:
    create(build(store))
    (record,) = store.list_for_tenant("t1")
    older = ApiKeyView.from_record(record).model_dump(exclude={"created_by"})

    assert ApiKeyView.model_validate(older).created_by is None


def test_a_key_already_rotated_in_its_grace_period_cannot_be_rotated_again(store: InMemoryApiKeyStore) -> None:
    client = build(store)
    made = create(client).json()
    first = client.post(f"/api-keys/{made['key_id']}/rotate", json={"grace_seconds": 3600}, headers=ADMIN)
    assert first.status_code == 201
    again = client.post(f"/api-keys/{made['key_id']}/rotate", json={"grace_seconds": 3600}, headers=ADMIN)
    assert again.status_code == 409
    old = store.get(hash_key(made["secret"]))
    assert old is not None
    assert old.rotated_to == first.json()["key_id"]
    assert old.superseded_at
    live = [record for record in store.list_for_tenant("t1") if record.is_usable()]
    assert len(live) == 2


def test_a_rotation_that_loses_a_race_is_409_and_leaves_no_live_replacement(store: InMemoryApiKeyStore) -> None:
    async def concurrent_rotation(event: ApiKeyEvent, /) -> None:
        if event.change == "rotated" and event.previous is not None:
            store.supersede(event.previous.key_hash, rotated_to="winner", expires_at=None)

    client = build(store, before_change=concurrent_rotation)
    made = create(client).json()
    raced = client.post(f"/api-keys/{made['key_id']}/rotate", json={"grace_seconds": 60}, headers=ADMIN)
    assert raced.status_code == 409
    live = [record for record in store.list_for_tenant("t1") if record.is_usable()]
    assert live == []


def test_concurrent_supersedes_of_one_key_let_exactly_one_win(store: InMemoryApiKeyStore) -> None:
    minted = mint(user_id="alice", tenant_id="t1", scopes=["ingest:read"], store=store)
    barrier = threading.Barrier(8)
    results: list[ApiKeyRecord | None] = []
    lock = threading.Lock()

    def attempt(index: int) -> None:
        barrier.wait()
        outcome = store.supersede(minted.record.key_hash, rotated_to=f"r{index}", expires_at=2_000_000_000)
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=attempt, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(1 for outcome in results if outcome is not None) == 1


def test_a_rotation_refused_by_validation_never_calls_before_change(store: InMemoryApiKeyStore) -> None:
    calls: list[ApiKeyEvent] = []

    async def record_before(event: ApiKeyEvent, /) -> None:
        calls.append(event)

    client = build(store, before_change=record_before)
    made = create(client).json()
    calls.clear()
    client.post(f"/api-keys/{made['key_id']}/rotate", json={"grace_seconds": 60}, headers=ADMIN)
    calls.clear()
    assert client.post(f"/api-keys/{made['key_id']}/rotate", json={}, headers=ADMIN).status_code == 409
    assert client.post("/api-keys/unknown/rotate", json={}, headers=ADMIN).status_code == 404
    assert calls == []


def test_revoke_and_rotate_act_on_the_freshly_read_row(store: InMemoryApiKeyStore) -> None:
    class StaleIndexStore(InMemoryApiKeyStore):
        """A store whose tenant index still shows a key as live after it was revoked."""

        def __init__(self) -> None:
            """Start empty, with no stale snapshot."""
            super().__init__()
            self.snapshot: list[ApiKeyRecord] | None = None

        def list_for_tenant(self, tenant_id: str) -> list[ApiKeyRecord]:
            """The stale snapshot when one is set, otherwise the live listing."""
            if self.snapshot is not None:
                return list(self.snapshot)
            return super().list_for_tenant(tenant_id)

    stale = StaleIndexStore()
    client = build(stale)
    made = create(client).json()
    stale.snapshot = stale.list_for_tenant("t1")
    stale.revoke(hash_key(made["secret"]))
    assert client.post(f"/api-keys/{made['key_id']}/rotate", json={}, headers=ADMIN).status_code == 404
    assert client.delete(f"/api-keys/{made['key_id']}", headers=ADMIN).status_code == 404
