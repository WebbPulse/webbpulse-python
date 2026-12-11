"""`webbpulse.audit.IdentityAuditSink`: identity store events written through an `AuditRecorder`."""

from __future__ import annotations

import dataclasses
import logging
from typing import Any

import pytest

from webbpulse.audit import (
    AuditActor,
    AuditCatalogue,
    AuditRecorder,
    AuditTarget,
    IdentityAuditActions,
    IdentityAuditSink,
    InMemoryAuditLogStore,
)
from webbpulse.identity import (
    DEVICE_GRANT_TABLES,
    DEVICE_GRANTS_TABLE,
    ConsentRecord,
    DeviceGrantRecord,
    DynamoDeviceGrantStore,
    IdentityEventSink,
    LoginAttempt,
    RefreshTokenRecord,
    email_key,
    ip_key,
    mfa_key,
)

USER = "user-1"
TENANTS = {USER: ("ws-a", "ws-b")}

CATALOGUE = AuditCatalogue(
    {
        "session.created": "Signed in",
        "session.revoked": "Session ended",
        "auth.sign_in_failed": "Sign-in failed",
        "connected_app.authorized": "App authorized",
        "connected_app.revoked": "App revoked",
        "device_grant.opened": "Device signed in",
    }
)


def _tenants(user_id: str) -> tuple[str, ...]:
    """The workspaces a user's events land in."""
    return TENANTS.get(user_id, ())


def _sink(actions: IdentityAuditActions | None = None) -> tuple[IdentityAuditSink, InMemoryAuditLogStore]:
    """A sink over an in-memory audit log, with the store to read it back."""
    store = InMemoryAuditLogStore()
    return IdentityAuditSink(AuditRecorder(store, CATALOGUE), tenants=_tenants, actions=actions), store


def _token(*, generation: int = 1) -> RefreshTokenRecord:
    """A refresh generation for `USER`."""
    return RefreshTokenRecord(
        token_hash="secret-hash",
        family_id="fam-1",
        user_id=USER,
        generation=generation,
        created_at="2026-12-10T00:00:00Z",
        expires_at=4_102_444_800,
        device="laptop",
        ip_first_seen="203.0.113.1",
        amr=("pwd",),
        client="web",
        platform="macOS",
        browser="Safari",
    )


def _consent(*, tenant_id: str = "ws-a") -> ConsentRecord:
    """A consent from `USER` to one client."""
    return ConsentRecord(
        consent_id="consent-1",
        user_id=USER,
        client_id="client-1",
        tenant_id=tenant_id,
        resource="https://api.example.test",
        scopes=("read", "write"),
        granted_at="2026-12-10T00:00:00Z",
    )


def _grant() -> DeviceGrantRecord:
    """A device grant for `USER`."""
    return DeviceGrantRecord(
        grant_id="grant-1",
        user_id=USER,
        client_id="wp-tf",
        scopes=("workspaces:read",),
        created_at="2026-12-10T00:00:00Z",
        expires_at=4_102_444_800,
        refresh_hash="secret-refresh",
    )


def _summary(store: InMemoryAuditLogStore) -> list[tuple[str, str, AuditActor, AuditTarget, dict[str, Any]]]:
    """Every stored event as tenant, action, actor, target and payload."""
    return [(event.tenant_id, event.action, event.actor, event.target, dict(event.payload)) for event in store.events]


def test_the_sink_satisfies_the_store_protocol() -> None:
    """The adapter is what the stores' `events` keyword takes."""
    sink: IdentityEventSink = _sink()[0]
    assert isinstance(sink, IdentityAuditSink)


def test_a_sign_in_is_recorded_in_every_tenant_of_the_user() -> None:
    """A family's first generation is a sign-in, recorded once per tenant, without the token hash."""
    sink, store = _sink()

    sink.on_refresh_token_issued(_token())

    actor = AuditActor(id=USER, ip="203.0.113.1", amr=("pwd",))
    target = AuditTarget(type="session", id="fam-1", label="laptop")
    payload = {"device": "laptop", "client": "web", "platform": "macOS", "browser": "Safari"}
    assert _summary(store) == [
        ("ws-a", "session.created", actor, target, payload),
        ("ws-b", "session.created", actor, target, payload),
    ]
    assert "secret-hash" not in repr(store.events)


def test_a_rotation_is_not_a_sign_in() -> None:
    """A later generation records nothing."""
    sink, store = _sink()
    sink.on_refresh_token_issued(_token(generation=2))
    assert store.events == []


def test_a_revoked_session_is_recorded() -> None:
    """Each live family revoked is one `session.revoked` per tenant."""
    sink, store = _sink()

    sink.on_refresh_token_revoked(_token(generation=3))

    target = AuditTarget(type="session", id="fam-1", label="laptop")
    assert _summary(store) == [
        ("ws-a", "session.revoked", AuditActor(id=USER), target, {"device": "laptop"}),
        ("ws-b", "session.revoked", AuditActor(id=USER), target, {"device": "laptop"}),
    ]


@pytest.mark.parametrize(
    ("identity_key", "method"),
    [(email_key("a@example.test"), "password"), (mfa_key(USER), "second_factor")],
)
def test_a_failed_sign_in_is_recorded_with_its_method(identity_key: str, method: str) -> None:
    """A failed password or second factor against a known account is recorded."""
    sink, store = _sink()

    sink.on_login_attempt_failed(
        LoginAttempt(
            identity_key=identity_key,
            attempted_at="2026-12-10T00:00:00Z",
            outcome="failure",
            user_id=USER,
            ip="198.51.100.7",
            user_agent="curl/8",
        )
    )

    assert _summary(store)[0] == (
        "ws-a",
        "auth.sign_in_failed",
        AuditActor(id=USER, ip="198.51.100.7"),
        AuditTarget(type="user", id=USER),
        {"method": method, "user_agent": "curl/8"},
    )
    assert len(store.events) == 2


@pytest.mark.parametrize(
    "attempt",
    [
        LoginAttempt(identity_key=ip_key("198.51.100.7"), attempted_at="t", outcome="failure", user_id=USER),
        LoginAttempt(identity_key=email_key("nobody@example.test"), attempted_at="t", outcome="failure"),
    ],
)
def test_an_address_row_or_an_unknown_account_records_nothing(attempt: LoginAttempt) -> None:
    """The per-address row of a sign-in and a failure with no account are not audited."""
    sink, store = _sink()
    sink.on_login_attempt_failed(attempt)
    assert store.events == []


def test_a_first_consent_is_recorded_in_its_own_tenant_only() -> None:
    """A first grant is recorded once, in the consent's tenant, not every tenant of the user."""
    sink, store = _sink()

    sink.on_consent_granted(_consent(), first_grant=True)

    assert _summary(store) == [
        (
            "ws-a",
            "connected_app.authorized",
            AuditActor(id=USER),
            AuditTarget(type="oauth_client", id="client-1", label="client-1"),
            {"scopes": ["read", "write"], "resource": "https://api.example.test"},
        )
    ]


def test_a_reauthorization_or_a_tenantless_consent_records_nothing() -> None:
    """A replaced grant is not a new authorization, and a consent with no tenant has nowhere to go."""
    sink, store = _sink()
    sink.on_consent_granted(_consent(), first_grant=False)
    sink.on_consent_granted(_consent(tenant_id=""), first_grant=True)
    sink.on_consent_revoked(_consent(tenant_id=""))
    assert store.events == []


def test_a_revoked_consent_is_recorded() -> None:
    """A revocation is recorded in the consent's tenant."""
    sink, store = _sink()
    sink.on_consent_revoked(_consent())
    assert [(event.tenant_id, event.action) for event in store.events] == [("ws-a", "connected_app.revoked")]


def test_a_device_grant_is_recorded_without_its_refresh_hash() -> None:
    """An opened grant names the client and scopes and never the refresh hash."""
    sink, store = _sink()

    sink.on_device_grant_opened(_grant())

    assert _summary(store)[0] == (
        "ws-a",
        "device_grant.opened",
        AuditActor(id=USER),
        AuditTarget(type="device_grant", id="grant-1", label="wp-tf"),
        {"client_id": "wp-tf", "scopes": ["workspaces:read"]},
    )
    assert "secret-refresh" not in repr(store.events)


def test_an_empty_action_turns_an_event_off() -> None:
    """Every event can be switched off by giving it no action."""
    off = IdentityAuditActions(
        session_created="",
        session_revoked="",
        sign_in_failed="",
        consent_granted="",
        consent_revoked="",
        device_grant_opened="",
    )
    sink, store = _sink(off)

    sink.on_refresh_token_issued(_token())
    sink.on_refresh_token_revoked(_token())
    sink.on_login_attempt_failed(
        LoginAttempt(identity_key=mfa_key(USER), attempted_at="t", outcome="failure", user_id=USER)
    )
    sink.on_consent_granted(_consent(), first_grant=True)
    sink.on_consent_revoked(_consent())
    sink.on_device_grant_opened(_grant())

    assert store.events == []


def test_a_user_in_no_tenant_records_nothing() -> None:
    """User events land only in the tenants the lookup names."""
    sink, store = _sink()
    sink.on_device_grant_opened(dataclasses.replace(_grant(), user_id="stranger"))
    assert store.events == []


def test_an_uncatalogued_action_never_fails_the_store_write(
    dynamodb_resource: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """Wired into a store, a recorder refusal is logged by the store and the grant stands."""
    from webbpulse.dynamodb import Repository

    spec = next(spec for spec in DEVICE_GRANT_TABLES if spec.logical_name == DEVICE_GRANTS_TABLE)
    dynamodb_resource.meta.client.create_table(**spec.create_table_request())
    store = DynamoDeviceGrantStore(
        Repository(DEVICE_GRANTS_TABLE, prefix="", region_name="us-west-2"),
        events=_sink(IdentityAuditActions(device_grant_opened="not.in.catalogue"))[0],
    )

    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.event_sink"):
        store.put(_grant())

    assert store.get("grant-1") is not None
    assert any(record.getMessage() == "identity_event_sink_failed" for record in caplog.records)
