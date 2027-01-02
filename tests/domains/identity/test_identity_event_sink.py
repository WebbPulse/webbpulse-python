"""The `events` hook of the Dynamo identity stores: called after the write, never failing it."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

import pytest
from botocore.exceptions import ClientError

from webbpulse.dynamodb import Repository
from webbpulse.identity import (
    DEVICE_GRANT_TABLES,
    DEVICE_GRANTS_TABLE,
    LOGIN_ATTEMPTS_TABLE,
    OAUTH_CONSENTS_TABLE,
    OAUTH_SERVER_TABLES,
    REFRESH_TOKENS_TABLE,
    ConsentRecord,
    DeviceGrantRecord,
    DynamoConsentStore,
    DynamoDeviceGrantStore,
    DynamoLoginAttemptStore,
    DynamoRefreshTokenStore,
    IdentityEventSink,
    IdentitySettings,
    IgnoreIdentityEvents,
    LoginAttempt,
    RefreshTokenRecord,
    SessionService,
    email_key,
    ip_key,
    lockout_state,
)
from webbpulse.identity import storage as identity_storage

if TYPE_CHECKING:
    from collections.abc import Callable

    from webbpulse.dynamodb import TableSpec

USER = "user-1"
FAR_FUTURE = 4_102_444_800
LONG_AGO = 1_000_000_000


class RecordingSink:
    """A sink that keeps every event it hears, after checking the write it follows landed."""

    def __init__(self, check: Callable[[str, Any], None] | None = None) -> None:
        """Start with no events, and an optional check run on each one as it arrives."""
        self.events: list[tuple[str, Any]] = []
        self._check = check

    def _hear(self, name: str, subject: Any) -> None:
        """Run the check on an event, then keep it."""
        if self._check is not None:
            self._check(name, subject)
        self.events.append((name, subject))

    def on_refresh_token_issued(self, record: RefreshTokenRecord) -> None:
        """Keep an issued refresh token."""
        self._hear("refresh_token_issued", record)

    def on_refresh_token_revoked(self, record: RefreshTokenRecord) -> None:
        """Keep a revoked refresh family."""
        self._hear("refresh_token_revoked", record)

    def on_login_attempt_failed(self, attempt: LoginAttempt) -> None:
        """Keep a failed attempt."""
        self._hear("login_attempt_failed", attempt)

    def on_consent_granted(self, record: ConsentRecord, *, first_grant: bool) -> None:
        """Keep a consent grant with whether it was the first."""
        self._hear("consent_granted", (record, first_grant))

    def on_consent_revoked(self, record: ConsentRecord) -> None:
        """Keep a revoked consent."""
        self._hear("consent_revoked", record)

    def on_device_grant_opened(self, record: DeviceGrantRecord) -> None:
        """Keep an opened device grant."""
        self._hear("device_grant_opened", record)


class BrokenSink:
    """A sink whose every method raises."""

    def on_refresh_token_issued(self, record: RefreshTokenRecord) -> None:
        """Fail."""
        raise RuntimeError(record.token_hash)

    def on_refresh_token_revoked(self, record: RefreshTokenRecord) -> None:
        """Fail."""
        raise RuntimeError(record.family_id)

    def on_login_attempt_failed(self, attempt: LoginAttempt) -> None:
        """Fail."""
        raise RuntimeError(attempt.identity_key)

    def on_consent_granted(self, record: ConsentRecord, *, first_grant: bool) -> None:
        """Fail."""
        msg = f"{record.consent_id}:{first_grant}"
        raise RuntimeError(msg)

    def on_consent_revoked(self, record: ConsentRecord) -> None:
        """Fail."""
        raise RuntimeError(record.consent_id)

    def on_device_grant_opened(self, record: DeviceGrantRecord) -> None:
        """Fail."""
        raise RuntimeError(record.grant_id)


def _spec(specs: tuple[TableSpec, ...], logical_name: str) -> TableSpec:
    """The spec named `logical_name` out of a module's table set."""
    return next(spec for spec in specs if spec.logical_name == logical_name)


def _create(resource: Any, spec: TableSpec) -> None:
    """Create one table from its spec under no prefix and wait for it."""
    resource.meta.client.create_table(**spec.create_table_request())
    resource.Table(spec.table_name()).wait_until_exists()


def _repo(logical_name: str) -> Repository:
    """A repository for one table under no prefix."""
    return Repository(logical_name, prefix="", region_name="us-west-2")


def _token(token_hash: str, family_id: str, *, generation: int = 1, expires_at: int = FAR_FUTURE) -> RefreshTokenRecord:
    """A refresh token generation for `USER`."""
    return RefreshTokenRecord(
        token_hash=token_hash,
        family_id=family_id,
        user_id=USER,
        generation=generation,
        created_at="2026-12-10T00:00:00Z",
        expires_at=expires_at,
        device="laptop",
    )


def _consent(consent_id: str = "consent-1", *, scopes: tuple[str, ...] = ("read",)) -> ConsentRecord:
    """A consent from `USER` to one client in one tenant."""
    return ConsentRecord(
        consent_id=consent_id,
        user_id=USER,
        client_id="client-1",
        tenant_id="tenant-1",
        resource="https://api.example.test",
        scopes=scopes,
        granted_at="2026-12-10T00:00:00Z",
    )


def _grant(grant_id: str = "grant-1") -> DeviceGrantRecord:
    """A live device grant for `USER`."""
    return DeviceGrantRecord(
        grant_id=grant_id,
        user_id=USER,
        client_id="wp-tf",
        scopes=("workspaces:read",),
        created_at="2026-12-10T00:00:00Z",
        expires_at=FAR_FUTURE,
        refresh_hash="hash-1",
    )


@pytest.fixture
def refresh_tables(dynamodb_resource: Any) -> None:
    """The `refresh-tokens` table with its family and user indexes."""
    _create(dynamodb_resource, _spec(identity_storage.TABLES, REFRESH_TOKENS_TABLE))


@pytest.fixture
def attempt_table(dynamodb_resource: Any) -> None:
    """The `login-attempts` table."""
    _create(dynamodb_resource, _spec(identity_storage.TABLES, LOGIN_ATTEMPTS_TABLE))


@pytest.fixture
def consent_table(dynamodb_resource: Any) -> None:
    """The `oauth-consents` table with its user index."""
    _create(dynamodb_resource, _spec(OAUTH_SERVER_TABLES, OAUTH_CONSENTS_TABLE))


@pytest.fixture
def grant_table(dynamodb_resource: Any) -> None:
    """The `device-grants` table with its user index."""
    _create(dynamodb_resource, _spec(DEVICE_GRANT_TABLES, DEVICE_GRANTS_TABLE))


def test_the_sink_protocol_is_met_by_the_ignoring_base() -> None:
    """`IgnoreIdentityEvents` satisfies the protocol and answers every event with nothing."""
    sink: IdentityEventSink = IgnoreIdentityEvents()
    token = _token("t", "f")
    sink.on_refresh_token_issued(token)
    sink.on_refresh_token_revoked(token)
    sink.on_login_attempt_failed(LoginAttempt(identity_key="k", attempted_at="", outcome="failure"))
    sink.on_consent_granted(_consent(), first_grant=True)
    sink.on_consent_revoked(_consent())
    sink.on_device_grant_opened(_grant())


@pytest.mark.usefixtures("refresh_tables")
def test_a_refresh_token_is_reported_after_its_row_is_written() -> None:
    """The sink hears of a generation only once the row can be read back."""
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE))

    def landed(name: str, subject: Any) -> None:
        """Assert the generation is already stored."""
        assert store.get(subject.token_hash) is not None

    sink = RecordingSink(landed)
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    record = _token("t1", "fam-1")
    store.put(record)
    store.put(_token("t2", "fam-1", generation=2))

    assert [name for name, _ in sink.events] == ["refresh_token_issued", "refresh_token_issued"]
    assert sink.events[0][1] == record


@pytest.mark.usefixtures("dynamodb_resource")
def test_a_failed_refresh_write_reports_nothing() -> None:
    """A write that raises never reaches the sink."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)

    with pytest.raises(ClientError):
        store.put(_token("t1", "fam-1"))

    assert sink.events == []


@pytest.mark.usefixtures("refresh_tables")
def test_a_broken_sink_never_fails_a_refresh_write_or_revoke(caplog: pytest.LogCaptureFixture) -> None:
    """A sink that raises is logged, and the write and the revocation both stand."""
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=BrokenSink())

    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.event_sink"):
        store.put(_token("t1", "fam-1"))
        assert store.revoke_family("fam-1") == 1

    stored = store.get("t1")
    assert stored is not None
    assert stored.revoked
    failed = [record for record in caplog.records if record.getMessage() == "identity_event_sink_failed"]
    assert [getattr(record, "identity_event", "") for record in failed] == [
        "refresh_token_issued",
        "refresh_token_revoked",
    ]


@pytest.mark.usefixtures("refresh_tables")
def test_revoking_a_live_family_reports_its_newest_generation_once() -> None:
    """The sink hears of the family as it was before, and not again when it is already revoked."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("t1", "fam-1"))
    store.put(_token("t2", "fam-1", generation=2))
    sink.events.clear()

    assert store.revoke_family("fam-1") == 2
    assert store.revoke_family("fam-1") == 0

    assert [(name, subject.token_hash, subject.revoked) for name, subject in sink.events] == [
        ("refresh_token_revoked", "t2", False)
    ]


@pytest.mark.usefixtures("refresh_tables")
def test_revoking_an_expired_or_missing_family_reports_nothing() -> None:
    """A family that had already ended, or never existed, is not a session this call ended."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("old", "fam-old", expires_at=LONG_AGO))
    sink.events.clear()

    assert store.revoke_family("fam-old") == 1
    assert store.revoke_family("fam-none") == 0

    assert sink.events == []


@pytest.mark.usefixtures("refresh_tables")
def test_an_unreadable_family_still_revokes_and_logs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A failed read before the revocation loses the event, never the revocation."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("t1", "fam-1"))
    sink.events.clear()

    def unreadable(token_hash: str) -> RefreshTokenRecord | None:
        """Fail every read."""
        raise RuntimeError(token_hash)

    monkeypatch.setattr(store, "get", unreadable)
    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.storage"):
        assert store.revoke_family("fam-1") == 1

    assert sink.events == []
    assert any(record.getMessage() == "identity_event_read_failed" for record in caplog.records)


@pytest.mark.usefixtures("refresh_tables")
def test_revoking_every_family_reports_each_live_one_but_the_spared() -> None:
    """Sign out everywhere reports each live family, skipping the kept, revoked and expired ones."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("a", "fam-a"))
    store.put(_token("b", "fam-b"))
    store.put(_token("keep", "fam-keep"))
    store.put(_token("gone", "fam-gone", expires_at=LONG_AGO))
    store.put(_token("done", "fam-done"))
    store.revoke_family("fam-done")
    sink.events.clear()

    assert store.revoke_all_for_user(USER, except_family_id="fam-keep") == 3

    assert sorted(subject.family_id for _, subject in sink.events) == ["fam-a", "fam-b"]
    assert {name for name, _ in sink.events} == {"refresh_token_revoked"}


@pytest.mark.usefixtures("refresh_tables")
def test_signing_out_everywhere_reports_a_named_family_once() -> None:
    """A session both named and found by the store is reported once, like every other live one."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("a", "fam-a"))
    store.put(_token("b", "fam-b"))
    sink.events.clear()
    settings = IdentitySettings(
        issuer="https://api.example.com", audience="https://api.example.com", signing_key_arns=["key-a"]
    )

    result = SessionService(settings, store).sign_out_everywhere(USER, family_ids=["fam-a", "fam-a", ""])

    assert (result.revoked, result.complete) == (2, True)
    assert sorted((subject.user_id, subject.family_id) for _, subject in sink.events) == [
        (USER, "fam-a"),
        (USER, "fam-b"),
    ]


@pytest.mark.usefixtures("refresh_tables")
def test_revoking_every_family_when_none_is_live_reports_nothing() -> None:
    """No revocation, no event."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("a", "fam-a"))
    store.revoke_family("fam-a")
    sink.events.clear()

    assert store.revoke_all_for_user(USER) == 0
    assert sink.events == []


@pytest.mark.usefixtures("refresh_tables")
def test_an_unreadable_user_still_revokes_every_family_and_logs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A failed read of the live families loses the events, never the revocation."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("a", "fam-a"))
    sink.events.clear()

    def unreadable(user_id: str) -> list[RefreshTokenRecord]:
        """Fail every read."""
        raise RuntimeError(user_id)

    monkeypatch.setattr(store, "latest_by_family_for_user", unreadable)
    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.storage"):
        assert store.revoke_all_for_user(USER) == 1

    assert sink.events == []
    assert any(record.getMessage() == "identity_event_read_failed" for record in caplog.records)


@pytest.mark.usefixtures("refresh_tables")
def test_revoking_a_device_reports_through_the_family() -> None:
    """Signing out one device reports the family it ended."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), events=sink)
    store.put(_token("a", "fam-a"))
    sink.events.clear()

    assert store.revoke_all_for_device(USER, "laptop") == 1
    assert [(name, subject.family_id) for name, subject in sink.events] == [("refresh_token_revoked", "fam-a")]


@pytest.mark.usefixtures("refresh_tables")
def test_a_store_with_no_user_index_still_refuses_to_revoke_everything() -> None:
    """With a sink, a store built with no user index raises exactly as it did without one."""
    sink = RecordingSink()
    store = DynamoRefreshTokenStore(_repo(REFRESH_TOKENS_TABLE), user_index="", events=sink)

    with pytest.raises(NotImplementedError):
        store.revoke_all_for_user(USER)
    assert sink.events == []


@pytest.mark.usefixtures("attempt_table")
def test_only_a_failed_attempt_is_reported_after_its_row_is_written() -> None:
    """A failure is reported once written; a success is not reported."""
    store = DynamoLoginAttemptStore(_repo(LOGIN_ATTEMPTS_TABLE))

    def landed(name: str, subject: Any) -> None:
        """Assert the attempt is already stored."""
        assert store.recent(subject.identity_key)

    sink = RecordingSink(landed)
    store = DynamoLoginAttemptStore(_repo(LOGIN_ATTEMPTS_TABLE), events=sink)
    failure = LoginAttempt(
        identity_key=email_key("a@example.test"),
        attempted_at="2026-12-10T00:00:01Z",
        outcome="failure",
        user_id=USER,
    )
    store.record(failure)
    store.record(
        LoginAttempt(identity_key=ip_key("203.0.113.9"), attempted_at="2026-12-10T00:00:02Z", outcome="success")
    )

    assert sink.events == [("login_attempt_failed", failure)]


@pytest.mark.usefixtures("dynamodb_resource")
def test_a_failed_attempt_write_reports_nothing() -> None:
    """An attempt that could not be written never reaches the sink."""
    sink = RecordingSink()
    store = DynamoLoginAttemptStore(_repo(LOGIN_ATTEMPTS_TABLE), events=sink)

    with pytest.raises(ClientError):
        store.record(LoginAttempt(identity_key="k", attempted_at="2026-12-10T00:00:01Z", outcome="failure"))
    assert sink.events == []


@pytest.mark.usefixtures("dynamodb_resource")
def test_unreadable_attempts_lock_the_account_and_emit_a_metric(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A missing table reads as a short lock, never as a history with no failures."""
    monkeypatch.setenv("TESTING", "")
    monkeypatch.setenv("ENVIRONMENT", "production")
    store = DynamoLoginAttemptStore(_repo(LOGIN_ATTEMPTS_TABLE))

    state = lockout_state(store.recent(email_key("a@example.test")))

    assert state.locked is True
    assert 0 < state.retry_after_seconds() <= 5
    document = json.loads(capsys.readouterr().out.strip())
    assert document["LockoutFailedClosed"] == 1.0
    assert document["_aws"]["CloudWatchMetrics"][0]["Namespace"] == "WebbPulse/Identity"
    assert "a@example.test" not in json.dumps(document)


@pytest.mark.usefixtures("attempt_table")
def test_a_broken_sink_never_fails_an_attempt_write(caplog: pytest.LogCaptureFixture) -> None:
    """The attempt row stands when the sink raises."""
    store = DynamoLoginAttemptStore(_repo(LOGIN_ATTEMPTS_TABLE), events=BrokenSink())

    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.event_sink"):
        store.record(LoginAttempt(identity_key="k", attempted_at="2026-12-10T00:00:01Z", outcome="failure"))

    assert len(store.recent("k")) == 1
    assert any(record.getMessage() == "identity_event_sink_failed" for record in caplog.records)


@pytest.mark.usefixtures("consent_table")
def test_a_consent_is_reported_after_it_is_written_and_says_whether_it_is_new() -> None:
    """The first write is a first grant; a widened replacement is not."""
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE))

    def landed(name: str, subject: Any) -> None:
        """Assert the grant is already stored."""
        assert store.get(subject[0].consent_id) is not None

    sink = RecordingSink(landed)
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE), events=sink)
    first = _consent()
    widened = _consent(scopes=("read", "write"))
    store.put(first)
    store.put(widened)

    assert sink.events == [("consent_granted", (first, True)), ("consent_granted", (widened, False))]


@pytest.mark.usefixtures("consent_table")
def test_an_unreadable_consent_counts_as_a_first_grant(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A failed read before the write never hides a first grant, and is logged."""
    sink = RecordingSink()
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE), events=sink)

    def unreadable(consent_id: str) -> ConsentRecord | None:
        """Fail every read."""
        raise RuntimeError(consent_id)

    monkeypatch.setattr(store, "get", unreadable)
    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.oauth_server_storage"):
        store.put(_consent())

    assert sink.events == [("consent_granted", (_consent(), True))]
    assert any(record.getMessage() == "identity_event_read_failed" for record in caplog.records)


@pytest.mark.usefixtures("consent_table")
def test_deleting_a_consent_reports_what_was_stored_and_nothing_when_absent() -> None:
    """A revocation reports the stored grant once; deleting it again reports nothing."""
    sink = RecordingSink()
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE), events=sink)
    store.put(_consent())
    sink.events.clear()

    store.delete("consent-1")
    store.delete("consent-1")

    assert store.get("consent-1") is None
    assert len(sink.events) == 1
    name, revoked = sink.events[0]
    assert name == "consent_revoked"
    assert (revoked.consent_id, revoked.tenant_id, revoked.scopes) == ("consent-1", "tenant-1", ("read",))


@pytest.mark.usefixtures("consent_table")
def test_deleting_for_a_client_reports_each_grant() -> None:
    """The base class's bulk deletes go through `delete`, so each grant is reported."""
    sink = RecordingSink()
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE), events=sink)
    store.put(_consent("c1"))
    store.put(_consent("c2"))
    sink.events.clear()

    assert len(store.delete_for_client(USER, "client-1")) == 2
    assert sorted(subject.consent_id for _, subject in sink.events) == ["c1", "c2"]


@pytest.mark.usefixtures("dynamodb_resource")
def test_a_failed_consent_write_reports_nothing() -> None:
    """A grant that could not be written never reaches the sink."""
    sink = RecordingSink()
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE), events=sink)

    with pytest.raises(ClientError):
        store.put(_consent())
    with pytest.raises(ClientError):
        store.delete("consent-1")
    assert sink.events == []


@pytest.mark.usefixtures("consent_table")
def test_a_broken_sink_never_fails_a_consent_write_or_delete(caplog: pytest.LogCaptureFixture) -> None:
    """The grant and its revocation both stand when the sink raises."""
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE), events=BrokenSink())

    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.event_sink"):
        store.put(_consent())
        assert store.get("consent-1") is not None
        store.delete("consent-1")

    assert store.get("consent-1") is None
    failed = [record for record in caplog.records if record.getMessage() == "identity_event_sink_failed"]
    assert len(failed) == 2


@pytest.mark.usefixtures("consent_table")
def test_a_consent_store_without_a_sink_deletes_as_before() -> None:
    """With no sink, a delete is the plain idempotent delete it always was."""
    store = DynamoConsentStore(_repo(OAUTH_CONSENTS_TABLE))
    store.put(_consent())

    store.delete("consent-1")
    store.delete("consent-1")

    assert store.get("consent-1") is None


@pytest.mark.usefixtures("grant_table")
def test_a_device_grant_is_reported_after_it_is_written() -> None:
    """The sink hears of a grant only once it can be read back."""
    store = DynamoDeviceGrantStore(_repo(DEVICE_GRANTS_TABLE))

    def landed(name: str, subject: Any) -> None:
        """Assert the grant is already stored."""
        assert store.get(subject.grant_id) is not None

    sink = RecordingSink(landed)
    store = DynamoDeviceGrantStore(_repo(DEVICE_GRANTS_TABLE), events=sink)
    grant = _grant()
    store.put(grant)

    assert sink.events == [("device_grant_opened", grant)]


@pytest.mark.usefixtures("dynamodb_resource")
def test_a_failed_device_grant_write_reports_nothing() -> None:
    """A grant that could not be written never reaches the sink."""
    sink = RecordingSink()
    store = DynamoDeviceGrantStore(_repo(DEVICE_GRANTS_TABLE), events=sink)

    with pytest.raises(ClientError):
        store.put(_grant())
    assert sink.events == []


@pytest.mark.usefixtures("grant_table")
def test_a_broken_sink_never_fails_a_device_grant_write(caplog: pytest.LogCaptureFixture) -> None:
    """The grant stands when the sink raises."""
    store = DynamoDeviceGrantStore(_repo(DEVICE_GRANTS_TABLE), events=BrokenSink())

    with caplog.at_level(logging.WARNING, logger="webbpulse.identity.event_sink"):
        store.put(_grant())

    assert store.get("grant-1") is not None
    assert any(record.getMessage() == "identity_event_sink_failed" for record in caplog.records)
