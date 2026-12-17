"""Tests for the multi-tenant GitHub App install flow in `webbpulse.integrations.github_install`."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from httpx2 import Response

from webbpulse.dynamodb import Repository, create_tables
from webbpulse.http import register_error_handlers
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.integrations.github import AppInstallation, GitHubNotFound, GitHubUnavailable
from webbpulse.integrations.github_install import (
    INVALID_DELIVERY_ERROR_CODE,
    INVALID_SIGNATURE_ERROR_CODE,
    OUTCOME_PARAM,
    WEBHOOK_UNAVAILABLE_ERROR_CODE,
    GitHubEvent,
    GitHubInstallHooks,
    GitHubInstallUrls,
    InstallationRecord,
    InstallationStore,
    InstallStateError,
    InstallStateSigner,
    UserInstallationAccess,
    github_install_router,
    service_context,
)
from webbpulse.tenancy.core import Org, OrgId, OrgRole
from webbpulse.tenancy.store import (
    DIRECTORY_TABLE_NAME,
    DynamoOrgDirectory,
    DynamoWebhookEventStore,
    OrgScopedRepository,
    directory_table_spec,
    org_scoped_table_spec,
)

MEMBERS_TABLE = "org-members"
INSTALLS_TABLE = "org-data"
APP_ID = 4242
STATE_SECRET = "state-signing-secret-for-tests-only"
WEBHOOK_SECRET = "webhook-secret-for-tests-only"
URLS = GitHubInstallUrls(
    return_url="https://app.example.test/orgs/{org_id}/settings/github?tab=apps",
    fallback_url="https://app.example.test/orgs",
)


@dataclass
class Clock:
    """A settable clock, starting at the real current time."""

    now: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __call__(self) -> datetime:
        """The current time.

        Returns:
            The clock's time.
        """
        return self.now


@dataclass
class FakeGitHub:
    """An `InstallationReader` answering the installations registered on it, as one App."""

    installations: dict[int, AppInstallation] = field(default_factory=dict)
    unavailable: bool = False
    reads: list[str] = field(default_factory=list)

    def add(self, installation_id: int, *, created_at: datetime, login: str = "acme") -> None:
        """Register one installation of this App.

        Args:
            installation_id: The installation id.
            created_at: When GitHub says it was created.
            login: The account it is installed on.
        """
        self.installations[installation_id] = AppInstallation(
            id=installation_id,
            app_id=APP_ID,
            account_login=login,
            account_type="Organization",
            account_avatar_url="https://avatars.example.test/a",
            repository_selection="selected",
            html_url=f"https://github.com/organizations/{login}/settings/installations/{installation_id}",
            permissions={"contents": "read"},
            suspended_at=None,
            created_at=created_at,
        )

    def get_app_installation(self, installation_id: int | str) -> AppInstallation:
        """Answer a registered installation, or the errors GitHub would.

        Args:
            installation_id: The installation id.

        Returns:
            The installation.

        Raises:
            GitHubUnavailable: While `unavailable` is set.
            GitHubNotFound: For an id this App has no installation under.
        """
        self.reads.append(str(installation_id))
        if self.unavailable:
            msg = "down"
            raise GitHubUnavailable(msg, method="GET", path="/app/installations")
        found = self.installations.get(int(installation_id))
        if found is None:
            msg = "missing"
            raise GitHubNotFound(msg, method="GET", path="/app/installations", status_code=404)
        return found


@dataclass
class AnyUserAccess:
    """A `UserInstallationAccess` that vouches for every `code`, for tests about the rest of the flow."""

    def user_can_access(self, code: str, installation_id: int) -> bool:
        """Vouch for any installation.

        Args:
            code: The user authorization code.
            installation_id: The installation.

        Returns:
            Always `True`.
        """
        return bool(code) and installation_id > 0


@dataclass
class Recorder:
    """Product hooks that record every call they receive."""

    events: list[tuple[OrgId, GitHubEvent]] = field(default_factory=list)
    lifecycle: list[tuple[str, OrgId, InstallationRecord]] = field(default_factory=list)

    async def on_event(self, org_id: OrgId, event: GitHubEvent) -> None:
        """Record a routed delivery.

        Args:
            org_id: The owning org.
            event: The delivery.
        """
        self.events.append((org_id, event))

    def hook(self, name: str) -> Callable[[OrgId, InstallationRecord], Awaitable[None]]:
        """A lifecycle hook recording under `name`.

        Args:
            name: The hook's name.

        Returns:
            The hook.
        """

        async def record(org_id: OrgId, installation: InstallationRecord) -> None:
            """Record one lifecycle call.

            Args:
                org_id: The owning org.
                installation: The record as written.
            """
            self.lifecycle.append((name, org_id, installation))

        return record

    def hooks(self) -> GitHubInstallHooks:
        """The hooks to hand the router.

        Returns:
            Every hook wired to this recorder.
        """
        return GitHubInstallHooks(
            on_event=self.on_event,
            on_installed=self.hook("installed"),
            on_deleted=self.hook("deleted"),
            on_suspended=self.hook("suspended"),
            on_unsuspended=self.hook("unsuspended"),
        )


def header_claims(request: Request) -> AuthorizerClaims:
    """Claims read from the `x-sub` test header, standing in for a verified authorizer context.

    Args:
        request: The request.

    Returns:
        The claims.
    """
    claims: dict[str, Any] = {}
    if "x-sub" in request.headers:
        claims["sub"] = request.headers["x-sub"]
    return AuthorizerClaims(claims)


class App:
    """A product app with the install router over moto tables and a fake GitHub."""

    def __init__(
        self,
        user_access: UserInstallationAccess | None = None,
        claims_dependency: Callable[[Request], AuthorizerClaims] = header_claims,
    ) -> None:
        """Build the store, signer and router; the caller has created the tables.

        Args:
            user_access: The user access proof, `AnyUserAccess` by default.
            claims_dependency: The claims dependency, `header_claims` by default.
        """
        self.clock = Clock()
        self.started_by: str | None = None
        self.secret: str | None = WEBHOOK_SECRET
        self.directory = DynamoOrgDirectory(
            Repository(DIRECTORY_TABLE_NAME, prefix=""), Repository(MEMBERS_TABLE, prefix="")
        )
        table = OrgScopedRepository.from_spec(
            Repository(INSTALLS_TABLE, prefix=""), org_scoped_table_spec(INSTALLS_TABLE)
        )
        self.store = InstallationStore(table, self.directory, clock=self.clock)
        self.signer = InstallStateSigner(
            STATE_SECRET,
            DynamoWebhookEventStore(Repository(DIRECTORY_TABLE_NAME, prefix="")),
            clock=self.clock,
        )
        self.github = FakeGitHub()
        self.recorder = Recorder()
        app = FastAPI()
        register_error_handlers(app, error_codes=True)
        app.include_router(
            github_install_router(
                app_slug="webbpulse-test",
                signer=self.signer,
                store=self.store,
                github=self.github,
                user_access=user_access if user_access is not None else AnyUserAccess(),
                webhook_secret=lambda: self.secret,
                hooks=self.recorder.hooks(),
                urls=URLS,
                claims_dependency=claims_dependency,
                max_body_bytes=64 * 1024,
            )
        )
        self.client = TestClient(app, follow_redirects=False)

    def org(self, slug: str) -> Org:
        """An active org owned by `<slug>-owner` with a plain member `<slug>-member`.

        Args:
            slug: The org's slug.

        Returns:
            The org.
        """
        org = asyncio.run(self.directory.create_org(slug=slug, name=slug.title(), owner_user_id=f"{slug}-owner"))
        role: OrgRole = "member"
        asyncio.run(self.directory.set_role(org.org_id, f"{slug}-member", role))
        return asyncio.run(self.directory.set_status(org.org_id, "active"))

    def start(self, org: Org, user: str | None = None) -> str:
        """Start an install as `user` and answer the `state` on the install URL.

        Args:
            org: The org.
            user: The caller, the org's owner by default.

        Returns:
            The `state`.
        """
        self.started_by = user or f"{org.slug}-owner"
        response = self.client.post(
            f"/orgs/{org.org_id}/integrations/github/install",
            headers={"x-sub": self.started_by},
        )
        assert response.status_code == 200, response.text
        url = urlsplit(response.json()["url"])
        assert (url.scheme, url.netloc, url.path) == ("https", "github.com", "/apps/webbpulse-test/installations/new")
        [state] = parse_qs(url.query)["state"]
        assert isinstance(state, str)
        return state

    def setup(
        self,
        installation_id: int | str | None,
        state: str | None,
        action: str = "install",
        code: str | None = "user-code",
        *,
        user: str | None = None,
        signed_out: bool = False,
    ) -> Response:
        """Follow GitHub's redirect to the setup callback, signed in as the user who last started one.

        Args:
            installation_id: The installation id GitHub names.
            state: The `state`.
            action: The `setup_action`.
            code: The user authorization `code`, left out when `None`.
            user: The signed-in user, the last one to start an install by default.
            signed_out: Send no session at all.

        Returns:
            The callback's response.
        """
        session = user or self.started_by
        headers = {"x-sub": session} if session and not signed_out else {}
        params: dict[str, str] = {"setup_action": action}
        if code is not None:
            params["code"] = code
        if installation_id is not None:
            params["installation_id"] = str(installation_id)
        if state is not None:
            params["state"] = state
        return self.client.get("/integrations/github/setup", params=params, headers=headers)

    def install(self, org: Org, installation_id: int) -> None:
        """Run the whole install flow for a fresh installation.

        Args:
            org: The org.
            installation_id: The installation to create and bind.
        """
        state = self.start(org)
        self.github.add(installation_id, created_at=self.clock.now + timedelta(seconds=5))
        assert outcome(self.setup(installation_id, state)) == (org.org_id, "installed")

    def deliver(self, event: str, payload: dict[str, Any], *, secret: str = WEBHOOK_SECRET) -> Response:
        """Post one signed webhook delivery.

        Args:
            event: The event name.
            payload: The body.
            secret: The secret to sign with.

        Returns:
            The response.
        """
        body = json.dumps(payload).encode()
        signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return self.client.post(
            "/integrations/github/webhook",
            content=body,
            headers={
                "x-github-event": event,
                "x-github-delivery": "delivery-1",
                "x-hub-signature-256": signature,
                "content-type": "application/json",
            },
        )


def outcome(response: Response) -> tuple[str | None, str]:
    """The org page and outcome a setup callback redirected to.

    Args:
        response: The callback's response.

    Returns:
        The org id in the redirect, or `None` for the fallback page, and the outcome.
    """
    assert response.status_code == 303, response.text
    url = urlsplit(response.headers["location"])
    query = parse_qs(url.query)
    [value] = query[OUTCOME_PARAM]
    if url.path == "/orgs":
        return None, value
    assert query["tab"] == ["apps"]
    return url.path.split("/")[2], value


def push(installation_id: int) -> dict[str, Any]:
    """A `push` delivery body for one installation.

    Args:
        installation_id: The installation.

    Returns:
        The body.
    """
    return {"ref": "refs/heads/main", "installation": {"id": installation_id}}


@pytest.fixture
def app(dynamodb_resource: Any) -> App:
    """The app over moto tables.

    Args:
        dynamodb_resource: The moto DynamoDB resource.

    Returns:
        The app.
    """
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE), org_scoped_table_spec(INSTALLS_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )
    return App()


def test_install_binds_the_installation_to_the_states_org(app: App) -> None:
    """A fresh install is bound, resolvable globally, and announced to the product."""
    org = app.org("alpha")
    app.install(org, 101)
    assert asyncio.run(app.store.owner(101)) == org
    [record] = asyncio.run(app.store.list(service_context(org)))
    assert (record.installation_id, record.org_id, record.status) == (101, org.org_id, "active")
    assert record.installed_by == "alpha-owner"
    assert record.account_login == "acme"
    assert [(name, org_id) for name, org_id, _ in app.recorder.lifecycle] == [("installed", org.org_id)]


def test_only_a_manager_can_start_an_install(app: App) -> None:
    """A plain member is refused, and an unknown caller sees no org at all."""
    org = app.org("alpha")
    path = f"/orgs/{org.org_id}/integrations/github/install"
    assert app.client.post(path, headers={"x-sub": "alpha-member"}).status_code == 403
    assert app.client.post(path, headers={"x-sub": "stranger"}).status_code == 404


def test_a_state_redeems_once(app: App) -> None:
    """Replaying a redeemed `state` from browser history is refused."""
    org = app.org("alpha")
    state = app.start(org)
    app.github.add(101, created_at=app.clock.now)
    assert outcome(app.setup(101, state)) == (org.org_id, "installed")
    assert outcome(app.setup(101, state)) == (None, "invalid_state")


def test_forged_missing_and_expired_states_are_refused(app: App) -> None:
    """Every bad `state` lands on the fallback page, and nothing is bound."""
    org = app.org("alpha")
    app.github.add(101, created_at=app.clock.now)
    forger = InstallStateSigner("another-secret-of-thirty-two-bytes!", app.signer.nonces, clock=app.clock)
    other_audience = InstallStateSigner(STATE_SECRET, app.signer.nonces, audience="other.flow", clock=app.clock)
    assert outcome(app.setup(101, forger.mint(org.org_id, "alpha-owner"))) == (None, "invalid_state")
    assert outcome(app.setup(101, other_audience.mint(org.org_id, "alpha-owner"))) == (None, "invalid_state")
    assert outcome(app.setup(101, None)) == (None, "invalid_state")
    assert outcome(app.setup(101, "not-a-token")) == (None, "invalid_state")
    state = app.start(org)
    app.clock.now += timedelta(minutes=11)
    assert outcome(app.setup(101, state)) == (None, "invalid_state")
    assert asyncio.run(app.store.owner(101)) is None
    assert app.github.reads == []


def test_an_installation_of_another_app_is_refused(app: App) -> None:
    """An id this App has no installation under is `not_found`; a GitHub outage `unavailable`."""
    org = app.org("alpha")
    assert outcome(app.setup(999, app.start(org))) == (org.org_id, "not_found")
    assert outcome(app.setup("12abc", app.start(org))) == (org.org_id, "not_found")
    app.github.unavailable = True
    assert outcome(app.setup(999, app.start(org))) == (org.org_id, "unavailable")
    assert asyncio.run(app.store.owner(999)) is None


def test_an_installation_older_than_the_state_is_stale(app: App) -> None:
    """Naming someone else's existing, unbound installation in the redirect binds nothing."""
    org = app.org("alpha")
    app.github.add(101, created_at=app.clock.now - timedelta(days=30))
    assert outcome(app.setup(101, app.start(org))) == (org.org_id, "stale")
    assert asyncio.run(app.store.owner(101)) is None


def test_an_installation_another_org_holds_is_taken(app: App) -> None:
    """Org B cannot claim org A's installation, even with a valid `state` of its own."""
    alpha, beta = app.org("alpha"), app.org("beta")
    app.install(alpha, 101)
    assert outcome(app.setup(101, app.start(beta))) == (beta.org_id, "taken")
    assert asyncio.run(app.store.owner(101)) == alpha
    assert asyncio.run(app.store.get(service_context(beta), 101)) is None


def test_rebinding_an_owned_installation_updates_it(app: App) -> None:
    """GitHub's `update` redirect refreshes the record and keeps who first installed it."""
    org = app.org("alpha")
    app.install(org, 101)
    first = asyncio.run(app.store.get(service_context(org), 101))
    app.clock.now += timedelta(days=3)
    assert outcome(app.setup(101, app.start(org), action="update")) == (org.org_id, "updated")
    second = asyncio.run(app.store.get(service_context(org), 101))
    assert first is not None
    assert second is not None
    assert second.installed_at == first.installed_at


def test_an_admin_who_lost_the_permission_cannot_finish(app: App) -> None:
    """Membership is checked again when the `state` comes back, not only when it was minted."""
    org = app.org("alpha")
    asyncio.run(app.directory.set_role(org.org_id, "alpha-admin", "admin"))
    state = app.start(org, "alpha-admin")
    asyncio.run(app.directory.set_role(org.org_id, "alpha-admin", "viewer"))
    app.github.add(101, created_at=app.clock.now)
    assert outcome(app.setup(101, state)) == (org.org_id, "forbidden")
    assert asyncio.run(app.store.owner(101)) is None


def test_a_callback_finished_by_another_signed_in_user_is_refused(app: App) -> None:
    """A forwarded install link binds nothing for whoever follows it, and is spent."""
    attacker, victim = app.org("alpha"), app.org("beta")
    state = app.start(attacker)
    app.github.add(101, created_at=app.clock.now + timedelta(seconds=5))
    assert outcome(app.setup(101, state, user="beta-owner")) == (None, "forbidden")
    assert asyncio.run(app.store.owner(101)) is None
    assert asyncio.run(app.store.list(service_context(attacker))) == ()
    assert asyncio.run(app.store.list(service_context(victim))) == ()
    assert app.recorder.lifecycle == []
    assert outcome(app.setup(101, state)) == (None, "invalid_state")


def test_a_callback_with_no_session_is_refused(app: App) -> None:
    """A browser that is not signed in binds nothing, even with the right `state`."""
    org = app.org("alpha")
    state = app.start(org)
    app.github.add(101, created_at=app.clock.now + timedelta(seconds=5))
    assert outcome(app.setup(101, state, signed_out=True)) == (None, "forbidden")
    assert asyncio.run(app.store.owner(101)) is None
    assert app.github.reads == []


def test_a_claims_dependency_that_refuses_redirects_instead_of_erroring(dynamodb_resource: Any) -> None:
    """A real authorizer's 401 for no session still answers the browser with the refusal redirect."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE), org_scoped_table_spec(INSTALLS_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )

    def strict_claims(request: Request) -> AuthorizerClaims:
        """Refuse a request without the `x-sub` header with a 401, as `authorizer_claims` does.

        Args:
            request: The request.

        Returns:
            The claims.

        Raises:
            HTTPException: A 401 without the header.
        """
        if "x-sub" not in request.headers:
            raise HTTPException(status_code=401, detail="Not authenticated.")
        return header_claims(request)

    strict = App(claims_dependency=strict_claims)
    org = strict.org("alpha")
    state = strict.start(org)
    strict.github.add(101, created_at=strict.clock.now + timedelta(seconds=5))
    assert outcome(strict.setup(101, state, signed_out=True)) == (None, "forbidden")
    assert asyncio.run(strict.store.owner(101)) is None
    assert outcome(strict.setup(101, strict.start(org))) == (org.org_id, "installed")


def test_a_requested_install_returns_to_the_org(app: App) -> None:
    """An install a non-admin requested has no installation yet, and binds nothing."""
    org = app.org("alpha")
    assert outcome(app.setup(None, app.start(org), action="request")) == (org.org_id, "requested")
    assert outcome(app.setup(None, "garbage", action="request")) == (None, "requested")


def test_an_event_for_one_orgs_installation_never_reaches_another_org(app: App) -> None:
    """Each delivery reaches the callback with its own installation's org and no other."""
    alpha, beta = app.org("alpha"), app.org("beta")
    app.install(alpha, 101)
    app.install(beta, 202)
    for installation_id in (101, 202, 101):
        response = app.deliver("push", push(installation_id))
        assert response.status_code == 200
        assert response.json() == {"outcome": "delivered", "reason": None}
    routed = [(org_id, event.installation_id) for org_id, event in app.recorder.events]
    assert routed == [(alpha.org_id, 101), (beta.org_id, 202), (alpha.org_id, 101)]
    assert all(event.name == "push" and event.delivery_id == "delivery-1" for _, event in app.recorder.events)
    assert all(org_id != beta.org_id for org_id, event in app.recorder.events if event.installation_id == 101)


def test_a_delivery_for_an_unknown_installation_is_dropped_and_logged(
    app: App, caplog: pytest.LogCaptureFixture
) -> None:
    """No org owns it, so no callback runs, and the drop is logged with its reason."""
    app.install(app.org("alpha"), 101)
    with caplog.at_level(logging.INFO, logger="webbpulse.integrations.github_install"):
        response = app.deliver("push", push(555))
    assert response.json() == {"outcome": "dropped", "reason": "unknown_installation"}
    assert app.recorder.events == []
    [entry] = [record for record in caplog.records if getattr(record, "event", "") == "github.install.dropped"]
    assert getattr(entry, "reason", None) == "unknown_installation"
    assert getattr(entry, "installation_id", None) == 555


def test_a_delivery_naming_no_installation_is_dropped(app: App) -> None:
    """A `ping` or other App-level delivery has no installation to route by."""
    response = app.deliver("ping", {"zen": "Keep it logically awesome."})
    assert response.json() == {"outcome": "dropped", "reason": "no_installation"}


def test_uninstall_revokes_the_installation(app: App) -> None:
    """`deleted` marks it uninstalled, calls the hook once, and drops everything after."""
    org = app.org("alpha")
    app.install(org, 101)
    deleted = app.deliver("installation", {"action": "deleted", "installation": {"id": 101}})
    assert deleted.json() == {"outcome": "delivered", "reason": None}
    [(name, org_id, record)] = [entry for entry in app.recorder.lifecycle if entry[0] != "installed"]
    assert (name, org_id, record.status) == ("deleted", org.org_id, "deleted")
    assert record.deleted_at is not None
    assert app.deliver("push", push(101)).json() == {"outcome": "dropped", "reason": "revoked"}
    again = app.deliver("installation", {"action": "deleted", "installation": {"id": 101}})
    assert again.json() == {"outcome": "dropped", "reason": "revoked"}
    assert app.recorder.events == []
    assert outcome(app.setup(101, app.start(org), action="update")) == (org.org_id, "revoked")


def test_suspend_and_unsuspend_call_the_hooks_and_gate_delivery(app: App) -> None:
    """A suspended installation's deliveries are dropped until it is unsuspended."""
    org = app.org("alpha")
    app.install(org, 101)
    app.deliver("installation", {"action": "suspend", "installation": {"id": 101}})
    assert app.deliver("push", push(101)).json() == {"outcome": "dropped", "reason": "suspended"}
    app.deliver("installation", {"action": "unsuspend", "installation": {"id": 101}})
    assert app.deliver("push", push(101)).json() == {"outcome": "delivered", "reason": None}
    names = [(name, record.status) for name, _, record in app.recorder.lifecycle]
    assert names == [("installed", "active"), ("suspended", "suspended"), ("unsuspended", "active")]
    [(org_id, event)] = app.recorder.events
    assert (org_id, event.name) == (org.org_id, "push")


def test_other_installation_events_reach_the_product(app: App) -> None:
    """An `installation` action outside the lifecycle set is an ordinary routed event."""
    org = app.org("alpha")
    app.install(org, 101)
    app.deliver("installation", {"action": "new_permissions_accepted", "installation": {"id": 101}})
    [(org_id, event)] = app.recorder.events
    assert (org_id, event.name, event.action) == (org.org_id, "installation", "new_permissions_accepted")


def test_a_deleted_orgs_deliveries_are_dropped(app: App) -> None:
    """An org being deleted gets nothing more."""
    org = app.org("alpha")
    app.install(org, 101)
    asyncio.run(app.directory.set_status(org.org_id, "deleting"))
    assert app.deliver("push", push(101)).json() == {"outcome": "dropped", "reason": "org_deleted"}
    assert app.recorder.events == []


def test_webhook_refusals(app: App) -> None:
    """Bad signatures, bad bodies, oversized bodies and a missing secret never route."""
    org = app.org("alpha")
    app.install(org, 101)
    forged = app.deliver("push", push(101), secret="wrong")
    assert (forged.status_code, forged.json()["error_code"]) == (401, INVALID_SIGNATURE_ERROR_CODE)
    body = b"[1, 2]"
    signature = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    listed = app.client.post(
        "/integrations/github/webhook",
        content=body,
        headers={"x-github-event": "push", "x-hub-signature-256": signature},
    )
    assert (listed.status_code, listed.json()["error_code"]) == (400, INVALID_DELIVERY_ERROR_CODE)
    unnamed = app.client.post("/integrations/github/webhook", content=body, headers={"x-hub-signature-256": signature})
    assert unnamed.status_code == 400
    huge = app.client.post(
        "/integrations/github/webhook",
        content=b"x" * (64 * 1024 + 1),
        headers={"x-github-event": "push", "x-hub-signature-256": signature},
    )
    assert huge.status_code == 413
    app.secret = None
    closed = app.deliver("push", push(101))
    assert (closed.status_code, closed.json()["error_code"]) == (503, WEBHOOK_UNAVAILABLE_ERROR_CODE)
    assert app.recorder.events == []


def test_the_signer_keeps_its_secret_out_of_its_repr(app: App) -> None:
    """The signing secret never appears in a repr or a log line built from one."""
    assert STATE_SECRET not in repr(app.signer)


def test_the_signer_reads_its_own_claims(app: App) -> None:
    """A minted `state` reads back as the org, the user and when it was issued."""
    org = app.org("alpha")
    claims = app.signer.read(app.signer.mint(org.org_id, "alpha-owner"))
    assert (claims.org_id, claims.user_id) == (org.org_id, "alpha-owner")
    assert abs((claims.issued_at - app.clock.now).total_seconds()) < 1
    with pytest.raises(InstallStateError):
        app.signer.read("")


def test_configuration_is_validated(app: App) -> None:
    """A bad slug, URL or signer setting fails at construction, not on the first request."""
    with pytest.raises(ValueError, match="slug"):
        github_install_router(
            app_slug="Not A Slug",
            signer=app.signer,
            store=app.store,
            github=app.github,
            user_access=AnyUserAccess(),
            webhook_secret=lambda: WEBHOOK_SECRET,
            hooks=app.recorder.hooks(),
            urls=URLS,
        )
    with pytest.raises(ValueError, match="https"):
        GitHubInstallUrls(return_url="http://insecure.example.test/{org_id}", fallback_url="https://a.test/")
    with pytest.raises(ValueError, match="secret"):
        InstallStateSigner("", app.signer.nonces)
    with pytest.raises(ValueError, match="32 bytes"):
        InstallStateSigner("short", app.signer.nonces)
