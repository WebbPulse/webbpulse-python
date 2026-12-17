"""The setup callback binds an installation only when GitHub vouches the installing user can reach it."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import SecretStr

from test_integrations_github import PRIVATE_PEM
from test_integrations_github_install import App, outcome
from webbpulse.dynamodb import create_tables
from webbpulse.integrations.github import (
    GitHubAppSettings,
    GitHubNotConfigured,
    GitHubOAuthClient,
    GitHubUnavailable,
    GitHubUserAccess,
)
from webbpulse.tenancy.core import Org
from webbpulse.tenancy.store import directory_table_spec, org_scoped_table_spec

USER_TOKEN = "ghu_user-token-that-must-never-leak"
CLIENT_ID = "Iv1.testclientid"
CLIENT_SECRET = "oauth-client-secret-for-tests-only"
CODE = "user-code"
INSTALLATION = 101


@dataclass
class UserGitHub:
    """GitHub's user side behind an `httpx.MockTransport`: the code exchange, the paged list, the revocation."""

    pages: list[list[int]] = field(default_factory=list)
    token_status: int = 200
    token_body: dict[str, Any] | None = None
    token_down: bool = False
    list_status: int = 200
    list_down: bool = False
    list_body: bytes | None = None
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer one request by its path.

        Args:
            request: The request.

        Returns:
            The scripted response.

        Raises:
            httpx.ConnectError: For the code exchange while `token_down` is set, and for the
                list while `list_down` is set.
        """
        self.requests.append(request)
        path = request.url.path
        if path == "/login/oauth/access_token":
            if self.token_down:
                msg = "down"
                raise httpx.ConnectError(msg, request=request)
            body = self.token_body if self.token_body is not None else {"access_token": USER_TOKEN}
            return httpx.Response(self.token_status, json=body)
        if path == "/user/installations":
            assert request.headers["authorization"] == f"Bearer {USER_TOKEN}"
            if self.list_down:
                msg = "down"
                raise httpx.ConnectError(msg, request=request)
            if self.list_body is not None:
                return httpx.Response(200, content=self.list_body, headers={"content-type": "text/html"})
            if self.list_status != 200:
                return httpx.Response(self.list_status, json={"message": "nope"})
            page = int(request.url.params["page"])
            ids = self.pages[page - 1] if page <= len(self.pages) else []
            return httpx.Response(200, json={"total_count": 0, "installations": [{"id": value} for value in ids]})
        if path == f"/applications/{CLIENT_ID}/token" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404, json={"message": "Not Found"})

    def calls(self) -> list[str]:
        """Every request as `METHOD path`.

        Returns:
            The requests in order.
        """
        return [f"{request.method} {request.url.path}" for request in self.requests]


@dataclass
class Harness:
    """The install app wired to a real `GitHubUserAccess` over a scripted user-side GitHub."""

    app: App
    github: UserGitHub
    loads: list[int]

    def callback(self, org: Org, installation_id: int, code: str | None = CODE) -> tuple[str | None, str]:
        """Start an install, create the installation on the App side, and follow the setup redirect.

        Args:
            org: The org installing.
            installation_id: The id the redirect names.
            code: The user authorization `code`, left out when `None`.

        Returns:
            The org page and outcome the callback redirected to.
        """
        state = self.app.start(org)
        self.app.github.add(installation_id, created_at=self.app.clock.now + timedelta(seconds=5))
        return outcome(self.app.setup(installation_id, state, code=code))

    def bound(self, installation_id: int) -> Org | None:
        """The org an installation is bound to.

        Args:
            installation_id: The installation.

        Returns:
            The owning org, or `None`.
        """
        return asyncio.run(self.app.store.owner(installation_id))


@pytest.fixture
def harness(dynamodb_resource: Any) -> Harness:
    """The app over moto tables, proving user access against the scripted GitHub.

    Args:
        dynamodb_resource: The moto DynamoDB resource.

    Returns:
        The harness.
    """
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec("org-members"), org_scoped_table_spec("org-data")],
        "",
        wait=False,
        allow_aws=True,
    )
    github = UserGitHub()
    loads: list[int] = []

    def oauth_client() -> GitHubOAuthClient:
        """Count each load and answer the OAuth client pair.

        Returns:
            The pair.
        """
        loads.append(1)
        return GitHubOAuthClient(client_id=CLIENT_ID, client_secret=SecretStr(CLIENT_SECRET))

    access = GitHubUserAccess(oauth_client, client=httpx.Client(transport=httpx.MockTransport(github.handler)))
    return Harness(app=App(user_access=access), github=github, loads=loads)


def test_an_installation_the_user_cannot_reach_is_refused_and_not_bound(harness: Harness) -> None:
    """A forged `installation_id` with a valid state and code binds nothing and is never read as the App."""
    org = harness.app.org("alpha")
    harness.github.pages = [[7, 8]]
    assert harness.callback(org, INSTALLATION) == (org.org_id, "forbidden")
    assert harness.bound(INSTALLATION) is None
    assert harness.app.github.reads == []
    assert harness.app.recorder.lifecycle == []


def test_an_installation_the_user_can_reach_binds(harness: Harness) -> None:
    """GitHub listing the installation for the user lets the bind through, and the token is revoked."""
    org = harness.app.org("alpha")
    harness.github.pages = [[7, INSTALLATION]]
    assert harness.callback(org, INSTALLATION) == (org.org_id, "installed")
    assert harness.bound(INSTALLATION) == org
    assert harness.github.calls() == [
        "POST /login/oauth/access_token",
        "GET /user/installations",
        f"DELETE /applications/{CLIENT_ID}/token",
    ]
    exchange = parse_qs(harness.github.requests[0].content.decode())
    assert exchange == {"client_id": [CLIENT_ID], "client_secret": [CLIENT_SECRET], "code": [CODE]}
    assert json.loads(harness.github.requests[-1].content) == {"access_token": USER_TOKEN}


def test_a_missing_code_is_refused_without_calling_github(harness: Harness) -> None:
    """No `code` is no proof."""
    org = harness.app.org("alpha")
    harness.github.pages = [[INSTALLATION]]
    assert harness.callback(org, INSTALLATION, code=None) == (org.org_id, "forbidden")
    assert harness.callback(org, INSTALLATION, code="") == (org.org_id, "forbidden")
    assert harness.bound(INSTALLATION) is None
    assert harness.github.requests == []


def test_a_malformed_code_is_refused_without_calling_github(harness: Harness) -> None:
    """A `code` GitHub could never have issued is not sent anywhere."""
    org = harness.app.org("alpha")
    harness.github.pages = [[INSTALLATION]]
    assert harness.callback(org, INSTALLATION, code="not a code/../") == (org.org_id, "forbidden")
    assert harness.bound(INSTALLATION) is None
    assert harness.github.requests == []


@pytest.mark.parametrize(
    ("status", "body"),
    [(200, {"error": "bad_verification_code"}), (200, {"access_token": ""}), (400, {"error": "incorrect_client"})],
)
def test_a_refused_code_is_refused(harness: Harness, status: int, body: dict[str, Any]) -> None:
    """GitHub refuses a spent or forged code with a 200 carrying an error, which must not read as a token."""
    org = harness.app.org("alpha")
    harness.github.pages = [[INSTALLATION]]
    harness.github.token_status = status
    harness.github.token_body = body
    assert harness.callback(org, INSTALLATION) == (org.org_id, "forbidden")
    assert harness.bound(INSTALLATION) is None
    assert harness.github.calls() == ["POST /login/oauth/access_token"]


@pytest.mark.parametrize(("list_status", "expected"), [(502, "unavailable"), (500, "unavailable"), (401, "forbidden")])
def test_a_failed_installation_read_is_refused(harness: Harness, list_status: int, expected: str) -> None:
    """A failing list is no proof, so nothing binds, and the token is still revoked."""
    org = harness.app.org("alpha")
    harness.github.list_status = list_status
    assert harness.callback(org, INSTALLATION) == (org.org_id, expected)
    assert harness.bound(INSTALLATION) is None
    assert harness.github.calls()[-1] == f"DELETE /applications/{CLIENT_ID}/token"


def test_a_list_answered_with_a_body_that_is_not_json_is_unavailable(harness: Harness) -> None:
    """A 2xx list GitHub garbled is no answer: the callback refuses as unavailable, not a 500."""
    org = harness.app.org("alpha")
    harness.github.list_body = b"<html>unicorn</html>"
    assert harness.callback(org, INSTALLATION) == (org.org_id, "unavailable")
    assert harness.bound(INSTALLATION) is None
    assert harness.github.calls()[-1] == f"DELETE /applications/{CLIENT_ID}/token"


def test_an_unanswered_list_raises_without_chaining_the_request() -> None:
    """The transport error carries the request and its user token, so it is not chained onto the refusal."""
    github = UserGitHub(list_down=True)
    access = GitHubUserAccess(
        lambda: GitHubOAuthClient(client_id=CLIENT_ID, client_secret=SecretStr(CLIENT_SECRET)),
        client=httpx.Client(transport=httpx.MockTransport(github.handler)),
    )
    with pytest.raises(GitHubUnavailable) as caught:
        access.user_can_access(CODE, INSTALLATION)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    assert github.calls()[-1] == f"DELETE /applications/{CLIENT_ID}/token"


def test_an_unanswered_or_failing_exchange_is_unavailable(harness: Harness) -> None:
    """No answer from the code exchange, or a 5xx, refuses without binding."""
    org = harness.app.org("alpha")
    harness.github.pages = [[INSTALLATION]]
    harness.github.token_down = True
    assert harness.callback(org, INSTALLATION) == (org.org_id, "unavailable")
    harness.github.token_down = False
    harness.github.token_status = 503
    assert harness.callback(org, INSTALLATION) == (org.org_id, "unavailable")
    assert harness.bound(INSTALLATION) is None


def test_the_installation_list_is_paged(harness: Harness) -> None:
    """An installation on the second full page is found."""
    org = harness.app.org("alpha")
    harness.github.pages = [list(range(1000, 1100)), [INSTALLATION]]
    assert harness.callback(org, INSTALLATION) == (org.org_id, "installed")
    pages = [
        request.url.params["page"]
        for request in harness.github.requests
        if request.url.path.endswith("/user/installations")
    ]
    assert pages == ["1", "2"]
    assert harness.bound(INSTALLATION) == org


def test_an_installation_past_the_page_bound_is_refused() -> None:
    """The list is read to `max_pages` and no further, and what lies past it is unreachable."""
    github = UserGitHub(pages=[list(range(1000, 1100)), [INSTALLATION]])
    access = GitHubUserAccess(
        lambda: GitHubOAuthClient(client_id=CLIENT_ID, client_secret=SecretStr(CLIENT_SECRET)),
        client=httpx.Client(transport=httpx.MockTransport(github.handler)),
        max_pages=1,
    )
    assert not access.user_can_access(CODE, INSTALLATION)
    assert github.calls().count("GET /user/installations") == 1


def test_the_user_token_never_reaches_a_log_or_the_redirect(harness: Harness, caplog: pytest.LogCaptureFixture) -> None:
    """Neither a refusal nor a bind logs, redirects with, or raises the user token or the client secret."""
    org = harness.app.org("alpha")
    caplog.set_level(logging.DEBUG)
    harness.github.pages = [[7]]
    state = harness.app.start(org)
    harness.app.github.add(INSTALLATION, created_at=harness.app.clock.now + timedelta(seconds=5))
    refused = harness.app.setup(INSTALLATION, state)
    harness.github.list_status = 502
    failed = harness.app.setup(INSTALLATION, harness.app.start(org))
    harness.github.list_status = 200
    harness.github.pages = [[INSTALLATION]]
    bound = harness.app.setup(INSTALLATION, harness.app.start(org))
    assert outcome(bound) == (org.org_id, "installed")
    for response in (refused, failed, bound):
        assert USER_TOKEN not in response.headers["location"]
        assert USER_TOKEN not in response.text
    logged = caplog.text + "".join(repr(vars(record)) for record in caplog.records)
    assert caplog.records
    assert USER_TOKEN not in logged
    assert CLIENT_SECRET not in logged


def test_the_oauth_client_is_read_per_callback_not_at_build(harness: Harness) -> None:
    """Building the router reads no secret; each callback that reaches the proof reads it once."""
    assert harness.loads == []
    org = harness.app.org("alpha")
    harness.github.pages = [[INSTALLATION]]
    harness.callback(org, INSTALLATION)
    assert harness.loads == [1]


def test_an_unconfigured_oauth_client_is_unavailable(dynamodb_resource: Any) -> None:
    """Without the App's OAuth client pair nothing can be proven, so nothing binds."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec("org-members"), org_scoped_table_spec("org-data")],
        "",
        wait=False,
        allow_aws=True,
    )

    def unconfigured() -> GitHubOAuthClient:
        """Refuse as a product with no client pair would.

        Returns:
            Never.

        Raises:
            GitHubNotConfigured: Always.
        """
        msg = "the GitHub App configuration is missing GITHUB_CLIENT_ID or GITHUB_CLIENT_SECRET"
        raise GitHubNotConfigured(msg)

    harness = Harness(app=App(user_access=GitHubUserAccess(unconfigured)), github=UserGitHub(), loads=[])
    org = harness.app.org("alpha")
    assert harness.callback(org, INSTALLATION) == (org.org_id, "unavailable")
    assert harness.bound(INSTALLATION) is None


def test_the_oauth_client_pair_is_validated_and_masked() -> None:
    """An empty pair is refused, and neither the pair nor the checker prints the secret."""
    with pytest.raises(ValueError, match="client_secret"):
        GitHubOAuthClient(client_id=CLIENT_ID, client_secret=SecretStr(""))
    with pytest.raises(ValueError, match="client_id"):
        GitHubOAuthClient(client_id="", client_secret=SecretStr(CLIENT_SECRET))
    pair = GitHubOAuthClient(client_id=CLIENT_ID, client_secret=SecretStr(CLIENT_SECRET))
    assert CLIENT_SECRET not in repr(pair)
    assert CLIENT_SECRET not in repr(GitHubUserAccess(lambda: pair))
    with pytest.raises(ValueError, match="max_pages"):
        GitHubUserAccess(lambda: pair, max_pages=0)


def test_the_pair_is_read_from_the_standard_settings_per_check() -> None:
    """`from_settings` reads the settings on each check and refuses settings without the pair."""
    github = UserGitHub(pages=[[INSTALLATION]])
    configured = GitHubAppSettings.model_validate(
        {
            "GITHUB_APP_ID": "1",
            "GITHUB_PRIVATE_KEY": PRIVATE_PEM,
            "GITHUB_CLIENT_ID": CLIENT_ID,
            "GITHUB_CLIENT_SECRET": CLIENT_SECRET,
        }
    )
    reads: list[GitHubAppSettings] = []

    def settings() -> GitHubAppSettings:
        """Record each read.

        Returns:
            The configured settings.
        """
        reads.append(configured)
        return configured

    access = GitHubUserAccess.from_settings(
        settings, client=httpx.Client(transport=httpx.MockTransport(github.handler))
    )
    assert reads == []
    assert access.user_can_access(CODE, INSTALLATION)
    assert len(reads) == 1
    bare = GitHubAppSettings.model_validate({"GITHUB_APP_ID": "1", "GITHUB_PRIVATE_KEY": PRIVATE_PEM})
    with pytest.raises(GitHubNotConfigured, match="GITHUB_CLIENT_ID"):
        GitHubOAuthClient.from_settings(bare)
