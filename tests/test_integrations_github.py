"""`webbpulse.integrations.github`: the App JWT, the token cache, request shapes and errors."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from webbpulse.integrations.github import (
    APP_JWT_BACKDATE_SECONDS,
    APP_JWT_TTL_SECONDS,
    SECONDARY_RATE_LIMIT_SECONDS,
    AppInstallation,
    CheckRun,
    CheckRunOutput,
    CheckSuite,
    Commit,
    CommitComparison,
    Deployment,
    DeploymentStatus,
    Download,
    GitHubAppClient,
    GitHubAppSettings,
    GitHubCall,
    GitHubDownloadTooLarge,
    GitHubError,
    GitHubForbidden,
    GitHubNotConfigured,
    GitHubNotFound,
    GitHubRateLimited,
    GitHubRedirected,
    GitHubUnauthorized,
    GitHubUnavailable,
    GitHubUnprocessable,
    GitHubUser,
    InstallationToken,
    Issue,
    IssueComment,
    Label,
    PullRequest,
    PullRequestFile,
    Release,
    ReleaseAsset,
    Repository,
    Tag,
    convert_manifest_code,
    load_github_app_settings,
)

NOW = 1_800_000_000.0

INSTALLATION = 42

REPO = "WebbPulse/example"

SHA = "a" * 40


def _pem_pair() -> tuple[str, str]:
    """A fresh RSA private key PEM and its public key PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private, public


PRIVATE_PEM, PUBLIC_PEM = _pem_pair()


def _iso(epoch: float) -> str:
    """An epoch second as GitHub's `expires_at` renders it."""
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Clock:
    """A settable clock standing in for `time.time`."""

    now: float = NOW

    def __call__(self) -> float:
        """The current fake time."""
        return self.now


@dataclass
class GitHub:
    """A scripted GitHub behind an `httpx.MockTransport`, recording every request."""

    clock: Clock
    token_lifetime: float = 3600.0
    routes: dict[tuple[str, str], Callable[[httpx.Request], httpx.Response]] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)
    minted: int = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer one request from the routes, minting installation tokens itself."""
        self.requests.append(request)
        if request.method == "POST" and request.url.path.endswith("/access_tokens"):
            self.minted += 1
            return httpx.Response(
                201,
                json={"token": f"ghs_token{self.minted}", "expires_at": _iso(self.clock.now + self.token_lifetime)},
            )
        route = self.routes.get((request.method, request.url.path))
        if route is None:
            return httpx.Response(404, json={"message": "Not Found"})
        return route(request)

    def on(self, method: str, path: str, status: int = 200, body: Any = None, **headers: str) -> None:
        """Answer `method path` with a fixed status, JSON body and headers."""

        def answer(_: httpx.Request) -> httpx.Response:
            return httpx.Response(status, json=body, headers=headers)

        self.routes[(method, path)] = answer

    def api_requests(self) -> list[httpx.Request]:
        """Every request except the token exchanges."""
        return [r for r in self.requests if not r.url.path.endswith("/access_tokens")]


@pytest.fixture
def clock() -> Clock:
    """A fake clock at a fixed instant."""
    return Clock()


@pytest.fixture
def github(clock: Clock) -> GitHub:
    """A scripted GitHub on the fake clock."""
    return GitHub(clock=clock)


@pytest.fixture
def client(github: GitHub, clock: Clock) -> GitHubAppClient:
    """A client over the scripted GitHub."""
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    return GitHubAppClient(app_id=12345, private_key=PRIVATE_PEM, client=http, clock=clock)


def _body(request: httpx.Request) -> Any:
    """The JSON body a request carried."""
    return json.loads(request.content)


def test_app_jwt_claims_and_signature(client: GitHubAppClient) -> None:
    """The JWT is RS256, issued by the App id, backdated, and expires inside ten minutes."""
    token = client.app_jwt()
    assert jwt.get_unverified_header(token)["alg"] == "RS256"
    claims = jwt.decode(token, PUBLIC_PEM, algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
    assert claims == {
        "iss": "12345",
        "iat": int(NOW) - APP_JWT_BACKDATE_SECONDS,
        "exp": int(NOW) + APP_JWT_TTL_SECONDS,
    }
    assert claims["exp"] - int(NOW) < 600
    assert claims["exp"] - claims["iat"] <= 600


def test_bad_private_key_raises_without_the_key() -> None:
    """A key that cannot sign raises `GitHubError` whose message and chain hold no key material."""
    broken = GitHubAppClient(app_id=1, private_key="-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----")
    with pytest.raises(GitHubError) as caught:
        broken.app_jwt()
    assert "nope" not in str(caught.value)
    assert caught.value.__cause__ is None
    broken.close()


@pytest.mark.parametrize(("app_id", "key"), [("", PRIVATE_PEM), (1, "  ")], ids=["no-app-id", "blank-key"])
def test_missing_credentials_refused(app_id: int | str, key: str) -> None:
    """An empty App id or private key is refused at construction."""
    with pytest.raises(ValueError):
        GitHubAppClient(app_id=app_id, private_key=key)


def test_repr_holds_no_secret(client: GitHubAppClient) -> None:
    """The repr names the App and never the key or a cached token."""
    token = client.installation_token(INSTALLATION)
    text = repr(client)
    assert "12345" in text
    assert "PRIVATE" not in text
    assert token not in text
    assert token not in repr(client._tokens)


def test_token_exchange_request_shape(client: GitHubAppClient, github: GitHub) -> None:
    """The exchange posts to the installation with the App JWT and GitHub's headers."""
    assert client.installation_token(INSTALLATION) == "ghs_token1"
    (request,) = github.requests
    assert request.method == "POST"
    assert str(request.url) == f"https://api.github.com/app/installations/{INSTALLATION}/access_tokens"
    assert request.headers["accept"] == "application/vnd.github+json"
    assert request.headers["x-github-api-version"] == "2022-11-28"
    bearer = request.headers["authorization"].removeprefix("Bearer ")
    claims = jwt.decode(bearer, PUBLIC_PEM, algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
    assert claims["iss"] == "12345"


def test_token_cached_until_near_expiry(client: GitHubAppClient, github: GitHub, clock: Clock) -> None:
    """The same token is reused until five minutes before expiry, then replaced."""
    first = client.installation_token(INSTALLATION)
    clock.now += 3600 - 301
    assert client.installation_token(INSTALLATION) == first
    assert github.minted == 1
    clock.now += 1
    second = client.installation_token(INSTALLATION)
    assert second != first
    assert github.minted == 2


def test_token_cache_is_per_installation(client: GitHubAppClient, github: GitHub) -> None:
    """Each installation gets and keeps its own token."""
    one = client.installation_token(1)
    two = client.installation_token(2)
    assert one != two
    assert client.installation_token("1") == one
    assert github.minted == 2


def test_unparseable_expiry_is_not_cached(client: GitHubAppClient, github: GitHub) -> None:
    """A token whose expiry cannot be read is used once and never cached."""
    github.token_lifetime = 0
    original = github.handler

    def no_expiry(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            github.minted += 1
            return httpx.Response(201, json={"token": f"t{github.minted}"})
        return original(request)

    github.handler = no_expiry  # type: ignore[method-assign]
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    uncached = GitHubAppClient(app_id=1, private_key=PRIVATE_PEM, client=http, clock=github.clock)
    assert uncached.installation_token(1) == "t1"
    assert uncached.installation_token(1) == "t2"


def test_exchange_without_token_raises(clock: Clock) -> None:
    """An exchange answering no token raises rather than returning an empty credential."""
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(201, json={})))
    empty = GitHubAppClient(app_id=1, private_key=PRIVATE_PEM, client=http, clock=clock)
    with pytest.raises(GitHubError, match="no token"):
        empty.installation_token(1)


def test_unauthorized_drops_the_cached_token(client: GitHubAppClient, github: GitHub) -> None:
    """A 401 on an installation call evicts its token so the next call mints a new one."""
    github.on("POST", f"/repos/{REPO}/issues/7/comments", 401, {"message": "Bad credentials"})
    with pytest.raises(GitHubUnauthorized):
        client.create_issue_comment(REPO, 7, "hi", installation_id=INSTALLATION)
    github.on("POST", f"/repos/{REPO}/issues/7/comments", 201, {"id": 9, "html_url": "u"})
    client.create_issue_comment(REPO, 7, "hi", installation_id=INSTALLATION)
    assert github.minted == 2
    assert github.api_requests()[-1].headers["authorization"] == "Bearer ghs_token2"


def test_get_app_installation_is_typed_and_uses_the_app_jwt(client: GitHubAppClient, github: GitHub) -> None:
    """The installation read authenticates as the App and answers a typed record."""
    github.on(
        "GET",
        f"/app/installations/{INSTALLATION}",
        200,
        {
            "id": INSTALLATION,
            "app_id": 12345,
            "account": {"login": "acme", "type": "Organization", "avatar_url": "https://a/acme"},
            "repository_selection": "selected",
            "html_url": "https://github.com/organizations/acme/settings/installations/42",
            "permissions": {"checks": "write", "metadata": "read"},
            "suspended_at": "2026-09-01T12:00:00Z",
        },
    )
    installation = client.get_app_installation(INSTALLATION)
    assert installation == AppInstallation(
        id=INSTALLATION,
        app_id=12345,
        account_login="acme",
        account_type="Organization",
        account_avatar_url="https://a/acme",
        repository_selection="selected",
        html_url="https://github.com/organizations/acme/settings/installations/42",
        permissions={"checks": "write", "metadata": "read"},
        suspended_at=datetime(2026, 9, 1, 12, 0, tzinfo=UTC),
    )
    (request,) = github.requests
    assert request.headers["authorization"].startswith("Bearer ey")
    assert github.minted == 0


def test_get_app_installation_active_has_no_suspension(client: GitHubAppClient, github: GitHub) -> None:
    """An installation GitHub reports no suspension for answers None."""
    github.on("GET", "/app/installations/7", 200, {"id": 7, "app_id": 1, "suspended_at": None})
    assert client.get_app_installation(7).suspended_at is None


def test_get_app_installation_reads_when_it_was_created(client: GitHubAppClient, github: GitHub) -> None:
    """`created_at` is parsed, so an install callback can date the installation it is handed."""
    github.on("GET", "/app/installations/7", 200, {"id": 7, "app_id": 1, "created_at": "2026-09-01T12:00:00Z"})
    assert client.get_app_installation(7).created_at == datetime(2026, 9, 1, 12, 0, tzinfo=UTC)


def test_get_app_installation_not_found(client: GitHubAppClient, github: GitHub) -> None:
    """An id naming no installation of this App raises a clear `GitHubNotFound`."""
    with pytest.raises(GitHubNotFound, match="not an installation of this App") as caught:
        client.get_app_installation(99)
    assert caught.value.status_code == 404
    assert caught.value.path == "/app/installations/99"


def test_list_installation_repositories_pages_to_the_end(client: GitHubAppClient, github: GitHub) -> None:
    """Full pages are followed until a short one, with the installation token."""

    def answer(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        count = 100 if page < 3 else 5
        repos = [{"id": page * 1000 + i, "full_name": f"o/r{page}-{i}"} for i in range(count)]
        return httpx.Response(200, json={"total_count": 205, "repositories": repos})

    github.routes[("GET", "/installation/repositories")] = answer
    repos = client.list_installation_repositories(INSTALLATION)
    assert len(repos) == 205
    pages = [r.url.params["page"] for r in github.api_requests()]
    assert pages == ["1", "2", "3"]
    assert all(r.url.params["per_page"] == "100" for r in github.api_requests())
    assert all(r.headers["authorization"] == "Bearer ghs_token1" for r in github.api_requests())


def test_create_check_run_request_shape(client: GitHubAppClient, github: GitHub) -> None:
    """A check run posts its name, sha, status, conclusion and output."""
    github.on(
        "POST",
        f"/repos/{REPO}/check-runs",
        201,
        {"id": 77, "status": "completed", "conclusion": "success", "html_url": "https://x/77"},
    )
    run = client.create_check_run(
        REPO,
        name="Plan",
        head_sha=SHA,
        conclusion="success",
        output=CheckRunOutput(title="t", summary="s"),
        details_url="https://example.com/run",
        external_id="run-1",
        installation_id=INSTALLATION,
    )
    assert (run.id, run.status, run.conclusion, run.html_url) == (77, "completed", "success", "https://x/77")
    (request,) = github.api_requests()
    assert request.headers["authorization"] == "Bearer ghs_token1"
    assert _body(request) == {
        "name": "Plan",
        "head_sha": SHA,
        "status": "completed",
        "conclusion": "success",
        "output": {"title": "t", "summary": "s"},
        "details_url": "https://example.com/run",
        "external_id": "run-1",
    }


def test_create_check_run_in_progress_omits_conclusion(client: GitHubAppClient, github: GitHub) -> None:
    """An in-progress run sends no conclusion and answers a None one."""
    github.on("POST", f"/repos/{REPO}/check-runs", 201, {"id": 1, "status": "in_progress", "conclusion": None})
    run = client.create_check_run(REPO, name="Plan", head_sha=SHA, status="in_progress", installation_id=INSTALLATION)
    assert run.conclusion is None
    assert _body(github.api_requests()[0]) == {"name": "Plan", "head_sha": SHA, "status": "in_progress"}


def test_completed_check_run_needs_a_conclusion(client: GitHubAppClient) -> None:
    """A completed run with no conclusion is refused before any request."""
    with pytest.raises(ValueError, match="conclusion"):
        client.create_check_run(REPO, name="Plan", head_sha=SHA, installation_id=INSTALLATION)


def test_update_check_run_sends_only_given_fields(client: GitHubAppClient, github: GitHub) -> None:
    """An update patches the run by id with just the fields supplied."""
    github.on("PATCH", f"/repos/{REPO}/check-runs/77", 200, {"id": 77, "status": "completed", "conclusion": "failure"})
    run = client.update_check_run(
        REPO,
        "77",
        installation_id=INSTALLATION,
        status="completed",
        conclusion="failure",
        output=CheckRunOutput(title="t", summary="s", text="detail"),
    )
    assert run.conclusion == "failure"
    assert _body(github.api_requests()[0]) == {
        "status": "completed",
        "conclusion": "failure",
        "output": {"title": "t", "summary": "s", "text": "detail"},
    }


def test_create_commit_status_request_shape(client: GitHubAppClient, github: GitHub) -> None:
    """A status posts its state, context, description and target URL to the sha."""
    github.on("POST", f"/repos/{REPO}/statuses/{SHA}", 201, {"id": 5, "state": "pending", "context": "tf/plan"})
    status = client.create_commit_status(
        REPO,
        SHA,
        installation_id=INSTALLATION,
        state="pending",
        context="tf/plan",
        description="Planning",
        target_url="https://example.com/run",
    )
    assert (status.id, status.state, status.context) == (5, "pending", "tf/plan")
    assert _body(github.api_requests()[0]) == {
        "state": "pending",
        "context": "tf/plan",
        "description": "Planning",
        "target_url": "https://example.com/run",
    }


def test_create_commit_status_minimal_body(client: GitHubAppClient, github: GitHub) -> None:
    """Absent optional fields are not sent."""
    github.on("POST", f"/repos/{REPO}/statuses/{SHA}", 201, {"id": 5, "state": "success", "context": "c"})
    client.create_commit_status(REPO, SHA, state="success", context="c", installation_id=INSTALLATION)
    assert _body(github.api_requests()[0]) == {"state": "success", "context": "c"}


def test_issue_comment_create_and_update(client: GitHubAppClient, github: GitHub) -> None:
    """A comment posts to the issue and patches by comment id."""
    github.on("POST", f"/repos/{REPO}/issues/12/comments", 201, {"id": 900, "html_url": "https://c/900"})
    github.on("PATCH", f"/repos/{REPO}/issues/comments/900", 200, {"id": 900, "html_url": "https://c/900"})
    created = client.create_issue_comment(REPO, 12, "first", installation_id=INSTALLATION)
    updated = client.update_issue_comment(REPO, str(created.id), "second", installation_id=INSTALLATION)
    assert created.id == updated.id == 900
    post, patch = github.api_requests()
    assert (post.method, _body(post)) == ("POST", {"body": "first"})
    assert (patch.method, _body(patch)) == ("PATCH", {"body": "second"})


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda c: c.create_issue_comment("../x", 1, "b", installation_id=1), "repository"),
        (lambda c: c.create_issue_comment("o/r/extra", 1, "b", installation_id=1), "repository"),
        (lambda c: c.create_issue_comment(REPO, 0, "b", installation_id=1), "issue_number"),
        (lambda c: c.update_issue_comment(REPO, "x", "b", installation_id=1), "invalid literal"),
        (lambda c: c.create_commit_status(REPO, "main/../x", state="success", context="c", installation_id=1), "sha"),
        (lambda c: c.installation_token(-1), "installation_id"),
    ],
)
def test_path_inputs_are_validated(
    client: GitHubAppClient, github: GitHub, call: Callable[[GitHubAppClient], Any], error: str
) -> None:
    """Ids, repositories and shas that could escape their path segment are refused."""
    with pytest.raises(ValueError, match=error):
        call(client)
    assert github.api_requests() == []


@pytest.mark.parametrize(
    ("status", "headers", "error"),
    [
        (401, {}, GitHubUnauthorized),
        (403, {}, GitHubForbidden),
        (404, {}, GitHubNotFound),
        (422, {}, GitHubUnprocessable),
        (500, {}, GitHubUnavailable),
        (502, {}, GitHubUnavailable),
        (429, {"retry-after": "30"}, GitHubRateLimited),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(NOW) + 90)}, GitHubRateLimited),
        (403, {"retry-after": "60"}, GitHubRateLimited),
        (409, {}, GitHubError),
    ],
)
def test_error_mapping(
    client: GitHubAppClient, github: GitHub, status: int, headers: dict[str, str], error: type[GitHubError]
) -> None:
    """Each failing status maps to its own exception, carrying the call and GitHub's message."""
    github.on("POST", f"/repos/{REPO}/issues/1/comments", status, {"message": "nope"}, **headers)
    with pytest.raises(error) as caught:
        client.create_issue_comment(REPO, 1, "b", installation_id=INSTALLATION)
    assert type(caught.value) is error
    assert caught.value.status_code == status
    assert caught.value.method == "POST"
    assert caught.value.path == f"/repos/{REPO}/issues/1/comments"
    assert caught.value.github_message == "nope"


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_raises_and_is_not_followed(client: GitHubAppClient, github: GitHub, status: int) -> None:
    """A renamed repository's redirect raises with its location, and the call is never replayed there."""
    moved = "https://api.github.com/repositories/7/issues/1/comments"
    github.on("POST", f"/repos/{REPO}/issues/1/comments", status, {"message": "Moved Permanently"}, location=moved)
    github.on("POST", "/repositories/7/issues/1/comments", 201, {"id": 5, "html_url": "", "body": "b"})
    with pytest.raises(GitHubRedirected) as caught:
        client.create_issue_comment(REPO, 1, "b", installation_id=INSTALLATION)
    assert caught.value.status_code == status
    assert caught.value.location == moved
    assert isinstance(caught.value, GitHubError)
    assert [r.url.path for r in github.api_requests()] == [f"/repos/{REPO}/issues/1/comments"]


def test_a_redirect_on_a_read_raises_too(client: GitHubAppClient, github: GitHub) -> None:
    """Reads are not followed either, so every method has one rule: only a 2xx is success."""
    github.on("GET", f"/repos/{REPO}/installation", 301, {"message": "Moved Permanently"}, location="x")
    with pytest.raises(GitHubRedirected):
        client.create_issue_comment(REPO, 1, "b")


def test_a_client_that_follows_redirects_keeps_following_them(github: GitHub, clock: Clock) -> None:
    """A caller who hands in a following client keeps that choice; only the final answer is judged."""
    github.on(
        "GET", f"/repos/{REPO}/installation", 301, {}, location="https://api.github.com/repositories/7/installation"
    )
    github.on("GET", "/repositories/7/installation", 200, {"id": INSTALLATION})
    http = httpx.Client(transport=httpx.MockTransport(github.handler), follow_redirects=True)
    following = GitHubAppClient(app_id=12345, private_key=PRIVATE_PEM, client=http, clock=clock)
    assert following.repository_installation(REPO) == INSTALLATION


@pytest.mark.parametrize(
    ("headers", "retry_after"),
    [({"retry-after": "30"}, 30.0), ({"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(NOW) + 90)}, 90.0)],
)
def test_rate_limit_carries_retry_after(
    client: GitHubAppClient, github: GitHub, headers: dict[str, str], retry_after: float
) -> None:
    """A rate limit reports how long GitHub asked the caller to wait."""
    github.on("POST", f"/repos/{REPO}/issues/1/comments", 429 if "retry-after" in headers else 403, {}, **headers)
    with pytest.raises(GitHubRateLimited) as caught:
        client.create_issue_comment(REPO, 1, "b", installation_id=INSTALLATION)
    assert caught.value.retry_after == retry_after


def test_transport_failure_is_unavailable(clock: Clock) -> None:
    """A request that never got an answer raises `GitHubUnavailable` with status 0."""

    def fail(request: httpx.Request) -> httpx.Response:
        msg = "down"
        raise httpx.ConnectError(msg, request=request)

    http = httpx.Client(transport=httpx.MockTransport(fail))
    down = GitHubAppClient(app_id=1, private_key=PRIVATE_PEM, client=http, clock=clock)
    with pytest.raises(GitHubUnavailable) as caught:
        down.installation_token(1)
    assert caught.value.status_code == 0


def test_failure_log_holds_no_token(client: GitHubAppClient, github: GitHub, caplog: pytest.LogCaptureFixture) -> None:
    """The failure log line names the call and status, never a credential."""
    github.on("POST", f"/repos/{REPO}/issues/1/comments", 404, {"message": "Not Found"})
    with caplog.at_level(logging.WARNING, logger="webbpulse.integrations.github"), pytest.raises(GitHubNotFound):
        client.create_issue_comment(REPO, 1, "b", installation_id=INSTALLATION)
    (record,) = caplog.records
    assert record.__dict__["status"] == 404
    rendered = record.getMessage() + repr(record.__dict__)
    assert "ghs_token" not in rendered
    assert "Bearer" not in rendered


def test_api_url_override_and_owned_client_closed(clock: Clock) -> None:
    """A GitHub Enterprise root is honoured and an owned client closes on exit."""
    with GitHubAppClient(app_id=1, private_key=PRIVATE_PEM, api_url="https://ghe.example.com/api/v3/") as owned:
        assert repr(owned) == (
            "GitHubAppClient(app_id='1', installation_id=None, api_url='https://ghe.example.com/api/v3')"
        )
        inner = owned._client
    assert inner.is_closed


def test_supplied_client_left_open(client: GitHubAppClient) -> None:
    """Closing never closes an `httpx.Client` the caller handed in."""
    client.close()
    assert not client._client.is_closed


def _pkcs1_pem() -> str:
    """A fresh RSA private key in the traditional PKCS#1 `RSA PRIVATE KEY` form."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()


class FakeSecrets:
    """A Secrets Manager stand-in answering one JSON secret."""

    def __init__(self, payload: dict[str, Any]) -> None:
        """Hold the secret's JSON object."""
        self.payload = payload
        self.reads = 0

    def get_secret_value(self, SecretId: str) -> dict[str, Any]:
        """Answer the payload as a secret string."""
        self.reads += 1
        return {"SecretString": json.dumps(self.payload)}


def _standupless_secret() -> dict[str, Any]:
    """An `app` secret keyed exactly as Standupless staging stores it."""
    return {
        "SECRET_KEY": "unrelated",
        "GITHUB_APP_ID": "12345",
        "GITHUB_CLIENT_ID": "Iv1.abc",
        "GITHUB_CLIENT_SECRET": "client-secret-value",
        "GITHUB_PRIVATE_KEY": PRIVATE_PEM,
        "GITHUB_WEBHOOK_SECRET": "webhook-secret-value",
    }


def test_settings_load_from_the_app_secret() -> None:
    """The Standupless secret shape loads with no migration and no pinned installation."""
    settings = load_github_app_settings("arn:secret", environ={}, client=FakeSecrets(_standupless_secret()))
    assert settings.app_id == "12345"
    assert settings.private_key.get_secret_value() == PRIVATE_PEM
    assert settings.installation_id is None
    assert settings.client_id == "Iv1.abc"
    assert settings.client_secret is not None
    assert settings.client_secret.get_secret_value() == "client-secret-value"
    assert settings.webhook_secret is not None
    assert settings.webhook_secret.get_secret_value() == "webhook-secret-value"


def test_settings_repr_masks_every_secret() -> None:
    """No secret value appears in the settings repr or str."""
    settings = load_github_app_settings("arn:secret", environ={}, client=FakeSecrets(_standupless_secret()))
    rendered = repr(settings) + str(settings)
    for value in ("client-secret-value", "webhook-secret-value", "PRIVATE KEY"):
        assert value not in rendered
    assert "12345" in rendered


def test_settings_environment_wins_per_key() -> None:
    """An environment value overrides the secret for its key alone, in any case."""
    secret = FakeSecrets(_standupless_secret())
    environ = {"GITHUB_APP_INSTALLATION_ID": "77", "github_client_id": "Iv1.local", "GITHUB_WEBHOOK_SECRET": ""}
    settings = load_github_app_settings("arn:secret", environ=environ, client=secret)
    assert settings.installation_id == 77
    assert settings.client_id == "Iv1.local"
    assert settings.webhook_secret is not None
    assert settings.webhook_secret.get_secret_value() == "webhook-secret-value"
    assert settings.app_id == "12345"


def test_settings_without_an_arn_read_only_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no ARN the environment alone configures the App."""
    monkeypatch.delenv("APP_SECRETS_ARN", raising=False)
    settings = load_github_app_settings(environ={"GITHUB_APP_ID": "9", "GITHUB_PRIVATE_KEY": PRIVATE_PEM})
    assert settings.app_id == "9"


def test_settings_accept_a_pkcs1_key_and_the_client_signs_with_it() -> None:
    """A PKCS#1 key is accepted as readily as PKCS#8, and signs."""
    pem = _pkcs1_pem()
    assert "BEGIN RSA PRIVATE KEY" in pem
    settings = load_github_app_settings(environ={"GITHUB_APP_ID": "9", "GITHUB_PRIVATE_KEY": pem}, secret_arn="")
    with GitHubAppClient.from_settings(settings) as app:
        assert jwt.get_unverified_header(app.app_jwt())["alg"] == "RS256"


@pytest.mark.parametrize("missing", ["GITHUB_APP_ID", "GITHUB_PRIVATE_KEY"])
def test_settings_missing_required_key(missing: str) -> None:
    """A missing required key raises `GitHubNotConfigured` naming it."""
    payload = _standupless_secret()
    del payload[missing]
    with pytest.raises(GitHubNotConfigured, match=missing):
        load_github_app_settings("arn:secret", environ={}, client=FakeSecrets(payload))


def test_settings_invalid_values_name_the_key_not_the_value() -> None:
    """A malformed key or installation id is refused without echoing the value."""
    environ = {"GITHUB_APP_ID": "1", "GITHUB_PRIVATE_KEY": "not-a-pem-secret", "GITHUB_APP_INSTALLATION_ID": "abc"}
    with pytest.raises(GitHubNotConfigured) as caught:
        load_github_app_settings(environ=environ, secret_arn="")
    message = str(caught.value)
    assert "GITHUB_PRIVATE_KEY" in message
    assert "GITHUB_APP_INSTALLATION_ID" in message
    assert "not-a-pem-secret" not in message
    assert caught.value.__cause__ is None


def test_from_settings_pins_the_installation(github: GitHub, clock: Clock) -> None:
    """A pinned installation serves repository calls with no lookup."""
    settings = GitHubAppSettings.model_validate(
        {"GITHUB_APP_ID": "1", "GITHUB_PRIVATE_KEY": PRIVATE_PEM, "GITHUB_APP_INSTALLATION_ID": "55"}
    )
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    pinned = GitHubAppClient.from_settings(settings, client=http, clock=clock)
    github.on("POST", f"/repos/{REPO}/issues/3/comments", 201, {"id": 1})
    pinned.create_issue_comment(REPO, 3, "b")
    assert [r.url.path for r in github.requests] == [
        "/app/installations/55/access_tokens",
        f"/repos/{REPO}/issues/3/comments",
    ]
    assert "55" in repr(pinned)


def test_repository_installation_lookup_is_cached(client: GitHubAppClient, github: GitHub) -> None:
    """Without a pin the installation is looked up once per repository with the App JWT."""
    github.on("GET", f"/repos/{REPO}/installation", 200, {"id": 314})
    github.on("POST", f"/repos/{REPO}/statuses/{SHA}", 201, {"id": 1, "state": "success", "context": "c"})
    github.on("POST", f"/repos/{REPO.upper()}/statuses/{SHA}", 201, {"id": 2, "state": "success", "context": "c"})
    client.create_commit_status(REPO, SHA, state="success", context="c")
    client.create_commit_status(REPO.upper(), SHA, state="success", context="c")
    paths = [r.url.path for r in github.requests]
    assert paths.count(f"/repos/{REPO}/installation") == 1
    assert paths.count("/app/installations/314/access_tokens") == 1
    lookup = next(r for r in github.requests if r.url.path.endswith("/installation"))
    assert lookup.method == "GET"
    assert lookup.headers["authorization"].startswith("Bearer ey")


def test_repository_installation_not_found(client: GitHubAppClient, github: GitHub) -> None:
    """A repository the App is not installed on raises `GitHubNotFound` before any write."""
    with pytest.raises(GitHubNotFound):
        client.create_issue_comment(REPO, 1, "b")
    assert [r.url.path for r in github.requests] == [f"/repos/{REPO}/installation"]


def test_stale_lookup_is_forgotten_when_its_installation_is_gone(client: GitHubAppClient, github: GitHub) -> None:
    """A looked-up installation whose token exchange 404s is looked up again next time."""
    github.on("GET", f"/repos/{REPO}/installation", 200, {"id": 314})
    original = github.handler

    def gone(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app/installations/314/access_tokens":
            github.requests.append(request)
            return httpx.Response(404, json={"message": "Not Found"})
        return original(request)

    client._client = httpx.Client(transport=httpx.MockTransport(gone))
    with pytest.raises(GitHubNotFound):
        client.create_issue_comment(REPO, 1, "b")
    github.on("GET", f"/repos/{REPO}/installation", 200, {"id": 315})
    github.on("POST", f"/repos/{REPO}/issues/1/comments", 201, {"id": 2})
    client.create_issue_comment(REPO, 1, "b")
    assert [r.url.path for r in github.requests].count(f"/repos/{REPO}/installation") == 2
    assert github.requests[-2].url.path == "/app/installations/315/access_tokens"


def _conversion_body() -> dict[str, Any]:
    """GitHub's answer to a manifest conversion, trimmed to the fields read."""
    return {
        "id": 1001,
        "slug": "standupless-staging",
        "name": "Standupless (staging)",
        "html_url": "https://github.com/apps/standupless-staging",
        "owner": {"login": "WebbPulse", "type": "Organization"},
        "client_id": "Iv1.new",
        "client_secret": "fresh-client-secret",
        "webhook_secret": "fresh-webhook-secret",
        "pem": PRIVATE_PEM,
    }


def test_convert_manifest_code_is_unauthenticated_and_typed() -> None:
    """The conversion posts with no Authorization header and answers the new App."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json=_conversion_body())

    http = httpx.Client(transport=httpx.MockTransport(answer))
    app = convert_manifest_code("abc123-_X", client=http)
    (request,) = seen
    assert request.method == "POST"
    assert str(request.url) == "https://api.github.com/app-manifests/abc123-_X/conversions"
    assert "authorization" not in request.headers
    assert request.headers["accept"] == "application/vnd.github+json"
    assert (app.id, app.slug, app.name, app.owner_login, app.client_id) == (
        1001,
        "standupless-staging",
        "Standupless (staging)",
        "WebbPulse",
        "Iv1.new",
    )
    assert app.html_url == "https://github.com/apps/standupless-staging"
    assert app.pem.get_secret_value() == PRIVATE_PEM
    assert app.client_secret.get_secret_value() == "fresh-client-secret"
    assert app.webhook_secret is not None
    assert app.webhook_secret.get_secret_value() == "fresh-webhook-secret"
    rendered = repr(app)
    for secret in ("fresh-client-secret", "fresh-webhook-secret", "PRIVATE KEY"):
        assert secret not in rendered
    assert not http.is_closed


def test_manifest_conversion_maps_to_app_secret_keys() -> None:
    """The conversion hands back exactly the standard app secret keys, webhook secret included when set."""
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(201, json=_conversion_body())))
    values = convert_manifest_code("abc", client=http).app_secret_values()
    assert values == {
        "GITHUB_APP_ID": "1001",
        "GITHUB_PRIVATE_KEY": PRIVATE_PEM,
        "GITHUB_CLIENT_ID": "Iv1.new",
        "GITHUB_CLIENT_SECRET": "fresh-client-secret",
        "GITHUB_WEBHOOK_SECRET": "fresh-webhook-secret",
    }


def test_convert_manifest_code_errors() -> None:
    """A spent code maps to its error, a malformed one is refused, and no App is an error."""
    spent = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(404, json={"message": "Not Found"})))
    with pytest.raises(GitHubNotFound):
        convert_manifest_code("used", client=spent)
    with pytest.raises(ValueError, match="code"):
        convert_manifest_code("../app/installations")
    empty = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(201, json={"id": 1})))
    with pytest.raises(GitHubError, match="no App"):
        convert_manifest_code("abc", client=empty)


@pytest.fixture
def sleeps() -> list[float]:
    """Every backoff wait a retrying client asked for."""
    return []


@pytest.fixture
def reader(github: GitHub, clock: Clock, sleeps: list[float]) -> GitHubAppClient:
    """A client over the scripted GitHub whose backoff waits are recorded, not slept."""
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    return GitHubAppClient(
        app_id=12345,
        private_key=PRIVATE_PEM,
        installation_id=INSTALLATION,
        client=http,
        clock=clock,
        sleep=sleeps.append,
    )


def test_get_commit_is_typed(reader: GitHubAppClient, github: GitHub) -> None:
    """A commit read answers its message and parents in order, with the installation token."""
    github.on(
        "GET",
        f"/repos/{REPO}/commits/{SHA}",
        200,
        {
            "sha": SHA,
            "html_url": "https://github.com/c",
            "commit": {"message": "Merge b into a"},
            "parents": [{"sha": "b" * 40}, {"sha": "c" * 40}],
        },
    )
    commit = reader.get_commit(REPO, SHA)
    assert commit == Commit(
        sha=SHA, message="Merge b into a", parents=("b" * 40, "c" * 40), html_url="https://github.com/c"
    )
    (request,) = github.api_requests()
    assert request.headers["authorization"] == "Bearer ghs_token1"
    assert str(request.url).startswith(f"https://api.github.com/repos/{REPO}/commits/")


def test_compare_commits_quotes_a_branch_with_a_slash(reader: GitHubAppClient, github: GitHub) -> None:
    """The comparison names both refs in one segment and answers the status and counts."""
    github.on(
        "GET",
        f"/repos/{REPO}/compare/feature/x...{SHA}",
        200,
        {"status": "behind", "ahead_by": 0, "behind_by": 3, "total_commits": 0},
    )
    compared = reader.compare_commits(REPO, "feature/x", SHA)
    assert compared == CommitComparison(status="behind", ahead_by=0, behind_by=3, total_commits=0)


def test_get_pull_request_is_typed(reader: GitHubAppClient, github: GitHub) -> None:
    """A pull request read answers its head, merge state and merge commit."""
    github.on(
        "GET",
        f"/repos/{REPO}/pulls/7",
        200,
        {
            "number": 7,
            "state": "open",
            "html_url": "https://github.com/p/7",
            "head": {"sha": SHA, "ref": "feature"},
            "base": {"ref": "main"},
            "merge_commit_sha": "d" * 40,
            "mergeable": True,
            "merged_at": None,
            "draft": False,
        },
    )
    pull = reader.get_pull_request(REPO, 7)
    assert pull == PullRequest(
        number=7,
        state="open",
        html_url="https://github.com/p/7",
        head_sha=SHA,
        head_ref="feature",
        base_ref="main",
        merge_commit_sha="d" * 40,
        mergeable=True,
        merged_at=None,
        draft=False,
    )


def test_pull_request_mergeable_unknown_is_none(reader: GitHubAppClient, github: GitHub) -> None:
    """A merge GitHub is still computing reads as `None`, never False."""
    github.on(
        "GET", f"/repos/{REPO}/pulls/7", 200, {"number": 7, "mergeable": None, "merged_at": "2026-09-01T00:00:00Z"}
    )
    pull = reader.get_pull_request(REPO, 7)
    assert pull.mergeable is None
    assert pull.merged_at == datetime(2026, 9, 1, tzinfo=UTC)


def _paged(total: int, make: Callable[[int], Any], key: str | None = None) -> Callable[[httpx.Request], httpx.Response]:
    """A listing route answering `total` items in pages of `per_page`."""

    def answer(request: httpx.Request) -> httpx.Response:
        page, size = int(request.url.params["page"]), int(request.url.params["per_page"])
        items = [make(i) for i in range((page - 1) * size, min(page * size, total))]
        return httpx.Response(200, json={"total_count": total, key: items} if key else items)

    return answer


def test_listings_page_until_a_short_page(reader: GitHubAppClient, github: GitHub) -> None:
    """A listing follows full pages of 100 and stops at the first short one."""
    github.routes[("GET", f"/repos/{REPO}/pulls/7/files")] = _paged(
        230, lambda i: {"filename": f"f{i}", "status": "renamed", "previous_filename": f"old{i}"}
    )
    files = reader.list_pull_request_files(REPO, 7)
    assert len(files) == 230
    assert files[0] == PullRequestFile(filename="f0", status="renamed", previous_filename="old0")
    assert [r.url.params["page"] for r in github.api_requests()] == ["1", "2", "3"]
    assert all(r.url.params["per_page"] == "100" for r in github.api_requests())


def test_listings_stop_at_max_pages(reader: GitHubAppClient, github: GitHub) -> None:
    """A listing reads no more than `max_pages` pages, so a caller can tell a capped listing by its length."""
    github.routes[("GET", f"/repos/{REPO}/pulls/7/commits")] = _paged(
        1000, lambda i: {"sha": f"{i:040x}", "commit": {"message": "m"}, "parents": []}
    )
    commits = reader.list_pull_request_commits(REPO, 7, max_pages=2)
    assert len(commits) == 200
    assert commits[1].sha == f"{1:040x}"
    assert len(github.api_requests()) == 2
    with pytest.raises(ValueError, match="max_pages"):
        reader.list_pull_request_commits(REPO, 7, max_pages=0)


def test_list_check_runs_filters_and_types(reader: GitHubAppClient, github: GitHub) -> None:
    """The check run listing passes its filters and reads the runs out of their envelope."""
    github.routes[("GET", f"/repos/{REPO}/commits/{SHA}/check-runs")] = _paged(
        2,
        lambda i: {
            "id": i + 1,
            "name": "webbpulse-terraform",
            "status": "completed",
            "conclusion": "success",
            "html_url": "u",
            "head_sha": SHA,
            "external_id": "run-1" if i else "",
            "app": {"id": 12345},
        },
        key="check_runs",
    )
    runs = reader.list_check_runs(REPO, SHA, check_name="webbpulse-terraform", app_id=12345, latest=False)
    assert runs[1] == CheckRun(
        id=2,
        status="completed",
        conclusion="success",
        html_url="u",
        name="webbpulse-terraform",
        head_sha=SHA,
        external_id="run-1",
        app_id=12345,
    )
    assert runs[0].external_id is None
    params = github.api_requests()[0].url.params
    assert (params["filter"], params["check_name"], params["app_id"]) == ("all", "webbpulse-terraform", "12345")


def test_list_issue_comments_carries_body_and_author(reader: GitHubAppClient, github: GitHub) -> None:
    """Comments come back with their body and author type, so an App can find its own."""
    github.routes[("GET", f"/repos/{REPO}/issues/7/comments")] = _paged(
        1, lambda i: {"id": 5, "html_url": "u", "body": "<!-- m -->", "user": {"login": "app[bot]", "type": "Bot"}}
    )
    assert reader.list_issue_comments(REPO, 7) == [
        IssueComment(id=5, html_url="u", body="<!-- m -->", user_login="app[bot]", user_type="Bot")
    ]


def test_list_commit_pull_requests(reader: GitHubAppClient, github: GitHub) -> None:
    """The pull requests of a commit read as `PullRequest` records."""
    github.routes[("GET", f"/repos/{REPO}/commits/{SHA}/pulls")] = _paged(
        1, lambda i: {"number": 3, "merge_commit_sha": SHA, "merged_at": "2026-09-01T00:00:00Z", "html_url": "u"}
    )
    (pull,) = reader.list_commit_pull_requests(REPO, SHA)
    assert (pull.number, pull.merge_commit_sha, pull.html_url) == (3, SHA, "u")
    assert pull.merged_at is not None


def test_list_tags_names_each_commit(reader: GitHubAppClient, github: GitHub) -> None:
    """Tags come back with their commit, skipping any entry missing either."""
    github.on(
        "GET",
        f"/repos/{REPO}/tags",
        200,
        [{"name": "v1.0.0", "commit": {"sha": SHA}}, {"name": "broken", "commit": {}}],
    )
    assert reader.list_tags(REPO) == [Tag(name="v1.0.0", sha=SHA)]


def test_releases_are_typed_with_assets(reader: GitHubAppClient, github: GitHub) -> None:
    """Releases list and read by tag with their assets."""
    release = {
        "id": 9,
        "tag_name": "v1.0.0",
        "name": "1.0.0",
        "draft": False,
        "prerelease": True,
        "html_url": "u",
        "assets": [{"id": 11, "name": "a.zip", "size": 3, "content_type": "application/zip"}],
    }
    github.on("GET", f"/repos/{REPO}/releases", 200, [release])
    github.on("GET", f"/repos/{REPO}/releases/tags/v1.0.0", 200, release)
    expected = Release(
        id=9,
        tag_name="v1.0.0",
        name="1.0.0",
        draft=False,
        prerelease=True,
        html_url="u",
        assets=(ReleaseAsset(id=11, name="a.zip", size=3, content_type="application/zip"),),
    )
    assert reader.list_releases(REPO) == [expected]
    assert reader.get_release_by_tag(REPO, "v1.0.0") == expected


def test_missing_release_is_not_found(reader: GitHubAppClient) -> None:
    """A tag with no release raises `GitHubNotFound`, and a 404 is not retried."""
    with pytest.raises(GitHubNotFound):
        reader.get_release_by_tag(REPO, "v9.9.9")


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.get_commit(REPO, "../../x"),
        lambda c: c.compare_commits(REPO, "main", "a b"),
        lambda c: c.get_release_by_tag(REPO, ""),
        lambda c: c.list_check_runs(REPO, "/main"),
        lambda c: c.list_commit_pull_requests(REPO, "main"),
        lambda c: c.get_pull_request(REPO, 0),
    ],
    ids=["dotdot", "space", "empty", "leading-slash", "not-a-sha", "zero"],
)
def test_read_inputs_are_validated(
    reader: GitHubAppClient, github: GitHub, call: Callable[[GitHubAppClient], Any]
) -> None:
    """Refs and numbers that could escape their path segment are refused before any call."""
    with pytest.raises(ValueError):
        call(reader)
    assert github.requests == []


def test_reads_retry_an_unavailable_github_with_backoff(
    reader: GitHubAppClient, github: GitHub, sleeps: list[float]
) -> None:
    """A 5xx is retried with doubling waits, and success on the last attempt is returned."""
    answers = iter([httpx.Response(502), httpx.Response(503), httpx.Response(200, json={"number": 7})])
    github.routes[("GET", f"/repos/{REPO}/pulls/7")] = lambda _: next(answers)
    assert reader.get_pull_request(REPO, 7).number == 7
    assert sleeps == [0.5, 1.0]


def test_reads_give_up_after_the_last_attempt(reader: GitHubAppClient, github: GitHub, sleeps: list[float]) -> None:
    """A GitHub that stays down raises `GitHubUnavailable` after three attempts."""
    github.on("GET", f"/repos/{REPO}/pulls/7", 500, {"message": "boom"})
    with pytest.raises(GitHubUnavailable):
        reader.get_pull_request(REPO, 7)
    assert len(github.api_requests()) == 3
    assert len(sleeps) == 2


def test_reads_remint_a_refused_token(reader: GitHubAppClient, github: GitHub) -> None:
    """A 401 drops the cached token and the retry runs with a fresh one."""
    answers = iter([httpx.Response(401, json={"message": "Bad credentials"}), httpx.Response(200, json={"number": 7})])
    github.routes[("GET", f"/repos/{REPO}/pulls/7")] = lambda _: next(answers)
    assert reader.get_pull_request(REPO, 7).number == 7
    tokens = [r.headers["authorization"] for r in github.api_requests()]
    assert tokens == ["Bearer ghs_token1", "Bearer ghs_token2"]


@pytest.mark.parametrize("status", [403, 404, 422, 429])
def test_reads_do_not_retry_a_refusal(
    reader: GitHubAppClient, github: GitHub, sleeps: list[float], status: int
) -> None:
    """A refusal that another attempt cannot fix is raised at once."""
    github.on("GET", f"/repos/{REPO}/pulls/7", status, {"message": "no"})
    with pytest.raises(GitHubError):
        reader.get_pull_request(REPO, 7)
    assert len(github.api_requests()) == 1
    assert sleeps == []


def test_reads_resolve_the_repository_installation(github: GitHub, clock: Clock) -> None:
    """Without a pinned installation, a read runs as the installation GitHub reports for the repository."""
    github.on("GET", f"/repos/{REPO}/installation", 200, {"id": 77})
    github.on("GET", f"/repos/{REPO}/tags", 200, [])
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    unpinned = GitHubAppClient(app_id=1, private_key=PRIVATE_PEM, client=http, clock=clock)
    assert unpinned.list_tags(REPO) == []
    minted = [r for r in github.requests if r.url.path.endswith("/access_tokens")]
    assert [r.url.path for r in minted] == ["/app/installations/77/access_tokens"]


CODELOAD = "https://codeload.github.com/WebbPulse/example/legacy.tar.gz/signed?token=signed-secret"


def _archive_routes(github: GitHub, payload: bytes, location: str = CODELOAD) -> None:
    """GitHub redirecting the archive to `location`, and codeload answering `payload`."""
    github.on("GET", f"/repos/{REPO}/tarball/{SHA}", 302, None, location=location)
    github.routes[("GET", urlsplit(location).path)] = lambda _: httpx.Response(200, content=payload)


def test_download_tarball_follows_codeload_without_the_token(
    reader: GitHubAppClient, github: GitHub, tmp_path: Path
) -> None:
    """The archive is fetched from codeload with no Authorization header, and hashed as written."""
    payload = b"archive-bytes" * 100
    _archive_routes(github, payload)
    target = tmp_path / "a.tar.gz"
    downloaded = reader.download_tarball(REPO, SHA, target, max_bytes=10_000)
    assert downloaded == Download(size=len(payload), sha256=hashlib.sha256(payload).hexdigest())
    assert target.read_bytes() == payload
    api, archive = github.api_requests()
    assert api.headers["authorization"] == "Bearer ghs_token1"
    assert archive.url.host == "codeload.github.com"
    assert "authorization" not in archive.headers


def test_download_refuses_an_unexpected_redirect(reader: GitHubAppClient, github: GitHub, tmp_path: Path) -> None:
    """A redirect to any host but codeload is refused before anything is fetched from it."""
    _archive_routes(github, b"x", location="https://evil.example.com/a.tar.gz")
    with pytest.raises(GitHubError, match="unexpected host") as caught:
        reader.download_tarball(REPO, SHA, tmp_path / "a", max_bytes=10)
    assert "evil" not in str(caught.value)
    assert [r.url.host for r in github.api_requests()] == ["api.github.com"]


def test_download_refuses_past_max_bytes(reader: GitHubAppClient, github: GitHub, tmp_path: Path) -> None:
    """An archive larger than the limit raises `GitHubDownloadTooLarge` and is not retried."""
    _archive_routes(github, b"x" * 50)
    with pytest.raises(GitHubDownloadTooLarge):
        reader.download_tarball(REPO, SHA, tmp_path / "a", max_bytes=10)
    assert len(github.api_requests()) == 2


def test_download_retries_a_failed_codeload(
    reader: GitHubAppClient, github: GitHub, tmp_path: Path, sleeps: list[float]
) -> None:
    """A codeload 5xx retries the whole download, asking the API for a fresh redirect."""
    github.on("GET", f"/repos/{REPO}/tarball/{SHA}", 302, None, location=CODELOAD)
    answers = iter([httpx.Response(503), httpx.Response(200, content=b"ok")])
    github.routes[("GET", urlsplit(CODELOAD).path)] = lambda _: next(answers)
    assert reader.download_tarball(REPO, SHA, tmp_path / "a", max_bytes=10).size == 2
    assert len(github.api_requests()) == 4
    assert sleeps == [0.5]


def test_download_failure_never_names_the_signed_url(
    reader: GitHubAppClient, github: GitHub, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Neither the error nor the log carries the signed codeload URL or a token."""
    github.on("GET", f"/repos/{REPO}/tarball/{SHA}", 302, None, location=CODELOAD)
    github.routes[("GET", urlsplit(CODELOAD).path)] = lambda _: httpx.Response(404, json={"message": "gone"})
    with (
        caplog.at_level(logging.WARNING, logger="webbpulse.integrations.github"),
        pytest.raises(GitHubNotFound) as caught,
    ):
        reader.download_tarball(REPO, SHA, tmp_path / "a", max_bytes=10)
    rendered = (
        str(caught.value) + caught.value.path + "".join(r.getMessage() + repr(r.__dict__) for r in caplog.records)
    )
    assert "signed-secret" not in rendered
    assert "ghs_token" not in rendered


def test_download_release_asset_asks_for_the_bytes(reader: GitHubAppClient, github: GitHub, tmp_path: Path) -> None:
    """An asset is requested as octet-stream and followed to GitHub's asset host."""
    location = "https://release-assets.githubusercontent.com/github-production-release-asset/1?sig=secret"
    github.on("GET", f"/repos/{REPO}/releases/assets/11", 302, None, location=location)
    github.routes[("GET", urlsplit(location).path)] = lambda _: httpx.Response(200, content=b"zip")
    downloaded = reader.download_release_asset(REPO, 11, tmp_path / "a.zip", max_bytes=10)
    assert downloaded.sha256 == hashlib.sha256(b"zip").hexdigest()
    api, _ = github.api_requests()
    assert api.headers["accept"] == "application/octet-stream"


def test_download_release_asset_answered_directly(reader: GitHubAppClient, github: GitHub, tmp_path: Path) -> None:
    """GitHub may stream an asset itself rather than redirect, and that is written too."""
    github.routes[("GET", f"/repos/{REPO}/releases/assets/11")] = lambda _: httpx.Response(200, content=b"zip")
    assert reader.download_release_asset(REPO, 11, tmp_path / "a.zip", max_bytes=10).size == 3


def test_download_needs_a_positive_limit(reader: GitHubAppClient, tmp_path: Path) -> None:
    """A zero byte limit is refused before any call."""
    with pytest.raises(ValueError, match="max_bytes"):
        reader.download_tarball(REPO, SHA, tmp_path / "a", max_bytes=0)


def test_read_attempts_must_be_positive() -> None:
    """A client that would never try is refused at construction."""
    with pytest.raises(ValueError, match="read_attempts"):
        GitHubAppClient(app_id=1, private_key=PRIVATE_PEM, read_attempts=0)


def test_installation_access_token_reports_the_expiry_and_reuses_the_cache(
    client: GitHubAppClient, github: GitHub
) -> None:
    """The token comes back with GitHub's expiry, and a second call inside the hour reuses it."""
    first = client.installation_access_token(INSTALLATION)
    second = client.installation_access_token(INSTALLATION)

    assert first == InstallationToken(token="ghs_token1", expires_at=NOW + 3600)
    assert second == first
    assert github.minted == 1
    assert client.installation_token(INSTALLATION) == "ghs_token1"


def test_organization_installation_reads_with_the_app_jwt(client: GitHubAppClient, github: GitHub) -> None:
    """The org lookup is one App-JWT call answering the installation id."""
    github.on("GET", "/orgs/WebbPulse/installation", body={"id": 77})

    assert client.organization_installation("WebbPulse") == 77
    (request,) = github.requests
    claims = jwt.decode(
        request.headers["Authorization"].removeprefix("Bearer "),
        PUBLIC_PEM,
        algorithms=["RS256"],
        options={"verify_exp": False, "verify_iat": False},
    )
    assert claims["iss"] == "12345"


def test_organization_installation_maps_an_uninstalled_org_to_not_found(client: GitHubAppClient) -> None:
    """An org without the App installed raises `GitHubNotFound`."""
    with pytest.raises(GitHubNotFound):
        client.organization_installation("WebbPulse")


@pytest.mark.parametrize("organization", ["", "-leading", "Web/bPulse", "a" * 40, "../x"])
def test_organization_installation_refuses_a_bad_login(client: GitHubAppClient, organization: str) -> None:
    """A login that could escape its path segment is refused before any call."""
    with pytest.raises(ValueError, match="organization"):
        client.organization_installation(organization)


def _issue_body(number: int, **overrides: Any) -> dict[str, Any]:
    """An issue object as GitHub answers it."""
    body: dict[str, Any] = {
        "id": 1000 + number,
        "number": number,
        "title": f"Issue {number}",
        "state": "open",
        "html_url": f"https://github.com/{REPO}/issues/{number}",
        "body": "Details",
        "labels": [{"id": 7, "name": "bug", "color": "d73a4a", "description": "Something is broken"}],
        "assignees": [{"login": "octocat"}],
        "user": {"login": "reporter"},
        "state_reason": None,
        "created_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-02T00:00:00Z",
        "closed_at": None,
    }
    body.update(overrides)
    return body


def test_create_issue_sends_its_fields_and_answers_a_typed_issue(client: GitHubAppClient, github: GitHub) -> None:
    """An issue opens with its title, body, labels and assignees and reads back as `Issue`."""
    github.on("POST", f"/repos/{REPO}/issues", 201, _issue_body(5))
    issue = client.create_issue(
        REPO, title="Issue 5", body="Details", labels=["bug"], assignees=["octocat"], installation_id=INSTALLATION
    )
    assert issue == Issue(
        number=5,
        title="Issue 5",
        state="open",
        html_url=f"https://github.com/{REPO}/issues/5",
        id=1005,
        body="Details",
        labels=(Label(name="bug", color="d73a4a", description="Something is broken", id=7),),
        assignees=("octocat",),
        user_login="reporter",
        state_reason=None,
        pull_request=False,
        created_at=datetime(2026, 12, 1, tzinfo=UTC),
        updated_at=datetime(2026, 12, 2, tzinfo=UTC),
        closed_at=None,
    )
    (request,) = github.api_requests()
    assert _body(request) == {"title": "Issue 5", "body": "Details", "labels": ["bug"], "assignees": ["octocat"]}
    assert request.headers["authorization"] == "Bearer ghs_token1"


def test_create_issue_leaves_out_what_is_not_given(client: GitHubAppClient, github: GitHub) -> None:
    """A bare issue sends only its title."""
    github.on("POST", f"/repos/{REPO}/issues", 201, {"number": 6})
    issue = client.create_issue(REPO, title="Only a title", installation_id=INSTALLATION)
    assert (issue.number, issue.labels, issue.assignees, issue.body) == (6, (), (), "")
    assert _body(github.api_requests()[0]) == {"title": "Only a title"}


def test_update_issue_sends_only_the_fields_given(client: GitHubAppClient, github: GitHub) -> None:
    """A close sends its state and reason, and an empty label set clears the labels."""
    closed = _issue_body(5, state="closed", state_reason="not_planned", labels=[], closed_at="2026-12-03T00:00:00Z")
    github.on("PATCH", f"/repos/{REPO}/issues/5", 200, closed)
    issue = client.update_issue(REPO, 5, state="closed", state_reason="not_planned", labels=[], installation_id=1)
    assert (issue.state, issue.state_reason, issue.labels) == ("closed", "not_planned", ())
    assert issue.closed_at == datetime(2026, 12, 3, tzinfo=UTC)
    assert _body(github.api_requests()[0]) == {"state": "closed", "state_reason": "not_planned", "labels": []}


def test_update_issue_with_title_body_and_assignees(client: GitHubAppClient, github: GitHub) -> None:
    """Text edits and a new assignee set are sent as given."""
    github.on("PATCH", f"/repos/{REPO}/issues/5", 200, _issue_body(5))
    client.update_issue(REPO, "5", title="New", body="", assignees=["a", "b"], installation_id=1)
    assert _body(github.api_requests()[0]) == {"title": "New", "body": "", "assignees": ["a", "b"]}


def test_update_issue_with_nothing_to_change_is_refused(client: GitHubAppClient, github: GitHub) -> None:
    """An update naming no field never reaches GitHub."""
    with pytest.raises(ValueError, match="at least one field"):
        client.update_issue(REPO, 5, installation_id=1)
    assert github.requests == []


def test_get_issue_marks_a_pull_request(reader: GitHubAppClient, github: GitHub) -> None:
    """The issues API answers pull requests too, and they read with `pull_request` set."""
    github.on("GET", f"/repos/{REPO}/issues/9", 200, _issue_body(9, pull_request={"url": "u"}))
    issue = reader.get_issue(REPO, 9)
    assert issue.pull_request is True
    assert issue.number == 9


def test_get_issue_not_found(reader: GitHubAppClient, sleeps: list[float]) -> None:
    """A missing issue raises `GitHubNotFound` without a retry."""
    with pytest.raises(GitHubNotFound):
        reader.get_issue(REPO, 404)
    assert sleeps == []


def test_list_issues_filters_and_reads_lazily(reader: GitHubAppClient, github: GitHub) -> None:
    """The listing sends its filters and reads each page only once the last one is spent."""
    github.routes[("GET", f"/repos/{REPO}/issues")] = _paged(150, lambda i: _issue_body(i + 1))
    since = datetime(2026, 12, 1, 9, 30, tzinfo=UTC)
    issues = reader.list_issues(REPO, state="all", labels=["bug", "p1"], since=since)
    assert github.requests == []
    first = next(issues)
    assert first.number == 1
    assert len(github.api_requests()) == 1
    rest = list(issues)
    assert [issue.number for issue in rest][-1] == 150
    assert len(rest) == 149
    pages = github.api_requests()
    assert [r.url.params["page"] for r in pages] == ["1", "2"]
    params = pages[0].url.params
    assert (params["state"], params["labels"], params["since"]) == ("all", "bug,p1", "2026-12-01T09:30:00Z")


def test_list_issues_defaults_to_open_and_stops_at_max_pages(reader: GitHubAppClient, github: GitHub) -> None:
    """With no filters only open issues are asked for, and no more than `max_pages` pages are read."""
    github.routes[("GET", f"/repos/{REPO}/issues")] = _paged(1000, lambda i: _issue_body(i + 1))
    assert len(list(reader.list_issues(REPO, max_pages=2))) == 200
    requests = github.api_requests()
    assert len(requests) == 2
    assert requests[0].url.params["state"] == "open"
    assert "labels" not in requests[0].url.params
    assert "since" not in requests[0].url.params


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda c: c.list_issues(REPO, max_pages=0), "max_pages"),
        (lambda c: c.list_issues(REPO, since=datetime(2026, 12, 1)), "timezone-aware"),
        (lambda c: c.list_issues("../x"), "repository"),
    ],
)
def test_list_issues_refuses_bad_input_before_iterating(
    reader: GitHubAppClient, github: GitHub, call: Callable[[GitHubAppClient], Any], error: str
) -> None:
    """A bad bound, a naive instant or a malformed repository raise at the call, not on first use."""
    with pytest.raises(ValueError, match=error):
        call(reader)
    assert github.requests == []


def test_list_issues_converts_since_to_utc(reader: GitHubAppClient, github: GitHub) -> None:
    """An aware instant in another zone is sent as its UTC equivalent."""
    github.routes[("GET", f"/repos/{REPO}/issues")] = _paged(0, lambda i: {})
    eastern = datetime(2026, 11, 30, 23, 30, tzinfo=timezone(timedelta(hours=-5)))
    assert list(reader.list_issues(REPO, since=eastern)) == []
    assert github.api_requests()[0].url.params["since"] == "2026-12-01T04:30:00Z"


def test_list_labels_is_typed(reader: GitHubAppClient, github: GitHub) -> None:
    """Labels read with their color and description, an empty description as None."""
    github.routes[("GET", f"/repos/{REPO}/labels")] = _paged(
        2, lambda i: {"id": i + 1, "name": f"l{i}", "color": "ededed", "description": "" if i else "First"}
    )
    assert reader.list_labels(REPO) == [
        Label(name="l0", color="ededed", description="First", id=1),
        Label(name="l1", color="ededed", description=None, id=2),
    ]


def test_create_label_normalizes_its_color(client: GitHubAppClient, github: GitHub) -> None:
    """A `#RRGGBB` color is sent as six lowercase hex digits, with the description when given."""
    github.on("POST", f"/repos/{REPO}/labels", 201, {"id": 3, "name": "bug", "color": "d73a4a"})
    label = client.create_label(REPO, "bug", "#D73A4A", description="Broken", installation_id=1)
    assert label == Label(name="bug", color="d73a4a", id=3)
    assert _body(github.api_requests()[0]) == {"name": "bug", "color": "d73a4a", "description": "Broken"}


def test_create_label_that_exists_is_unprocessable(client: GitHubAppClient, github: GitHub) -> None:
    """A taken name raises `GitHubUnprocessable`, so a caller can treat it as already there."""
    github.on("POST", f"/repos/{REPO}/labels", 422, {"message": "Validation Failed"})
    with pytest.raises(GitHubUnprocessable):
        client.create_label(REPO, "bug", "d73a4a", installation_id=1)
    assert "description" not in _body(github.api_requests()[0])


def test_update_label_quotes_the_name_and_sends_only_given_fields(client: GitHubAppClient, github: GitHub) -> None:
    """A name with a space or slash fills one path segment, and only the given fields are sent."""
    github.on("PATCH", f"/repos/{REPO}/labels/area/web ui", 200, {"name": "area: web", "color": "0e8a16"})
    label = client.update_label(REPO, "area/web ui", new_name="area: web", color="0E8A16", installation_id=1)
    assert label.name == "area: web"
    (request,) = github.api_requests()
    assert request.url.raw_path == f"/repos/{REPO}/labels/area%2Fweb%20ui".encode()
    assert _body(request) == {"new_name": "area: web", "color": "0e8a16"}


def test_update_label_can_clear_its_description(client: GitHubAppClient, github: GitHub) -> None:
    """An empty description is sent, clearing it."""
    github.on("PATCH", f"/repos/{REPO}/labels/bug", 200, {"name": "bug", "description": None})
    assert client.update_label(REPO, "bug", description="", installation_id=1).description is None
    assert _body(github.api_requests()[0]) == {"description": ""}


def test_delete_label_and_a_missing_one(client: GitHubAppClient, github: GitHub) -> None:
    """A delete answers nothing, and a label that is not there raises `GitHubNotFound`."""
    github.routes[("DELETE", f"/repos/{REPO}/labels/bug")] = lambda _: httpx.Response(204)
    client.delete_label(REPO, "bug", installation_id=1)
    assert github.api_requests()[0].method == "DELETE"
    with pytest.raises(GitHubNotFound):
        client.delete_label(REPO, "gone", installation_id=1)


def test_add_labels_answers_every_label_the_issue_carries(client: GitHubAppClient, github: GitHub) -> None:
    """Adding labels posts their names and answers the issue's full label set."""
    github.on(
        "POST", f"/repos/{REPO}/issues/5/labels", 200, [{"name": "bug", "color": "d73a4a"}, {"name": "p1"}, "junk"]
    )
    labels = client.add_labels(REPO, 5, ["p1"], installation_id=1)
    assert [label.name for label in labels] == ["bug", "p1"]
    assert _body(github.api_requests()[0]) == {"labels": ["p1"]}


def test_remove_label_answers_what_is_left(client: GitHubAppClient, github: GitHub) -> None:
    """Removing a label deletes it by quoted name and answers the labels that remain."""
    github.on("DELETE", f"/repos/{REPO}/issues/5/labels/needs triage", 200, [{"name": "bug"}])
    assert client.remove_label(REPO, 5, "needs triage", installation_id=1) == [Label(name="bug")]
    assert github.api_requests()[0].url.raw_path == f"/repos/{REPO}/issues/5/labels/needs%20triage".encode()


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda c: c.create_label(REPO, "", "d73a4a", installation_id=1), "label name"),
        (lambda c: c.create_label(REPO, "bug", "red", installation_id=1), "six hex digits"),
        (lambda c: c.create_label(REPO, "bug", "#d73a4", installation_id=1), "six hex digits"),
        (lambda c: c.update_label(REPO, "bug", installation_id=1), "at least one field"),
        (lambda c: c.update_label(REPO, "bug", new_name="", installation_id=1), "label name"),
        (lambda c: c.update_label(REPO, "bug", color="xyzxyz", installation_id=1), "six hex digits"),
        (lambda c: c.delete_label(REPO, "", installation_id=1), "label name"),
        (lambda c: c.add_labels(REPO, 5, [], installation_id=1), "at least one label"),
        (lambda c: c.add_labels(REPO, 5, ["ok", ""], installation_id=1), "label name"),
        (lambda c: c.remove_label(REPO, 5, "", installation_id=1), "label name"),
        (lambda c: c.remove_label(REPO, 0, "bug", installation_id=1), "number"),
        (lambda c: c.get_issue(REPO, -1, installation_id=1), "number"),
    ],
)
def test_issue_and_label_inputs_are_validated(
    client: GitHubAppClient, github: GitHub, call: Callable[[GitHubAppClient], Any], error: str
) -> None:
    """Empty names, malformed colors, empty updates and bad numbers never reach GitHub."""
    with pytest.raises(ValueError, match=error):
        call(client)
    assert github.requests == []


def test_a_repository_named_by_id_uses_the_repositories_path(client: GitHubAppClient, github: GitHub) -> None:
    """A numeric repository addresses `/repositories/{id}`, which survives a rename."""
    github.on("POST", "/repositories/123456/issues", 201, _issue_body(1))
    github.on("GET", "/repositories/123456/issues/1", 200, _issue_body(1))
    created = client.create_issue("123456", title="t", installation_id=INSTALLATION)
    read = client.get_issue("123456", created.number, installation_id=INSTALLATION)
    assert read == created
    assert [r.url.path for r in github.api_requests()] == [
        "/repositories/123456/issues",
        "/repositories/123456/issues/1",
    ]


def test_a_repository_named_by_id_needs_an_installation(client: GitHubAppClient, github: GitHub) -> None:
    """With no installation named or pinned, an id cannot be looked up and is refused before any call."""
    with pytest.raises(ValueError, match="installation_id"):
        client.add_labels("123456", 1, ["bug"])
    assert github.requests == []


@pytest.mark.parametrize("repository", ["0", "0123", "-5"])
def test_a_malformed_repository_id_is_refused(client: GitHubAppClient, github: GitHub, repository: str) -> None:
    """Only a positive id without leading zeros names a repository."""
    with pytest.raises(ValueError, match="repository"):
        client.create_issue(repository, title="t", installation_id=INSTALLATION)
    assert github.requests == []


def test_a_download_by_repository_id(reader: GitHubAppClient, github: GitHub, tmp_path: Path) -> None:
    """Downloads address a numeric repository by its id too."""
    github.routes[("GET", f"/repositories/99/tarball/{SHA}")] = lambda _: httpx.Response(200, content=b"tar")
    download = reader.download_tarball("99", SHA, tmp_path / "out.tar.gz", max_bytes=100)
    assert download.size == 3


@pytest.mark.parametrize(
    ("status", "headers", "retry_after"),
    [
        (429, {"retry-after": "30"}, 30.0),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(NOW) + 90)}, 90.0),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(NOW) - 5)}, 1.0),
        (429, {}, SECONDARY_RATE_LIMIT_SECONDS),
        (429, {"retry-after": "-3"}, SECONDARY_RATE_LIMIT_SECONDS),
        (429, {"retry-after": "soon"}, SECONDARY_RATE_LIMIT_SECONDS),
        (429, {"x-ratelimit-reset": str(int(NOW) + 90)}, SECONDARY_RATE_LIMIT_SECONDS),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "later"}, SECONDARY_RATE_LIMIT_SECONDS),
    ],
    ids=[
        "retry-after",
        "primary-reset",
        "primary-reset-past",
        "no-header",
        "negative-retry-after",
        "unreadable-retry-after",
        "reset-without-spent-budget",
        "unreadable-reset",
    ],
)
def test_rate_limit_always_names_a_wait(
    client: GitHubAppClient, github: GitHub, status: int, headers: dict[str, str], retry_after: float
) -> None:
    """`retry_after` follows Retry-After, then the primary reset (at least a second), then the secondary minute."""
    github.on("POST", f"/repos/{REPO}/issues/1/comments", status, {}, **headers)
    with pytest.raises(GitHubRateLimited) as caught:
        client.create_issue_comment(REPO, 1, "b", installation_id=INSTALLATION)
    assert caught.value.retry_after == retry_after


def test_secondary_limit_is_read_from_the_body(client: GitHubAppClient, github: GitHub) -> None:
    """A 403 whose body names a secondary rate limit is one, with no rate limit header at all."""
    message = "You have exceeded a Secondary Rate Limit. Please wait a few minutes before you try again."
    github.on("POST", f"/repos/{REPO}/issues/1/comments", 403, {"message": message})
    with pytest.raises(GitHubRateLimited) as caught:
        client.create_issue_comment(REPO, 1, "b", installation_id=INSTALLATION)
    assert caught.value.retry_after == SECONDARY_RATE_LIMIT_SECONDS
    assert caught.value.status_code == 403


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(403, json={"message": "Resource not accessible by integration"}),
        httpx.Response(403, json=["secondary rate limit"]),
        httpx.Response(403, content=b"secondary rate limit"),
    ],
    ids=["other-message", "list-body", "not-json"],
)
def test_a_403_without_a_limit_stays_forbidden(client: GitHubAppClient, github: GitHub, answer: httpx.Response) -> None:
    """Only a JSON `message` naming a secondary limit turns a bare 403 into a rate limit."""
    github.routes[("POST", f"/repos/{REPO}/issues/1/comments")] = lambda _: answer
    with pytest.raises(GitHubForbidden):
        client.create_issue_comment(REPO, 1, "b", installation_id=INSTALLATION)


DEPLOYMENT = {
    "id": 77,
    "sha": SHA,
    "ref": "main",
    "task": "deploy",
    "environment": "staging",
    "description": None,
    "creator": {"login": "github-actions[bot]"},
    "created_at": "2026-12-01T10:00:00Z",
    "updated_at": "2026-12-01T10:05:00Z",
}

EXPECTED_DEPLOYMENT = Deployment(
    id=77,
    sha=SHA,
    ref="main",
    environment="staging",
    task="deploy",
    description=None,
    creator_login="github-actions[bot]",
    created_at=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
    updated_at=datetime(2026, 12, 1, 10, 5, tzinfo=UTC),
)


def test_deployments_list_by_repository_id_with_filters(reader: GitHubAppClient, github: GitHub) -> None:
    """Deployments list under the repository id, filtered and starting on the page the caller names."""
    github.on("GET", "/repositories/7/deployments", 200, [DEPLOYMENT, "junk"])
    listed = reader.list_deployments("7", sha=SHA, environment="pre prod", task="deploy", first_page=3, max_pages=1)
    assert listed == [EXPECTED_DEPLOYMENT]
    (request,) = github.api_requests()
    assert dict(request.url.params) == {
        "sha": SHA,
        "environment": "pre prod",
        "task": "deploy",
        "per_page": "100",
        "page": "3",
    }


def test_deployments_page_on_from_the_first_page(reader: GitHubAppClient, github: GitHub) -> None:
    """A full page reads the next one, and `ref` narrows the listing."""
    pages = {"1": [DEPLOYMENT] * 100, "2": [DEPLOYMENT]}
    github.routes[("GET", f"/repos/{REPO}/deployments")] = lambda r: httpx.Response(
        200, json=pages[r.url.params["page"]]
    )
    assert len(reader.list_deployments(REPO, ref="v1.0.0")) == 101
    assert [r.url.params["ref"] for r in github.api_requests()] == ["v1.0.0", "v1.0.0"]


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.list_deployments(REPO, first_page=0),
        lambda c: c.list_deployments(REPO, sha="main"),
        lambda c: c.list_deployments(REPO, ref="a b"),
        lambda c: c.get_deployment(REPO, 0),
        lambda c: c.list_deployment_statuses(REPO, -1),
        lambda c: c.get_check_run(REPO, 0),
        lambda c: c.get_check_suite(REPO, 0),
        lambda c: c.create_release(REPO, tag_name="../x"),
        lambda c: c.create_release(REPO, tag_name="v1", target_commitish="a b"),
        lambda c: c.update_release(REPO, 9),
        lambda c: c.update_release(REPO, 9, tag_name=""),
        lambda c: c.get_user(0),
        lambda c: c.get_repository("not a repo"),
    ],
)
def test_new_calls_refuse_bad_arguments_before_calling(
    reader: GitHubAppClient, github: GitHub, call: Callable[[GitHubAppClient], object]
) -> None:
    """Every new call validates its arguments before anything is sent."""
    with pytest.raises(ValueError):
        call(reader)
    assert github.api_requests() == []


def test_deployment_and_its_statuses_are_typed(reader: GitHubAppClient, github: GitHub) -> None:
    """One deployment reads by id, and its statuses list newest first with their links."""
    github.on("GET", f"/repos/{REPO}/deployments/77", 200, DEPLOYMENT)
    github.on(
        "GET",
        f"/repos/{REPO}/deployments/77/statuses",
        200,
        [
            {
                "id": 5,
                "state": "success",
                "environment": "staging",
                "description": "",
                "target_url": "https://github.com/o/r/actions/runs/1/job/2",
                "log_url": "https://github.com/o/r/actions/runs/1/job/2",
                "environment_url": "https://staging.example.com",
                "created_at": "2026-12-01T10:05:00Z",
            },
            {"id": 4, "state": "in_progress"},
        ],
    )
    assert reader.get_deployment(REPO, 77) == EXPECTED_DEPLOYMENT
    assert reader.list_deployment_statuses(REPO, 77) == [
        DeploymentStatus(
            id=5,
            state="success",
            environment="staging",
            description=None,
            target_url="https://github.com/o/r/actions/runs/1/job/2",
            log_url="https://github.com/o/r/actions/runs/1/job/2",
            environment_url="https://staging.example.com",
            created_at=datetime(2026, 12, 1, 10, 5, tzinfo=UTC),
        ),
        DeploymentStatus(id=4, state="in_progress"),
    ]


def test_check_run_and_check_suite_read_by_id(reader: GitHubAppClient, github: GitHub) -> None:
    """A job's check run names its suite, and the suite reads by id with its conclusion."""
    github.on(
        "GET",
        "/repositories/7/check-runs/2",
        200,
        {"id": 2, "status": "completed", "conclusion": "success", "html_url": "u", "check_suite": {"id": 30}},
    )
    github.on(
        "GET",
        "/repositories/7/check-suites/30",
        200,
        {
            "id": 30,
            "status": "completed",
            "conclusion": "failure",
            "head_sha": SHA,
            "head_branch": "main",
            "app": {"id": 15368},
            "created_at": "2026-12-01T10:00:00Z",
            "updated_at": "not a time",
        },
    )
    run = reader.get_check_run("7", 2)
    assert run.check_suite_id == 30
    assert reader.get_check_suite("7", run.check_suite_id) == CheckSuite(
        id=30,
        status="completed",
        conclusion="failure",
        head_sha=SHA,
        head_branch="main",
        app_id=15368,
        created_at=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
        updated_at=None,
    )


def test_a_pending_check_suite_has_no_conclusion(reader: GitHubAppClient, github: GitHub) -> None:
    """A suite still running answers no conclusion, app or branch."""
    github.on("GET", f"/repos/{REPO}/check-suites/30", 200, {"id": 30, "status": "in_progress", "conclusion": None})
    assert reader.get_check_suite(REPO, 30) == CheckSuite(id=30, status="in_progress", conclusion=None)


RELEASE = {
    "id": 9,
    "tag_name": "v1.0.0",
    "name": "1.0.0",
    "body": "notes",
    "target_commitish": SHA,
    "draft": False,
    "prerelease": False,
    "html_url": "https://github.com/o/r/releases/tag/v1.0.0",
    "created_at": "2026-12-01T10:00:00Z",
    "published_at": "2026-12-01T10:01:00Z",
    "assets": [],
}


def test_create_release_sends_only_what_is_given(reader: GitHubAppClient, github: GitHub) -> None:
    """A release is created at a commit with its notes, and answered with its dates."""
    github.on("POST", "/repositories/7/releases", 201, RELEASE)
    release = reader.create_release("7", tag_name="v1.0.0", target_commitish=SHA, name="1.0.0", body="notes")
    assert release.body == "notes"
    assert release.target_commitish == SHA
    assert release.published_at == datetime(2026, 12, 1, 10, 1, tzinfo=UTC)
    reader.create_release("7", tag_name="v1.0.0", prerelease=True)
    first, second = github.api_requests()
    assert _body(first) == {
        "tag_name": "v1.0.0",
        "target_commitish": SHA,
        "name": "1.0.0",
        "body": "notes",
        "draft": False,
        "prerelease": False,
    }
    assert _body(second) == {"tag_name": "v1.0.0", "draft": False, "prerelease": True}


def test_update_release_patches_only_the_fields_given(reader: GitHubAppClient, github: GitHub) -> None:
    """An update sends just the changed fields, a False flag included, and writes are not retried."""
    github.on("PATCH", "/repositories/7/releases/9", 200, RELEASE)
    assert reader.update_release("7", 9, name="1.0.0", body="notes", prerelease=False).id == 9
    reader.update_release("7", 9, tag_name="v1.0.1", target_commitish="main", draft=True)
    first, second = github.api_requests()
    assert _body(first) == {"name": "1.0.0", "body": "notes", "prerelease": False}
    assert _body(second) == {"tag_name": "v1.0.1", "target_commitish": "main", "draft": True}


def test_get_user_reads_the_current_login(reader: GitHubAppClient, github: GitHub) -> None:
    """An account reads by its stable id as the pinned installation."""
    github.on(
        "GET",
        "/user/583231",
        200,
        {"id": 583231, "login": "octocat", "type": "User", "name": "The Octocat", "html_url": "h", "avatar_url": "a"},
    )
    assert reader.get_user(583231) == GitHubUser(
        id=583231, login="octocat", type="User", name="The Octocat", html_url="h", avatar_url="a"
    )
    (request,) = github.api_requests()
    assert request.headers["authorization"] == "Bearer ghs_token1"


def test_get_user_needs_an_installation(client: GitHubAppClient, github: GitHub) -> None:
    """With no pinned installation the caller must name one, since there is no repository to look up."""
    with pytest.raises(ValueError, match="installation_id"):
        client.get_user(583231)
    github.on("GET", "/user/583231", 200, {"id": 583231, "login": "octocat"})
    assert client.get_user(583231, installation_id=INSTALLATION).login == "octocat"


def test_get_user_retries_an_unavailable_github(reader: GitHubAppClient, github: GitHub, sleeps: list[float]) -> None:
    """The account read is a read, so a 5xx is tried again."""
    answers = iter([httpx.Response(502), httpx.Response(200, json={"id": 1, "login": "x"})])
    github.routes[("GET", "/user/1")] = lambda _: next(answers)
    assert reader.get_user(1).login == "x"
    assert sleeps == [0.5]


REPOSITORY = {
    "id": 7,
    "name": "example",
    "full_name": REPO,
    "owner": {"login": "WebbPulse"},
    "html_url": f"https://github.com/{REPO}",
    "default_branch": "staging",
    "private": True,
    "archived": False,
}


@pytest.mark.parametrize(("reference", "path"), [("7", "/repositories/7"), (REPO, f"/repos/{REPO}")])
def test_get_repository_by_id_or_name(reader: GitHubAppClient, github: GitHub, reference: str, path: str) -> None:
    """A repository reads by its id, or once by `owner/name` to learn the id."""
    github.on("GET", path, 200, REPOSITORY)
    assert reader.get_repository(reference) == Repository(
        id=7,
        name="example",
        full_name=REPO,
        owner_login="WebbPulse",
        html_url=f"https://github.com/{REPO}",
        default_branch="staging",
        private=True,
        archived=False,
    )


@dataclass
class Meter:
    """A `GitHubCallHook` that records what it saw and can refuse calls."""

    seen: list[tuple[str, GitHubCall, int | None, str | None]] = field(default_factory=list)
    refuse: bool = False

    def before_call(self, call: GitHubCall) -> None:
        """Record the call, raising when told to refuse."""
        if self.refuse:
            msg = "budget spent"
            raise RuntimeError(msg)
        self.seen.append(("before", call, None, None))

    def after_call(self, call: GitHubCall, status_code: int, headers: Mapping[str, str]) -> None:
        """Record the answer's status and remaining budget."""
        self.seen.append(("after", call, status_code, headers.get("X-RateLimit-Remaining")))


def _metered(github: GitHub, clock: Clock, meter: Meter, installation_id: int | None = None) -> GitHubAppClient:
    """A client over the scripted GitHub that reports every call to `meter`."""
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    return GitHubAppClient(
        app_id=12345,
        private_key=PRIVATE_PEM,
        installation_id=installation_id,
        client=http,
        clock=clock,
        sleep=lambda _: None,
        call_hook=meter,
    )


def test_call_hook_sees_every_call_and_answer(github: GitHub, clock: Clock) -> None:
    """The hook sees the App JWT calls without an installation and the installation calls with one."""
    meter = Meter()
    github.on("GET", f"/repos/{REPO}/installation", 200, {"id": INSTALLATION})
    github.on("GET", f"/repos/{REPO}/check-runs/2", 200, {"id": 2}, **{"x-ratelimit-remaining": "4999"})
    _metered(github, clock, meter).get_check_run(REPO, 2)
    lookup = GitHubCall(method="GET", path=f"/repos/{REPO}/installation", installation_id=None)
    exchange = GitHubCall(method="POST", path=f"/app/installations/{INSTALLATION}/access_tokens", installation_id=None)
    read = GitHubCall(method="GET", path=f"/repos/{REPO}/check-runs/2", installation_id=INSTALLATION)
    assert meter.seen == [
        ("before", lookup, None, None),
        ("after", lookup, 200, None),
        ("before", exchange, None, None),
        ("after", exchange, 201, None),
        ("before", read, None, None),
        ("after", read, 200, "4999"),
    ]


def test_call_hook_sees_refusals_and_each_retry(github: GitHub, clock: Clock) -> None:
    """A refused answer reaches the hook before it raises, and every retried attempt is metered."""
    meter = Meter()
    github.on("GET", "/repositories/7/deployments/1", 503, {})
    with pytest.raises(GitHubUnavailable):
        _metered(github, clock, meter, INSTALLATION).get_deployment("7", 1)
    statuses = [status for kind, call, status, _ in meter.seen if kind == "after" and call.installation_id]
    assert statuses == [503, 503, 503]


def test_call_hook_refuses_before_sending(github: GitHub, clock: Clock) -> None:
    """Raising from `before_call` stops the call before anything is sent, and reaches the caller as is."""
    meter = Meter(refuse=True)
    with pytest.raises(RuntimeError, match="budget spent"):
        _metered(github, clock, meter, INSTALLATION).get_user(1)
    assert github.requests == []


def test_call_hook_sees_a_download_api_call_only(github: GitHub, clock: Clock, tmp_path: Path) -> None:
    """A download's API call is metered, and its redirect to the asset host is not."""
    meter = Meter()
    location = "https://release-assets.githubusercontent.com/github-production-release-asset/1?sig=secret"
    github.on("GET", f"/repos/{REPO}/releases/assets/11", 302, None, location=location)
    github.routes[("GET", urlsplit(location).path)] = lambda _: httpx.Response(200, content=b"zip")
    _metered(github, clock, meter, INSTALLATION).download_release_asset(REPO, 11, tmp_path / "a.zip", max_bytes=10)
    asset = GitHubCall(method="GET", path=f"/repos/{REPO}/releases/assets/11", installation_id=INSTALLATION)
    assert [entry for entry in meter.seen if entry[1].installation_id] == [
        ("before", asset, None, None),
        ("after", asset, 302, None),
    ]
