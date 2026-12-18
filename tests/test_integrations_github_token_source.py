"""`webbpulse.integrations.github`: a client on a minted token, stack writes and REST parsers (PLAT-704)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from webbpulse.integrations.github import (
    GitHubAppClient,
    GitHubCall,
    GitHubNotConfigured,
    GitHubUnprocessable,
    InstallationToken,
    PullRequest,
    Stack,
    StackMember,
    parse_pull_request,
    parse_stack,
)

REPO = "WebbPulse/example"
TOKEN = "ghs_sourcedTOKEN0123456789"
SHA = "a" * 40

Route = Callable[[httpx.Request], httpx.Response]


@dataclass
class GitHub:
    """A scripted GitHub behind an `httpx.MockTransport`, recording every request."""

    routes: dict[tuple[str, str], Route] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer one request from the routes.

        Args:
            request: The request.

        Returns:
            The scripted answer, or a 404.
        """
        self.requests.append(request)
        route = self.routes.get((request.method, request.url.path))
        if route is None:
            return httpx.Response(404, json={"message": "Not Found"})
        return route(request)

    def on(self, method: str, path: str, body: Any, status: int = 200) -> None:
        """Answer `method path` with a fixed status and JSON body.

        Args:
            method: The HTTP method.
            path: The URL path.
            body: The JSON body.
            status: The status.
        """
        self.routes[(method, path)] = lambda _: httpx.Response(status, json=body)


@dataclass
class Tokens:
    """A token source that counts its calls."""

    calls: int = 0

    def __call__(self) -> InstallationToken:
        """Hand out the token.

        Returns:
            The token.
        """
        self.calls += 1
        return InstallationToken(token=TOKEN, expires_at=None)


@dataclass
class Hook:
    """A call hook that records what it sees."""

    calls: list[GitHubCall] = field(default_factory=list)

    def before_call(self, call: GitHubCall) -> None:
        """Record the call.

        Args:
            call: The call.
        """
        self.calls.append(call)

    def after_call(self, call: GitHubCall, status_code: int, headers: Any) -> None:
        """Ignore the answer.

        Args:
            call: The call.
            status_code: The status.
            headers: The headers.
        """


@pytest.fixture
def github() -> GitHub:
    """A scripted GitHub.

    Returns:
        The fake.
    """
    return GitHub()


@pytest.fixture
def tokens() -> Tokens:
    """A counting token source.

    Returns:
        The source.
    """
    return Tokens()


def _client(github: GitHub, tokens: Tokens, **kwargs: Any) -> GitHubAppClient:
    """A client on the token source over the scripted GitHub, never sleeping.

    Args:
        github: The fake.
        tokens: The token source.
        **kwargs: Other client options.

    Returns:
        The client.
    """
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    return GitHubAppClient(token_source=tokens, client=http, sleep=lambda _: None, **kwargs)


def _pull(number: int, **extra: Any) -> dict[str, Any]:
    """A pull request as `GET /pulls/{n}` renders it.

    Args:
        number: The pull request number.
        **extra: Fields to add or replace.

    Returns:
        The pull request JSON.
    """
    return {
        "number": number,
        "state": "open",
        "html_url": f"https://github.com/{REPO}/pull/{number}",
        "head": {"sha": SHA, "ref": f"tw/feature-{number:02d}", "repo": {"full_name": REPO}},
        "base": {"ref": "main"},
        "merge_commit_sha": None,
        "mergeable": True,
        "mergeable_state": "clean",
        "merged_at": None,
        "draft": False,
        **extra,
    }


def _stack(*numbers: int) -> dict[str, Any]:
    """A stack as the stacks endpoints render it.

    Args:
        *numbers: The member pull request numbers, bottom first.

    Returns:
        The stack JSON.
    """
    return {
        "number": 7,
        "base": {"ref": "main"},
        "open": True,
        "pull_requests": [
            {"number": number, "state": "open", "merged_at": None, "head": {"ref": f"tw/s-{number}", "sha": SHA}}
            for number in numbers
        ],
    }


def test_a_token_source_client_sends_the_sourced_token_on_every_call(github: GitHub, tokens: Tokens) -> None:
    """Each installation call asks the source for the token and sends it as the bearer."""
    github.on("GET", f"/repos/{REPO}/pulls/21", _pull(21))
    client = _client(github, tokens)

    client.get_pull_request(REPO, 21)
    client.get_pull_request(REPO, 21)

    assert tokens.calls == 2
    assert [request.headers["Authorization"] for request in github.requests] == [f"Bearer {TOKEN}"] * 2
    assert not any(request.url.path.endswith("/access_tokens") for request in github.requests)
    assert not any(request.url.path.endswith("/installation") for request in github.requests)


def test_a_token_source_client_reports_no_installation_to_the_hook_unless_pinned(
    github: GitHub, tokens: Tokens
) -> None:
    """The hook sees None for an unnamed installation and the pinned id when one is given."""
    github.on("GET", f"/repos/{REPO}/pulls/21", _pull(21))
    unnamed, pinned = Hook(), Hook()

    _client(github, tokens, call_hook=unnamed).get_pull_request(REPO, 21)
    _client(github, tokens, call_hook=pinned, installation_id=42).get_pull_request(REPO, 21)

    assert [call.installation_id for call in unnamed.calls] == [None]
    assert [call.installation_id for call in pinned.calls] == [42]


def test_a_token_source_client_has_no_app_jwt(github: GitHub, tokens: Tokens) -> None:
    """App-level calls need the App credentials the client was not given."""
    client = _client(github, tokens)

    with pytest.raises(GitHubNotConfigured):
        client.app_jwt()
    with pytest.raises(GitHubNotConfigured):
        client.installation_token(42)
    assert not github.requests


def test_a_token_source_replaces_the_app_credentials(tokens: Tokens) -> None:
    """Giving both the App credentials and a token source is refused, and so is giving neither."""
    with pytest.raises(ValueError, match="token_source replaces"):
        GitHubAppClient(app_id=1, private_key="pem", token_source=tokens)
    with pytest.raises(ValueError, match="app_id is required"):
        GitHubAppClient()


def test_a_token_source_failure_reaches_the_caller_before_any_request(github: GitHub) -> None:
    """When the source cannot hand out a token, nothing is sent."""

    def failing() -> InstallationToken:
        """Fail to mint.

        Raises:
            RuntimeError: Always.
        """
        msg = "no credentials"
        raise RuntimeError(msg)

    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    client = GitHubAppClient(token_source=failing, client=http)

    with pytest.raises(RuntimeError, match="no credentials"):
        client.list_stacks(REPO)
    assert not github.requests


def test_get_pull_request_reads_the_merge_state_and_head_repository(github: GitHub, tokens: Tokens) -> None:
    """A single pull request carries `mergeable_state` and the head repository's full name."""
    github.on("GET", f"/repos/{REPO}/pulls/21", _pull(21, mergeable_state="blocked"))

    pull = _client(github, tokens).get_pull_request(REPO, 21)

    assert pull.mergeable_state == "blocked"
    assert pull.head_repo_full_name == REPO


def test_list_pull_requests_filters_by_head(github: GitHub, tokens: Tokens) -> None:
    """`head` is sent as `owner:branch`, and no `base` is sent when none is named."""
    github.on("GET", f"/repos/{REPO}/pulls", [{"number": 22}])

    pulls = _client(github, tokens).list_pull_requests(REPO, head="WebbPulse:tw/feature-22", max_pages=1)

    assert [pull.number for pull in pulls] == [22]
    [request] = github.requests
    assert request.url.params["head"] == "WebbPulse:tw/feature-22"
    assert "base" not in request.url.params
    assert request.url.params["state"] == "open"


@pytest.mark.parametrize("head", ["tw/feature-22", "Web bPulse:main", "WebbPulse:", "WebbPulse:bad..ref"])
def test_list_pull_requests_refuses_a_malformed_head(github: GitHub, tokens: Tokens, head: str) -> None:
    """A head that is not `owner:branch` is refused before any call.

    Args:
        github: The fake.
        tokens: The token source.
        head: The malformed head.
    """
    with pytest.raises(ValueError, match=r"head must be owner:branch|ref must be"):
        _client(github, tokens).list_pull_requests(REPO, head=head)
    assert not github.requests


def test_create_stack_posts_the_pull_requests_bottom_first(github: GitHub, tokens: Tokens) -> None:
    """`create_stack` posts the numbers in order and reads the new stack."""
    github.on("POST", f"/repos/{REPO}/stacks", _stack(21, 22), status=201)

    stack = _client(github, tokens).create_stack(REPO, [21, 22])

    assert [member.number for member in stack.members] == [21, 22]
    [request] = github.requests
    assert request.content == b'{"pull_requests":[21,22]}'


def test_add_to_stack_posts_to_the_stacks_add_endpoint(github: GitHub, tokens: Tokens) -> None:
    """`add_to_stack` appends to the named stack and reads the stack after the append."""
    github.on("POST", f"/repos/{REPO}/stacks/7/add", _stack(21, 22, 23))

    stack = _client(github, tokens).add_to_stack(REPO, 7, [23])

    assert stack.number == 7
    assert [member.number for member in stack.members] == [21, 22, 23]


def test_stack_writes_are_not_retried(github: GitHub, tokens: Tokens) -> None:
    """A refused stack write raises the mapped error after one request."""
    github.on("POST", f"/repos/{REPO}/stacks", {"message": "Validation Failed"}, status=422)

    with pytest.raises(GitHubUnprocessable):
        _client(github, tokens).create_stack(REPO, [21])
    assert len(github.requests) == 1


@pytest.mark.parametrize("numbers", [[], [0], [-3]])
def test_stack_writes_refuse_bad_numbers(github: GitHub, tokens: Tokens, numbers: list[int]) -> None:
    """An empty list or a number that is not positive is refused before any call.

    Args:
        github: The fake.
        tokens: The token source.
        numbers: The bad pull request numbers.
    """
    with pytest.raises(ValueError, match="pull_request"):
        _client(github, tokens).create_stack(REPO, numbers)
    assert not github.requests


def test_parse_pull_request_reads_a_rest_answer() -> None:
    """The public parser reads a REST pull request, the new fields included."""
    pull = parse_pull_request(_pull(21, merged_at="2026-12-17T00:00:00Z", merge_commit_sha="e" * 40))

    assert pull == PullRequest(
        number=21,
        state="open",
        html_url=f"https://github.com/{REPO}/pull/21",
        head_sha=SHA,
        head_ref="tw/feature-21",
        base_ref="main",
        merge_commit_sha="e" * 40,
        mergeable=True,
        merged_at=pull.merged_at,
        draft=False,
        stack=None,
        mergeable_state="clean",
        head_repo_full_name=REPO,
    )
    assert pull.merged_at is not None


def test_parse_pull_request_leaves_missing_fields_empty() -> None:
    """A gone head repository and an absent merge state read as None."""
    pull = parse_pull_request({"number": 21, "head": {"ref": "x", "sha": SHA, "repo": None}})

    assert pull.mergeable_state is None
    assert pull.head_repo_full_name is None
    assert pull.base_ref == ""


def test_parse_stack_reads_a_rest_answer() -> None:
    """The public parser reads a stacks-endpoint answer, bottom first."""
    payload = _stack(21, 22)
    payload["pull_requests"][0].update(state="closed", merged_at="2026-12-17T00:00:00Z")

    stack = parse_stack(payload)

    assert stack == Stack(
        number=7,
        base_ref="main",
        open=True,
        members=(
            StackMember(number=21, open=False, merged=True, head_ref="tw/s-21", head_sha=SHA),
            StackMember(number=22, open=True, merged=False, head_ref="tw/s-22", head_sha=SHA),
        ),
    )
    assert [member.number for member in stack.pending] == [22]
