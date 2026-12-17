"""`webbpulse.integrations.github`: pull requests by base, native stacks and the `stack` field (PLAT-633)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from webbpulse.integrations.github import (
    GitHubAppClient,
    GitHubNotFound,
    PullRequest,
    PullRequestEvent,
    PullRequestStack,
    Stack,
    StackMember,
    parse_pull_request_event,
)

REPO = "WebbPulse/example"

INSTALLATION = 42

SHA = "a" * 40

PRIVATE_PEM = (
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    .private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    .decode()
)

Route = Callable[[httpx.Request], httpx.Response]


@dataclass
class GitHub:
    """A scripted GitHub behind an `httpx.MockTransport`, recording every API request."""

    routes: dict[tuple[str, str], Route] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer one request from the routes, minting installation tokens itself."""
        if request.method == "POST" and request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json={"token": "ghs_token", "expires_at": "2099-01-01T00:00:00Z"})
        self.requests.append(request)
        route = self.routes.get((request.method, request.url.path))
        if route is None:
            return httpx.Response(404, json={"message": "Not Found"})
        return route(request)

    def on(self, method: str, path: str, body: Any, status: int = 200) -> None:
        """Answer `method path` with a fixed status and JSON body."""
        self.routes[(method, path)] = lambda _: httpx.Response(status, json=body)


@pytest.fixture
def github() -> GitHub:
    """A scripted GitHub."""
    return GitHub()


@pytest.fixture
def reader(github: GitHub) -> GitHubAppClient:
    """A client over the scripted GitHub, calling as one installation and never sleeping."""
    http = httpx.Client(transport=httpx.MockTransport(github.handler))
    return GitHubAppClient(
        app_id=12345,
        private_key=PRIVATE_PEM,
        installation_id=INSTALLATION,
        client=http,
        clock=lambda: 1_800_000_000.0,
        sleep=lambda _: None,
    )


def _pull(number: int, *, base: str = "main", stack: object = None) -> dict[str, Any]:
    """A pull request as the REST API and webhooks render it."""
    body: dict[str, Any] = {
        "number": number,
        "state": "open",
        "html_url": f"https://github.com/{REPO}/pull/{number}",
        "head": {"sha": SHA, "ref": f"tw/feature-{number:02d}"},
        "base": {"ref": base},
        "merge_commit_sha": None,
        "mergeable": None,
        "merged_at": None,
        "draft": False,
    }
    if stack is not None:
        body["stack"] = stack
    return body


def _stack_body(number: int, pulls: list[dict[str, Any]], *, base: object = None) -> dict[str, Any]:
    """A stack as the stacks endpoints render it."""
    return {
        "number": number,
        "base": base if base is not None else {"ref": "main"},
        "open": True,
        "pull_requests": pulls,
    }


def test_get_pull_request_reads_the_native_stack(reader: GitHubAppClient, github: GitHub) -> None:
    """A stacked pull request carries the stack base, its position and the stack size, apart from its own base."""
    github.on(
        "GET",
        f"/repos/{REPO}/pulls/22",
        _pull(22, base="tw/feature-21", stack={"base": {"ref": "main"}, "position": 2, "size": 3}),
    )
    pull = reader.get_pull_request(REPO, 22)
    assert pull.base_ref == "tw/feature-21"
    assert pull.stack == PullRequestStack(base_ref="main", position=2, size=3)


def test_stack_base_as_a_bare_branch_name(reader: GitHubAppClient, github: GitHub) -> None:
    """A stack base rendered as a plain branch name reads the same as the object form."""
    github.on("GET", f"/repos/{REPO}/pulls/22", _pull(22, stack={"base": "staging", "position": 1, "size": 2}))
    assert reader.get_pull_request(REPO, 22).stack == PullRequestStack(base_ref="staging", position=1, size=2)


@pytest.mark.parametrize("stack", [None, "not-an-object", 7])
def test_an_unstacked_pull_request_has_no_stack(reader: GitHubAppClient, github: GitHub, stack: object) -> None:
    """A pull request with no `stack` object, absent, null or malformed, reads as unstacked."""
    body = _pull(7)
    body["stack"] = stack
    github.on("GET", f"/repos/{REPO}/pulls/7", body)
    assert reader.get_pull_request(REPO, 7).stack is None


def test_list_pull_requests_filters_by_base_and_state(reader: GitHubAppClient, github: GitHub) -> None:
    """Listing by base sends `base` and `state` and answers typed pull requests."""
    github.on("GET", f"/repos/{REPO}/pulls", [_pull(23, base="tw/feature-22")])
    (pull,) = reader.list_pull_requests(REPO, base="tw/feature-22", state="all")
    assert isinstance(pull, PullRequest)
    assert pull.number == 23
    (request,) = github.requests
    assert request.url.params["base"] == "tw/feature-22"
    assert request.url.params["state"] == "all"


def test_list_pull_requests_defaults_to_open(reader: GitHubAppClient, github: GitHub) -> None:
    """Without a state, only open pull requests are asked for."""
    github.on("GET", f"/repos/{REPO}/pulls", [])
    assert reader.list_pull_requests(REPO, base="main") == []
    assert github.requests[0].url.params["state"] == "open"


def test_list_pull_requests_follows_pagination(reader: GitHubAppClient, github: GitHub) -> None:
    """Full pages are followed until a short one."""

    def paged(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        count = 100 if page < 3 else 4
        return httpx.Response(200, json=[_pull(page * 1000 + i) for i in range(count)])

    github.routes[("GET", f"/repos/{REPO}/pulls")] = paged
    pulls = reader.list_pull_requests(REPO, base="main")
    assert len(pulls) == 204
    assert [r.url.params["page"] for r in github.requests] == ["1", "2", "3"]
    assert all(r.url.params["per_page"] == "100" for r in github.requests)


def test_list_pull_requests_stops_at_max_pages(reader: GitHubAppClient, github: GitHub) -> None:
    """No more than `max_pages` pages are read."""
    github.routes[("GET", f"/repos/{REPO}/pulls")] = lambda _: httpx.Response(200, json=[_pull(1)] * 100)
    assert len(reader.list_pull_requests(REPO, base="main", max_pages=2)) == 200
    assert len(github.requests) == 2


@pytest.mark.parametrize("base", ["", "a..b", "-x", "has space"])
def test_list_pull_requests_refuses_a_bad_base(reader: GitHubAppClient, github: GitHub, base: str) -> None:
    """A base that is no valid branch name is refused before any call."""
    with pytest.raises(ValueError, match="ref must be"):
        reader.list_pull_requests(REPO, base=base)
    assert github.requests == []


def test_get_stack_is_typed(reader: GitHubAppClient, github: GitHub) -> None:
    """A stack reads its base, state and members bottom first, merged ones marked."""
    merged = _pull(21)
    merged["state"] = "closed"
    merged["merged_at"] = "2026-12-16T00:00:00Z"
    github.on("GET", f"/repos/{REPO}/stacks/24", _stack_body(24, [merged, _pull(22)]))
    stack = reader.get_stack(REPO, 24)
    assert stack == Stack(
        number=24,
        base_ref="main",
        open=True,
        members=(
            StackMember(number=21, open=False, merged=True, head_ref="tw/feature-21", head_sha=SHA),
            StackMember(number=22, open=True, merged=False, head_ref="tw/feature-22", head_sha=SHA),
        ),
    )
    assert [member.number for member in stack.pending] == [22]


def test_get_stack_not_found(reader: GitHubAppClient) -> None:
    """A missing stack raises `GitHubNotFound`."""
    with pytest.raises(GitHubNotFound):
        reader.get_stack(REPO, 99)


def test_list_stacks_reads_every_stack(reader: GitHubAppClient, github: GitHub) -> None:
    """Listing stacks answers each one typed, with no filter sent."""
    github.on("GET", f"/repos/{REPO}/stacks", [_stack_body(24, [_pull(21)]), _stack_body(30, [], base="staging")])
    stacks = reader.list_stacks(REPO)
    assert [(s.number, s.base_ref) for s in stacks] == [(24, "main"), (30, "staging")]
    assert "pull_request" not in github.requests[0].url.params


def test_list_stacks_for_a_pull_request(reader: GitHubAppClient, github: GitHub) -> None:
    """Naming a pull request asks GitHub for the stack holding it."""
    github.on("GET", f"/repos/{REPO}/stacks", [])
    assert reader.list_stacks(REPO, pull_request=22) == []
    assert github.requests[0].url.params["pull_request"] == "22"


def test_stacked_webhook_action_parses() -> None:
    """A `stacked` delivery reads into its action and a pull request carrying the stack."""
    payload: dict[str, object] = {
        "action": "stacked",
        "number": 23,
        "pull_request": _pull(23, base="tw/feature-22", stack={"base": {"ref": "main"}, "position": 3, "size": 3}),
    }
    event = parse_pull_request_event(payload)
    assert isinstance(event, PullRequestEvent)
    assert event.action == "stacked"
    assert event.pull_request.number == 23
    assert event.pull_request.base_ref == "tw/feature-22"
    assert event.pull_request.stack == PullRequestStack(base_ref="main", position=3, size=3)


def test_unstacked_webhook_has_no_stack() -> None:
    """An ordinary delivery parses with no stack."""
    event = parse_pull_request_event({"action": "synchronize", "pull_request": _pull(7)})
    assert event.action == "synchronize"
    assert event.pull_request.stack is None


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"pull_request": _pull(7)}, "needs an action"),
        ({"action": "", "pull_request": _pull(7)}, "needs an action"),
        ({"action": "opened"}, "needs an action"),
        ({"action": "opened", "pull_request": [1]}, "needs an action"),
    ],
)
def test_malformed_webhook_payload_is_refused(payload: dict[str, object], message: str) -> None:
    """A payload without an action or a pull request object raises `ValueError`."""
    with pytest.raises(ValueError, match=message):
        parse_pull_request_event(payload)
