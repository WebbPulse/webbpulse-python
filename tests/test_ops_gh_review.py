"""Tests for `webbpulse-gh-review`, the Reviewer App's review-only command, in `webbpulse.ops.gh_review`.

Secrets Manager is moto and GitHub is an `httpx.MockTransport` that records every request; the
authorship ledger is a file in the test's temporary directory. Nothing reaches a real account.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import boto3
import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from moto import mock_aws

from webbpulse.ops.gh_authorship import AuthorshipLedger, AuthorshipRecord
from webbpulse.ops.gh_review import (
    AGENT_APP_LOGIN,
    EXIT_REFUSED,
    REVIEWER_APP_ID,
    REVIEWER_SECRET_ID,
    AllowlistTransport,
    ReviewRefused,
    main,
)
from webbpulse.ops.gh_token import DEFAULT_REGION, EXIT_FAILURE, EXIT_OK, EXIT_USAGE

NOW = 1_800_000_000.0
INSTALLATION = 194415110
TOKEN = "ghs_reviewerSecretToken123"
REPO = "WebbPulse/webbpulse-python"
NUMBER = 395
BRANCH = "tw/plat-795-reviewer"
HEAD_SHA = "a" * 40
REVIEWER_SESSION = "11111111-2222-3333-4444-555555555555"
AUTHOR_SESSION = "99999999-8888-7777-6666-555555555555"
AGENT_ID = "a0b70143a44fb77c3"
AUTHOR_AGENT = "a9f8e7d6c5b4a3921"


def _private_pem() -> str:
    """A fresh RSA private key PEM.

    Returns:
        The private PEM.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


PRIVATE_PEM = _private_pem()


@dataclass
class GitHub:
    """A scripted GitHub that mints the Reviewer token, describes one pull request and takes reviews."""

    state: str = "open"
    author: str = AGENT_APP_LOGIN
    merged: bool = False
    base: str = "staging"
    review_status: int = 200
    pull_body: bytes | None = None
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer the token exchange, the pull request read and the review.

        Args:
            request: The request GitHub received.

        Returns:
            The scripted response.
        """
        self.requests.append(request)
        path = request.url.path
        if request.method == "GET" and path == "/orgs/WebbPulse/installation":
            return httpx.Response(200, json={"id": INSTALLATION})
        if request.method == "POST" and path == f"/app/installations/{INSTALLATION}/access_tokens":
            expires = datetime.fromtimestamp(NOW + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(201, json={"token": TOKEN, "expires_at": expires})
        if request.method == "GET" and path == f"/repos/{REPO}/pulls/{NUMBER}":
            if self.pull_body is not None:
                return httpx.Response(200, content=self.pull_body)
            return httpx.Response(
                200,
                json={
                    "state": self.state,
                    "merged": self.merged,
                    "base": {"ref": self.base},
                    "user": {"login": self.author},
                    "head": {"ref": BRANCH, "sha": HEAD_SHA, "repo": {"full_name": REPO}},
                },
            )
        if request.method == "POST" and path == f"/repos/{REPO}/pulls/{NUMBER}/reviews":
            if self.review_status != 200:
                return httpx.Response(self.review_status, json={"message": "Can not approve your own pull request"})
            return httpx.Response(200, json={"id": 4242, "state": "APPROVED"})
        return httpx.Response(404, json={"message": "Not Found"})

    def reviews(self) -> list[dict[str, object]]:
        """The review payloads posted.

        Returns:
            Each posted review's JSON body.
        """
        return [json.loads(request.content) for request in self.requests if request.url.path.endswith("/reviews")]

    def review_requests(self) -> list[httpx.Request]:
        """The requests made with the Reviewer token.

        Returns:
            Every request that was not part of minting the token.
        """
        return [request for request in self.requests if request.url.path.startswith("/repos/")]


@dataclass(frozen=True)
class Result:
    """One run's exit code and output."""

    code: int
    stdout: str
    stderr: str


@pytest.fixture(autouse=True)
def _aws(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Run inside moto with fake keys.

    Args:
        monkeypatch: The pytest monkeypatch fixture.

    Yields:
        Nothing, inside the moto mock.
    """
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        yield


def _store_secret(app_id: str = REVIEWER_APP_ID) -> None:
    """Create the Reviewer App secret.

    Args:
        app_id: The App id it holds.
    """
    secret = json.dumps({"GITHUB_APP_ID": app_id, "GITHUB_PRIVATE_KEY": PRIVATE_PEM})
    boto3.client("secretsmanager", region_name=DEFAULT_REGION).create_secret(
        Name=REVIEWER_SECRET_ID, SecretString=secret
    )


@pytest.fixture
def github() -> GitHub:
    """A scripted GitHub.

    Returns:
        The scripted GitHub.
    """
    return GitHub()


@pytest.fixture
def ledger(tmp_path: Path) -> AuthorshipLedger:
    """An empty authorship ledger.

    Args:
        tmp_path: A per-test directory.

    Returns:
        The ledger.
    """
    return AuthorshipLedger(tmp_path / "ledger.jsonl")


def _record(ledger: AuthorshipLedger, session: str, agent: str = AUTHOR_AGENT) -> None:
    """Record an agent and its session against the pull request's head branch.

    Args:
        ledger: The ledger.
        session: The session id.
        agent: The agent id.
    """
    ledger.append(AuthorshipRecord(repo=REPO, branch=BRANCH, session=session, agent=agent, via="pr-create", at=NOW))


def _record_legacy(ledger: AuthorshipLedger, session: str) -> None:
    """Write a ledger line in the 0.207.0 shape, which names a session and no agent.

    Args:
        ledger: The ledger.
        session: The session id.
    """
    ledger.path.parent.mkdir(parents=True, exist_ok=True)
    line = {"at": NOW, "branch": BRANCH, "repo": REPO, "session": session, "via": "push"}
    with ledger.path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(line) + "\n")


def _run(
    github: GitHub,
    ledger: AuthorshipLedger,
    *argv: str,
    session: str | None = REVIEWER_SESSION,
    environ: Mapping[str, str] | None = None,
    roster: Path | None = None,
) -> Result:
    """Run `webbpulse-gh-review` once.

    Args:
        github: The scripted GitHub.
        ledger: The authorship ledger.
        *argv: The arguments.
        session: The calling session id, or None for none.
        environ: More environment for the call.
        roster: The role roster, defaulting to a file that does not exist beside the ledger.

    Returns:
        The exit code and output.
    """
    out, err = io.StringIO(), io.StringIO()
    transport = httpx.MockTransport(github.handler)
    env = dict(environ or {})
    if session is not None:
        env["CLAUDE_CODE_SESSION_ID"] = session
    code = main(
        list(argv),
        environ=env,
        stdout=out,
        stderr=err,
        secrets=boto3.client("secretsmanager", region_name=DEFAULT_REGION),
        http=httpx.Client(transport=transport),
        transport=transport,
        ledger=ledger,
        roster=roster or ledger.path.with_name("absent-roster.json"),
        clock=lambda: NOW,
    )
    return Result(code=code, stdout=out.getvalue(), stderr=err.getvalue())


def _review_args(event: str, body: str = "Plan matches the intent; CI green.", agent: str = AGENT_ID) -> list[str]:
    """The arguments for one review of the scripted pull request.

    Args:
        event: `--approve`, `--request-changes` or `--comment`.
        body: The review text.
        agent: The reviewing agent's id.

    Returns:
        The argv.
    """
    return ["--repo", REPO, "--agent-id", agent, event, "--body", body, str(NUMBER)]


def test_an_approval_from_another_session_is_submitted_on_the_head_commit(
    github: GitHub, ledger: AuthorshipLedger
) -> None:
    """A session that did not write the branch approves, pinned to the head it read."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_OK, result.stderr
    [review] = github.reviews()
    assert review["event"] == "APPROVE"
    assert review["commit_id"] == HEAD_SHA
    assert f"APPROVE review 4242 submitted on {REPO}#{NUMBER}" in result.stdout


def test_every_review_body_carries_the_reviewing_agent_id_and_session(github: GitHub, ledger: AuthorshipLedger) -> None:
    """The reviewing agent's id and session are appended to whatever the reviewer wrote."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    for event in ("--approve", "--request-changes", "--comment"):
        assert _run(github, ledger, *_review_args(event)).code == EXIT_OK
    bodies = [str(review["body"]) for review in github.reviews()]
    assert len(bodies) == 3
    for body in bodies:
        assert body.startswith("Plan matches the intent; CI green.")
        assert f"agent `{AGENT_ID}`" in body
        assert f"session `{REVIEWER_SESSION}`" in body


def test_the_review_is_sent_with_the_reviewer_token_and_the_token_is_never_printed(
    github: GitHub, ledger: AuthorshipLedger
) -> None:
    """The token authorizes the review requests and appears in no output."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_OK
    assert all(request.headers["Authorization"] == f"Bearer {TOKEN}" for request in github.review_requests())
    assert TOKEN not in result.stdout
    assert TOKEN not in result.stderr


def test_a_github_refusal_is_reported_without_the_token(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A refused review fails with GitHub's message and never the token."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    github.review_status = 422
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_FAILURE
    assert "422 Can not approve your own pull request" in result.stderr
    assert TOKEN not in result.stderr + result.stdout


def test_the_authoring_agent_may_not_approve(github: GitHub, ledger: AuthorshipLedger) -> None:
    """The agent recorded against the head branch is refused, and no review is posted."""
    _store_secret()
    _record(ledger, REVIEWER_SESSION, agent=AGENT_ID)
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_REFUSED
    assert "this agent opened or pushed" in result.stderr
    assert github.reviews() == []


def test_the_authoring_agent_is_refused_from_another_session(github: GitHub, ledger: AuthorshipLedger) -> None:
    """The agent id, not the session, decides: the same agent in a new session is still refused."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION, agent=AGENT_ID)
    assert _run(github, ledger, *_review_args("--approve")).code == EXIT_REFUSED
    assert github.reviews() == []


def test_another_agent_in_the_same_session_may_approve(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A sibling subagent sharing the author's session approves, because only the agent id is compared."""
    _store_secret()
    _record(ledger, REVIEWER_SESSION, agent=AUTHOR_AGENT)
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_OK, result.stderr
    [review] = github.reviews()
    assert review["event"] == "APPROVE"


def test_an_agent_that_only_pushed_may_not_approve(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A later pusher is refused even when another agent opened the pull request."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    ledger.append(
        AuthorshipRecord(
            repo=REPO.lower(), branch=BRANCH, session=REVIEWER_SESSION, agent=AGENT_ID, via="pre-push", at=NOW
        )
    )
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_REFUSED
    assert github.reviews() == []


def test_a_legacy_line_without_an_agent_id_falls_back_to_the_session(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A 0.207.0 ledger line naming the caller's session refuses every agent in that session."""
    _store_secret()
    _record_legacy(ledger, REVIEWER_SESSION)
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_REFUSED
    assert "without naming the agent" in result.stderr
    assert github.reviews() == []


def test_an_author_without_an_agent_id_blocks_every_approver_in_its_session(
    github: GitHub, ledger: AuthorshipLedger
) -> None:
    """A session-only line from an author that named no agent refuses a sibling approver in that session."""
    _store_secret()
    ledger.append(
        AuthorshipRecord(repo=REPO, branch=BRANCH, session=REVIEWER_SESSION, agent=None, via="pre-push", at=NOW)
    )
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_REFUSED
    assert "without naming the agent" in result.stderr
    assert github.reviews() == []


def test_a_legacy_line_from_another_session_allows_approval(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A 0.207.0 ledger line for a different session counts as a recorded author and does not refuse."""
    _store_secret()
    _record_legacy(ledger, AUTHOR_SESSION)
    assert _run(github, ledger, *_review_args("--approve")).code == EXIT_OK
    assert len(github.reviews()) == 1


@pytest.mark.parametrize("agent_args", [[], ["--agent-id", ""], ["--agent-id", "   "]])
def test_an_approval_without_an_agent_id_is_refused_before_minting(
    github: GitHub, ledger: AuthorshipLedger, agent_args: list[str]
) -> None:
    """A missing or blank `--agent-id` cannot slip past the gate; it is refused with the refusal code."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    result = _run(github, ledger, "--repo", REPO, *agent_args, "--approve", "--body", "x", str(NUMBER))
    assert result.code == EXIT_REFUSED
    assert "--agent-id" in result.stderr
    assert github.requests == []


def test_an_agent_id_that_contradicts_the_shells_agent_is_refused(github: GitHub, ledger: AuthorshipLedger) -> None:
    """An approver whose `WEBBPULSE_AGENT_ID` names another agent than `--agent-id` is refused before minting."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    result = _run(github, ledger, *_review_args("--approve"), environ={"WEBBPULSE_AGENT_ID": AUTHOR_AGENT})
    assert result.code == EXIT_REFUSED
    assert "differs from WEBBPULSE_AGENT_ID" in result.stderr
    assert github.requests == []


def test_an_agent_id_matching_the_shells_agent_may_approve(github: GitHub, ledger: AuthorshipLedger) -> None:
    """`WEBBPULSE_AGENT_ID` equal to `--agent-id` is accepted."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    assert _run(github, ledger, *_review_args("--approve"), environ={"WEBBPULSE_AGENT_ID": AGENT_ID}).code == EXIT_OK


def test_an_unknown_session_may_not_approve_and_no_token_is_minted(github: GitHub, ledger: AuthorshipLedger) -> None:
    """With no session id the approval fails closed before anything reaches GitHub."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    result = _run(github, ledger, *_review_args("--approve"), session=None)
    assert result.code == EXIT_REFUSED
    assert "CLAUDE_CODE_SESSION_ID" in result.stderr
    assert github.requests == []


def test_an_agent_pull_request_with_no_recorded_author_may_not_be_approved(
    github: GitHub, ledger: AuthorshipLedger
) -> None:
    """An Agent App pull request whose authoring session is unknown fails closed."""
    _store_secret()
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_REFUSED
    assert "no author is recorded" in result.stderr
    assert github.reviews() == []


def test_a_pull_request_by_a_person_or_dependabot_may_be_approved_without_a_record(
    github: GitHub, ledger: AuthorshipLedger
) -> None:
    """A pull request no agent session wrote needs no authorship record."""
    _store_secret()
    github.author = "dependabot[bot]"
    assert _run(github, ledger, *_review_args("--approve")).code == EXIT_OK
    assert len(github.reviews()) == 1


def test_a_closed_pull_request_may_not_be_approved(github: GitHub, ledger: AuthorshipLedger) -> None:
    """Only an open pull request is approved."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    github.state = "closed"
    assert _run(github, ledger, *_review_args("--approve")).code == EXIT_REFUSED
    assert github.reviews() == []


def _merge(github: GitHub, base: str = "staging") -> None:
    """Make the scripted pull request one that was merged into `base`.

    Args:
        github: The scripted GitHub.
        base: The base branch it was merged into.
    """
    github.state = "closed"
    github.merged = True
    github.base = base


def test_a_pull_request_merged_into_staging_is_approved_at_its_head(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A merged staging pull request is approved, pinned to the head GitHub reports."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    _merge(github)
    result = _run(github, ledger, *_review_args("--approve"), "--commit", HEAD_SHA)
    assert result.code == EXIT_OK, result.stderr
    [review] = github.reviews()
    assert review["event"] == "APPROVE"
    assert review["commit_id"] == HEAD_SHA


def test_a_merged_staging_pull_request_is_approved_at_its_head_without_a_commit(
    github: GitHub, ledger: AuthorshipLedger
) -> None:
    """Without `--commit` the approval still carries the pull request's own head."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    _merge(github)
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_OK, result.stderr
    assert [review["commit_id"] for review in github.reviews()] == [HEAD_SHA]


def test_a_pull_request_merged_into_main_may_not_be_approved(github: GitHub, ledger: AuthorshipLedger) -> None:
    """Only a merge into staging opens a closed pull request to approval."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    _merge(github, base="main")
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_REFUSED
    assert "merged into main" in result.stderr
    assert "only when its base is staging" in result.stderr
    assert github.reviews() == []


def test_a_pull_request_closed_without_merging_may_not_be_approved(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A staging pull request that was closed unmerged stays refused."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    github.state = "closed"
    result = _run(github, ledger, *_review_args("--approve"))
    assert result.code == EXIT_REFUSED
    assert "closed without being merged" in result.stderr
    assert github.reviews() == []


@pytest.mark.parametrize("state", ["merged", "open"])
def test_a_commit_that_is_not_the_head_is_refused(github: GitHub, ledger: AuthorshipLedger, state: str) -> None:
    """A `--commit` other than the pull request's head refuses the approval, merged or open."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    if state == "merged":
        _merge(github)
    other = "f" * 40
    result = _run(github, ledger, *_review_args("--approve"), "--commit", other)
    assert result.code == EXIT_REFUSED
    assert f"--commit {other} is not the pull request's head {HEAD_SHA}" in result.stderr
    assert github.reviews() == []


@pytest.mark.parametrize("commit", ["abc123", "F" * 40, ""])
def test_a_malformed_commit_is_a_usage_error(github: GitHub, ledger: AuthorshipLedger, commit: str) -> None:
    """`--commit` takes only a full lowercase sha, checked before anything is minted."""
    _store_secret()
    result = _run(github, ledger, *_review_args("--approve"), "--commit", commit)
    assert result.code == EXIT_USAGE
    assert github.requests == []


def test_a_merged_pull_request_without_an_agent_id_is_refused(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A merged staging pull request still needs `--agent-id`."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    _merge(github)
    result = _run(github, ledger, "--repo", REPO, "--approve", "--body", "x", "--commit", HEAD_SHA, str(NUMBER))
    assert result.code == EXIT_REFUSED
    assert "--agent-id" in result.stderr
    assert github.requests == []


def test_the_authoring_agent_may_not_approve_its_merged_pull_request(github: GitHub, ledger: AuthorshipLedger) -> None:
    """Self-approval stays refused after the merge."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION, agent=AGENT_ID)
    _merge(github)
    result = _run(github, ledger, *_review_args("--approve"), "--commit", HEAD_SHA)
    assert result.code == EXIT_REFUSED
    assert "may not approve its own work" in result.stderr
    assert github.reviews() == []


@pytest.mark.parametrize("event", ["--request-changes", "--comment"])
def test_the_authoring_session_may_still_request_changes_or_comment(
    github: GitHub, ledger: AuthorshipLedger, event: str
) -> None:
    """Only approval is gated on separation of duties."""
    _store_secret()
    _record(ledger, REVIEWER_SESSION)
    assert _run(github, ledger, *_review_args(event), session=None).code == EXIT_OK
    [review] = github.reviews()
    assert review["event"] == ("REQUEST_CHANGES" if event == "--request-changes" else "COMMENT")
    assert "session `unknown`" in str(review["body"])


@pytest.mark.parametrize(
    "argv",
    [
        ["api", "/repos/WebbPulse/webbpulse-python/git/refs"],
        ["pr", "merge", "395"],
        ["pr", "review", "395", "--approve"],
        ["auth", "token"],
        ["auth", "status", "--show-token"],
        ["push", "origin", "tw/x"],
        ["release", "create", "v1.0.0"],
        [*_review_args("--approve"), "--merge"],
        [*_review_args("--approve"), "--show-token"],
        ["--repo", REPO, "--agent-id", AGENT_ID, "--approve", "--comment", "--body", "x", "1"],
        ["--repo", REPO, "--agent-id", AGENT_ID, "--body", "x", "1"],
        ["--repo", REPO, "--comment", "--body", "x", "1"],
        ["--repo", REPO, "--agent-id", "", "--comment", "--body", "x", "1"],
        ["--repo", REPO, "--agent-id", AGENT_ID, "--approve", "1"],
        ["--repo", REPO, "--agent-id", AGENT_ID, "--approve", "--body", "  ", "1"],
        ["--repo", "../../user", "--agent-id", AGENT_ID, "--approve", "--body", "x", "1"],
        ["--repo", REPO, "--agent-id", "a b", "--approve", "--body", "x", "1"],
        ["--repo", REPO, "--agent-id", AGENT_ID, "--approve", "--body", "x", "1/merge"],
        ["--repo", REPO, "--agent-id", AGENT_ID, "--approv", "--body", "x", "1"],
        ["--repo", "WebbPulse/..", "--agent-id", AGENT_ID, "--comment", "--body", "x", "1"],
        ["--repo", "WebbPulse/.", "--agent-id", AGENT_ID, "--comment", "--body", "x", "1"],
    ],
)
def test_anything_but_one_review_is_refused_before_a_token_is_minted(
    github: GitHub, ledger: AuthorshipLedger, argv: list[str]
) -> None:
    """Other commands, extra flags and malformed values never reach Secrets Manager or GitHub."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    assert _run(github, ledger, *argv).code == EXIT_USAGE
    assert github.requests == []


def test_a_secret_holding_another_apps_key_is_refused(github: GitHub, ledger: AuthorshipLedger) -> None:
    """The command will not mint with, say, the Agent App's credentials."""
    _store_secret(app_id="424242")
    _record(ledger, AUTHOR_SESSION)
    result = _run(github, ledger, *_review_args("--comment"))
    assert result.code == EXIT_FAILURE
    assert "another App's credentials" in result.stderr
    assert github.requests == []


def test_the_token_is_scoped_to_the_named_repository(github: GitHub, ledger: AuthorshipLedger) -> None:
    """The exchange asks for the one repository with pull request and contents write only."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    assert _run(github, ledger, *_review_args("--comment")).code == EXIT_OK
    [exchange] = [request for request in github.requests if request.url.path.endswith("/access_tokens")]
    assert json.loads(exchange.content) == {
        "repositories": ["webbpulse-python"],
        "permissions": {"pull_requests": "write", "contents": "write"},
    }


def test_a_repository_outside_the_organization_is_refused_before_minting(
    github: GitHub, ledger: AuthorshipLedger
) -> None:
    """A `--repo` owned by anyone but the organization never reaches Secrets Manager or GitHub."""
    _store_secret()
    argv = ["--repo", "someone/webbpulse-python", "--agent-id", AGENT_ID, "--comment", "--body", "x", str(NUMBER)]
    result = _run(github, ledger, *argv)
    assert result.code == EXIT_REFUSED
    assert "not in the WebbPulse organization" in result.stderr
    assert github.requests == []


def test_a_body_that_is_not_json_fails_cleanly(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A malformed GitHub answer is a failure with a message, not a traceback, and no review."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    github.pull_body = b"<html>oops</html>"
    result = _run(github, ledger, *_review_args("--comment"))
    assert result.code == EXIT_FAILURE
    assert "not JSON" in result.stderr
    assert TOKEN not in result.stderr
    assert github.reviews() == []


def test_a_missing_secret_fails_closed(github: GitHub, ledger: AuthorshipLedger) -> None:
    """With no Reviewer secret nothing is minted and nothing is reviewed."""
    result = _run(github, ledger, *_review_args("--comment"))
    assert result.code == EXIT_FAILURE
    assert REVIEWER_SECRET_ID in result.stderr
    assert github.requests == []


@dataclass
class Recorder(httpx.BaseTransport):
    """A transport that records what reaches it."""

    sent: list[httpx.Request] = field(default_factory=list)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Record the request.

        Args:
            request: The request.

        Returns:
            An empty 200.
        """
        self.sent.append(request)
        return httpx.Response(200, json={})


PULL = f"/repos/{REPO}/pulls/{NUMBER}"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("PUT", f"{PULL}/merge"),
        ("PUT", f"{PULL}/merge-async"),
        ("POST", f"/repos/{REPO}/git/refs"),
        ("PATCH", f"/repos/{REPO}/git/refs/heads/main"),
        ("DELETE", f"/repos/{REPO}/git/refs/heads/{BRANCH}"),
        ("POST", f"/repos/{REPO}/releases"),
        ("PUT", f"/repos/{REPO}/contents/README.md"),
        ("POST", f"/repos/{REPO}/pulls/{NUMBER + 1}/reviews"),
        ("POST", f"/repos/WebbPulse/other/pulls/{NUMBER}/reviews"),
        ("PUT", f"{PULL}/reviews/1/dismissals"),
        ("PATCH", PULL),
        ("GET", "/user"),
        ("GET", "/installation/token"),
        ("POST", PULL),
        ("GET", f"{PULL}/reviews"),
    ],
)
def test_the_allowlist_refuses_every_other_endpoint(method: str, path: str) -> None:
    """Only the pull request read and its review post pass the transport."""
    inner = Recorder()
    allowed = frozenset({("GET", PULL), ("POST", f"{PULL}/reviews")})
    with httpx.Client(base_url="https://api.github.com", transport=AllowlistTransport(allowed, inner)) as client:
        with pytest.raises(ReviewRefused):
            client.request(method, path)
        client.get(PULL)
        client.post(f"{PULL}/reviews", json={})
    sent = [(request.method, request.url.path) for request in inner.sent]
    assert sent == [("GET", PULL), ("POST", f"{PULL}/reviews")]


def test_the_allowlist_refuses_a_query_string() -> None:
    """An allowed path with a query string is still refused."""
    inner = Recorder()
    allowed = frozenset({("GET", PULL)})
    with (
        httpx.Client(base_url="https://api.github.com", transport=AllowlistTransport(allowed, inner)) as client,
        pytest.raises(ReviewRefused),
    ):
        client.get(PULL, params={"x": "1"})
    assert inner.sent == []


@pytest.mark.parametrize(
    ("floor", "message"), [("999.0.0", "is older than WEBBPULSE_GH_MIN_VERSION=999.0.0"), ("latest", "is malformed")]
)
def test_an_install_below_or_a_malformed_floor_is_refused_before_minting(
    github: GitHub, ledger: AuthorshipLedger, floor: str, message: str
) -> None:
    """The reviewer honours `WEBBPULSE_GH_MIN_VERSION` before any token is minted or review sent."""
    _store_secret()

    result = _run(github, ledger, *_review_args("--comment"), environ={"WEBBPULSE_GH_MIN_VERSION": floor})

    assert result.code == EXIT_FAILURE
    assert message in result.stderr
    assert github.requests == []


def test_a_satisfied_floor_lets_the_review_through(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A floor at or below the installed release changes nothing."""
    _store_secret()

    result = _run(github, ledger, *_review_args("--comment"), environ={"WEBBPULSE_GH_MIN_VERSION": "0.1.0"})

    assert result.code == EXIT_OK


EVENTS = ("--approve", "--request-changes", "--comment")
SEC_BODY = f"SEC review: APPROVE at {HEAD_SHA}"


def _roster(ledger: AuthorshipLedger, content: str | None = None) -> Path:
    """Write a role roster beside the ledger.

    Args:
        ledger: The ledger, whose directory is the test's own.
        content: The file's text, defaulting to a roster that lists `AGENT_ID` for security.

    Returns:
        The roster's path.
    """
    path = ledger.path.with_name("review-roles.json")
    default = {"version": 1, "roles": {"sec": [AGENT_ID]}, "updated_at": "2026-12-28T00:00:00Z"}
    path.write_text(json.dumps(default) if content is None else content, encoding="utf-8")
    return path


@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize("body", [SEC_BODY, "\n \n> **sec Review** of the diff", "## SEC REVIEW: blocked"])
def test_a_security_review_body_without_the_role_is_refused(
    github: GitHub, ledger: AuthorshipLedger, event: str, body: str
) -> None:
    """A body that opens as a security review needs `--role sec`, for every action."""
    result = _run(github, ledger, *_review_args(event, body), roster=_roster(ledger))
    assert result.code == EXIT_REFUSED
    assert "needs --role sec" in result.stderr
    assert github.requests == []


@pytest.mark.parametrize("role", [[], ["--role", "sec"]])
@pytest.mark.parametrize("line", ["Review-Role: sec", f"> reviewed-head: {HEAD_SHA}"])
def test_a_body_may_not_write_a_role_trailer_itself(
    github: GitHub, ledger: AuthorshipLedger, role: list[str], line: str
) -> None:
    """A trailer in the reviewer's own text is refused, so an ordinary review cannot pass for a role's."""
    args = [*_review_args("--approve", f"Fine.\n{line}"), *role]
    result = _run(github, ledger, *args, roster=_roster(ledger))
    assert result.code == EXIT_REFUSED
    assert "only --role may add" in result.stderr
    assert github.requests == []


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        (None, "does not exist"),
        ("{", "is not valid JSON"),
        ("[]", "is not a JSON object"),
        (json.dumps({"version": 2, "roles": {"sec": [AGENT_ID]}}), "is not a version 1 roster"),
        (json.dumps({"roles": {"sec": [AGENT_ID]}}), "is not a version 1 roster"),
        (json.dumps({"version": 1, "roles": {"sec": AGENT_ID}}), "does not hold a list"),
        (json.dumps({"version": 1, "roles": {"sec": [AUTHOR_AGENT]}}), "does not list agent"),
        (json.dumps({"version": 1, "roles": {}}), "does not list agent"),
    ],
)
@pytest.mark.parametrize("event", EVENTS)
def test_the_role_is_refused_unless_the_roster_lists_the_agent(
    github: GitHub, ledger: AuthorshipLedger, content: str | None, problem: str, event: str
) -> None:
    """A missing, broken or silent roster refuses the role, naming the file and who fixes it."""
    path = ledger.path.with_name("missing.json") if content is None else _roster(ledger, content)
    result = _run(github, ledger, *_review_args(event, SEC_BODY), "--role", "sec", roster=path)
    assert result.code == EXIT_REFUSED
    assert f"{path} {problem}" in result.stderr
    assert "the hub must add the id" in result.stderr
    assert github.requests == []


def test_an_unreadable_roster_refuses_the_role(github: GitHub, ledger: AuthorshipLedger) -> None:
    """A roster that cannot be read as a file refuses the role."""
    result = _run(github, ledger, *_review_args("--comment", SEC_BODY), "--role", "sec", roster=ledger.path.parent)
    assert result.code == EXIT_REFUSED
    assert "could not be read" in result.stderr


@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize("commit", [[], ["--commit", HEAD_SHA]])
def test_a_rostered_role_review_ends_with_its_trailers(
    github: GitHub, ledger: AuthorshipLedger, event: str, commit: list[str]
) -> None:
    """The role and the exact commit the review is submitted against close the body."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    args = [*_review_args(event, SEC_BODY), "--role", "sec", *commit]
    result = _run(github, ledger, *args, roster=_roster(ledger))
    assert result.code == EXIT_OK, result.stderr
    [review] = github.reviews()
    assert review["commit_id"] == HEAD_SHA
    assert str(review["body"]).startswith(SEC_BODY)
    assert str(review["body"]).splitlines()[-2:] == ["Review-Role: sec", f"Reviewed-Head: {HEAD_SHA}"]


def test_a_role_rejection_of_an_older_commit_names_that_commit(github: GitHub, ledger: AuthorshipLedger) -> None:
    """The trailer and `commit_id` are both `--commit` when the head has moved on."""
    _store_secret()
    older = "c" * 40
    args = [*_review_args("--request-changes", "SEC review: blocked"), "--role", "sec", "--commit", older]
    result = _run(github, ledger, *args, roster=_roster(ledger))
    assert result.code == EXIT_OK, result.stderr
    [review] = github.reviews()
    assert review["commit_id"] == older
    assert str(review["body"]).endswith(f"Reviewed-Head: {older}")


def test_the_role_does_not_let_an_author_approve_its_own_work(github: GitHub, ledger: AuthorshipLedger) -> None:
    """Separation of duties still applies to a rostered agent."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION, agent=AGENT_ID)
    args = [*_review_args("--approve", SEC_BODY), "--role", "sec"]
    result = _run(github, ledger, *args, roster=_roster(ledger))
    assert result.code == EXIT_REFUSED
    assert github.reviews() == []


@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize("content", [None, "{"])
def test_an_ordinary_review_never_needs_the_roster(
    github: GitHub, ledger: AuthorshipLedger, event: str, content: str | None
) -> None:
    """Without a role, a missing or broken roster changes nothing and no trailer is added."""
    _store_secret()
    _record(ledger, AUTHOR_SESSION)
    path = ledger.path.with_name("missing.json") if content is None else _roster(ledger, content)
    result = _run(github, ledger, *_review_args(event), roster=path)
    assert result.code == EXIT_OK, result.stderr
    [review] = github.reviews()
    assert "Review-Role" not in str(review["body"])
