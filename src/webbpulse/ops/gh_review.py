"""`webbpulse-gh-review`: submit one pull request review as the WebbPulse Reviewer App, and nothing else.

Every `main` and `staging` ruleset requires one approval that GitHub counts, and the Agent App
that authors agent PRs cannot approve its own (PLAT-793). The WebbPulse Reviewer App gives that
approval. It holds `contents: write` only so GitHub counts its review, so its token is reachable
through this one narrow command and never through a general tool (SEC conditions 1b, 1c, 2d):

    webbpulse-gh-review --repo WebbPulse/webbpulse-python --agent-id a0b1c2 --approve -b "Plan matches." 395
    webbpulse-gh-review --repo WebbPulse/Standupless --agent-id a0b1c2 --request-changes -b "..." 12
    webbpulse-gh-review --repo WebbPulse/Standupless --agent-id a0b1c2 --comment -b "..." 12

It is not `gh`: it takes exactly these arguments, rejects anything else before it obtains a
token, and makes exactly two GitHub requests with the token, both on the named pull request:
`GET /repos/{owner}/{repo}/pulls/{number}` and `POST /repos/{owner}/{repo}/pulls/{number}/reviews`.
`AllowlistTransport` refuses any other request on that client, so no path, `git push`, tag or
token-printing command is reachable.

The token is minted in-process for every call, scoped to the one named repository with only
pull request and contents write, and never cached, written, printed or put in an environment. A
`--repo` outside the organization is refused before anything is minted. The App's id and key
come only from the Secrets Manager secret `webbpulse-platform/reviewer-github-app` in the
Management account, read with the operator's
SSO session exactly as `webbpulse-gh-token` reads the Agent App's, never from 1Password. A
secret whose `GITHUB_APP_ID` is not the Reviewer App's is refused, so the command cannot be
pointed at another App's key. `WEBBPULSE_GH_ORGANIZATION`, `WEBBPULSE_GH_PROFILE` and
`WEBBPULSE_GH_REGION` are honoured as in `webbpulse-gh`; the secret id is fixed.

Approval is gated on separation of duties between agents, not sessions: every subagent of one
Claude Code session shares its `CLAUDE_CODE_SESSION_ID`, so a session-keyed gate would stop any
agent approving another's work (PLAT-814). `webbpulse-gh` and its `pre-push` hook record the
agent (`WEBBPULSE_AGENT_ID`) and session that open a pull request or push its branch in the
`webbpulse.ops.gh_authorship` ledger. An approval is refused when `--agent-id` is missing or
blank, when it differs from a `WEBBPULSE_AGENT_ID` set in the caller's environment, when the
session is unknown, when that agent id is recorded against the pull request's head branch, when
a ledger line that names no agent (written before agent ids were recorded, or by an agent
that did not set `WEBBPULSE_AGENT_ID`) names the calling session, or when the
pull request was authored by the Agent App and no author was recorded. Two agents in one session
may therefore approve each other's pull requests. Request changes and comment are allowed from
any agent. The approval is pinned to the head commit that was checked, so a later push cannot
ride on it; `--commit SHA` makes an approval refuse unless that is the head.

A closed pull request may be approved only when it was merged into `staging`, so the security
reviewer can approve a merged workflow change at its exact head for the release gate
(PLAT-747). A pull request closed without merging, or merged into any other base, is refused.

The gate prevents mistakes; it is not a security boundary. An agent can name any agent id, and
any process running as the same user can edit the ledger or read the Reviewer App's key
(PLAT-802).

`--role sec` marks a security review with the trailers `webbpulse.ops.gh_review_roles` describes,
and is refused unless the hub's roster lists the agent. A body that starts with "SEC review" is
refused without it, and no body may write those trailers itself.

Every review body ends with the reviewing agent's `--agent-id` and session, then any trailers.
The exit codes are the `EXIT_*` constants: `EXIT_REFUSED` for a refused review, `EXIT_FAILURE`
for anything that went wrong, `EXIT_USAGE` for bad arguments.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO, Final, Literal

import httpx

from webbpulse.integrations.github import (
    API_ROOT,
    GitHubAppClient,
    GitHubAppSettings,
    GitHubError,
    InstallationToken,
)
from webbpulse.ops.gh import ORGANIZATION_VARIABLE, PROFILE_VARIABLE, REGION_VARIABLE, require_usable_token
from webbpulse.ops.gh_authorship import (
    AGENT_VARIABLE,
    IDENTIFIER_PATTERN,
    Author,
    AuthorshipLedger,
    session_id,
)
from webbpulse.ops.gh_authorship import agent_id as environment_agent_id
from webbpulse.ops.gh_review_roles import (
    REVIEW_ROLES,
    ReviewRole,
    body_refusal,
    commit_argument,
    number_argument,
    repository_argument,
    role_trailers,
    roster_refusal,
)
from webbpulse.ops.gh_token import (
    DEFAULT_ORGANIZATION,
    DEFAULT_PROFILE,
    DEFAULT_REGION,
    EXIT_FAILURE,
    EXIT_OK,
    EXIT_USAGE,
    SecretReader,
    TokenMintError,
    read_app_settings,
    version_refusal,
)

__all__ = [
    "AGENT_APP_LOGIN",
    "EXIT_REFUSED",
    "PROG",
    "REVIEWER_APP_ID",
    "REVIEWER_SECRET_ID",
    "AllowlistTransport",
    "PullRequestFacts",
    "ReviewEvent",
    "ReviewRefused",
    "approval_refusal",
    "main",
    "review_body",
    "scoped_token_request",
]

PROG: Final = "webbpulse-gh-review"
REVIEWER_SECRET_ID: Final = "webbpulse-platform/reviewer-github-app"
REVIEWER_APP_ID: Final = "6281094"
AGENT_APP_LOGIN: Final = "webbpulse-agent[bot]"
EXIT_REFUSED: Final = 3
UNKNOWN_SESSION: Final = (
    "the approving session is unknown (CLAUDE_CODE_SESSION_ID is unset), so separation of duties cannot be shown"
)
MISSING_AGENT_ID: Final = "no --agent-id names the approving agent, so separation of duties cannot be shown"
MERGED_APPROVAL_BASE: Final = "staging"
BODY_LIMIT: Final = 60_000
TIMEOUT_SECONDS: Final = 30.0

ReviewEvent = Literal["APPROVE", "REQUEST_CHANGES", "COMMENT"]
"""The three review events GitHub accepts on `POST .../reviews`."""


class ReviewRefused(Exception):
    """A review the command will not submit. Its message never carries a secret."""


class AllowlistTransport(httpx.BaseTransport):
    """A transport that sends only the exact (method, path) pairs it was built with.

    Every other request raises `ReviewRefused` before anything leaves the process.
    """

    def __init__(self, allowed: frozenset[tuple[str, str]], inner: httpx.BaseTransport | None = None) -> None:
        """Wrap `inner` so only `allowed` requests reach it.

        Args:
            allowed: The (method, path) pairs that may be sent, matched exactly.
            inner: The transport that sends them, defaulting to a plain HTTPS transport.
        """
        self._allowed = allowed
        self._inner = inner if inner is not None else httpx.HTTPTransport()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Send `request` when it is allowed.

        Args:
            request: The outgoing request.

        Returns:
            The inner transport's response.

        Raises:
            ReviewRefused: The request's method and path are not on the allowlist, or it
                carries a query string.
        """
        if (request.method, request.url.path) not in self._allowed or request.url.query:
            msg = f"refusing {request.method} {request.url.path}: only the pull request read and its review are allowed"
            raise ReviewRefused(msg)
        return self._inner.handle_request(request)

    def close(self) -> None:
        """Close the inner transport."""
        self._inner.close()


@dataclass(frozen=True, slots=True)
class PullRequestFacts:
    """What the approval gate needs to know about a pull request."""

    state: str
    author: str
    head_repo: str
    head_branch: str
    head_sha: str
    merged: bool = False
    base_ref: str = ""


def _state_refusal(facts: PullRequestFacts) -> str | None:
    """Why the pull request's state rules out an approval, or None when it allows one.

    An open pull request may be approved. A closed one may be approved only when it was merged
    into `staging`, so the security reviewer can approve a merged workflow change at its exact
    head for the release gate (PLAT-747); the review is always pinned to that head.

    Args:
        facts: The pull request as GitHub described it.

    Returns:
        A reason naming the failed condition, or None.
    """
    if facts.state == "open":
        return None
    if facts.state != "closed":
        return f"the pull request is {facts.state}, not open"
    if not facts.merged:
        return "the pull request is closed without being merged, and only an open or merged one may be approved"
    if facts.base_ref != MERGED_APPROVAL_BASE:
        return (
            f"the pull request was merged into {facts.base_ref or 'an unknown base'}, "
            f"and a merged pull request may be approved only when its base is {MERGED_APPROVAL_BASE}"
        )
    return None


def approval_refusal(
    facts: PullRequestFacts,
    session: str | None,
    agent: str | None,
    recorded: frozenset[Author],
    commit: str | None = None,
) -> str | None:
    """Why this agent must not approve the pull request, or None when it may.

    A ledger line that names an agent is matched on its agent id alone, so a sibling agent in the
    same session may approve. A line that names no agent is matched on its session instead.

    Args:
        facts: The pull request as GitHub described it.
        session: The approving session's id, or None when it is unknown.
        agent: The approving agent's id, or None when it was not given.
        recorded: Every author the ledger holds for the pull request's head branch.
        commit: The head commit the caller expects to approve, or None to take GitHub's.

    Returns:
        A reason when the agent or session is unknown, the pull request is neither open nor
        merged into `staging`, the expected commit is not the pull request's head, the agent
        (or, for a line without an agent id, the session) opened or pushed the branch, or the
        Agent App authored it with nobody recorded; otherwise None.
    """
    if agent is None:
        return MISSING_AGENT_ID
    if session is None:
        return UNKNOWN_SESSION
    state = _state_refusal(facts)
    if state is not None:
        return state
    if commit is not None and commit != facts.head_sha:
        return f"--commit {commit} is not the pull request's head {facts.head_sha}"
    if any(author.agent == agent for author in recorded):
        return "this agent opened or pushed the pull request's branch, and may not approve its own work"
    if any(author.agent is None and author.session == session for author in recorded):
        return (
            "this session opened or pushed the pull request's branch without naming the agent, "
            "so no agent in it may approve that work"
        )
    if facts.author == AGENT_APP_LOGIN and not recorded:
        return "no author is recorded for this agent pull request, so separation of duties cannot be shown"
    return None


def review_body(body: str, agent_id: str, session: str | None, trailers: str = "") -> str:
    """The review body with the reviewing agent's identity appended.

    Args:
        body: The reviewer's own text.
        agent_id: The reviewing agent's id.
        session: The reviewing session's id, or None when unknown.
        trailers: The role trailer lines to end with, or empty for none.

    Returns:
        The body to submit.
    """
    footer = f"Reviewed by agent `{agent_id}` in session `{session or 'unknown'}` through {PROG}."
    if trailers:
        footer = f"{footer}\n\n{trailers}"
    text = body.strip()
    return f"{text}\n\n---\n{footer}" if text else footer


def _identifier(value: str) -> str:
    """Validate an agent id argument.

    Args:
        value: The argument as typed.

    Returns:
        The value.

    Raises:
        argparse.ArgumentTypeError: It is not a plain identifier.
    """
    if not IDENTIFIER_PATTERN.fullmatch(value):
        msg = "must be letters, digits, '.', '_', ':' or '-', at most 128 characters"
        raise argparse.ArgumentTypeError(msg)
    return value


def _body(value: str) -> str:
    """Validate a review body.

    Args:
        value: The argument as typed.

    Returns:
        The value.

    Raises:
        argparse.ArgumentTypeError: It is blank or too long.
    """
    if not value.strip() or len(value) > BODY_LIMIT:
        msg = f"must be non-blank and at most {BODY_LIMIT} characters"
        raise argparse.ArgumentTypeError(msg)
    return value


def build_parser() -> argparse.ArgumentParser:
    """The command-line parser, which accepts nothing beyond one review.

    Returns:
        The parser.
    """
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Submit one pull request review as the WebbPulse Reviewer App.",
        allow_abbrev=False,
    )
    parser.add_argument("number", type=number_argument, help="the pull request number")
    parser.add_argument("--repo", "-R", required=True, type=repository_argument, help="the repository, as owner/name")
    parser.add_argument("--agent-id", default="", help="the reviewing agent's id; required")
    parser.add_argument("--body", "-b", required=True, type=_body, help="the review text")
    parser.add_argument(
        "--commit", type=commit_argument, default=None, help="the head commit to approve; refused unless it is the head"
    )
    parser.add_argument("--role", choices=REVIEW_ROLES, default=None, help="the role this review speaks for")
    event = parser.add_mutually_exclusive_group(required=True)
    event.add_argument("--approve", dest="event", action="store_const", const="APPROVE")
    event.add_argument("--request-changes", dest="event", action="store_const", const="REQUEST_CHANGES")
    event.add_argument("--comment", dest="event", action="store_const", const="COMMENT")
    return parser


def _secrets_client(profile: str, region: str) -> SecretReader:
    """A Secrets Manager client on the operator's SSO profile.

    Args:
        profile: The AWS profile name.
        region: The secret's region.

    Returns:
        The Secrets Manager client.

    Raises:
        TokenMintError: boto3 is not installed.
    """
    try:
        import boto3  # noqa: PLC0415
    except ImportError:
        msg = f"{PROG} needs boto3; install webbpulse[gh-token]"
        raise TokenMintError(msg) from None
    client: SecretReader = boto3.Session(profile_name=profile, region_name=region).client("secretsmanager")
    return client


def _error_message(response: httpx.Response) -> str:
    """GitHub's error `message`, truncated, or the status alone.

    Args:
        response: The failed response.

    Returns:
        Text that is safe to print.
    """
    try:
        data: object = response.json()
    except ValueError:
        data = None
    message = data.get("message") if isinstance(data, dict) else None
    return f"{response.status_code} {message[:200]}" if isinstance(message, str) else str(response.status_code)


def _json(response: httpx.Response) -> object:
    """A successful response's JSON body.

    Args:
        response: The response.

    Returns:
        The parsed body.

    Raises:
        GitHubError: The body is not JSON.
    """
    try:
        data: object = response.json()
    except ValueError:
        msg = f"GitHub answered {response.request.method} {response.request.url.path} with a body that is not JSON"
        raise GitHubError(msg) from None
    return data


def _expiry(value: object) -> float | None:
    """The epoch second of an ISO 8601 `expires_at`, or None when it is missing or malformed.

    Args:
        value: GitHub's `expires_at`.

    Returns:
        The expiry, or None.
    """
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def scoped_token_request(repo: str) -> dict[str, object]:
    """The token exchange body that scopes a Reviewer token to one repository.

    Args:
        repo: The repository's `owner/name`.

    Returns:
        The JSON body: the repository's name, pull request write, and the contents write GitHub
        needs before it counts the App's approval.
    """
    return {
        "repositories": [repo.split("/", 1)[1]],
        "permissions": {"pull_requests": "write", "contents": "write"},
    }


def _exchange(
    settings: GitHubAppSettings,
    organization: str,
    repo: str,
    *,
    http: httpx.Client | None,
    clock: Callable[[], float],
) -> InstallationToken:
    """Exchange a fresh App JWT for an installation token scoped to `repo`.

    Args:
        settings: The Reviewer App's settings.
        organization: The organization the App is installed on.
        repo: The repository the token may touch.
        http: An `httpx.Client` to send through, left open; one is built and closed when omitted.
        clock: The epoch-seconds clock the JWT is stamped with.

    Returns:
        The scoped token and its expiry.

    Raises:
        GitHubError: GitHub refused the JWT or the exchange, or answered no token.
    """
    with GitHubAppClient.from_settings(settings, client=http, api_url=API_ROOT, clock=clock) as app:
        app_jwt = app.app_jwt()
        installation = settings.installation_id or app.organization_installation(organization)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {app_jwt}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": PROG,
    }
    client = http or httpx.Client(timeout=TIMEOUT_SECONDS)
    try:
        response = client.post(
            f"{API_ROOT}/app/installations/{installation}/access_tokens",
            headers=headers,
            json=scoped_token_request(repo),
        )
    finally:
        if http is None:
            client.close()
    if response.status_code != httpx.codes.CREATED:
        msg = f"GitHub refused the Reviewer token exchange: {_error_message(response)}"
        raise GitHubError(msg)
    data = _json(response)
    token = data.get("token") if isinstance(data, dict) else None
    if not isinstance(token, str) or not token:
        msg = "the Reviewer token exchange answered no token"
        raise GitHubError(msg)
    expires = data.get("expires_at") if isinstance(data, dict) else None
    return InstallationToken(token=token, expires_at=_expiry(expires))


def _facts(data: object) -> PullRequestFacts:
    """Read the pull request fields the gate needs.

    Args:
        data: GitHub's pull request JSON.

    Returns:
        The facts.

    Raises:
        ReviewRefused: A field the gate needs is missing.
    """
    if isinstance(data, dict):
        user, head, base = data.get("user"), data.get("head"), data.get("base")
        repo = head.get("repo") if isinstance(head, dict) else None
        values = (
            data.get("state"),
            user.get("login") if isinstance(user, dict) else None,
            repo.get("full_name") if isinstance(repo, dict) else None,
            head.get("ref") if isinstance(head, dict) else None,
            head.get("sha") if isinstance(head, dict) else None,
        )
        state, author, head_repo, head_branch, head_sha = values
        if (
            isinstance(state, str)
            and isinstance(author, str)
            and isinstance(head_repo, str)
            and isinstance(head_branch, str)
            and isinstance(head_sha, str)
        ):
            merged = data.get("merged") is True
            base_ref = base.get("ref") if isinstance(base, dict) else None
            return PullRequestFacts(
                state, author, head_repo, head_branch, head_sha, merged, base_ref if isinstance(base_ref, str) else ""
            )
    msg = "GitHub's answer for the pull request lacks its state, author or head"
    raise ReviewRefused(msg)


def submit_review(
    *,
    repo: str,
    number: int,
    event: ReviewEvent,
    body: str,
    agent_id: str,
    session: str | None,
    ledger: AuthorshipLedger | None,
    token: str,
    transport: httpx.BaseTransport | None,
    commit: str | None = None,
    role: ReviewRole | None = None,
) -> str:
    """Check the pull request and submit the review on its head commit.

    A role review is submitted against `commit` when one is given, which an approval requires to
    be the head, and its trailer names that same commit.

    Args:
        repo: The repository's `owner/name`.
        number: The pull request number.
        event: The review event.
        body: The reviewer's text.
        agent_id: The reviewing agent's id.
        session: The reviewing session's id, or None when unknown.
        ledger: The authorship ledger, or None when there is none to read.
        token: The Reviewer App installation token.
        transport: The transport under the allowlist, for tests.
        commit: The head commit the caller expects, or None to take GitHub's.
        role: The role the review speaks for, already allowed by the roster, or None.

    Returns:
        A one-line summary of the submitted review, without the token.

    Raises:
        ReviewRefused: The approval is refused, or a request fell outside the allowlist.
        GitHubError: GitHub refused or failed a request.
    """
    pull_path = f"/repos/{repo}/pulls/{number}"
    reviews_path = f"{pull_path}/reviews"
    allowed = frozenset({("GET", pull_path), ("POST", reviews_path)})
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": PROG,
    }
    with httpx.Client(
        base_url=API_ROOT, headers=headers, transport=AllowlistTransport(allowed, transport), timeout=TIMEOUT_SECONDS
    ) as client:
        response = client.get(pull_path)
        if response.status_code != httpx.codes.OK:
            msg = f"could not read {repo}#{number}: {_error_message(response)}"
            raise GitHubError(msg)
        facts = _facts(_json(response))
        if event == "APPROVE":
            recorded = ledger.authors(facts.head_repo, facts.head_branch) if ledger is not None else frozenset()
            reason = approval_refusal(facts, session, agent_id, recorded, commit)
            if reason is not None:
                msg = f"refusing to approve {repo}#{number}: {reason}"
                raise ReviewRefused(msg)
        target = commit if role is not None and commit is not None else facts.head_sha
        trailers = role_trailers(role, target) if role is not None else ""
        payload = {"event": event, "body": review_body(body, agent_id, session, trailers), "commit_id": target}
        response = client.post(reviews_path, json=payload)
        if response.status_code != httpx.codes.OK:
            msg = f"GitHub refused the review on {repo}#{number}: {_error_message(response)}"
            raise GitHubError(msg)
        data = _json(response)
    review_id = data.get("id") if isinstance(data, dict) else None
    return f"{event} review {review_id} submitted on {repo}#{number} at {target}"


def _caller_refusal(environ: Mapping[str, str], agent: str, session: str | None) -> str | None:
    """Why the caller may not approve before anything is minted, or None when it may go on.

    Args:
        environ: The caller's environment.
        agent: The `--agent-id` given.
        session: The caller's session id, or None when unknown.

    Returns:
        A reason when the session is unknown, or when `WEBBPULSE_AGENT_ID` is set and names a
        different agent than `--agent-id`; otherwise None.
    """
    if session is None:
        return UNKNOWN_SESSION
    declared = environment_agent_id(environ)
    if declared is not None and declared != agent:
        return f"--agent-id {agent} differs from {AGENT_VARIABLE} {declared}, the agent this shell pushes as"
    return None


def _setting(environ: Mapping[str, str], name: str, default: str) -> str:
    """An environment setting, falling back to `default` when unset or blank.

    Args:
        environ: The environment to read.
        name: The variable name.
        default: The value when the variable is unset or blank.

    Returns:
        The setting.
    """
    return environ.get(name, "").strip() or default


def mint_reviewer_token(
    environ: Mapping[str, str],
    repo: str,
    *,
    secrets: SecretReader | None = None,
    http: httpx.Client | None = None,
    clock: Callable[[], float] = time.time,
) -> str:
    """Mint a fresh Reviewer App installation token scoped to one repository, held only by the caller.

    The token is limited to `repo` with pull request and contents write, so even a request that
    slipped past `AllowlistTransport` could not reach another repository or another permission.

    Args:
        environ: The environment, read for the organization, profile and region.
        repo: The repository's `owner/name`; its owner must be the organization.
        secrets: A Secrets Manager client, defaulting to one on the configured SSO profile.
        http: An `httpx.Client` for the token exchange, for tests.
        clock: The epoch-seconds clock.

    Returns:
        The token value, known to be non-empty, unexpired and shell-safe.

    Raises:
        ReviewRefused: `repo` is outside the organization.
        TokenMintError: The secret is missing or malformed, belongs to another App, or the
            token is unusable. The message never carries the key or the token.
        GitHubError: GitHub refused the App JWT or the exchange.
        BotoCoreError: boto3 could not find or refresh credentials.
        ClientError: Secrets Manager refused the read.
    """
    organization = _setting(environ, ORGANIZATION_VARIABLE, DEFAULT_ORGANIZATION)
    if repo.split("/", 1)[0].lower() != organization.lower():
        msg = f"{repo} is not in the {organization} organization"
        raise ReviewRefused(msg)
    reader = secrets or _secrets_client(
        _setting(environ, PROFILE_VARIABLE, DEFAULT_PROFILE), _setting(environ, REGION_VARIABLE, DEFAULT_REGION)
    )
    settings = read_app_settings(reader, REVIEWER_SECRET_ID)
    if settings.app_id != REVIEWER_APP_ID:
        msg = f"{REVIEWER_SECRET_ID} holds another App's credentials, not the WebbPulse Reviewer App's"
        raise TokenMintError(msg)
    token = _exchange(settings, organization, repo, http=http, clock=clock)
    return require_usable_token(token, clock=clock)


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    secrets: SecretReader | None = None,
    http: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
    ledger: AuthorshipLedger | None = None,
    roster: Path | None = None,
    clock: Callable[[], float] = time.time,
) -> int:
    """Run the CLI and return its exit code.

    Args:
        argv: The arguments, defaulting to `sys.argv[1:]`.
        environ: The environment, defaulting to `os.environ`.
        stdout: Where the summary goes, defaulting to `sys.stdout`.
        stderr: Where diagnostics go, defaulting to `sys.stderr`.
        secrets: A Secrets Manager client, for tests.
        http: An `httpx.Client` for the token exchange, for tests.
        transport: The transport under the review allowlist, for tests.
        ledger: The authorship ledger, defaulting to the one `environ` points at.
        roster: The role roster file, for tests; only `--role` reads it.
        clock: The epoch-seconds clock.

    Returns:
        `EXIT_OK`, `EXIT_REFUSED`, `EXIT_FAILURE` or `EXIT_USAGE`; `EXIT_FAILURE` before any
        token is minted when `version_refusal` objects to the installed release.
    """
    env: Mapping[str, str] = os.environ if environ is None else environ
    out: IO[str] = stdout if stdout is not None else sys.stdout
    err: IO[str] = stderr if stderr is not None else sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_USAGE
    stale = version_refusal(env)
    if stale is not None:
        print(f"{PROG}: {stale}", file=err)
        return EXIT_FAILURE
    reviewer: str = args.agent_id.strip()
    if not reviewer and args.event == "APPROVE":
        print(f"{PROG}: refusing to approve: {MISSING_AGENT_ID}", file=err)
        return EXIT_REFUSED
    try:
        reviewer = _identifier(reviewer)
    except argparse.ArgumentTypeError as exc:
        print(f"{PROG}: argument --agent-id: {exc}", file=err)
        return EXIT_USAGE
    refused = body_refusal(args.body, args.role)
    if refused is None and args.role is not None:
        refused = roster_refusal(args.role, reviewer, roster)
    if refused is not None:
        print(f"{PROG}: refusing to submit: {refused}", file=err)
        return EXIT_REFUSED
    session = session_id(env)
    if args.event == "APPROVE":
        reason = _caller_refusal(env, reviewer, session)
        if reason is not None:
            print(f"{PROG}: refusing to approve: {reason}", file=err)
            return EXIT_REFUSED
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        print(f"{PROG}: needs boto3; install webbpulse[gh-token]", file=err)
        return EXIT_FAILURE
    try:
        token = mint_reviewer_token(env, args.repo, secrets=secrets, http=http, clock=clock)
        summary = submit_review(
            repo=args.repo,
            number=args.number,
            event=args.event,
            body=args.body,
            agent_id=reviewer,
            session=session,
            ledger=ledger or AuthorshipLedger.from_environment(env),
            token=token,
            transport=transport,
            commit=args.commit,
            role=args.role,
        )
    except ReviewRefused as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_REFUSED
    except (TokenMintError, GitHubError, OSError) as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_FAILURE
    except httpx.HTTPError as exc:
        print(f"{PROG}: could not reach GitHub: {type(exc).__name__}", file=err)
        return EXIT_FAILURE
    except (BotoCoreError, ClientError) as exc:
        profile = _setting(env, PROFILE_VARIABLE, DEFAULT_PROFILE)
        print(f"{PROG}: {exc}; if the SSO session expired, run aws sso login --profile {profile}", file=err)
        return EXIT_FAILURE
    print(summary, file=out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
