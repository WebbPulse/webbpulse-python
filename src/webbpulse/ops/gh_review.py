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

The token is minted in-process for every call and never cached, written, printed or put in an
environment. The App's id and key come only from the Secrets Manager secret
`webbpulse-platform/reviewer-github-app` in the Management account, read with the operator's
SSO session exactly as `webbpulse-gh-token` reads the Agent App's, never from 1Password. A
secret whose `GITHUB_APP_ID` is not the Reviewer App's is refused, so the command cannot be
pointed at another App's key. `WEBBPULSE_GH_ORGANIZATION`, `WEBBPULSE_GH_PROFILE` and
`WEBBPULSE_GH_REGION` are honoured as in `webbpulse-gh`; the secret id is fixed.

Approval is gated on separation of duties. The calling session is the `CLAUDE_CODE_SESSION_ID`
the Claude Code harness sets; `webbpulse-gh` records the sessions that open a pull request or
push its branch in the `webbpulse.ops.gh_authorship` ledger. An approval is refused when the
session is unknown, when it is recorded against the pull request's head branch, or when the
pull request was authored by the Agent App and no authoring session was recorded. Request
changes and comment are allowed from any session. The approval is pinned to the head commit
that was checked, so a later push cannot ride on it.

Every review body ends with the reviewing agent's `--agent-id` and session. The exit codes are
the `EXIT_*` constants: `EXIT_REFUSED` for a refused approval, `EXIT_FAILURE` for anything that
went wrong, `EXIT_USAGE` for bad arguments.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import IO, Final, Literal

import httpx

from webbpulse.integrations.github import API_ROOT, GitHubError
from webbpulse.ops.gh import ORGANIZATION_VARIABLE, PROFILE_VARIABLE, REGION_VARIABLE, require_usable_token
from webbpulse.ops.gh_authorship import IDENTIFIER_PATTERN, AuthorshipLedger, session_id
from webbpulse.ops.gh_token import (
    DEFAULT_ORGANIZATION,
    DEFAULT_PROFILE,
    DEFAULT_REGION,
    EXIT_FAILURE,
    EXIT_OK,
    EXIT_USAGE,
    SecretReader,
    TokenMintError,
    mint_organization_token,
    read_app_settings,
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
]

PROG: Final = "webbpulse-gh-review"
REVIEWER_SECRET_ID: Final = "webbpulse-platform/reviewer-github-app"
REVIEWER_APP_ID: Final = "6281094"
AGENT_APP_LOGIN: Final = "webbpulse-agent[bot]"
EXIT_REFUSED: Final = 3
REPOSITORY_PATTERN: Final = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
UNKNOWN_SESSION: Final = (
    "the approving session is unknown (CLAUDE_CODE_SESSION_ID is unset), so separation of duties cannot be shown"
)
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


def approval_refusal(facts: PullRequestFacts, session: str | None, recorded: frozenset[str]) -> str | None:
    """Why this session must not approve the pull request, or None when it may.

    Args:
        facts: The pull request as GitHub described it.
        session: The approving session's id, or None when it is unknown.
        recorded: Every session the authorship ledger holds for the pull request's head branch.

    Returns:
        A reason when the session is unknown, the pull request is not open, the session opened
        or pushed the branch, or the Agent App authored it with no recorded authoring session;
        otherwise None.
    """
    if session is None:
        return UNKNOWN_SESSION
    if facts.state != "open":
        return f"the pull request is {facts.state}, not open"
    if session in recorded:
        return "this session opened or pushed the pull request's branch, and may not approve its own work"
    if facts.author == AGENT_APP_LOGIN and not recorded:
        return "no authoring session is recorded for this agent pull request, so separation of duties cannot be shown"
    return None


def review_body(body: str, agent_id: str, session: str | None) -> str:
    """The review body with the reviewing agent's identity appended.

    Args:
        body: The reviewer's own text.
        agent_id: The reviewing agent's id.
        session: The reviewing session's id, or None when unknown.

    Returns:
        The body to submit.
    """
    footer = f"Reviewed by agent `{agent_id}` in session `{session or 'unknown'}` through {PROG}."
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


def _repository(value: str) -> str:
    """Validate a `--repo` argument.

    Args:
        value: The argument as typed.

    Returns:
        The value.

    Raises:
        argparse.ArgumentTypeError: It is not `owner/name`.
    """
    if not REPOSITORY_PATTERN.fullmatch(value):
        msg = "must be owner/name"
        raise argparse.ArgumentTypeError(msg)
    return value


def _number(value: str) -> int:
    """Validate a pull request number.

    Args:
        value: The argument as typed.

    Returns:
        The number.

    Raises:
        argparse.ArgumentTypeError: It is not a positive whole number.
    """
    if not value.isdigit() or int(value) <= 0:
        msg = "must be a positive whole number"
        raise argparse.ArgumentTypeError(msg)
    return int(value)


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
    parser.add_argument("number", type=_number, help="the pull request number")
    parser.add_argument("--repo", "-R", required=True, type=_repository, help="the repository, as owner/name")
    parser.add_argument("--agent-id", required=True, type=_identifier, help="the reviewing agent's id")
    parser.add_argument("--body", "-b", required=True, type=_body, help="the review text")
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
        user, head = data.get("user"), data.get("head")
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
            return PullRequestFacts(state, author, head_repo, head_branch, head_sha)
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
) -> str:
    """Check the pull request and submit the review on its head commit.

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
        facts = _facts(response.json())
        if event == "APPROVE":
            recorded = ledger.sessions(facts.head_repo, facts.head_branch) if ledger is not None else frozenset()
            reason = approval_refusal(facts, session, recorded)
            if reason is not None:
                msg = f"refusing to approve {repo}#{number}: {reason}"
                raise ReviewRefused(msg)
        payload = {"event": event, "body": review_body(body, agent_id, session), "commit_id": facts.head_sha}
        response = client.post(reviews_path, json=payload)
        if response.status_code != httpx.codes.OK:
            msg = f"GitHub refused the review on {repo}#{number}: {_error_message(response)}"
            raise GitHubError(msg)
        data: object = response.json()
    review_id = data.get("id") if isinstance(data, dict) else None
    return f"{event} review {review_id} submitted on {repo}#{number} at {facts.head_sha}"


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
    *,
    secrets: SecretReader | None = None,
    http: httpx.Client | None = None,
    clock: Callable[[], float] = time.time,
) -> str:
    """Mint a fresh Reviewer App installation token, held only by the caller.

    Args:
        environ: The environment, read for the organization, profile and region.
        secrets: A Secrets Manager client, defaulting to one on the configured SSO profile.
        http: An `httpx.Client` for the token exchange, for tests.
        clock: The epoch-seconds clock.

    Returns:
        The token value, known to be non-empty, unexpired and shell-safe.

    Raises:
        TokenMintError: The secret is missing or malformed, belongs to another App, or the
            token is unusable. The message never carries the key or the token.
        GitHubError: GitHub refused the App JWT or the exchange.
        BotoCoreError: boto3 could not find or refresh credentials.
        ClientError: Secrets Manager refused the read.
    """
    reader = secrets or _secrets_client(
        _setting(environ, PROFILE_VARIABLE, DEFAULT_PROFILE), _setting(environ, REGION_VARIABLE, DEFAULT_REGION)
    )
    settings = read_app_settings(reader, REVIEWER_SECRET_ID)
    if settings.app_id != REVIEWER_APP_ID:
        msg = f"{REVIEWER_SECRET_ID} holds another App's credentials, not the WebbPulse Reviewer App's"
        raise TokenMintError(msg)
    token = mint_organization_token(
        settings, _setting(environ, ORGANIZATION_VARIABLE, DEFAULT_ORGANIZATION), http=http, clock=clock
    )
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
        clock: The epoch-seconds clock.

    Returns:
        `EXIT_OK`, `EXIT_REFUSED`, `EXIT_FAILURE` or `EXIT_USAGE`.
    """
    env: Mapping[str, str] = os.environ if environ is None else environ
    out: IO[str] = stdout if stdout is not None else sys.stdout
    err: IO[str] = stderr if stderr is not None else sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_USAGE
    session = session_id(env)
    if args.event == "APPROVE" and session is None:
        print(f"{PROG}: refusing to approve: {UNKNOWN_SESSION}", file=err)
        return EXIT_REFUSED
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        print(f"{PROG}: needs boto3; install webbpulse[gh-token]", file=err)
        return EXIT_FAILURE
    try:
        token = mint_reviewer_token(env, secrets=secrets, http=http, clock=clock)
        summary = submit_review(
            repo=args.repo,
            number=args.number,
            event=args.event,
            body=args.body,
            agent_id=args.agent_id,
            session=session,
            ledger=ledger or AuthorshipLedger.from_environment(env),
            token=token,
            transport=transport,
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
