"""Role reviews: who may submit one, how its body marks it, and `webbpulse-gh-review-verify`, which checks it.

GitHub records every area's review as the one Reviewer App, so a security approval looks like
any other (PLAT-1049). `webbpulse-gh-review --role sec` marks it: the tool accepts the role only
from an agent id listed in the roster at `~/.config/webbpulse/review-roles.json`, and ends the
body with two trailer lines:

    Review-Role: sec
    Reviewed-Head: <the full sha the review is submitted against>

The roster is `{"version": 1, "roles": {"sec": ["<agent id>"]}, "updated_at": "<ISO 8601>"}`. The
hub writes it and this package only reads it, at a path no environment variable changes. A review
without a role never reads it.

`is_role_approval` decides whether a pull request's reviews hold a role approval at one exact
head, and `webbpulse-gh-review-verify` answers the same question from GitHub with the Agent App's
token, never the Reviewer App's:

    webbpulse-gh-review-verify 395 -R WebbPulse/webbpulse-python --role sec --commit <sha>

Its optional `--agent-id` names the calling agent for local command hooks that require one. It is
never read, so it cannot change the answer.

This stops mistakes, not deliberate misuse. The trailer is plain text, anyone who can mint the
Reviewer App's token can post it directly, agent ids are self-reported, and the roster is a file
the user can edit.
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, TYPE_CHECKING, Final, Literal

import httpx

from webbpulse.integrations.github import GitHubAppClient, GitHubError, PullRequestReview
from webbpulse.ops.gh import (
    ORGANIZATION_VARIABLE,
    PROFILE_VARIABLE,
    REGION_VARIABLE,
    SECRET_ID_VARIABLE,
    require_usable_token,
)
from webbpulse.ops.gh_token import (
    DEFAULT_ORGANIZATION,
    DEFAULT_PROFILE,
    DEFAULT_REGION,
    DEFAULT_SECRET_ID,
    EXIT_FAILURE,
    EXIT_OK,
    EXIT_USAGE,
    TokenMintError,
    obtain_token,
    safe_keyring,
    version_refusal,
)

if TYPE_CHECKING:
    from webbpulse.device_login import KeyringBackend

__all__ = [
    "CUTOVER",
    "EXIT_NOT_APPROVED",
    "REVIEWED_HEAD_TRAILER",
    "REVIEWER_APP_LOGIN",
    "REVIEW_ROLES",
    "REVIEW_ROLE_TRAILER",
    "ROSTER_RELATIVE_PATH",
    "ReviewRole",
    "body_refusal",
    "commit_argument",
    "is_role_approval",
    "main",
    "number_argument",
    "repository_argument",
    "role_trailers",
    "roster_path",
    "roster_refusal",
]

ReviewRole = Literal["sec"]
"""The roles a review can be marked with."""

CUTOVER: Final = datetime(2026, 12, 28, 4, 40, tzinfo=UTC)
"""When `SEC review: APPROVE at <sha>` approvals without trailers stop counting, by submission time.

It is the moment the new tool and its role roster were installed, so approvals written with the old tool count.
An approval submitted earlier counts for good.
"""

PROG: Final = "webbpulse-gh-review-verify"
REVIEW_ROLES: Final[tuple[ReviewRole, ...]] = ("sec",)
REVIEWER_APP_LOGIN: Final = "webbpulse-reviewer[bot]"
REVIEW_ROLE_TRAILER: Final = "Review-Role"
REVIEWED_HEAD_TRAILER: Final = "Reviewed-Head"
ROSTER_RELATIVE_PATH: Final = Path(".config/webbpulse/review-roles.json")
ROSTER_VERSION: Final = 1
EXIT_NOT_APPROVED: Final = 3
VOIDING_STATES: Final = frozenset({"CHANGES_REQUESTED", "DISMISSED"})
REPOSITORY_PATTERN: Final = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
COMMIT_PATTERN: Final = re.compile(r"^[0-9a-f]{40}$")
TRAILER_PATTERN: Final = re.compile(rf"^\W*({REVIEW_ROLE_TRAILER}|{REVIEWED_HEAD_TRAILER})\W*:", re.IGNORECASE)
LEGACY_APPROVAL_PATTERN: Final = re.compile(r"SEC review: APPROVE at ([0-9a-f]{40})(?: \(stacked on #[0-9]+\))?")
SEC_PREFIX: Final = "sec review"
PREFIX_MARKUP: Final = "*#> \t"


def repository_argument(value: str) -> str:
    """Validate a `--repo` argument.

    Args:
        value: The argument as typed.

    Returns:
        The value.

    Raises:
        argparse.ArgumentTypeError: It is not `owner/name`.
    """
    if not REPOSITORY_PATTERN.fullmatch(value) or value.split("/", 1)[1] in {".", ".."}:
        msg = "must be owner/name"
        raise argparse.ArgumentTypeError(msg)
    return value


def number_argument(value: str) -> int:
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


def commit_argument(value: str) -> str:
    """Validate a `--commit` argument.

    Args:
        value: The raw argument.

    Returns:
        The commit sha.

    Raises:
        argparse.ArgumentTypeError: It is not a full 40-character lowercase hex sha.
    """
    if not COMMIT_PATTERN.fullmatch(value):
        msg = "must be a full 40-character lowercase hex commit sha"
        raise argparse.ArgumentTypeError(msg)
    return value


def roster_path() -> Path:
    """Where the hub keeps the roster, under the home directory of the account running this.

    The home comes from the password database, so `HOME` does not move the roster.

    Returns:
        The roster's path.

    Raises:
        KeyError: The running account has no password database entry.
    """
    return Path(pwd.getpwuid(os.getuid()).pw_dir) / ROSTER_RELATIVE_PATH


def _roster_problem(path: Path, role: ReviewRole, agent: str) -> str | None:
    """What about the roster keeps `agent` from acting as `role`, or None.

    Args:
        path: The roster file.
        role: The role asked for.
        agent: The reviewing agent's id.

    Returns:
        The problem, phrased to follow the file's name, or None when the agent is listed.
    """
    try:
        roster: object = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "does not exist"
    except OSError as exc:
        return f"could not be read ({exc.strerror})"
    except ValueError:
        return "is not valid JSON"
    if not isinstance(roster, dict):
        return "is not a JSON object"
    version = roster.get("version")
    if type(version) is not int or version != ROSTER_VERSION:
        return f"is not a version {ROSTER_VERSION} roster"
    roles = roster.get("roles")
    agents = roles.get(role, []) if isinstance(roles, dict) else None
    if not isinstance(agents, list) or not all(isinstance(entry, str) for entry in agents):
        return f"does not hold a list of agent ids in roles.{role}"
    return None if agent in agents else f"does not list agent {agent} in roles.{role}"


def roster_refusal(role: ReviewRole, agent: str, path: Path | None = None) -> str | None:
    """Why `agent` may not review as `role`, or None when the roster lists it.

    Args:
        role: The role asked for.
        agent: The reviewing agent's id.
        path: The roster file, defaulting to `roster_path()`.

    Returns:
        A reason naming the file and saying the hub must add the id, or None.
    """
    try:
        roster = path if path is not None else roster_path()
    except KeyError:
        return f"--role {role} needs ~/{ROSTER_RELATIVE_PATH}, and this account has no home directory"
    problem = _roster_problem(roster, role, agent)
    if problem is None:
        return None
    return f"--role {role} is refused: {roster} {problem}; the hub must add the id to roles.{role} there"


def _has_sec_prefix(body: str) -> bool:
    """Whether the first non-blank line reads as a security review.

    Args:
        body: The review body.

    Returns:
        True when the line starts with `SEC review` in any case, once leading Markdown is dropped.
    """
    first = next((line for line in body.splitlines() if line.strip()), "")
    return first.lstrip(PREFIX_MARKUP).lower().startswith(SEC_PREFIX)


def body_refusal(body: str, role: ReviewRole | None) -> str | None:
    """Why this body may not be submitted with this role, or None when it may.

    Args:
        body: The reviewer's own text.
        role: The role given, or None.

    Returns:
        A reason when the text writes a role trailer itself, or opens as a security review
        without `--role sec`; otherwise None.
    """
    if any(TRAILER_PATTERN.match(line) for line in body.splitlines()):
        return (
            f"the body has a {REVIEW_ROLE_TRAILER} or {REVIEWED_HEAD_TRAILER} line, which only --role may add; "
            "reword that line"
        )
    if role != "sec" and _has_sec_prefix(body):
        return 'a body that starts with "SEC review" needs --role sec'
    return None


def role_trailers(role: str, head_sha: str) -> str:
    """The two lines that mark a review as `role`'s at one commit.

    Args:
        role: The reviewing role.
        head_sha: The commit the review is submitted against.

    Returns:
        The trailer lines.
    """
    return f"{REVIEW_ROLE_TRAILER}: {role}\n{REVIEWED_HEAD_TRAILER}: {head_sha}"


def _submitted_at(review: PullRequestReview) -> datetime | None:
    """When a review was submitted.

    Args:
        review: The review.

    Returns:
        The aware time, or None when it is missing or malformed.
    """
    try:
        submitted = datetime.fromisoformat(review.get("submitted_at") or "")
    except ValueError:
        return None
    return submitted if submitted.tzinfo is not None else None


def _is_role_review(review: PullRequestReview, role: str, head_sha: str) -> bool:
    """Whether a Reviewer App review on `head_sha` speaks for `role`.

    Args:
        review: A review by the Reviewer App whose `commit_id` is `head_sha`.
        role: The role.
        head_sha: The commit.

    Returns:
        True for a review with exactly the two trailers `role_trailers` writes. True too for
        requested changes or a dismissal that names the role in a trailer or, for security,
        opens with `SEC review`, whichever commit its body names. For security, True as well
        for a review without trailers submitted before `CUTOVER` whose first line approves
        this commit.
    """
    body = review["body"] or ""
    lines = body.splitlines()
    names_role = f"{REVIEW_ROLE_TRAILER}: {role}" in lines or (role == "sec" and _has_sec_prefix(body))
    if review["state"] in VOIDING_STATES and names_role:
        return True
    trailers = [line for line in lines if TRAILER_PATTERN.match(line)]
    if trailers:
        return sorted(trailers) == sorted(role_trailers(role, head_sha).splitlines())
    submitted = _submitted_at(review)
    if role != "sec" or submitted is None or submitted >= CUTOVER:
        return False
    approval = LEGACY_APPROVAL_PATTERN.fullmatch(lines[0]) if lines else None
    return approval is not None and approval.group(1) == head_sha


def is_role_approval(reviews: Sequence[PullRequestReview], *, role: ReviewRole, head_sha: str) -> bool:
    """Whether the latest review by `role` at exactly `head_sha` is an approval.

    Only reviews by `webbpulse-reviewer[bot]` whose `commit_id` is `head_sha` are considered. One
    speaks for the role when its body has exactly one `Review-Role` line naming the role and one
    `Reviewed-Head` line naming `head_sha`. A review submitted before `CUTOVER` may instead open
    with exactly `SEC review: APPROVE at <head_sha>`, optionally followed by ` (stacked on #<n>)`,
    and counts whenever this is asked. Any other text on that line, such as a scope that limits
    the approval, is not a role approval.

    The sha in the body is the proof of what was reviewed. When GitHub rebases a stacked pull
    request it moves an existing review's `commit_id` to the new head and keeps it approved, so
    `commit_id` alone shows nothing and an approval needs both to be `head_sha`.

    Requested changes or a dismissal need only `commit_id` to be `head_sha`, whichever sha the
    body names and whenever submitted, when a trailer names the role or the body opens with
    `SEC review`. The latest of all these by `submitted_at` decides, so later requested changes,
    a dismissal or a role comment ends an approval. Reviews that cannot be ordered are never an
    approval.

    This stops mistakes, not deliberate misuse. The trailer is plain text, anyone who can mint
    the Reviewer App's token can post it directly, agent ids are self-reported, and the roster
    is a file the user can edit.

    Args:
        reviews: Every review of the pull request, as GitHub's REST API answers them.
        role: The role whose approval is needed.
        head_sha: The full sha the approval must be for.

    Returns:
        True only when the latest role review is an approval.
    """
    dated: list[tuple[datetime, str]] = []
    for review in reviews:
        user = review["user"]
        if user is None or user["login"] != REVIEWER_APP_LOGIN or review["commit_id"] != head_sha:
            continue
        if not _is_role_review(review, role, head_sha):
            continue
        submitted = _submitted_at(review)
        if submitted is None:
            return False
        dated.append((submitted, review["state"]))
    if not dated:
        return False
    latest = max(submitted for submitted, _ in dated)
    return all(state == "APPROVED" for submitted, state in dated if submitted == latest)


def build_parser() -> argparse.ArgumentParser:
    """The verifier's command-line parser.

    Returns:
        The parser.
    """
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Exit 0 only when a pull request's head holds a current approval by one review role.",
        allow_abbrev=False,
    )
    parser.add_argument("number", type=number_argument, help="the pull request number")
    parser.add_argument("--repo", "-R", required=True, type=repository_argument, help="the repository, as owner/name")
    parser.add_argument("--role", required=True, choices=REVIEW_ROLES, help="the role whose approval is needed")
    parser.add_argument(
        "--commit", required=True, type=commit_argument, help="the commit it must be for, which must be the head"
    )
    parser.add_argument(
        "--agent-id", default=None, help="the calling agent's id, for local command hooks; does not affect the result"
    )
    return parser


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


def _verify(client: GitHubAppClient, repo: str, number: int, role: ReviewRole, commit: str) -> str | None:
    """Why the pull request lacks the role's approval at `commit`, or None when it has it.

    Args:
        client: The GitHub client.
        repo: The repository's `owner/name`.
        number: The pull request number.
        role: The role whose approval is needed.
        commit: The commit it must be for.

    Returns:
        A one-line reason, or None.

    Raises:
        GitHubError: GitHub refused or failed a request, or its answer could not be read in full.
    """
    reviews = client.list_pull_request_reviews(repo, number)
    head = client.get_pull_request(repo, number).head_sha
    if head != commit:
        return f"--commit {commit} is not the head of {repo}#{number}, which is {head or 'unknown'}"
    if not is_role_approval(reviews, role=role, head_sha=commit):
        return f"{repo}#{number} has no current {role} approval at {commit}"
    return None


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    http: httpx.Client | None = None,
    keyring_backend: KeyringBackend | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Run `webbpulse-gh-review-verify` and return its exit code.

    Args:
        argv: The arguments, defaulting to `sys.argv[1:]`.
        environ: The environment, defaulting to `os.environ`.
        stdout: Where the confirmation goes, defaulting to `sys.stdout`.
        stderr: Where the reason for a failure goes, defaulting to `sys.stderr`.
        http: An `httpx.Client` for GitHub, for tests.
        keyring_backend: The keyring the Agent App token is cached in, defaulting to the OS
            keyring when it is safe.
        clock: The epoch-seconds clock.
        sleep: Waits between retried reads, for tests.

    Returns:
        `EXIT_OK` only when the approval is there; `EXIT_NOT_APPROVED` when it is not or
        `--commit` is not the head; `EXIT_FAILURE` when it could not be checked; `EXIT_USAGE`
        for bad arguments.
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
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        print(f"{PROG}: needs boto3; install webbpulse[gh-token]", file=err)
        return EXIT_FAILURE
    profile = _setting(env, PROFILE_VARIABLE, DEFAULT_PROFILE)
    try:
        token = obtain_token(
            organization=_setting(env, ORGANIZATION_VARIABLE, DEFAULT_ORGANIZATION),
            profile=profile,
            region=_setting(env, REGION_VARIABLE, DEFAULT_REGION),
            secret_id=_setting(env, SECRET_ID_VARIABLE, DEFAULT_SECRET_ID),
            http=http,
            keyring=keyring_backend or safe_keyring(),
            clock=clock,
        )
        require_usable_token(token, clock=clock)
        with GitHubAppClient(token_source=lambda: token, client=http, clock=clock, sleep=sleep) as client:
            reason = _verify(client, args.repo, args.number, args.role, args.commit)
    except (TokenMintError, GitHubError, ValueError) as exc:
        print(f"{PROG}: could not verify: {' '.join(str(exc).split())}", file=err)
        return EXIT_FAILURE
    except (BotoCoreError, ClientError) as exc:
        cause = " ".join(str(exc).split())
        print(f"{PROG}: {cause}; if the SSO session expired, run aws sso login --profile {profile}", file=err)
        return EXIT_FAILURE
    if reason is not None:
        print(f"{PROG}: {reason}", file=err)
        return EXIT_NOT_APPROVED
    print(f"{args.repo}#{args.number} has a current {args.role} approval at {args.commit}", file=out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
