"""Which agent sessions created or pushed a pull request's branch, for separation of duties.

`webbpulse-gh-review` must refuse to approve a pull request when the approving session is the
one that wrote it (PLAT-795). Every agent PR is authored and pushed by the same WebbPulse Agent
App, so GitHub cannot tell sessions apart, and commit trailers or PR body footers that name a
session are banned from the history. The record is therefore kept out of band, on the machine
the sessions share: an append-only JSON-lines ledger that `webbpulse-gh` writes whenever a
session creates a pull request (`pr create`) or asks for git credentials to push
(`auth git-credential get`, which git runs as the credential helper), and that the reviewer
reads before it approves.

A session is the `CLAUDE_CODE_SESSION_ID` the Claude Code harness sets in every agent shell.
Nothing is recorded for a process without one, such as the owner pushing by hand. The ledger
lives at `$WEBBPULSE_GH_LEDGER`, or `$HOME/.local/state/webbpulse/gh-authorship.jsonl`.

The ledger over-records on purpose: a credential request made from a checkout records that
checkout's branch even when the request was for a fetch, which can only make the reviewer
refuse more often, never approve more often.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final, Literal, Protocol

__all__ = [
    "IDENTIFIER_PATTERN",
    "LEDGER_VARIABLE",
    "SESSION_VARIABLE",
    "AuthorshipLedger",
    "AuthorshipRecord",
    "GitRunner",
    "Via",
    "authorship_action",
    "parse_repository",
    "record_authorship",
    "run_git",
    "session_id",
]

SESSION_VARIABLE: Final = "CLAUDE_CODE_SESSION_ID"
LEDGER_VARIABLE: Final = "WEBBPULSE_GH_LEDGER"
LEDGER_RELATIVE_PATH: Final = Path(".local/state/webbpulse/gh-authorship.jsonl")
IDENTIFIER_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
REPOSITORY_PATTERN: Final = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
REMOTE_PATTERN: Final = re.compile(
    r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+/[^/]+?)(?:\.git)?/?$"
)
HEAD_FLAGS: Final = ("--head", "-H")
REPO_FLAGS: Final = ("--repo", "-R")

Via = Literal["pr-create", "push"]
"""How a session touched a branch: opened a pull request from it, or asked for credentials to push it."""


class GitRunner(Protocol):
    """Run one read-only `git` command in the current checkout and capture its output."""

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
        """Run `args` with `env`.

        Args:
            args: The full argv, `git` first.
            env: Its whole environment.

        Returns:
            Its return code and captured standard output and error, as text.
        """
        ...


def run_git(args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
    """Run `git` with its standard input closed, so it never reads what git sent the credential helper.

    Args:
        args: The full argv, `git` first.
        env: Its whole environment.

    Returns:
        Its return code and captured standard output and error.
    """
    return subprocess.run(
        args, env=dict(env), stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=10
    )


def session_id(environ: Mapping[str, str]) -> str | None:
    """The calling agent session's id, from the variable the Claude Code harness sets.

    Args:
        environ: The environment to read.

    Returns:
        The id, or None when it is unset, blank or not a plain identifier.
    """
    value = environ.get(SESSION_VARIABLE, "").strip()
    return value if IDENTIFIER_PATTERN.fullmatch(value) else None


def parse_repository(remote: str) -> str | None:
    """The `owner/name` of a GitHub remote URL.

    Args:
        remote: An HTTPS or SSH remote URL.

    Returns:
        The repository's full name, or None when the URL is not a github.com repository.
    """
    match = REMOTE_PATTERN.fullmatch(remote.strip())
    if match is None or not REPOSITORY_PATTERN.fullmatch(match.group(1)):
        return None
    return match.group(1)


@dataclass(frozen=True, slots=True)
class AuthorshipRecord:
    """One session's touch on one branch."""

    repo: str
    branch: str
    session: str
    via: Via
    at: float


@dataclass(frozen=True, slots=True)
class AuthorshipLedger:
    """The append-only JSON-lines file of `AuthorshipRecord`s."""

    path: Path

    @classmethod
    def from_environment(cls, environ: Mapping[str, str]) -> AuthorshipLedger | None:
        """The ledger `environ` points at.

        Args:
            environ: The environment to read `WEBBPULSE_GH_LEDGER` and `HOME` from.

        Returns:
            The ledger, or None when neither variable is set.
        """
        explicit = environ.get(LEDGER_VARIABLE, "").strip()
        if explicit:
            return cls(Path(explicit))
        home = environ.get("HOME", "").strip()
        return cls(Path(home) / LEDGER_RELATIVE_PATH) if home else None

    def append(self, record: AuthorshipRecord) -> None:
        """Add one record.

        Args:
            record: The record to add.

        Raises:
            OSError: The ledger could not be created or written.
        """
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        line = json.dumps(asdict(record), sort_keys=True) + "\n"
        descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descriptor, line.encode())
        finally:
            os.close(descriptor)

    def sessions(self, repo: str, branch: str) -> frozenset[str]:
        """Every session recorded against a branch.

        Args:
            repo: The repository's `owner/name`, matched without regard to case.
            branch: The branch name, matched exactly.

        Returns:
            The session ids; empty when the ledger is missing or holds no record for the branch.

        Raises:
            OSError: The ledger exists but could not be read.
        """
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return frozenset()
        found: set[str] = set()
        for line in text.splitlines():
            try:
                entry: object = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            recorded_repo, recorded_session = entry.get("repo"), entry.get("session")
            recorded_branch = entry.get("branch")
            if (
                isinstance(recorded_repo, str)
                and isinstance(recorded_session, str)
                and recorded_repo.lower() == repo.lower()
                and recorded_branch == branch
            ):
                found.add(recorded_session)
        return frozenset(found)


def _commands(args: Sequence[str]) -> list[str]:
    """The non-flag words before any `--`.

    Args:
        args: The arguments for `gh`.

    Returns:
        The command words, in order.
    """
    words = list(args)
    if "--" in words:
        words = words[: words.index("--")]
    return [word for word in words if not word.startswith("-")]


def authorship_action(args: Sequence[str]) -> Via | None:
    """Whether a `gh` command creates a pull request or hands git push credentials.

    Args:
        args: The arguments for `gh`.

    Returns:
        "pr-create" for `pr create`, "push" for `auth git-credential get`, otherwise None.
    """
    commands = _commands(args)
    if commands[:2] == ["pr", "create"]:
        return "pr-create"
    if commands[:3] == ["auth", "git-credential", "get"]:
        return "push"
    return None


def _flag_value(args: Sequence[str], flags: tuple[str, str]) -> str | None:
    """The last value given for a long flag or its short form.

    Args:
        args: The arguments for `gh`.
        flags: The long flag and its short form, such as `("--head", "-H")`.

    Returns:
        The value, or None when the flag is absent.
    """
    words = list(args)
    if "--" in words:
        words = words[: words.index("--")]
    long_flag, short_flag = flags
    value: str | None = None
    for index, word in enumerate(words):
        following = words[index + 1] if index + 1 < len(words) else None
        if word in flags:
            value = following
        elif word.startswith(f"{long_flag}="):
            value = word.removeprefix(f"{long_flag}=")
        elif word.startswith(short_flag) and len(word) > len(short_flag):
            value = word.removeprefix(short_flag).removeprefix("=")
    return value


def _git_output(git: GitRunner, args: list[str], environ: Mapping[str, str]) -> str | None:
    """One line of `git` output, or None when git failed.

    Args:
        git: Runs `git`.
        args: The `git` arguments, without `git` itself.
        environ: Its environment.

    Returns:
        The stripped standard output, or None on a failure or an empty answer.
    """
    try:
        result = git(["git", *args], environ)
    except (OSError, subprocess.SubprocessError):
        return None
    output = result.stdout.strip()
    return output if result.returncode == 0 and output else None


def record_authorship(
    args: Sequence[str],
    environ: Mapping[str, str],
    *,
    git: GitRunner = run_git,
    ledger: AuthorshipLedger | None = None,
    clock: Callable[[], float] = time.time,
) -> str | None:
    """Record the calling session against the branch a `pr create` or push credential request is for.

    The branch is `pr create`'s `--head`, or the checkout's current branch; the repository is
    `pr create`'s `--repo`, or the checkout's `origin`. A `--head` of the form `owner:branch`
    keeps the branch part.

    Args:
        args: The arguments for `gh`.
        environ: The environment, read for the session id and the ledger's location.
        git: Runs `git` in the current checkout.
        ledger: The ledger to write, defaulting to the one `environ` points at.
        clock: The epoch-seconds clock.

    Returns:
        None when there was nothing to record or the record was written, otherwise a warning
        that says why it was not. The command itself is never blocked.
    """
    via = authorship_action(args)
    session = session_id(environ)
    if via is None or session is None:
        return None
    target = ledger or AuthorshipLedger.from_environment(environ)
    if target is None:
        return "no HOME or WEBBPULSE_GH_LEDGER, so this session's authorship was not recorded"
    head = _flag_value(args, HEAD_FLAGS) if via == "pr-create" else None
    branch = head.rsplit(":", 1)[-1] if head else _git_output(git, ["rev-parse", "--abbrev-ref", "HEAD"], environ)
    repo_flag = _flag_value(args, REPO_FLAGS) if via == "pr-create" else None
    if repo_flag:
        repo: str | None = repo_flag.removeprefix("github.com/")
    else:
        remote = _git_output(git, ["remote", "get-url", "origin"], environ)
        repo = parse_repository(remote) if remote else None
    if not branch or branch == "HEAD" or repo is None or not REPOSITORY_PATTERN.fullmatch(repo):
        return "could not tell the repository and branch, so this session's authorship was not recorded"
    try:
        target.append(AuthorshipRecord(repo=repo, branch=branch, session=session, via=via, at=clock()))
    except OSError as exc:
        return f"could not write the authorship ledger ({exc.strerror}), so this session's authorship was not recorded"
    return None
