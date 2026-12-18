"""Which agents created or pushed a pull request's branch, for separation of duties.

`webbpulse-gh-review` must refuse to approve a pull request when the approving agent is the one
that wrote it (PLAT-795, PLAT-814). Every agent PR is authored and pushed by the same WebbPulse
Agent App, so GitHub cannot tell agents apart, and commit trailers or PR body footers that name
an agent are banned from the history. The record is therefore kept out of band, on the machine
the agents share: an append-only JSON-lines ledger that the reviewer reads before it approves.
Three writers append to it:

- `webbpulse-gh pr create` records its `--head` branch, or the checkout's branch;
- `webbpulse-gh-pre-push`, installed as git's `pre-push` hook, records every branch a push
  updates, read from the hook's standard input, so `git push origin HEAD:tw/other`, an SSH
  remote and a credential git cached in the keychain are all recorded (PLAT-803);
- `webbpulse-gh auth git-credential get`, which git runs as the credential helper, records the
  checkout's branch as a fallback for a machine without the hook, but only for an agent that
  set `WEBBPULSE_AGENT_ID`, because it cannot tell a push from a fetch.

Every record names the agent and its session. The Claude Code harness sets
`CLAUDE_CODE_SESSION_ID` in every agent shell, but every subagent of one session shares it and
the harness exposes no per-agent id to a subagent's shell, so the agent id comes from
`WEBBPULSE_AGENT_ID`, which the agent sets on the command that opens or pushes (its own agent id
as its orchestrator gave it, or any id stable for that agent's work). Without it, `pr create`
and the `pre-push` hook, which know they are authoring, write a line that names the session
alone, exactly like a line written before PLAT-814, and the reviewer then refuses every agent in
that session, so an agent cannot slip past the gate by leaving its id out; it only costs its
siblings the right to approve. A `WEBBPULSE_AGENT_ID` that is set but blank or
not a plain identifier is a mistake, and `pr create` and the `pre-push` hook refuse it. Nothing
is recorded or refused for a process outside an agent session, such as the owner pushing by
hand.

This is mistake prevention, not a security boundary: an agent can name any agent id, and any
process running as the same user can rewrite the ledger or read the Reviewer App's key
(PLAT-802). It stops an agent approving its own work by accident, not a hostile one.

The ledger lives at `$WEBBPULSE_GH_LEDGER`, or `$HOME/.local/state/webbpulse/gh-authorship.jsonl`.
A credential request made from a checkout records that checkout's branch even when the request
was for a fetch, which can only make the reviewer refuse more often, never approve more often.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import IO, Final, Literal, Protocol

__all__ = [
    "AGENT_VARIABLE",
    "IDENTIFIER_PATTERN",
    "LEDGER_VARIABLE",
    "PRE_PUSH_PROG",
    "SESSION_VARIABLE",
    "Author",
    "AuthorshipLedger",
    "AuthorshipRecord",
    "GitRunner",
    "PushedBranch",
    "Via",
    "agent_id",
    "authorship_action",
    "authorship_refusal",
    "parse_pre_push",
    "parse_repository",
    "pre_push_main",
    "record_authorship",
    "run_git",
    "session_id",
]

SESSION_VARIABLE: Final = "CLAUDE_CODE_SESSION_ID"
AGENT_VARIABLE: Final = "WEBBPULSE_AGENT_ID"
PRE_PUSH_PROG: Final = "webbpulse-gh-pre-push"
LEDGER_VARIABLE: Final = "WEBBPULSE_GH_LEDGER"
LEDGER_RELATIVE_PATH: Final = Path(".local/state/webbpulse/gh-authorship.jsonl")
IDENTIFIER_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
REPOSITORY_PATTERN: Final = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
REMOTE_PATTERN: Final = re.compile(
    r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+/[^/]+?)(?:\.git)?/?$"
)
HEAD_FLAGS: Final = ("--head", "-H")
REPO_FLAGS: Final = ("--repo", "-R")
BRANCH_REF_PREFIX: Final = "refs/heads/"
ZERO_SHA_PATTERN: Final = re.compile(r"^0+$")
PRE_PUSH_FIELDS: Final = 4
INVALID_AGENT: Final = (
    f"{AGENT_VARIABLE} is set but blank or not a plain identifier; unset it or name the agent, "
    f"for example {AGENT_VARIABLE}=<your agent id> git push"
)

Via = Literal["pr-create", "push", "pre-push"]
"""How an agent touched a branch: opened a pull request from it, asked for credentials to push it, or pushed it."""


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


def agent_id(environ: Mapping[str, str]) -> str | None:
    """The calling agent's id, from `WEBBPULSE_AGENT_ID`.

    Args:
        environ: The environment to read.

    Returns:
        The id, or None when it is unset, blank or not a plain identifier.
    """
    value = environ.get(AGENT_VARIABLE, "").strip()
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
    """One agent's touch on one branch, as one ledger line; `agent` is None when the agent did not name itself."""

    repo: str
    branch: str
    session: str
    agent: str | None
    via: Via
    at: float


@dataclass(frozen=True, slots=True)
class Author:
    """Who a ledger line says touched a branch.

    `agent` is None for a line whose writer named no agent, including every line written before
    agent ids were recorded.
    """

    session: str
    agent: str | None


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

    def authors(self, repo: str, branch: str) -> frozenset[Author]:
        """Every agent and session recorded against a branch.

        Args:
            repo: The repository's `owner/name`, matched without regard to case.
            branch: The branch name, matched exactly.

        Returns:
            The authors; empty when the ledger is missing or holds no record for the branch. A
            line with no agent id, or one that is not a string, yields an author whose `agent`
            is None.

        Raises:
            OSError: The ledger exists but could not be read.
        """
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return frozenset()
        found: set[Author] = set()
        for line in text.splitlines():
            try:
                entry: object = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            recorded_repo, recorded_session = entry.get("repo"), entry.get("session")
            recorded_branch, recorded_agent = entry.get("branch"), entry.get("agent")
            if (
                isinstance(recorded_repo, str)
                and isinstance(recorded_session, str)
                and recorded_repo.lower() == repo.lower()
                and recorded_branch == branch
            ):
                agent = recorded_agent if isinstance(recorded_agent, str) and recorded_agent else None
                found.add(Author(session=recorded_session, agent=agent))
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


def _invalid_agent(environ: Mapping[str, str]) -> bool:
    """Whether `WEBBPULSE_AGENT_ID` is set but does not name an agent.

    Args:
        environ: The environment to read.

    Returns:
        True when the variable is present and blank or not a plain identifier.
    """
    return AGENT_VARIABLE in environ and agent_id(environ) is None


def authorship_refusal(args: Sequence[str], environ: Mapping[str, str]) -> str | None:
    """Why `webbpulse-gh` must not run a command that opens a pull request, or None when it may.

    Args:
        args: The arguments for `gh`.
        environ: The environment, read for the session and agent ids.

    Returns:
        A reason when the command is `pr create`, the caller is in an agent session, and
        `WEBBPULSE_AGENT_ID` is set but blank or malformed; otherwise None. An unset variable
        is allowed, and the record then names the session alone.
    """
    if authorship_action(args) != "pr-create" or session_id(environ) is None or not _invalid_agent(environ):
        return None
    return INVALID_AGENT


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
    """Record the calling agent against the branch a `pr create` or push credential request is for.

    The branch is `pr create`'s `--head`, or the checkout's current branch; the repository is
    `pr create`'s `--repo`, or the checkout's `origin`. A `--head` of the form `owner:branch`
    keeps the branch part. Without a valid `WEBBPULSE_AGENT_ID` a `pr create` record names the
    session alone, which makes the reviewer refuse every agent in that session; a credential
    request records nothing, because it may be a fetch by an agent that authored nothing.

    Args:
        args: The arguments for `gh`.
        environ: The environment, read for the session and agent ids and the ledger's location.
        git: Runs `git` in the current checkout.
        ledger: The ledger to write, defaulting to the one `environ` points at.
        clock: The epoch-seconds clock.

    Returns:
        None when there was nothing to record or the record was written, otherwise a warning
        that says why it was not. The command itself is never blocked here.
    """
    via = authorship_action(args)
    session = session_id(environ)
    if via is None or session is None:
        return None
    agent = agent_id(environ)
    if agent is None and via == "push":
        return None
    target = ledger or AuthorshipLedger.from_environment(environ)
    if target is None:
        return "no HOME or WEBBPULSE_GH_LEDGER, so this agent's authorship was not recorded"
    head = _flag_value(args, HEAD_FLAGS) if via == "pr-create" else None
    branch = head.rsplit(":", 1)[-1] if head else _git_output(git, ["rev-parse", "--abbrev-ref", "HEAD"], environ)
    repo_flag = _flag_value(args, REPO_FLAGS) if via == "pr-create" else None
    if repo_flag:
        repo: str | None = repo_flag.removeprefix("github.com/")
    else:
        remote = _git_output(git, ["remote", "get-url", "origin"], environ)
        repo = parse_repository(remote) if remote else None
    if not branch or branch == "HEAD" or repo is None or not REPOSITORY_PATTERN.fullmatch(repo):
        return "could not tell the repository and branch, so this agent's authorship was not recorded"
    try:
        target.append(AuthorshipRecord(repo=repo, branch=branch, session=session, agent=agent, via=via, at=clock()))
    except OSError as exc:
        return f"could not write the authorship ledger ({exc.strerror}), so this agent's authorship was not recorded"
    return None


@dataclass(frozen=True, slots=True)
class PushedBranch:
    """One branch a push creates or updates, as git's `pre-push` hook reports it."""

    branch: str
    sha: str


def parse_pre_push(text: str) -> list[PushedBranch]:
    """The branches a push creates or updates, from the `pre-push` hook's standard input.

    Git writes one `<local ref> <local sha> <remote ref> <remote sha>` line per ref. A deletion
    (an all-zero local sha) and a ref outside `refs/heads/`, such as a tag, author nothing and
    are skipped, as is a malformed line.

    Args:
        text: The hook's whole standard input.

    Returns:
        Each pushed branch, named as the remote will know it, in input order.
    """
    pushed: list[PushedBranch] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != PRE_PUSH_FIELDS:
            continue
        _, local_sha, remote_ref, _ = fields
        if ZERO_SHA_PATTERN.fullmatch(local_sha) or not remote_ref.startswith(BRANCH_REF_PREFIX):
            continue
        branch = remote_ref.removeprefix(BRANCH_REF_PREFIX)
        if branch:
            pushed.append(PushedBranch(branch=branch, sha=local_sha))
    return pushed


def pre_push_main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    stderr: IO[str] | None = None,
    ledger: AuthorshipLedger | None = None,
    clock: Callable[[], float] = time.time,
) -> int:
    """Run as git's `pre-push` hook: record the pushing agent against every branch it pushes.

    Git calls the hook with the remote's name and URL and the refs on standard input, and
    aborts the push when it exits non-zero. Inside an agent session the push is refused when
    `WEBBPULSE_AGENT_ID` is set but blank or malformed, or when the ledger cannot be written, so
    a push is never left unrecorded. An unset `WEBBPULSE_AGENT_ID` records the session alone.
    Outside an agent session, and for a remote that is not a GitHub
    repository, it records nothing and allows the push.

    Args:
        argv: The hook's arguments, the remote's name and URL, defaulting to `sys.argv[1:]`.
        environ: The environment, defaulting to `os.environ`.
        stdin: The refs git is pushing, defaulting to `sys.stdin`.
        stderr: Where diagnostics go, defaulting to `sys.stderr`.
        ledger: The ledger to write, defaulting to the one `environ` points at.
        clock: The epoch-seconds clock.

    Returns:
        0 to let the push proceed, 1 to abort it.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    env: Mapping[str, str] = os.environ if environ is None else environ
    source: IO[str] = stdin if stdin is not None else sys.stdin
    err: IO[str] = stderr if stderr is not None else sys.stderr
    pushed = parse_pre_push(source.read())
    session = session_id(env)
    if session is None:
        return 0
    repo = parse_repository(args[1]) if len(args) > 1 else None
    if repo is None or not pushed:
        return 0
    if _invalid_agent(env):
        print(f"{PRE_PUSH_PROG}: refusing the push: {INVALID_AGENT}", file=err)
        return 1
    agent = agent_id(env)
    target = ledger or AuthorshipLedger.from_environment(env)
    if target is None:
        print(f"{PRE_PUSH_PROG}: refusing the push: no HOME or WEBBPULSE_GH_LEDGER to record it in", file=err)
        return 1
    try:
        for branch in pushed:
            target.append(
                AuthorshipRecord(
                    repo=repo, branch=branch.branch, session=session, agent=agent, via="pre-push", at=clock()
                )
            )
    except OSError as exc:
        print(f"{PRE_PUSH_PROG}: refusing the push: could not write the authorship ledger ({exc.strerror})", file=err)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(pre_push_main())
