"""`webbpulse-gh`: run `gh` as the WebbPulse Agent GitHub App, failing closed.

`GH_TOKEN="$(webbpulse-gh-token)" gh ...` hands `gh` an empty `GH_TOKEN` when the helper
fails, and `gh` then quietly falls back to the operator's own login. This wrapper takes the
token in-process instead, through the same `obtain_token` path as `webbpulse-gh-token`, and
replaces itself with `gh` only once it holds a usable token:

    webbpulse-gh pr checks 123 --watch

Every argument passes through to `gh` untouched, `--version` included; the wrapper's one flag of
its own is `--webbpulse-version`, which prints the installed `webbpulse` version and exits
without obtaining a token or starting `gh` (PLAT-822). Its settings come from the environment,
each defaulting to the `webbpulse-gh-token` default: `WEBBPULSE_GH_ORGANIZATION`,
`WEBBPULSE_GH_PROFILE`, `WEBBPULSE_GH_REGION` and `WEBBPULSE_GH_SECRET_ID`.

When anything goes wrong (no `gh` on `PATH`, no AWS credentials, a missing secret, a GitHub
refusal, or a token that is empty, expired or not shell-safe) it writes the failure to stderr
and exits `EXIT_FAILURE` without starting `gh`. On success `gh` runs with `GH_TOKEN` set in its
environment, never in its arguments, after every token variable `gh` reads (`GH_TOKEN`,
`GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`) is removed, so no ambient
credential can outrank it. Because the process becomes `gh`, `gh`'s exit code is the exit code.

The wrapper refuses, before it obtains a token, every `gh` command that could hand the token to
something that prints it (PLAT-463): every `auth` subcommand except `status`, `git-credential`
and `setup-git`, `auth status` with `-t` or `--show-token`, `alias`, `extension` and `copilot`,
and any first command word that is not one of `gh`'s own top-level commands, since that word
would run a user alias or an extension with the token in its environment. It also refuses a flag
before the command or before the `auth` subcommand, because `gh` skips that flag's value and
could run a different command from the one checked (PLAT-997); put `-R` after the command. `auth
git-credential` still passes through, because git runs it as its credential helper. `GH_PAGER`,
`GH_EDITOR` and `GH_BROWSER` are pinned to harmless programs so a pager, editor or browser
setting cannot run a command that prints the environment.

Every agent on a machine calls GitHub as the same App, so the wrapper keeps all of them under
GitHub's secondary limits together (PLAT-916, see `webbpulse.ops.gh_limits`). Each `gh` call it
starts holds one of `WEBBPULSE_GH_MAX_CONCURRENCY` (default 4) machine-wide slots while it runs;
an exec'd command passes its slot to `gh`, which holds it until it exits. `auth`, `help`,
`version`, `completion` and bare flags take no slot, since git runs `auth git-credential` from
inside other `gh` commands. A read-only one-shot command (see `retry_safe`) whose output is not a
terminal runs as a child instead of being exec'd, so that when GitHub refuses it with a rate
limit the wrapper waits as told, plus jitter, and runs it again, at most `ONESHOT_RETRIES` times
and never for longer than `ONESHOT_MAX_WAIT_SECONDS` at a time; it then prints the last
attempt's output and exits with its code. A command that could change something is exec'd once
and never re-run. The slots, the retries and the watch sharing below need the shared state
directory; with no `WEBBPULSE_GH_STATE_DIR`, `XDG_CACHE_HOME` or `HOME` they are all off.

The watch commands, `pr checks --watch` and `run watch <id>`, are not handed to `gh`, whose own
watches poll every few seconds and die on the first refusal. The wrapper polls instead, with a
one-shot `gh pr checks --json name,bucket` or `gh run view --json status,conclusion` every
`--interval` seconds (`WATCH_POLL_SECONDS` when none is given, never less than
`WATCH_POLL_FLOOR_SECONDS`), and when nothing is pending, or a check failed under
`--fail-fast`, it runs `gh pr checks` or `gh run view` (with `--exit-status` when the watch had
it) once and prints that, exiting with its code. A rate-limited poll, judged only by `gh`'s
own error lines and never by standard output, does not end a watch: the wrapper prints one line
naming the limit, so it cannot be mistaken for failed checks or an
exhausted hourly quota, waits as told, and keeps going. Only
`WATCH_LIMIT_MAX_SECONDS` of nothing but rate limits, longer than the hourly quota takes to reset,
ends it, with `EXIT_RATE_LIMITED`. Before each poll inside
`REFRESH_MARGIN_SECONDS` of the token's expiry it obtains a fresh token; when that fails the
watch keeps its current token, and once that token has expired with no replacement it exits
`EXIT_TOKEN_EXPIRED`, which no `gh` command answers, so the caller can tell it from failed checks.

Only one process watches a target, named by its repository (`--repo`, `GH_REPO`, a pull
request URL, or the `origin` remote) and the rest of the command. Every other process watching
it prints one line and follows the leader's status file instead of the API, then prints the
leader's result and exits with its code; when the leader stops without a result, such as on
Ctrl-C, a follower takes over the watch.

A pull request whose checks have not registered yet, such as one opened seconds earlier, lists
no checks (PLAT-562). While none are listed the watch looks again every interval for up to
`CHECKS_GRACE_SECONDS`; when none register in that time it says so and exits `EXIT_NO_CHECKS`,
which no `gh` command answers.

`run watch` without a run id lets `gh` pick a run interactively, so it alone still runs `gh`'s
own watch as a child (PLAT-512): `REFRESH_MARGIN_SECONDS` before the token expires the wrapper
obtains a fresh one, stops the child and starts it again on the new token, retrying a failed
refresh every `REFRESH_RETRY_SECONDS`, and restarts a child that failed once its token was
stale (PLAT-625).

`webbpulse-gh stack ...` never reaches `gh`: `stack` is not a `gh` built-in, so `refusal` still
refuses it and every route to the `gh stack` extension, and the wrapper instead runs its own
`webbpulse.ops.gh_stack` command, which calls GitHub's stack endpoints in-process with the App
token (PLAT-630).

Before it execs `pr create` or `auth git-credential get`, the wrapper records the calling agent
(`WEBBPULSE_AGENT_ID`) and its session against the branch in the `webbpulse.ops.gh_authorship`
ledger, so `webbpulse-gh-review` can refuse to let that agent approve its own pull request
(PLAT-795, PLAT-814); without `WEBBPULSE_AGENT_ID` the record names the session alone. Inside
an agent session a `pr create` whose `WEBBPULSE_AGENT_ID` is set but blank or malformed is
refused before any token is obtained. A record that cannot be written is reported on stderr
and never stops the command.

Before anything else that could obtain a token, `stack` and `auth git-credential` included, the
wrapper applies the `WEBBPULSE_GH_MIN_VERSION` floor (see `webbpulse.ops.gh_token`): an install
older than the floor, or a floor that is not a version, is refused with `EXIT_FAILURE`.
"""

from __future__ import annotations

import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING, Final, Literal, Protocol

import httpx

from webbpulse._version import __version__
from webbpulse.integrations.github import GitHubError, InstallationToken
from webbpulse.ops.gh_authorship import (
    AuthorshipLedger,
    GitRunner,
    authorship_refusal,
    record_authorship,
    run_git,
)
from webbpulse.ops.gh_limits import (
    DEFAULT_CONCURRENCY,
    CallSlots,
    RateLimit,
    WatchBoard,
    WatchResult,
    backoff_seconds,
    concurrency,
    rate_limit,
    response_headers,
    state_directory,
)
from webbpulse.ops.gh_stack import STACK_COMMAND, StackRunner
from webbpulse.ops.gh_stack import run as run_stack
from webbpulse.ops.gh_token import (
    DEFAULT_ORGANIZATION,
    DEFAULT_PROFILE,
    DEFAULT_REGION,
    DEFAULT_SECRET_ID,
    EXIT_FAILURE,
    EXIT_OK,
    TOKEN_PATTERN,
    TokenMintError,
    obtain_token,
    safe_keyring,
    version_refusal,
)

if TYPE_CHECKING:
    from webbpulse.device_login import KeyringBackend

__all__ = [
    "BUILTIN_COMMANDS",
    "CHECKS_GRACE_SECONDS",
    "CHECKS_POLL_SECONDS",
    "EXIT_INTERRUPTED",
    "EXIT_NO_CHECKS",
    "EXIT_RATE_LIMITED",
    "EXIT_TOKEN_EXPIRED",
    "FOLLOW_POLL_SECONDS",
    "GH_EXECUTABLE",
    "ONESHOT_MAX_WAIT_SECONDS",
    "ONESHOT_RETRIES",
    "ORGANIZATION_VARIABLE",
    "PINNED_PROGRAMS",
    "PROFILE_VARIABLE",
    "PROG",
    "REFRESH_MARGIN_SECONDS",
    "REFRESH_RETRY_SECONDS",
    "REGION_VARIABLE",
    "SECRET_ID_VARIABLE",
    "STRIPPED_VARIABLES",
    "VERSION_FLAG",
    "WATCH_LIMIT_MAX_SECONDS",
    "WATCH_POLL_FLOOR_SECONDS",
    "WATCH_POLL_SECONDS",
    "Child",
    "Executor",
    "PathFinder",
    "Prober",
    "Spawner",
    "WatchPlan",
    "checks_listing",
    "child_environment",
    "main",
    "refusal",
    "require_usable_token",
    "retry_safe",
    "supervise",
    "watch_key",
    "watch_plan",
    "watches",
    "watches_checks",
]

PROG: Final = "webbpulse-gh"
GH_EXECUTABLE: Final = "gh"
STRIPPED_VARIABLES: Final = ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
ORGANIZATION_VARIABLE: Final = "WEBBPULSE_GH_ORGANIZATION"
PROFILE_VARIABLE: Final = "WEBBPULSE_GH_PROFILE"
REGION_VARIABLE: Final = "WEBBPULSE_GH_REGION"
SECRET_ID_VARIABLE: Final = "WEBBPULSE_GH_SECRET_ID"
PINNED_PROGRAMS: Final[Mapping[str, str]] = {"GH_PAGER": "cat", "GH_EDITOR": "false", "GH_BROWSER": "echo"}
REFUSED_COMMANDS: Final[Mapping[str, str]] = {
    "alias": "aliases run commands with the App token in their environment",
    "extension": "extensions run with the App token in their environment",
    "ext": "extensions run with the App token in their environment",
    "copilot": "it runs a downloaded program with the App token in its environment",
}
BUILTIN_COMMANDS: Final = frozenset(
    {
        "accessibility",
        "actions",
        "agent-task",
        "api",
        "attestation",
        "auth",
        "browse",
        "cache",
        "co",
        "codespace",
        "completion",
        "config",
        "discussion",
        "environment",
        "exit-codes",
        "formatting",
        "gist",
        "gpg-key",
        "help",
        "issue",
        "label",
        "licenses",
        "mintty",
        "org",
        "pr",
        "preview",
        "project",
        "reference",
        "release",
        "repo",
        "ruleset",
        "run",
        "search",
        "secret",
        "skill",
        "ssh-key",
        "status",
        "telemetry",
        "variable",
        "version",
        "workflow",
    }
)
HELP_FLAGS: Final = frozenset({"--help", "-h"})
BARE_FLAGS: Final = HELP_FLAGS | {"--version"}
AUTH_SUBCOMMANDS: Final = frozenset({"git-credential", "setup-git", "status"})
VERSION_FLAG: Final = "--webbpulse-version"
SHOW_TOKEN_FLAG: Final = "--show-token"
SHORT_SHOW_TOKEN: Final = "t"
SHORT_FLAGS_TAKING_VALUES: Final = frozenset("h")
REFRESH_MARGIN_SECONDS: Final = 300
REFRESH_RETRY_SECONDS: Final = 60
EXIT_INTERRUPTED: Final = 130
EXIT_TOKEN_EXPIRED: Final = 75
SIGNAL_EXIT_BASE: Final = 128
WATCH_FLAG: Final = "--watch"
FAIL_FAST_FLAG: Final = "--fail-fast"
INTERVAL_FLAG: Final = "--interval"
SHORT_INTERVAL_FLAG: Final = "-i"
CHECKS_GRACE_SECONDS: Final = 300
CHECKS_POLL_SECONDS: Final = 120
EXIT_NO_CHECKS: Final = 69
EXIT_RATE_LIMITED: Final = 74
WATCH_LIMIT_MAX_SECONDS: Final = 7200
NO_CHECKS_MESSAGE: Final = "no checks reported"
WATCH_POLL_SECONDS: Final = CHECKS_POLL_SECONDS
WATCH_POLL_FLOOR_SECONDS: Final = 30
FOLLOW_POLL_SECONDS: Final = 5
ONESHOT_RETRIES: Final = 3
ONESHOT_MAX_WAIT_SECONDS: Final = 120
EXIT_STATUS_FLAG: Final = "--exit-status"
REPO_FLAG: Final = "--repo"
SHORT_REPO_FLAG: Final = "-R"
CHECKS_VALUED_FLAGS: Final = frozenset({"-R", "--repo", "-i", "--interval", "--json", "-q", "--jq", "-t", "--template"})
RUN_WATCH_VALUED_FLAGS: Final = frozenset({"-R", "--repo", "-i", "--interval"})
SLOTLESS_COMMANDS: Final = frozenset({"auth", "help", "version", "completion"})
READ_ONLY_SUBCOMMANDS: Final[Mapping[str, frozenset[str]]] = {
    "pr": frozenset({"view", "list", "checks", "diff", "status"}),
    "issue": frozenset({"view", "list", "status"}),
    "run": frozenset({"view", "list"}),
    "repo": frozenset({"view", "list"}),
    "release": frozenset({"view", "list"}),
    "workflow": frozenset({"view", "list"}),
    "label": frozenset({"list"}),
    "cache": frozenset({"list"}),
    "variable": frozenset({"list", "get"}),
    "secret": frozenset({"list"}),
    "ruleset": frozenset({"view", "list", "check"}),
}
READ_ONLY_COMMANDS: Final = frozenset({"search", "status"})
API_METHOD_FLAGS: Final = frozenset({"-X", "--method"})
API_FIELD_FLAGS: Final = frozenset({"-f", "-F", "--field", "--raw-field", "--input"})
FAILED_BUCKETS: Final = frozenset({"fail", "cancel"})
PULL_URL_PATTERN: Final = re.compile(r"^https?://[^/]+/([^/]+/[^/]+)/pull/\d+")
REMOTE_PATTERN: Final = re.compile(r"[:/]([^/:]+/[^/]+?)(?:\.git)?/?$")


class Executor(Protocol):
    """Replace the process with a program, the shape of `os.execvpe`."""

    def __call__(self, file: str, args: list[str], env: Mapping[str, str], /) -> object:
        """Run `file` with `args` and `env` in place of this process.

        Args:
            file: The program to run.
            args: Its full argv, program name first.
            env: Its whole environment.

        Returns:
            Nothing in production, where the call never returns.
        """
        ...


class PathFinder(Protocol):
    """Find a program on `PATH`, the shape of `shutil.which`."""

    def __call__(self, cmd: str, /) -> str | None:
        """The resolved path of `cmd`.

        Args:
            cmd: The program name.

        Returns:
            Its absolute path, or None when it is not on `PATH`.
        """
        ...


class Child(Protocol):
    """A running program, the part of `subprocess.Popen` the supervisor uses."""

    def wait(self, timeout: float | None = None) -> int:
        """Wait for the program to exit.

        Args:
            timeout: The most seconds to wait, or None to wait until it exits.

        Returns:
            Its return code, negative for the signal that ended it.

        Raises:
            subprocess.TimeoutExpired: It was still running after `timeout` seconds.
        """
        ...

    def terminate(self) -> None:
        """Ask the program to stop."""
        ...


class Spawner(Protocol):
    """Start a program as a child, the shape of `subprocess.Popen` with an environment."""

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> Child:
        """Start `args` with `env`, sharing this process's standard streams.

        Args:
            args: Its full argv, program name first.
            env: Its whole environment.

        Returns:
            The running child.
        """
        ...


def _popen(args: list[str], env: Mapping[str, str], /) -> Child:
    """Start `args` with `env` through `subprocess.Popen`, inheriting the standard streams.

    Args:
        args: Its full argv, program name first.
        env: Its whole environment.

    Returns:
        The running child.
    """
    return subprocess.Popen(args, env=dict(env))


class Prober(Protocol):
    """Run a program to completion and capture its output, the shape of `subprocess.run`."""

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
        """Run `args` with `env` and wait for it to exit.

        Args:
            args: Its full argv, program name first.
            env: Its whole environment.

        Returns:
            Its return code and its captured standard output and error, as text.
        """
        ...


def _capture(args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
    """Run `args` with `env` through `subprocess.run`, capturing its output as text.

    Output that is not UTF-8 is kept byte for byte as surrogate escapes, so `_emit` can write
    it back unchanged.

    Args:
        args: Its full argv, program name first.
        env: Its whole environment.

    Returns:
        Its return code and its captured standard output and error.
    """
    return subprocess.run(
        args, env=dict(env), capture_output=True, encoding="utf-8", errors="surrogateescape", check=False
    )


def require_usable_token(token: InstallationToken, *, clock: Callable[[], float]) -> str:
    """The token's value, once it is known to be non-empty, unexpired and shell-safe.

    Args:
        token: The installation token.
        clock: The epoch-seconds clock its expiry is checked against.

    Returns:
        The token value.

    Raises:
        TokenMintError: The token is empty, has expired, or holds unexpected characters.
    """
    if not token.token:
        msg = "got an empty GitHub token"
        raise TokenMintError(msg)
    if token.expires_at is not None and token.expires_at <= clock():
        msg = "got a GitHub token that has already expired"
        raise TokenMintError(msg)
    if not TOKEN_PATTERN.fullmatch(token.token):
        msg = "GitHub answered a token with unexpected characters"
        raise TokenMintError(msg)
    return token.token


def child_environment(environ: Mapping[str, str], token: str) -> dict[str, str]:
    """A fresh environment for `gh` that authenticates with `token` alone.

    Args:
        environ: The parent environment, left unchanged.
        token: The installation token.

    Returns:
        A copy of `environ` without `STRIPPED_VARIABLES`, with `PINNED_PROGRAMS` set and with
        `GH_TOKEN` set to `token`.
    """
    child = {name: value for name, value in environ.items() if name not in STRIPPED_VARIABLES}
    child.update(PINNED_PROGRAMS)
    child["GH_TOKEN"] = token
    return child


def _shows_token(flag: str) -> bool:
    """Whether one `auth status` argument asks `gh` to print the token.

    Args:
        flag: The argument as typed.

    Returns:
        True for `--show-token`, `--show-token=<anything>`, and a short-flag bundle such as
        `-t` or `-at` that sets `t` before any flag that takes a value.
    """
    if flag == SHOW_TOKEN_FLAG or flag.startswith(f"{SHOW_TOKEN_FLAG}="):
        return True
    if not flag.startswith("-") or flag.startswith("--"):
        return False
    for letter in flag[1:]:
        if letter == SHORT_SHOW_TOKEN:
            return True
        if letter in SHORT_FLAGS_TAKING_VALUES:
            return False
    return False


def refusal(args: Sequence[str]) -> str | None:
    """Explain why `gh` must not run with `args`, or return None when it may.

    `gh` skips a leading flag together with its value when it looks for the command, and this
    wrapper cannot know which flags take one, so a flag in front of a command word would leave
    the two disagreeing about which command it is. Only the exact first argument, and for `auth`
    the exact second one, is ever taken for a command.

    Args:
        args: The arguments for `gh`.

    Returns:
        The reason for a flag or `--` before the command word, unless every argument is in
        `BARE_FLAGS`; for `alias`, `extension`, `ext` and `copilot`; for a first word that is
        not in `BUILTIN_COMMANDS`; for `auth` followed by anything but one of `AUTH_SUBCOMMANDS`
        or a lone help flag; and for `auth status` with `-t` or `--show-token` anywhere, even
        after `--`, which a flag before it can take as its value, since that prints the token.
        None for everything else, `auth git-credential` included.
    """
    words = list(args)
    if all(word in BARE_FLAGS for word in words):
        return None
    command = words[0]
    if command.startswith("-"):
        return (
            "refusing gh with a flag before the command: put the command first;"
            " only --help and --version may stand alone"
        )
    if command in REFUSED_COMMANDS:
        return f"refusing gh {command}: {REFUSED_COMMANDS[command]}"
    if command not in BUILTIN_COMMANDS:
        return f"refusing gh {command}: not a gh built-in command, so it would run an alias or extension"
    if command != "auth":
        return None
    rest = words[1:]
    if not rest or (len(rest) == 1 and rest[0] in HELP_FLAGS):
        return None
    subcommand = rest[0]
    if subcommand.startswith("-"):
        return "refusing gh auth with a flag before the subcommand: put the subcommand first"
    if subcommand == "token":
        return "refusing gh auth token: it prints the App token"
    if subcommand not in AUTH_SUBCOMMANDS:
        return f"refusing gh auth {subcommand}: only {', '.join(sorted(AUTH_SUBCOMMANDS))} may run"
    if subcommand == "status" and any(_shows_token(word) for word in rest):
        return "refusing gh auth status --show-token: it prints the App token"
    return None


def watches(args: Sequence[str]) -> bool:
    """Whether `args` ask `gh` to watch until something finishes, which only reads.

    Args:
        args: The arguments for `gh`.

    Returns:
        True for `run watch`, and for `pr checks` with `--watch` set; False for every other
        command, including any whose subcommand is not the second command word.
    """
    words = _before_end(args)
    commands = [word for word in words if not word.startswith("-")]
    return commands[:2] == ["run", "watch"] or watches_checks(args)


def _before_end(args: Sequence[str]) -> list[str]:
    """The arguments before a `--` that ends `gh`'s flags.

    Args:
        args: The arguments for `gh`.

    Returns:
        Every argument when there is no `--`, otherwise those before the first one.
    """
    words = list(args)
    return words[: words.index("--")] if "--" in words else words


def watches_checks(args: Sequence[str]) -> bool:
    """Whether `args` ask `gh` to watch a pull request's checks.

    Args:
        args: The arguments for `gh`.

    Returns:
        True for `pr checks` with `--watch` set; False for every other command, `run watch`
        included.
    """
    words = _before_end(args)
    commands = [word for word in words if not word.startswith("-")]
    if commands[:2] != ["pr", "checks"]:
        return False
    return any(
        word == WATCH_FLAG or (word.startswith(f"{WATCH_FLAG}=") and word != f"{WATCH_FLAG}=false") for word in words
    )


def _poll_seconds(args: Sequence[str]) -> int:
    """How often to ask whether a pull request's checks have registered.

    Args:
        args: The arguments for `gh pr checks --watch`.

    Returns:
        The watch's own `--interval` or `-i` when it gives a positive whole number of
        seconds, otherwise `CHECKS_POLL_SECONDS`.
    """
    words = _before_end(args)
    value: str | None = None
    for index, word in enumerate(words):
        following = words[index + 1] if index + 1 < len(words) else None
        if word in {INTERVAL_FLAG, SHORT_INTERVAL_FLAG}:
            value = following
        elif word.startswith(f"{INTERVAL_FLAG}="):
            value = word.removeprefix(f"{INTERVAL_FLAG}=")
        elif word.startswith(SHORT_INTERVAL_FLAG) and not word.startswith("--"):
            value = word.removeprefix(SHORT_INTERVAL_FLAG).removeprefix("=")
    if value is None or not value.isdigit() or int(value) <= 0:
        return CHECKS_POLL_SECONDS
    return int(value)


def checks_listing(args: Sequence[str]) -> list[str]:
    """The `gh` arguments that list, once and as JSON, the checks a `pr checks --watch` would watch.

    Args:
        args: The arguments for `gh pr checks --watch`.

    Returns:
        `args` without `--watch`, `--fail-fast` and the interval, with `--json name,bucket`
        added before any `--`.
    """
    words = _before_end(args)
    rest = list(args)[len(words) :]
    return [*_unwatched(words), "--json", "name,bucket", *rest]


def _unwatched(words: Sequence[str]) -> list[str]:
    """`gh pr checks` arguments without the flags that make it a watch.

    Args:
        words: The arguments before any `--`.

    Returns:
        `words` without `--watch`, `--fail-fast` and the interval, in any of their forms.
    """
    kept: list[str] = []
    skip = False
    for word in words:
        if skip:
            skip = False
        elif word in {INTERVAL_FLAG, SHORT_INTERVAL_FLAG}:
            skip = True
        elif not (
            word in {WATCH_FLAG, FAIL_FAST_FLAG}
            or word.startswith((f"{WATCH_FLAG}=", f"{FAIL_FAST_FLAG}=", f"{INTERVAL_FLAG}=", SHORT_INTERVAL_FLAG))
        ):
            kept.append(word)
    return kept


def _no_checks_yet(result: subprocess.CompletedProcess[str]) -> bool:
    """Whether a checks listing found the pull request but no checks on it.

    Args:
        result: The finished `gh pr checks --json name`.

    Returns:
        True when `gh` said "no checks reported" or printed an empty JSON list; False when it
        listed checks or failed for any other reason, which the watch itself then reports.
    """
    if NO_CHECKS_MESSAGE in result.stderr or NO_CHECKS_MESSAGE in result.stdout:
        return True
    try:
        listed: object = json.loads(result.stdout)
    except ValueError:
        return False
    return listed == []


def _flag_value(words: Sequence[str], long: str, short: str) -> tuple[str | None, list[str]]:
    """Find a flag's value in any of the forms `gh` accepts.

    Args:
        words: The arguments before any `--`.
        long: The long flag, such as `--repo`.
        short: The short flag, such as `-R`.

    Returns:
        The last value given, or None, and the argument words that gave it, so a command
        can carry them over unchanged.
    """
    value: str | None = None
    given: list[str] = []
    for index, word in enumerate(words):
        following = words[index + 1] if index + 1 < len(words) else None
        if word in {long, short} and following is not None:
            value, given = following, [word, following]
        elif word.startswith(f"{long}="):
            value, given = word.removeprefix(f"{long}="), [word]
        elif word.startswith(short) and not word.startswith("--") and len(word) > len(short):
            value, given = word.removeprefix(short).removeprefix("="), [word]
    return value, given


def _positionals(words: Sequence[str], valued: frozenset[str]) -> list[str]:
    """The command words and operands, skipping flags and the values of flags that take one.

    Args:
        words: The arguments before any `--`.
        valued: The flags whose value is the next argument.

    Returns:
        The arguments that are neither flags nor flag values, in order.
    """
    found: list[str] = []
    skip = False
    for word in words:
        if skip:
            skip = False
        elif word.startswith("-"):
            skip = word in valued
        else:
            found.append(word)
    return found


def _set(words: Sequence[str], flag: str) -> bool:
    """Whether a boolean flag is on.

    Args:
        words: The arguments before any `--`.
        flag: The long flag.

    Returns:
        True for `flag` or `flag=<anything but false>`.
    """
    return any(word == flag or (word.startswith(f"{flag}=") and word != f"{flag}=false") for word in words)


@dataclass(frozen=True)
class WatchPlan:
    """How the wrapper watches a target itself: what it polls, and what it runs once it is done."""

    kind: Literal["checks", "run"]
    poll: list[str]
    final: list[str]
    interval: int
    fail_fast: bool
    selector: str | None
    repo: str | None
    identity: list[str]


def watch_plan(args: Sequence[str]) -> WatchPlan | None:
    """The polling plan for a watch command the wrapper runs itself.

    Args:
        args: The arguments for `gh`.

    Returns:
        A plan for `pr checks --watch` and for `run watch <run id>`; None for every other
        command, `run watch` without a run id included.
    """
    words = _before_end(args)
    rest = list(args)[len(words) :]
    interval = max(_poll_seconds(args), WATCH_POLL_FLOOR_SECONDS)
    repo, repo_words = _flag_value(words, REPO_FLAG, SHORT_REPO_FLAG)
    if watches_checks(args):
        kept = _unwatched(words)
        operands = [*_positionals(words, CHECKS_VALUED_FLAGS)[2:], *rest[1:]]
        return WatchPlan(
            kind="checks",
            poll=checks_listing(args),
            final=[*kept, *rest],
            interval=interval,
            fail_fast=_set(words, FAIL_FAST_FLAG),
            selector=operands[0] if operands else None,
            repo=repo,
            identity=[word for word in [*kept, *rest] if word not in repo_words],
        )
    commands = _positionals(words, RUN_WATCH_VALUED_FLAGS)
    if commands[:2] != ["run", "watch"]:
        return None
    operands = [*commands[2:], *rest[1:]]
    run_id = operands[0] if operands else None
    if run_id is None or not run_id.isdigit():
        return None
    exit_status = [EXIT_STATUS_FLAG] if _set(words, EXIT_STATUS_FLAG) else []
    return WatchPlan(
        kind="run",
        poll=["run", "view", run_id, *repo_words, "--json", "status,conclusion"],
        final=["run", "view", run_id, *repo_words, *exit_status],
        interval=interval,
        fail_fast=False,
        selector=run_id,
        repo=repo,
        identity=["run", "view", run_id, *exit_status],
    )


def watch_key(plan: WatchPlan, environ: Mapping[str, str], *, git: GitRunner) -> str | None:
    """What names a watch's target, so two processes watching the same thing share one watch.

    Args:
        plan: The watch.
        environ: The environment, for `GH_REPO` and for running `git`.
        git: Runs `git` to read the `origin` remote.

    Returns:
        The repository, lowercased, and the watch's command without its repository flag; None
        when the watch names no pull request or run, or no repository can be found, so it is
        not shared.
    """
    if plan.selector is None:
        return None
    repo = plan.repo
    pull = PULL_URL_PATTERN.match(plan.selector)
    if repo is None and pull is not None:
        repo = pull.group(1)
    if repo is None:
        repo = environ.get("GH_REPO", "").strip() or None
    if repo is None:
        try:
            remote = git(["remote", "get-url", "origin"], environ)
        except OSError:
            return None
        found = REMOTE_PATTERN.search(remote.stdout.strip()) if remote.returncode == 0 else None
        repo = found.group(1) if found else None
    if repo is None:
        return None
    return json.dumps([repo.lower(), plan.kind, plan.fail_fast, *plan.identity])


def _api_reads(words: Sequence[str]) -> bool:
    """Whether a `gh api` call is a GET, which is safe to send again.

    Args:
        words: The `gh api` arguments before any `--`.

    Returns:
        True when the method is GET, given or implied; `gh api` turns a call with fields or
        an input file into a POST unless the method says otherwise.
    """
    method, _ = _flag_value(words, "--method", "-X")
    if method is not None:
        return method.upper() == "GET"
    return not any(
        word in API_FIELD_FLAGS
        or word.startswith(("--field=", "--raw-field=", "--input="))
        or (word[:2] in {"-f", "-F"} and len(word) > 2)
        for word in words
    )


def _includes_headers(args: Sequence[str]) -> bool:
    """Whether a command is a `gh api` call that prints the response headers.

    Args:
        args: The arguments for `gh`.

    Returns:
        True for `gh api` with `-i` or `--include`.
    """
    words = _before_end(args)
    commands = [word for word in words if not word.startswith("-")]
    return commands[:1] == ["api"] and ("-i" in words or _set(words, "--include"))


def retry_safe(args: Sequence[str]) -> bool:
    """Whether a one-shot command only reads, so sending it again after a rate limit is safe.

    Args:
        args: The arguments for `gh`.

    Returns:
        True for the `view`, `list`, `status`, `diff` and `checks` subcommands in
        `READ_ONLY_SUBCOMMANDS`, for `search` and `status`, and for a `gh api` GET; False for
        everything else, watches included.
    """
    if watches(args):
        return False
    words = _before_end(args)
    commands = [word for word in words if not word.startswith("-")]
    if not commands:
        return False
    if commands[0] in READ_ONLY_COMMANDS:
        return True
    if commands[0] == "api":
        return _api_reads(words)
    allowed = READ_ONLY_SUBCOMMANDS.get(commands[0])
    return allowed is not None and len(commands) > 1 and commands[1] in allowed


def _takes_slot(args: Sequence[str]) -> bool:
    """Whether a command may call the GitHub API, so it must hold a call slot.

    Args:
        args: The arguments for `gh`.

    Returns:
        False for bare flags and for `SLOTLESS_COMMANDS`, `auth git-credential` among them,
        which git runs from inside other `gh` commands that already hold a slot.
    """
    commands = [word for word in _before_end(args) if not word.startswith("-")]
    return bool(commands) and commands[0] not in SLOTLESS_COMMANDS


def _emit(stream: IO[str], text: str) -> None:
    """Write captured output back, byte for byte when the stream has a binary buffer.

    Args:
        stream: Standard output or error.
        text: What a child printed, with any non-UTF-8 bytes kept as surrogate escapes.
    """
    if not text:
        return
    if isinstance(stream, io.TextIOWrapper):
        stream.flush()
        stream.buffer.write(text.encode("utf-8", "surrogateescape"))
        stream.buffer.flush()
        return
    stream.write(text)


@dataclass(frozen=True)
class _Calls:
    """Runs one-shot `gh` calls, each holding a machine-wide call slot."""

    gh: str
    environ: Mapping[str, str]
    probe: Prober
    slots: CallSlots

    def attempt(
        self, args: Sequence[str], token: InstallationToken
    ) -> tuple[subprocess.CompletedProcess[str], RateLimit | None]:
        """Run `gh` once with `args` and tell whether GitHub rate-limited it.

        Args:
            args: The arguments for `gh`.
            token: The usable token to run it with.

        Returns:
            The finished call, and the limit that refused it or None.
        """
        with self.slots.held():
            result = self.probe([self.gh, *args], child_environment(self.environ, token.token))
        headers = response_headers(result.stdout) if _includes_headers(args) else ""
        return result, rate_limit(result.returncode, result.stderr, headers=headers)


@dataclass(frozen=True)
class _Waits:
    """The clock, sleep and jitter a polling loop runs on."""

    clock: Callable[[], float]
    sleep: Callable[[float], None]
    jitter: Callable[[], float]


def _run_read_only(
    calls: _Calls, args: Sequence[str], token: InstallationToken, waits: _Waits, *, stdout: IO[str], stderr: IO[str]
) -> int:
    """Run a read-only one-shot command, trying again a few times when GitHub rate-limits it.

    Args:
        calls: Runs `gh`.
        args: The arguments for `gh`.
        token: The usable token.
        waits: The clock, sleep and jitter.
        stdout: Where the last attempt's output goes.
        stderr: Where its errors and the wrapper's diagnostics go.

    Returns:
        The last attempt's exit code, or `EXIT_INTERRUPTED` when a wait is interrupted.
    """
    attempt = 0
    while True:
        result, limit = calls.attempt(args, token)
        if limit is None:
            break
        wait = backoff_seconds(limit, attempt, now=waits.clock(), random=waits.jitter)
        if attempt >= ONESHOT_RETRIES or wait > ONESHOT_MAX_WAIT_SECONDS:
            _emit(stdout, result.stdout)
            _emit(stderr, result.stderr)
            print(
                f"{PROG}: {limit.describe()}; gave up after {attempt + 1} tries. The command itself did not fail:"
                f" run it again later",
                file=stderr,
            )
            return _exit_code(result.returncode)
        if attempt == 0:
            print(
                f"{PROG}: {limit.describe()}; trying again in {wait:.0f}s, up to {ONESHOT_RETRIES} times",
                file=stderr,
            )
        attempt += 1
        try:
            waits.sleep(wait)
        except KeyboardInterrupt:
            return EXIT_INTERRUPTED
    _emit(stdout, result.stdout)
    _emit(stderr, result.stderr)
    return _exit_code(result.returncode)


def _poll_state(
    plan: WatchPlan, result: subprocess.CompletedProcess[str]
) -> Literal["none", "pending", "done", "error"]:
    """Read one poll's answer.

    Args:
        plan: The watch.
        result: The finished poll, which was not rate-limited.

    Returns:
        "none" for a pull request with no checks yet, "error" for any other failed poll,
        "pending" while something is still running (and, under `--fail-fast`, nothing has
        failed), otherwise "done". An answer that is not the expected JSON is "done", so the
        final command reports whatever is wrong.
    """
    if plan.kind == "checks" and _no_checks_yet(result):
        return "none"
    if result.returncode != 0:
        return "error"
    try:
        listed: object = json.loads(result.stdout)
    except ValueError:
        return "done"
    if plan.kind == "run":
        return "pending" if isinstance(listed, dict) and listed.get("status") != "completed" else "done"
    if not isinstance(listed, list):
        return "done"
    buckets = {item.get("bucket") for item in listed if isinstance(item, dict)}
    if "pending" in buckets and not (plan.fail_fast and buckets & FAILED_BUCKETS):
        return "pending"
    return "done"


def _no_checks_result() -> WatchResult:
    """The result of a watch on a pull request whose checks never registered.

    Returns:
        `EXIT_NO_CHECKS` with the message that says it is not a passing result.
    """
    return WatchResult(
        exit_code=EXIT_NO_CHECKS,
        stdout="",
        stderr=(
            f"{PROG}: no checks registered on the pull request within {CHECKS_GRACE_SECONDS}s, so there is"
            f" nothing to watch. This is not a passing result: confirm its workflows run on this branch\n"
        ),
    )


def _limited_result(limit: RateLimit, result: subprocess.CompletedProcess[str]) -> WatchResult:
    """The result of a watch that GitHub rate-limited for longer than any limit should last.

    Args:
        limit: The limit that refused the last look.
        result: The last look.

    Returns:
        `EXIT_RATE_LIMITED` with `gh`'s own output and a message that the target's state is
        unknown.
    """
    return WatchResult(
        exit_code=EXIT_RATE_LIMITED,
        stdout=result.stdout,
        stderr=(
            f"{result.stderr}{PROG}: {limit.describe()}, on every look for {WATCH_LIMIT_MAX_SECONDS // 60}"
            f" minutes, so the watch stops. The target's state is unknown: this is neither a pass nor a"
            f" check failure\n"
        ),
    )


def _watch_api(
    plan: WatchPlan,
    calls: _Calls,
    token: InstallationToken,
    waits: _Waits,
    *,
    refresh: Callable[[], InstallationToken],
    stderr: IO[str],
) -> WatchResult | int:
    """Poll GitHub until the watched target is done, then run its final command once.

    Args:
        plan: The watch.
        calls: Runs `gh`.
        token: The usable token to start with.
        waits: The clock, sleep and jitter.
        refresh: Obtains a new usable token.
        stderr: Where diagnostics go.

    Returns:
        The final command's result, a failed poll's result, the no-checks result, or
        `EXIT_RATE_LIMITED` with `gh`'s own output once every look for
        `WATCH_LIMIT_MAX_SECONDS` was rate-limited, all of which followers repeat;
        or `EXIT_TOKEN_EXPIRED` or `EXIT_INTERRUPTED`, which they do not.
    """
    current = token
    deadline = waits.clock() + CHECKS_GRACE_SECONDS
    finishing = False
    streak = 0
    limited_since = 0.0
    announced = False
    refresh_reported = False
    while True:
        if _stale(current, waits.clock):
            try:
                current = _renewed(refresh, waits.clock)
                refresh_reported = False
            except TokenMintError as exc:
                if current.expires_at is not None and current.expires_at <= waits.clock():
                    print(
                        f"{PROG}: the watch's App token expired, and no fresh token could be had: {exc}. This is not"
                        f" a check failure, and the GitHub CLI's advice to log in does not apply: rerun {PROG} once"
                        f" a token can be minted",
                        file=stderr,
                    )
                    return EXIT_TOKEN_EXPIRED
                if not refresh_reported:
                    print(
                        f"{PROG}: could not refresh the App token: {exc}; the watch keeps its current one and"
                        f" tries again before each look",
                        file=stderr,
                    )
                    refresh_reported = True
        result, limit = calls.attempt(plan.final if finishing else plan.poll, current)
        if limit is not None:
            wait = backoff_seconds(limit, streak, now=waits.clock(), random=waits.jitter)
            if streak == 0:
                limited_since = waits.clock()
            remaining = limited_since + WATCH_LIMIT_MAX_SECONDS - waits.clock()
            if remaining <= 0:
                return _limited_result(limit, result)
            wait = min(wait, remaining)
            if streak == 0:
                print(
                    f"{PROG}: {limit.describe()}; the watch keeps waiting and looks again in {wait:.0f}s."
                    f" This is not a check failure",
                    file=stderr,
                )
            streak += 1
        else:
            streak = 0
            if finishing:
                return WatchResult(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)
            state = _poll_state(plan, result)
            if state == "error":
                return WatchResult(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)
            if state == "done":
                finishing = True
                continue
            wait = plan.interval
            if state == "none":
                remaining = deadline - waits.clock()
                if remaining <= 0:
                    return _no_checks_result()
                if not announced:
                    print(
                        f"{PROG}: no checks reported yet; waiting up to {CHECKS_GRACE_SECONDS}s for them to register,"
                        f" looking every {plan.interval}s",
                        file=stderr,
                    )
                    announced = True
                wait = min(plan.interval, remaining)
        try:
            waits.sleep(wait)
        except KeyboardInterrupt:
            return EXIT_INTERRUPTED


def _follow(board: WatchBoard, waits: _Waits, *, label: str, stderr: IO[str]) -> WatchResult | int | None:
    """Wait on another process's watch of the same target, reading its status file, not the API.

    Args:
        board: The target's lock and status file, led by another process.
        waits: The clock and sleep.
        label: The target, for the one line this prints.
        stderr: Where that line goes.

    Returns:
        The leader's result once it records one; `EXIT_INTERRUPTED` when interrupted; None once
        this process has taken over the lead from a leader that stopped without a result.
    """
    started = waits.clock()
    seen = board.status()
    session = seen.session if seen is not None and seen.result is None else None
    leader = f" (pid {seen.pid})" if seen is not None else ""
    print(
        f"{PROG}: another {PROG}{leader} is already watching {label}; following its result instead of calling GitHub",
        file=stderr,
    )
    while True:
        try:
            waits.sleep(FOLLOW_POLL_SECONDS)
        except KeyboardInterrupt:
            return EXIT_INTERRUPTED
        current = board.status()
        if current is not None and current.result is None and session is None:
            session = current.session
        if (
            current is not None
            and current.result is not None
            and (current.session == session or (current.finished_at or 0.0) >= started)
        ):
            return current.result
        if board.lead():
            print(f"{PROG}: the watch it followed stopped without a result; watching GitHub itself", file=stderr)
            return None


def _watch(
    plan: WatchPlan,
    calls: _Calls,
    token: InstallationToken,
    waits: _Waits,
    *,
    refresh: Callable[[], InstallationToken],
    board: WatchBoard | None,
    stdout: IO[str],
    stderr: IO[str],
) -> int:
    """Watch a pull request's checks or a run, as the target's one watcher or a follower of it.

    Args:
        plan: The watch.
        calls: Runs `gh`.
        token: The usable token to start with.
        waits: The clock, sleep and jitter.
        refresh: Obtains a new usable token.
        board: The target's lock and status file, or None when the watch is not shared.
        stdout: Where the result's output goes.
        stderr: Where its errors and the wrapper's diagnostics go.

    Returns:
        The final command's exit code; a failed poll's; `EXIT_NO_CHECKS`; `EXIT_TOKEN_EXPIRED`;
        or `EXIT_INTERRUPTED`. A follower answers its leader's.
    """
    leads = board is not None and board.lead()
    if board is not None and not leads and board.usable():
        label = f"run {plan.selector}" if plan.kind == "run" else f"the checks of {plan.selector}"
        followed = _follow(board, waits, label=label, stderr=stderr)
        if isinstance(followed, WatchResult):
            _emit(stdout, followed.stdout)
            _emit(stderr, followed.stderr)
            return _exit_code(followed.exit_code)
        if followed is not None:
            return followed
        leads = True
    outcome = _watch_api(plan, calls, token, waits, refresh=refresh, stderr=stderr)
    if isinstance(outcome, int):
        if board is not None and leads:
            board.release()
        return outcome
    if board is not None and leads:
        board.finish(outcome)
    _emit(stdout, outcome.stdout)
    _emit(stderr, outcome.stderr)
    return _exit_code(outcome.exit_code)


def _refresh_deadline(token: InstallationToken) -> float | None:
    """The epoch second a running command should move off `token`.

    Args:
        token: The installation token the command holds.

    Returns:
        `REFRESH_MARGIN_SECONDS` before its expiry, or None when it has no known expiry.
    """
    if token.expires_at is None:
        return None
    return token.expires_at - REFRESH_MARGIN_SECONDS


def _renewed(refresh: Callable[[], InstallationToken], clock: Callable[[], float]) -> InstallationToken:
    """A new token from `refresh` that will not itself need refreshing straight away.

    Args:
        refresh: Obtains a new usable token.
        clock: The epoch-seconds clock.

    Returns:
        The new token.

    Raises:
        TokenMintError: `refresh` failed, or the token it gave is already inside the refresh margin.
    """
    fresh = refresh()
    deadline = _refresh_deadline(fresh)
    if deadline is not None and deadline <= clock():
        msg = "the new one expires too soon"
        raise TokenMintError(msg)
    return fresh


def _stale(token: InstallationToken, clock: Callable[[], float]) -> bool:
    """Whether `token` has reached its refresh point, so a request made with it may have got a 401.

    Args:
        token: The installation token a child held.
        clock: The epoch-seconds clock.

    Returns:
        True once the clock passes `REFRESH_MARGIN_SECONDS` before its expiry; False when it has
        no known expiry.
    """
    deadline = _refresh_deadline(token)
    return deadline is not None and deadline <= clock()


def _exit_code(returncode: int) -> int:
    """The shell exit code for a child's return code.

    Args:
        returncode: The code `wait` answered, negative for the signal that ended the child.

    Returns:
        `returncode` itself, or `SIGNAL_EXIT_BASE` plus the signal number.
    """
    return returncode if returncode >= 0 else SIGNAL_EXIT_BASE - returncode


def supervise(
    command: list[str],
    environ: Mapping[str, str],
    token: InstallationToken,
    *,
    refresh: Callable[[], InstallationToken],
    spawn: Spawner,
    clock: Callable[[], float],
    stderr: IO[str],
) -> int:
    """Run a read-only watch as a child, restarting it on a fresh token before the old one expires.

    Args:
        command: The full `gh` argv, program first.
        environ: The parent environment the child's is built from.
        token: The usable token to start with.
        refresh: Obtains a new usable token, raising `TokenMintError` with a message that is
            safe to print when it cannot.
        spawn: Starts the child.
        clock: The epoch-seconds clock the token's expiry is read against.
        stderr: Where diagnostics go.

    Returns:
        The child's exit code; `EXIT_TOKEN_EXPIRED` when the child failed after its token
        expired and no fresh one could be had; or `EXIT_INTERRUPTED` when the wrapper is
        interrupted.
    """
    current = token
    child = spawn(command, child_environment(environ, current.token))
    next_attempt = _refresh_deadline(current)
    reported = False
    while True:
        timeout = None if next_attempt is None else max(next_attempt - clock(), 0.0)
        try:
            returncode = child.wait(timeout)
        except subprocess.TimeoutExpired:
            try:
                fresh = _renewed(refresh, clock)
            except TokenMintError as exc:
                if not reported:
                    print(
                        f"{PROG}: could not refresh the App token: {exc}; {GH_EXECUTABLE} keeps its current one"
                        f" and {PROG} retries every {REFRESH_RETRY_SECONDS}s",
                        file=stderr,
                    )
                    reported = True
                next_attempt = clock() + REFRESH_RETRY_SECONDS
                continue
            child.terminate()
            child.wait()
            print(f"{PROG}: refreshed the App token before it expired; restarting {GH_EXECUTABLE}", file=stderr)
        except KeyboardInterrupt:
            child.terminate()
            child.wait()
            return EXIT_INTERRUPTED
        else:
            if returncode == 0 or not _stale(current, clock):
                return _exit_code(returncode)
            try:
                fresh = _renewed(refresh, clock)
            except TokenMintError as exc:
                print(
                    f"{PROG}: {GH_EXECUTABLE} stopped after its App token expired, and no fresh token could be had:"
                    f" {exc}. This is not a check failure, and the GitHub CLI's advice to log in does not apply:"
                    f" rerun {PROG} once a token can be minted",
                    file=stderr,
                )
                return EXIT_TOKEN_EXPIRED
            print(
                f"{PROG}: {GH_EXECUTABLE} stopped after its App token expired; restarting it on a fresh token",
                file=stderr,
            )
        current = fresh
        child = spawn(command, child_environment(environ, current.token))
        next_attempt = _refresh_deadline(current)
        reported = False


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


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    http: httpx.Client | None = None,
    keyring_backend: KeyringBackend | None = None,
    clock: Callable[[], float] = time.time,
    execute: Executor = os.execvpe,
    which: PathFinder = shutil.which,
    spawn: Spawner = _popen,
    stack: StackRunner = run_stack,
    probe: Prober = _capture,
    sleep: Callable[[float], None] = time.sleep,
    git: GitRunner = run_git,
    ledger: AuthorshipLedger | None = None,
    jitter: Callable[[], float] = random.random,
) -> int:
    """Obtain the App token and replace this process with `gh`, or fail without starting it.

    A watch command with a target (see `watch_plan`) is polled by the wrapper itself, `run
    watch` without a run id runs under `supervise`, a read-only one-shot command (see
    `retry_safe`) runs as a child that is retried after a rate limit when the shared limits
    are on and its output is not a terminal, and `stack ...` runs the wrapper's own `stack`
    command without starting `gh`. `--webbpulse-version`
    alone prints the installed `webbpulse` version and does neither. Every
    other path is refused before a token is obtained when `version_refusal` objects.

    Args:
        argv: The arguments for `gh`, defaulting to `sys.argv[1:]`.
        environ: The environment to read settings from and hand to `gh`, defaulting to `os.environ`.
        stdout: Where `--webbpulse-version` writes, defaulting to `sys.stdout`.
        stderr: Where diagnostics go, defaulting to `sys.stderr`.
        http: An `httpx.Client` for GitHub, for tests.
        keyring_backend: The keyring to cache in, defaulting to the OS keyring when it is safe.
        clock: The epoch-seconds clock.
        execute: The exec call, for tests.
        which: The `PATH` lookup, for tests.
        spawn: Starts `gh` as a child for a watch command, for tests.
        stack: Runs a `stack` command, for tests.
        probe: Lists a pull request's checks before its watch starts, for tests.
        sleep: Waits between those listings, for tests.
        git: Runs `git` to find the branch a `pr create` or push is for, and a watch's
            repository, for tests.
        ledger: The authorship ledger to record in, defaulting to the one `environ` points at.
        jitter: A uniform draw in [0, 1) that spreads out rate-limit waits and slot polling,
            for tests.

    Returns:
        `EXIT_OK` for `--webbpulse-version`;
        `EXIT_FAILURE` when `gh` was not started; the `stack` command's exit code for `stack`;
        `EXIT_NO_CHECKS` when a `pr checks --watch` found no checks to watch;
        the watch's exit code for a watch command; the command's for a retried read-only one;
        otherwise `EXIT_OK` only when `execute` returns, which `os.execvpe` never does.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    env: Mapping[str, str] = os.environ if environ is None else environ
    err: IO[str] = stderr if stderr is not None else sys.stderr
    if args == [VERSION_FLAG]:
        print(f"webbpulse {__version__}", file=stdout if stdout is not None else sys.stdout)
        return EXIT_OK
    stacked = args[:1] == [STACK_COMMAND]
    reason = version_refusal(env) or (None if stacked else refusal(args) or authorship_refusal(args, env))
    slots_size = DEFAULT_CONCURRENCY
    if reason is None and not stacked:
        try:
            slots_size = concurrency(env)
        except ValueError as exc:
            reason = str(exc)
    if reason is not None:
        print(f"{PROG}: {reason}; not running {GH_EXECUTABLE}", file=err)
        return EXIT_FAILURE
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        print(f"{PROG}: needs boto3; install webbpulse[gh-token]", file=err)
        return EXIT_FAILURE
    profile = _setting(env, PROFILE_VARIABLE, DEFAULT_PROFILE)
    keyring = keyring_backend or safe_keyring()

    def mint() -> InstallationToken:
        """Obtain a usable App token, reporting any failure as a `TokenMintError`.

        Returns:
            The token, known to be non-empty, unexpired and shell-safe.

        Raises:
            TokenMintError: The token could not be obtained or is unusable; the message names
                the cause and never the token or the key.
        """
        try:
            token = obtain_token(
                organization=_setting(env, ORGANIZATION_VARIABLE, DEFAULT_ORGANIZATION),
                profile=profile,
                region=_setting(env, REGION_VARIABLE, DEFAULT_REGION),
                secret_id=_setting(env, SECRET_ID_VARIABLE, DEFAULT_SECRET_ID),
                http=http,
                keyring=keyring,
                clock=clock,
            )
            require_usable_token(token, clock=clock)
        except (GitHubError, ValueError) as exc:
            raise TokenMintError(str(exc)) from None
        except (BotoCoreError, ClientError) as exc:
            msg = f"{exc}; if the SSO session expired, run aws sso login --profile {profile}"
            raise TokenMintError(msg) from None
        return token

    if stacked:
        return stack(args[1:], token_source=mint, http=http, clock=clock, stderr=err)
    gh = which(GH_EXECUTABLE)
    if gh is None:
        print(f"{PROG}: {GH_EXECUTABLE} is not on PATH; install the GitHub CLI", file=err)
        return EXIT_FAILURE
    try:
        token = mint()
    except TokenMintError as exc:
        print(f"{PROG}: {exc}; not running {GH_EXECUTABLE}", file=err)
        return EXIT_FAILURE
    out: IO[str] = stdout if stdout is not None else sys.stdout
    shared: Path | None = state_directory(env)
    waits = _Waits(clock=clock, sleep=sleep, jitter=jitter)
    slots = CallSlots(shared, slots_size, clock=clock, sleep=sleep, random=jitter, stderr=err, prog=PROG)
    calls = _Calls(gh=gh, environ=env, probe=probe, slots=slots)
    plan = watch_plan(args)
    try:
        if plan is not None:
            key = watch_key(plan, env, git=git) if shared is not None else None
            board = WatchBoard(shared, key, clock=clock) if shared is not None and key is not None else None
            return _watch(plan, calls, token, waits, refresh=mint, board=board, stdout=out, stderr=err)
        if watches(args):
            return supervise([gh, *args], env, token, refresh=mint, spawn=spawn, clock=clock, stderr=err)
        warning = record_authorship(args, env, git=git, ledger=ledger, clock=clock)
        if warning is not None:
            print(f"{PROG}: {warning}", file=err)
        if shared is not None and retry_safe(args) and not out.isatty():
            return _run_read_only(calls, args, token, waits, stdout=out, stderr=err)
        slot = slots.acquire() if _takes_slot(args) else None
        try:
            if slot is not None:
                slot.keep_across_exec()
            execute(gh, [gh, *args], child_environment(env, token.token))
        finally:
            if slot is not None:
                slot.release()
    except OSError as exc:
        print(f"{PROG}: could not start {GH_EXECUTABLE}: {exc.strerror}", file=err)
        return EXIT_FAILURE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
