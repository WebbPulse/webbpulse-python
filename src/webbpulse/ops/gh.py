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

The wrapper refuses, before it obtains a token, every `gh` command that could hand the token
to something that prints it (PLAT-463): `auth token`, `auth status` with `-t` or
`--show-token`, `alias`, `extension` and `copilot`, and any first command word that is not one of
`gh`'s own top-level commands, since that word would run a user alias or an extension with the
token in its environment. `auth git-credential` still passes through, because git runs it as
its credential helper. `GH_PAGER`, `GH_EDITOR` and `GH_BROWSER` are pinned to harmless programs
so a pager, editor or browser setting cannot run a command that prints the environment.

An installation token lives one hour from when GitHub mints it, and the keyring cache hands out
one with as little as `CACHE_MARGIN_SECONDS` left, while `gh` reads `GH_TOKEN` once at start and
has no hook to ask for a new one (PLAT-512). So the watch commands, `pr checks --watch` and
`run watch`, are not exec'd: the wrapper runs them as a child with the same environment, and
`REFRESH_MARGIN_SECONDS` before the token expires it obtains a fresh token, stops the child and
starts the same command again with the new token in its environment. A watch only reads, so
running it again is safe; every other command, mutations included, is exec'd once and never
re-run. When the refresh fails the child keeps running on its current token and the wrapper
tries again every `REFRESH_RETRY_SECONDS`; it never falls back to another credential.

A watch child that exits unsuccessfully once its token is inside the refresh margin most likely
died on a 401 for that token (the machine slept past the refresh point, or every refresh
failed), so the wrapper starts it once more on a fresh token (PLAT-625). When no fresh token can
be had it says the App token expired and exits `EXIT_TOKEN_EXPIRED`, which no `gh` command
answers, so the caller can tell it from failed checks. Otherwise the child's exit code is the
exit code.

`gh pr checks --watch` on a pull request whose checks have not registered yet, such as one
opened seconds earlier, says "no checks reported" and stops at once, which a caller can read
as a finished watch (PLAT-562). So before it starts that watch the wrapper asks `gh pr checks
--json name` for the same pull request, and while none are reported it asks again every
`--interval` seconds (`CHECKS_POLL_SECONDS` when none is given) for up to
`CHECKS_GRACE_SECONDS`. When none register in that time it says so and exits `EXIT_NO_CHECKS`,
which no `gh` command answers, without starting the watch.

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

import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from typing import IO, TYPE_CHECKING, Final, Protocol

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
    "EXIT_TOKEN_EXPIRED",
    "GH_EXECUTABLE",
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
    "Child",
    "Executor",
    "PathFinder",
    "Prober",
    "Spawner",
    "await_checks",
    "checks_listing",
    "child_environment",
    "main",
    "refusal",
    "require_usable_token",
    "supervise",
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
BARE_FLAGS: Final = frozenset({"--help", "-h", "--version"})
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
NO_CHECKS_MESSAGE: Final = "no checks reported"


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

    Args:
        args: Its full argv, program name first.
        env: Its whole environment.

    Returns:
        Its return code and its captured standard output and error.
    """
    return subprocess.run(args, env=dict(env), capture_output=True, text=True, check=False)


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

    Args:
        args: The arguments for `gh`.

    Returns:
        The reason for `auth token` and `auth status` with `-t` or `--show-token`, which print
        the token; for `alias`, `extension`, `ext` and `copilot`; and for a first command word
        that is not in `BUILTIN_COMMANDS`, including none before `--` or only flags other than
        `BARE_FLAGS`. None for everything else, `auth git-credential` included.
    """
    words = list(args)
    ended = "--" in words
    if ended:
        words = words[: words.index("--")]
    positions = [index for index, word in enumerate(words) if not word.startswith("-")]
    if not positions:
        if not ended and all(word in BARE_FLAGS for word in words):
            return None
        return "refusing gh without a built-in command word: only --help and --version may stand alone"
    command = words[positions[0]]
    if command in REFUSED_COMMANDS:
        return f"refusing gh {command}: {REFUSED_COMMANDS[command]}"
    if command not in BUILTIN_COMMANDS:
        return f"refusing gh {command}: not a gh built-in command, so it would run an alias or extension"
    if command != "auth":
        return None
    rest = words[positions[0] + 1 :]
    subcommand = next((word for word in rest if not word.startswith("-")), None)
    if subcommand == "token":
        return "refusing gh auth token: it prints the App token"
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
        `args` without `--watch`, `--fail-fast` and the interval, with `--json name` added
        before any `--`.
    """
    words = _before_end(args)
    rest = list(args)[len(words) :]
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
    return [*kept, "--json", "name", *rest]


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


def await_checks(
    command: list[str],
    environ: Mapping[str, str],
    token: InstallationToken,
    *,
    probe: Prober,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    stderr: IO[str],
) -> int | None:
    """Wait, for at most `CHECKS_GRACE_SECONDS`, until a pull request reports at least one check.

    Args:
        command: The full `gh pr checks --watch` argv, program first.
        environ: The parent environment the listing's is built from.
        token: The usable token to list the checks with.
        probe: Runs the checks listing and captures its output.
        clock: The epoch-seconds clock the grace period is measured on.
        sleep: Waits a number of seconds between listings.
        stderr: Where diagnostics go.

    Returns:
        None once a check is reported, or when the listing fails for another reason and the
        watch should report it; `EXIT_NO_CHECKS` when none registered in the grace period; or
        `EXIT_INTERRUPTED` when the wrapper is interrupted while it waits.
    """
    program, args = command[0], command[1:]
    listing = [program, *checks_listing(args)]
    poll = _poll_seconds(args)
    deadline = clock() + CHECKS_GRACE_SECONDS
    announced = False
    while _no_checks_yet(probe(listing, child_environment(environ, token.token))):
        remaining = deadline - clock()
        if remaining <= 0:
            print(
                f"{PROG}: no checks registered on the pull request within {CHECKS_GRACE_SECONDS}s, so there is"
                f" nothing to watch. This is not a passing result: confirm its workflows run on this branch",
                file=stderr,
            )
            return EXIT_NO_CHECKS
        if not announced:
            print(
                f"{PROG}: no checks reported yet; waiting up to {CHECKS_GRACE_SECONDS}s for them to register,"
                f" looking every {poll}s",
                file=stderr,
            )
            announced = True
        try:
            sleep(min(poll, remaining))
        except KeyboardInterrupt:
            return EXIT_INTERRUPTED
    return None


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
) -> int:
    """Obtain the App token and replace this process with `gh`, or fail without starting it.

    A watch command (see `watches`) runs under `supervise` instead, so it outlives one token,
    after `await_checks` gives a `pr checks --watch` time for its checks to register, and
    `stack ...` runs the wrapper's own `stack` command without starting `gh`. `--webbpulse-version`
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
        git: Runs `git` to find the branch a `pr create` or push is for, for tests.
        ledger: The authorship ledger to record in, defaulting to the one `environ` points at.

    Returns:
        `EXIT_OK` for `--webbpulse-version`;
        `EXIT_FAILURE` when `gh` was not started; the `stack` command's exit code for `stack`;
        `EXIT_NO_CHECKS` when a `pr checks --watch` found no checks to watch;
        the watch's exit code for a watch command;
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
    try:
        if watches_checks(args):
            waited = await_checks([gh, *args], env, token, probe=probe, clock=clock, sleep=sleep, stderr=err)
            if waited is not None:
                return waited
        if watches(args):
            return supervise([gh, *args], env, token, refresh=mint, spawn=spawn, clock=clock, stderr=err)
        warning = record_authorship(args, env, git=git, ledger=ledger, clock=clock)
        if warning is not None:
            print(f"{PROG}: {warning}", file=err)
        execute(gh, [gh, *args], child_environment(env, token.token))
    except OSError as exc:
        print(f"{PROG}: could not start {GH_EXECUTABLE}: {exc.strerror}", file=err)
        return EXIT_FAILURE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
