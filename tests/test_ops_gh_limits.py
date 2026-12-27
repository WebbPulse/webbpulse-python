"""Tests for the shared GitHub limits `webbpulse-gh` keeps across processes (PLAT-916).

`gh` is a scripted fake, the token comes from a stub `obtain_token`, sleep advances a fake
clock, and the call slots and watch status files live in the test's temporary directory.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import webbpulse.ops.gh as gh_module
from webbpulse.integrations.github import InstallationToken
from webbpulse.ops.gh import (
    EXIT_CALL_TIMEOUT,
    EXIT_NO_CHECKS,
    EXIT_RATE_LIMITED,
    EXIT_SLOTS_BUSY,
    EXIT_TOKEN_EXPIRED,
    WATCH_LIMIT_MAX_SECONDS,
    main,
    retry_safe,
    watch_key,
    watch_plan,
)
from webbpulse.ops.gh_limits import (
    CONCURRENCY_VARIABLE,
    SLOT_WAIT_SECONDS,
    STATE_DIR_VARIABLE,
    WATCH_YIELD_SECONDS,
    CallSlots,
    RateLimit,
    SlotTimeoutError,
    WatchBoard,
    WatchResult,
    backoff_seconds,
    concurrency,
    rate_limit,
    state_directory,
)
from webbpulse.ops.gh_token import EXIT_FAILURE, EXIT_OK, TokenMintError

pytestmark = pytest.mark.usefixtures("private_temp")

NOW = 1_800_000_000.0
GH = "/opt/bin/gh"
TOKEN = "ghs_lim.its-1"
REPO = "WebbPulse/webbpulse-python"
SECONDARY = "HTTP 403: You have exceeded a secondary rate limit. Please wait a few minutes before you try again.\n"
PENDING = json.dumps([{"name": "lint", "bucket": "pass"}, {"name": "test", "bucket": "pending"}])
PASSED = json.dumps([{"name": "lint", "bucket": "pass"}, {"name": "test", "bucket": "pass"}])
FAILED = json.dumps([{"name": "lint", "bucket": "fail"}, {"name": "test", "bucket": "pending"}])


@dataclass
class Clock:
    """A settable clock standing in for `time.time`."""

    now: float = NOW

    def __call__(self) -> float:
        """The current fake time.

        Returns:
            The fake epoch second.
        """
        return self.now


@dataclass
class Sleep:
    """A sleep that advances the fake clock and runs an optional hook after each wait."""

    clock: Clock
    calls: list[float] = field(default_factory=list)
    hook: Callable[[int], None] | None = None

    def __call__(self, seconds: float) -> None:
        """Advance the clock by `seconds`, then run the hook with this wait's 1-based number.

        Args:
            seconds: How long the caller asked to wait.
        """
        self.calls.append(seconds)
        self.clock.now += seconds
        if self.hook is not None:
            self.hook(len(self.calls))


def _signed_in(env: Mapping[str, str]) -> str:
    """The token a child would sign in with, read as `gh` reads it.

    Args:
        env: The child's environment.

    Returns:
        The token in its private configuration directory.
    """
    hosts = Path(env["GH_CONFIG_DIR"], "hosts.yml").read_text(encoding="utf-8")
    found = re.search(r'oauth_token: "(.*)"', hosts)
    assert found is not None
    return found.group(1)


@dataclass
class Gh:
    """A scripted `gh` run as a captured child: answers in order, then the last one forever."""

    answers: list[tuple[int, str, str]] = field(default_factory=list)
    calls: list[list[str]] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)
    during: Callable[[], None] | None = None

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
        """Answer the next scripted call.

        Args:
            args: Its argv.
            env: Its environment.

        Returns:
            The next answer's return code, stdout and stderr.
        """
        self.calls.append(list(args[1:]))
        self.tokens.append(_signed_in(env))
        if self.during is not None:
            self.during()
        code, out, err = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return subprocess.CompletedProcess(args, code, out, err)


@dataclass
class Exec:
    """A recorded foreground run of `gh`, with an optional hook while it is "running"."""

    calls: list[list[str]] = field(default_factory=list)
    during: Callable[[], None] | None = None

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> int:
        """Record one run.

        Args:
            args: Its argv.
            env: Its environment.

        Returns:
            Success.
        """
        self.calls.append(list(args[1:]))
        if self.during is not None:
            self.during()
        return EXIT_OK


@dataclass
class Tokens:
    """A stub `obtain_token` that hands out one-hour tokens until `limit`, then fails."""

    clock: Clock
    limit: int | None = None
    minted: int = 0

    def __call__(self, **_: object) -> InstallationToken:
        """Obtain the next token.

        Args:
            **_: The real call's settings, ignored.

        Returns:
            A token expiring an hour from now.

        Raises:
            TokenMintError: `limit` tokens were already handed out.
        """
        if self.limit is not None and self.minted >= self.limit:
            msg = "GitHub refused the exchange"
            raise TokenMintError(msg)
        self.minted += 1
        return InstallationToken(token=f"ghs_lim.its-{self.minted}", expires_at=self.clock.now + 3600)


@dataclass(frozen=True)
class Result:
    """One wrapper run's exit code, stdout and stderr."""

    code: int
    out: str
    err: str


@dataclass
class Harness:
    """Runs `main` with the fakes, the call slots and watch files in a temporary directory."""

    state: Path
    clock: Clock
    gh: Gh
    execute: Exec
    sleep: Sleep
    tokens: Tokens
    patch: pytest.MonkeyPatch

    def environ(self, **extra: str) -> dict[str, str]:
        """The environment the wrapper runs with.

        Args:
            **extra: Variables to add.

        Returns:
            An environment whose shared state lives in the temporary directory.
        """
        return {STATE_DIR_VARIABLE: str(self.state), **extra}

    def __call__(self, *argv: str, environ: Mapping[str, str] | None = None) -> Result:
        """Run `webbpulse-gh` once.

        Args:
            *argv: The arguments for `gh`.
            environ: The environment, `environ()` when omitted.

        Returns:
            The exit code and what it printed.
        """
        out, err = io.StringIO(), io.StringIO()
        self.patch.setattr(gh_module, "obtain_token", self.tokens)
        code = main(
            list(argv),
            environ=self.environ() if environ is None else environ,
            stdout=out,
            stderr=err,
            clock=self.clock,
            execute=self.execute,
            which=lambda _: GH,
            probe=self.gh,
            sleep=self.sleep,
            git=_no_git,
            jitter=lambda: 0.0,
        )
        return Result(code=code, out=out.getvalue(), err=err.getvalue())


def _no_git(args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
    """A `git` outside any checkout.

    Args:
        args: Its arguments.
        env: Its environment.

    Returns:
        A failure, as from a directory that is not a repository.
    """
    return subprocess.CompletedProcess(args, 128, "", "fatal: not a git repository")


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Harness:
    """The wrapper harness.

    Args:
        tmp_path: Where the shared state lives.
        monkeypatch: Patches `obtain_token`.

    Returns:
        The harness.
    """
    clock = Clock()
    return Harness(
        state=tmp_path / "state",
        clock=clock,
        gh=Gh(answers=[(0, "", "")]),
        execute=Exec(),
        sleep=Sleep(clock=clock),
        tokens=Tokens(clock=clock),
        patch=monkeypatch,
    )


def _slots(run: Harness, size: int = 1) -> CallSlots:
    """Call slots over the harness's state, as another process would see them.

    Args:
        run: The harness.
        size: How many slots there are.

    Returns:
        The slots, on a clock of their own so their waits leave the harness's untouched.
    """
    clock = Clock()
    return CallSlots(run.state, size, clock=clock, sleep=Sleep(clock=clock), random=lambda: 0.0)


def _free(run: Harness, size: int = 1) -> bool:
    """Whether another process could take a slot at once.

    Args:
        run: The harness.
        size: How many slots there are.

    Returns:
        False when it would have had to wait.
    """
    try:
        slot = _slots(run, size).acquire()
    except SlotTimeoutError:
        return False
    assert slot is not None
    slot.release()
    return True


def _board(run: Harness, *argv: str) -> WatchBoard:
    """The watch board the wrapper uses for `argv`, as another process would see it.

    Args:
        run: The harness.
        *argv: The watch command.

    Returns:
        The board.
    """
    plan = watch_plan(argv)
    assert plan is not None
    key = watch_key(plan, run.environ(), git=_no_git)
    assert key is not None
    return WatchBoard(run.state, key, clock=run.clock)


@pytest.mark.parametrize(
    ("stderr", "headers", "kind"),
    [
        (SECONDARY, "", "secondary"),
        ("failed to get run: " + SECONDARY, "", "secondary"),
        ("HTTP 403: You have triggered an abuse detection mechanism.\n", "", "secondary"),
        ("HTTP 429: Too Many Requests (https://api.github.com/x)\n", "", "secondary"),
        ("HTTP 429 (https://api.github.com/x)\n", "", "secondary"),
        ("gh: You have exceeded a secondary rate limit. Please wait. (HTTP 403)\n", "", "secondary"),
        ("GraphQL: was submitted too quickly (createPullRequest)\n", "", "secondary"),
        ("HTTP 403: API rate limit exceeded for installation ID 77. (https://api.github.com/x)\n", "", "primary"),
        ("gh: API rate limit exceeded for installation ID 77. (HTTP 403)\n", "", "primary"),
        ("GraphQL: API rate limit already exceeded for installation ID 77.\n", "", "primary"),
        ("", "HTTP/2.0 403 Forbidden\nX-Ratelimit-Remaining: 0\nX-Ratelimit-Reset: 1800000600", "primary"),
        ("", "HTTP/2.0 403 Forbidden\nRetry-After: 30", "secondary"),
        ("", "HTTP/2.0 429 Too Many Requests", "secondary"),
    ],
)
def test_rate_limits_are_told_apart_from_each_other(stderr: str, headers: str, kind: str) -> None:
    """A secondary limit and an exhausted hourly quota are each recognised as what they are."""
    limit = rate_limit(1, stderr, headers=headers)

    assert limit is not None
    assert limit.kind == kind
    assert ("not the hourly quota" in limit.describe()) == (kind == "secondary")


@pytest.mark.parametrize(
    ("code", "stderr", "headers"),
    [
        (0, SECONDARY, ""),
        (1, "HTTP 403: Resource not accessible by integration\n", ""),
        (1, "HTTP 404: Not Found\n", ""),
        (1, "check API rate limit exceeded failed\n", ""),
        (1, "GraphQL: Could not resolve to a Ref with the name 'API rate limit exceeded'\n", ""),
        (1, "gh: Not Found (HTTP 404)\n", "HTTP/2.0 404 Not Found\nX-Ratelimit-Remaining: 0"),
    ],
)
def test_other_outcomes_are_not_rate_limits(code: int, stderr: str, headers: str) -> None:
    """Success, ordinary refusals and text that merely mentions a limit are not rate limits."""
    assert rate_limit(code, stderr, headers=headers) is None


def test_a_failed_check_named_after_a_rate_limit_still_ends_the_watch(run: Harness) -> None:
    """Output a job controls cannot pass its failure off as a rate limit."""
    listing = "API rate limit exceeded\tfail\nHTTP 429: secondary rate limit\tfail\nretry-after: 60\n"
    run.gh.answers = [(0, '[{"name":"API rate limit exceeded","bucket":"fail"}]', ""), (1, listing, "")]

    result = run("pr", "checks", "12", "--watch", "-R", REPO)

    assert result == Result(code=1, out=listing, err="")
    assert run.sleep.calls == []
    assert len(run.gh.calls) == 2


def test_a_failed_read_that_mentions_a_rate_limit_is_not_retried(run: Harness) -> None:
    """A one-shot read reports the failure at once, with no claim that it was a limit."""
    listing = "HTTP 403: API rate limit exceeded\tfail\n"
    run.gh.answers = [(1, listing, "")]

    result = run("pr", "checks", "12", "-R", REPO)

    assert result == Result(code=1, out=listing, err="")
    assert len(run.gh.calls) == 1


def test_only_the_included_headers_of_an_api_read_are_consulted(run: Harness) -> None:
    """`gh api -i` waits as the headers say; the same text in a response body is ignored."""
    limited = "HTTP/2.0 403 Forbidden\r\nRetry-After: 7\r\n\r\n{}"
    body = "HTTP/2.0 403 Forbidden\r\nX-Request-Id: 1\r\n\r\nretry-after: 7\n"
    run.gh.answers = [(1, limited, "gh: Forbidden (HTTP 403)\n"), (1, body, "gh: Forbidden (HTTP 403)\n")]

    result = run("api", "-i", "repos/o/r")

    assert result.code == 1
    assert run.sleep.calls == [7]
    assert len(run.gh.calls) == 2


def test_a_watch_limited_past_any_reset_stops_with_its_own_code(run: Harness) -> None:
    """Two hours of nothing but rate limits ends the watch, with `gh`'s output and no verdict."""
    run.gh.answers = [(1, "", SECONDARY)]

    result = run("pr", "checks", "12", "--watch", "-R", REPO)

    assert result.code == EXIT_RATE_LIMITED
    assert SECONDARY in result.err
    assert "state is unknown" in result.err
    assert sum(run.sleep.calls) == WATCH_LIMIT_MAX_SECONDS


def test_backoff_follows_retry_after_then_the_reset_then_doubles_within_a_cap() -> None:
    """GitHub's own wait wins; without one the wait doubles, jittered, and never passes the cap."""
    assert backoff_seconds(RateLimit("secondary", retry_after=30), 0, now=NOW, random=lambda: 0.0) == 30
    assert backoff_seconds(RateLimit("primary", reset_at=NOW + 90), 0, now=NOW, random=lambda: 0.0) == 90
    first = backoff_seconds(RateLimit("secondary"), 0, now=NOW, random=lambda: 0.0)
    assert backoff_seconds(RateLimit("secondary"), 1, now=NOW, random=lambda: 0.0) == 2 * first
    assert backoff_seconds(RateLimit("secondary"), 1, now=NOW, random=lambda: 0.5) > 2 * first
    assert backoff_seconds(RateLimit("secondary"), 40, now=NOW, random=lambda: 0.0) == 900


def test_the_shared_state_and_cap_come_from_the_environment(tmp_path: Path) -> None:
    """The state directory falls back from its own variable to the XDG cache to the home cache."""
    assert state_directory({STATE_DIR_VARIABLE: str(tmp_path)}) == tmp_path
    assert state_directory({"XDG_CACHE_HOME": "/c"}) == Path("/c/webbpulse/gh")
    assert state_directory({"HOME": "/h"}) == Path("/h/.cache/webbpulse/gh")
    assert state_directory({}) is None
    assert concurrency({}) == 4
    assert concurrency({CONCURRENCY_VARIABLE: "2"}) == 2


@pytest.mark.parametrize("value", ["0", "-1", "four"])
def test_an_invalid_cap_is_refused_before_minting(run: Harness, value: str) -> None:
    """A cap that is not a positive integer stops the wrapper before any token or `gh`."""
    result = run("pr", "view", "1", environ=run.environ(**{CONCURRENCY_VARIABLE: value}))

    assert result.code == EXIT_FAILURE
    assert CONCURRENCY_VARIABLE in result.err
    assert run.tokens.minted == 0
    assert run.execute.calls == []


def test_a_command_holds_a_call_slot_until_gh_exits(run: Harness) -> None:
    """While `gh` runs, the only slot is taken; once it returns, the slot is free."""
    seen: list[bool] = []
    run.execute.during = lambda: seen.append(_free(run))

    result = run("pr", "merge", "5", "--squash", environ=run.environ(**{CONCURRENCY_VARIABLE: "1"}))

    assert result.code == EXIT_OK
    assert seen == [False]
    assert _free(run)


@pytest.mark.parametrize("argv", [("pr", "merge", "5"), ("pr", "view", "5")])
def test_a_full_machine_fails_the_call_and_names_the_holders(run: Harness, argv: tuple[str, ...]) -> None:
    """With every slot busy the call waits, bounded, then fails with the holders' PIDs and never runs."""
    held = _slots(run).acquire()
    assert held is not None
    try:
        result = run(*argv, environ=run.environ(**{CONCURRENCY_VARIABLE: "1"}))
    finally:
        held.release()

    assert result.code == EXIT_SLOTS_BUSY
    assert run.execute.calls == []
    assert run.gh.calls == []
    assert f"held by PIDs {os.getpid()} " in result.err
    assert "gh was not run" in result.err
    assert SLOT_WAIT_SECONDS <= sum(run.sleep.calls) < SLOT_WAIT_SECONDS + 1


def test_watch_polls_leave_slots_for_one_off_calls(run: Harness) -> None:
    """Of four slots watches may hold two; a one-off call still runs at once."""
    watches = [_slots(run, 4).acquire(watch=True) for _ in range(2)]
    with pytest.raises(SlotTimeoutError):
        _slots(run, 4).acquire(watch=True)

    result = run("pr", "merge", "5")

    assert result.code == EXIT_OK
    assert run.sleep.calls == []
    for slot in watches:
        assert slot is not None
        slot.release()


def test_a_freed_slot_goes_to_a_waiting_one_off_call_before_a_watch(run: Harness) -> None:
    """While a one-off call waits, a watch's poll passes the free slot up for a bounded time."""
    held = _slots(run).acquire()
    assert held is not None
    watch_waits: list[float] = []

    def freed(wait: int) -> None:
        """Free the slot, then let a watch try for it while the one-off call is still waiting.

        Args:
            wait: Which of the one-off call's waits just ended.
        """
        if wait != 1:
            return
        held.release()
        clock = Clock()
        slot = CallSlots(run.state, 1, clock=clock, sleep=Sleep(clock=clock), random=lambda: 0.0).acquire(watch=True)
        watch_waits.append(clock.now - NOW)
        assert slot is not None
        slot.release()

    run.sleep.hook = freed
    result = run("pr", "merge", "5", environ=run.environ(**{CONCURRENCY_VARIABLE: "1"}))

    assert result.code == EXIT_OK
    assert watch_waits == [WATCH_YIELD_SECONDS]


def test_a_watch_holds_no_slot_between_polls(run: Harness) -> None:
    """The slot is taken for each poll and free for the whole wait between them."""
    polling: list[bool] = []
    waiting: list[bool] = []
    run.gh.answers = [(0, PENDING, ""), (0, PENDING, ""), (0, PASSED, ""), (0, "ok\n", "")]
    run.gh.during = lambda: polling.append(_free(run))
    run.sleep.hook = lambda _: waiting.append(_free(run))

    result = run("pr", "checks", "12", "--watch", "-R", REPO, environ=run.environ(**{CONCURRENCY_VARIABLE: "1"}))

    assert result.code == EXIT_OK
    assert polling == [False] * 4
    assert waiting == [True, True]


def test_a_watch_that_finds_every_slot_busy_looks_again(run: Harness) -> None:
    """A poll that times out waiting is not a failed check: the watch carries on at its interval."""
    held = _slots(run).acquire()
    assert held is not None

    def free_later(_: int) -> None:
        """Free the slot once the first poll has given up.

        Args:
            _: Which wait just ended.
        """
        if run.sleep.calls[-1] == 300:
            held.release()

    run.sleep.hook = free_later
    run.gh.answers = [(0, PASSED, ""), (0, "ok\n", "")]

    result = run(
        "pr",
        "checks",
        "12",
        "--watch",
        "--interval",
        "300",
        "-R",
        REPO,
        environ=run.environ(**{CONCURRENCY_VARIABLE: "1"}),
    )

    assert result.code == EXIT_OK
    assert result.out == "ok\n"
    assert "not a check failure" in result.err


def test_shared_state_other_users_can_write_is_not_used(run: Harness) -> None:
    """A state directory open to others is reported and left alone; the call still runs."""
    run.state.mkdir()
    run.state.chmod(0o777)

    result = run("pr", "view", "1")

    assert result.code == EXIT_OK
    assert "can be written by other users" in result.err
    assert run.execute.calls == [["pr", "view", "1"]]
    assert list(run.state.iterdir()) == []


def test_a_linked_state_directory_is_not_used(run: Harness, tmp_path: Path) -> None:
    """A link in place of the state directory is reported and not followed."""
    (tmp_path / "elsewhere").mkdir()
    run.state.symlink_to(tmp_path / "elsewhere")

    result = run("pr", "merge", "1")

    assert result.code == EXIT_OK
    assert "is a link" in result.err
    assert list((tmp_path / "elsewhere").iterdir()) == []


def test_a_hung_gh_is_stopped_and_gives_its_slot_back(run: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    """A captured call has a time limit, answers its own exit code, and frees the slot."""
    monkeypatch.setattr(gh_module, "CALL_TIMEOUT_SECONDS", 0.2)
    script = run.state.parent / "gh"
    script.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
    script.chmod(0o700)
    monkeypatch.setattr(gh_module, "obtain_token", run.tokens)

    code = main(
        ["pr", "view", "1"],
        environ=run.environ(**{CONCURRENCY_VARIABLE: "1"}),
        stdout=io.StringIO(),
        stderr=(err := io.StringIO()),
        clock=run.clock,
        which=lambda _: str(script),
        sleep=run.sleep,
        git=_no_git,
    )

    assert code == EXIT_CALL_TIMEOUT
    assert "not a check failure" in err.getvalue()
    assert _free(run)


def test_help_and_credential_requests_take_no_slot(run: Harness) -> None:
    """`auth git-credential` runs inside other `gh` calls, so it never waits on a slot."""
    held = _slots(run).acquire()
    assert held is not None
    try:
        result = run("auth", "git-credential", "get", environ=run.environ(**{CONCURRENCY_VARIABLE: "1"}))
    finally:
        held.release()

    assert result.code == EXIT_OK
    assert run.sleep.calls == []


def test_without_a_home_the_limits_are_off_and_gh_still_runs(run: Harness) -> None:
    """With nowhere to keep shared state, every command runs directly."""
    result = run("pr", "view", "1", environ={})

    assert result.code == EXIT_OK
    assert run.execute.calls == [["pr", "view", "1"]]
    assert run.gh.calls == []


@pytest.mark.parametrize(
    ("argv", "safe"),
    [
        (["pr", "view", "1"], True),
        (["run", "list", "-R", REPO], True),
        (["api", "repos/o/r"], True),
        (["api", "-X", "GET", "repos/o/r", "-f", "per_page=1"], True),
        (["api", "repos/o/r/issues", "-f", "title=x"], False),
        (["api", "--method=POST", "repos/o/r/dispatches"], False),
        (["pr", "merge", "1"], False),
        (["pr", "create", "--fill"], False),
        (["pr", "checks", "1", "--watch"], False),
        (["search", "prs", "x"], True),
    ],
)
def test_only_reads_are_safe_to_send_again(argv: list[str], safe: bool) -> None:
    """Reads may be retried after a rate limit; writes and watches never are."""
    assert retry_safe(argv) is safe


def test_a_rate_limited_read_is_retried_and_prints_only_the_final_answer(run: Harness) -> None:
    """A read refused by the secondary limit waits, tries again, and prints the answer once."""
    run.gh.answers = [(1, "", SECONDARY), (1, "", SECONDARY), (0, '{"number":1}\n', "")]

    result = run("pr", "view", "1", "--json", "number")

    assert result.code == EXIT_OK
    assert result.out == '{"number":1}\n'
    assert len(run.gh.calls) == 3
    assert result.err.count("secondary limit") == 1
    assert SECONDARY not in result.err
    assert run.execute.calls == []


def test_a_read_still_limited_after_its_retries_says_which_limit_and_gives_up(run: Harness) -> None:
    """Retries are bounded; the failure names the limit and keeps `gh`'s own exit code."""
    run.gh.answers = [(1, "", SECONDARY)]

    result = run("run", "view", "9")

    assert result.code == 1
    assert len(run.gh.calls) == 3
    assert run.sleep.calls == [60, 120]
    assert "gave up after 3 tries" in result.err
    assert "not the hourly quota" in result.err


def test_a_write_is_never_retried(run: Harness) -> None:
    """A mutation runs once, so a rate limit can never make it happen twice."""
    result = run("pr", "comment", "1", "--body", "x")

    assert result.code == EXIT_OK
    assert run.execute.calls == [["pr", "comment", "1", "--body", "x"]]
    assert run.gh.calls == []


def test_a_checks_watch_polls_rides_out_rate_limits_and_ends_on_the_final_listing(run: Harness) -> None:
    """Rate-limited polls print one line and wait; the watch ends with `gh pr checks`'s own answer."""
    run.gh.answers = [
        (0, PENDING, ""),
        (1, "", SECONDARY),
        (1, "", SECONDARY),
        (0, PASSED, ""),
        (0, "lint\tpass\ntest\tpass\n", ""),
    ]

    result = run("pr", "checks", "12", "--watch", "--interval", "300", "-R", REPO)

    assert result.code == EXIT_OK
    assert result.out == "lint\tpass\ntest\tpass\n"
    assert run.gh.calls[0] == ["pr", "checks", "12", "-R", REPO, "--json", "name,bucket"]
    assert run.gh.calls[-1] == ["pr", "checks", "12", "-R", REPO]
    assert len(run.gh.calls) == 5
    assert result.err.count("rate-limited") == 1
    assert "not a check failure" in result.err
    assert run.sleep.calls[0] == 300


def test_a_failing_checks_watch_exits_with_the_listings_code(run: Harness) -> None:
    """Under `--fail-fast` a failed check ends the watch at once, with `gh`'s failure code."""
    run.gh.answers = [(0, FAILED, ""), (1, "lint\tfail\n", "")]

    result = run("pr", "checks", "12", "--watch", "--fail-fast", "-R", REPO)

    assert result.code == 1
    assert result.out == "lint\tfail\n"
    assert run.sleep.calls == []


def test_a_poll_interval_has_a_floor(run: Harness) -> None:
    """An interval below the floor is raised to it, so a watch cannot hammer the API."""
    run.gh.answers = [(0, PENDING, ""), (0, PASSED, ""), (0, "", "")]

    run("pr", "checks", "12", "--watch", "-i", "1", "-R", REPO)

    assert run.sleep.calls == [30]


def test_a_run_watch_polls_the_run_and_ends_on_its_exit_status(run: Harness) -> None:
    """`run watch <id>` polls the run's status and ends with `run view --exit-status`."""
    run.gh.answers = [
        (0, '{"status":"in_progress","conclusion":""}', ""),
        (0, '{"status":"completed","conclusion":"failure"}', ""),
        (1, "X build failed\n", ""),
    ]

    result = run("run", "watch", "123", "--exit-status", "-R", REPO, "--interval", "300")

    assert result.code == 1
    assert run.gh.calls[0] == ["run", "view", "123", "-R", REPO, "--json", "status,conclusion,workflowName,url"]
    assert run.gh.calls[-1] == ["run", "view", "123", "-R", REPO, "--exit-status"]
    assert result.out == "X build failed\n"


def test_a_run_that_passed_ends_the_watch_without_another_call(run: Harness) -> None:
    """The last poll already says a run passed, so the slow `run view` is not made."""
    url = f"https://github.com/{REPO}/actions/runs/123"
    done = json.dumps({"status": "completed", "conclusion": "success", "workflowName": "CI", "url": url})
    run.gh.answers = [(0, done, "")]

    result = run("run", "watch", "123", "--exit-status", "-R", REPO)

    assert result == Result(code=EXIT_OK, out=f"Run CI (123) completed with 'success' {url}\n", err="")
    assert len(run.gh.calls) == 1


def test_a_pull_request_whose_checks_never_register_is_not_a_pass(run: Harness) -> None:
    """No checks within the grace period ends the watch with its own code, never 0."""
    run.gh.answers = [(1, "", "no checks reported on the 'tw/x' branch\n")]

    result = run("pr", "checks", "12", "--watch", "-R", REPO)

    assert result.code == EXIT_NO_CHECKS
    assert "not a passing result" in result.err


def test_a_watch_whose_token_expires_without_a_replacement_says_so(run: Harness) -> None:
    """An expired token that cannot be replaced is its own exit code, never failed checks."""
    run.gh.answers = [(0, PENDING, "")]
    run.tokens.limit = 1

    result = run("pr", "checks", "12", "--watch", "--interval", "300", "-R", REPO)

    assert result.code == EXIT_TOKEN_EXPIRED
    assert "could not refresh" in result.err
    assert "token expired" in result.err


def test_a_watch_refreshes_its_token_and_never_prints_one(run: Harness) -> None:
    """Polls after the refresh point use a fresh token, and no token reaches output."""
    run.gh.answers = [(0, PENDING, "")] * 20 + [(0, PASSED, ""), (0, "ok\n", "")]

    result = run("pr", "checks", "12", "--watch", "--interval", "300", "-R", REPO)

    assert result.code == EXIT_OK
    assert run.gh.tokens[0] == TOKEN
    assert run.gh.tokens[-1] != TOKEN
    assert "ghs_" not in result.out + result.err
    assert all("ghs_" not in word for call in run.gh.calls for word in call)


def test_a_second_watcher_follows_the_first_and_exits_with_its_code(run: Harness) -> None:
    """While one process watches a run, another reads its result instead of calling GitHub."""
    argv = ("run", "watch", "123", "--exit-status", "-R", REPO)
    leader = _board(run, *argv)
    assert leader.lead()

    def leader_finishes(wait: int) -> None:
        """The other process's watch ends after the follower's second look.

        Args:
            wait: Which wait just ended.
        """
        if wait == 2:
            leader.finish(WatchResult(exit_code=1, stdout="X failed\n", stderr="run failed\n"))

    run.sleep.hook = leader_finishes
    result = run(*argv)

    assert result.code == 1
    assert result.out == "X failed\n"
    assert "already watching run 123" in result.err
    assert "run failed" in result.err
    assert run.gh.calls == []


def test_a_follower_takes_over_when_the_watch_it_followed_stops_without_a_result(run: Harness) -> None:
    """A leader that is interrupted leaves no result, so the follower watches GitHub itself."""
    argv = ("pr", "checks", "12", "--watch", "-R", REPO)
    leader = _board(run, *argv)
    assert leader.lead()
    run.sleep.hook = lambda wait: leader.release() if wait == 1 else None
    run.gh.answers = [(0, PASSED, ""), (0, "ok\n", "")]

    result = run(*argv)

    assert result.code == EXIT_OK
    assert result.out == "ok\n"
    assert "stopped without a result" in result.err
    assert len(run.gh.calls) == 2


def test_a_finished_watch_is_not_reused_by_a_later_one(run: Harness) -> None:
    """A result left by an earlier watch is stale: a new watch of the same target asks GitHub."""
    argv = ("run", "watch", "123", "-R", REPO)
    earlier = _board(run, *argv)
    assert earlier.lead()
    earlier.finish(WatchResult(exit_code=1, stdout="", stderr=""))
    run.gh.answers = [(0, '{"status":"completed","conclusion":"success"}', "")]

    result = run(*argv)

    assert result.code == EXIT_OK
    assert len(run.gh.calls) == 1


def test_watches_of_different_targets_do_not_share(run: Harness) -> None:
    """Another pull request's watch, or the same number in another repository, is its own target."""
    plans = [
        watch_plan(["pr", "checks", "12", "--watch", "-R", REPO]),
        watch_plan(["pr", "checks", "13", "--watch", "-R", REPO]),
        watch_plan(["pr", "checks", "12", "--watch", "-R", "WebbPulse/Standupless"]),
        watch_plan(["pr", "checks", "12", "--watch", "--fail-fast", "-R", REPO]),
    ]
    keys = {watch_key(plan, run.environ(), git=_no_git) for plan in plans if plan is not None}

    assert len(keys) == 4
    assert None not in keys


def test_a_watch_with_no_repository_is_not_shared(run: Harness) -> None:
    """Without a repository flag, `GH_REPO` or an origin remote, there is no key to share on."""
    plan = watch_plan(["pr", "checks", "12", "--watch"])

    assert plan is not None
    assert watch_key(plan, {}, git=_no_git) is None
    assert watch_key(plan, {"GH_REPO": REPO}, git=_no_git) is not None
    assert watch_plan(["run", "watch"]) is None
