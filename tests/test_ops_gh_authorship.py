"""Tests for the authorship ledger `webbpulse-gh` writes and `webbpulse-gh-review` reads.

`git` is a scripted fake and the ledger is a file in the test's temporary directory.
"""

from __future__ import annotations

import io
import json
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import webbpulse.ops.gh as gh_module
from webbpulse.integrations.github import InstallationToken
from webbpulse.ops.gh import main as gh_main
from webbpulse.ops.gh_authorship import (
    AGENT_VARIABLE,
    LEDGER_VARIABLE,
    SESSION_VARIABLE,
    Author,
    AuthorshipLedger,
    AuthorshipRecord,
    PushedBranch,
    agent_id,
    authorship_action,
    authorship_refusal,
    parse_pre_push,
    parse_repository,
    pre_push_main,
    record_authorship,
    session_id,
)
from webbpulse.ops.gh_token import EXIT_FAILURE

pytestmark = pytest.mark.usefixtures("private_temp")

NOW = 1_800_000_000.0
SESSION = "11111111-2222-3333-4444-555555555555"
AGENT = "a0b70143a44fb77c3"
ENV = {SESSION_VARIABLE: SESSION, AGENT_VARIABLE: AGENT}
SESSION_ONLY = {SESSION_VARIABLE: SESSION}
AUTHOR = Author(session=SESSION, agent=AGENT)
LOCAL_SHA = "b" * 40
ZERO_SHA = "0" * 40
ORIGIN = "https://github.com/WebbPulse/webbpulse-python.git"


@dataclass
class Git:
    """A scripted `git` that knows one checkout's branch and origin."""

    branch: str = "tw/plat-795-reviewer"
    origin: str = "https://github.com/WebbPulse/webbpulse-python.git"
    fail: bool = False
    calls: list[list[str]] = field(default_factory=list)

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
        """Answer `rev-parse --abbrev-ref HEAD` and `remote get-url origin`.

        Args:
            args: The argv.
            env: The environment.

        Returns:
            The scripted output.
        """
        self.calls.append(list(args))
        if self.fail:
            return subprocess.CompletedProcess(args, 128, "", "fatal: not a git repository")
        if args[1:] == ["rev-parse", "--abbrev-ref", "HEAD"]:
            return subprocess.CompletedProcess(args, 0, f"{self.branch}\n", "")
        if args[1:] == ["remote", "get-url", "origin"]:
            return subprocess.CompletedProcess(args, 0, f"{self.origin}\n", "")
        return subprocess.CompletedProcess(args, 1, "", "unexpected")


@pytest.fixture
def ledger(tmp_path: Path) -> AuthorshipLedger:
    """An empty ledger.

    Args:
        tmp_path: A per-test directory.

    Returns:
        The ledger.
    """
    return AuthorshipLedger(tmp_path / "state" / "ledger.jsonl")


def test_a_push_credential_request_records_the_checkouts_branch(ledger: AuthorshipLedger) -> None:
    """`auth git-credential get` records the session against the current branch and origin."""
    warning = record_authorship(["auth", "git-credential", "get"], ENV, git=Git(), ledger=ledger, clock=lambda: NOW)
    assert warning is None
    assert ledger.authors("WebbPulse/webbpulse-python", "tw/plat-795-reviewer") == {AUTHOR}


def test_pr_create_records_its_head_and_repo_flags(ledger: AuthorshipLedger) -> None:
    """`pr create --head owner:branch --repo owner/name` records that branch in that repository."""
    git = Git()
    args = ["pr", "create", "--head", "WebbPulse:tw/x", "-R", "WebbPulse/Standupless", "--title", "t"]
    assert record_authorship(args, ENV, git=git, ledger=ledger) is None
    assert ledger.authors("webbpulse/standupless", "tw/x") == {AUTHOR}
    assert git.calls == []


def test_pr_create_without_flags_uses_the_checkout(ledger: AuthorshipLedger) -> None:
    """With no `--head` or `--repo` the checkout's branch and SSH origin are used."""
    git = Git(origin="git@github.com:WebbPulse/Standupless.git")
    assert record_authorship(["pr", "create", "--fill"], ENV, git=git, ledger=ledger) is None
    assert ledger.authors("WebbPulse/Standupless", "tw/plat-795-reviewer") == {AUTHOR}


@pytest.mark.parametrize(
    "args",
    [["pr", "view", "1"], ["auth", "git-credential", "store"], ["auth", "git-credential", "erase"], ["api", "x"]],
)
def test_other_commands_record_nothing(ledger: AuthorshipLedger, args: list[str]) -> None:
    """Only pull request creation and credential requests are recorded."""
    assert record_authorship(args, ENV, git=Git(), ledger=ledger) is None
    assert not ledger.path.exists()


def test_nothing_is_recorded_without_a_session(ledger: AuthorshipLedger) -> None:
    """A process outside an agent session, such as the owner's own shell, records nothing."""
    assert (
        record_authorship(["auth", "git-credential", "get"], {AGENT_VARIABLE: AGENT}, git=Git(), ledger=ledger) is None
    )
    assert not ledger.path.exists()


def test_pr_create_without_an_agent_id_records_nothing(ledger: AuthorshipLedger) -> None:
    """With no `WEBBPULSE_AGENT_ID` no line is written that would lock the whole session out of approving."""
    args = ["pr", "create", "--head", "tw/plat-795-reviewer"]
    assert record_authorship(args, SESSION_ONLY, git=Git(), ledger=ledger) is None
    assert not ledger.path.exists()


def test_a_credential_request_without_an_agent_id_records_nothing(ledger: AuthorshipLedger) -> None:
    """The credential helper may be serving a fetch, so without an agent id it records nothing."""
    assert record_authorship(["auth", "git-credential", "get"], SESSION_ONLY, git=Git(), ledger=ledger) is None
    assert not ledger.path.exists()


def test_a_credential_request_with_an_agent_id_records_the_agent(ledger: AuthorshipLedger) -> None:
    """With an agent id the credential helper records that agent against the checkout's branch."""
    assert record_authorship(["auth", "git-credential", "get"], ENV, git=Git(), ledger=ledger) is None
    assert ledger.authors("WebbPulse/webbpulse-python", "tw/plat-795-reviewer") == {AUTHOR}


@pytest.mark.parametrize("agent", ["", "  ", "a b", "x" * 129])
def test_an_agent_id_must_be_a_plain_identifier(agent: str) -> None:
    """A blank or odd agent id counts as missing."""
    assert agent_id({AGENT_VARIABLE: agent}) is None
    assert agent_id({AGENT_VARIABLE: f" {AGENT} "}) == AGENT


@pytest.mark.parametrize("value", ["", "   ", "a b"])
def test_pr_create_with_a_set_but_invalid_agent_id_is_refused(value: str) -> None:
    """Only `pr create` in an agent session with a blank or malformed `WEBBPULSE_AGENT_ID` is refused."""
    invalid = {**SESSION_ONLY, AGENT_VARIABLE: value}
    refusal = authorship_refusal(["pr", "create", "--fill"], invalid)
    assert refusal is not None
    assert AGENT_VARIABLE in refusal
    assert authorship_refusal(["pr", "create", "--fill"], ENV) is None
    assert authorship_refusal(["pr", "create", "--fill"], {AGENT_VARIABLE: value}) is None
    assert authorship_refusal(["auth", "git-credential", "get"], invalid) is None


def test_pr_create_with_no_agent_id_is_refused_only_in_an_agent_session() -> None:
    """An unset `WEBBPULSE_AGENT_ID` refuses an agent's `pr create`, not the owner's or another command."""
    refusal = authorship_refusal(["pr", "create", "--fill"], SESSION_ONLY)
    assert refusal is not None
    assert f"{AGENT_VARIABLE} is unset" in refusal
    assert authorship_refusal(["pr", "create", "--fill"], {}) is None
    assert authorship_refusal(["pr", "view", "1"], SESSION_ONLY) is None
    assert authorship_refusal(["auth", "git-credential", "get"], SESSION_ONLY) is None


def test_an_unknown_checkout_is_reported_not_recorded(ledger: AuthorshipLedger) -> None:
    """When git cannot name the branch the caller is warned and nothing is written."""
    warning = record_authorship(["auth", "git-credential", "get"], ENV, git=Git(fail=True), ledger=ledger)
    assert warning is not None
    assert "not recorded" in warning
    assert not ledger.path.exists()


def test_a_detached_head_is_not_recorded(ledger: AuthorshipLedger) -> None:
    """A detached checkout names no branch."""
    warning = record_authorship(["auth", "git-credential", "get"], ENV, git=Git(branch="HEAD"), ledger=ledger)
    assert warning is not None


def test_an_unwritable_ledger_is_reported(tmp_path: Path) -> None:
    """A ledger that cannot be written warns instead of failing the command."""
    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")
    ledger = AuthorshipLedger(blocker / "ledger.jsonl")
    warning = record_authorship(["auth", "git-credential", "get"], ENV, git=Git(), ledger=ledger)
    assert warning is not None
    assert "could not write" in warning


def test_the_ledger_location_comes_from_the_environment(tmp_path: Path) -> None:
    """`WEBBPULSE_GH_LEDGER` wins over `HOME`, and neither means no ledger."""
    explicit = AuthorshipLedger.from_environment({LEDGER_VARIABLE: str(tmp_path / "l.jsonl"), "HOME": "/h"})
    assert explicit == AuthorshipLedger(tmp_path / "l.jsonl")
    home = AuthorshipLedger.from_environment({"HOME": str(tmp_path)})
    assert home == AuthorshipLedger(tmp_path / ".local/state/webbpulse/gh-authorship.jsonl")
    assert AuthorshipLedger.from_environment({}) is None


def test_authors_skips_malformed_lines_and_other_branches(ledger: AuthorshipLedger) -> None:
    """Only well-formed records for the branch count."""
    ledger.append(AuthorshipRecord(repo="WebbPulse/a", branch="tw/x", session="one", agent="a1", via="push", at=NOW))
    ledger.append(AuthorshipRecord(repo="WebbPulse/a", branch="tw/y", session="two", agent="a2", via="push", at=NOW))
    ledger.append(AuthorshipRecord(repo="WebbPulse/b", branch="tw/x", session="three", agent="a3", via="push", at=NOW))
    with ledger.path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n[]\n{}\n")
    assert ledger.authors("webbpulse/A", "tw/x") == {Author(session="one", agent="a1")}
    assert AuthorshipLedger(ledger.path.with_name("absent")).authors("WebbPulse/a", "tw/x") == frozenset()


def test_the_ledger_is_private_to_the_user(ledger: AuthorshipLedger) -> None:
    """The ledger file is created readable by its owner only."""
    ledger.append(AuthorshipRecord(repo="WebbPulse/a", branch="b", session="s", agent="a", via="push", at=NOW))
    assert ledger.path.stat().st_mode & 0o077 == 0


def test_a_line_written_before_agent_ids_reads_with_no_agent(ledger: AuthorshipLedger) -> None:
    """A 0.207.0 line, or one whose agent is blank or not a string, yields a session-only author."""
    ledger.path.parent.mkdir(parents=True)
    ledger.path.write_text(
        '{"at": 1, "branch": "tw/x", "repo": "WebbPulse/a", "session": "old", "via": "push"}\n'
        '{"agent": "", "at": 1, "branch": "tw/x", "repo": "WebbPulse/a", "session": "blank", "via": "push"}\n'
        '{"agent": 7, "at": 1, "branch": "tw/x", "repo": "WebbPulse/a", "session": "odd", "via": "push"}\n',
        encoding="utf-8",
    )
    assert ledger.authors("WebbPulse/a", "tw/x") == {
        Author(session="old", agent=None),
        Author(session="blank", agent=None),
        Author(session="odd", agent=None),
    }


def test_every_record_is_written_in_the_one_ledger_format(ledger: AuthorshipLedger) -> None:
    """A recorded line carries the agent, session, repository, branch, writer and time, and nothing else."""
    record_authorship(["auth", "git-credential", "get"], ENV, git=Git(), ledger=ledger, clock=lambda: NOW)
    pre_push_main(
        ["origin", ORIGIN], environ=ENV, stdin=io.StringIO(_push_line("tw/y")), ledger=ledger, clock=lambda: NOW
    )
    lines = [json.loads(line) for line in ledger.path.read_text(encoding="utf-8").splitlines()]
    assert [sorted(line) for line in lines] == [["agent", "at", "branch", "repo", "session", "via"]] * 2
    assert [line["via"] for line in lines] == ["push", "pre-push"]
    assert all(line["agent"] == AGENT for line in lines)


def _push_line(branch: str, local_sha: str = LOCAL_SHA, local_ref: str = "HEAD") -> str:
    """One line of git's `pre-push` standard input that pushes `local_ref` to `branch`.

    Args:
        branch: The remote branch.
        local_sha: The commit pushed, all zeros for a deletion.
        local_ref: The local ref as git names it.

    Returns:
        The line, newline-terminated.
    """
    return f"{local_ref} {local_sha} refs/heads/{branch} {ZERO_SHA}\n"


def _pre_push(
    ledger: AuthorshipLedger, stdin: str, environ: Mapping[str, str] = ENV, remote: str = ORIGIN
) -> tuple[int, str]:
    """Run the `pre-push` hook once.

    Args:
        ledger: The ledger it writes.
        stdin: What git writes to the hook.
        environ: Its environment.
        remote: The remote's URL.

    Returns:
        The exit code and stderr.
    """
    err = io.StringIO()
    code = pre_push_main(
        ["origin", remote], environ=environ, stdin=io.StringIO(stdin), stderr=err, ledger=ledger, clock=lambda: NOW
    )
    return code, err.getvalue()


def test_a_push_to_another_branch_name_records_the_pushed_branch(ledger: AuthorshipLedger) -> None:
    """`git push origin HEAD:tw/other` records `tw/other`, not the checkout's branch."""
    assert _pre_push(ledger, _push_line("tw/other")) == (0, "")
    assert ledger.authors("WebbPulse/webbpulse-python", "tw/other") == {AUTHOR}
    assert ledger.authors("WebbPulse/webbpulse-python", "tw/plat-795-reviewer") == frozenset()


def test_a_push_over_ssh_is_recorded(ledger: AuthorshipLedger) -> None:
    """An SSH remote, which never calls the credential helper, is recorded by the hook."""
    code, _ = _pre_push(ledger, _push_line("tw/ssh"), remote="git@github.com:WebbPulse/Standupless.git")
    assert code == 0
    assert ledger.authors("WebbPulse/Standupless", "tw/ssh") == {AUTHOR}


def test_a_push_of_several_branches_records_each(ledger: AuthorshipLedger) -> None:
    """Every branch in one push is recorded."""
    stdin = _push_line("tw/a", local_ref="refs/heads/tw/a") + _push_line("tw/b", local_ref="refs/heads/tw/b")
    assert _pre_push(ledger, stdin)[0] == 0
    assert ledger.authors("WebbPulse/webbpulse-python", "tw/a") == {AUTHOR}
    assert ledger.authors("WebbPulse/webbpulse-python", "tw/b") == {AUTHOR}


def test_a_push_without_an_agent_id_is_refused(ledger: AuthorshipLedger) -> None:
    """An unnamed agent's push is aborted, told to set its id, and leaves no session-wide line."""
    code, err = _pre_push(ledger, _push_line("tw/x"), environ=SESSION_ONLY)
    assert code == 1
    assert f"{AGENT_VARIABLE} is unset" in err
    assert not ledger.path.exists()


def test_a_push_with_a_blank_agent_id_is_refused(ledger: AuthorshipLedger) -> None:
    """A `WEBBPULSE_AGENT_ID` that is set but blank aborts the push and records nothing."""
    code, err = _pre_push(ledger, _push_line("tw/x"), environ={**SESSION_ONLY, AGENT_VARIABLE: " "})
    assert code == 1
    assert AGENT_VARIABLE in err
    assert not ledger.path.exists()


def test_a_push_outside_an_agent_session_is_allowed_unrecorded(ledger: AuthorshipLedger) -> None:
    """The owner pushing by hand is neither refused nor recorded."""
    assert _pre_push(ledger, _push_line("tw/x"), environ={}) == (0, "")
    assert not ledger.path.exists()


def test_a_push_to_a_remote_outside_github_is_allowed_unrecorded(ledger: AuthorshipLedger) -> None:
    """Only GitHub repositories are gated."""
    assert _pre_push(ledger, _push_line("x"), environ=SESSION_ONLY, remote="https://gitlab.com/a/b.git")[0] == 0
    assert not ledger.path.exists()


def test_a_push_the_ledger_cannot_record_is_refused(tmp_path: Path) -> None:
    """An unwritable ledger aborts the push rather than leave it unrecorded."""
    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")
    code, err = _pre_push(AuthorshipLedger(blocker / "ledger.jsonl"), _push_line("tw/x"))
    assert code == 1
    assert "could not write" in err


def test_a_branch_deletion_or_tag_push_records_nothing(ledger: AuthorshipLedger) -> None:
    """Deleting a branch and pushing a tag author nothing, so they pass without an agent id."""
    stdin = f"(delete) {ZERO_SHA} refs/heads/tw/gone {LOCAL_SHA}\nrefs/tags/v1 {LOCAL_SHA} refs/tags/v1 {ZERO_SHA}\n"
    assert _pre_push(ledger, stdin, environ=SESSION_ONLY)[0] == 0
    assert not ledger.path.exists()


def test_parse_pre_push_reads_branches_and_skips_the_rest() -> None:
    """Branch updates are kept in order; deletions, tags and malformed lines are dropped."""
    text = (
        f"refs/heads/main {LOCAL_SHA} refs/heads/tw/one {ZERO_SHA}\n"
        "garbage\n"
        f"(delete) {ZERO_SHA} refs/heads/tw/gone {LOCAL_SHA}\n"
        f"refs/tags/v1 {LOCAL_SHA} refs/tags/v1 {ZERO_SHA}\n"
        f"HEAD {LOCAL_SHA} refs/heads/tw/two {LOCAL_SHA}\n"
        f"HEAD {LOCAL_SHA} refs/heads/ {ZERO_SHA}\n"
    )
    assert parse_pre_push(text) == [PushedBranch("tw/one", LOCAL_SHA), PushedBranch("tw/two", LOCAL_SHA)]


@pytest.mark.parametrize(
    ("remote", "expected"),
    [
        ("https://github.com/WebbPulse/webbpulse-python.git", "WebbPulse/webbpulse-python"),
        ("https://github.com/WebbPulse/webbpulse-python", "WebbPulse/webbpulse-python"),
        ("git@github.com:WebbPulse/.github.git", "WebbPulse/.github"),
        ("ssh://git@github.com/WebbPulse/Standupless.git", "WebbPulse/Standupless"),
        ("https://gitlab.com/WebbPulse/x.git", None),
        ("https://github.com/WebbPulse", None),
    ],
)
def test_parse_repository(remote: str, expected: str | None) -> None:
    """GitHub remotes resolve to `owner/name`; anything else to None."""
    assert parse_repository(remote) == expected


def test_session_id_must_be_a_plain_identifier() -> None:
    """A blank or odd session id counts as unknown."""
    assert session_id({SESSION_VARIABLE: SESSION}) == SESSION
    assert session_id({SESSION_VARIABLE: " "}) is None
    assert session_id({SESSION_VARIABLE: "a b"}) is None
    assert session_id({}) is None


def test_authorship_action_ignores_words_after_the_end_of_options() -> None:
    """Words after `--` are not commands."""
    assert authorship_action(["pr", "create"]) == "pr-create"
    assert authorship_action(["auth", "git-credential", "get"]) == "push"
    assert authorship_action(["--", "pr", "create"]) is None


def test_webbpulse_gh_records_a_push_before_it_runs_gh(ledger: AuthorshipLedger) -> None:
    """The wrapper writes the record on its way to running `gh auth git-credential get`."""
    executed: list[list[str]] = []

    def execute(args: list[str], env: Mapping[str, str], /) -> int:
        """Record the run.

        Args:
            args: Its argv.
            env: Its environment.

        Returns:
            Success.
        """
        executed.append(args)
        return 0

    def obtain(**_: object) -> InstallationToken:
        """A usable token.

        Args:
            **_: Ignored.

        Returns:
            The token.
        """
        return InstallationToken(token="ghs_x", expires_at=NOW + 3600)

    err = io.StringIO()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(gh_module, "obtain_token", obtain)
        code = gh_main(
            ["auth", "git-credential", "get"],
            environ=ENV,
            stderr=err,
            clock=lambda: NOW,
            execute=execute,
            which=lambda _: "/opt/bin/gh",
            git=Git(),
            ledger=ledger,
        )
    assert code == 0, err.getvalue()
    assert executed == [["/opt/bin/gh", "auth", "git-credential", "get"]]
    assert ledger.authors("WebbPulse/webbpulse-python", "tw/plat-795-reviewer") == {AUTHOR}


@pytest.mark.parametrize("environ", [SESSION_ONLY, {**SESSION_ONLY, AGENT_VARIABLE: ""}], ids=["unset", "blank"])
def test_webbpulse_gh_refuses_pr_create_without_an_agent_id_before_minting(
    ledger: AuthorshipLedger, environ: Mapping[str, str]
) -> None:
    """Inside an agent session `pr create` with no usable agent id never obtains a token or starts `gh`."""

    def obtain(**_: object) -> InstallationToken:
        """Fail the test if a token is requested.

        Args:
            **_: Ignored.

        Raises:
            AssertionError: Always.
        """
        msg = "a token was requested"
        raise AssertionError(msg)

    err = io.StringIO()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(gh_module, "obtain_token", obtain)
        code = gh_main(
            ["pr", "create", "--fill"],
            environ=environ,
            stderr=err,
            clock=lambda: NOW,
            which=lambda _: "/opt/bin/gh",
            git=Git(),
            ledger=ledger,
        )
    assert code == EXIT_FAILURE
    assert AGENT_VARIABLE in err.getvalue()
    assert not ledger.path.exists()
