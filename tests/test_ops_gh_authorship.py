"""Tests for the authorship ledger `webbpulse-gh` writes and `webbpulse-gh-review` reads.

`git` is a scripted fake and the ledger is a file in the test's temporary directory.
"""

from __future__ import annotations

import io
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import webbpulse.ops.gh as gh_module
from webbpulse.integrations.github import InstallationToken
from webbpulse.ops.gh import main as gh_main
from webbpulse.ops.gh_authorship import (
    LEDGER_VARIABLE,
    SESSION_VARIABLE,
    AuthorshipLedger,
    AuthorshipRecord,
    authorship_action,
    parse_repository,
    record_authorship,
    session_id,
)

NOW = 1_800_000_000.0
SESSION = "11111111-2222-3333-4444-555555555555"
ENV = {SESSION_VARIABLE: SESSION}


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
    assert ledger.sessions("WebbPulse/webbpulse-python", "tw/plat-795-reviewer") == {SESSION}


def test_pr_create_records_its_head_and_repo_flags(ledger: AuthorshipLedger) -> None:
    """`pr create --head owner:branch --repo owner/name` records that branch in that repository."""
    git = Git()
    args = ["pr", "create", "--head", "WebbPulse:tw/x", "-R", "WebbPulse/Standupless", "--title", "t"]
    assert record_authorship(args, ENV, git=git, ledger=ledger) is None
    assert ledger.sessions("webbpulse/standupless", "tw/x") == {SESSION}
    assert git.calls == []


def test_pr_create_without_flags_uses_the_checkout(ledger: AuthorshipLedger) -> None:
    """With no `--head` or `--repo` the checkout's branch and SSH origin are used."""
    git = Git(origin="git@github.com:WebbPulse/Standupless.git")
    assert record_authorship(["pr", "create", "--fill"], ENV, git=git, ledger=ledger) is None
    assert ledger.sessions("WebbPulse/Standupless", "tw/plat-795-reviewer") == {SESSION}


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
    assert record_authorship(["auth", "git-credential", "get"], {}, git=Git(), ledger=ledger) is None
    assert not ledger.path.exists()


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


def test_sessions_skips_malformed_lines_and_other_branches(ledger: AuthorshipLedger) -> None:
    """Only well-formed records for the branch count."""
    ledger.append(AuthorshipRecord(repo="WebbPulse/a", branch="tw/x", session="one", via="push", at=NOW))
    ledger.append(AuthorshipRecord(repo="WebbPulse/a", branch="tw/y", session="two", via="push", at=NOW))
    ledger.append(AuthorshipRecord(repo="WebbPulse/b", branch="tw/x", session="three", via="push", at=NOW))
    with ledger.path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n[]\n{}\n")
    assert ledger.sessions("webbpulse/A", "tw/x") == {"one"}
    assert AuthorshipLedger(ledger.path.with_name("absent")).sessions("WebbPulse/a", "tw/x") == frozenset()


def test_the_ledger_is_private_to_the_user(ledger: AuthorshipLedger) -> None:
    """The ledger file is created readable by its owner only."""
    ledger.append(AuthorshipRecord(repo="WebbPulse/a", branch="b", session="s", via="push", at=NOW))
    assert ledger.path.stat().st_mode & 0o077 == 0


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
    """The wrapper writes the record on its way to exec `gh auth git-credential get`."""
    executed: list[list[str]] = []

    def execute(file: str, args: list[str], env: Mapping[str, str], /) -> object:
        """Record the exec.

        Args:
            file: The program.
            args: Its argv.
            env: Its environment.

        Returns:
            None.
        """
        executed.append(args)
        return None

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
    assert ledger.sessions("WebbPulse/webbpulse-python", "tw/plat-795-reviewer") == {SESSION}
