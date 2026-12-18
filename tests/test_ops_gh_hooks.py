"""Tests for `webbpulse-gh-hooks`, which installs the authorship `pre-push` hook per worktree.

Every test runs real `git` against repositories in its temporary directory, with `HOME`, the
global config and the system config all pointed at temporary files, so no real configuration is
read or written. Nothing is pushed: the installed hooks are run the way git runs them, and other
hooks are driven by a real `git commit`.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest

from webbpulse.ops.gh_authorship import AGENT_VARIABLE, LEDGER_VARIABLE, SESSION_VARIABLE
from webbpulse.ops.gh_hooks import (
    EXIT_FAILURE,
    EXIT_OK,
    EXIT_USAGE,
    HOOKS_RELATIVE_PATH,
    PASS_THROUGH_HOOKS,
    HookInstallError,
    install,
    main,
    uninstall,
)

GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(GIT is None, reason="needs git")

SESSION = "11111111-2222-3333-4444-555555555555"
AGENT = "agent-1"
REMOTE_URL = "https://github.com/WebbPulse/demo.git"
ZERO_SHA = "0" * 40
GLOBAL_SENTINEL = "[user]\n\tname = Global Sentinel\n"
SYSTEM_SENTINEL = "[user]\n\temail = system@sentinel.invalid\n"


@dataclass(frozen=True, slots=True)
class Sandbox:
    """A repository with a linked agent worktree, isolated from every real git config."""

    root: Path
    home: Path
    repo: Path
    worktree: Path
    common_dir: Path
    stub_bin: Path
    ledger: Path
    global_config: Path
    system_config: Path
    env: dict[str, str]

    @property
    def hooks(self) -> Path:
        """The tool's hooks directory under the sandbox's `HOME`.

        Returns:
            Its path.
        """
        return self.home / HOOKS_RELATIVE_PATH

    def git(self, cwd: Path, *args: str, env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        """Run `git` in `cwd` with the sandbox's environment.

        Args:
            cwd: The directory to run in.
            *args: The `git` arguments.
            env: An environment to use instead of the sandbox's.

        Returns:
            The finished process.
        """
        return subprocess.run(
            ["git", *args], cwd=cwd, env=dict(env or self.env), capture_output=True, text=True, check=False
        )

    def agent_env(self, **extra: str) -> dict[str, str]:
        """The sandbox environment inside an agent session.

        Args:
            **extra: More variables to set.

        Returns:
            The environment.
        """
        return {**self.env, SESSION_VARIABLE: SESSION, AGENT_VARIABLE: AGENT, **extra}

    def run_pre_push(self, stdin: str, env: Mapping[str, str]) -> subprocess.CompletedProcess[str]:
        """Run the worktree's `pre-push` exactly as git would before a push to `origin`.

        Args:
            stdin: The ref lines git writes to the hook.
            env: The hook's environment.

        Returns:
            The finished hook.
        """
        hook = self.git(self.worktree, "rev-parse", "--path-format=absolute", "--git-path", "hooks/pre-push")
        return subprocess.run(
            [hook.stdout.strip(), "origin", REMOTE_URL],
            cwd=self.worktree,
            env=dict(env),
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
        )

    def repo_hook(self, name: str, body: str) -> Path:
        """Write an executable hook into the repository's own common hooks directory.

        Args:
            name: The hook's name.
            body: The shell script after the shebang.

        Returns:
            The hook's path.
        """
        path = self.common_dir / "hooks" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
        return path


def _write_stub(stub_bin: Path) -> None:
    """Put a `webbpulse-gh-pre-push` on the sandbox's PATH that runs this checkout's code.

    Args:
        stub_bin: The directory to write it into.
    """
    stub_bin.mkdir()
    stub = stub_bin / "webbpulse-gh-pre-push"
    stub.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m webbpulse.ops.gh_authorship "$@"\n', encoding="utf-8")
    stub.chmod(0o755)


@pytest.fixture
def sandbox(tmp_path: Path) -> Sandbox:
    """A fresh repository with one linked worktree and an isolated git environment.

    Args:
        tmp_path: The test's temporary directory.

    Returns:
        The sandbox.
    """
    assert GIT is not None
    home = tmp_path / "home"
    home.mkdir()
    stub_bin = tmp_path / "bin"
    _write_stub(stub_bin)
    global_config = tmp_path / "global.gitconfig"
    global_config.write_text(GLOBAL_SENTINEL, encoding="utf-8")
    system_config = tmp_path / "system.gitconfig"
    system_config.write_text(SYSTEM_SENTINEL, encoding="utf-8")
    env = {
        "HOME": str(home),
        "PATH": os.pathsep.join([str(stub_bin), str(Path(GIT).parent), "/usr/bin", "/bin"]),
        "TMPDIR": str(tmp_path),
        "LANG": "C",
        "GIT_CONFIG_GLOBAL": str(global_config),
        "GIT_CONFIG_SYSTEM": str(system_config),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        LEDGER_VARIABLE: str(tmp_path / "ledger.jsonl"),
    }
    repo = tmp_path / "repo"
    worktree = tmp_path / "agent-worktree"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], env=env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "init"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "worktree", "add", "-q", str(worktree), "-b", "tw/feature"], cwd=repo, env=env, check=True)
    return Sandbox(
        root=tmp_path,
        home=home,
        repo=repo,
        worktree=worktree,
        common_dir=(repo / ".git").resolve(),
        stub_bin=stub_bin,
        ledger=tmp_path / "ledger.jsonl",
        global_config=global_config,
        system_config=system_config,
        env=env,
    )


def _head(sandbox: Sandbox) -> str:
    """The worktree's HEAD commit.

    Args:
        sandbox: The sandbox.

    Returns:
        Its sha.
    """
    return sandbox.git(sandbox.worktree, "rev-parse", "HEAD").stdout.strip()


def _ledger_branches(sandbox: Sandbox) -> list[tuple[str, str | None]]:
    """The branch and agent of each ledger line.

    Args:
        sandbox: The sandbox.

    Returns:
        `(branch, agent)` per line, in order; empty when there is no ledger.
    """
    if not sandbox.ledger.exists():
        return []
    entries = [json.loads(line) for line in sandbox.ledger.read_text(encoding="utf-8").splitlines()]
    return [(entry["branch"], entry["agent"]) for entry in entries]


def _snapshot(sandbox: Sandbox) -> dict[str, tuple[bytes, int]]:
    """Every config file and hook script, with its bytes and modification time.

    Args:
        sandbox: The sandbox.

    Returns:
        A map from path to `(content, mtime_ns)`.
    """
    paths = [sandbox.global_config, sandbox.system_config, *sandbox.common_dir.rglob("config*")]
    if sandbox.hooks.exists():
        paths.extend(sandbox.hooks.iterdir())
    return {str(path): (path.read_bytes(), path.stat().st_mtime_ns) for path in paths if path.is_file()}


def test_install_sets_hooks_path_for_that_worktree_only(sandbox: Sandbox) -> None:
    """The setting is per worktree: the main worktree keeps git's default hooks."""
    outcome = install(sandbox.worktree, sandbox.env)

    assert outcome.hooks_directory == sandbox.hooks
    worktree_setting = sandbox.git(sandbox.worktree, "config", "--show-scope", "--get-all", "core.hooksPath")
    assert worktree_setting.stdout.strip() == f"worktree\t{sandbox.hooks}"
    assert sandbox.git(sandbox.repo, "config", "--get", "core.hooksPath").returncode == 1
    shared = sandbox.git(sandbox.repo, "config", "--file", str(sandbox.common_dir / "config"), "--list").stdout
    assert "extensions.worktreeconfig=true" in shared
    assert "hookspath" not in shared.lower()
    resolved = sandbox.git(sandbox.worktree, "rev-parse", "--path-format=absolute", "--git-path", "hooks/pre-push")
    assert resolved.stdout.strip() == str(sandbox.hooks / "pre-push")


def test_hooks_directory_is_outside_the_repository_and_not_group_or_world_writable(sandbox: Sandbox) -> None:
    """A loose pre-existing directory is tightened, and every script is 0755."""
    sandbox.hooks.mkdir(parents=True)
    sandbox.hooks.chmod(0o777)
    sandbox.hooks.parent.chmod(0o777)
    loose = sandbox.hooks / "pre-commit"
    loose.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    loose.chmod(0o777)

    install(sandbox.worktree, sandbox.env)

    assert not sandbox.hooks.resolve().is_relative_to(sandbox.repo.resolve())
    assert not sandbox.hooks.resolve().is_relative_to(sandbox.worktree.resolve())
    for directory in (sandbox.hooks, sandbox.hooks.parent):
        assert directory.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH) == 0
    scripts = sorted(path.name for path in sandbox.hooks.iterdir())
    assert scripts == sorted([*PASS_THROUGH_HOOKS, "pre-push"])
    for script in sandbox.hooks.iterdir():
        assert stat.S_IMODE(script.stat().st_mode) == 0o755


@pytest.mark.parametrize("home_inside", ["worktree", "common_dir"])
def test_install_refuses_a_hooks_directory_inside_the_repository(sandbox: Sandbox, home_inside: str) -> None:
    """A `HOME` that puts the hooks inside the checkout or `.git` is refused before anything is written."""
    home = sandbox.worktree if home_inside == "worktree" else sandbox.common_dir
    env = {**sandbox.env, "HOME": str(home)}

    with pytest.raises(HookInstallError, match="inside the repository"):
        install(sandbox.worktree, env)

    assert not (home / HOOKS_RELATIVE_PATH).exists()
    assert sandbox.git(sandbox.worktree, "config", "--get", "core.hooksPath").returncode == 1


def test_pre_push_records_the_remote_ref_of_head_to_other(sandbox: Sandbox) -> None:
    """`git push origin HEAD:tw/other` is recorded under `tw/other`, not the local branch."""
    install(sandbox.worktree, sandbox.env)
    stdin = f"HEAD {_head(sandbox)} refs/heads/tw/other {ZERO_SHA}\n"

    result = sandbox.run_pre_push(stdin, sandbox.agent_env())

    assert result.returncode == 0, result.stderr
    assert _ledger_branches(sandbox) == [("tw/other", AGENT)]


def test_repository_pre_push_runs_after_ours_with_the_same_stdin_and_arguments(sandbox: Sandbox) -> None:
    """The repository's own hook sees git's arguments and ref lines unchanged."""
    install(sandbox.worktree, sandbox.env)
    seen = sandbox.root / "seen.txt"
    sandbox.repo_hook("pre-push", f'echo "$@" > "{seen}"\ncat >> "{seen}"')
    stdin = f"refs/heads/tw/feature {_head(sandbox)} refs/heads/tw/feature {ZERO_SHA}\n"

    result = sandbox.run_pre_push(stdin, sandbox.agent_env())

    assert result.returncode == 0, result.stderr
    assert seen.read_text(encoding="utf-8") == f"origin {REMOTE_URL}\n{stdin}"
    assert _ledger_branches(sandbox) == [("tw/feature", AGENT)]


def test_failing_repository_pre_push_still_blocks_the_push(sandbox: Sandbox) -> None:
    """A repository hook that exits non-zero aborts the push after the ledger is written."""
    install(sandbox.worktree, sandbox.env)
    sandbox.repo_hook("pre-push", "cat >/dev/null\necho repo hook says no >&2\nexit 7")
    stdin = f"refs/heads/tw/feature {_head(sandbox)} refs/heads/tw/feature {ZERO_SHA}\n"

    result = sandbox.run_pre_push(stdin, sandbox.agent_env())

    assert result.returncode == 7
    assert "repo hook says no" in result.stderr


def test_repository_pre_push_does_not_run_when_ours_refuses(sandbox: Sandbox) -> None:
    """The repository's hook runs only after `webbpulse-gh-pre-push` exits 0."""
    install(sandbox.worktree, sandbox.env)
    marker = sandbox.root / "ran.txt"
    sandbox.repo_hook("pre-push", f'touch "{marker}"')
    stdin = f"refs/heads/tw/feature {_head(sandbox)} refs/heads/tw/feature {ZERO_SHA}\n"

    result = sandbox.run_pre_push(stdin, sandbox.agent_env(**{AGENT_VARIABLE: " "}))

    assert result.returncode == 1
    assert "refusing the push" in result.stderr
    assert not marker.exists()
    assert _ledger_branches(sandbox) == []


def test_missing_binary_aborts_the_push_in_an_agent_session(sandbox: Sandbox) -> None:
    """Without `webbpulse-gh-pre-push` on PATH an agent's push is refused and nothing else runs."""
    install(sandbox.worktree, sandbox.env)
    marker = sandbox.root / "ran.txt"
    sandbox.repo_hook("pre-push", f'touch "{marker}"')
    shutil.rmtree(sandbox.stub_bin)
    stdin = f"refs/heads/tw/feature {_head(sandbox)} refs/heads/tw/feature {ZERO_SHA}\n"

    result = sandbox.run_pre_push(stdin, sandbox.agent_env())

    assert result.returncode == 1
    assert "webbpulse-gh-pre-push is not on PATH" in result.stderr
    assert not marker.exists()


def test_missing_binary_outside_an_agent_session_leaves_the_push_unchanged(sandbox: Sandbox) -> None:
    """Outside an agent session only the repository's own hook decides."""
    install(sandbox.worktree, sandbox.env)
    marker = sandbox.root / "ran.txt"
    sandbox.repo_hook("pre-push", f'touch "{marker}"')
    shutil.rmtree(sandbox.stub_bin)
    stdin = f"refs/heads/tw/feature {_head(sandbox)} refs/heads/tw/feature {ZERO_SHA}\n"

    result = sandbox.run_pre_push(stdin, sandbox.env)

    assert result.returncode == 0, result.stderr
    assert marker.exists()


def test_tracked_hook_directories_are_never_run(sandbox: Sandbox) -> None:
    """A `.githooks` or `.husky` directory in the checkout is ignored."""
    install(sandbox.worktree, sandbox.env)
    for tracked in (".githooks", ".husky"):
        hook = sandbox.worktree / tracked / "pre-push"
        hook.parent.mkdir()
        hook.write_text("#!/bin/sh\nexit 9\n", encoding="utf-8")
        hook.chmod(0o755)
    stdin = f"refs/heads/tw/feature {_head(sandbox)} refs/heads/tw/feature {ZERO_SHA}\n"

    result = sandbox.run_pre_push(stdin, sandbox.agent_env())

    assert result.returncode == 0, result.stderr


def test_other_repository_hooks_pass_through(sandbox: Sandbox) -> None:
    """A real `git commit` still runs, and is still blocked by, the repository's own `pre-commit`."""
    install(sandbox.worktree, sandbox.env)

    assert sandbox.git(sandbox.worktree, "commit", "-q", "--allow-empty", "-m", "no hook").returncode == 0

    marker = sandbox.root / "post-commit.txt"
    sandbox.repo_hook("post-commit", f'touch "{marker}"')
    assert sandbox.git(sandbox.worktree, "commit", "-q", "--allow-empty", "-m", "post hook").returncode == 0
    assert marker.exists()

    sandbox.repo_hook("pre-commit", "echo pre-commit says no >&2\nexit 1")
    blocked = sandbox.git(sandbox.worktree, "commit", "-q", "--allow-empty", "-m", "blocked")
    assert blocked.returncode != 0
    assert "pre-commit says no" in blocked.stderr


@pytest.mark.parametrize(
    ("key", "value", "reason"),
    [("core.bare", "true", "core.bare=true"), ("core.worktree", "/elsewhere", "core.worktree")],
)
def test_install_refuses_shared_core_bare_or_worktree(sandbox: Sandbox, key: str, value: str, reason: str) -> None:
    """worktreeConfig mis-handles these shared settings, so nothing is changed."""
    shared = str(sandbox.common_dir / "config")
    sandbox.git(sandbox.repo, "config", "--file", shared, key, value)

    with pytest.raises(HookInstallError, match=reason):
        install(sandbox.worktree, sandbox.env)

    listed = sandbox.git(sandbox.repo, "config", "--file", shared, "--list").stdout
    assert "worktreeconfig" not in listed
    assert not sandbox.hooks.exists()


@pytest.mark.parametrize("scope", ["local", "global"])
def test_install_refuses_when_another_scope_sets_hooks_path(sandbox: Sandbox, scope: str) -> None:
    """A repository or user `core.hooksPath` would be silently disabled, so install refuses."""
    if scope == "local":
        sandbox.git(sandbox.repo, "config", "--local", "core.hooksPath", ".husky/_")
    else:
        sandbox.global_config.write_text(f"{GLOBAL_SENTINEL}[core]\n\thooksPath = /shared/hooks\n", encoding="utf-8")
    before = _snapshot(sandbox)

    with pytest.raises(HookInstallError, match=f"in {scope} config"):
        install(sandbox.worktree, sandbox.env)

    assert _snapshot(sandbox) == before


def test_install_refuses_to_replace_another_worktree_hooks_path(sandbox: Sandbox) -> None:
    """A worktree already pointed elsewhere is left alone."""
    sandbox.git(sandbox.repo, "config", "extensions.worktreeConfig", "true")
    sandbox.git(sandbox.worktree, "config", "--worktree", "core.hooksPath", "/other/hooks")

    with pytest.raises(HookInstallError, match="already /other/hooks"):
        install(sandbox.worktree, sandbox.env)


def test_install_twice_changes_nothing(sandbox: Sandbox) -> None:
    """The second run writes no file and reports no change."""
    first = install(sandbox.worktree, sandbox.env)
    before = _snapshot(sandbox)

    second = install(sandbox.worktree, sandbox.env)

    assert first.changes
    assert second.changes == ()
    assert _snapshot(sandbox) == before


def test_uninstall_unsets_only_the_worktree_key(sandbox: Sandbox) -> None:
    """The extension, the shared hooks directory and another worktree's setting stay."""
    second_worktree = sandbox.root / "second-worktree"
    sandbox.git(sandbox.repo, "worktree", "add", "-q", str(second_worktree), "-b", "tw/second")
    install(sandbox.worktree, sandbox.env)
    install(second_worktree, sandbox.env)

    outcome = uninstall(sandbox.worktree, sandbox.env)

    assert outcome.changes == ("unset worktree core.hooksPath",)
    assert sandbox.git(sandbox.worktree, "config", "--get", "core.hooksPath").returncode == 1
    remaining = sandbox.git(second_worktree, "config", "--worktree", "--get", "core.hooksPath")
    assert remaining.stdout.strip() == str(sandbox.hooks)
    assert sandbox.git(sandbox.repo, "config", "--get", "extensions.worktreeConfig").stdout.strip() == "true"
    assert (sandbox.hooks / "pre-push").exists()
    assert uninstall(sandbox.worktree, sandbox.env).changes == ()


def test_uninstall_leaves_a_foreign_hooks_path(sandbox: Sandbox) -> None:
    """Uninstall removes only this tool's setting."""
    sandbox.git(sandbox.repo, "config", "extensions.worktreeConfig", "true")
    sandbox.git(sandbox.worktree, "config", "--worktree", "core.hooksPath", "/other/hooks")

    with pytest.raises(HookInstallError, match="not this tool's"):
        uninstall(sandbox.worktree, sandbox.env)

    kept = sandbox.git(sandbox.worktree, "config", "--worktree", "--get", "core.hooksPath")
    assert kept.stdout.strip() == "/other/hooks"


def test_global_and_system_config_are_never_touched(sandbox: Sandbox) -> None:
    """Install and uninstall leave the global and system config files byte-for-byte unchanged."""
    files = (sandbox.global_config, sandbox.system_config)
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in files}

    install(sandbox.worktree, sandbox.env)
    uninstall(sandbox.worktree, sandbox.env)

    assert {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in files} == before
    assert sandbox.global_config.read_text(encoding="utf-8") == GLOBAL_SENTINEL
    assert sandbox.system_config.read_text(encoding="utf-8") == SYSTEM_SENTINEL


def test_cli_installs_reports_and_uninstalls(sandbox: Sandbox) -> None:
    """The console script's exit codes and output."""
    out, err = io.StringIO(), io.StringIO()
    worktree = str(sandbox.worktree)

    assert main(["install", "--worktree", worktree], environ=sandbox.env, stdout=out, stderr=err) == EXIT_OK
    assert f"set worktree core.hooksPath={sandbox.hooks}" in out.getvalue()

    again = io.StringIO()
    assert main(["install", "--worktree", worktree], environ=sandbox.env, stdout=again, stderr=err) == EXIT_OK
    assert again.getvalue() == "webbpulse-gh-hooks: nothing to change\n"

    assert main(["uninstall", "--worktree", worktree], environ=sandbox.env, stdout=out, stderr=err) == EXIT_OK
    assert err.getvalue() == ""


def test_cli_reports_a_refusal_and_bad_usage(sandbox: Sandbox, tmp_path: Path) -> None:
    """A directory outside any repository fails with exit 1; an unknown action is a usage error."""
    outside = tmp_path / "not-a-repo"
    outside.mkdir()
    err = io.StringIO()

    code = main(["install", "--worktree", str(outside)], environ=sandbox.env, stdout=io.StringIO(), stderr=err)

    assert code == EXIT_FAILURE
    assert "is not inside a git working tree" in err.getvalue()
    assert main(["reinstall"], environ=sandbox.env, stdout=io.StringIO(), stderr=io.StringIO()) == EXIT_USAGE
