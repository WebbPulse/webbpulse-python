"""Install the `webbpulse-gh-pre-push` authorship hook in one agent worktree (PLAT-816).

`webbpulse-gh-hooks install` points the worktree's own `core.hooksPath` at a hooks directory
this tool owns, `$HOME/.local/share/webbpulse/git-hooks`, outside every repository and never
group- or world-writable. Its `pre-push` runs `webbpulse-gh-pre-push` with git's standard input
kept, and only when that exits 0 runs the repository's own `pre-push` from
`$(git rev-parse --git-common-dir)/hooks`. Every other client-side hook in the directory runs the
repository's hook of the same name from that same place, so hooks a tool such as pre-commit
installed there keep running; a tracked hooks directory such as `.githooks` or `.husky` is never
run. Inside an agent session (`CLAUDE_CODE_SESSION_ID` set) a missing `webbpulse-gh-pre-push`
aborts the push; outside one the push behaves as before.

The setting is written with `git config --worktree`, which first needs
`extensions.worktreeConfig=true` in the repository's shared config; the installer refuses a
repository whose shared config sets `core.bare=true` or `core.worktree`, which that extension
would mis-handle, and refuses when another scope already sets `core.hooksPath`, since the
worktree setting would silently disable those hooks. It never writes a global or system
setting. Installing twice changes nothing, and `uninstall` unsets only the worktree key.

Server-side hooks (`pre-receive`, `update`, `proc-receive`, `post-receive`, `post-update`,
`push-to-checkout`) get no pass-through: an agent worktree is never a push target, and a
`push-to-checkout` that merely exists changes how git updates a checked-out branch.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Final, Literal

from webbpulse.ops.gh_authorship import PRE_PUSH_PROG, SESSION_VARIABLE, GitRunner, run_git

__all__ = [
    "EXIT_FAILURE",
    "EXIT_OK",
    "EXIT_USAGE",
    "HOOKS_RELATIVE_PATH",
    "PASS_THROUGH_HOOKS",
    "PROG",
    "HookInstallError",
    "HookOutcome",
    "build_parser",
    "hooks_directory",
    "install",
    "main",
    "pass_through_script",
    "pre_push_script",
    "uninstall",
]

PROG: Final = "webbpulse-gh-hooks"
EXIT_OK: Final = 0
EXIT_FAILURE: Final = 1
EXIT_USAGE: Final = 2
HOOKS_RELATIVE_PATH: Final = Path(".local/share/webbpulse/git-hooks")
PASS_THROUGH_HOOKS: Final = (
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "post-rewrite",
    "sendemail-validate",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
    "pre-auto-gc",
    "reference-transaction",
)
HOOKS_PATH_KEY: Final = "core.hooksPath"
WORKTREE_CONFIG_KEY: Final = "extensions.worktreeConfig"
UNSAFE_MODE_BITS: Final = stat.S_IWGRP | stat.S_IWOTH
SCRIPT_MODE: Final = 0o755
REV_PARSE_LINES: Final = 3

Action = Literal["install", "uninstall"]
"""What the CLI was asked to do."""


class HookInstallError(Exception):
    """The worktree cannot be changed safely, so nothing further was changed."""


@dataclass(frozen=True, slots=True)
class HookOutcome:
    """What `install` or `uninstall` did.

    `changes` names each thing written or removed, empty when the worktree was already in the
    requested state.
    """

    hooks_directory: Path
    changes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Checkout:
    """Where git keeps one worktree's files and its repository's shared state."""

    toplevel: Path
    common_dir: Path


def hooks_directory(environ: Mapping[str, str]) -> Path:
    """The hooks directory this tool owns, under the user's home.

    Args:
        environ: The environment to read `HOME` from.

    Returns:
        `$HOME/.local/share/webbpulse/git-hooks`.

    Raises:
        HookInstallError: `HOME` is unset or not an absolute path.
    """
    home = environ.get("HOME", "").strip()
    if not home or not Path(home).is_absolute():
        msg = "HOME is unset or not an absolute path, so there is nowhere to keep the hooks"
        raise HookInstallError(msg)
    return Path(home) / HOOKS_RELATIVE_PATH


def pre_push_script() -> str:
    """The `pre-push` hook: record authorship, then chain to the repository's own hook.

    Returns:
        A POSIX shell script.
    """
    return f"""#!/bin/sh
set -u
input=$(mktemp "${{TMPDIR:-/tmp}}/webbpulse-pre-push.XXXXXX") || exit 1
trap 'rm -f "$input"' EXIT
cat >"$input" || exit 1
if command -v {PRE_PUSH_PROG} >/dev/null 2>&1; then
    {PRE_PUSH_PROG} "$@" <"$input"
    status=$?
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
elif [ -n "${{{SESSION_VARIABLE}:-}}" ]; then
    echo "{PROG}: refusing the push: {PRE_PUSH_PROG} is not on PATH, so this agent's push cannot be recorded" >&2
    exit 1
fi
common=$(git rev-parse --path-format=absolute --git-common-dir) || exit 1
hook="$common/hooks/pre-push"
if [ -f "$hook" ] && [ -x "$hook" ]; then
    "$hook" "$@" <"$input"
    exit $?
fi
exit 0
"""


def pass_through_script(name: str) -> str:
    """A hook that runs the repository's own hook of the same name, when it has one.

    Args:
        name: The hook's name, such as `pre-commit`.

    Returns:
        A POSIX shell script that keeps the arguments and standard input.
    """
    return f"""#!/bin/sh
common=$(git rev-parse --path-format=absolute --git-common-dir) || exit 1
hook="$common/hooks/{name}"
if [ -f "$hook" ] && [ -x "$hook" ]; then
    exec "$hook" "$@"
fi
exit 0
"""


def _scripts() -> dict[str, str]:
    """Every script the hooks directory holds, by file name.

    Returns:
        `pre-push` and one pass-through per name in `PASS_THROUGH_HOOKS`.
    """
    scripts = {name: pass_through_script(name) for name in PASS_THROUGH_HOOKS}
    scripts["pre-push"] = pre_push_script()
    return scripts


def _git(git: GitRunner, worktree: Path, args: list[str], environ: Mapping[str, str]) -> tuple[int, str]:
    """Run one `git` command in `worktree`.

    Args:
        git: Runs `git`.
        worktree: The directory to run it in.
        args: The `git` arguments, without `git` itself.
        environ: Its environment.

    Returns:
        The return code and the stripped standard output.

    Raises:
        HookInstallError: `git` could not be started.
    """
    try:
        result = git(["git", "-C", str(worktree), *args], environ)
    except OSError as exc:
        msg = f"could not run git ({exc.strerror})"
        raise HookInstallError(msg) from exc
    return result.returncode, result.stdout.strip()


def _checkout(git: GitRunner, worktree: Path, environ: Mapping[str, str]) -> _Checkout:
    """The worktree's top level and its repository's common directory.

    Args:
        git: Runs `git`.
        worktree: A directory inside the worktree.
        environ: The environment for `git`.

    Returns:
        Both paths, absolute and resolved.

    Raises:
        HookInstallError: `worktree` is not inside a git working tree.
    """
    code, output = _git(
        git,
        worktree,
        ["rev-parse", "--path-format=absolute", "--is-inside-work-tree", "--show-toplevel", "--git-common-dir"],
        environ,
    )
    lines = output.splitlines()
    if code != 0 or len(lines) != REV_PARSE_LINES or lines[0] != "true":
        msg = f"{worktree} is not inside a git working tree"
        raise HookInstallError(msg)
    return _Checkout(toplevel=Path(lines[1]).resolve(), common_dir=Path(lines[2]).resolve())


def _shared_config(git: GitRunner, checkout: _Checkout, args: list[str], environ: Mapping[str, str]) -> str | None:
    """Read one value from the repository's shared config file alone.

    Args:
        git: Runs `git`.
        checkout: The worktree.
        args: The `git config` arguments after `--file <config>`.
        environ: The environment for `git`.

    Returns:
        The value, or None when it is unset.
    """
    code, output = _git(
        git, checkout.toplevel, ["config", "--file", str(checkout.common_dir / "config"), *args], environ
    )
    return output if code == 0 else None


def _refuse_unsafe_repository(git: GitRunner, checkout: _Checkout, environ: Mapping[str, str]) -> None:
    """Refuse a repository whose shared config `extensions.worktreeConfig` would mis-handle.

    Args:
        git: Runs `git`.
        checkout: The worktree.
        environ: The environment for `git`.

    Raises:
        HookInstallError: The shared config sets `core.bare=true` or any `core.worktree`.
    """
    if _shared_config(git, checkout, ["--type=bool", "--get", "core.bare"], environ) == "true":
        msg = "the repository's shared config sets core.bare=true; refusing to enable worktreeConfig"
        raise HookInstallError(msg)
    if _shared_config(git, checkout, ["--get", "core.worktree"], environ) is not None:
        msg = "the repository's shared config sets core.worktree; refusing to enable worktreeConfig"
        raise HookInstallError(msg)


def _hooks_path_settings(git: GitRunner, checkout: _Checkout, environ: Mapping[str, str]) -> list[tuple[str, str]]:
    """Every `core.hooksPath` git sees in the worktree, with the scope that sets it.

    Args:
        git: Runs `git`.
        checkout: The worktree.
        environ: The environment for `git`.

    Returns:
        `(scope, value)` pairs, such as `("worktree", "/home/a/.local/share/webbpulse/git-hooks")`.
    """
    code, output = _git(git, checkout.toplevel, ["config", "--show-scope", "--get-all", HOOKS_PATH_KEY], environ)
    if code != 0:
        return []
    settings: list[tuple[str, str]] = []
    for line in output.splitlines():
        scope, _, value = line.partition("\t")
        settings.append((scope, value))
    return settings


def _inside(path: Path, parent: Path) -> bool:
    """Whether `path` is `parent` or lies beneath it.

    Args:
        path: A resolved path.
        parent: A resolved directory.

    Returns:
        True when `path` is inside `parent`.
    """
    return path == parent or parent in path.parents


def _secure_directory(directory: Path) -> bool:
    """Create `directory` if needed and strip group and world write from it.

    Args:
        directory: The directory.

    Returns:
        True when it was created or its mode changed.

    Raises:
        HookInstallError: It is a symlink, not a directory, or owned by another user.
    """
    created = False
    if not directory.exists() and not directory.is_symlink():
        directory.mkdir(mode=SCRIPT_MODE, parents=True)
        created = True
    status = directory.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        msg = f"{directory} is not a plain directory; refusing to install hooks there"
        raise HookInstallError(msg)
    if status.st_uid != os.geteuid():
        msg = f"{directory} is owned by another user; refusing to install hooks there"
        raise HookInstallError(msg)
    if status.st_mode & UNSAFE_MODE_BITS:
        directory.chmod(stat.S_IMODE(status.st_mode) & ~UNSAFE_MODE_BITS)
        return True
    return created


def _write_script(path: Path, content: str) -> bool:
    """Write one hook script, executable and not group- or world-writable, unless it already is.

    Args:
        path: The script's path.
        content: Its text.

    Returns:
        True when the file was written.

    Raises:
        HookInstallError: The path is something other than a regular file or a symlink.
    """
    try:
        status = path.lstat()
    except FileNotFoundError:
        status = None
    if status is not None and stat.S_ISREG(status.st_mode):
        if (
            status.st_uid == os.geteuid()
            and stat.S_IMODE(status.st_mode) == SCRIPT_MODE
            and path.read_text(encoding="utf-8") == content
        ):
            return False
    elif status is not None and not stat.S_ISLNK(status.st_mode):
        msg = f"{path} is not a regular file; refusing to replace it"
        raise HookInstallError(msg)
    staging = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, SCRIPT_MODE)
    try:
        os.write(descriptor, content.encode())
        os.fchmod(descriptor, SCRIPT_MODE)
    finally:
        os.close(descriptor)
    os.replace(staging, path)
    return True


def _write_hooks(directory: Path) -> list[str]:
    """Make the hooks directory and every script in it safe and current.

    Args:
        directory: The hooks directory.

    Returns:
        A description of each change made.
    """
    changes: list[str] = []
    for parent in (directory.parent, directory):
        if _secure_directory(parent):
            changes.append(f"secured {parent}")
    for name, content in sorted(_scripts().items()):
        if _write_script(directory / name, content):
            changes.append(f"wrote {directory / name}")
    return changes


def install(
    worktree: Path,
    environ: Mapping[str, str],
    *,
    git: GitRunner = run_git,
) -> HookOutcome:
    """Point one worktree's `core.hooksPath` at the tool's hooks directory.

    Args:
        worktree: A directory inside the worktree.
        environ: The environment, read for `HOME` and passed to `git`.
        git: Runs `git`.

    Returns:
        The hooks directory and what changed; no changes when it was already installed.

    Raises:
        HookInstallError: The worktree or the hooks directory cannot be set up safely. Nothing
            in the repository's config is changed in that case.
    """
    directory = hooks_directory(environ)
    checkout = _checkout(git, worktree, environ)
    resolved = directory.resolve()
    if _inside(resolved, checkout.toplevel) or _inside(resolved, checkout.common_dir):
        msg = f"{directory} is inside the repository; the hooks must live outside every checkout"
        raise HookInstallError(msg)
    if _inside((checkout.common_dir / "hooks").resolve(), resolved):
        msg = "the repository's hooks directory is the tool's hooks directory; refusing to chain"
        raise HookInstallError(msg)
    _refuse_unsafe_repository(git, checkout, environ)
    for scope, value in _hooks_path_settings(git, checkout, environ):
        if scope != "worktree":
            msg = (
                f"core.hooksPath is already set to {value} in {scope} config; a worktree setting would disable "
                "those hooks, so nothing was installed"
            )
            raise HookInstallError(msg)
        if value != str(directory):
            msg = f"this worktree's core.hooksPath is already {value}; refusing to replace it"
            raise HookInstallError(msg)
    changes = _write_hooks(directory)
    if _shared_config(git, checkout, ["--type=bool", "--get", WORKTREE_CONFIG_KEY], environ) != "true":
        code, _ = _git(
            git,
            checkout.toplevel,
            ["config", "--file", str(checkout.common_dir / "config"), WORKTREE_CONFIG_KEY, "true"],
            environ,
        )
        if code != 0:
            msg = f"could not set {WORKTREE_CONFIG_KEY} in the repository's shared config"
            raise HookInstallError(msg)
        changes.append(f"set {WORKTREE_CONFIG_KEY}=true")
    code, current = _git(git, checkout.toplevel, ["config", "--worktree", "--get", HOOKS_PATH_KEY], environ)
    if code != 0 or current != str(directory):
        code, _ = _git(git, checkout.toplevel, ["config", "--worktree", HOOKS_PATH_KEY, str(directory)], environ)
        if code != 0:
            msg = f"could not set the worktree's {HOOKS_PATH_KEY}"
            raise HookInstallError(msg)
        changes.append(f"set worktree {HOOKS_PATH_KEY}={directory}")
    return HookOutcome(hooks_directory=directory, changes=tuple(changes))


def uninstall(
    worktree: Path,
    environ: Mapping[str, str],
    *,
    git: GitRunner = run_git,
) -> HookOutcome:
    """Unset the worktree's `core.hooksPath` when it points at the tool's hooks directory.

    The hooks directory, which other worktrees share, and `extensions.worktreeConfig` stay.

    Args:
        worktree: A directory inside the worktree.
        environ: The environment, read for `HOME` and passed to `git`.
        git: Runs `git`.

    Returns:
        The hooks directory and what changed; no changes when nothing was installed.

    Raises:
        HookInstallError: The worktree's `core.hooksPath` names some other directory, or could
            not be unset.
    """
    directory = hooks_directory(environ)
    checkout = _checkout(git, worktree, environ)
    if _shared_config(git, checkout, ["--type=bool", "--get", WORKTREE_CONFIG_KEY], environ) != "true":
        return HookOutcome(hooks_directory=directory, changes=())
    code, current = _git(git, checkout.toplevel, ["config", "--worktree", "--get", HOOKS_PATH_KEY], environ)
    if code != 0:
        return HookOutcome(hooks_directory=directory, changes=())
    if current != str(directory):
        msg = f"this worktree's core.hooksPath is {current}, not this tool's; leaving it alone"
        raise HookInstallError(msg)
    code, _ = _git(git, checkout.toplevel, ["config", "--worktree", "--unset", HOOKS_PATH_KEY], environ)
    if code != 0:
        msg = f"could not unset the worktree's {HOOKS_PATH_KEY}"
        raise HookInstallError(msg)
    return HookOutcome(hooks_directory=directory, changes=(f"unset worktree {HOOKS_PATH_KEY}",))


def build_parser() -> argparse.ArgumentParser:
    """The command-line parser.

    Returns:
        A parser for `install|uninstall [--worktree PATH]`.
    """
    parser = argparse.ArgumentParser(
        prog=PROG, description="Install or remove the webbpulse-gh-pre-push authorship hook for one git worktree."
    )
    parser.add_argument("action", choices=["install", "uninstall"], help="what to do")
    parser.add_argument(
        "--worktree", type=Path, default=Path(), help="a directory inside the worktree (default: the current one)"
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    git: GitRunner = run_git,
) -> int:
    """Run the CLI and return its exit code.

    Args:
        argv: The arguments, defaulting to `sys.argv[1:]`.
        environ: The environment, defaulting to `os.environ`.
        stdout: Where the outcome goes, defaulting to `sys.stdout`.
        stderr: Where diagnostics go, defaulting to `sys.stderr`.
        git: Runs `git`.

    Returns:
        `EXIT_OK`, `EXIT_FAILURE` when the worktree could not be changed safely, or `EXIT_USAGE`.
    """
    out: IO[str] = stdout if stdout is not None else sys.stdout
    err: IO[str] = stderr if stderr is not None else sys.stderr
    env: Mapping[str, str] = os.environ if environ is None else environ
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_USAGE
    action: Action = args.action
    worktree: Path = args.worktree
    try:
        outcome = install(worktree, env, git=git) if action == "install" else uninstall(worktree, env, git=git)
    except HookInstallError as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_FAILURE
    if not outcome.changes:
        print(f"{PROG}: nothing to change", file=out)
    for change in outcome.changes:
        print(f"{PROG}: {change}", file=out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
