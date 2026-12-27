"""How `webbpulse-gh` starts `gh`: never itself, and never with the token in its environment (PLAT-992).

Three things live here, each used by `webbpulse.ops.gh`:

- The recursion guard. `wrapper_refusal` refuses a `gh` on `PATH` that is `webbpulse-gh` under
  another name or a script that runs it, since such a `gh` starts the wrapper again, each level
  holding a call slot, until every slot on the machine is held by a process waiting for one.
  `recursion_refusal` catches any chain the first check cannot see: `gh` runs with
  `ACTIVE_VARIABLE` set, and a wrapper that finds it set stops. The one nested call that is
  legitimate is git running `webbpulse-gh auth git-credential` as its credential helper from
  inside `gh`, which is let through once and never twice.
- `credentials`, which hands the token to `gh` in a `hosts.yml` of mode 0600, inside a
  configuration directory of mode 0700 made for that one call. A process's environment can be
  read by other tools of the same user, `ps -E` among them, and is easily copied into a log; the
  directory's path says nothing. After the call the token in that file is replaced with
  `RETIRED_TOKEN`, which GitHub refuses. The file is not deleted then, because a `git` that
  outlives `gh` may still ask `gh` for a credential, and a `gh` that finds no `hosts.yml` signs in
  with the operator's own login from the OS keyring. A later call deletes the directory once it
  is `RETIRED_SECONDS` old, and retires the token of a wrapper that was killed outright once its
  process is gone and the directory is `ABANDONED_SECONDS` old.
- `run_child`, `run_foreground` and `stop_signals`, which let the wrapper stay `gh`'s parent, so
  it can retire that token and give its slot back, while signals still end both, also one that
  arrives while `gh` is being started (PLAT-1017).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from types import FrameType
from typing import Final, Protocol

__all__ = [
    "ABANDONED_SECONDS",
    "ACTIVE_VARIABLE",
    "CONFIG_DIR_VARIABLE",
    "INTERRUPT_GRACE_SECONDS",
    "PINNED_PROGRAMS",
    "RETIRED_SECONDS",
    "RETIRED_TOKEN",
    "SIGNAL_EXIT_BASE",
    "STRIPPED_VARIABLES",
    "Child",
    "credentials",
    "exit_code",
    "recursion_refusal",
    "run_child",
    "run_foreground",
    "stop_signals",
    "wrapper_refusal",
]

WRAPPER: Final = "webbpulse-gh"
ACTIVE_VARIABLE: Final = "WEBBPULSE_GH_ACTIVE"
ACTIVE_CALL: Final = "call"
ACTIVE_CREDENTIAL: Final = "credential"
CREDENTIAL_COMMAND: Final = ("auth", "git-credential")
CONFIG_DIR_VARIABLE: Final = "GH_CONFIG_DIR"
STRIPPED_VARIABLES: Final = ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
PINNED_PROGRAMS: Final[Mapping[str, str]] = {"GH_PAGER": "cat", "GH_EDITOR": "false", "GH_BROWSER": "echo"}
WRAPPER_MARKS: Final = (WRAPPER.encode(), b"webbpulse.ops.gh")
SCRIPT_HEAD_BYTES: Final = 65536
HOST: Final = "github.com"
APP_USER: Final = "x-access-token"
FILE_MODE: Final = 0o600
ABANDONED_SECONDS: Final = 600
RETIRED_SECONDS: Final = 24 * 60 * 60
RETIRED_TOKEN: Final = "retired-by-webbpulse-gh"
RETIRED_MODE: Final = 0o400
HOSTS_FILE: Final = "hosts.yml"
INTERRUPT_GRACE_SECONDS: Final = 5
SIGNAL_EXIT_BASE: Final = 128
CONFIG_VERSION_PATTERN: Final = re.compile(r"""^version:\s*["']?1["']?\s*$""", re.MULTILINE)
CONFIG_DIRECTORY_PATTERN: Final = re.compile(r"\Awebbpulse-gh-(\d+)-")


def _is_credential_helper(args: Sequence[str]) -> bool:
    """Whether a command is git asking for a credential.

    Args:
        args: The arguments for `gh`.

    Returns:
        True when the first two arguments are `auth git-credential`.
    """
    return tuple(args[:2]) == CREDENTIAL_COMMAND


def recursion_refusal(args: Sequence[str], environ: Mapping[str, str]) -> str | None:
    """Why a wrapper started from inside `gh` must stop, or None when it may go on.

    Args:
        args: The arguments for `gh`.
        environ: The wrapper's environment.

    Returns:
        None outside `gh`, and for the first `auth git-credential` inside it; otherwise the reason.
    """
    active = environ.get(ACTIVE_VARIABLE, "")
    if not active or (active == ACTIVE_CALL and _is_credential_helper(args)):
        return None
    return (
        f"{WRAPPER} was started from inside a gh that {WRAPPER} started ({ACTIVE_VARIABLE} is set), so it would run"
        f" itself without end; make sure gh on PATH is the GitHub CLI and that nothing gh runs calls {WRAPPER}"
    )


def wrapper_refusal(gh: str) -> str | None:
    """Why the `gh` found on `PATH` must not be run, or None when it is not the wrapper.

    Args:
        gh: The path the lookup answered.

    Returns:
        The reason when the path leads to `webbpulse-gh`, or to a script that names it; None for
        anything else, a file that cannot be read included, which fails when it is started.
    """
    path = Path(gh)
    try:
        resolved = path.resolve()
        with resolved.open("rb") as handle:
            head = handle.read(SCRIPT_HEAD_BYTES)
    except (OSError, RuntimeError):
        return None
    if resolved.name == WRAPPER or (head.startswith(b"#!") and any(mark in head for mark in WRAPPER_MARKS)):
        return f"{gh} runs {WRAPPER} itself, not the GitHub CLI; remove it from PATH or put the real gh before it"
    return None


def _user_config(environ: Mapping[str, str]) -> str:
    """The text of the `config.yml` a call runs with.

    `gh` signs in and rewrites its files when `config.yml` has no version, so one is always given.

    Args:
        environ: The wrapper's environment, for where the user's own `gh` configuration is.

    Returns:
        The user's `config.yml` when it is in the current format, otherwise only the version.
    """
    explicit = environ.get(CONFIG_DIR_VARIABLE, "")
    xdg = environ.get("XDG_CONFIG_HOME", "")
    home = environ.get("HOME", "")
    fallback = 'version: "1"\n'
    if explicit:
        directory = Path(explicit)
    elif xdg:
        directory = Path(xdg) / "gh"
    elif home:
        directory = Path(home) / ".config" / "gh"
    else:
        return fallback
    try:
        text = (directory / "config.yml").read_text(encoding="utf-8")
    except (OSError, ValueError):
        return fallback
    return text if CONFIG_VERSION_PATTERN.search(text) else fallback


def _write_private(path: Path, text: str) -> None:
    """Create a file only its owner can read.

    Args:
        path: The file, which must not exist.
        text: Its content.

    Raises:
        OSError: It exists or cannot be written.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def _running(pid: int) -> bool:
    """Whether a process exists.

    Args:
        pid: Its process id.

    Returns:
        False only when the system says there is no such process.
    """
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except (OSError, OverflowError):
        return True
    return True


def _hosts(token: str) -> str:
    """The `hosts.yml` that signs `gh` in to GitHub with one token.

    Args:
        token: The token.

    Returns:
        The file's text.
    """
    secret = json.dumps(token)
    return (
        f"{HOST}:\n"
        f"    oauth_token: {secret}\n"
        f"    user: {APP_USER}\n"
        f"    users:\n"
        f"        {APP_USER}:\n"
        f"            oauth_token: {secret}\n"
    )


def _retire(directory: Path) -> None:
    """Replace the token in a configuration directory with `RETIRED_TOKEN`, in one step.

    A reader sees the old file or the new one, never none, since `gh` without the file falls back
    to the operator's own login. When the replacement cannot be written the old file stays: it is
    private and its token expires within the hour, so that is safer than deleting it.

    Args:
        directory: The configuration directory.
    """
    with contextlib.suppress(OSError):
        descriptor, name = tempfile.mkstemp(dir=directory)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(_hosts(RETIRED_TOKEN))
            os.chmod(name, RETIRED_MODE)
            os.replace(name, directory / HOSTS_FILE)
        except OSError:
            os.unlink(name)
            raise


def _retired(directory: Path) -> bool:
    """Whether a configuration directory's token has been retired.

    Args:
        directory: The configuration directory.

    Returns:
        True when its `hosts.yml` has `RETIRED_MODE`, which only `_retire` gives it.
    """
    try:
        return stat.S_IMODE((directory / HOSTS_FILE).lstat().st_mode) == RETIRED_MODE
    except OSError:
        return False


def _sweep(parent: Path) -> None:
    """Retire tokens that killed wrappers left behind, and delete directories retired long ago.

    Args:
        parent: The directory they are made in.
    """
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    for entry in entries:
        found = CONFIG_DIRECTORY_PATTERN.match(entry.name)
        if found is None:
            continue
        try:
            info = entry.lstat()
        except OSError:
            continue
        ours = stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
        age = time.time() - info.st_mtime
        if not ours or age < ABANDONED_SECONDS or _running(int(found.group(1))):
            continue
        if not _retired(entry):
            _retire(entry)
        elif age >= RETIRED_SECONDS:
            shutil.rmtree(entry, ignore_errors=True)


@contextlib.contextmanager
def credentials(environ: Mapping[str, str], token: str, args: Sequence[str]) -> Iterator[dict[str, str]]:
    """Sign `gh` in as the App for one call, through a private configuration directory.

    Args:
        environ: The parent environment, left unchanged.
        token: The installation token.
        args: The arguments for `gh`, which decide what a nested wrapper may do.

    Yields:
        The child's environment: `environ` without `STRIPPED_VARIABLES`, with `PINNED_PROGRAMS`
        and `ACTIVE_VARIABLE` set, and with `GH_CONFIG_DIR` naming the directory that holds the
        token. It never holds the token itself. The directory outlives the call with its token
        retired.

    Raises:
        OSError: The directory or a file in it cannot be created.
    """
    parent = Path(tempfile.gettempdir())
    _sweep(parent)
    directory = Path(tempfile.mkdtemp(prefix=f"{WRAPPER}-{os.getpid()}-", dir=parent))
    try:
        _write_private(directory / "config.yml", _user_config(environ))
        _write_private(directory / HOSTS_FILE, _hosts(token))
        child = {name: value for name, value in environ.items() if name not in STRIPPED_VARIABLES}
        child.update(PINNED_PROGRAMS)
        child[ACTIVE_VARIABLE] = ACTIVE_CREDENTIAL if _is_credential_helper(args) else ACTIVE_CALL
        child[CONFIG_DIR_VARIABLE] = str(directory)
        yield child
    finally:
        _retire(directory)


def exit_code(returncode: int) -> int:
    """The shell exit code for a child's return code.

    Args:
        returncode: The code `wait` answered, negative for the signal that ended the child.

    Returns:
        `returncode` itself, or `SIGNAL_EXIT_BASE` plus the signal number.
    """
    return returncode if returncode >= 0 else SIGNAL_EXIT_BASE - returncode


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


class _HeldSignals:
    """Signals that would unwind this process, put off while a child is being started."""

    def __init__(self) -> None:
        """Hold nothing yet."""
        self._handlers: dict[int, Callable[[int, FrameType | None], object]] = {}
        self._arrived: list[int] = []

    def hold(self) -> None:
        """Record SIGINT, SIGTERM and SIGHUP instead of handling them, until `release`.

        A signal that is ignored or has its default action is left alone, and off the main
        thread, where Python allows no handlers, nothing changes.
        """
        if threading.current_thread() is not threading.main_thread():
            return
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            handler = signal.getsignal(number)
            if callable(handler):
                self._handlers[number] = handler
                signal.signal(number, self._record)

    def release(self) -> None:
        """Put the handlers back, then deliver the first signal that arrived meanwhile.

        Raises:
            KeyboardInterrupt: SIGINT arrived and has Python's usual handler.
            SystemExit: SIGTERM or SIGHUP arrived and `stop_signals` is in effect.
        """
        for number, handler in list(self._handlers.items()):
            signal.signal(number, handler)
            del self._handlers[number]
        if self._arrived:
            number = self._arrived[0]
            self._arrived.clear()
            signal.raise_signal(number)

    def _record(self, number: int, _frame: FrameType | None) -> None:
        """Note a signal for `release`.

        Args:
            number: The signal.
            _frame: Where it arrived.
        """
        self._arrived.append(number)


def run_child[C: Child, R](start: Callable[[], C], use: Callable[[C], R]) -> R:
    """Start a child and use it, never leaving it running when this process is told to stop.

    A signal that arrives while the child is being started waits until the child can be stopped.
    Handling it at once would lose the only reference to a program that is already running.

    Args:
        start: Starts the child.
        use: Sees the child through to its end.

    Returns:
        What `use` answers.

    Raises:
        OSError: The child could not be started.
        KeyboardInterrupt: This process was interrupted; the child was stopped first.
        SystemExit: This process was told to stop; the child was stopped first.
    """
    signals = _HeldSignals()
    try:
        signals.hold()
        child = start()
        try:
            signals.release()
            return use(child)
        except (KeyboardInterrupt, SystemExit):
            child.terminate()
            child.wait()
            raise
    finally:
        signals.release()


def _wait_foreground(child: Child) -> int:
    """Wait for a child that shares the terminal, giving it time to act on a Ctrl-C itself.

    Args:
        child: The running child.

    Returns:
        Its shell exit code.
    """
    try:
        return exit_code(child.wait())
    except KeyboardInterrupt:
        try:
            return exit_code(child.wait(INTERRUPT_GRACE_SECONDS))
        except subprocess.TimeoutExpired:
            child.terminate()
            return exit_code(child.wait())


def run_foreground(args: list[str], env: Mapping[str, str], /) -> int:
    """Run a program to completion on this process's own standard streams.

    A Ctrl-C reaches the program directly from the terminal, so it gets
    `INTERRUPT_GRACE_SECONDS` to stop in its own way before it is told to. One that comes while
    the program is still being started stops it at once. No other descriptor is passed on, so
    nothing the program leaves running can keep a call slot.

    Args:
        args: Its full argv, program name first.
        env: Its whole environment.

    Returns:
        Its shell exit code.

    Raises:
        OSError: It could not be started.
        KeyboardInterrupt: A Ctrl-C came while the program was being started, or a second one during
            the grace period; the program was stopped first.
        SystemExit: This process was told to stop; the program was stopped first.
    """
    return run_child(lambda: subprocess.Popen(args, env=dict(env)), _wait_foreground)


def _stop(number: int, _frame: FrameType | None) -> None:
    """Turn a signal into an orderly exit, so every `finally` runs.

    Args:
        number: The signal.
        _frame: Where it arrived.

    Raises:
        SystemExit: Always, with the signal's shell exit code.
    """
    raise SystemExit(SIGNAL_EXIT_BASE + number)


@contextlib.contextmanager
def stop_signals() -> Iterator[None]:
    """Make SIGTERM and SIGHUP unwind this process rather than end it on the spot.

    A signal that is ignored, as under `nohup`, or already handled is left alone, and off the
    main thread, where Python allows no handlers, nothing changes.

    Yields:
        Nothing, while the handlers are in place.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    changed = [number for number in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(number) is signal.SIG_DFL]
    for number in changed:
        signal.signal(number, _stop)
    try:
        yield
    finally:
        for number in changed:
            signal.signal(number, signal.SIG_DFL)
