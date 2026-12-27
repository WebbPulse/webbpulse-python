"""Machine-wide limits shared by every `webbpulse-gh` process (PLAT-916).

Every agent session on a machine calls GitHub as the same App installation, so GitHub's
secondary limits (too many concurrent requests, or too many per minute) are shared by all of
them, and dozens of `--watch` processes polling every few seconds trip them while the hourly
quota still has thousands of requests left. This module holds the three pieces `webbpulse.ops.gh`
uses to stay under those limits:

- `CallSlots`, a file-lock semaphore of `WEBBPULSE_GH_MAX_CONCURRENCY` slots (default
  `DEFAULT_CONCURRENCY`) that every `gh` call the wrapper makes or execs holds while it runs. A
  slot is an exclusive `flock` on one of the files `slot-0.lock` and up, so the kernel frees it
  when its holder exits, however it exits.
- `rate_limit` and `backoff_seconds`, which tell a rate-limit failure from any other failure in
  what `gh` printed, say which limit it was, and say how long to wait: `retry-after` when it is
  shown, the quota's reset for an exhausted hourly quota, otherwise a doubling wait, each with
  jitter so the waiting processes do not return together.
- `WatchBoard`, a lock and a status file per watch target, so that one process watches a run or
  pull request and every other process watching the same target follows its status file rather
  than the API, then exits with the same code and output.

The files live in `$WEBBPULSE_GH_STATE_DIR`, else `$XDG_CACHE_HOME/webbpulse/gh`, else
`$HOME/.cache/webbpulse/gh`. With none of those set, or on a platform without `fcntl`, there is
nothing to share and every limit here is off.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Final, Literal

__all__ = [
    "CONCURRENCY_VARIABLE",
    "DEFAULT_CONCURRENCY",
    "JITTER_FRACTION",
    "MAX_BACKOFF_SECONDS",
    "PRIMARY_BACKOFF_SECONDS",
    "SECONDARY_BACKOFF_SECONDS",
    "SLOT_POLL_SECONDS",
    "SLOT_WAIT_SECONDS",
    "STATE_DIR_VARIABLE",
    "CallSlots",
    "LimitKind",
    "RateLimit",
    "Slot",
    "WatchBoard",
    "WatchResult",
    "WatchStatus",
    "backoff_seconds",
    "concurrency",
    "rate_limit",
    "response_headers",
    "state_directory",
]

STATE_DIR_VARIABLE: Final = "WEBBPULSE_GH_STATE_DIR"
CONCURRENCY_VARIABLE: Final = "WEBBPULSE_GH_MAX_CONCURRENCY"
DEFAULT_CONCURRENCY: Final = 4
XDG_CACHE_VARIABLE: Final = "XDG_CACHE_HOME"
STATE_SUBDIRECTORY: Final = Path("webbpulse/gh")
HOME_CACHE: Final = Path(".cache")
SLOT_POLL_SECONDS: Final = 0.25
SLOT_WAIT_SECONDS: Final = 600
SECONDARY_BACKOFF_SECONDS: Final = 60
PRIMARY_BACKOFF_SECONDS: Final = 300
MAX_BACKOFF_SECONDS: Final = 900
JITTER_FRACTION: Final = 0.2
DIRECTORY_MODE: Final = 0o700
FILE_MODE: Final = 0o600

LimitKind = Literal["secondary", "primary"]
"""Which GitHub limit refused a request: a secondary (concurrency or per-minute) limit, or the hourly quota."""

ERROR_LINE_PATTERN: Final = re.compile(
    r"^(?:[^:\n]+: )*?(?:HTTP (?P<status>403|429)\b(?:: )?(?P<rest>.*)"
    r"|GraphQL: (?P<graphql>.*)"
    r"|(?<=^gh: )(?P<api>.*) \(HTTP (?P<api_status>403|429)\))\s*$",
    re.MULTILINE,
)
SECONDARY_PATTERN: Final = re.compile(
    r"You have exceeded a secondary rate limit|You have triggered an abuse detection mechanism"
    r"|was submitted too quickly",
    re.IGNORECASE,
)
PRIMARY_PATTERN: Final = re.compile(r"API rate limit (?:already )?exceeded", re.IGNORECASE)
REFUSED_STATUS_PATTERN: Final = re.compile(r"\AHTTP/[\d.]+ (403|429)\b")
RETRY_AFTER_PATTERN: Final = re.compile(r"^retry-after:\s*(\d+)\s*$", re.IGNORECASE | re.MULTILINE)
REMAINING_ZERO_PATTERN: Final = re.compile(r"^x-ratelimit-remaining:\s*0\s*$", re.IGNORECASE | re.MULTILINE)
RESET_PATTERN: Final = re.compile(r"^x-ratelimit-reset:\s*(\d+)\s*$", re.IGNORECASE | re.MULTILINE)


def state_directory(environ: Mapping[str, str]) -> Path | None:
    """The directory every `webbpulse-gh` on this machine shares its slots and watches in.

    Args:
        environ: The environment to read `WEBBPULSE_GH_STATE_DIR`, `XDG_CACHE_HOME` and `HOME` from.

    Returns:
        `$WEBBPULSE_GH_STATE_DIR`, else `webbpulse/gh` under `$XDG_CACHE_HOME`, else under
        `$HOME/.cache`; None when none of them is set, which turns every shared limit off.
    """
    explicit = environ.get(STATE_DIR_VARIABLE, "").strip()
    if explicit:
        return Path(explicit)
    cache = environ.get(XDG_CACHE_VARIABLE, "").strip()
    if cache:
        return Path(cache) / STATE_SUBDIRECTORY
    home = environ.get("HOME", "").strip()
    return Path(home) / HOME_CACHE / STATE_SUBDIRECTORY if home else None


def concurrency(environ: Mapping[str, str]) -> int:
    """How many `gh` calls may be in flight at once across the machine.

    Args:
        environ: The environment to read `WEBBPULSE_GH_MAX_CONCURRENCY` from.

    Returns:
        Its value, or `DEFAULT_CONCURRENCY` when it is unset or blank.

    Raises:
        ValueError: It is set to something other than a positive whole number.
    """
    value = environ.get(CONCURRENCY_VARIABLE, "").strip()
    if not value:
        return DEFAULT_CONCURRENCY
    if not value.isdigit() or int(value) <= 0:
        msg = f"{CONCURRENCY_VARIABLE} must be a positive whole number, not {value!r}"
        raise ValueError(msg)
    return int(value)


def _exclusive(path: Path) -> int | None:
    """Open `path` and take an exclusive lock on it without waiting.

    Args:
        path: The lock file, created when it does not exist.

    Returns:
        The open descriptor holding the lock, or None when another holder has it or the
        platform has no `fcntl`.
    """
    try:
        import fcntl  # noqa: PLC0415
    except ImportError:
        return None
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, FILE_MODE)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(descriptor)
        return None
    return descriptor


class Slot:
    """One held place in the machine-wide `gh` call limit."""

    def __init__(self, descriptor: int) -> None:
        """Wrap the descriptor that holds the slot's lock.

        Args:
            descriptor: An open descriptor with an exclusive `flock` on the slot's file.
        """
        self._descriptor: int | None = descriptor

    def keep_across_exec(self) -> None:
        """Let the slot pass to the program this process execs, which then holds it until it exits."""
        if self._descriptor is not None:
            os.set_inheritable(self._descriptor, True)

    def release(self) -> None:
        """Give the slot back; closing the descriptor drops its lock."""
        if self._descriptor is not None:
            os.close(self._descriptor)
            self._descriptor = None


class CallSlots:
    """A semaphore of lock files that caps the `gh` calls in flight across every process."""

    def __init__(
        self,
        directory: Path | None,
        size: int,
        *,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        random: Callable[[], float],
        stderr: IO[str],
        prog: str,
    ) -> None:
        """Set up the semaphore without touching the filesystem.

        Args:
            directory: The shared state directory, or None for no limit.
            size: How many slots there are.
            clock: The epoch-seconds clock the wait for a slot is measured on.
            sleep: Waits between attempts to take a slot.
            random: A uniform draw in [0, 1), which spreads the waiting processes out.
            stderr: Where a give-up warning goes.
            prog: The program name the warning starts with.
        """
        self._directory = directory
        self._size = size
        self._clock = clock
        self._sleep = sleep
        self._random = random
        self._stderr = stderr
        self._prog = prog

    def _try_once(self, directory: Path) -> Slot | None:
        """Take any free slot, starting the scan at a random one.

        Args:
            directory: The existing state directory.

        Returns:
            The slot, or None when every slot is held.
        """
        start = int(self._random() * self._size) % self._size
        for offset in range(self._size):
            descriptor = _exclusive(directory / f"slot-{(start + offset) % self._size}.lock")
            if descriptor is not None:
                return Slot(descriptor)
        return None

    def acquire(self) -> Slot | None:
        """Wait, for at most `SLOT_WAIT_SECONDS`, for a free slot and take it.

        Returns:
            The held slot; None when there is no limit, the directory cannot be used, or no
            slot came free in time, in which case the call goes ahead without one and a warning
            says so, since a wedged holder must never stop every agent.

        Raises:
            KeyboardInterrupt: The wait was interrupted.
        """
        if self._directory is None or not _has_fcntl():
            return None
        try:
            self._directory.mkdir(parents=True, exist_ok=True, mode=DIRECTORY_MODE)
        except OSError:
            return None
        deadline = self._clock() + SLOT_WAIT_SECONDS
        while True:
            try:
                slot = self._try_once(self._directory)
            except OSError:
                return None
            if slot is not None:
                return slot
            if self._clock() >= deadline:
                print(
                    f"{self._prog}: every one of the {self._size} GitHub call slots in {self._directory} stayed busy"
                    f" for {SLOT_WAIT_SECONDS}s; going ahead without one",
                    file=self._stderr,
                )
                return None
            self._sleep(SLOT_POLL_SECONDS * (1 + self._random()))

    @contextlib.contextmanager
    def held(self) -> Iterator[None]:
        """Hold a slot for the length of a `with` block.

        Yields:
            Nothing, while the slot (or no slot, when `acquire` gave none) is held.
        """
        slot = self.acquire()
        try:
            yield
        finally:
            if slot is not None:
                slot.release()


def _has_fcntl() -> bool:
    """Whether this platform has `fcntl`, which every lock here needs.

    Returns:
        True on macOS and Linux.
    """
    try:
        import fcntl  # noqa: F401, PLC0415
    except ImportError:
        return False
    return True


@dataclass(frozen=True)
class RateLimit:
    """A GitHub refusal that was a rate limit, and what GitHub said about when to come back."""

    kind: LimitKind
    retry_after: float | None = None
    reset_at: float | None = None

    def describe(self) -> str:
        """Name the limit in words that cannot be mistaken for another failure.

        Returns:
            A phrase naming the secondary limit or the exhausted hourly quota, with its reset
            time when it is known.
        """
        if self.kind == "secondary":
            return (
                "rate-limited by GitHub's secondary limit (too many concurrent requests or requests per minute"
                " from this App), not the hourly quota"
            )
        if self.reset_at is None:
            return "rate-limited because the App's hourly REST quota is used up"
        reset = datetime.fromtimestamp(self.reset_at, UTC).strftime("%H:%M:%SZ")
        return f"rate-limited because the App's hourly REST quota is used up until {reset}"


def response_headers(stdout: str) -> str:
    """The first response's status line and headers in what `gh api --include` printed.

    Args:
        stdout: The call's standard output.

    Returns:
        Everything before the first blank line, so never the body; empty when the output does
        not start with an HTTP status line.
    """
    text = stdout.replace("\r\n", "\n")
    return text.split("\n\n", 1)[0] if text.startswith("HTTP/") else ""


def rate_limit(returncode: int, stderr: str, *, headers: str = "") -> RateLimit | None:
    """Tell a rate-limit failure from any other by how `gh` itself reports one.

    Standard output is never read: it carries check names, annotations and other text that a
    job or a third party chooses, which must not be able to pass a failure off as a limit.

    Args:
        returncode: The call's exit code; a successful call is never a rate limit.
        stderr: What it printed on standard error, where only `gh`'s own error lines count.
        headers: The response headers from `gh api --include` (see `response_headers`).

    Returns:
        A secondary limit for GitHub's secondary-limit and abuse messages, an HTTP 429, or a
        403 with `retry-after`; the hourly quota for "API rate limit exceeded" or a refusal
        with `x-ratelimit-remaining: 0`; None for every other result.
    """
    if returncode == 0:
        return None
    refused = REFUSED_STATUS_PATTERN.match(headers)
    retry = RETRY_AFTER_PATTERN.search(headers) if refused else None
    reset = RESET_PATTERN.search(headers) if refused else None
    retry_after = float(retry.group(1)) if retry else None
    reset_at = float(reset.group(1)) if reset else None
    kinds: set[LimitKind] = set()
    for line in ERROR_LINE_PATTERN.finditer(stderr):
        message = line["rest"] or line["graphql"] or line["api"] or ""
        if PRIMARY_PATTERN.match(message):
            kinds.add("primary")
        elif SECONDARY_PATTERN.match(message) or "429" in {line["status"], line["api_status"]}:
            kinds.add("secondary")
    if "secondary" in kinds:
        return RateLimit("secondary", retry_after=retry_after)
    if "primary" in kinds or (refused and REMAINING_ZERO_PATTERN.search(headers)):
        return RateLimit("primary", retry_after=retry_after, reset_at=reset_at)
    if refused and (retry_after is not None or refused.group(1) == "429"):
        return RateLimit("secondary", retry_after=retry_after)
    return None


def backoff_seconds(limit: RateLimit, attempt: int, *, now: float, random: Callable[[], float]) -> float:
    """How long to wait before trying a rate-limited call again.

    Args:
        limit: The limit that refused it.
        attempt: How many times in a row it has been refused before this one, from 0.
        now: The current epoch second, for a quota reset time.
        random: A uniform draw in [0, 1) for the jitter.

    Returns:
        `retry-after` when GitHub gave it; the seconds until the quota resets for an exhausted
        quota with a known reset; otherwise `SECONDARY_BACKOFF_SECONDS` or
        `PRIMARY_BACKOFF_SECONDS` doubled per earlier refusal, capped at `MAX_BACKOFF_SECONDS`.
        Each has up to `JITTER_FRACTION` more added, and is at least one second.
    """
    if limit.retry_after is not None:
        base = limit.retry_after
    elif limit.reset_at is not None:
        base = limit.reset_at - now
    else:
        first = SECONDARY_BACKOFF_SECONDS if limit.kind == "secondary" else PRIMARY_BACKOFF_SECONDS
        base = min(first * 2**attempt, MAX_BACKOFF_SECONDS)
    base = max(base, 1.0)
    return base * (1 + JITTER_FRACTION * random())


@dataclass(frozen=True)
class WatchResult:
    """How a finished watch ended, kept so every process watching the same target can repeat it."""

    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class WatchStatus:
    """One watch's status file: who leads it and, once it is done, its result."""

    session: str
    pid: int
    started_at: float
    result: WatchResult | None = None
    finished_at: float | None = None

    def to_json(self) -> str:
        """The status as the JSON the file holds.

        Returns:
            The JSON text.
        """
        payload: dict[str, object] = {"session": self.session, "pid": self.pid, "started_at": self.started_at}
        if self.result is not None:
            payload["result"] = {
                "exit_code": self.result.exit_code,
                "stdout": self.result.stdout,
                "stderr": self.result.stderr,
            }
            payload["finished_at"] = self.finished_at
        return json.dumps(payload)

    @classmethod
    def from_json(cls, text: str) -> WatchStatus | None:
        """Read a status file's JSON, refusing anything that is not the expected shape.

        Args:
            text: The file's contents.

        Returns:
            The status, or None when the text is not a well-formed status.
        """
        try:
            payload: object = json.loads(text)
        except ValueError:
            return None
        if not isinstance(payload, dict):
            return None
        session, pid, started = payload.get("session"), payload.get("pid"), payload.get("started_at")
        if not isinstance(session, str) or not isinstance(pid, int) or not isinstance(started, int | float):
            return None
        raw, finished = payload.get("result"), payload.get("finished_at")
        if raw is None:
            return cls(session=session, pid=pid, started_at=float(started))
        if not isinstance(raw, dict) or not isinstance(finished, int | float):
            return None
        code, out, err = raw.get("exit_code"), raw.get("stdout"), raw.get("stderr")
        if not isinstance(code, int) or not isinstance(out, str) or not isinstance(err, str):
            return None
        return cls(
            session=session,
            pid=pid,
            started_at=float(started),
            result=WatchResult(exit_code=code, stdout=out, stderr=err),
            finished_at=float(finished),
        )


class WatchBoard:
    """The lock and status file that let one process watch a target for every other."""

    def __init__(self, directory: Path, key: str, *, clock: Callable[[], float]) -> None:
        """Name the files for one watch target without touching the filesystem.

        Args:
            directory: The shared state directory.
            key: What identifies the target: repository, command and selector.
            clock: The epoch-seconds clock the status times are read from.
        """
        digest = hashlib.sha256(key.encode()).hexdigest()[:32]
        self._directory = directory / "watches"
        self._lock = self._directory / f"{digest}.lock"
        self._status = self._directory / f"{digest}.json"
        self._clock = clock
        self._descriptor: int | None = None
        self._session = uuid.uuid4().hex

    def lead(self) -> bool:
        """Become the target's one watcher when no other process is, and say so in the status file.

        Returns:
            True when this process now leads; False when another process does, or the state
            directory cannot be used, in which case `usable` says which.
        """
        try:
            self._directory.mkdir(parents=True, exist_ok=True, mode=DIRECTORY_MODE)
            descriptor = _exclusive(self._lock)
        except OSError:
            return False
        if descriptor is None:
            return False
        self._descriptor = descriptor
        self._write(WatchStatus(session=self._session, pid=os.getpid(), started_at=self._clock()))
        return True

    def usable(self) -> bool:
        """Whether watchers can share this target at all.

        Returns:
            True when the platform has `fcntl` and the state directory can be created.
        """
        if not _has_fcntl():
            return False
        try:
            self._directory.mkdir(parents=True, exist_ok=True, mode=DIRECTORY_MODE)
        except OSError:
            return False
        return True

    def status(self) -> WatchStatus | None:
        """The target's current status file.

        Returns:
            The status, or None when there is none or it cannot be read.
        """
        try:
            return WatchStatus.from_json(self._status.read_text(encoding="utf-8"))
        except OSError:
            return None

    def finish(self, result: WatchResult) -> None:
        """Record the watch's result for its followers, then give up the lead.

        Args:
            result: How the watch ended.
        """
        if self._descriptor is None:
            return
        now = self._clock()
        current = self.status()
        started = current.started_at if current is not None and current.session == self._session else now
        self._write(
            WatchStatus(session=self._session, pid=os.getpid(), started_at=started, result=result, finished_at=now)
        )
        self.release()

    def release(self) -> None:
        """Give up the lead without recording a result, so a follower takes over the watch."""
        if self._descriptor is not None:
            os.close(self._descriptor)
            self._descriptor = None

    def _write(self, status: WatchStatus) -> None:
        """Replace the status file in one step, so a reader never sees half of it.

        Args:
            status: The status to write.
        """
        partial = self._status.with_suffix(f".{self._session}.tmp")
        try:
            descriptor = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, FILE_MODE)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(status.to_json())
            partial.replace(self._status)
        except OSError:
            return
