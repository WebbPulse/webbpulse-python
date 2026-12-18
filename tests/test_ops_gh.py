"""Tests for the fail-closed `webbpulse-gh` wrapper in `webbpulse.ops.gh`.

Secrets Manager is moto, GitHub is an `httpx.MockTransport`, and `exec` and `PATH` lookup are
recorded fakes, and a watch's child process is a scripted fake on the fake clock; nothing
reaches a real account and no `gh` ever starts.
"""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import types
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar, Literal

import boto3
import httpx
import keyring.core as keyring_core
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from keyring.backend import KeyringBackend
from moto import mock_aws
from pytest import MonkeyPatch

import webbpulse.ops.gh_token as gh_token
from webbpulse._version import __version__
from webbpulse.integrations.github import InstallationToken
from webbpulse.ops.gh import (
    CHECKS_GRACE_SECONDS,
    CHECKS_POLL_SECONDS,
    EXIT_INTERRUPTED,
    EXIT_NO_CHECKS,
    EXIT_TOKEN_EXPIRED,
    PINNED_PROGRAMS,
    PROFILE_VARIABLE,
    REFRESH_MARGIN_SECONDS,
    REFRESH_RETRY_SECONDS,
    checks_listing,
    main,
    refusal,
    supervise,
    watches,
)
from webbpulse.ops.gh_token import (
    CACHE_MARGIN_SECONDS,
    DEFAULT_PROFILE,
    DEFAULT_REGION,
    DEFAULT_SECRET_ID,
    EXIT_FAILURE,
    EXIT_OK,
    KEYRING_SERVICE,
    MIN_VERSION_VARIABLE,
    TokenMintError,
)

NOW = 1_800_000_000.0
APP_ID = "424242"
INSTALLATION = 77
GH_PATH = "/opt/bin/gh"
TOKEN_PREFIX = "ghs_ab.cd-EF"


def _private_pem() -> str:
    """A fresh RSA private key PEM.

    Returns:
        The private PEM.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


PRIVATE_PEM = _private_pem()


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
class FakeKeyring:
    """An in-memory keyring."""

    entries: dict[tuple[str, str], str] = field(default_factory=dict)

    def get_password(self, service_name: str, username: str) -> str | None:
        """The stored entry, or None.

        Args:
            service_name: The keyring service.
            username: The entry name.

        Returns:
            The stored text, or None.
        """
        return self.entries.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """Store an entry.

        Args:
            service_name: The keyring service.
            username: The entry name.
            password: The text to store.
        """
        self.entries[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        """Remove an entry.

        Args:
            service_name: The keyring service.
            username: The entry name.
        """
        self.entries.pop((service_name, username), None)


class BrokenKeyring(FakeKeyring):
    """A keyring whose every call fails."""

    def get_password(self, service_name: str, username: str) -> str | None:
        """Fail.

        Args:
            service_name: The keyring service.
            username: The entry name.

        Raises:
            RuntimeError: Always.
        """
        msg = "locked"
        raise RuntimeError(msg)

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """Fail.

        Args:
            service_name: The keyring service.
            username: The entry name.
            password: The text to store.

        Raises:
            RuntimeError: Always.
        """
        msg = "locked"
        raise RuntimeError(msg)


@dataclass
class GitHub:
    """A scripted GitHub that knows one org installation and mints numbered tokens.

    It refuses every exchange after `mint_limit` tokens, and each exchange attempt whose 1-based
    number is in `refused`.
    """

    clock: Clock
    installed: bool = True
    token_value: str | None = None
    lifetime: float = 3600
    minted: int = 0
    mint_limit: int | None = None
    refused: frozenset[int] = frozenset()
    attempts: int = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer the installation lookup and the token exchange.

        Args:
            request: The request GitHub received.

        Returns:
            The scripted response.
        """
        if request.method == "GET" and request.url.path == "/orgs/WebbPulse/installation" and self.installed:
            return httpx.Response(200, json={"id": INSTALLATION})
        if request.method == "POST" and request.url.path == f"/app/installations/{INSTALLATION}/access_tokens":
            self.attempts += 1
            if self.attempts in self.refused or (self.mint_limit is not None and self.minted >= self.mint_limit):
                return httpx.Response(401, json={"message": "Bad credentials"})
            self.minted += 1
            expires = datetime.fromtimestamp(self.clock.now + self.lifetime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            token = self.token_value if self.token_value is not None else f"{TOKEN_PREFIX}{self.minted}"
            return httpx.Response(201, json={"token": token, "expires_at": expires})
        return httpx.Response(404, json={"message": "Not Found"})


@dataclass
class Exec:
    """A recorded stand-in for `os.execvpe` that returns instead of replacing the process."""

    calls: list[tuple[str, list[str], dict[str, str]]] = field(default_factory=list)

    def __call__(self, file: str, args: Sequence[str], env: Mapping[str, str], /) -> object:
        """Record one exec.

        Args:
            file: The program to run.
            args: Its argv.
            env: Its environment.

        Returns:
            None.
        """
        self.calls.append((file, list(args), dict(env)))
        return None


@dataclass
class Which:
    """A `PATH` lookup that knows `gh` only when told to."""

    found: str | None = GH_PATH
    asked: list[str] = field(default_factory=list)

    def __call__(self, cmd: str, /) -> str | None:
        """Resolve `cmd`.

        Args:
            cmd: The program name.

        Returns:
            The configured path, or None.
        """
        self.asked.append(cmd)
        return self.found


Step = int | Literal["running", "interrupt", "slept"]
"""One scripted `wait`: an exit code, still running when the timeout ends, a Ctrl-C, or a 401 exit after sleeping."""

SLEPT_SECONDS: float = 2 * 3600
"""How long a "slept" step moves the clock on: a laptop lid closed through the refresh point."""

GH_FAILURE: int = 1
"""What `gh` exits with after an HTTP 401, the same code as for failed checks."""

TERMINATED: int = -15


@dataclass
class FakeChild:
    """A scripted child process whose timeouts advance the fake clock."""

    clock: Clock
    script: list[Step]
    timeouts: list[float | None] = field(default_factory=list)
    terminated: bool = False

    def wait(self, timeout: float | None = None) -> int:
        """Play the next scripted step, or answer the signal once terminated.

        Args:
            timeout: The most seconds to wait.

        Returns:
            The scripted exit code, or `TERMINATED` after `terminate`.

        Raises:
            subprocess.TimeoutExpired: The step is "running".
            KeyboardInterrupt: The step is "interrupt".
        """
        if self.terminated:
            return TERMINATED
        self.timeouts.append(timeout)
        step = self.script.pop(0)
        if step == "running":
            assert timeout is not None
            self.clock.now += timeout
            raise subprocess.TimeoutExpired(GH_PATH, timeout)
        if step == "interrupt":
            raise KeyboardInterrupt
        if step == "slept":
            self.clock.now += SLEPT_SECONDS
            return GH_FAILURE
        return step

    def terminate(self) -> None:
        """Record the stop request."""
        self.terminated = True


@dataclass
class Spawn:
    """A recorded child starter handing out one scripted child per call."""

    clock: Clock
    scripts: list[list[Step]] = field(default_factory=lambda: [[0]])
    calls: list[tuple[list[str], dict[str, str]]] = field(default_factory=list)
    children: list[FakeChild] = field(default_factory=list)

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> FakeChild:
        """Start the next scripted child.

        Args:
            args: Its argv.
            env: Its environment.

        Returns:
            The scripted child.
        """
        self.calls.append((list(args), dict(env)))
        child = FakeChild(clock=self.clock, script=self.scripts.pop(0))
        self.children.append(child)
        return child


LISTED = '[{"name":"lint"},{"name":"test"}]'
NONE_LISTED = "[]"
NO_CHECKS_STDERR = "no checks reported on the 'tw/x' branch\n"


@dataclass
class Probe:
    """A recorded checks listing answering scripted outputs, then checks from there on."""

    outputs: list[tuple[int, str, str]] = field(default_factory=list)
    calls: list[tuple[list[str], dict[str, str]]] = field(default_factory=list)

    def __call__(self, args: list[str], env: Mapping[str, str], /) -> subprocess.CompletedProcess[str]:
        """Answer the next scripted listing.

        Args:
            args: Its argv.
            env: Its environment.

        Returns:
            The next scripted return code, stdout and stderr, or two listed checks once the
            script runs out.
        """
        self.calls.append((list(args), dict(env)))
        code, out, err = self.outputs.pop(0) if self.outputs else (0, LISTED, "")
        return subprocess.CompletedProcess(args, code, out, err)


@dataclass
class Sleep:
    """A recorded sleep that advances the fake clock instead of waiting."""

    clock: Clock
    calls: list[float] = field(default_factory=list)
    interrupt: bool = False

    def __call__(self, seconds: float) -> None:
        """Advance the clock by `seconds`.

        Args:
            seconds: How long the caller asked to wait.

        Raises:
            KeyboardInterrupt: `interrupt` is set.
        """
        self.calls.append(seconds)
        if self.interrupt:
            raise KeyboardInterrupt
        self.clock.now += seconds


@dataclass(frozen=True)
class Result:
    """One wrapper run's exit code and stderr."""

    code: int
    stderr: str


@pytest.fixture(autouse=True)
def _aws(monkeypatch: MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """Give moto an AWS config that defines the default SSO profile with fake keys.

    Args:
        monkeypatch: The pytest monkeypatch fixture.
        tmp_path: A per-test directory for the AWS config file.

    Yields:
        Nothing, inside the moto mock.
    """
    for name in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    config = tmp_path / "aws-config"
    config.write_text(
        f"[profile {DEFAULT_PROFILE}]\naws_access_key_id = testing\naws_secret_access_key = testing\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "absent-credentials"))
    with mock_aws():
        yield


@pytest.fixture
def clock() -> Clock:
    """A fake clock at a fixed instant.

    Returns:
        The clock.
    """
    return Clock()


@pytest.fixture
def github(clock: Clock) -> GitHub:
    """A scripted GitHub on the fake clock.

    Args:
        clock: The fake clock.

    Returns:
        The scripted GitHub.
    """
    return GitHub(clock=clock)


@pytest.fixture
def keyring() -> FakeKeyring:
    """An empty in-memory keyring.

    Returns:
        The keyring.
    """
    return FakeKeyring()


@pytest.fixture
def execute() -> Exec:
    """A recorded exec.

    Returns:
        The exec fake.
    """
    return Exec()


@pytest.fixture
def spawn(clock: Clock) -> Spawn:
    """A recorded child starter on the fake clock, whose one child exits 0.

    Args:
        clock: The fake clock.

    Returns:
        The spawn fake.
    """
    return Spawn(clock=clock)


@pytest.fixture
def which() -> Which:
    """A `PATH` lookup that finds `gh`.

    Returns:
        The lookup fake.
    """
    return Which()


@dataclass
class Wrapper:
    """Runs the wrapper against the scripted GitHub, fake keyring, clock, exec and lookup."""

    github: GitHub
    keyring: FakeKeyring
    clock: Clock
    execute: Exec
    which: Which
    spawn: Spawn
    probe: Probe = field(default_factory=Probe)
    sleep: Sleep | None = None

    def __call__(
        self,
        *argv: str,
        environ: Mapping[str, str] | None = None,
        keyring_backend: FakeKeyring | None = None,
        default_keyring: bool = False,
    ) -> Result:
        """Run `webbpulse-gh` once.

        Args:
            *argv: The arguments for `gh`.
            environ: The parent environment, empty when omitted.
            keyring_backend: A keyring to use in place of the fixture's.
            default_keyring: Pass no keyring, so the wrapper picks its own as in production.

        Returns:
            The exit code and stderr.
        """
        err = io.StringIO()
        code = main(
            list(argv),
            environ=dict(environ or {}),
            stderr=err,
            http=httpx.Client(transport=httpx.MockTransport(self.github.handler)),
            keyring_backend=None if default_keyring else keyring_backend or self.keyring,
            clock=self.clock,
            execute=self.execute,
            which=self.which,
            spawn=self.spawn,
            probe=self.probe,
            sleep=self.sleep or Sleep(clock=self.clock),
        )
        return Result(code=code, stderr=err.getvalue())


@pytest.fixture
def run(github: GitHub, keyring: FakeKeyring, clock: Clock, execute: Exec, which: Which, spawn: Spawn) -> Wrapper:
    """The wrapper runner.

    Args:
        github: The scripted GitHub.
        keyring: The fake keyring.
        clock: The fake clock.
        execute: The exec fake.
        which: The lookup fake.
        spawn: The child starter fake.

    Returns:
        The runner.
    """
    return Wrapper(github=github, keyring=keyring, clock=clock, execute=execute, which=which, spawn=spawn)


def _store_secret(value: str | None = None) -> None:
    """Create the App secret, in the standard shape unless `value` is given.

    Args:
        value: The secret string, or None for the standard App secret.
    """
    secret = value or json.dumps({"GITHUB_APP_ID": APP_ID, "GITHUB_PRIVATE_KEY": PRIVATE_PEM})
    boto3.client("secretsmanager", region_name=DEFAULT_REGION).create_secret(
        Name=DEFAULT_SECRET_ID, SecretString=secret
    )


def _cache(keyring: FakeKeyring, token: str, expires_at: float) -> None:
    """Put a token straight into the keyring entry `webbpulse-gh-token` keeps.

    Args:
        keyring: The fake keyring.
        token: The token value.
        expires_at: Its expiry, in epoch seconds.
    """
    keyring.set_password(KEYRING_SERVICE, "WebbPulse", json.dumps({"token": token, "expires_at": expires_at}))


def test_execs_gh_with_the_args_and_the_token_in_the_environment(run: Wrapper, execute: Exec) -> None:
    """Success replaces the process with the resolved `gh`, every argument passed through."""
    _store_secret()

    result = run("pr", "checks", "123", environ={"PATH": "/opt/bin", "HOME": "/home/agent"})

    assert result == Result(code=EXIT_OK, stderr="")
    [(file, argv, env)] = execute.calls
    assert file == GH_PATH
    assert argv == [GH_PATH, "pr", "checks", "123"]
    assert env == {"PATH": "/opt/bin", "HOME": "/home/agent", **PINNED_PROGRAMS, "GH_TOKEN": f"{TOKEN_PREFIX}1"}


def test_flags_that_look_like_its_own_pass_through(run: Wrapper, execute: Exec) -> None:
    """`--help`, `--profile` and friends belong to `gh`, not the wrapper."""
    _store_secret()

    run("pr", "--help", "--profile", "x", "--no-cache")

    [(_, argv, _)] = execute.calls
    assert argv == [GH_PATH, "pr", "--help", "--profile", "x", "--no-cache"]


def test_every_ambient_gh_credential_is_dropped_and_only_the_app_token_set(run: Wrapper, execute: Exec) -> None:
    """Every token variable `gh` reads is replaced by the App's `GH_TOKEN`; `PATH` and the rest pass through."""
    _store_secret()
    parent = {
        "GH_TOKEN": "ghp_st.ale-3",
        "GITHUB_TOKEN": "ghp_us.er-1",
        "GH_ENTERPRISE_TOKEN": "ghp_ent.er-2",
        "GITHUB_ENTERPRISE_TOKEN": "ghp_gh.es-4",
        "HOME": "/home/agent",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "GH_HOST": "github.com",
        "GH_REPO": "WebbPulse/webbpulse-python",
        "SSH_AUTH_SOCK": "/tmp/agent.sock",
        "LANG": "en_US.UTF-8",
    }
    snapshot = dict(parent)
    passthrough = {name: value for name, value in parent.items() if "TOKEN" not in name}

    run("api", "user", environ=parent)

    [(_, _, env)] = execute.calls
    assert env == {**passthrough, **PINNED_PROGRAMS, "GH_TOKEN": f"{TOKEN_PREFIX}1"}
    assert env["PATH"] == "/usr/local/bin:/usr/bin:/bin"
    assert parent == snapshot


def test_the_token_never_appears_in_output_or_argv(
    run: Wrapper, execute: Exec, capsys: pytest.CaptureFixture[str]
) -> None:
    """The token travels only in the child environment."""
    _store_secret()

    result = run("auth", "status")

    [(file, argv, _)] = execute.calls
    captured = capsys.readouterr()
    for text in (result.stderr, captured.out, captured.err, file, *argv):
        assert TOKEN_PREFIX not in text


def test_a_cached_token_is_reused_without_aws_or_github(
    run: Wrapper, github: GitHub, keyring: FakeKeyring, execute: Exec
) -> None:
    """A keyring token with time left is used even with no secret to mint from."""
    _cache(keyring, "ghs_cached.k-Y9", NOW + CACHE_MARGIN_SECONDS + 60)

    result = run("repo", "view")

    assert result.code == EXIT_OK
    assert github.minted == 0
    [(_, _, env)] = execute.calls
    assert env["GH_TOKEN"] == "ghs_cached.k-Y9"


def test_a_minted_token_is_cached_for_the_next_call(run: Wrapper, github: GitHub, execute: Exec) -> None:
    """Two runs inside the hour mint once."""
    _store_secret()

    run("api", "user")
    run("pr", "list")

    assert github.minted == 1
    assert [env["GH_TOKEN"] for _, _, env in execute.calls] == [f"{TOKEN_PREFIX}1", f"{TOKEN_PREFIX}1"]


def test_gh_missing_from_path_fails_before_minting(run: Wrapper, which: Which, github: GitHub, execute: Exec) -> None:
    """No `gh` means no token and no exec."""
    _store_secret()
    which.found = None

    result = run("pr", "list")

    assert result.code == EXIT_FAILURE
    assert "gh is not on PATH" in result.stderr
    assert github.minted == 0
    assert execute.calls == []


def test_a_missing_secret_fails_closed(run: Wrapper, execute: Exec) -> None:
    """A secret that does not exist is named, and `gh` never starts."""
    result = run("pr", "list")

    assert result.code == EXIT_FAILURE
    assert f"{DEFAULT_SECRET_ID} is missing" in result.stderr
    assert execute.calls == []


def test_an_aws_credential_failure_fails_closed(run: Wrapper, execute: Exec) -> None:
    """A profile boto3 cannot use is reported with its login hint, and `gh` never starts."""
    result = run("pr", "list", environ={PROFILE_VARIABLE: "Absent/AgentToolkit"})

    assert result.code == EXIT_FAILURE
    assert "aws sso login --profile Absent/AgentToolkit" in result.stderr
    assert execute.calls == []


def test_a_github_refusal_fails_closed(run: Wrapper, github: GitHub, execute: Exec) -> None:
    """An App not installed on the org stops the run, with the key kept out of stderr."""
    _store_secret()
    github.installed = False

    result = run("pr", "list")

    assert result.code == EXIT_FAILURE
    assert "not running gh" in result.stderr
    assert "PRIVATE KEY" not in result.stderr
    assert execute.calls == []


def test_an_empty_minted_token_fails_closed(run: Wrapper, github: GitHub, execute: Exec) -> None:
    """GitHub answering an empty token is a failure, never an empty `GH_TOKEN`."""
    _store_secret()
    github.token_value = ""

    result = run("pr", "list")

    assert result.code == EXIT_FAILURE
    assert "no token" in result.stderr
    assert execute.calls == []


def test_an_empty_cached_token_fails_closed(run: Wrapper, keyring: FakeKeyring, execute: Exec) -> None:
    """An empty token in the keyring is refused rather than handed to `gh`."""
    _cache(keyring, "", NOW + 3600)

    result = run("pr", "list")

    assert result.code == EXIT_FAILURE
    assert "empty GitHub token" in result.stderr
    assert execute.calls == []


def test_an_expired_token_fails_closed(run: Wrapper, github: GitHub, execute: Exec) -> None:
    """A token whose expiry is already past by the clock is refused."""
    _store_secret()
    github.lifetime = -60

    result = run("pr", "list")

    assert result.code == EXIT_FAILURE
    assert "already expired" in result.stderr
    assert execute.calls == []


def test_a_token_that_is_not_shell_safe_fails_closed(run: Wrapper, github: GitHub, execute: Exec) -> None:
    """A token outside the safe pattern is refused without being echoed."""
    _store_secret()
    github.token_value = "ghs_x; rm -rf /"

    result = run("pr", "list")

    assert result.code == EXIT_FAILURE
    assert "unexpected characters" in result.stderr
    assert "rm -rf" not in result.stderr
    assert execute.calls == []


def test_a_broken_keyring_with_no_secret_fails_closed(run: Wrapper, execute: Exec) -> None:
    """A keyring that cannot answer falls through to a mint, and a failed mint stops the run."""
    result = run("pr", "list", keyring_backend=BrokenKeyring())

    assert result.code == EXIT_FAILURE
    assert f"{DEFAULT_SECRET_ID} is missing" in result.stderr
    assert execute.calls == []


def test_a_broken_keyring_still_mints_and_execs(run: Wrapper, execute: Exec) -> None:
    """A keyring failure alone only costs the cache."""
    _store_secret()

    result = run("pr", "list", keyring_backend=BrokenKeyring())

    assert result.code == EXIT_OK
    [(_, _, env)] = execute.calls
    assert env["GH_TOKEN"] == f"{TOKEN_PREFIX}1"


def test_an_exec_failure_is_reported(run: Wrapper) -> None:
    """An OS error starting `gh` is a failure, not a crash."""
    _store_secret()

    def refuse(file: str, args: Sequence[str], env: Mapping[str, str], /) -> object:
        """Fail to start the program.

        Args:
            file: The program to run.
            args: Its argv.
            env: Its environment.

        Raises:
            PermissionError: Always.
        """
        raise PermissionError(13, "Permission denied")

    result = main(
        ["pr", "list"],
        environ={},
        stderr=(err := io.StringIO()),
        http=httpx.Client(transport=httpx.MockTransport(run.github.handler)),
        keyring_backend=run.keyring,
        clock=run.clock,
        execute=refuse,
        which=run.which,
    )

    assert result == EXIT_FAILURE
    assert "could not start gh: Permission denied" in err.getvalue()


class RecordingBackend(KeyringBackend):
    """A viable `keyring` backend that records every write, standing in for a real one."""

    priority = 1
    entries: dict[tuple[str, str], str]

    def __init__(self) -> None:
        """Start with no entries."""
        self.entries = {}
        type(self).instances.append(self)

    instances: ClassVar[list[RecordingBackend]] = []

    def get_password(self, service: str, username: str) -> str | None:
        """Return the recorded entry.

        Args:
            service: The keyring service.
            username: The keyring username.

        Returns:
            The entry, or None.
        """
        return self.entries.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        """Record the entry.

        Args:
            service: The keyring service.
            username: The keyring username.
            password: The value.
        """
        self.entries[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        """Drop the entry.

        Args:
            service: The keyring service.
            username: The keyring username.
        """
        self.entries.pop((service, username), None)


class SecureBackend(RecordingBackend):
    """The stand-in for the operating system keychain the cache is pinned to."""

    instances: ClassVar[list[RecordingBackend]] = []


class ForeignBackend(RecordingBackend):
    """A non-keychain backend a `keyringrc.cfg` could name, such as a CodeArtifact credential helper."""

    instances: ClassVar[list[RecordingBackend]] = []


@pytest.fixture
def pinned_keychain(monkeypatch: MonkeyPatch) -> type[SecureBackend]:
    """Pin the wrapper's keychain to `SecureBackend` and register `ForeignBackend` as importable.

    Args:
        monkeypatch: The pytest monkeypatch fixture.

    Returns:
        The pinned backend class, whose `instances` record what the wrapper opened.
    """
    for name, backend in (("secure_keychain_for_tests", SecureBackend), ("foreign_keyring_for_tests", ForeignBackend)):
        module = types.ModuleType(name)
        setattr(module, backend.__name__, backend)
        monkeypatch.setitem(sys.modules, name, module)
        monkeypatch.setattr(backend, "instances", [])
    monkeypatch.setattr(gh_token, "SECURE_KEYRINGS", {sys.platform: ("secure_keychain_for_tests", "SecureBackend")})
    monkeypatch.setattr(keyring_core, "_keyring_backend", None)
    return SecureBackend


def test_an_unimportable_configured_keyring_still_mints_and_caches_in_the_keychain(
    run: Wrapper, execute: Exec, pinned_keychain: type[SecureBackend], monkeypatch: MonkeyPatch
) -> None:
    """A keyring config naming a module that is not installed neither crashes nor bypasses the keychain."""
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyrings.codeartifact.CodeArtifactBackend")
    _store_secret()

    result = run("pr", "list", default_keyring=True)

    assert result == Result(code=EXIT_OK, stderr="")
    [(_, _, env)] = execute.calls
    assert env["GH_TOKEN"] == f"{TOKEN_PREFIX}1"
    [keychain] = pinned_keychain.instances
    assert json.loads(keychain.entries[(KEYRING_SERVICE, "WebbPulse")])["token"] == f"{TOKEN_PREFIX}1"


def test_an_importable_foreign_configured_keyring_is_never_written(
    run: Wrapper, execute: Exec, pinned_keychain: type[SecureBackend], monkeypatch: MonkeyPatch
) -> None:
    """A keyring config naming another importable backend never receives the token."""
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "foreign_keyring_for_tests.ForeignBackend")
    _store_secret()

    result = run("pr", "list", default_keyring=True)

    assert result.code == EXIT_OK
    assert isinstance(keyring_core.get_keyring(), ForeignBackend)
    assert all(backend.entries == {} for backend in ForeignBackend.instances)
    [keychain] = pinned_keychain.instances
    assert (KEYRING_SERVICE, "WebbPulse") in keychain.entries
    assert len(execute.calls) == 1


def test_an_unavailable_keychain_skips_the_cache_and_still_execs(
    run: Wrapper, execute: Exec, github: GitHub, pinned_keychain: type[SecureBackend], monkeypatch: MonkeyPatch
) -> None:
    """With no keychain backend importable, every call mints and nothing is cached anywhere."""
    monkeypatch.setattr(gh_token, "SECURE_KEYRINGS", {sys.platform: ("absent_keychain_for_tests", "Keyring")})
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "foreign_keyring_for_tests.ForeignBackend")
    _store_secret()

    first = run("pr", "list", default_keyring=True)
    second = run("pr", "list", default_keyring=True)

    assert (first.code, second.code) == (EXIT_OK, EXIT_OK)
    assert github.minted == 2
    assert pinned_keychain.instances == []
    assert all(backend.entries == {} for backend in ForeignBackend.instances)


def test_an_unimportable_configured_keyring_still_fails_closed_on_a_mint_failure(
    run: Wrapper, execute: Exec, pinned_keychain: type[SecureBackend], monkeypatch: MonkeyPatch
) -> None:
    """A broken keyring config does not turn a failed mint into a `gh` run."""
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyrings.codeartifact.CodeArtifactBackend")

    result = run("pr", "list", default_keyring=True)

    assert result.code == EXIT_FAILURE
    assert f"{DEFAULT_SECRET_ID} is missing" in result.stderr
    assert execute.calls == []
    [keychain] = pinned_keychain.instances
    assert keychain.entries == {}


def test_a_platform_without_a_pinned_keychain_has_no_cache() -> None:
    """An unknown platform gets no keyring rather than the configured default."""
    assert gh_token.safe_keyring("plan9") is None


@pytest.mark.parametrize(
    "argv",
    [
        ("auth", "token"),
        ("auth", "token", "--hostname", "github.com"),
        ("auth", "--help", "token"),
        ("auth", "status", "-t"),
        ("auth", "status", "--show-token"),
        ("auth", "status", "--show-token=x"),
        ("auth", "status", "--show-token=false"),
        ("auth", "status", "-a", "-t"),
        ("auth", "status", "-at"),
        ("auth", "status", "--hostname", "github.com", "-t"),
        ("auth", "status", "-h", "github.com", "--show-token"),
    ],
)
def test_commands_that_print_the_token_are_refused_before_minting(
    run: Wrapper, github: GitHub, execute: Exec, argv: tuple[str, ...]
) -> None:
    """`auth token` and `auth status --show-token` fail closed, without a token or `gh`."""
    _store_secret()

    result = run(*argv)

    assert result.code == EXIT_FAILURE
    assert "refusing gh auth" in result.stderr
    assert "not running gh" in result.stderr
    assert execute.calls == []
    assert github.minted == 0


@pytest.mark.parametrize(
    "argv",
    [
        ("auth", "git-credential", "get"),
        ("auth", "status"),
        ("auth", "status", "-a"),
        ("auth", "status", "-h", "t"),
        ("auth", "status", "-ht"),
        ("auth", "setup-git"),
        ("issue", "create", "--title", "auth", "--body", "token"),
        ("api", "repos/o/r", "--", "auth", "token"),
        ("pr", "view", "1", "--", "-t"),
    ],
)
def test_other_commands_pass_through(run: Wrapper, execute: Exec, argv: tuple[str, ...]) -> None:
    """`auth git-credential`, plain `auth status` and unrelated commands still exec `gh`."""
    _store_secret()

    result = run(*argv)

    assert result == Result(code=EXIT_OK, stderr="")
    [(_, passed, _)] = execute.calls
    assert passed[1:] == list(argv)


def test_refusal_ignores_words_after_the_end_of_options() -> None:
    """Arguments after a command's `--` are operands, never `auth` subcommands or flags."""
    assert refusal(["auth", "status", "--", "--show-token"]) is None
    assert refusal(["auth", "token", "--"]) is not None


@pytest.mark.parametrize(
    "argv",
    [["--", "t"], ["--", "auth", "token"], ["--"], ["--help", "--", "t"], ["--repo"], ["-x", "--version"]],
)
def test_refusal_fails_closed_without_a_command_word(argv: list[str]) -> None:
    """`--` before any command word, or flags other than help and version alone, are refused."""
    assert refusal(argv) is not None


@pytest.mark.parametrize("argv", [[], ["--help"], ["-h"], ["--version"], ["--help", "--version"]])
def test_refusal_allows_bare_help_and_version(argv: list[str]) -> None:
    """With no command word, only `--help`, `-h` and `--version` reach `gh`."""
    assert refusal(argv) is None


@pytest.mark.parametrize(
    ("argv", "reason"),
    [
        (("alias", "set", "--shell", "t", "printenv GH_TOKEN"), "refusing gh alias"),
        (("alias", "list"), "refusing gh alias"),
        (("extension", "install", "owner/gh-x"), "refusing gh extension"),
        (("extension", "exec", "x"), "refusing gh extension"),
        (("ext", "list"), "refusing gh ext"),
        (("copilot",), "refusing gh copilot"),
        (("t",), "not a gh built-in command"),
        (("x", "pr", "list"), "not a gh built-in command"),
        (("--repo", "o/r", "printenv"), "not a gh built-in command"),
    ],
)
def test_aliases_extensions_and_unknown_commands_are_refused_before_minting(
    run: Wrapper, github: GitHub, execute: Exec, argv: tuple[str, ...], reason: str
) -> None:
    """A command word that could run an alias or extension with the token fails closed."""
    _store_secret()

    result = run(*argv)

    assert result.code == EXIT_FAILURE
    assert reason in result.stderr
    assert execute.calls == []
    assert github.minted == 0


@pytest.mark.parametrize("argv", [("--version",), ("--help",), ("co", "12"), ("help", "environment")])
def test_built_ins_and_bare_flags_pass_through(run: Wrapper, execute: Exec, argv: tuple[str, ...]) -> None:
    """`gh`'s own commands and a bare `--help` or `--version` still exec `gh`."""
    _store_secret()

    assert run(*argv) == Result(code=EXIT_OK, stderr="")
    assert len(execute.calls) == 1


def test_pager_editor_and_browser_settings_are_pinned(run: Wrapper, execute: Exec) -> None:
    """A caller's `GH_PAGER`, `GH_EDITOR` or `GH_BROWSER` cannot pick the program `gh` runs."""
    _store_secret()

    run("pr", "list", environ={"GH_PAGER": "env", "GH_EDITOR": "printenv", "GH_BROWSER": "env"})

    [(_, _, env)] = execute.calls
    assert {name: env[name] for name in PINNED_PROGRAMS} == {
        "GH_PAGER": "cat",
        "GH_EDITOR": "false",
        "GH_BROWSER": "echo",
    }


@pytest.mark.parametrize(
    "argv",
    [
        ["run", "watch"],
        ["run", "watch", "123", "--exit-status"],
        ["pr", "checks", "12", "--watch"],
        ["pr", "checks", "-R", "WebbPulse/x", "12", "--watch", "--interval", "120"],
        ["pr", "checks", "--watch=true"],
    ],
)
def test_watch_commands_are_recognised(argv: list[str]) -> None:
    """`run watch` and `pr checks --watch` are the read-only watches."""
    assert watches(argv)


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["pr", "checks", "12"],
        ["pr", "checks", "--watch=false"],
        ["pr", "merge", "12", "--watch"],
        ["pr", "checks", "12", "--", "--watch"],
        ["run", "rerun", "123"],
        ["api", "repos/x/y", "-f", "watch"],
        ["workflow", "run", "watch"],
    ],
)
def test_other_commands_are_not_watches(argv: list[str]) -> None:
    """Mutations and one-shot reads are never treated as safe to run again."""
    assert not watches(argv)


def test_a_watch_runs_as_a_child_with_the_token_in_its_environment(
    run: Wrapper, execute: Exec, spawn: Spawn, clock: Clock
) -> None:
    """A watch is started as a child instead of exec'd, waiting until the token's refresh point."""
    _store_secret()

    result = run("pr", "checks", "12", "--watch", environ={"HOME": "/home/agent"})

    assert result == Result(code=EXIT_OK, stderr="")
    assert execute.calls == []
    [(argv, env)] = spawn.calls
    assert argv == [GH_PATH, "pr", "checks", "12", "--watch"]
    assert env == {"HOME": "/home/agent", **PINNED_PROGRAMS, "GH_TOKEN": f"{TOKEN_PREFIX}1"}
    assert spawn.children[0].timeouts == [3600 - REFRESH_MARGIN_SECONDS]
    assert clock.now == NOW


@pytest.mark.parametrize(("returncode", "expected"), [(1, 1), (8, 8), (-9, 137)])
def test_a_watch_exit_code_is_the_exit_code(run: Wrapper, spawn: Spawn, returncode: int, expected: int) -> None:
    """Failed checks and a killed child reach the caller as a shell would report them."""
    _store_secret()
    spawn.scripts = [[returncode]]

    assert run("run", "watch", "123", "--exit-status").code == expected


def test_a_watch_restarts_on_a_fresh_token_before_the_old_one_expires(
    run: Wrapper, github: GitHub, spawn: Spawn, clock: Clock
) -> None:
    """At the refresh point a new token is minted, the child stopped and the same watch started on it."""
    _store_secret()
    spawn.scripts = [["running"], [0]]

    result = run("pr", "checks", "12", "--watch", "--interval", "120")

    assert result.code == EXIT_OK
    assert "refreshed the App token" in result.stderr
    assert github.minted == 2
    first, second = spawn.children
    assert first.terminated
    assert not second.terminated
    [(first_argv, first_env), (second_argv, second_env)] = spawn.calls
    assert first_argv == second_argv == [GH_PATH, "pr", "checks", "12", "--watch", "--interval", "120"]
    assert first_env["GH_TOKEN"] == f"{TOKEN_PREFIX}1"
    assert second_env["GH_TOKEN"] == f"{TOKEN_PREFIX}2"
    assert second.timeouts == [3600 - REFRESH_MARGIN_SECONDS]
    assert clock.now == NOW + 3600 - REFRESH_MARGIN_SECONDS


def test_a_watch_outlives_several_token_lifetimes(run: Wrapper, github: GitHub, spawn: Spawn, clock: Clock) -> None:
    """A watch longer than three hours keeps getting fresh tokens and finishes cleanly."""
    _store_secret()
    spawn.scripts = [["running"], ["running"], ["running"], [0]]

    result = run("run", "watch", "123")

    assert result.code == EXIT_OK
    assert github.minted == 4
    assert [env["GH_TOKEN"] for _, env in spawn.calls] == [f"{TOKEN_PREFIX}{n}" for n in range(1, 5)]
    assert clock.now == NOW + 3 * (3600 - REFRESH_MARGIN_SECONDS)


def test_a_watch_started_on_a_cached_token_refreshes_at_its_remaining_life(
    run: Wrapper, github: GitHub, keyring: FakeKeyring, spawn: Spawn
) -> None:
    """A cached token close to its expiry is refreshed when its own margin comes, not an hour later."""
    _store_secret()
    _cache(keyring, f"{TOKEN_PREFIX}cached", NOW + CACHE_MARGIN_SECONDS + 1)
    spawn.scripts = [["running"], [0]]

    run("pr", "checks", "12", "--watch")

    assert spawn.children[0].timeouts == [CACHE_MARGIN_SECONDS + 1 - REFRESH_MARGIN_SECONDS]
    assert github.minted == 1
    assert spawn.calls[1][1]["GH_TOKEN"] == f"{TOKEN_PREFIX}1"


def test_a_failed_refresh_leaves_the_watch_on_its_token_and_retries(run: Wrapper, github: GitHub, spawn: Spawn) -> None:
    """When no new token can be had the child is left alone, with no fallback credential, and the refresh is retried."""
    _store_secret()
    spawn.scripts = [["running", "running", 0]]
    github.mint_limit = 1

    result = run("pr", "checks", "12", "--watch")

    assert result.code == EXIT_OK
    assert result.stderr.count("could not refresh the App token") == 1
    assert "keeps its current one" in result.stderr
    assert "PRIVATE KEY" not in result.stderr
    [child] = spawn.children
    assert not child.terminated
    assert child.timeouts == [3600 - REFRESH_MARGIN_SECONDS, REFRESH_RETRY_SECONDS, REFRESH_RETRY_SECONDS]
    assert github.attempts == 3


def test_a_retried_refresh_that_succeeds_restarts_the_watch(run: Wrapper, github: GitHub, spawn: Spawn) -> None:
    """One failed refresh does not doom the watch: the next attempt's token takes over before expiry."""
    _store_secret()
    spawn.scripts = [["running", "running"], [0]]
    github.refused = frozenset({2})

    result = run("pr", "checks", "12", "--watch", "--interval", "120")

    assert result.code == EXIT_OK
    assert "could not refresh the App token" in result.stderr
    assert "refreshed the App token" in result.stderr
    assert spawn.children[0].terminated
    assert [env["GH_TOKEN"] for _, env in spawn.calls] == [f"{TOKEN_PREFIX}1", f"{TOKEN_PREFIX}2"]


def test_a_watch_that_died_on_its_expired_token_restarts_on_a_fresh_one(
    run: Wrapper, github: GitHub, spawn: Spawn, clock: Clock
) -> None:
    """The machine slept past the refresh point and gh exited on a 401: the watch runs again and finishes."""
    _store_secret()
    spawn.scripts = [["slept"], [0]]

    result = run("pr", "checks", "12", "--watch", "--interval", "120")

    assert result.code == EXIT_OK
    assert "stopped after its App token expired; restarting it on a fresh token" in result.stderr
    assert github.minted == 2
    assert [env["GH_TOKEN"] for _, env in spawn.calls] == [f"{TOKEN_PREFIX}1", f"{TOKEN_PREFIX}2"]
    assert clock.now == NOW + SLEPT_SECONDS


def test_a_watch_whose_refreshes_all_failed_restarts_once_a_token_can_be_had(
    run: Wrapper, github: GitHub, spawn: Spawn
) -> None:
    """Refreshes failed until gh died on the expired token; the next mint works, so the watch runs again."""
    _store_secret()
    spawn.scripts = [["running", GH_FAILURE], [0]]
    github.refused = frozenset({2})

    result = run("run", "watch", "123")

    assert result.code == EXIT_OK
    assert [env["GH_TOKEN"] for _, env in spawn.calls] == [f"{TOKEN_PREFIX}1", f"{TOKEN_PREFIX}2"]


def test_an_expired_token_that_cannot_be_replaced_exits_with_its_own_code(
    run: Wrapper, github: GitHub, spawn: Spawn, capsys: pytest.CaptureFixture[str]
) -> None:
    """A 401 after expiry with no fresh token is reported as expiry, never as failed checks or a login problem."""
    _store_secret()
    spawn.scripts = [["slept"]]
    github.mint_limit = 1

    result = run("pr", "checks", "12", "--watch")

    assert result.code == EXIT_TOKEN_EXPIRED
    assert EXIT_TOKEN_EXPIRED not in {EXIT_OK, GH_FAILURE, 2, 4, 8}
    assert "App token expired" in result.stderr
    assert "not a check failure" in result.stderr
    assert "auth login" not in result.stderr
    captured = capsys.readouterr()
    for text in (result.stderr, captured.out, captured.err):
        assert TOKEN_PREFIX not in text
    assert len(spawn.calls) == 1


def test_a_failure_before_the_refresh_point_is_not_retried(run: Wrapper, github: GitHub, spawn: Spawn) -> None:
    """Failed checks on a fresh token are the caller's answer: no new token and no second run."""
    _store_secret()
    spawn.scripts = [[GH_FAILURE]]

    result = run("pr", "checks", "12", "--watch")

    assert result == Result(code=GH_FAILURE, stderr="")
    assert github.minted == 1
    assert len(spawn.calls) == 1


def test_a_refresh_that_expires_too_soon_is_not_used(run: Wrapper, github: GitHub, spawn: Spawn) -> None:
    """A new token already inside the refresh margin would restart the child in a loop, so it is refused."""
    _store_secret()
    spawn.scripts = [["running", 0]]

    def short_lived(request: httpx.Request) -> httpx.Response:
        """Mint the first token for an hour and every later one for a minute.

        Args:
            request: The request GitHub received.

        Returns:
            The scripted response.
        """
        if github.minted:
            github.lifetime = 60
        return GitHub.handler(github, request)

    result = main(
        ["run", "watch"],
        environ={},
        stderr=(err := io.StringIO()),
        http=httpx.Client(transport=httpx.MockTransport(short_lived)),
        keyring_backend=run.keyring,
        clock=run.clock,
        execute=run.execute,
        which=run.which,
        spawn=spawn,
    )

    assert result == EXIT_OK
    assert "the new one expires too soon" in err.getvalue()
    assert len(spawn.calls) == 1


def test_an_interrupted_watch_stops_the_child(run: Wrapper, spawn: Spawn) -> None:
    """Ctrl-C stops the child and exits as an interrupted shell command would."""
    _store_secret()
    spawn.scripts = [["interrupt"]]

    result = run("run", "watch")

    assert result.code == EXIT_INTERRUPTED
    assert spawn.children[0].terminated


def test_a_watch_that_cannot_start_is_reported(run: Wrapper, execute: Exec) -> None:
    """An OS error starting the watch child is a failure, not a crash."""
    _store_secret()

    def refuse(args: list[str], env: Mapping[str, str], /) -> FakeChild:
        """Fail to start the program.

        Args:
            args: Its argv.
            env: Its environment.

        Raises:
            PermissionError: Always.
        """
        raise PermissionError(13, "Permission denied")

    run.spawn = refuse  # type: ignore[assignment]

    result = run("run", "watch")

    assert result.code == EXIT_FAILURE
    assert "could not start gh: Permission denied" in result.stderr
    assert execute.calls == []


def test_a_token_without_an_expiry_is_never_refreshed(clock: Clock, spawn: Spawn) -> None:
    """With no known expiry there is no refresh point, so the child is waited on to the end."""

    def refresh() -> InstallationToken:
        """Never called.

        Raises:
            TokenMintError: Always.
        """
        msg = "unexpected refresh"
        raise TokenMintError(msg)

    code = supervise(
        [GH_PATH, "run", "watch"],
        {},
        InstallationToken(token=f"{TOKEN_PREFIX}x", expires_at=None),
        refresh=refresh,
        spawn=spawn,
        clock=clock,
        stderr=io.StringIO(),
    )

    assert code == EXIT_OK
    assert spawn.children[0].timeouts == [None]


def test_the_token_never_appears_in_output_or_argv_across_a_refresh(
    run: Wrapper, github: GitHub, spawn: Spawn, capsys: pytest.CaptureFixture[str]
) -> None:
    """Neither the first token, its replacement nor a failed refresh puts a token in output or argv."""
    _store_secret()
    spawn.scripts = [["running"], ["running", 0]]
    github.mint_limit = 2

    result = run("pr", "checks", "12", "--watch")

    captured = capsys.readouterr()
    texts = [result.stderr, captured.out, captured.err]
    texts += [word for argv, _ in spawn.calls for word in argv]
    assert "refreshed the App token" in result.stderr
    assert "could not refresh the App token" in result.stderr
    for text in texts:
        assert TOKEN_PREFIX not in text


def test_a_watch_runs_a_real_child_by_default(run: Wrapper) -> None:
    """Without a spawn fake the watch starts a real program and answers its exit code."""
    _store_secret()
    true = shutil.which("true")
    assert true is not None

    result = main(
        ["run", "watch"],
        environ={},
        stderr=(err := io.StringIO()),
        http=httpx.Client(transport=httpx.MockTransport(run.github.handler)),
        keyring_backend=run.keyring,
        clock=run.clock,
        execute=run.execute,
        which=lambda _cmd: true,
    )

    assert result == EXIT_OK
    assert err.getvalue() == ""


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["pr", "checks", "12", "--watch"], ["pr", "checks", "12", "--json", "name"]),
        (
            ["pr", "checks", "-R", "WebbPulse/x", "12", "--watch", "--interval", "120", "--fail-fast"],
            ["pr", "checks", "-R", "WebbPulse/x", "12", "--json", "name"],
        ),
        (
            ["pr", "checks", "--watch=true", "--interval=30", "--required"],
            ["pr", "checks", "--required", "--json", "name"],
        ),
        (["pr", "checks", "12", "--watch", "-i", "30"], ["pr", "checks", "12", "--json", "name"]),
        (["pr", "checks", "12", "--watch", "-i30"], ["pr", "checks", "12", "--json", "name"]),
        (["pr", "checks", "--watch", "--", "12"], ["pr", "checks", "--json", "name", "--", "12"]),
    ],
)
def test_a_checks_listing_drops_the_watch_flags_and_asks_for_json(argv: list[str], expected: list[str]) -> None:
    """The listing names the same pull request and filters, once, as JSON."""
    assert checks_listing(argv) == expected


def test_a_checks_watch_with_checks_starts_at_once(run: Wrapper, spawn: Spawn) -> None:
    """A pull request that already reports checks is listed once and watched without waiting."""
    _store_secret()
    run.sleep = Sleep(clock=run.clock)

    result = run("pr", "checks", "12", "--watch", "--interval", "120")

    assert result == Result(code=EXIT_OK, stderr="")
    [(argv, env)] = run.probe.calls
    assert argv == [GH_PATH, "pr", "checks", "12", "--json", "name"]
    assert env["GH_TOKEN"] == f"{TOKEN_PREFIX}1"
    assert run.sleep.calls == []
    assert [argv for argv, _ in spawn.calls] == [[GH_PATH, "pr", "checks", "12", "--watch", "--interval", "120"]]


@pytest.mark.parametrize(
    ("none_yet", "interval", "polls"),
    [
        ((1, "", NO_CHECKS_STDERR), [], CHECKS_POLL_SECONDS),
        ((0, "", NO_CHECKS_STDERR), ["--interval", "150"], 150),
        ((0, NONE_LISTED, ""), ["-i", "30"], 30),
    ],
)
def test_a_just_opened_pull_request_is_watched_once_its_checks_register(
    run: Wrapper, spawn: Spawn, none_yet: tuple[int, str, str], interval: list[str], polls: int
) -> None:
    """With no checks yet the wrapper looks again every interval, then starts the watch (PLAT-562)."""
    _store_secret()
    run.probe.outputs = [none_yet, none_yet]
    run.sleep = Sleep(clock=run.clock)

    result = run("pr", "checks", "12", "--watch", *interval)

    assert result.code == EXIT_OK
    assert "no checks reported yet" in result.stderr
    assert run.sleep.calls == [polls, polls]
    assert len(run.probe.calls) == 3
    assert len(spawn.calls) == 1


def test_a_pull_request_whose_checks_never_register_fails_without_watching(run: Wrapper, spawn: Spawn) -> None:
    """No checks within the grace period is a distinct failure, never a finished watch."""
    _store_secret()
    run.probe.outputs = [(1, "", NO_CHECKS_STDERR)] * 10
    run.sleep = Sleep(clock=run.clock)

    result = run("pr", "checks", "12", "--watch")

    assert result.code == EXIT_NO_CHECKS
    assert f"no checks registered on the pull request within {CHECKS_GRACE_SECONDS}s" in result.stderr
    assert "This is not a passing result" in result.stderr
    assert sum(run.sleep.calls) == CHECKS_GRACE_SECONDS
    assert max(run.sleep.calls) <= CHECKS_POLL_SECONDS
    assert spawn.calls == []


def test_a_listing_that_fails_otherwise_leaves_the_error_to_the_watch(run: Wrapper, spawn: Spawn) -> None:
    """A listing error other than no checks starts the watch at once, which reports it itself."""
    _store_secret()
    run.probe.outputs = [(1, "", 'no pull requests found for branch "x"\n')]
    run.sleep = Sleep(clock=run.clock)

    result = run("pr", "checks", "--watch")

    assert result == Result(code=EXIT_OK, stderr="")
    assert run.sleep.calls == []
    assert len(spawn.calls) == 1


def test_an_interrupt_while_waiting_for_checks_stops_without_watching(run: Wrapper, spawn: Spawn) -> None:
    """Ctrl-C during the grace period exits as an interrupted shell command would."""
    _store_secret()
    run.probe.outputs = [(1, "", NO_CHECKS_STDERR)]
    run.sleep = Sleep(clock=run.clock, interrupt=True)

    result = run("pr", "checks", "12", "--watch")

    assert result.code == EXIT_INTERRUPTED
    assert spawn.calls == []


@pytest.mark.parametrize("argv", [["run", "watch"], ["pr", "checks", "12"], ["pr", "view", "12"]])
def test_only_a_checks_watch_lists_checks_first(run: Wrapper, argv: list[str]) -> None:
    """Other watches and one-shot commands start without a checks listing."""
    _store_secret()

    run(*argv)

    assert run.probe.calls == []


def test_a_checks_watch_lists_with_a_real_child_by_default(run: Wrapper) -> None:
    """Without a probe fake the listing runs a real program, and output that is not a listing starts the watch."""
    _store_secret()
    echo = shutil.which("echo")
    assert echo is not None

    result = main(
        ["pr", "checks", "12", "--watch"],
        environ={},
        stderr=(err := io.StringIO()),
        http=httpx.Client(transport=httpx.MockTransport(run.github.handler)),
        keyring_backend=run.keyring,
        clock=run.clock,
        execute=run.execute,
        which=lambda _cmd: echo,
    )

    assert result == EXIT_OK
    assert err.getvalue() == ""


def _floor_above_installed() -> str:
    """A `WEBBPULSE_GH_MIN_VERSION` one minor release above the installed package.

    Returns:
        The floor.
    """
    major, minor, *_ = (int(part) for part in __version__.split("."))
    return f"{major}.{minor + 1}.0"


def test_webbpulse_version_prints_the_package_version_without_a_token(
    github: GitHub, keyring: FakeKeyring, clock: Clock, execute: Exec, which: Which
) -> None:
    """`--webbpulse-version` reports the installed release and never reaches GitHub or `gh`."""
    out, err = io.StringIO(), io.StringIO()

    code = main(
        ["--webbpulse-version"],
        environ={MIN_VERSION_VARIABLE: _floor_above_installed()},
        stdout=out,
        stderr=err,
        http=httpx.Client(transport=httpx.MockTransport(github.handler)),
        keyring_backend=keyring,
        clock=clock,
        execute=execute,
        which=which,
    )

    assert (code, out.getvalue(), err.getvalue()) == (EXIT_OK, f"webbpulse {__version__}\n", "")
    assert github.minted == 0
    assert execute.calls == []
    assert which.asked == []


def test_plain_version_still_passes_through_to_gh(run: Wrapper, execute: Exec) -> None:
    """`--version` stays `gh`'s, so scripts that parse `gh version ...` keep working."""
    _store_secret()

    result = run("--version")

    assert result == Result(code=EXIT_OK, stderr="")
    [(_, argv, _)] = execute.calls
    assert argv == [GH_PATH, "--version"]


def test_webbpulse_version_with_more_arguments_is_refused(run: Wrapper, github: GitHub, execute: Exec) -> None:
    """Only a lone `--webbpulse-version` is the wrapper's; anything after it is not a gh command."""
    result = run("--webbpulse-version", "pr", "list")

    assert result.code == EXIT_FAILURE
    assert github.minted == 0
    assert execute.calls == []


@pytest.mark.parametrize(
    "argv",
    [
        ("pr", "list"),
        ("--version",),
        ("auth", "git-credential", "get"),
        ("pr", "checks", "1", "--watch"),
        ("stack", "list"),
    ],
)
def test_an_install_below_the_floor_is_refused_before_minting(
    run: Wrapper, github: GitHub, execute: Exec, argv: tuple[str, ...]
) -> None:
    """Every path that could obtain a token, the credential helper and `stack` included, honours the floor."""
    _store_secret()
    floor = _floor_above_installed()

    result = run(*argv, environ={MIN_VERSION_VARIABLE: floor})

    assert result.code == EXIT_FAILURE
    assert f"webbpulse {__version__} is older than {MIN_VERSION_VARIABLE}={floor}" in result.stderr
    assert github.minted == 0
    assert execute.calls == []


@pytest.mark.parametrize("floor", ["latest", "v0.1.0", "0.211.0rc1", "1..2", "0.211.0\n1"])
def test_a_malformed_floor_is_refused_before_minting(run: Wrapper, github: GitHub, execute: Exec, floor: str) -> None:
    """A floor that is not a dotted run of numbers fails closed rather than being ignored."""
    _store_secret()

    result = run("pr", "list", environ={MIN_VERSION_VARIABLE: floor})

    assert result.code == EXIT_FAILURE
    assert f"{MIN_VERSION_VARIABLE} is malformed" in result.stderr
    assert github.minted == 0
    assert execute.calls == []


@pytest.mark.parametrize("floor", [__version__, "0.1", "0", "  ", ""])
def test_a_floor_at_or_below_the_install_runs_gh(run: Wrapper, execute: Exec, floor: str) -> None:
    """A satisfied, blank or empty floor changes nothing."""
    _store_secret()

    result = run("pr", "list", environ={MIN_VERSION_VARIABLE: floor})

    assert result == Result(code=EXIT_OK, stderr="")
    assert len(execute.calls) == 1
