"""Tests for the `webbpulse-gh-token` CLI in `webbpulse.ops.gh_token`.

Secrets Manager is moto and GitHub is an `httpx.MockTransport`; nothing reaches a real account.
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import boto3
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from moto import mock_aws
from pytest import MonkeyPatch

from webbpulse._version import __version__
from webbpulse.integrations.github import InstallationToken
from webbpulse.ops.gh_token import (
    CACHE_MARGIN_SECONDS,
    DEFAULT_PROFILE,
    DEFAULT_REGION,
    DEFAULT_SECRET_ID,
    EXIT_FAILURE,
    EXIT_OK,
    EXIT_USAGE,
    KEYRING_SERVICE,
    MIN_VERSION_VARIABLE,
    TokenMintError,
    main,
    parse_version,
    render_token,
    version_refusal,
)

if TYPE_CHECKING:
    from webbpulse.device_login import KeyringBackend

NOW = 1_800_000_000.0
APP_ID = "424242"
INSTALLATION = 77


def _pem_pair() -> tuple[str, str]:
    """A fresh RSA private key PEM and its public key PEM.

    Returns:
        The private and public PEMs.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private, public


PRIVATE_PEM, PUBLIC_PEM = _pem_pair()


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
    """A scripted GitHub that knows one org installation and mints numbered tokens."""

    clock: Clock
    installed: bool = True
    requests: list[httpx.Request] = field(default_factory=list)
    minted: int = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer the installation lookup and the token exchange.

        Args:
            request: The request GitHub received.

        Returns:
            The scripted response.
        """
        self.requests.append(request)
        if request.method == "GET" and request.url.path == "/orgs/WebbPulse/installation" and self.installed:
            return httpx.Response(200, json={"id": INSTALLATION})
        if request.method == "POST" and request.url.path == f"/app/installations/{INSTALLATION}/access_tokens":
            self.minted += 1
            expires = datetime.fromtimestamp(self.clock.now + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(201, json={"token": f"ghs_token{self.minted}", "expires_at": expires})
        return httpx.Response(404, json={"message": "Not Found"})


class Terminal(io.StringIO):
    """Stdout that claims to be a terminal."""

    def isatty(self) -> bool:
        """Report a terminal.

        Returns:
            True.
        """
        return True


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


def _store_secret(value: str | None) -> None:
    """Create the App secret, with `value` as its string when given.

    Args:
        value: The secret string, or None for a container with no value.
    """
    client = boto3.client("secretsmanager", region_name=DEFAULT_REGION)
    if value is None:
        client.create_secret(Name=DEFAULT_SECRET_ID)
    else:
        client.create_secret(Name=DEFAULT_SECRET_ID, SecretString=value)


def _app_secret(**extra: str) -> str:
    """The App secret in the standard shape.

    Args:
        **extra: Further keys to include.

    Returns:
        The JSON secret string.
    """
    return json.dumps({"GITHUB_APP_ID": APP_ID, "GITHUB_PRIVATE_KEY": PRIVATE_PEM, **extra})


Runner = Callable[..., tuple[int, str, str]]


@pytest.fixture
def run(github: GitHub, keyring: FakeKeyring, clock: Clock) -> Runner:
    """Run the CLI against the scripted GitHub, the fake keyring and the fake clock.

    Args:
        github: The scripted GitHub.
        keyring: The fake keyring.
        clock: The fake clock.

    Returns:
        A function taking CLI arguments and keyword overrides, answering the exit code, stdout and stderr.
    """

    def runner(
        *argv: str, stdout: io.StringIO | None = None, keyring_backend: KeyringBackend | None = None
    ) -> tuple[int, str, str]:
        out = stdout if stdout is not None else io.StringIO()
        err = io.StringIO()
        code = main(
            list(argv),
            stdout=out,
            stderr=err,
            http=httpx.Client(transport=httpx.MockTransport(github.handler)),
            keyring_backend=keyring_backend if keyring_backend is not None else keyring,
            clock=clock,
        )
        return code, out.getvalue(), err.getvalue()

    return runner


def test_mints_an_org_installation_token_signed_as_the_app(run: Runner, github: GitHub) -> None:
    """The token goes to stdout alone, minted with an RS256 JWT issued by the App on the org installation."""
    _store_secret(_app_secret())

    code, out, err = run()

    assert (code, out, err) == (EXIT_OK, "ghs_token1\n", "")
    lookup, exchange = github.requests
    assert lookup.url.path == "/orgs/WebbPulse/installation"
    assert exchange.url.path == f"/app/installations/{INSTALLATION}/access_tokens"
    bearer = exchange.headers["Authorization"].removeprefix("Bearer ")
    claims = jwt.decode(bearer, PUBLIC_PEM, algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
    assert claims["iss"] == APP_ID


def test_a_pinned_installation_skips_the_lookup(run: Runner, github: GitHub) -> None:
    """`GITHUB_APP_INSTALLATION_ID` in the secret is used as is."""
    _store_secret(_app_secret(GITHUB_APP_INSTALLATION_ID=str(INSTALLATION)))

    code, out, _ = run()

    assert (code, out) == (EXIT_OK, "ghs_token1\n")
    assert [r.url.path for r in github.requests] == [f"/app/installations/{INSTALLATION}/access_tokens"]


def test_a_cached_token_is_reused_without_aws_or_github(run: Runner, github: GitHub, clock: Clock) -> None:
    """A second call inside the hour answers from the keyring, even with the secret gone."""
    _store_secret(_app_secret())
    run()
    boto3.client("secretsmanager", region_name=DEFAULT_REGION).delete_secret(
        SecretId=DEFAULT_SECRET_ID, ForceDeleteWithoutRecovery=True
    )
    clock.now += 3600 - CACHE_MARGIN_SECONDS - 1

    code, out, _ = run()

    assert (code, out) == (EXIT_OK, "ghs_token1\n")
    assert github.minted == 1


def test_a_token_inside_the_margin_is_minted_afresh(run: Runner, github: GitHub, clock: Clock) -> None:
    """A cached token with ten minutes or less left is replaced."""
    _store_secret(_app_secret())
    run()
    clock.now += 3600 - CACHE_MARGIN_SECONDS

    code, out, _ = run()

    assert (code, out) == (EXIT_OK, "ghs_token2\n")
    assert github.minted == 2


def test_no_cache_mints_every_time_and_stores_nothing(run: Runner, github: GitHub, keyring: FakeKeyring) -> None:
    """`--no-cache` leaves the keyring untouched."""
    _store_secret(_app_secret())

    run("--no-cache")
    code, out, _ = run("--no-cache")

    assert (code, out) == (EXIT_OK, "ghs_token2\n")
    assert keyring.entries == {}


def test_the_keyring_entry_holds_the_token_and_expiry_but_never_the_key(run: Runner, keyring: FakeKeyring) -> None:
    """The cache keeps only what a later call hands out."""
    _store_secret(_app_secret())

    run()

    entry = json.loads(keyring.entries[(KEYRING_SERVICE, "WebbPulse")])
    assert entry == {"token": "ghs_token1", "expires_at": NOW + 3600}


def test_a_broken_keyring_still_mints(run: Runner) -> None:
    """A keyring that fails every call only costs the cache."""
    _store_secret(_app_secret())

    code, out, _ = run(keyring_backend=BrokenKeyring())

    assert (code, out) == (EXIT_OK, "ghs_token1\n")


def test_shell_writes_export_lines(run: Runner) -> None:
    """`--shell` exports the token and its expiry for `eval`."""
    _store_secret(_app_secret())

    code, out, _ = run("--shell")

    assert code == EXIT_OK
    assert out == f"export GH_TOKEN=ghs_token1\nexport GH_TOKEN_EXPIRES_AT={int(NOW + 3600)}\n"


def test_refuses_to_write_a_token_to_a_terminal(run: Runner, github: GitHub) -> None:
    """A terminal on stdout is refused before anything is read or minted."""
    _store_secret(_app_secret())

    code, out, err = run(stdout=Terminal())

    assert (code, out) == (EXIT_USAGE, "")
    assert "terminal" in err
    assert github.requests == []


def test_an_empty_secret_is_reported_without_minting(run: Runner, github: GitHub) -> None:
    """A secret container with no value yet fails cleanly."""
    _store_secret(None)

    code, out, err = run()

    assert (code, out) == (EXIT_FAILURE, "")
    assert "is missing or holds no value yet" in err
    assert "sso login" not in err
    assert github.requests == []


def test_an_invalid_key_is_named_and_never_echoed(run: Runner) -> None:
    """A bad private key names its key and keeps its value out of stderr."""
    _store_secret(json.dumps({"GITHUB_APP_ID": APP_ID, "GITHUB_PRIVATE_KEY": "not-a-pem-secret-value"}))

    code, out, err = run()

    assert (code, out) == (EXIT_FAILURE, "")
    assert "GITHUB_PRIVATE_KEY" in err
    assert "not-a-pem-secret-value" not in err


def test_a_secret_that_is_not_json_is_refused(run: Runner) -> None:
    """A raw PEM in the secret is refused without echoing it."""
    _store_secret(PRIVATE_PEM)

    code, _, err = run()

    assert code == EXIT_FAILURE
    assert "not a JSON object" in err
    assert "PRIVATE KEY" not in err


def test_a_missing_secret_is_named(run: Runner) -> None:
    """A secret that does not exist is reported by name."""
    code, out, err = run()

    assert (code, out) == (EXIT_FAILURE, "")
    assert f"{DEFAULT_SECRET_ID} is missing" in err


def test_an_aws_credential_failure_points_at_sso_login(run: Runner) -> None:
    """A profile boto3 cannot use is reported with the login hint for it."""
    code, out, err = run("--profile", "Absent/AgentToolkit")

    assert (code, out) == (EXIT_FAILURE, "")
    assert "aws sso login --profile Absent/AgentToolkit" in err


def test_an_app_not_installed_on_the_org_fails(run: Runner, github: GitHub) -> None:
    """A 404 on the org installation lookup is a failure with no token written."""
    github.installed = False
    _store_secret(_app_secret())

    code, out, err = run()

    assert (code, out) == (EXIT_FAILURE, "")
    assert PRIVATE_PEM not in err


def test_render_token_refuses_characters_unsafe_for_a_shell() -> None:
    """A token that could break out of an export line is never rendered."""
    with pytest.raises(TokenMintError):
        render_token(InstallationToken(token="ghs_x; rm -rf /", expires_at=NOW), exports=True)


@pytest.mark.parametrize("token", ["ghs_abc123", "ghs_" + "A1b2-C3.d4_" * 35])
def test_render_token_accepts_current_installation_token_formats(token: str) -> None:
    """Both the legacy short form and the long dotted, dashed form GitHub now issues render."""
    assert render_token(InstallationToken(token=token, expires_at=NOW), exports=False) == f"{token}\n"


@pytest.mark.parametrize(
    "token",
    [
        "ghs_x y",
        "ghs_x\ty",
        "ghs_x$(id)",
        "ghs_x`id`",
        "ghs_x'y",
        'ghs_x"y',
        "ghs_x\ny",
        "ghs_x\n",
        "ghs_x;id",
        "ghs_x|id",
        "ghs_x&id",
        "ghs_x<y",
        "ghs_x>y",
        "ghs_x\\y",
    ],
)
def test_render_token_refuses_each_shell_metacharacter(token: str) -> None:
    """Whitespace, substitution and quoting characters are still refused."""
    with pytest.raises(TokenMintError):
        render_token(InstallationToken(token=token, expires_at=NOW), exports=True)


def test_installation_token_repr_hides_the_token() -> None:
    """The token never appears in the repr."""
    assert "ghs_secret" not in repr(InstallationToken(token="ghs_secret", expires_at=NOW))


@pytest.mark.parametrize(
    ("text", "parsed"),
    [("0.211.0", (0, 211)), ("0.211", (0, 211)), ("1", (1,)), ("0", (0,)), ("0.0.0", (0,)), ("2.10.3", (2, 10, 3))],
)
def test_parse_version_drops_trailing_zeros(text: str, parsed: tuple[int, ...]) -> None:
    """`0.211` and `0.211.0` are the same release."""
    assert parse_version(text) == parsed


@pytest.mark.parametrize("text", ["", "v1.0", "1.0rc1", "1..0", ".1", "1.", "1.0 ", "\u0661.\u0660"])
def test_parse_version_refuses_anything_but_dotted_digits(text: str) -> None:
    """Prefixes, suffixes, empty parts and non-ASCII digits are not versions."""
    with pytest.raises(ValueError, match="is not a version"):
        parse_version(text)


@pytest.mark.parametrize(
    ("floor", "installed", "refused"),
    [
        ("0.211.0", "0.210.9", True),
        ("0.211.0", "0.211.0", False),
        ("0.211", "0.211.0", False),
        ("0.9.0", "0.10.0", False),
        ("0.10.0", "0.9.0", True),
        ("1", "0.999.999", True),
    ],
)
def test_version_refusal_compares_numerically(floor: str, installed: str, *, refused: bool) -> None:
    """Parts compare as numbers, so `0.10.0` is newer than `0.9.0`."""
    reason = version_refusal({MIN_VERSION_VARIABLE: floor}, installed)

    assert (reason is not None) is refused
    if refused:
        assert reason == (
            f"webbpulse {installed} is older than {MIN_VERSION_VARIABLE}={floor}; "
            f"reinstall webbpulse[gh-token]>={floor} with uv tool install"
        )


def test_version_refusal_ignores_an_unset_floor() -> None:
    """No floor means no check."""
    assert version_refusal({}) is None


def test_the_cli_refuses_an_install_below_the_floor_before_minting(
    run: Runner, github: GitHub, monkeypatch: MonkeyPatch
) -> None:
    """`webbpulse-gh-token` honours `WEBBPULSE_GH_MIN_VERSION` before it reads AWS or GitHub."""
    _store_secret(_app_secret())
    monkeypatch.setenv(MIN_VERSION_VARIABLE, "999.0.0")

    code, out, err = run()

    assert (code, out) == (EXIT_FAILURE, "")
    assert f"webbpulse {__version__} is older than {MIN_VERSION_VARIABLE}=999.0.0" in err
    assert github.requests == []


def test_the_cli_refuses_a_malformed_floor(run: Runner, github: GitHub, monkeypatch: MonkeyPatch) -> None:
    """A floor that is not a version fails closed."""
    _store_secret(_app_secret())
    monkeypatch.setenv(MIN_VERSION_VARIABLE, "latest")

    code, out, err = run()

    assert (code, out) == (EXIT_FAILURE, "")
    assert f"{MIN_VERSION_VARIABLE} is malformed" in err
    assert github.requests == []
