"""`webbpulse-gh-token`: mint a short-lived GitHub App installation token for an agent session.

Agent sessions call the GitHub API as the WebbPulse Agent GitHub App rather than through one
shared user token, so each session draws on the App installation's own rate limit and holds a
credential that expires within the hour:

    export GH_TOKEN="$(webbpulse-gh-token)"
    GH_TOKEN="$(webbpulse-gh-token)" gh pr checks 123 --watch
    eval "$(webbpulse-gh-token --shell)"

The App's id and private key live in one Secrets Manager secret in the Management account,
`webbpulse-platform/agent-github-app`, in the standard app secret shape (`GITHUB_APP_ID`,
`GITHUB_PRIVATE_KEY`, optionally `GITHUB_APP_INSTALLATION_ID`). The tool reads it with the
operator's SSO session on `WebbPulse-Management/AgentToolkit`, signs an RS256 App JWT, finds
the App's installation on the organization unless the secret pins one, and exchanges the JWT
for an installation token.

The token is kept in the OS keyring until ten minutes before it expires and handed out again
from there, so a run of separate shell calls mints one token an hour rather than one per call,
without touching AWS. A keyring backend that stores secrets in plaintext is never used; when no
safe keyring is available, or under `--no-cache`, every call mints afresh. The private key is
never written anywhere and the token is written only to stdout, which must not be a terminal.
`--shell` writes `export GH_TOKEN=...` and `export GH_TOKEN_EXPIRES_AT=<epoch seconds>` lines
for `eval`.

When `WEBBPULSE_GH_MIN_VERSION` is set, every tool here that mints a token (`webbpulse-gh-token`,
`webbpulse-gh` and `webbpulse-gh-review`) first compares the installed `webbpulse` version with it,
and refuses before any token is minted when the installed release is older or the floor is not
a dotted run of numbers such as `0.211.0` (PLAT-822). A stale install then fails loudly instead
of quietly skipping something a newer release does, such as the authorship ledger.

Diagnostics go to stderr and never carry the key or the token. The exit codes are the `EXIT_*`
constants.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import os
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import IO, TYPE_CHECKING, Final, Protocol

import httpx
from pydantic import ValidationError

from webbpulse._version import __version__
from webbpulse.integrations.github import API_ROOT, GitHubAppClient, GitHubAppSettings, GitHubError, InstallationToken

if TYPE_CHECKING:
    from webbpulse.device_login import KeyringBackend

__all__ = [
    "CACHE_MARGIN_SECONDS",
    "DEFAULT_ORGANIZATION",
    "DEFAULT_PROFILE",
    "DEFAULT_REGION",
    "DEFAULT_SECRET_ID",
    "EXIT_FAILURE",
    "EXIT_OK",
    "EXIT_USAGE",
    "KEYRING_SERVICE",
    "MIN_VERSION_VARIABLE",
    "PROG",
    "SECURE_KEYRINGS",
    "TOKEN_PATTERN",
    "SecretReader",
    "TokenMintError",
    "TokenStore",
    "main",
    "mint_organization_token",
    "obtain_token",
    "parse_version",
    "read_app_settings",
    "render_token",
    "safe_keyring",
    "version_refusal",
]

PROG: Final = "webbpulse-gh-token"
DEFAULT_PROFILE: Final = "WebbPulse-Management/AgentToolkit"
DEFAULT_REGION: Final = "us-west-2"
DEFAULT_SECRET_ID: Final = "webbpulse-platform/agent-github-app"
DEFAULT_ORGANIZATION: Final = "WebbPulse"
KEYRING_SERVICE: Final = "webbpulse-gh-token"
CACHE_MARGIN_SECONDS: Final = 600
EXIT_OK: Final = 0
EXIT_FAILURE: Final = 1
EXIT_USAGE: Final = 2
TOKEN_PATTERN: Final = re.compile(r"^[A-Za-z0-9_.-]+$")
MIN_VERSION_VARIABLE: Final = "WEBBPULSE_GH_MIN_VERSION"
VERSION_PATTERN: Final = re.compile(r"[0-9]+(?:\.[0-9]+)*")


class TokenMintError(Exception):
    """A token that could not be read, minted or written. Its message never carries a secret."""


def parse_version(text: str) -> tuple[int, ...]:
    """Parse a release version made only of dotted numbers, such as `0.211.0`.

    Args:
        text: The version, without a leading `v`, pre-release or local suffix.

    Returns:
        The numeric parts with trailing zeros dropped, so `0.211` and `0.211.0` compare equal.

    Raises:
        ValueError: `text` is not one or more dot-separated runs of ASCII digits.
    """
    if VERSION_PATTERN.fullmatch(text) is None:
        msg = f"{text!r} is not a version such as 0.211.0"
        raise ValueError(msg)
    parts = [int(part) for part in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def version_refusal(environ: Mapping[str, str], installed: str = __version__) -> str | None:
    """Explain why the installed release must not mint a token under `WEBBPULSE_GH_MIN_VERSION`.

    Args:
        environ: The environment to read the floor from.
        installed: The installed `webbpulse` version, defaulting to this package's.

    Returns:
        None when the floor is unset or blank, or when `installed` is at or above it; otherwise
        the reason to refuse, which also covers a floor that is not a version.
    """
    floor = environ.get(MIN_VERSION_VARIABLE, "").strip()
    if not floor:
        return None
    try:
        minimum = parse_version(floor)
    except ValueError as exc:
        return f"{MIN_VERSION_VARIABLE} is malformed: {exc}"
    if parse_version(installed) < minimum:
        return (
            f"webbpulse {installed} is older than {MIN_VERSION_VARIABLE}={floor}; "
            f"reinstall webbpulse[gh-token]>={floor} with uv tool install"
        )
    return None


class SecretReader(Protocol):
    """The one Secrets Manager call this tool makes."""

    def get_secret_value(self, *, SecretId: str) -> object:
        """The `GetSecretValue` response for `SecretId`.

        Args:
            SecretId: The secret's name or ARN.

        Returns:
            The response mapping, carrying `SecretString`.
        """
        ...


def read_app_settings(secrets: SecretReader, secret_id: str) -> GitHubAppSettings:
    """Read and validate the App's settings from its Secrets Manager secret.

    Args:
        secrets: A Secrets Manager client.
        secret_id: The secret's name or ARN.

    Returns:
        The App settings, with the private key held as a `SecretStr`.

    Raises:
        TokenMintError: The secret is missing, has no value, is not a JSON object, or lacks a
            valid `GITHUB_APP_ID` or `GITHUB_PRIVATE_KEY`. The message names keys, never values.
        ClientError: Secrets Manager refused the read for another reason.
    """
    from botocore.exceptions import ClientError  # noqa: PLC0415

    try:
        response = secrets.get_secret_value(SecretId=secret_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            msg = f"{secret_id} is missing or holds no value yet"
            raise TokenMintError(msg) from None
        raise
    raw = response.get("SecretString") if isinstance(response, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        msg = f"{secret_id} is missing or holds no value yet"
        raise TokenMintError(msg)
    try:
        data: object = json.loads(raw)
    except json.JSONDecodeError:
        msg = f"{secret_id} is not a JSON object"
        raise TokenMintError(msg) from None
    if not isinstance(data, dict):
        msg = f"{secret_id} is not a JSON object"
        raise TokenMintError(msg)
    try:
        return GitHubAppSettings.model_validate(data)
    except ValidationError as exc:
        names = sorted({str(error["loc"][0]) for error in exc.errors() if error["loc"]})
        msg = f"{secret_id} has missing or invalid {', '.join(names)}"
        raise TokenMintError(msg) from None


def mint_organization_token(
    settings: GitHubAppSettings,
    organization: str,
    *,
    http: httpx.Client | None = None,
    api_url: str = API_ROOT,
    clock: Callable[[], float] = time.time,
) -> InstallationToken:
    """Exchange a fresh App JWT for an installation token on `organization`.

    Args:
        settings: The App's settings. A pinned `installation_id` skips the installation lookup.
        organization: The GitHub organization login the App is installed on.
        http: An `httpx.Client` to send through, left open; one is built and closed when omitted.
        api_url: The GitHub API root.
        clock: The epoch-seconds clock the JWT is stamped with.

    Returns:
        The installation token and its expiry.

    Raises:
        GitHubError: GitHub refused the JWT, the App is not installed, or the exchange failed.
    """
    with GitHubAppClient.from_settings(settings, client=http, api_url=api_url, clock=clock) as client:
        installation = settings.installation_id or client.organization_installation(organization)
        return client.installation_access_token(installation)


def render_token(token: InstallationToken, *, exports: bool) -> str:
    """Render a token for stdout, bare or as `export` lines for `eval`.

    Args:
        token: The installation token.
        exports: Write `export GH_TOKEN=...` and, when known, `export GH_TOKEN_EXPIRES_AT=...`.

    Returns:
        The text to write, ending in a newline.

    Raises:
        TokenMintError: The token holds characters that are not safe to hand to a shell.
    """
    if not TOKEN_PATTERN.fullmatch(token.token):
        msg = "GitHub answered a token with unexpected characters"
        raise TokenMintError(msg)
    if not exports:
        return f"{token.token}\n"
    lines = [f"export GH_TOKEN={token.token}"]
    if token.expires_at is not None:
        lines.append(f"export GH_TOKEN_EXPIRES_AT={int(token.expires_at)}")
    return "\n".join(lines) + "\n"


@dataclass(frozen=True, slots=True)
class TokenStore:
    """The keyring entry that keeps one organization's token until shortly before it expires.

    Every keyring failure is swallowed: the cache is an optimisation, and a missing or broken
    keyring only means the next call mints afresh.
    """

    keyring: KeyringBackend
    organization: str
    clock: Callable[[], float] = time.time

    def load(self) -> InstallationToken | None:
        """The cached token when it has more than `CACHE_MARGIN_SECONDS` left.

        Returns:
            The cached token, or None when none is stored, it is unreadable, or it is expiring.
        """
        try:
            raw = self.keyring.get_password(KEYRING_SERVICE, self.organization)
            data: object = json.loads(raw) if raw else None
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        token = data.get("token")
        expires_at = data.get("expires_at")
        if not isinstance(token, str) or not isinstance(expires_at, int | float):
            return None
        if expires_at - CACHE_MARGIN_SECONDS <= self.clock():
            return None
        return InstallationToken(token=token, expires_at=float(expires_at))

    def save(self, token: InstallationToken) -> None:
        """Keep `token` for later calls, unless GitHub gave it no expiry.

        Args:
            token: The freshly minted token.
        """
        if token.expires_at is None:
            return
        entry = json.dumps({"token": token.token, "expires_at": token.expires_at})
        with contextlib.suppress(Exception):
            self.keyring.set_password(KEYRING_SERVICE, self.organization, entry)


SECURE_KEYRINGS: Final[Mapping[str, tuple[str, str]]] = {
    "darwin": ("keyring.backends.macOS", "Keyring"),
    "win32": ("keyring.backends.Windows", "WinVaultKeyring"),
    "linux": ("keyring.backends.SecretService", "Keyring"),
}
"""The operating system's own secure keyring backend, as (module, class), per `sys.platform`."""


def safe_keyring(platform: str = sys.platform) -> KeyringBackend | None:
    """The operating system's secure keyring, pinned by name, or None when it is unavailable.

    The token cache never follows the `keyring` package's configured default, so a
    `keyringrc.cfg` or `PYTHON_KEYRING_BACKEND` naming another backend (a CodeArtifact
    credential helper, a plaintext file) can neither capture the token nor break the tool.
    When the platform has no pinned backend, or it cannot be imported or is not viable here,
    the cache is skipped and every call mints a fresh token.

    Args:
        platform: The `sys.platform` value to pick the backend for.

    Returns:
        A backend instance for the platform's secure keyring, or None.
    """
    location = SECURE_KEYRINGS.get(platform)
    if location is None:
        return None
    module_name, class_name = location
    try:
        from keyring.backend import KeyringBackend as Backend  # noqa: PLC0415

        backend_class: object = getattr(importlib.import_module(module_name), class_name)
    except (ImportError, AttributeError):
        return None
    if not (isinstance(backend_class, type) and issubclass(backend_class, Backend)):
        return None
    if not backend_class.viable:
        return None
    return backend_class()


def _secrets_client(profile: str | None, region: str) -> SecretReader:
    """A Secrets Manager client on the operator's SSO profile.

    Args:
        profile: The AWS profile name, or None for the default credential chain.
        region: The secret's region.

    Returns:
        The Secrets Manager client.

    Raises:
        TokenMintError: boto3 is not installed.
    """
    try:
        import boto3  # noqa: PLC0415
    except ImportError:
        msg = f"{PROG} needs boto3; install webbpulse[gh-token]"
        raise TokenMintError(msg) from None
    client: SecretReader = boto3.Session(profile_name=profile, region_name=region).client("secretsmanager")
    return client


def obtain_token(
    *,
    organization: str = DEFAULT_ORGANIZATION,
    profile: str | None = DEFAULT_PROFILE,
    region: str = DEFAULT_REGION,
    secret_id: str = DEFAULT_SECRET_ID,
    http: httpx.Client | None = None,
    keyring: KeyringBackend | None = None,
    clock: Callable[[], float] = time.time,
) -> InstallationToken:
    """The organization's installation token, from the keyring while it has time left, else minted.

    A freshly minted token is saved back to the keyring. This is the one path every CLI that
    needs the App token takes.

    Args:
        organization: The GitHub organization login the App is installed on.
        profile: The AWS profile that can read the App secret, or None for the default chain.
        region: The App secret's AWS region.
        secret_id: The App secret's name or ARN.
        http: An `httpx.Client` for GitHub, left open; one is built and closed when omitted.
        keyring: The keyring to cache in, or None to always mint and keep nothing.
        clock: The epoch-seconds clock.

    Returns:
        The installation token and its expiry.

    Raises:
        TokenMintError: The App secret is missing or malformed, or boto3 is not installed.
        GitHubError: GitHub refused the JWT, the App is not installed, or the exchange failed.
        ValueError: The organization is not a valid GitHub login.
        BotoCoreError: boto3 could not find or refresh credentials for `profile`.
        ClientError: Secrets Manager refused the read.
    """
    store = None if keyring is None else TokenStore(keyring=keyring, organization=organization, clock=clock)
    token = store.load() if store is not None else None
    if token is not None:
        return token
    settings = read_app_settings(_secrets_client(profile, region), secret_id)
    token = mint_organization_token(settings, organization, http=http, clock=clock)
    if store is not None:
        store.save(token)
    return token


def build_parser() -> argparse.ArgumentParser:
    """The command-line parser.

    Returns:
        The parser.
    """
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Mint a short-lived GitHub App installation token and write it to stdout.",
    )
    parser.add_argument("--organization", default=DEFAULT_ORGANIZATION, help="the GitHub organization login")
    parser.add_argument("--profile", default=DEFAULT_PROFILE, help="the AWS profile that can read the App secret")
    parser.add_argument("--region", default=DEFAULT_REGION, help="the App secret's AWS region")
    parser.add_argument("--secret-id", default=DEFAULT_SECRET_ID, help="the App secret's name or ARN")
    parser.add_argument("--shell", action="store_true", help="write export lines for eval instead of the bare token")
    parser.add_argument("--no-cache", action="store_true", help="always mint, and keep nothing in the keyring")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    http: httpx.Client | None = None,
    keyring_backend: KeyringBackend | None = None,
    clock: Callable[[], float] = time.time,
) -> int:
    """Run the CLI and return its exit code.

    Args:
        argv: The arguments, defaulting to `sys.argv[1:]`.
        environ: The environment to read `WEBBPULSE_GH_MIN_VERSION` from, defaulting to `os.environ`.
        stdout: Where the token goes, defaulting to `sys.stdout`.
        stderr: Where diagnostics go, defaulting to `sys.stderr`.
        http: An `httpx.Client` for GitHub, for tests.
        keyring_backend: The keyring to cache in, defaulting to the OS keyring when it is safe.
        clock: The epoch-seconds clock.

    Returns:
        `EXIT_OK`, `EXIT_FAILURE` or `EXIT_USAGE`.
    """
    out: IO[str] = stdout if stdout is not None else sys.stdout
    err: IO[str] = stderr if stderr is not None else sys.stderr
    args = build_parser().parse_args(argv)
    if out.isatty():
        print(f'{PROG}: refusing to write a token to a terminal; use export GH_TOKEN="$({PROG})"', file=err)
        return EXIT_USAGE
    stale = version_refusal(os.environ if environ is None else environ)
    if stale is not None:
        print(f"{PROG}: {stale}", file=err)
        return EXIT_FAILURE
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        print(f"{PROG}: needs boto3; install webbpulse[gh-token]", file=err)
        return EXIT_FAILURE
    keyring = None if args.no_cache else keyring_backend or safe_keyring()
    try:
        token = obtain_token(
            organization=args.organization,
            profile=args.profile,
            region=args.region,
            secret_id=args.secret_id,
            http=http,
            keyring=keyring,
            clock=clock,
        )
        out.write(render_token(token, exports=args.shell))
    except (TokenMintError, GitHubError, ValueError) as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_FAILURE
    except (BotoCoreError, ClientError) as exc:
        print(f"{PROG}: {exc}; if the SSO session expired, run aws sso login --profile {args.profile}", file=err)
        return EXIT_FAILURE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
