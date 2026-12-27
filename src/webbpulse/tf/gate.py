"""Where `wp-tf` finds the access gate value: `WP_TF_GATE`, else the gate's own SSM parameter.

The staging access gate module stores the value its CloudFront origin adds as a
SecureString at `/<prefix>/access-gate/origin-verify`. With AWS credentials that can read
it, `wp-tf` needs no gate value by hand. When no AWS profile or credentials are set in the
environment, the read uses the host's own AgentToolkit profile, so an agent whose default
profile is another account still finds it. The value is never printed or logged.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

AmbientSession = Callable[[str | None], Any]
"""Builds a boto3 session for a profile name, or for the default credential chain on `None`."""

GATE_ENV = "WP_TF_GATE"
"""An explicit gate value, checked before SSM."""

GATE_PREFIX_ENV = "WP_TF_GATE_PREFIX"
"""The gate's parameter prefix, when the host is not one `HOST_GATE_PREFIXES` knows."""

GATE_PROFILE_ENV = "WP_TF_GATE_PROFILE"
"""The AWS profile the gate value is read with, ahead of the environment and the host default."""

GATE_PARAMETER = "/{prefix}/access-gate/origin-verify"

DEFAULT_REGION = "us-west-2"
"""The region read when neither the environment nor the AWS profile names one."""

HOST_GATE_PREFIXES: Mapping[str, str] = {
    "terraform.webbpulse.com": "webbpulse-terraform-prod",
    "staging.terraform.webbpulse.com": "webbpulse-terraform-stg",
}
"""The gate parameter prefix of each WebbPulse Terraform host."""

HOST_GATE_PROFILES: Mapping[str, str] = {
    "terraform.webbpulse.com": "WebbPulse-Terraform-Production/AgentToolkit",
    "staging.terraform.webbpulse.com": "WebbPulse-Terraform-Staging/AgentToolkit",
}
"""The AWS profile, in the account holding the host's gate parameter, read when none is set."""

AMBIENT_AWS_ENV = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
)
"""Environment variables that choose AWS credentials, so the host's default profile stands aside."""


class GateError(Exception):
    """An explicitly named gate parameter that could not be read."""


def gate_parameter_name(prefix: str) -> str:
    """The SSM parameter holding the gate value under `prefix`, with or without its slashes."""
    cleaned = prefix.strip().strip("/")
    if not cleaned or any(part in cleaned for part in ("//", " ")):
        msg = "--gate-prefix is a parameter prefix such as webbpulse-terraform-stg"
        raise GateError(msg)
    return GATE_PARAMETER.format(prefix=cleaned)


def _configured_profiles() -> frozenset[str]:
    """The AWS profiles the shared config and credentials files define.

    Returns:
        The profile names, empty when boto3 is missing or the files cannot be read.
    """
    try:
        import boto3  # noqa: PLC0415
        from botocore.exceptions import BotoCoreError  # noqa: PLC0415
    except ImportError:
        return frozenset()
    try:
        return frozenset(boto3.session.Session().available_profiles)
    except BotoCoreError:
        return frozenset()


def gate_profile(
    host: str,
    environ: Mapping[str, str],
    profile: str | None = None,
    *,
    configured: Callable[[], frozenset[str]] = _configured_profiles,
) -> tuple[str | None, bool]:
    """The AWS profile the gate value is read with, and whether it was named on purpose.

    `profile` (the `--gate-profile` flag) wins, then `WP_TF_GATE_PROFILE`. Otherwise, when
    the environment chooses no AWS profile or credentials, the host's entry in
    `HOST_GATE_PROFILES` is used if this machine defines it. `None` means boto3's default
    credential chain.

    Args:
        host: The control plane host.
        environ: The environment `wp-tf` runs in.
        profile: The `--gate-profile` flag's value, if given.
        configured: Answers the profiles this machine defines.

    Returns:
        The profile name or `None`, and `True` when the profile was named explicitly.
    """
    named = (profile or environ.get(GATE_PROFILE_ENV) or "").strip()
    if named:
        return named, True
    if any(environ.get(name, "").strip() for name in AMBIENT_AWS_ENV):
        return None, False
    default = HOST_GATE_PROFILES.get(host)
    if default and default in configured():
        return default, False
    return None, False


def _default_session(profile: str | None) -> Any:
    """A boto3 session for `profile`, or for the default credential chain on `None`.

    Args:
        profile: The AWS profile name, or `None`.

    Returns:
        The boto3 session.
    """
    import boto3  # noqa: PLC0415

    return boto3.session.Session(profile_name=profile)


def _account_of(session: Any) -> str:
    """The AWS account `session` resolves to, or `unknown` when STS cannot say.

    Args:
        session: A boto3 session.

    Returns:
        The account id, or `unknown`.
    """
    try:
        identity = session.client("sts", region_name=session.region_name or DEFAULT_REGION).get_caller_identity()
    except Exception:
        return "unknown"
    account = identity.get("Account") if isinstance(identity, dict) else None
    return str(account) if account else "unknown"


def resolve_gate(
    host: str,
    environ: Mapping[str, str],
    prefix: str | None = None,
    *,
    profile: str | None = None,
    session_factory: AmbientSession | None = None,
    configured_profiles: Callable[[], frozenset[str]] = _configured_profiles,
    warn: Callable[[str], None] | None = None,
) -> str:
    """The gate value for `host`, or an empty string when there is none to send.

    `WP_TF_GATE` wins when set. Otherwise the prefix is `prefix` (the `--gate-prefix` flag),
    then `WP_TF_GATE_PREFIX`, then the host's entry in `HOST_GATE_PREFIXES`, and the value is
    read from SSM with decryption, with the AWS profile `gate_profile` chooses. With no
    prefix, no boto3 or no AWS credentials the answer is empty. A read that fails names the
    profile and account it used; it is raised as `GateError` when the prefix or the profile
    was named explicitly, and otherwise passed to `warn` so the call goes on without a gate.

    Args:
        host: The control plane host.
        environ: The environment `wp-tf` runs in.
        prefix: The `--gate-prefix` flag's value, if given.
        profile: The `--gate-profile` flag's value, if given.
        session_factory: Builds the boto3 session for a profile name; boto3's by default.
        configured_profiles: Answers the AWS profiles this machine defines.
        warn: Receives the reason a host default could not be read.

    Returns:
        The gate value, or an empty string.

    Raises:
        GateError: An explicitly named prefix or profile could not be read.
    """
    explicit = environ.get(GATE_ENV, "").strip()
    if explicit:
        return explicit
    named = (prefix or environ.get(GATE_PREFIX_ENV) or "").strip()
    chosen = named or HOST_GATE_PREFIXES.get(host, "")
    if not chosen:
        return ""
    name = gate_parameter_name(chosen)
    aws_profile, profile_named = gate_profile(host, environ, profile, configured=configured_profiles)
    explicit_read = bool(named) or profile_named
    used = f"AWS profile {aws_profile}" if aws_profile else "the default AWS credentials"
    expected = None if named else HOST_GATE_PROFILES.get(host)

    def skipped(reason: str, account: str | None = None) -> str:
        """Refuse an explicit prefix or profile, or warn and go on without a gate.

        Args:
            reason: Why the read failed.
            account: The account the read went to, when known.

        Returns:
            An empty gate value, when the read was not explicit.

        Raises:
            GateError: The prefix or profile was named explicitly.
        """
        where = f"{used}, account {account}" if account else used
        message = f"could not read the access gate value from SSM {name} with {where}: {reason}"
        if expected and aws_profile != expected:
            message += f"; the value is read with the {expected} profile, so set {GATE_PROFILE_ENV}={expected}"
        if explicit_read:
            raise GateError(message)
        if warn is not None:
            warn(message)
        return ""

    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        return skipped("boto3 is not installed") if explicit_read else ""
    build = session_factory or _default_session
    try:
        session = build(aws_profile)
        credentials = session.get_credentials()
    except BotoCoreError as exc:
        return skipped(type(exc).__name__)
    if credentials is None:
        return skipped("no AWS credentials") if explicit_read else ""
    try:
        client = session.client("ssm", region_name=session.region_name or DEFAULT_REGION)
        response = client.get_parameter(Name=name, WithDecryption=True)
    except ClientError as exc:
        return skipped(str(exc.response.get("Error", {}).get("Code") or "refused"), _account_of(session))
    except BotoCoreError as exc:
        return skipped(type(exc).__name__, _account_of(session))
    value = response.get("Parameter", {}).get("Value")
    if not isinstance(value, str) or not value:
        return skipped("the parameter is empty", _account_of(session))
    return value


__all__ = [
    "AMBIENT_AWS_ENV",
    "DEFAULT_REGION",
    "GATE_ENV",
    "GATE_PARAMETER",
    "GATE_PREFIX_ENV",
    "GATE_PROFILE_ENV",
    "HOST_GATE_PREFIXES",
    "HOST_GATE_PROFILES",
    "AmbientSession",
    "GateError",
    "gate_parameter_name",
    "gate_profile",
    "resolve_gate",
]
