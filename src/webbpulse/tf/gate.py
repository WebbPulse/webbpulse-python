"""Where `wp-tf` finds the access gate value: `WP_TF_GATE`, else the gate's own SSM parameter.

The access gate module stores the value its CloudFront origin adds as a SecureString at
`/<prefix>/access-gate/origin-verify`, in the account that serves the host. With AWS
credentials that can read it, `wp-tf` needs no gate value by hand. When the environment
names no AWS profile or keys and the host's known profile is configured, that profile is
used for the read, and a read that fails names the profile that can do it. The value is
never printed or logged.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

GATE_ENV = "WP_TF_GATE"
"""An explicit gate value, checked before SSM."""

GATE_PREFIX_ENV = "WP_TF_GATE_PREFIX"
"""The gate's parameter prefix, when the host is not one `HOST_GATE_PREFIXES` knows."""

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
"""The AWS profile whose account holds each WebbPulse Terraform host's gate parameter."""

AMBIENT_CREDENTIAL_ENV = ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID")
"""Variables that mean the caller chose its AWS credentials, so no profile is picked for it."""


class GateError(Exception):
    """An explicitly named gate parameter that could not be read."""


def gate_parameter_name(prefix: str) -> str:
    """The SSM parameter holding the gate value under `prefix`, with or without its slashes."""
    cleaned = prefix.strip().strip("/")
    if not cleaned or any(part in cleaned for part in ("//", " ")):
        msg = "--gate-prefix is a parameter prefix such as webbpulse-terraform-stg"
        raise GateError(msg)
    return GATE_PARAMETER.format(prefix=cleaned)


def gate_profile(host: str, environ: Mapping[str, str], available: Callable[[], Sequence[str]]) -> str | None:
    """The AWS profile to read `host`'s gate with, or None to use the default credential chain.

    Args:
        host: The control plane host.
        environ: The environment, checked for credentials the caller chose itself.
        available: Lists the profiles in the AWS config, called only when one could be picked.

    Returns:
        The host's entry in `HOST_GATE_PROFILES` when the environment chose no profile or
        keys and that profile is configured, otherwise None.
    """
    profile = HOST_GATE_PROFILES.get(host)
    if profile is None or any(environ.get(name, "").strip() for name in AMBIENT_CREDENTIAL_ENV):
        return None
    return profile if profile in available() else None


def _profile_hint(host: str, used: str | None) -> str:
    """Name the AWS profile that can read `host`'s gate, or an empty string for an unknown host."""
    profile = HOST_GATE_PROFILES.get(host)
    if profile is None:
        return ""
    if used == profile:
        return f" (read with AWS profile {profile}; sign in to it with `aws sso login --profile {profile}`)"
    return f" (the parameter is in the account AWS profile {profile} reaches; run with AWS_PROFILE={profile})"


def resolve_gate(
    host: str,
    environ: Mapping[str, str],
    prefix: str | None = None,
    *,
    session_factory: Callable[[], Any] | None = None,
    warn: Callable[[str], None] | None = None,
) -> str:
    """The gate value for `host`, or an empty string when there is none to send.

    `WP_TF_GATE` wins when set. Otherwise the prefix is `prefix` (the `--gate-prefix` flag),
    then `WP_TF_GATE_PREFIX`, then the host's entry in `HOST_GATE_PREFIXES`, and the value is
    read from SSM with decryption. With no `session_factory`, the session uses the profile
    `gate_profile` picks. With no prefix, no boto3 or no AWS credentials the answer is
    empty. A read that fails is raised as `GateError` when the prefix was named explicitly,
    and otherwise passed to `warn` so the call goes on without a gate. Either message names
    the AWS profile that can read a known host's parameter.

    Args:
        host: The control plane host.
        environ: The environment, for `WP_TF_GATE`, `WP_TF_GATE_PREFIX` and the AWS variables.
        prefix: The `--gate-prefix` flag, when given.
        session_factory: Builds the AWS session, in place of a boto3 session on the picked profile.
        warn: Receives the message of a host default's read that failed.

    Returns:
        The gate value, or an empty string when there is none to send.

    Raises:
        GateError: A prefix named explicitly could not be read.
    """
    explicit = environ.get(GATE_ENV, "").strip()
    if explicit:
        return explicit
    named = (prefix or environ.get(GATE_PREFIX_ENV) or "").strip()
    chosen = named or HOST_GATE_PREFIXES.get(host, "")
    if not chosen:
        return ""
    name = gate_parameter_name(chosen)
    used: str | None = None

    def skipped(reason: str) -> str:
        """Refuse an explicit prefix, or warn and go on without a gate."""
        message = f"could not read the access gate value from SSM {name}: {reason}{_profile_hint(host, used)}"
        if named:
            raise GateError(message)
        if warn is not None:
            warn(message)
        return ""

    try:
        import boto3  # noqa: PLC0415
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        return skipped("boto3 is not installed") if named else ""
    try:
        if session_factory is not None:
            session = session_factory()
        else:
            used = gate_profile(host, environ, lambda: boto3.session.Session().available_profiles)
            session = boto3.session.Session(profile_name=used)
        credentials = session.get_credentials()
    except BotoCoreError as exc:
        return skipped(type(exc).__name__)
    if credentials is None:
        return skipped("no AWS credentials") if named else ""
    try:
        client = session.client("ssm", region_name=session.region_name or DEFAULT_REGION)
        response = client.get_parameter(Name=name, WithDecryption=True)
    except ClientError as exc:
        return skipped(str(exc.response.get("Error", {}).get("Code") or "refused"))
    except BotoCoreError as exc:
        return skipped(type(exc).__name__)
    value = response.get("Parameter", {}).get("Value")
    if not isinstance(value, str) or not value:
        return skipped("the parameter is empty")
    return value


__all__ = [
    "AMBIENT_CREDENTIAL_ENV",
    "DEFAULT_REGION",
    "GATE_ENV",
    "GATE_PARAMETER",
    "GATE_PREFIX_ENV",
    "HOST_GATE_PREFIXES",
    "HOST_GATE_PROFILES",
    "GateError",
    "gate_parameter_name",
    "gate_profile",
    "resolve_gate",
]
