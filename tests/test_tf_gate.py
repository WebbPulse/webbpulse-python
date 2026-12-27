"""`wp-tf` access gate value: environment first, then the gate's SSM parameter."""

from __future__ import annotations

import argparse
import io
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import boto3
import httpx
import pytest
from botocore.exceptions import MissingDependencyException
from moto import mock_aws
from pytest import MonkeyPatch

from webbpulse.tf import cli
from webbpulse.tf import client as tf_client
from webbpulse.tf.client import GATE_HEADER
from webbpulse.tf.gate import GateError, gate_parameter_name, gate_profile, resolve_gate

STAGING = "staging.terraform.webbpulse.com"
PROD = "terraform.webbpulse.com"
STAGING_PARAMETER = "/webbpulse-terraform-stg/access-gate/origin-verify"
VALUE = "gate-unit-test-value"
REGION = "us-west-2"
PROD_PROFILE = "WebbPulse-Terraform-Production/AgentToolkit"
STAGING_PROFILE = "WebbPulse-Terraform-Staging/AgentToolkit"
MOTO_ACCOUNT = "123456789012"


def _strip_aws(monkeypatch: MonkeyPatch, tmp_path: Path) -> None:
    """Remove every ambient AWS credential and point the SDK at empty files."""
    for name in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


@pytest.fixture
def aws(monkeypatch: MonkeyPatch, tmp_path: Path) -> Iterator[Any]:
    """Fake credentials under moto, with the staging gate parameter stored; yields the SSM client."""
    _strip_aws(monkeypatch, tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        ssm = boto3.client("ssm", region_name=REGION)
        ssm.put_parameter(Name=STAGING_PARAMETER, Value=VALUE, Type="SecureString")
        yield ssm


def test_environment_wins_without_reading_ssm(aws: Any) -> None:
    """A set `WP_TF_GATE` is used as is, even when SSM holds another value."""

    def refuse(profile: str | None) -> Any:
        msg = f"SSM was read with {profile}"
        raise AssertionError(msg)

    assert resolve_gate(STAGING, {"WP_TF_GATE": " from-env "}, session_factory=refuse) == "from-env"


def test_blank_environment_falls_through_to_ssm(aws: Any) -> None:
    """A blank `WP_TF_GATE` counts as unset."""
    assert resolve_gate(STAGING, {"WP_TF_GATE": "  "}) == VALUE


def test_known_host_reads_its_parameter(aws: Any) -> None:
    """The staging host maps to the staging gate's parameter, read with decryption."""
    assert resolve_gate(STAGING, {}) == VALUE


def test_flag_prefix_beats_environment_and_host(aws: Any) -> None:
    """`--gate-prefix` wins over `WP_TF_GATE_PREFIX`, which wins over the host."""
    aws.put_parameter(Name="/flag/access-gate/origin-verify", Value="flag-value", Type="SecureString")
    aws.put_parameter(Name="/env/access-gate/origin-verify", Value="env-value", Type="SecureString")
    assert resolve_gate(STAGING, {"WP_TF_GATE_PREFIX": "env"}, "/flag/") == "flag-value"
    assert resolve_gate(STAGING, {"WP_TF_GATE_PREFIX": "env"}) == "env-value"


def test_unknown_host_without_a_prefix_sends_no_gate(aws: Any) -> None:
    """A host the tool does not know, with no prefix named, has no gate."""
    assert resolve_gate("terraform.example.test", {}) == ""


def test_missing_credentials_send_no_gate(monkeypatch: MonkeyPatch, tmp_path: Path) -> None:
    """With no AWS credentials, a known host quietly goes on without a gate."""
    _strip_aws(monkeypatch, tmp_path)
    warnings: list[str] = []
    assert resolve_gate(STAGING, {}, warn=warnings.append) == ""
    assert warnings == []


def test_missing_credentials_refuse_an_explicit_prefix(monkeypatch: MonkeyPatch, tmp_path: Path) -> None:
    """A prefix named on purpose that cannot be read is an error, not a silent no gate."""
    _strip_aws(monkeypatch, tmp_path)
    with pytest.raises(GateError, match="no AWS credentials"):
        resolve_gate(STAGING, {}, "webbpulse-terraform-stg")


def test_missing_parameter_warns_for_a_host_default(aws: Any) -> None:
    """A host default whose parameter is absent warns by name and goes on without a gate."""
    warnings: list[str] = []
    assert resolve_gate(PROD, {}, warn=warnings.append) == ""
    assert warnings == [
        "could not read the access gate value from SSM "
        f"/webbpulse-terraform-prod/access-gate/origin-verify with the default AWS credentials, "
        f"account {MOTO_ACCOUNT}: ParameterNotFound; the value is read with the {PROD_PROFILE} profile, "
        f"so set WP_TF_GATE_PROFILE={PROD_PROFILE}"
    ]


def test_missing_parameter_refuses_an_explicit_prefix(aws: Any) -> None:
    """An explicit prefix whose parameter is absent raises `GateError`."""
    with pytest.raises(GateError, match="ParameterNotFound"):
        resolve_gate(STAGING, {"WP_TF_GATE_PREFIX": "absent"})


@pytest.mark.parametrize("prefix", ["", "/", "a b", "a//b"])
def test_prefix_is_checked(prefix: str) -> None:
    """A prefix that cannot name a parameter is refused."""
    with pytest.raises(GateError):
        gate_parameter_name(prefix)


def test_cli_sends_the_ssm_gate_and_never_prints_it(
    aws: Any, tmp_path: Path, monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`wp-tf` reads the gate from SSM for the host, sends it to the API and prints it nowhere."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"items": []})

    real = tf_client.ControlPlane

    def plane(api_url: str, token: str, *, gate: str = "", **_: Any) -> Any:
        return real(api_url, token, gate=gate, transport=httpx.MockTransport(handler))

    monkeypatch.setattr(tf_client, "ControlPlane", plane)
    out, err = io.StringIO(), io.StringIO()
    environ: Mapping[str, str] = {"WP_TF_TOKEN": "wpk_unit", "WP_TF_API_URL": f"https://api.{STAGING}"}
    code = cli.main(["--host", STAGING, "workspaces"], stdout=out, stderr=err, environ=environ, home=tmp_path)
    assert code == 0, err.getvalue()
    assert seen[0].headers[GATE_HEADER] == VALUE
    printed = out.getvalue() + err.getvalue() + "".join(capsys.readouterr())
    assert VALUE not in printed


def test_cli_explicit_prefix_failure_exits_1(aws: Any, tmp_path: Path) -> None:
    """A `--gate-prefix` that cannot be read fails the command before any API call."""
    out, err = io.StringIO(), io.StringIO()
    environ = {"WP_TF_TOKEN": "wpk_unit", "WP_TF_API_URL": f"https://api.{STAGING}"}
    code = cli.main(
        ["--host", STAGING, "--gate-prefix", "absent", "workspaces"],
        stdout=out,
        stderr=err,
        environ=environ,
        home=tmp_path,
    )
    assert code == 1
    assert (
        f"/absent/access-gate/origin-verify with the default AWS credentials, account {MOTO_ACCOUNT}: "
        "ParameterNotFound\n"
    ) in err.getvalue()


def test_parser_takes_gate_prefix() -> None:
    """`--gate-prefix` is a top-level option."""
    args = cli.build_parser().parse_args(["--gate-prefix", "p", "workspaces"])
    assert isinstance(args, argparse.Namespace)
    assert args.gate_prefix == "p"


def test_a_failing_credential_provider_warns_and_goes_on() -> None:
    """A credential provider that raises, such as one missing an optional dependency, is a skipped read."""

    class Broken:
        """A session whose credential chain cannot load."""

        region_name = REGION

        def __init__(self, profile: str | None) -> None:
            """Accept the profile the gate asks for."""
            self.profile = profile

        def get_credentials(self) -> Any:
            """Fail the way the login provider does without botocore[crt]."""
            raise MissingDependencyException(msg="crt")

    warnings: list[str] = []
    assert resolve_gate(STAGING, {}, session_factory=Broken, warn=warnings.append) == ""
    assert warnings and "MissingDependencyException" in warnings[0]
    with pytest.raises(GateError):
        resolve_gate(STAGING, {}, "webbpulse-terraform-stg", session_factory=Broken)


def _ambient(profile: str | None) -> Any:
    """The moto-backed default session, whatever profile was asked for."""
    del profile
    return boto3.session.Session()


@pytest.mark.parametrize(("host", "expected"), [(PROD, PROD_PROFILE), (STAGING, STAGING_PROFILE)])
def test_no_profile_set_defaults_to_the_hosts_agenttoolkit_profile(host: str, expected: str) -> None:
    """With no AWS profile or credentials in the environment, the host's own profile is used."""
    configured = frozenset({PROD_PROFILE, STAGING_PROFILE, "Other/AgentToolkit"})
    assert gate_profile(host, {}, configured=lambda: configured) == (expected, False)


def test_a_host_default_the_machine_lacks_uses_the_default_chain() -> None:
    """A machine that does not define the host's profile, such as CI, keeps boto3's default chain."""
    assert gate_profile(PROD, {}, configured=frozenset) == (None, False)


@pytest.mark.parametrize("variable", ["AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID"])
def test_ambient_aws_settings_stand_the_default_aside(variable: str) -> None:
    """A profile or credentials chosen in the environment are used as they are."""
    configured = frozenset({PROD_PROFILE})
    assert gate_profile(PROD, {variable: "chosen"}, configured=lambda: configured) == (None, False)


def test_flag_and_environment_name_the_profile_explicitly() -> None:
    """`--gate-profile` wins over `WP_TF_GATE_PROFILE`, which wins over `AWS_PROFILE` and the host."""
    environ = {"WP_TF_GATE_PROFILE": "Env/Profile", "AWS_PROFILE": "Ambient/Profile"}
    assert gate_profile(PROD, environ, "Flag/Profile", configured=frozenset) == ("Flag/Profile", True)
    assert gate_profile(PROD, environ, configured=frozenset) == ("Env/Profile", True)


def test_the_read_uses_the_chosen_profile(aws: Any) -> None:
    """The session is built for the host's default profile and the value is read with it."""
    asked: list[str | None] = []

    def session(profile: str | None) -> Any:
        asked.append(profile)
        return _ambient(profile)

    configured = frozenset({STAGING_PROFILE})
    assert resolve_gate(STAGING, {}, session_factory=session, configured_profiles=lambda: configured) == VALUE
    assert asked == [STAGING_PROFILE]


def test_a_failed_read_names_the_profile_and_account(aws: Any) -> None:
    """A host default read with its own profile that fails says which profile and account it used."""
    warnings: list[str] = []
    configured = frozenset({PROD_PROFILE})
    assert (
        resolve_gate(PROD, {}, session_factory=_ambient, configured_profiles=lambda: configured, warn=warnings.append)
        == ""
    )
    assert warnings == [
        "could not read the access gate value from SSM /webbpulse-terraform-prod/access-gate/origin-verify "
        f"with AWS profile {PROD_PROFILE}, account {MOTO_ACCOUNT}: ParameterNotFound"
    ]


def test_an_explicit_profile_that_fails_is_an_error(aws: Any) -> None:
    """A profile named on purpose whose read fails raises, naming the profile, account and the right one."""
    with pytest.raises(GateError) as caught:
        resolve_gate(PROD, {"WP_TF_GATE_PROFILE": "Wrong/Profile"}, session_factory=_ambient)
    message = str(caught.value)
    assert f"with AWS profile Wrong/Profile, account {MOTO_ACCOUNT}: ParameterNotFound" in message
    assert f"set WP_TF_GATE_PROFILE={PROD_PROFILE}" in message


def test_an_undefined_explicit_profile_is_an_error(aws: Any) -> None:
    """A named profile this machine does not define is refused, not silently skipped."""
    with pytest.raises(GateError, match="AWS profile Missing/Profile: ProfileNotFound"):
        resolve_gate(STAGING, {}, profile="Missing/Profile")


def test_parser_takes_gate_profile() -> None:
    """`--gate-profile` is a top-level option."""
    args = cli.build_parser().parse_args(["--gate-profile", "p", "workspaces"])
    assert args.gate_profile == "p"
