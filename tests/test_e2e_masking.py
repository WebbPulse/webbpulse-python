"""Tests for masking the suite's own credentials in the GitHub Actions log as they are made.

A value is masked only from the moment the runner reads its `::add-mask::` line, so what is
under test is that each credential is registered where it is created, that the line gets
past pytest's capture from a passing case and from an xdist worker, and that nothing is
written outside GitHub Actions. Every value is made up.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from webbpulse.e2e import identity
from webbpulse.e2e.client import E2EClient
from webbpulse.e2e.ephemeral import attempt_ephemeral_user
from webbpulse.e2e.gate import mint_gate_cookies
from webbpulse.e2e.identity import (
    DEFAULT_LOGIN_PATH,
    DEFAULT_REFRESH_PATH,
    DEFAULT_STEP_UP_PATH,
    IdentitySession,
    login,
    refresh,
    step_up,
)
from webbpulse.e2e.masking import GITHUB_ACTIONS_VARIABLE, mask_in_runner_log, workflow_command_data

pytest_plugins = ["pytester"]

ACCESS = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.synthetic-signature"
REFRESH = "synthetic-refresh-token"
COOKIE = "synthetic-refresh-cookie"


@pytest.fixture
def on_actions(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run as if under GitHub Actions."""
    monkeypatch.setenv(GITHUB_ACTIONS_VARIABLE, "true")


def masked(capfd: pytest.CaptureFixture[str]) -> list[str]:
    """The values masked on standard error since the last read."""
    prefix = "::add-mask::"
    return [line.removeprefix(prefix) for line in capfd.readouterr().err.splitlines() if line.startswith(prefix)]


class TestMaskInRunnerLog:
    """The workflow command itself."""

    @pytest.mark.usefixtures("on_actions")
    def test_each_value_is_masked_on_its_own_line(self, capfd: pytest.CaptureFixture[str]) -> None:
        """Every non-empty value gets one command."""
        mask_in_runner_log("first-secret", "", "second-secret")
        assert masked(capfd) == ["first-secret", "second-secret"]

    @pytest.mark.parametrize("value", ["false", "", None])
    def test_nothing_is_written_outside_actions(
        self, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, value: str | None
    ) -> None:
        """A local run's terminal is left alone."""
        if value is None:
            monkeypatch.delenv(GITHUB_ACTIONS_VARIABLE, raising=False)
        else:
            monkeypatch.setenv(GITHUB_ACTIONS_VARIABLE, value)
        mask_in_runner_log("a-secret-value")
        assert capfd.readouterr().err == ""

    def test_data_is_escaped_so_the_runner_masks_the_exact_value(self) -> None:
        """Percent signs and line breaks are encoded the way the runner decodes them."""
        assert workflow_command_data("a%b\r\nc") == "a%25b%0D%0Ac"

    @pytest.mark.usefixtures("on_actions")
    def test_a_multiline_value_stays_one_command(self, capfd: pytest.CaptureFixture[str]) -> None:
        """A value with a newline cannot end the command early."""
        mask_in_runner_log("line-one\nline-two")
        assert masked(capfd) == ["line-one%0Aline-two"]


MASKING_CONFTEST = """
import os

os.environ.update(
    E2E_ENVIRONMENT="staging",
    E2E_API_BASE_URL="https://api.staging.example.invalid",
    E2E_WEB_BASE_URL="https://www.staging.example.invalid",
    E2E_AWS_REGION="us-west-2",
    E2E_API_ID="abc123",
    E2E_ACCESS_LOG_GROUP="/aws/apigateway/example",
    E2E_USER_EMAIL="e2e@example.invalid",
    E2E_USER_PASSWORD="unused",
    E2E_RUN_ID="run1",
)

pytest_plugins = ["webbpulse.e2e"]
"""

PASSING_CASE = """
from webbpulse.e2e.masking import mask_in_runner_log


def test_masks():
    mask_in_runner_log("inner-secret-value")
"""


class TestPastCapture:
    """The command reaches the runner from a passing case, whose output pytest swallows."""

    @pytest.mark.usefixtures("on_actions")
    @pytest.mark.parametrize("workers", [pytest.param([], id="one-process"), pytest.param(["-n", "2"], id="xdist")])
    def test_a_passing_case_still_masks(self, pytester: pytest.Pytester, workers: list[str]) -> None:
        """The line is on the session's standard error, with capture on."""
        pytester.makeconftest(MASKING_CONFTEST)
        pytester.makepyfile(test_masks=PASSING_CASE)
        result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:randomly", *workers)
        result.assert_outcomes(passed=1)
        assert "::add-mask::inner-secret-value" in result.stderr.str()


def recorder(request: httpx.Request) -> httpx.Response:
    """Answer a sign-in with an access token, a refresh token and a refresh cookie."""
    assert request.url.path == DEFAULT_LOGIN_PATH
    return httpx.Response(
        200,
        json={"access_token": ACCESS, "refresh_token": REFRESH},
        headers={"set-cookie": f"refresh={COOKIE}; Path=/; HttpOnly"},
    )


class TestCredentialsAreMaskedWhenCreated:
    """Each credential the suite makes is masked as it comes into being."""

    @pytest.mark.usefixtures("on_actions")
    def test_a_sign_in_masks_its_tokens_and_cookie(self, capfd: pytest.CaptureFixture[str]) -> None:
        """The access token, refresh token and refresh cookie are all registered."""
        client = E2EClient(
            base_url="https://api.example.invalid", transport=httpx.MockTransport(recorder), per_minute=0
        )
        capfd.readouterr()
        login(client, "e2e@example.invalid", "synthetic-password")
        assert {ACCESS, REFRESH, COOKIE} <= set(masked(capfd))

    @pytest.mark.usefixtures("on_actions")
    def test_a_minted_token_is_masked(self, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
        """The admin token the suite mints is registered before it is returned."""
        from webbpulse.identity import tokens  # noqa: PLC0415

        def signer(*_args: Any) -> object:
            """Stand in for the KMS signer."""
            return object()

        def mint_test_token(*_args: Any, **_kwargs: Any) -> str:
            """Hand back a made-up token."""
            return "synthetic-minted-token"

        monkeypatch.setattr(tokens, "KmsSigner", signer)
        monkeypatch.setattr(tokens, "mint_test_token", mint_test_token)
        token = identity.mint(
            kms_client=object(),
            key_id="alias/example",
            environment="staging",
            issuer="https://issuer.example.invalid",
            audience="example",
            subject="admin",
        )
        assert token == "synthetic-minted-token"
        assert masked(capfd) == ["synthetic-minted-token"]

    @pytest.mark.usefixtures("on_actions")
    def test_an_ephemeral_password_is_masked_before_it_is_sent(self, capfd: pytest.CaptureFixture[str]) -> None:
        """The password is registered even when the create call then fails."""

        class Refusing:
            """A client whose every request fails."""

            def with_token(self, _token: str | None) -> Refusing:
                """Keep refusing with any token."""
                return self

            def post(self, *_args: Any, **_kwargs: Any) -> Any:
                """Fail the create call."""
                msg = "unreachable"
                raise httpx.ConnectError(msg)

            request = post

        with pytest.raises(httpx.ConnectError):
            attempt_ephemeral_user(Refusing(), run_id="run-1", admin_token="admin", password="synthetic-Ephemeral-1!")
        assert "synthetic-Ephemeral-1!" in masked(capfd)


ROTATED_ACCESS = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSIsIm4iOjJ9.synthetic-rotated-signature"
ROTATED_REFRESH = "synthetic-rotated-refresh-token"
ROTATED_COOKIE = "synthetic-rotated-refresh-cookie"
STEPPED_ACCESS = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSIsIm4iOjN9.synthetic-stepped-signature"


def identity_backend(request: httpx.Request) -> httpx.Response:
    """Answer sign-in, a rotating refresh and a step-up, each with a different made-up token."""
    if request.url.path == DEFAULT_REFRESH_PATH:
        return httpx.Response(
            200,
            json={"access_token": ROTATED_ACCESS, "refresh_token": ROTATED_REFRESH},
            headers={"set-cookie": f"refresh={ROTATED_COOKIE}; Path=/; HttpOnly"},
        )
    if request.url.path == DEFAULT_STEP_UP_PATH:
        return httpx.Response(200, json={"access_token": STEPPED_ACCESS})
    return recorder(request)


def signed_in_session() -> IdentitySession:
    """A session signed in against `identity_backend`."""
    client = E2EClient(
        base_url="https://api.example.invalid", transport=httpx.MockTransport(identity_backend), per_minute=0
    )
    return login(client, "e2e@example.invalid", "synthetic-password")


class TestRotatedCredentialsAreMasked:
    """Credentials a refresh or a step-up hands back are masked as they arrive."""

    @pytest.mark.usefixtures("on_actions")
    def test_a_refresh_masks_the_rotated_tokens_and_cookie(self, capfd: pytest.CaptureFixture[str]) -> None:
        """The new access token, the rotated refresh token and the rotated cookie are all registered."""
        session = signed_in_session()
        capfd.readouterr()
        refresh(session)
        assert {ROTATED_ACCESS, ROTATED_REFRESH, ROTATED_COOKIE} <= set(masked(capfd))

    @pytest.mark.usefixtures("on_actions")
    def test_a_step_up_masks_the_stepped_up_token(self, capfd: pytest.CaptureFixture[str]) -> None:
        """The token the step-up route returns is registered, and so is what the refresh after it rotates."""
        session = signed_in_session()
        capfd.readouterr()
        step_up(session, "synthetic-step-up-password")
        assert {STEPPED_ACCESS, ROTATED_ACCESS, ROTATED_REFRESH} <= set(masked(capfd))


class ThrowawayKeySsm:
    """An SSM client that answers every parameter with a signing key made for the test."""

    def get_parameter(self, **_: object) -> dict[str, dict[str, str]]:
        """Answer a fresh unencrypted PEM."""
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return {"Parameter": {"Value": pem.decode("ascii")}}


class TestGateSession:
    """The signed cookies that open the staging gate, which a failed Playwright request prints."""

    @pytest.mark.usefixtures("on_actions")
    def test_minting_masks_the_policy_and_the_signature(self, capfd: pytest.CaptureFixture[str]) -> None:
        """Both signed values are hidden, and the public key id is not.

        The shared workflow passes the key id between jobs, and GitHub drops a job output
        that holds a masked value.
        """
        cookies = mint_gate_cookies(
            ssm_client=ThrowawayKeySsm(),
            parameter_name="/example/access-gate/signing-private-key",
            key_pair_id="KEXAMPLEKEYID",
            domain="staging.example.invalid",
            environment="staging",
        )
        assert masked(capfd) == [cookies.policy, cookies.signature]
