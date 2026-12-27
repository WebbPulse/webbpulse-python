"""Tests that a failing e2e run reports no credential, in a repr or in a traceback."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from webbpulse.e2e.client import E2EClient
from webbpulse.e2e.isolation import IsolationSeeding, SeededResource
from webbpulse.e2e.journeys import Fill
from webbpulse.e2e.page_budget import ApiCall, PageBudgetHarness

pytest_plugins = ["pytester"]

SECRET: Final[str] = "Sup3r-secret-value"
PASSWORD_VARIABLE: Final[str] = "PLAT994_PASSWORD"
ADMIN_TOKEN_VARIABLE: Final[str] = "PLAT994_ADMIN_TOKEN"
ADMIN_TOKEN: Final[str] = "minted-admin-token-value"

SUITE_ENVIRONMENT: Final[Mapping[str, str]] = {
    "E2E_API_BASE_URL": "http://127.0.0.1:9",
    "E2E_WEB_BASE_URL": "http://127.0.0.1:9",
    "E2E_AWS_REGION": "us-west-2",
    "E2E_API_ID": "abc123",
    "E2E_ACCESS_LOG_GROUP": "/aws/apigateway/example",
    "E2E_RUN_ID": "1234567890-1",
    "E2E_USER_EMAIL": "e2e@example.invalid",
    "E2E_USER_PASSWORD": "not-a-real-password",
    "E2E_READ_ONLY": "true",
}

CONFTEST: Final[str] = """
pytest_plugins = ["webbpulse.e2e"]
"""

FAILING_HELPERS: Final[str] = f"""
import os

import httpx
import pytest

from webbpulse.e2e.client import E2EClient
from webbpulse.e2e.ephemeral import attempt_ephemeral_user
from webbpulse.e2e.identity import login


def refusing_client():
    transport = httpx.MockTransport(lambda request: httpx.Response(500, json={{}}))
    return E2EClient(base_url="https://api.example.invalid", transport=transport, per_minute=0)


@pytest.fixture
def session():
    return login(refusing_client(), "e2e@example.invalid", os.environ["{PASSWORD_VARIABLE}"])


def test_login(session):
    pass


def test_create():
    attempt_ephemeral_user(
        refusing_client(),
        run_id="1",
        admin_token=os.environ["{ADMIN_TOKEN_VARIABLE}"],
        password=os.environ["{PASSWORD_VARIABLE}"],
    )
"""


class LeakyTokenSource:
    """A token source whose own repr shows its token, as a product's dataclass would."""

    def __repr__(self) -> str:
        """Show the token."""
        return SECRET

    def bearer_token(self) -> str:
        """The token to send."""
        return SECRET

    def refresh_for_retry(self, token: str) -> str:
        """The same token again."""
        return token


@pytest.mark.parametrize(
    "holder",
    [
        E2EClient(base_url="https://api.example.invalid", gate_headers={"x-origin-verify": SECRET}),
        E2EClient(base_url="https://api.example.invalid", token=SECRET),
        E2EClient(base_url="https://api.example.invalid", token_source=LeakyTokenSource()),
        Fill(locator="[data-testid=password]", value=SECRET),
        SeededResource(markers=(SECRET,)),
        IsolationSeeding(params={}, bodies={("POST", "/secrets"): {"value": SECRET}}),
        ApiCall(method="GET", url=f"https://api.example.invalid/a?token={SECRET}", start_ms=0, end_ms=1, status=200),
        PageBudgetHarness(include=lambda _method, _path: True, environ={"E2E_USER_PASSWORD": SECRET}),
    ],
    ids=["gate_headers", "token", "token_source", "fill", "markers", "bodies", "url", "environ"],
)
def test_no_secret_reaches_the_repr(holder: object) -> None:
    """Everything the plugin hands a case prints without the secret it holds."""
    assert SECRET not in repr(holder)


@pytest.fixture
def failing_run(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, e2e_environment_isolated: None
) -> pytest.Pytester:
    """A product suite whose credential-taking helpers fail, with the credentials in the environment."""
    monkeypatch.setenv(PASSWORD_VARIABLE, SECRET)
    monkeypatch.setenv(ADMIN_TOKEN_VARIABLE, ADMIN_TOKEN)
    for name, value in SUITE_ENVIRONMENT.items():
        monkeypatch.setenv(name, value)
    pytester.makeconftest(CONFTEST)
    pytester.makepyfile(test_product=FAILING_HELPERS)
    return pytester


def report_of(pytester: pytest.Pytester, *arguments: str) -> str:
    """Run the failing suite and collect everything it reported.

    Args:
        pytester: The pytester fixture holding the suite.
        *arguments: Extra pytest arguments.

    Returns:
        The terminal output followed by the junit file.
    """
    junit = Path(pytester.path) / "e2e-results.xml"
    result = pytester.runpytest_inprocess("-p", "no:cacheprovider", f"--junitxml={junit}", *arguments)
    result.assert_outcomes(errors=1, failed=1)
    return result.stdout.str() + result.stderr.str() + junit.read_text(encoding="utf-8")


@pytest.mark.parametrize("environment", ["staging", "production"])
@pytest.mark.parametrize("arguments", [(), ("--tb=long",), ("--showlocals",), ("--full-trace",)])
def test_a_failing_helper_reports_no_credential(
    failing_run: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, environment: str, arguments: tuple[str, ...]
) -> None:
    """Neither the log nor the junit file shows a credential, whatever detail was asked for."""
    monkeypatch.setenv("E2E_ENVIRONMENT", environment)
    report = report_of(failing_run, *arguments)
    assert "LoginFailed" in report
    assert "answered 500" in report
    assert SECRET not in report
    assert ADMIN_TOKEN not in report


def test_a_run_that_names_no_environment_counts_as_deployed(
    pytester: pytest.Pytester, e2e_environment_isolated: None
) -> None:
    """An unset `E2E_ENVIRONMENT` is a misconfigured run, not proof of a local one."""
    config = pytester.parseconfigure("-p", "webbpulse.e2e", "--showlocals", "--full-trace")
    assert (config.option.tbstyle, config.option.showlocals, config.option.fulltrace) == ("short", False, False)


def test_a_style_that_prints_no_values_is_kept(failing_run: pytest.Pytester, monkeypatch: pytest.MonkeyPatch) -> None:
    """A run asking for one line per failure still gets it."""
    monkeypatch.setenv("E2E_ENVIRONMENT", "staging")
    assert "in login" not in report_of(failing_run, "--tb=line")


def test_a_local_run_keeps_the_long_traceback(failing_run: pytest.Pytester, monkeypatch: pytest.MonkeyPatch) -> None:
    """A local stack's credentials are throwaway, so its reports keep every value."""
    monkeypatch.setenv("E2E_ENVIRONMENT", "local")
    assert SECRET in report_of(failing_run)
