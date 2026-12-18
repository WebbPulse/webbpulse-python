"""Tests for the web-only mode, which lets a frontend-only product use the shared fixtures.

A product with no API opts in with `E2E_WEB_ONLY` and leaves `E2E_API_BASE_URL` empty. The
contract is that the parse then asks for none of the API's variables, that an empty base URL
without the opt-in is a missing variable rather than an inferred web-only run, that every
fixture that needs the API skips with one reason, and that `gate_cookies` still mints, so the
product needs no hand-rolled copy of it.
"""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from webbpulse.e2e import (
    LOCAL_ENVIRONMENT,
    WEB_ONLY,
    WEB_ONLY_REASON,
    E2EEnvironment,
    MissingEnvironment,
    access_log,
    anon,
    gate_headers,
    gateway_authorizers,
    openapi_document,
)

pytest_plugins = ["pytester"]

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

WEB_ONLY_RUN: Mapping[str, str] = {
    "E2E_ENVIRONMENT": "staging",
    "E2E_WEB_BASE_URL": "https://staging.example.com/",
    "E2E_AWS_REGION": "us-west-2",
    WEB_ONLY: "true",
}

WEB_GATE: Mapping[str, str] = {
    "E2E_GATE_SIGNING_KEY_SSM_PARAMETER": "/example/access-gate/signing-private-key",
    "E2E_GATE_KEY_PAIR_ID": "K2EXAMPLE",
    "E2E_GATE_COOKIE_DOMAIN": "staging.example.com",
}


class Refusing:
    """A `pytest.FixtureRequest` stand-in that fails on any lazily requested fixture."""

    @staticmethod
    def getfixturevalue(name: str) -> object:
        """Refuse, because a web-only fixture must skip before asking for anything.

        Args:
            name: The fixture asked for.

        Raises:
            AssertionError: Always.
        """
        msg = f"a web-only fixture asked for {name} instead of skipping"
        raise AssertionError(msg)


class TestEnvironmentParsing:
    """Tests for reading a web-only environment."""

    def test_the_web_variables_alone_parse(self) -> None:
        """No API base URL, API id, access log group, run id or user is asked for."""
        env = E2EEnvironment.from_environ(WEB_ONLY_RUN)
        assert env.is_web_only
        assert env.api_base_url == ""
        assert env.api_id == ""
        assert env.access_log_group == ""
        assert env.run_id == ""
        assert env.web_base_url == "https://staging.example.com"

    def test_a_blank_base_url_is_web_only_too(self) -> None:
        """The reusable workflow passes an unset input as an empty string."""
        assert E2EEnvironment.from_environ({**WEB_ONLY_RUN, "E2E_API_BASE_URL": "  "}).is_web_only

    @pytest.mark.parametrize("value", ["", "false", "0"])
    def test_an_empty_base_url_without_the_opt_in_is_refused(self, value: str) -> None:
        """A staging run that lost its base URL must fail, not skip every API case.

        Args:
            value: What `E2E_WEB_ONLY` holds, none of which opts in.
        """
        with pytest.raises(MissingEnvironment) as error:
            E2EEnvironment.from_environ({**WEB_ONLY_RUN, WEB_ONLY: value})
        assert "E2E_API_BASE_URL" in str(error.value)
        assert WEB_ONLY in str(error.value)

    def test_an_unset_opt_in_is_refused_too(self) -> None:
        """Leaving the variable out entirely is the same as leaving it false."""
        no_opt_in = {name: value for name, value in WEB_ONLY_RUN.items() if name != WEB_ONLY}
        with pytest.raises(MissingEnvironment, match="E2E_API_BASE_URL"):
            E2EEnvironment.from_environ(no_opt_in)

    def test_the_opt_in_with_a_base_url_is_refused(self) -> None:
        """A base URL alongside the opt-in is an API product, whose API cases must run."""
        with pytest.raises(MissingEnvironment, match=WEB_ONLY):
            E2EEnvironment.from_environ({**WEB_ONLY_RUN, "E2E_API_BASE_URL": "https://api.staging.example.com"})

    def test_a_run_id_is_kept_where_given(self) -> None:
        """The workflow sets one for every run, and the resource prefix still carries it."""
        env = E2EEnvironment.from_environ({**WEB_ONLY_RUN, "E2E_RUN_ID": "123-1"})
        assert env.resource_prefix == "e2e-123-1-"

    def test_it_signs_in_as_nobody(self) -> None:
        """Sign in goes through the API, so a web-only run has no session to make."""
        assert not E2EEnvironment.from_environ(WEB_ONLY_RUN).signs_in

    def test_minting_is_off_and_asks_for_no_kms_variables(self) -> None:
        """Minting signs API tokens, so the flag cannot turn it on without an API."""
        env = E2EEnvironment.from_environ({**WEB_ONLY_RUN, "E2E_MINT_ENABLED": "true"})
        assert not env.mint_enabled

    def test_the_rest_of_the_required_set_is_still_required(self) -> None:
        """Dropping the API names must not drop the web origin or the region."""
        with pytest.raises(MissingEnvironment) as error:
            E2EEnvironment.from_environ({"E2E_ENVIRONMENT": "staging", WEB_ONLY: "true"})
        assert "E2E_WEB_BASE_URL" in str(error.value)
        assert "E2E_AWS_REGION" in str(error.value)
        assert "E2E_API_BASE_URL" not in str(error.value)

    @pytest.mark.parametrize("name", ["E2E_API_ID", "E2E_ACCESS_LOG_GROUP"])
    def test_a_stray_api_variable_is_refused(self, name: str) -> None:
        """An API product that forgot its base URL must fail, not skip every API case.

        Args:
            name: The API variable left set.
        """
        with pytest.raises(MissingEnvironment, match=name):
            E2EEnvironment.from_environ({**WEB_ONLY_RUN, name: "abc123"})

    def test_the_web_gate_rule_is_unchanged(self) -> None:
        """The three gate variables are still all set or all empty."""
        partial = {**WEB_ONLY_RUN, "E2E_GATE_KEY_PAIR_ID": "K2EXAMPLE"}
        with pytest.raises(MissingEnvironment, match="set together"):
            E2EEnvironment.from_environ(partial)

    def test_the_web_gate_parses(self) -> None:
        """A gated web-only stage carries its gate like any other."""
        assert E2EEnvironment.from_environ({**WEB_ONLY_RUN, **WEB_GATE}).has_web_gate

    def test_a_local_stack_refuses_the_opt_in(self) -> None:
        """A local stack is built from the product's own backend, so it always has an API."""
        local = {**WEB_ONLY_RUN, "E2E_ENVIRONMENT": LOCAL_ENVIRONMENT, "E2E_RUN_ID": "1"}
        with pytest.raises(MissingEnvironment, match="local stack"):
            E2EEnvironment.from_environ(local)

    def test_an_api_product_is_not_web_only(self) -> None:
        """A base URL makes the run the ordinary kind."""
        complete = {
            "E2E_ENVIRONMENT": "staging",
            "E2E_WEB_BASE_URL": "https://staging.example.com/",
            "E2E_AWS_REGION": "us-west-2",
            "E2E_API_BASE_URL": "https://api.staging.example.com",
            "E2E_API_ID": "abc123",
            "E2E_ACCESS_LOG_GROUP": "/aws/apigateway/example",
            "E2E_RUN_ID": "1",
            "E2E_READ_ONLY": "true",
        }
        assert not E2EEnvironment.from_environ(complete).is_web_only


class TestApiFixturesSkip:
    """Tests that each API fixture skips with the web-only reason and builds nothing."""

    @pytest.mark.parametrize(
        "fixture",
        [gate_headers, gateway_authorizers, access_log],
        ids=["gate_headers", "gateway_authorizers", "access_log"],
    )
    def test_it_skips_before_building_a_client(self, fixture: object) -> None:
        """No SSM, API Gateway or CloudWatch client is built for a product with no API.

        Args:
            fixture: The fixture under test.
        """
        wrapped = fixture.__wrapped__  # type: ignore[attr-defined]
        with pytest.raises(pytest.skip.Exception, match="web-only"):
            wrapped(E2EEnvironment.from_environ(WEB_ONLY_RUN), Refusing())

    def test_the_anonymous_client_skips(self) -> None:
        """Every signed-in and API case hangs off `anon`, so they all skip with it."""
        client = anon.__wrapped__(E2EEnvironment.from_environ(WEB_ONLY_RUN), {}, Refusing())  # type: ignore[attr-defined]
        with pytest.raises(pytest.skip.Exception, match="web-only"):
            next(client)

    def test_the_default_document_skips_rather_than_failing(self) -> None:
        """A frontend-only product has no document to supply."""
        with pytest.raises(pytest.skip.Exception, match="web-only"):
            openapi_document.__wrapped__(E2EEnvironment.from_environ(WEB_ONLY_RUN))  # type: ignore[attr-defined]

    def test_the_reason_names_the_variable(self) -> None:
        """A skip that does not say why reads as a pass."""
        assert WEB_ONLY in WEB_ONLY_REASON


WEB_ONLY_CONFTEST = """
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

for _name, _value in {environment}.items():
    os.environ[_name] = _value

pytest_plugins = ["webbpulse.e2e"]

_PEM = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode("ascii")


class _Ssm:
    def get_parameter(self, **kwargs):
        return {"Parameter": {"Value": _PEM}}


class _Session:
    def client(self, name):
        assert name == "ssm", name
        return _Ssm()


@pytest.fixture(scope="session")
def boto3_session():
    return _Session()
"""

WEB_ONLY_CASES = """
from webbpulse.e2e.suite import pytest_generate_tests


def test_gate_cookies_mint(gate_cookies):
    assert gate_cookies is not None
    assert gate_cookies.domain == "staging.example.com"


def test_needs_the_api(anon):
    raise AssertionError("ran without an API")


def test_needs_a_session(api):
    raise AssertionError("signed in without an API")


def test_needs_the_gateway(gateway_routes):
    raise AssertionError("read a gateway that does not exist")


def test_operation_case(operation):
    raise AssertionError("parametrised from a document that does not exist")


def test_live_route_case(live_route):
    raise AssertionError("parametrised from a gateway that does not exist")
"""


def _outcomes(result: pytest.RunResult) -> dict[str, str]:
    """Each test's outcome by name, read from a verbose run.

    Args:
        result: The pytester run.

    Returns:
        The test name mapped to PASSED, SKIPPED, FAILED or ERROR.
    """
    outcomes: dict[str, str] = {}
    for line in result.outlines:
        if "::" not in line:
            continue
        for outcome in ("PASSED", "SKIPPED", "FAILED", "ERROR"):
            if f" {outcome}" in line:
                name = line.split("::", 1)[1].split(" ", 1)[0].split("[", 1)[0]
                outcomes[name] = outcome
    return outcomes


class TestWebOnlySession:
    """Tests through a real pytest session with the plugin loaded."""

    def _run(self, pytester: pytest.Pytester) -> pytest.RunResult:
        """Run one web-only session with the gate configured.

        Args:
            pytester: The pytester fixture.

        Returns:
            The run's result.
        """
        environment = {**WEB_ONLY_RUN, **WEB_GATE}
        pytester.makeconftest(WEB_ONLY_CONFTEST.replace("{environment}", repr(environment)))
        pytester.makepyfile(test_cases=WEB_ONLY_CASES)
        return pytester.runpytest_inprocess("-p", "no:cacheprovider", "-v", "-rs")

    def test_gate_cookies_mint(self, pytester: pytest.Pytester) -> None:
        """The shared fixture replaces the frontend-only product's hand-minted copy."""
        assert _outcomes(self._run(pytester))["test_gate_cookies_mint"] == "PASSED"

    def test_every_api_case_skips(self, pytester: pytest.Pytester) -> None:
        """Fixtures and parametrised cases alike skip rather than erroring."""
        outcomes = _outcomes(self._run(pytester))
        for name in (
            "test_needs_the_api",
            "test_needs_a_session",
            "test_needs_the_gateway",
            "test_operation_case",
            "test_live_route_case",
        ):
            assert outcomes[name] == "SKIPPED", name

    def test_the_skips_say_why(self, pytester: pytest.Pytester) -> None:
        """The short summary names the web-only reason."""
        self._run(pytester).stdout.fnmatch_lines(["*E2E_WEB_ONLY is set*"])
