"""Tests for the `pytest_e2e_slashed_routes` exemption from the trailing slash check.

Each case runs the shared suite's coverage group in a real pytest session against a local
environment, with a product conftest that declares its operations and its slashed routes,
so the hook, the fixture and the assertions are exercised exactly as a product meets them.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

import pytest

from webbpulse.e2e.coverage import measure_coverage
from webbpulse.e2e.gateway import concrete_path

pytest_plugins = ["pytester"]

pytestmark = pytest.mark.usefixtures("e2e_environment_isolated")

LOCAL: Final[Mapping[str, str]] = {
    "E2E_ENVIRONMENT": "local",
    "E2E_API_BASE_URL": "http://127.0.0.1:8000",
    "E2E_WEB_BASE_URL": "http://127.0.0.1:4173",
    "E2E_AWS_REGION": "us-west-2",
    "E2E_RUN_ID": "1234567890-1",
    "E2E_USER_EMAIL": "e2e@example.invalid",
    "E2E_USER_PASSWORD": "not-a-real-password",
    "E2E_BROWSER": "chromium",
    "E2E_HEADLESS": "true",
    "E2E_READ_ONLY": "true",
}

ENVELOPE: Final[str] = "/api/{project_id}/envelope/"

PRODUCT_CONFTEST: Final[str] = """
import os

import pytest

for _name, _value in {environment}.items():
    os.environ[_name] = _value

for _name in ("E2E_API_ID", "E2E_ACCESS_LOG_GROUP", "E2E_GATE_SSM_PARAMETER", "E2E_MINT_ENABLED"):
    os.environ.pop(_name, None)

pytest_plugins = ["webbpulse.e2e"]

DOCUMENT = {{
    "paths": {{
        "/api/health": {{"get": {{"operationId": "health", "responses": {{"200": {{}}}}}}}},
        "/api/{{project_id}}/envelope/": {{
            "post": {{"operationId": "envelope", "responses": {{"200": {{}}}}}}
        }},
    }}
}}


def e2e_openapi_document():
    return DOCUMENT


@pytest.fixture(scope="session")
def openapi_document():
    return DOCUMENT


def pytest_e2e_slashed_routes(env):
    return {declared}
"""

COVERAGE_GROUP: Final[str] = """
from webbpulse.e2e.suite import TestCoverage, pytest_generate_tests
"""

SLASH_CASE: Final[str] = "test_operation_path_has_no_trailing_slash"

DECLARATION_CASE: Final[str] = "test_slashed_route_declarations_are_live"


def _run(pytester: pytest.Pytester, declared: Mapping[tuple[str, str], str] | None) -> pytest.RunResult:
    """Run the slash cases of the coverage group under a product declaring `declared`.

    Args:
        pytester: The pytester fixture the session runs in.
        declared: What the product's `pytest_e2e_slashed_routes` returns.

    Returns:
        The finished run, for its outcomes and output.
    """
    conftest = PRODUCT_CONFTEST.format(environment=repr(dict(LOCAL)), declared=repr(declared))
    pytester.makeconftest(conftest)
    pytester.makepyfile(test_shared=COVERAGE_GROUP)
    return pytester.runpytest_inprocess("-p", "no:cacheprovider", "-rfs", "-k", f"{SLASH_CASE} or {DECLARATION_CASE}")


class TestSlashExemption:
    """Tests that a declared slashed operation is excused and an undeclared one is not."""

    def test_a_declared_slashed_route_passes(self, pytester: pytest.Pytester) -> None:
        """A slashed operation declared with a reason is skipped with that reason."""
        result = _run(pytester, {("POST", ENVELOPE): "Sentry SDKs post to the slashed path"})
        result.assert_outcomes(passed=2, skipped=1)
        result.stdout.fnmatch_lines(["*Sentry SDKs post to the slashed path*"])

    def test_a_lowercase_method_is_normalised(self, pytester: pytest.Pytester) -> None:
        """A declaration spelling the method in lowercase still excuses the operation."""
        result = _run(pytester, {("post", ENVELOPE): "Sentry SDKs post to the slashed path"})
        result.assert_outcomes(passed=2, skipped=1)
        result.stdout.fnmatch_lines([f"SKIPPED *POST {ENVELOPE} is declared*"])

    def test_an_undeclared_slashed_route_fails(self, pytester: pytest.Pytester) -> None:
        """With no declaration the slashed operation still fails the slash check."""
        result = _run(pytester, None)
        result.assert_outcomes(passed=2, failed=1)
        result.stdout.fnmatch_lines([f"FAILED *{SLASH_CASE}*POST {ENVELOPE}*"])

    def test_an_empty_reason_is_rejected(self, pytester: pytest.Pytester) -> None:
        """A declaration with a blank reason excuses nothing and fails the declaration case."""
        result = _run(pytester, {("POST", ENVELOPE): "  "})
        result.assert_outcomes(passed=1, failed=2)
        result.stdout.fnmatch_lines([f"FAILED *{SLASH_CASE}*POST {ENVELOPE}*", f"FAILED *{DECLARATION_CASE}*"])
        result.stdout.fnmatch_lines(["*carry no reason*"])

    def test_a_declaration_for_an_unserved_operation_is_stale(self, pytester: pytest.Pytester) -> None:
        """Declaring an operation the document does not serve fails loudly."""
        declared = {("POST", ENVELOPE): "Sentry SDKs", ("PUT", "/api/gone/"): "an old SDK path"}
        result = _run(pytester, declared)
        result.assert_outcomes(passed=1, skipped=1, failed=1)
        result.stdout.fnmatch_lines(["*does not serve*", "*PUT /api/gone/*"])

    def test_a_declaration_without_a_slash_is_stale(self, pytester: pytest.Pytester) -> None:
        """Declaring a served path that has no trailing slash fails loudly."""
        declared = {("POST", ENVELOPE): "Sentry SDKs", ("GET", "/api/health"): "no slash to excuse"}
        result = _run(pytester, declared)
        result.assert_outcomes(passed=1, skipped=1, failed=1)
        result.stdout.fnmatch_lines(["*no trailing slash*", "*GET /api/health*"])


class TestSlashedCoverage:
    """Tests that a slashed operation is probed and credited under its slashed path."""

    def test_the_probe_path_keeps_the_trailing_slash(self) -> None:
        """The reachability path for a slashed template ends in a slash."""
        assert concrete_path(ENVELOPE).endswith("/envelope/")

    def test_an_unslashed_probe_path_is_unchanged(self) -> None:
        """Unslashed templates and the root keep their existing probe paths."""
        assert not concrete_path("/api/{id}").endswith("/")
        assert concrete_path("/") == "/"

    def test_the_slashed_probe_covers_the_slashed_operation(self) -> None:
        """Coverage credits the probe to the slashed operation without an allowlist entry."""
        coverage = measure_coverage([("POST", ENVELOPE)], [("POST", concrete_path(ENVELOPE))])
        assert coverage.uncovered == ()
        assert coverage.unmatched == ()
