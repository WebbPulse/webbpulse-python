"""Tests for what the `webbpulse.e2e` plugin registers on a product's behalf.

A product's `e2e/test_shared.py` imports the suite's groups and its parametrisation hook,
and nothing else: the suite's session fixtures must resolve through the plugin, however the
product imports the groups. A product's `e2e/conftest.py` imports names from
`webbpulse.e2e` before it lists the plugin, and pytest must still rewrite the asserts in
`webbpulse.e2e` and `webbpulse.testing` rather than warn that it cannot.

The assertion rewriting cases run pytest in a subprocess, because the in-process runner
shares this session's already-imported `webbpulse` modules and could never observe a first
import.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping
from typing import Final

import pytest

from webbpulse.e2e import suite, suite_fixtures

pytest_plugins = ["pytester"]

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

PRODUCT_CONFTEST: Final[str] = """
import os

from webbpulse.e2e import E2EEnvironment, ExpectVisible, Goto, Journey, RouteSpec
from webbpulse.testing import CheckedKey

for _name, _value in {environment}.items():
    os.environ[_name] = _value

for _name in ("E2E_API_ID", "E2E_ACCESS_LOG_GROUP", "E2E_GATE_SSM_PARAMETER", "E2E_MINT_ENABLED"):
    os.environ.pop(_name, None)

pytest_plugins = ["webbpulse.e2e", "webbpulse.testing"]

DOCUMENT = {
    "paths": {
        "/api/health": {"get": {"operationId": "health", "responses": {"200": {}}}},
    }
}


def e2e_openapi_document():
    return DOCUMENT
"""

GROUPS_ONLY: Final[str] = """
from webbpulse.e2e.suite import (
    TestAccessLogHealth,
    TestBrowser,
    TestCoverage,
    TestFrontend,
    TestHygiene,
    TestIdentity,
    TestReachability,
    TestRouteCoverage,
    TestRouteCut,
    pytest_generate_tests,
)
"""

STAR_IMPORT: Final[str] = """
from webbpulse.e2e.suite import *  # noqa: F403
"""

SUITE_FIXTURES: Final[tuple[str, ...]] = (
    "expected_unavailable",
    "route_probes",
    "route_coverage",
    "slashed_routes",
    "uncovered_routes",
)

PLANNED_LOCALLY: Final[tuple[str, ...]] = (
    "expected_unavailable",
    "route_coverage",
    "slashed_routes",
    "uncovered_routes",
)


@pytest.fixture(autouse=True)
def _isolate_the_environment() -> Iterator[None]:
    """Clear every `E2E_*` variable for each test and restore the whole environment after it.

    The inner sessions run in this process and their conftests write `os.environ`
    directly, so without the restore a value one test set would still be there for the
    next test, in this file or in any other file the session runs later.

    Yields:
        Nothing; the test runs with no `E2E_*` variable set.
    """
    saved = dict(os.environ)
    for name in [name for name in os.environ if name.startswith("E2E_")]:
        del os.environ[name]
    yield
    os.environ.clear()
    os.environ.update(saved)


def _conftest() -> str:
    """The product conftest, with the local environment block filled in.

    Returns:
        The conftest source a product would write, pinned to the local environment.
    """
    return PRODUCT_CONFTEST.replace("{environment}", repr(dict(LOCAL)))


def _plan(pytester: pytest.Pytester, test_module: str) -> pytest.RunResult:
    """Plan a run of one product test module under the product conftest, executing nothing.

    Args:
        pytester: The pytester fixture the planned session runs in.
        test_module: The source of the product's `test_shared.py`.

    Returns:
        The finished `--setup-plan` run, for its outcome and output.
    """
    pytester.makeconftest(_conftest())
    pytester.makepyfile(test_shared=test_module)
    return pytester.runpytest_inprocess("-p", "no:cacheprovider", "--setup-plan")


class TestSuiteFixtures:
    """Tests that the suite's fixtures resolve without the product naming them."""

    def test_a_groups_only_module_finds_every_suite_fixture(self, pytester: pytest.Pytester) -> None:
        """No case errors on a missing fixture when only the groups and the hook are imported."""
        result = _plan(pytester, GROUPS_ONLY)
        assert "not found" not in result.stdout.str()
        assert result.ret == pytest.ExitCode.OK

    def test_the_plan_sets_up_the_suite_fixtures(self, pytester: pytest.Pytester) -> None:
        """The fixtures the local groups depend on are planned, so they came from the plugin."""
        output = _plan(pytester, GROUPS_ONLY).stdout.str()
        for name in PLANNED_LOCALLY:
            assert re.search(rf"SETUP +S {name}\b", output), name

    def test_the_plugin_lists_every_suite_fixture(self, pytester: pytest.Pytester) -> None:
        """`pytest --fixtures` shows each fixture as defined by the plugin's fixture module."""
        pytester.makeconftest(_conftest())
        output = pytester.runpytest_inprocess("-p", "no:cacheprovider", "--fixtures").stdout.str()
        for name in SUITE_FIXTURES:
            assert re.search(rf"^{name} \[session scope\] -- .*suite_fixtures\.py", output, re.MULTILINE), name

    def test_a_star_import_still_collects(self, pytester: pytest.Pytester) -> None:
        """A product still on the star import keeps working while it migrates."""
        result = _plan(pytester, STAR_IMPORT)
        assert "not found" not in result.stdout.str()
        assert result.ret == pytest.ExitCode.OK

    def test_the_names_stay_importable_from_the_suite(self) -> None:
        """Products that re-export the fixtures by name keep importing them from `suite`."""
        for name in (*SUITE_FIXTURES, "RouteProbe", "probe_every_route"):
            assert getattr(suite, name) is getattr(suite_fixtures, name)
            assert name in suite.__all__


ASSERTING_CASES: Final[str] = """
from types import SimpleNamespace

import webbpulse.e2e
import webbpulse.e2e.gate
import webbpulse.testing


def test_the_shared_modules_were_rewritten():
    for module in (webbpulse.e2e, webbpulse.e2e.gate, webbpulse.testing):
        assert type(module.__loader__).__name__ == "AssertionRewritingHook", module.__name__


class WrongIdRepository:
    def create(self, user):
        return SimpleNamespace(id="not-the-contract-id")


def test_a_failing_shared_assert():
    webbpulse.testing.assert_users_repository_contract(WrongIdRepository())
"""


class TestAssertionRewriting:
    """Tests that a consumer conftest importing from `webbpulse.e2e` keeps rewriting on."""

    def _run(self, pytester: pytest.Pytester) -> pytest.RunResult:
        """Run the asserting cases in a fresh interpreter under the product conftest.

        Args:
            pytester: The pytester fixture the subprocess session runs in.

        Returns:
            The finished verbose run, for its outcome and output.
        """
        pytester.makeconftest(_conftest())
        pytester.makepyfile(test_rewrite=ASSERTING_CASES)
        return pytester.runpytest_subprocess("-p", "no:cacheprovider", "-v")

    def test_no_rewrite_warning_is_raised(self, pytester: pytest.Pytester) -> None:
        """Importing from the plugin before listing it no longer disables rewriting."""
        result = self._run(pytester)
        assert "PytestAssertRewriteWarning" not in result.stdout.str()

    def test_the_shared_modules_are_rewritten(self, pytester: pytest.Pytester) -> None:
        """`webbpulse.e2e`, its submodules and `webbpulse.testing` all load through the hook."""
        result = self._run(pytester)
        result.stdout.fnmatch_lines(["*test_the_shared_modules_were_rewritten PASSED*"])

    def test_a_failing_shared_assert_shows_introspection(self, pytester: pytest.Pytester) -> None:
        """A plain assert in a shared helper reports the values it compared."""
        result = self._run(pytester)
        result.stdout.fnmatch_lines(["*test_a_failing_shared_assert FAILED*"])
        result.stdout.fnmatch_lines(["E *assert 'not-the-contract-id' == 'contract-1'*"])
