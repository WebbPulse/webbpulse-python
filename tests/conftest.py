"""Shared test configuration.

Loads the package's own fixtures as a pytest plugin and holds every moto test to
DynamoDB's primary key rule. The OS keyring is replaced by keyring's null backend, so no
test can read or write a real credential store. `IDENTITY_ENVIRONMENT` defaults to `local`
for the suite, because an unset identity environment now reads as production; a test of
that default removes it.
"""

from __future__ import annotations

import os
import signal
import tempfile
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from webbpulse.testing import CheckedKey

pytest_plugins = ["webbpulse.testing"]

os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
os.environ.setdefault("IDENTITY_ENVIRONMENT", "local")


@pytest.fixture(autouse=True)
def _primary_keys_only(primary_keys_only: list[CheckedKey]) -> list[CheckedKey]:
    """Refuse any key that is not exactly its table's primary key, as DynamoDB does."""
    return primary_keys_only


@pytest.fixture(autouse=True)
def _signal_handlers_restored() -> Iterator[None]:
    """Put back the handlers of the signals that end a process, whatever a test installed.

    `configure_tracing` leaves a SIGTERM hook in place that ends the process when no other
    handler was installed, so a later test that signals itself would take its worker down.

    Yields:
        Nothing, while the test runs.
    """
    before = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    yield
    for number, handler in before.items():
        if signal.getsignal(number) is not handler:
            signal.signal(number, handler)


@pytest.fixture
def private_temp(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Keep the configuration directories `webbpulse-gh` leaves behind out of the user's own temporary directory.

    Args:
        monkeypatch: The pytest monkeypatch fixture.
        tmp_path_factory: Makes the directory used instead.

    Returns:
        That directory.
    """
    directory = tmp_path_factory.mktemp("private")
    monkeypatch.setattr(tempfile, "tempdir", str(directory))
    return directory


@pytest.fixture(autouse=True, scope="session")
def _cache_home(tmp_path_factory: pytest.TempPathFactory) -> None:
    """Keep device login lock files out of the real user cache directory."""
    os.environ["XDG_CACHE_HOME"] = str(tmp_path_factory.mktemp("cache"))


@pytest.fixture
def e2e_environment_isolated() -> Iterator[None]:
    """Clear every `E2E_*` variable for a test and restore the whole environment after it.

    Tests that run the e2e plugin in-process with `pytester` request this, because the
    inner sessions' conftests write `os.environ` directly, so without the restore a value
    one test set would still be there for the next test, in its file or in any file the
    session runs later.

    Yields:
        Nothing; the test runs with no `E2E_*` variable set.
    """
    saved = dict(os.environ)
    for name in [name for name in os.environ if name.startswith("E2E_")]:
        del os.environ[name]
    yield
    os.environ.clear()
    os.environ.update(saved)
