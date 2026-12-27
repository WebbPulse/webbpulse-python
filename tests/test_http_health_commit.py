"""Tests for the deployed commit sha that `GET /health` reports (PLAT-737)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from webbpulse.http import deployed_commit, health_router

if TYPE_CHECKING:
    from pathlib import Path

ENV_SHA = "0123456789abcdef0123456789abcdef01234567"
FILE_SHA = "fedcba9876543210fedcba9876543210fedcba98"
MALFORMED = [
    "",
    ENV_SHA[:-1],
    ENV_SHA + "0",
    ENV_SHA[:-1] + "g",
    ENV_SHA.upper(),
    "ABCDEF" + ENV_SHA[6:],
    f" {ENV_SHA}",
    f"{ENV_SHA}\n",
    "1.2.3",
]


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start every test with neither commit source set."""
    monkeypatch.delenv("DEPLOY_COMMIT_SHA", raising=False)
    monkeypatch.delenv("LAMBDA_TASK_ROOT", raising=False)


def _client() -> TestClient:
    """Build a fresh app around `health_router`.

    Returns:
        A client for the app.
    """
    app = FastAPI()
    app.include_router(health_router(service="svc", version="1.2.3"))
    return TestClient(app)


def _health_body() -> dict[str, object]:
    """Build a fresh app and fetch `/health`.

    Returns:
        The decoded `/health` body.
    """
    response = _client().get("/health")
    assert response.status_code == 200
    body: dict[str, object] = response.json()
    return body


def _expected(commit: str | None) -> dict[str, object]:
    """The `/health` body for a given commit.

    Args:
        commit: The commit the body should report.

    Returns:
        The expected body, with `version` unchanged.
    """
    return {"status": "healthy", "service": "svc", "version": "1.2.3", "commit": commit}


def _write_task_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, contents: str) -> None:
    """Point `LAMBDA_TASK_ROOT` at a directory whose `DEPLOY_COMMIT_SHA` file holds `contents`.

    Args:
        monkeypatch: The test's monkeypatch fixture.
        tmp_path: The directory to use as the task root.
        contents: The file contents.
    """
    (tmp_path / "DEPLOY_COMMIT_SHA").write_text(contents, encoding="utf-8")
    monkeypatch.setenv("LAMBDA_TASK_ROOT", str(tmp_path))


def test_valid_env_sha_is_reported_as_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 40-character lowercase hex sha appears as `commit`, beside the unchanged `version`."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA)
    assert _health_body() == _expected(ENV_SHA)


def test_no_source_reports_null_commit() -> None:
    """With neither source set, `commit` is present and `null`."""
    response = _client().get("/health")
    assert response.content == b'{"status":"healthy","service":"svc","version":"1.2.3","commit":null}'


@pytest.mark.parametrize("value", MALFORMED)
def test_malformed_env_value_reports_null(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """Wrong length, non-hex, uppercase or padded variables give `null` and leave `version` alone."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", value)
    assert _health_body() == _expected(None)


def test_file_only_is_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The task-root file is used, with surrounding whitespace stripped, when no variable is set."""
    _write_task_root(monkeypatch, tmp_path, f"  {FILE_SHA}\n")
    assert _health_body() == _expected(FILE_SHA)


def test_env_wins_over_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A valid variable takes precedence over a valid file."""
    _write_task_root(monkeypatch, tmp_path, FILE_SHA)
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA)
    assert _health_body() == _expected(ENV_SHA)


def test_malformed_env_falls_back_to_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A malformed variable is ignored and the valid file is used."""
    _write_task_root(monkeypatch, tmp_path, FILE_SHA)
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA.upper())
    assert _health_body() == _expected(FILE_SHA)


@pytest.mark.parametrize("contents", ["", FILE_SHA[:-1], FILE_SHA.upper(), FILE_SHA[:-1] + "z", f"{FILE_SHA} x"])
def test_malformed_file_reports_null(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, contents: str) -> None:
    """A file that is not a canonical sha after stripping gives `null`."""
    _write_task_root(monkeypatch, tmp_path, contents)
    assert _health_body() == _expected(None)


def test_missing_file_reports_null(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A task root with no `DEPLOY_COMMIT_SHA` file gives `null`."""
    monkeypatch.setenv("LAMBDA_TASK_ROOT", str(tmp_path))
    assert _health_body() == _expected(None)


def test_unreadable_file_reports_null(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A `DEPLOY_COMMIT_SHA` path that cannot be read as a file gives `null`."""
    (tmp_path / "DEPLOY_COMMIT_SHA").mkdir()
    monkeypatch.setenv("LAMBDA_TASK_ROOT", str(tmp_path))
    assert _health_body() == _expected(None)


def test_unset_task_root_ignores_a_file_in_the_working_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without `LAMBDA_TASK_ROOT` no file is consulted, even one in the working directory."""
    (tmp_path / "DEPLOY_COMMIT_SHA").write_text(FILE_SHA, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert _health_body() == _expected(None)


def test_sha_is_read_when_the_router_is_built(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Changing either source after the router is built does not change what `/health` reports."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA)
    client = _client()
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", "f" * 40)
    assert client.get("/health").json()["commit"] == ENV_SHA
    monkeypatch.delenv("DEPLOY_COMMIT_SHA")
    _write_task_root(monkeypatch, tmp_path, FILE_SHA)
    assert client.get("/health").json()["commit"] == ENV_SHA


def test_deployed_commit_reads_the_env_sha(monkeypatch: pytest.MonkeyPatch) -> None:
    """`deployed_commit` returns a valid `DEPLOY_COMMIT_SHA` for a hand-rolled `/health`."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA)
    assert deployed_commit() == ENV_SHA


def test_deployed_commit_falls_back_to_the_task_root_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A malformed env value falls through to the stripped `$LAMBDA_TASK_ROOT` file."""
    _write_task_root(monkeypatch, tmp_path, f"\n{FILE_SHA}  \n")
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA.upper())
    assert deployed_commit() == FILE_SHA


@pytest.mark.parametrize("value", MALFORMED)
def test_deployed_commit_is_none_without_a_valid_source(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """`deployed_commit` returns `None` when no source holds a valid sha."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", value)
    assert deployed_commit() is None


def test_deployed_commit_rereads_its_sources_on_each_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unlike the router, which resolves once, each call sees the current environment."""
    assert deployed_commit() is None
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA)
    assert deployed_commit() == ENV_SHA


def test_deployed_commit_matches_what_health_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    """The public reader and `GET /health` agree on the commit."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", ENV_SHA)
    assert _client().get("/health").json()["commit"] == deployed_commit()
