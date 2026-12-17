"""Tests for the deployed commit sha that `GET /health` reports (PLAT-737)."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from webbpulse.http import health_router

VALID_SHA = "0123456789abcdef0123456789abcdef01234567"


def _health_body() -> dict[str, object]:
    """Build a fresh app around `health_router` and fetch `/health`.

    Returns:
        The decoded `/health` body.
    """
    app = FastAPI()
    app.include_router(health_router(service="svc", version="1.2.3"))
    response = TestClient(app).get("/health")
    assert response.status_code == 200
    body: dict[str, object] = response.json()
    return body


def test_valid_sha_is_reported_as_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 40-character lowercase hex sha appears as `commit`, beside the unchanged `version`."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", VALID_SHA)
    assert _health_body() == {"status": "healthy", "service": "svc", "version": "1.2.3", "commit": VALID_SHA}


def test_unset_variable_leaves_the_body_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without the variable the body is exactly the pre-existing one, with no `commit` key."""
    monkeypatch.delenv("DEPLOY_COMMIT_SHA", raising=False)
    app = FastAPI()
    app.include_router(health_router(service="svc", version="1.2.3"))
    response = TestClient(app).get("/health")
    assert response.content == b'{"status":"healthy","service":"svc","version":"1.2.3"}'


@pytest.mark.parametrize(
    "value",
    [
        "",
        VALID_SHA[:-1],
        VALID_SHA + "0",
        VALID_SHA[:-1] + "g",
        VALID_SHA.upper(),
        "ABCDEF" + VALID_SHA[6:],
        f" {VALID_SHA}",
        f"{VALID_SHA}\n",
        "1.2.3",
    ],
)
def test_malformed_value_is_omitted(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """Wrong length, non-hex, uppercase or padded values leave `commit` out and `version` alone."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", value)
    assert _health_body() == {"status": "healthy", "service": "svc", "version": "1.2.3"}


def test_sha_is_read_when_the_router_is_built(monkeypatch: pytest.MonkeyPatch) -> None:
    """Changing the variable after the router is built does not change what `/health` reports."""
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", VALID_SHA)
    app = FastAPI()
    app.include_router(health_router(service="svc", version="1.2.3"))
    client = TestClient(app)
    monkeypatch.setenv("DEPLOY_COMMIT_SHA", "f" * 40)
    assert client.get("/health").json()["commit"] == VALID_SHA
    monkeypatch.delenv("DEPLOY_COMMIT_SHA")
    assert client.get("/health").json()["commit"] == VALID_SHA
