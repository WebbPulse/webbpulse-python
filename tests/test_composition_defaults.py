"""The root, readiness, lifespan, CORS and bundle defaults `build_domain_app` offers.

Each default is opt-in, so the first cases hold that an application built without them is
the one it always was, and the rest pin the bodies Standupless and CarModPicker serve today,
which are what their deploy smoke and frontends read.
"""

from __future__ import annotations

import warnings
from collections.abc import Sequence
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from webbpulse.composition import Domain, build_domain_app, bundle_for
from webbpulse.dynamodb.bundle import RepositoryBundle, RepositoryFactory, RepositoryRegistry
from webbpulse.http import DEFAULT_CORS_ALLOW_HEADERS, DEFAULT_CORS_EXPOSE_HEADERS, create_app, health_router
from webbpulse.ratelimit import DEFAULT_EXEMPT_PATHS, DEFAULT_EXEMPT_PREFIXES

ORIGIN = "https://app.example.com"


class Settings:
    """The attributes `create_app` and `check_secrets` read off a product's settings."""

    def __init__(self, *, environment: str = "local", **extra: Any) -> None:
        """Record the environment, an allowed origin and whatever else a case sets."""
        self.environment = environment
        self.log_level = "INFO"
        self.cors_allow_origins = [ORIGIN]
        self.cors_allow_credentials = True
        for name, value in extra.items():
            setattr(self, name, value)


def notes_router() -> list[APIRouter]:
    """One router serving `GET /notes`."""
    router = APIRouter()

    @router.get("/notes")
    def list_notes() -> dict[str, str]:  # pyright: ignore[reportUnusedFunction]
        """A domain route, to tell the probes apart from the product's own paths."""
        return {"ok": "notes"}

    return [router]


NOTES = Domain(
    name="notes",
    title="Notes API",
    load_routers=notes_router,
    router_prefix="/api/v1",
    requires_secrets=("SECRET_KEY",),
    repositories=("notes",),
    read_repositories=("users",),
)

NOT_READY = {
    "success": False,
    "message": "Service starting; database not ready. Please retry.",
    "error_code": "SERVICE_UNAVAILABLE",
}


class Builder:
    """A repository builder recording nothing but the read-only flag it was given."""

    def __call__(self, *, read_only: bool) -> object:
        """Return a marker carrying the flag."""
        return {"read_only": read_only}


def test_an_application_built_with_no_default_has_only_health() -> None:
    """No `/` and no `/ready` unless asked, and no lifespan runs a check."""
    app = build_domain_app(NOTES, settings=Settings())
    with TestClient(app) as client:
        assert client.get("/").status_code == 404
        assert client.get("/ready").status_code == 404
        assert client.get("/health").json() == {
            "status": "healthy",
            "service": "notes",
            "version": "0.0.0",
            "commit": None,
        }


def test_root_names_the_service_and_points_at_the_probes() -> None:
    """The root body is the one both products serve, built from the service and version."""
    app = build_domain_app(NOTES, include_root=True, service_name="Notes API", version="1.0.0")
    with TestClient(app) as client:
        assert client.get("/").json() == {
            "name": "Notes API",
            "version": "1.0.0",
            "status": "running",
            "docs": "/docs",
            "health": "/health",
        }
        assert client.get("/health").json() == {
            "status": "healthy",
            "service": "Notes API",
            "version": "1.0.0",
            "commit": None,
        }


@pytest.mark.parametrize("result", [True, None])
def test_ready_answers_200_when_the_probe_passes(result: bool | None) -> None:
    """A probe returning `True`, or returning nothing at all, reads as ready."""
    app = build_domain_app(NOTES, readiness=lambda: result)
    with TestClient(app) as client:
        response = client.get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "up"}


def test_ready_answers_503_with_retry_after_when_the_probe_fails() -> None:
    """A probe returning `False` gives the envelope and the two-second retry hint."""
    app = build_domain_app(NOTES, readiness=lambda: False)
    with TestClient(app) as client:
        response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == NOT_READY
    assert response.headers["Retry-After"] == "2"


def test_ready_reads_a_raising_probe_as_not_ready() -> None:
    """A probe that raises is a 503, not a 500, so the caller retries rather than gives up."""

    def unreachable() -> bool:
        """Fail the way a client with no route to DynamoDB fails."""
        msg = "no route to host"
        raise ConnectionError(msg)

    app = build_domain_app(NOTES, readiness=unreachable)
    with TestClient(app) as client:
        response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == NOT_READY


def test_the_probes_stay_out_of_the_openapi_document() -> None:
    """The gateway declares no route key for the probes, so the document does not either."""
    app = build_domain_app(NOTES, readiness=lambda: True, include_root=True)
    with TestClient(app) as client:
        paths = set(client.get("/openapi.json").json()["paths"])
    assert paths == {"/api/v1/notes"}


def test_health_router_serves_ready_and_root_on_its_own() -> None:
    """The router is usable without `create_app`, for an application assembled by hand."""
    app = FastAPI()
    app.include_router(health_router(service="svc", version="2", readiness=lambda: False, include_root=True))
    with TestClient(app) as client:
        assert client.get("/").json()["name"] == "svc"
        assert client.get("/ready").status_code == 503


def test_startup_check_true_runs_check_secrets_against_the_settings() -> None:
    """Outside production a missing key warns at startup rather than refusing to start."""
    app = build_domain_app(NOTES, settings=Settings(SECRET_KEY=""), startup_check=True)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with TestClient(app):
            pass
    assert any("SECRET_KEY is empty" in str(warning.message) for warning in caught)


def test_startup_check_true_refuses_to_start_in_production_without_the_secret() -> None:
    """Strict in production: a secret with no source fails the lifespan."""

    def require_secrets(*names: str) -> None:
        """Refuse every name, as a missing Secrets Manager entry would."""
        msg = f"missing {names}"
        raise LookupError(msg)

    app = build_domain_app(
        NOTES,
        settings=Settings(environment="production", require_secrets=require_secrets),
        startup_check=True,
    )
    with pytest.raises(LookupError, match="SECRET_KEY"), TestClient(app):
        pass


def test_a_callable_check_and_the_startup_hooks_run_in_order_with_the_served_domains() -> None:
    """The check runs first, then each hook, each given the domains the application serves."""
    calls: list[tuple[str, tuple[str, ...]]] = []

    def record(label: str) -> Any:
        """A startup hook appending its label and the served domain names."""

        def hook(domains: Sequence[Domain]) -> None:
            """Record this call."""
            calls.append((label, tuple(domain.name for domain in domains)))

        return hook

    app = build_domain_app(NOTES, startup_check=record("check"), startup=[record("warm"), record("seed")])
    assert calls == []
    with TestClient(app):
        pass
    assert calls == [("check", ("notes",)), ("warm", ("notes",)), ("seed", ("notes",))]


def test_startup_hooks_without_a_check_skip_the_check() -> None:
    """`startup` alone installs the lifespan and runs no secrets check."""
    calls: list[str] = []
    app = build_domain_app(NOTES, startup=[lambda _domains: calls.append("warm")])
    with TestClient(app):
        pass
    assert calls == ["warm"]


def test_startup_check_true_needs_settings() -> None:
    """There is nothing to check the secrets against without settings."""
    with pytest.raises(ValueError, match="settings"):
        build_domain_app(NOTES, startup_check=True)


def test_a_startup_default_and_an_explicit_lifespan_refuse_together() -> None:
    """One of the two would be dropped silently, so the builder refuses instead."""
    with pytest.raises(ValueError, match="lifespan"):
        build_domain_app(NOTES, startup=[lambda _domains: None], lifespan=None)


def test_cors_extras_append_to_the_default_allowed_and_exposed_headers() -> None:
    """A product naming one more header keeps the defaults rather than copying them."""
    app = build_domain_app(
        NOTES,
        settings=Settings(),
        cors_extra_allow_headers=("X-Requested-With", "authorization"),
        cors_extra_expose_headers=("X-Total-Count",),
    )
    with TestClient(app) as client:
        preflight = client.options(
            "/api/v1/notes",
            headers={
                "Origin": ORIGIN,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-Requested-With",
            },
        )
        simple = client.get("/api/v1/notes", headers={"Origin": ORIGIN})
    allowed = [header.strip() for header in preflight.headers["access-control-allow-headers"].split(",")]
    exposed = [header.strip() for header in simple.headers["access-control-expose-headers"].split(",")]
    assert preflight.status_code == 200
    assert [header.lower() for header in allowed].count("authorization") == 1
    assert {header.lower() for header in (*DEFAULT_CORS_ALLOW_HEADERS, "X-Requested-With")} <= {
        header.lower() for header in allowed
    }
    assert exposed == [*DEFAULT_CORS_EXPOSE_HEADERS, "X-Total-Count"]


def test_create_app_exposes_the_default_headers_unchanged() -> None:
    """With no extras the exposed set is exactly the one every product's clients read."""
    app = create_app(cors_allow_origins=[ORIGIN], instrument=False)
    with TestClient(app) as client:
        response = client.get("/health", headers={"Origin": ORIGIN})
    exposed = [header.strip() for header in response.headers["access-control-expose-headers"].split(",")]
    assert exposed == list(DEFAULT_CORS_EXPOSE_HEADERS)


def test_bundle_for_carries_the_declared_repositories_and_reads_only_the_read_ones() -> None:
    """The scope's names, its label and its read-only set reach the registry's bundle."""
    registry = RepositoryRegistry(
        {
            "notes": RepositoryFactory("notes", Builder()),
            "users": RepositoryFactory("users", Builder()),
            "billing": RepositoryFactory("billing", Builder()),
        }
    )
    bundle: RepositoryBundle = bundle_for([NOTES], registry)
    assert bundle.bundle_name == "notes"
    assert bundle.repository_names == ("notes", "users")
    assert bundle.read_only_names == ("users",)


def test_the_exempt_constants_name_the_paths_no_product_counts() -> None:
    """The probes, the root and the OpenAPI document exactly; the docs by subtree."""
    assert DEFAULT_EXEMPT_PATHS == ("/", "/health", "/ready", "/openapi.json")
    assert DEFAULT_EXEMPT_PREFIXES == ("/docs", "/redoc")


@pytest.mark.parametrize(("telemetry_flush", "expected"), [(False, []), (True, ["flush"])])
def test_telemetry_flush_follows_instrumentation_only_when_asked(
    monkeypatch: pytest.MonkeyPatch, *, telemetry_flush: bool, expected: list[str]
) -> None:
    """The flush is installed after `instrument_fastapi`, and only with `telemetry_flush`."""
    calls: list[str] = []
    monkeypatch.setattr("webbpulse.otel.instrument_fastapi", lambda _app: calls.append("instrument"))
    monkeypatch.setattr("webbpulse.otel.install_telemetry_flush", lambda _app: calls.append("flush"))
    build_domain_app(NOTES, instrument=True, telemetry_flush=telemetry_flush)
    assert calls == ["instrument", *expected]
