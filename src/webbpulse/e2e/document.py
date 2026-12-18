"""Build a product's OpenAPI document offline, with the identity package mounted.

The e2e suite derives its coverage and reachability cases from the product's own OpenAPI
document, built from its app factory at collection time. The `webbpulse.identity` router
mounts its `/api/auth` routes only when `IDENTITY_*` is configured, and building it with a
KMS signer would need AWS credentials, so every product carried its own copy of the
environment that makes the build work offline. This module is that environment, once.

    from webbpulse.e2e import build_openapi_document

    def e2e_openapi_document() -> dict[str, object]:
        return build_openapi_document(build_app, IDENTITY_PASSKEYS_ENABLED="true")

Every value set here only decides which routes the document declares. The deployed
function reads its own environment, and the local signer is refused in production by the
identity settings themselves, so nothing here can reach a real user.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from typing import Any, Final, Protocol

__all__ = [
    "OFFLINE_ENVIRONMENT_SUFFIX",
    "PLACEHOLDER_API_BASE_URL",
    "OpenAPIApp",
    "build_openapi_document",
    "identity_document_environment",
    "identity_document_settings",
]

OFFLINE_ENVIRONMENT_SUFFIX: Final = "-openapi-build"

_UNSUFFIXED_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"local", "test"})

_PRODUCTION_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"production", "prod"})

_PLACEHOLDER_SIGNING_KEY_ARNS: Final = '["arn:aws:kms:us-west-2:000000000000:key/openapi-build-only"]'

_PLACEHOLDER_SEED: Final = "openapi-build-only-not-a-real-key"

_PLACEHOLDER_SECRET_KEY: Final = "e2e-openapi-build-only"

PLACEHOLDER_API_BASE_URL: Final = "https://openapi-build.invalid"


class OpenAPIApp(Protocol):
    """Anything with FastAPI's `openapi()`, which is all the builder asks of an app."""

    def openapi(self) -> Mapping[str, Any]:
        """The application's OpenAPI document.

        Returns:
            The document as a mapping.
        """
        ...


def identity_document_settings(environ: Mapping[str, str] | None = None, /, **overrides: str) -> dict[str, str]:
    """The variables an app factory needs to build its document offline, identity included.

    The issuer and MCP resource URL are derived from `E2E_API_BASE_URL` the way the products'
    Terraform renders them, or from `PLACEHOLDER_API_BASE_URL` when it is unset, as on a
    collection with no environment. `E2E_ISSUER` and `E2E_AUDIENCE` win where they are set. The
    signer is `local`, so the build constructs no KMS client. The identity settings refuse
    the local signer in production, so outside `local` and `test` the identity environment
    carries `OFFLINE_ENVIRONMENT_SUFFIX`; that suffix also lifts the router's own production
    refusal of the ephemeral user routes, so a production document turns them off here to
    describe what production actually serves.

    Product flags, such as passkeys, registration or an OAuth client id, are product
    decisions and come in through `overrides`, which win over every default.

    Args:
        environ: The environment to read `E2E_*` from; `os.environ` when None. Positional
            only, so an override may be named anything.
        **overrides: Variables to set or replace, named as the environment names them.

    Returns:
        The variable names mapped to the values to set.
    """
    source = os.environ if environ is None else environ
    environment = source.get("E2E_ENVIRONMENT", "").strip() or "staging"
    lowered = environment.lower()
    api_base_url = source.get("E2E_API_BASE_URL", "").strip().rstrip("/") or PLACEHOLDER_API_BASE_URL
    issuer = source.get("E2E_ISSUER", "").strip().rstrip("/") or f"{api_base_url}/api/auth"
    audience = source.get("E2E_AUDIENCE", "").strip() or f"e2e-{environment}-api"
    identity_environment = (
        environment if lowered in _UNSUFFIXED_ENVIRONMENTS else f"{environment}{OFFLINE_ENVIRONMENT_SUFFIX}"
    )
    settings = {
        "TESTING": "true",
        "ENABLE_RATE_LIMITING": "false",
        "APP_ENVIRONMENT": environment,
        "SECRET_KEY": source.get("SECRET_KEY", "") or _PLACEHOLDER_SECRET_KEY,
        "IDENTITY_ENVIRONMENT": identity_environment,
        "IDENTITY_ISSUER": issuer,
        "IDENTITY_AUDIENCE": audience,
        "IDENTITY_SIGNING_KEY_ARNS": _PLACEHOLDER_SIGNING_KEY_ARNS,
        "IDENTITY_SIGNER": "local",
        "IDENTITY_LOCAL_SIGNER_SEED": _PLACEHOLDER_SEED,
        "IDENTITY_EPHEMERAL_USERS_ENABLED": "false" if lowered in _PRODUCTION_ENVIRONMENTS else "true",
        "IDENTITY_OAUTH_REDIRECT_URIS": f'["{issuer}/oauth/callback"]',
        "IDENTITY_MCP_RESOURCE_URL": source.get("E2E_MCP_RESOURCE_URL", "").strip() or f"{api_base_url}/api/mcp",
    }
    settings.update(overrides)
    return settings


@contextmanager
def identity_document_environment(
    environ: MutableMapping[str, str] | None = None,
    /,
    **overrides: str,
) -> Iterator[dict[str, str]]:
    """Set the offline document variables for the block, restoring every one of them after.

    A variable that was unset before the block is removed again afterwards, and one that
    was set gets its old value back, so building a document at collection leaves nothing
    behind for the tests that run later.

    Args:
        environ: The environment to read and write; `os.environ` when None. Positional
            only, so an override may be named anything.
        **overrides: Variables to set or replace, as `identity_document_settings` takes them.

    Yields:
        The variables that were set for the block.
    """
    target = os.environ if environ is None else environ
    settings = identity_document_settings(target, **overrides)
    previous = {name: target.get(name) for name in settings}
    target.update(settings)
    try:
        yield settings
    finally:
        for name, value in previous.items():
            if value is None:
                target.pop(name, None)
            else:
                target[name] = value


def build_openapi_document(app_factory: Callable[[], OpenAPIApp], **overrides: str) -> dict[str, Any]:
    """Build the product's OpenAPI document offline, with no AWS call.

    Args:
        app_factory: The product's app factory, called inside the offline environment.
        **overrides: Variables to set or replace, as `identity_document_settings` takes them.

    Returns:
        A copy of the app's OpenAPI document.
    """
    with identity_document_environment(None, **overrides):
        return dict(app_factory().openapi())
