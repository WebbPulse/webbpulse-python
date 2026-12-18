"""Route markers for the cross-tenant isolation kit, importable without pytest.

App code marks a route that is not org-scoped with `openapi_extra=isolation_public()` or
`openapi_extra=isolation_exempt(reason)`. The isolation kit in `webbpulse.e2e.isolation` reads
the marker and leaves the route out of its walk. This module imports nothing beyond the
standard library, so route modules in a production image without pytest can use it;
`webbpulse.e2e.isolation` re-exports every name here.
"""

from __future__ import annotations

from typing import Final

__all__ = ["ISOLATION_MARKER", "JsonValue", "isolation_exempt", "isolation_public"]

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None

ISOLATION_MARKER: Final = "x-webbpulse-isolation"
"""The `openapi_extra` key `isolation_public` and `isolation_exempt` set."""


def isolation_public() -> dict[str, JsonValue]:
    """The `openapi_extra` that exempts a public route, such as a health check, from isolation.

    Returns:
        The marker, to pass as `openapi_extra=` or merge into an existing one.
    """
    return {ISOLATION_MARKER: {"public": True}}


def isolation_exempt(reason: str) -> dict[str, JsonValue]:
    """The `openapi_extra` that exempts a route from isolation for a stated reason.

    Args:
        reason: Why the route is not org-scoped, printed in the pytest terminal summary.

    Returns:
        The marker, to pass as `openapi_extra=` or merge into an existing one.

    Raises:
        ValueError: When the reason is blank.
    """
    if not reason.strip():
        msg = "An isolation exemption needs a reason."
        raise ValueError(msg)
    return {ISOLATION_MARKER: {"exempt": reason.strip()}}
