"""The FastAPI request dependency for `webbpulse.dynamodb.bundle`.

Kept apart so importing the bundle costs no Starlette import: FastAPI needs the request
annotation at runtime to inject it, and only a process serving HTTP loads this module.
"""

from __future__ import annotations

from starlette.requests import HTTPConnection

from webbpulse.dynamodb.bundle import RepositoryBundle, bound_repositories

__all__ = ["repositories_for"]


def repositories_for(request: HTTPConnection) -> RepositoryBundle:
    """The bundle bound to the application serving `request`.

    Use it as `Depends(repositories_for)`, or call it from code that holds only a request,
    so both see the narrowed bundle rather than an all-carrying default.

    Args:
        request: The HTTP or WebSocket connection being served.

    Returns:
        The bound bundle.

    Raises:
        RepositoriesNotBound: `bind_repositories` never ran for the application.
    """
    return bound_repositories(request.app)
