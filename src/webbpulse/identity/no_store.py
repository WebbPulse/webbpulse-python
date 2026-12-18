"""Routes whose every response forbids caching, as RFC 6749 section 5.1 requires of tokens.

A token route registered through `no_store_route` answers with `Cache-Control: no-store`
and `Pragma: no-cache` on every response it sends: the success that carries the tokens,
and every refusal, including the 422 FastAPI renders for an unreadable body and the 429 a
rate limit raises. The headers are added where the response starts, so no return site can
forget them.

Imported only from inside the route-mounting functions, because it needs FastAPI.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, TypedDict, Unpack

from fastapi.routing import APIRoute

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from enum import Enum

    from fastapi import APIRouter
    from fastapi.params import Depends
    from starlette.types import Message, Receive, Scope, Send

NO_STORE_HEADERS: Final[tuple[tuple[bytes, bytes], ...]] = (
    (b"cache-control", b"no-store"),
    (b"pragma", b"no-cache"),
)
"""The raw header pairs every response from a `NoStoreRoute` ends with."""

_REPLACED_HEADERS: Final[frozenset[bytes]] = frozenset(name for name, _ in NO_STORE_HEADERS)


class NoStoreRouteOptions(TypedDict, total=False):
    """The `add_api_route` options a token route may set alongside its path and methods."""

    dependencies: Sequence[Depends]
    include_in_schema: bool
    tags: list[str | Enum]
    summary: str
    response_model: None


class NoStoreRoute(APIRoute):
    """An `APIRoute` whose every response carries `Cache-Control: no-store` and `Pragma: no-cache`.

    Any `Cache-Control` or `Pragma` the endpoint set is replaced, so a route cannot end up
    with two conflicting values.
    """

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Serve the request, adding the no-store headers as the response starts.

        Args:
            scope: The ASGI connection scope.
            receive: The ASGI receive channel.
            send: The ASGI send channel, wrapped before the route writes to it.
        """
        await super().handle(scope, receive, _no_store_send(send))


def _no_store_send(send: Send) -> Send:
    """Wrap an ASGI `send` so the response start carries the no-store headers.

    Args:
        send: The ASGI send channel to wrap.

    Returns:
        A send channel that rewrites `http.response.start` and passes everything else through.
    """

    async def send_no_store(message: Message) -> None:
        """Forward one ASGI message, replacing the caching headers on the response start.

        Args:
            message: The ASGI message the route sent.
        """
        if message["type"] == "http.response.start":
            headers = message.get("headers", ())
            kept = [(name, value) for name, value in headers if name.lower() not in _REPLACED_HEADERS]
            message = {**message, "headers": [*kept, *NO_STORE_HEADERS]}
        await send(message)

    return send_no_store


def no_store_route[EndpointT: Callable[..., object]](
    router: APIRouter,
    path: str,
    *,
    methods: Sequence[str] = ("POST",),
    **options: Unpack[NoStoreRouteOptions],
) -> Callable[[EndpointT], EndpointT]:
    """Register a token route as a `NoStoreRoute`, used as a decorator like `router.post`.

    Args:
        router: The router to add the route to.
        path: The route's full path.
        methods: The HTTP methods it answers.
        **options: The other `add_api_route` options the route sets.

    Returns:
        A decorator that registers the endpoint and returns it unchanged.
    """

    def register(endpoint: EndpointT) -> EndpointT:
        """Add the endpoint to the router as a no-store route.

        Args:
            endpoint: The route's handler.

        Returns:
            The same handler.
        """
        router.add_api_route(path, endpoint, methods=list(methods), route_class_override=NoStoreRoute, **options)
        return endpoint

    return register
