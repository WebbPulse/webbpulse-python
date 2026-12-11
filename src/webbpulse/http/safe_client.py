"""Outbound HTTP to user-supplied URLs that cannot be steered into the network.

A URL a customer types, a webhook receiver, an image to import or an identity provider's
issuer, is fetched from inside this estate's own network, which is the textbook server side
request forgery shape. `safe_client` and `async_safe_client` build `httpx` clients that close
it:

- Only `https` URLs are accepted, plus `http` when the caller opts in. A URL carrying
  credentials, a zone id, whitespace or a numeric host that is not a plain IP address
  (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`) is refused before anything resolves.
- The host is resolved once per request and every answer must be a public unicast address.
  One private, loopback, link-local (the instance metadata service included), carrier-grade
  NAT, multicast, reserved or unspecified answer refuses the whole URL. An IPv6 address that
  carries an IPv4 one (mapped, NAT64, 6to4, Teredo, IPv4-compatible) must be public itself and
  so must every address it carries.
- The connection goes to the literal address that was checked, while the `Host` header and the
  TLS server name stay the original host, so a short TTL cannot swap in an internal address
  between the check and the connect and the certificate is still verified against the name.
- Redirects are off by default. With `max_redirects` above zero every hop is resolved, checked
  and pinned again, so a public host cannot bounce the request to a private one.
- The response body is capped at `max_bytes`, read as sent (the clients ask for
  `Accept-Encoding: identity`), and one request, redirects included, has a single wall clock
  `deadline_seconds`, checked before every hop and every body chunk, with no single network
  wait allowed longer than the time left when its hop began.
- Environment proxies are ignored, since a proxy would make the connection somewhere else.

Every refusal is a `SafeHttpError` carrying an `ErrorCategory`, and `classify` maps any error
the clients raise to one, so a sender can keep reporting why a delivery failed.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal
from urllib.parse import urlsplit

import httpx
from anyio import to_thread

__all__ = [
    "DEFAULT_DEADLINE_SECONDS",
    "DEFAULT_MAX_BYTES",
    "AddressVetter",
    "AsyncPinnedAddressTransport",
    "DeadlineExceeded",
    "Destination",
    "ErrorCategory",
    "IPAddress",
    "PinnedAddressTransport",
    "Resolver",
    "ResponseTooLarge",
    "SafeHttpError",
    "UnsafeDestination",
    "async_safe_client",
    "category_for_response",
    "classify",
    "is_public_address",
    "parse_destination",
    "resolve_public",
    "safe_client",
    "system_resolver",
    "vet_url",
]

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type Resolver = Callable[[str, int], Sequence[str]]
"""Resolve a host name and port to every address it answers with."""
type AddressVetter = Callable[[str], Sequence[str]]
"""Check a URL and return the addresses it may be fetched from, or raise to refuse it."""
type HostTransportFactory = Callable[[str], httpx.BaseTransport]
type AsyncHostTransportFactory = Callable[[str], httpx.AsyncBaseTransport]
type Clock = Callable[[], float]
type Scheme = Literal["http", "https"]
type DestinationCategory = Literal["invalid_url", "non_public", "dns_failure"]
type ErrorCategory = Literal[
    "invalid_url",
    "non_public",
    "dns_failure",
    "timeout",
    "too_large",
    "connection_failed",
    "tls_error",
    "redirect_refused",
    "http_error",
]
"""Why an outbound request failed, stable enough to store as a delivery status."""

DEFAULT_MAX_BYTES: Final = 1_048_576
"""The default response body cap, one MiB."""

DEFAULT_DEADLINE_SECONDS: Final = 10.0
"""The default wall clock budget for one request, every redirect hop included."""

_DEFAULT_PORTS: Final[Mapping[Scheme, int]] = {"http": 80, "https": 443}
_NAT64_NETWORKS: Final = (ipaddress.IPv6Network("64:ff9b::/96"), ipaddress.IPv6Network("64:ff9b:1::/48"))
_IPV4_COMPATIBLE: Final = ipaddress.IPv6Network("::/96")
_NUMERIC_LABEL: Final = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)")
_DEADLINE_KEY: Final = "webbpulse.deadline"


class SafeHttpError(httpx.RequestError):
    """A request the safe clients refused or cut short, with the category of why.

    It is an `httpx.RequestError`, so code that already catches `httpx.HTTPError` catches it.

    Attributes:
        category: Why the request failed.
    """

    def __init__(self, message: str, *, category: ErrorCategory, request: httpx.Request | None = None) -> None:
        """Record the message, the category and the request it concerns.

        Args:
            message: A sentence safe to log; it never quotes the URL.
            category: Why the request failed.
            request: The request concerned, when there is one.
        """
        super().__init__(message, request=request)
        self.category: ErrorCategory = category


class UnsafeDestination(SafeHttpError):
    """A URL or address the clients will not send to: `invalid_url`, `non_public` or `dns_failure`."""

    def __init__(self, message: str, *, category: DestinationCategory, request: httpx.Request | None = None) -> None:
        """Record why the destination was refused.

        Args:
            message: A sentence safe to log; it never quotes the URL.
            category: `invalid_url`, `non_public` or `dns_failure`.
            request: The request concerned, when there is one.
        """
        super().__init__(message, category=category, request=request)


class ResponseTooLarge(SafeHttpError):
    """A response body longer than the client's `max_bytes`."""

    def __init__(self, message: str, *, request: httpx.Request | None = None) -> None:
        """Record the refusal under the `too_large` category.

        Args:
            message: A sentence safe to log.
            request: The request concerned, when there is one.
        """
        super().__init__(message, category="too_large", request=request)


class DeadlineExceeded(SafeHttpError, httpx.TimeoutException):
    """A request that ran past the client's wall clock deadline; also an `httpx.TimeoutException`."""

    def __init__(self, message: str, *, request: httpx.Request | None = None) -> None:
        """Record the refusal under the `timeout` category.

        Args:
            message: A sentence safe to log.
            request: The request concerned, when there is one.
        """
        super().__init__(message, category="timeout", request=request)


@dataclass(frozen=True, slots=True)
class Destination:
    """The parts of a checked URL a connection needs.

    Attributes:
        scheme: `http` or `https`.
        host: The lowercased host name or IP literal, without brackets or a trailing dot.
        port: The explicit port, or the scheme's default.
    """

    scheme: Scheme
    host: str
    port: int


def _as_address(value: IPAddress | str) -> IPAddress | None:
    """Parse an address, or return `None` when the text is not one.

    Args:
        value: An address object or its text.

    Returns:
        The address, or `None`.
    """
    if not isinstance(value, str):
        return value
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _embedded_ipv4(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    """Every IPv4 address an IPv6 address carries, where the packet may really end up.

    Args:
        address: The IPv6 address to unwrap.

    Returns:
        The mapped, NAT64, 6to4, Teredo server and client, or IPv4-compatible addresses it
        carries; empty when it carries none.
    """
    if address.ipv4_mapped is not None:
        return (address.ipv4_mapped,)
    low = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if any(address in network for network in _NAT64_NETWORKS):
        return (low,)
    if address.sixtofour is not None:
        return (address.sixtofour,)
    if address.teredo is not None:
        return address.teredo
    if address in _IPV4_COMPATIBLE and int(address) > 1:
        return (low,)
    return ()


def is_public_address(address: IPAddress | str) -> bool:
    """Whether an address is a public unicast address a request may be sent to.

    Private, loopback, link-local, carrier-grade NAT, multicast, reserved, unspecified and
    documentation addresses are not, nor is a scoped IPv6 address. An IPv6 address carrying an
    IPv4 one is public only when it is public itself and so is every address it carries, which
    the interpreter's own rules make false for every 6to4, Teredo and NAT64 address.

    Args:
        address: An address object or its text.

    Returns:
        True only for a public unicast address; False for anything else, unparsable text
        included.
    """
    parsed = _as_address(address)
    if parsed is None:
        return False
    if isinstance(parsed, ipaddress.IPv6Address):
        if parsed.scope_id is not None:
            return False
        if not all(is_public_address(inner) for inner in _embedded_ipv4(parsed)):
            return False
    return bool(
        parsed.is_global
        and not parsed.is_multicast
        and not parsed.is_reserved
        and not parsed.is_unspecified
        and not parsed.is_loopback
        and not parsed.is_link_local
        and not parsed.is_private
    )


def _check_host_name(host: str) -> None:
    """Refuse a host name that is not a plain DNS name a public resolver should answer.

    Args:
        host: The lowercased host, which is not an IP literal.

    Raises:
        UnsafeDestination: `invalid_url` for an empty host, a zone id or a numeric host in a
            form other than a dotted quad; `non_public` for `localhost` and its subdomains.
    """
    if not host or "%" in host or any(character.isspace() for character in host):
        msg = "The URL's host is not valid."
        raise UnsafeDestination(msg, category="invalid_url")
    if _NUMERIC_LABEL.fullmatch(host.rsplit(".", 1)[-1]):
        msg = "The URL's host is a numeric address in a non-standard form."
        raise UnsafeDestination(msg, category="invalid_url")
    if host == "localhost" or host.endswith(".localhost"):
        msg = "The URL must not point at this machine."
        raise UnsafeDestination(msg, category="non_public")


def parse_destination(url: str, *, allow_http: bool = False) -> Destination:
    """Split a URL into scheme, host and port, refusing any unsafe shape before resolving it.

    Args:
        url: The URL as the user supplied it; surrounding whitespace is ignored.
        allow_http: Accept `http` as well as `https`.

    Returns:
        The destination the URL names.

    Raises:
        UnsafeDestination: `invalid_url` for an unparsable URL, another scheme, a missing or
            malformed host, credentials, a bad port or embedded whitespace; `non_public` for a
            literal address that is not public or a `localhost` name.
    """
    text = url.strip()
    if any(character.isspace() or not character.isprintable() for character in text):
        msg = "The URL must not contain whitespace."
        raise UnsafeDestination(msg, category="invalid_url")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        msg = "The URL is not valid."
        raise UnsafeDestination(msg, category="invalid_url") from exc
    scheme = parts.scheme.lower()
    if scheme == "https":
        checked: Scheme = "https"
    elif scheme == "http" and allow_http:
        checked = "http"
    else:
        allowed = "http or https" if allow_http else "https"
        msg = f"The URL must use {allowed}."
        raise UnsafeDestination(msg, category="invalid_url")
    if parts.username is not None or parts.password is not None:
        msg = "The URL must not carry credentials."
        raise UnsafeDestination(msg, category="invalid_url")
    host = (parts.hostname or "").rstrip(".").lower()
    literal = _as_address(host) if "%" not in host else None
    if literal is None:
        _check_host_name(host)
    elif not is_public_address(literal):
        msg = "The URL must not point at a non-public address."
        raise UnsafeDestination(msg, category="non_public")
    return Destination(scheme=checked, host=host, port=port if port is not None else _DEFAULT_PORTS[checked])


def system_resolver(host: str, port: int) -> list[str]:
    """Every address the system resolver gives for a host, in its order, deduplicated.

    Args:
        host: The host name.
        port: The port the connection will use.

    Returns:
        The address texts.

    Raises:
        OSError: The name does not resolve.
    """
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(answer[4][0]) for answer in answers))


def resolve_public(
    host: str, port: int, *, resolver: Resolver | None = None, prefer_ipv4: bool = False
) -> list[IPAddress]:
    """Resolve a host once and return its addresses, provided every one is public.

    One non-public answer refuses the host, so a name cannot mix a public address in to pass.

    Args:
        host: A host name or IP literal.
        port: The port the connection will use.
        resolver: Resolves a name; defaults to `system_resolver`.
        prefer_ipv4: Order IPv4 addresses first, for a network whose IPv6 route is unreliable.

    Returns:
        The addresses to try, in order, deduplicated; never empty.

    Raises:
        UnsafeDestination: `invalid_url` for a malformed host, `non_public` when any address
            is not public, `dns_failure` when the name does not resolve.
    """
    name = host.strip("[]").rstrip(".").lower()
    literal = _as_address(name) if "%" not in name else None
    if literal is not None:
        if not is_public_address(literal):
            msg = "The host is not a public address."
            raise UnsafeDestination(msg, category="non_public")
        return [literal]
    _check_host_name(name)
    try:
        answers = (resolver or system_resolver)(name, port)
    except (OSError, UnicodeError) as exc:
        msg = "The host could not be resolved."
        raise UnsafeDestination(msg, category="dns_failure") from exc
    parsed = [_as_address(answer) for answer in dict.fromkeys(answers)]
    if not parsed:
        msg = "The host could not be resolved."
        raise UnsafeDestination(msg, category="dns_failure")
    addresses: list[IPAddress] = []
    for address in parsed:
        if address is None or not is_public_address(address):
            msg = "The host resolves to a non-public address."
            raise UnsafeDestination(msg, category="non_public")
        addresses.append(address)
    if prefer_ipv4:
        addresses.sort(key=lambda address: address.version)
    return addresses


def vet_url(
    url: str, *, allow_http: bool = False, resolver: Resolver | None = None, prefer_ipv4: bool = False
) -> tuple[str, ...]:
    """Check a URL and return the addresses it may be fetched from.

    This is the `AddressVetter` the safe clients pin every hop through, and the check a
    product runs when a URL is saved; a product that accepts a name whose DNS does not exist
    yet catches the `dns_failure` category there.

    Args:
        url: The URL to check.
        allow_http: Accept `http` as well as `https`.
        resolver: Resolves a name; defaults to `system_resolver`.
        prefer_ipv4: Order IPv4 addresses first.

    Returns:
        The address texts to try, in order; never empty.

    Raises:
        UnsafeDestination: The URL is refused; its category says why.
    """
    destination = parse_destination(url, allow_http=allow_http)
    addresses = resolve_public(destination.host, destination.port, resolver=resolver, prefer_ipv4=prefer_ipv4)
    return tuple(str(address) for address in addresses)


def _pinned_request(request: httpx.Request, address: str, host: str) -> httpx.Request:
    """A copy of a request aimed at one literal address, keeping its `Host` header and SNI.

    Args:
        request: The request as the client built it.
        address: The vetted address to connect to.
        host: The original host, for TLS server name indication.

    Returns:
        The request to hand to the underlying transport.
    """
    return httpx.Request(
        request.method,
        request.url.copy_with(host=address),
        headers=request.headers,
        stream=request.stream,
        extensions={**request.extensions, "sni_hostname": host},
    )


def _default_transport(host: str) -> httpx.BaseTransport:
    """A plain verified transport, one pool per host.

    Args:
        host: The host the pool serves.

    Returns:
        The transport.
    """
    return httpx.HTTPTransport(verify=True, retries=0)


def _default_async_transport(host: str) -> httpx.AsyncBaseTransport:
    """A plain verified async transport, one pool per host.

    Args:
        host: The host the pool serves.

    Returns:
        The transport.
    """
    return httpx.AsyncHTTPTransport(verify=True, retries=0)


class PinnedAddressTransport(httpx.BaseTransport):
    """Send each request to an address `vet` approved for its URL, never to a fresh lookup.

    `vet(url)` raises to refuse the URL, returns the approved IP addresses, or returns none
    for a host the guard trusts outright, which is then reached normally. Every request is
    vetted, each redirect hop included. Each host gets its own connection pool from
    `transport_for_host`, so a connection verified for one name is never reused for another
    that shares its address. When an address refuses the connection the next one is tried.
    """

    def __init__(self, vet: AddressVetter, *, transport_for_host: HostTransportFactory | None = None) -> None:
        """Hold the vetting function and the factory for each host's underlying transport.

        Args:
            vet: Approves a URL's addresses or raises.
            transport_for_host: Builds the underlying transport for one host.
        """
        self._vet = vet
        self._factory: HostTransportFactory = transport_for_host or _default_transport
        self._transports: dict[str, httpx.BaseTransport] = {}
        self._lock = threading.Lock()

    def _transport(self, host: str) -> httpx.BaseTransport:
        """The underlying transport for a host, built on first use.

        Args:
            host: The original host.

        Returns:
            The host's transport.
        """
        with self._lock:
            transport = self._transports.get(host)
            if transport is None:
                transport = self._factory(host)
                self._transports[host] = transport
            return transport

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Vet the URL, then try each approved address in turn until one connects.

        Args:
            request: The request as the client built it.

        Returns:
            The first response an approved address gives.

        Raises:
            httpx.ConnectError: No approved address accepted the connection.
        """
        addresses = list(self._vet(str(request.url)))
        host = request.url.raw_host.decode("ascii")
        transport = self._transport(host)
        if not addresses:
            return transport.handle_request(request)
        failure: httpx.ConnectError | None = None
        for address in addresses:
            try:
                return transport.handle_request(_pinned_request(request, address, host))
            except httpx.ConnectError as exc:
                failure = exc
        raise failure if failure is not None else httpx.ConnectError("No approved address.", request=request)

    def close(self) -> None:
        """Close every host's underlying transport."""
        with self._lock:
            transports = list(self._transports.values())
            self._transports.clear()
        for transport in transports:
            transport.close()


class AsyncPinnedAddressTransport(httpx.AsyncBaseTransport):
    """The async `PinnedAddressTransport`; `vet` runs in a worker thread, since it may resolve."""

    def __init__(self, vet: AddressVetter, *, transport_for_host: AsyncHostTransportFactory | None = None) -> None:
        """Hold the vetting function and the factory for each host's underlying transport.

        Args:
            vet: Approves a URL's addresses or raises.
            transport_for_host: Builds the underlying async transport for one host.
        """
        self._vet = vet
        self._factory: AsyncHostTransportFactory = transport_for_host or _default_async_transport
        self._transports: dict[str, httpx.AsyncBaseTransport] = {}
        self._lock = threading.Lock()

    def _transport(self, host: str) -> httpx.AsyncBaseTransport:
        """The underlying transport for a host, built on first use.

        Args:
            host: The original host.

        Returns:
            The host's transport.
        """
        with self._lock:
            transport = self._transports.get(host)
            if transport is None:
                transport = self._factory(host)
                self._transports[host] = transport
            return transport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Vet the URL off the event loop, then try each approved address until one connects.

        Args:
            request: The request as the client built it.

        Returns:
            The first response an approved address gives.

        Raises:
            httpx.ConnectError: No approved address accepted the connection.
        """
        addresses = list(await to_thread.run_sync(self._vet, str(request.url)))
        host = request.url.raw_host.decode("ascii")
        transport = self._transport(host)
        if not addresses:
            return await transport.handle_async_request(request)
        failure: httpx.ConnectError | None = None
        for address in addresses:
            try:
                return await transport.handle_async_request(_pinned_request(request, address, host))
            except httpx.ConnectError as exc:
                failure = exc
        raise failure if failure is not None else httpx.ConnectError("No approved address.", request=request)

    async def aclose(self) -> None:
        """Close every host's underlying transport."""
        with self._lock:
            transports = list(self._transports.values())
            self._transports.clear()
        for transport in transports:
            await transport.aclose()


@dataclass(frozen=True, slots=True)
class _Limits:
    """The caps one safe client enforces.

    Attributes:
        max_bytes: The most body bytes a response may carry, or `None` for no cap.
        deadline_seconds: The wall clock budget for one request, redirects included.
        clock: The monotonic clock the deadline is measured on.
    """

    max_bytes: int | None
    deadline_seconds: float
    clock: Clock

    def start_hop(self, request: httpx.Request) -> float:
        """Stamp the request's deadline on its first hop and bound this hop's network waits.

        The deadline rides in the request's extensions, which `httpx` carries onto each
        redirect request, so every hop shares the first one's clock.

        Args:
            request: The hop about to be sent.

        Returns:
            The request's deadline on `clock`.

        Raises:
            DeadlineExceeded: The deadline has already passed.
        """
        stamped = request.extensions.get(_DEADLINE_KEY)
        if isinstance(stamped, float):
            deadline = stamped
        else:
            deadline = float(self.clock() + self.deadline_seconds)
            request.extensions[_DEADLINE_KEY] = deadline
        remaining = deadline - self.clock()
        if remaining <= 0:
            msg = "The request ran past its deadline."
            raise DeadlineExceeded(msg, request=request)
        request.extensions["timeout"] = httpx.Timeout(remaining).as_dict()
        return deadline

    def check_length(self, response: httpx.Response, request: httpx.Request) -> None:
        """Refuse a response whose declared length is already over the cap.

        Args:
            response: The response whose headers have arrived.
            request: The request it answers.

        Raises:
            ResponseTooLarge: `Content-Length` exceeds `max_bytes`.
        """
        declared = response.headers.get("content-length", "")
        if self.max_bytes is not None and declared.isdigit() and int(declared) > self.max_bytes:
            msg = "The response is larger than the client allows."
            raise ResponseTooLarge(msg, request=request)

    def check_chunk(self, received: int, deadline: float, request: httpx.Request) -> None:
        """Refuse a body once it passes the cap or the deadline.

        Args:
            received: The body bytes read so far, this chunk included.
            deadline: The request's deadline on `clock`.
            request: The request the body answers.

        Raises:
            DeadlineExceeded: The deadline passed while the body was read.
            ResponseTooLarge: The body passed `max_bytes`.
        """
        if self.clock() > deadline:
            msg = "The request ran past its deadline."
            raise DeadlineExceeded(msg, request=request)
        if self.max_bytes is not None and received > self.max_bytes:
            msg = "The response is larger than the client allows."
            raise ResponseTooLarge(msg, request=request)


class _CappedStream(httpx.SyncByteStream):
    """A response body that stops at the size cap or the deadline."""

    def __init__(self, inner: httpx.SyncByteStream, limits: _Limits, deadline: float, request: httpx.Request) -> None:
        """Wrap a body.

        Args:
            inner: The body as the transport returned it.
            limits: The caps to enforce.
            deadline: The request's deadline.
            request: The request the body answers.
        """
        self._inner = inner
        self._limits = limits
        self._deadline = deadline
        self._request = request

    def __iter__(self) -> Iterator[bytes]:
        """Yield the body's chunks while it stays within the caps.

        Yields:
            Each chunk as read.

        Raises:
            DeadlineExceeded: The deadline passed while the body was read.
            ResponseTooLarge: The body passed the size cap.
        """
        received = 0
        for chunk in self._inner:
            received += len(chunk)
            self._limits.check_chunk(received, self._deadline, self._request)
            yield chunk

    def close(self) -> None:
        """Close the wrapped body."""
        self._inner.close()


class _AsyncCappedStream(httpx.AsyncByteStream):
    """An async response body that stops at the size cap or the deadline."""

    def __init__(self, inner: httpx.AsyncByteStream, limits: _Limits, deadline: float, request: httpx.Request) -> None:
        """Wrap a body.

        Args:
            inner: The body as the transport returned it.
            limits: The caps to enforce.
            deadline: The request's deadline.
            request: The request the body answers.
        """
        self._inner = inner
        self._limits = limits
        self._deadline = deadline
        self._request = request

    async def __aiter__(self) -> AsyncIterator[bytes]:
        """Yield the body's chunks while it stays within the caps.

        Yields:
            Each chunk as read.

        Raises:
            DeadlineExceeded: The deadline passed while the body was read.
            ResponseTooLarge: The body passed the size cap.
        """
        received = 0
        async for chunk in self._inner:
            received += len(chunk)
            self._limits.check_chunk(received, self._deadline, self._request)
            yield chunk

    async def aclose(self) -> None:
        """Close the wrapped body."""
        await self._inner.aclose()


def _sync_body(stream: httpx.SyncByteStream | httpx.AsyncByteStream) -> httpx.SyncByteStream:
    """Return a response body a sync client can read.

    Args:
        stream: The body the inner transport returned.

    Returns:
        The same body, narrowed to a sync stream.

    Raises:
        TypeError: The body is async only.
    """
    if not isinstance(stream, httpx.SyncByteStream):
        msg = "The transport returned an async body to a sync client."
        raise TypeError(msg)
    return stream


def _async_body(stream: httpx.SyncByteStream | httpx.AsyncByteStream) -> httpx.AsyncByteStream:
    """Return a response body an async client can read.

    Args:
        stream: The body the inner transport returned.

    Returns:
        The same body, narrowed to an async stream.

    Raises:
        TypeError: The body is sync only.
    """
    if not isinstance(stream, httpx.AsyncByteStream):
        msg = "The transport returned a sync body to an async client."
        raise TypeError(msg)
    return stream


class _LimitedTransport(httpx.BaseTransport):
    """Enforce the deadline and the size cap around a pinned transport."""

    def __init__(self, inner: httpx.BaseTransport, limits: _Limits) -> None:
        """Hold the transport to wrap and the caps.

        Args:
            inner: The pinned transport.
            limits: The caps to enforce.
        """
        self._inner = inner
        self._limits = limits

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Send one hop within the deadline and wrap its body in the caps.

        Args:
            request: The hop to send.

        Returns:
            The response, with a capped body.

        Raises:
            DeadlineExceeded: The deadline passed before the hop was sent.
            ResponseTooLarge: The declared length is over the cap.
            TypeError: The inner transport returned an async body.
        """
        deadline = self._limits.start_hop(request)
        response = self._inner.handle_request(request)
        stream = response.stream
        try:
            self._limits.check_length(response, request)
            body = _sync_body(stream)
        except BaseException:
            response.close()
            raise
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            stream=_CappedStream(body, self._limits, deadline, request),
            extensions=response.extensions,
        )

    def close(self) -> None:
        """Close the wrapped transport."""
        self._inner.close()


class _AsyncLimitedTransport(httpx.AsyncBaseTransport):
    """Enforce the deadline and the size cap around an async pinned transport."""

    def __init__(self, inner: httpx.AsyncBaseTransport, limits: _Limits) -> None:
        """Hold the transport to wrap and the caps.

        Args:
            inner: The pinned transport.
            limits: The caps to enforce.
        """
        self._inner = inner
        self._limits = limits

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Send one hop within the deadline and wrap its body in the caps.

        Args:
            request: The hop to send.

        Returns:
            The response, with a capped body.

        Raises:
            DeadlineExceeded: The deadline passed before the hop was sent.
            ResponseTooLarge: The declared length is over the cap.
            TypeError: The inner transport returned a sync body.
        """
        deadline = self._limits.start_hop(request)
        response = await self._inner.handle_async_request(request)
        stream = response.stream
        try:
            self._limits.check_length(response, request)
            body = _async_body(stream)
        except BaseException:
            await response.aclose()
            raise
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            stream=_AsyncCappedStream(body, self._limits, deadline, request),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        """Close the wrapped transport."""
        await self._inner.aclose()


def _limits(max_redirects: int, max_bytes: int | None, deadline_seconds: float, clock: Clock) -> _Limits:
    """Validate a client's caps.

    Args:
        max_redirects: The most redirects to follow.
        max_bytes: The body cap, or `None`.
        deadline_seconds: The wall clock budget.
        clock: The monotonic clock.

    Returns:
        The caps.

    Raises:
        ValueError: A cap is negative, or zero where zero would refuse every request.
    """
    if max_redirects < 0:
        msg = "max_redirects must be zero or more."
        raise ValueError(msg)
    if max_bytes is not None and max_bytes <= 0:
        msg = "max_bytes must be positive, or None for no cap."
        raise ValueError(msg)
    if deadline_seconds <= 0:
        msg = "deadline_seconds must be positive."
        raise ValueError(msg)
    return _Limits(max_bytes=max_bytes, deadline_seconds=deadline_seconds, clock=clock)


def _vetter(*, allow_http: bool, resolver: Resolver | None, prefer_ipv4: bool) -> AddressVetter:
    """The vetting function one safe client pins every hop through.

    Args:
        allow_http: Accept `http` as well as `https`.
        resolver: Resolves a name.
        prefer_ipv4: Order IPv4 addresses first.

    Returns:
        A function from URL to approved addresses.
    """

    def vet(url: str) -> tuple[str, ...]:
        """Check one hop's URL.

        Args:
            url: The hop's URL.

        Returns:
            The approved addresses.
        """
        return vet_url(url, allow_http=allow_http, resolver=resolver, prefer_ipv4=prefer_ipv4)

    return vet


def _client_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """The client's default headers: no compression, so the size cap counts real bytes.

    Args:
        headers: Extra default headers from the caller.

    Returns:
        The headers.
    """
    return {"accept-encoding": "identity", **(headers or {})}


def safe_client(
    *,
    allow_http: bool = False,
    max_redirects: int = 0,
    max_bytes: int | None = DEFAULT_MAX_BYTES,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    resolver: Resolver | None = None,
    prefer_ipv4: bool = False,
    headers: Mapping[str, str] | None = None,
    transport_for_host: HostTransportFactory | None = None,
    clock: Clock = time.monotonic,
) -> httpx.Client:
    """An `httpx.Client` for user-supplied URLs that cannot be steered into the network.

    Args:
        allow_http: Accept `http` as well as `https`.
        max_redirects: Redirects to follow, each re-resolved, re-checked and re-pinned. At
            zero a 3xx is returned as itself, unfollowed.
        max_bytes: The most body bytes a response may carry, or `None` for no cap.
        deadline_seconds: The wall clock budget for one request, every hop included.
        resolver: Resolves a name; defaults to `system_resolver`. Tests stub it.
        prefer_ipv4: Try IPv4 addresses first, falling back to IPv6.
        headers: Default headers for every request.
        transport_for_host: Builds the underlying transport for one host; tests pass a mock.
        clock: The monotonic clock the deadline is measured on.

    Returns:
        The client; use it as a context manager so its pools close.

    Raises:
        ValueError: A cap is out of range.
    """
    limits = _limits(max_redirects, max_bytes, deadline_seconds, clock)
    pinned = PinnedAddressTransport(
        _vetter(allow_http=allow_http, resolver=resolver, prefer_ipv4=prefer_ipv4),
        transport_for_host=transport_for_host,
    )
    return httpx.Client(
        transport=_LimitedTransport(pinned, limits),
        follow_redirects=max_redirects > 0,
        max_redirects=max_redirects,
        timeout=deadline_seconds,
        trust_env=False,
        headers=_client_headers(headers),
    )


def async_safe_client(
    *,
    allow_http: bool = False,
    max_redirects: int = 0,
    max_bytes: int | None = DEFAULT_MAX_BYTES,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    resolver: Resolver | None = None,
    prefer_ipv4: bool = False,
    headers: Mapping[str, str] | None = None,
    transport_for_host: AsyncHostTransportFactory | None = None,
    clock: Clock = time.monotonic,
) -> httpx.AsyncClient:
    """The `httpx.AsyncClient` counterpart of `safe_client`, with the same guarantees.

    Args:
        allow_http: Accept `http` as well as `https`.
        max_redirects: Redirects to follow, each re-resolved, re-checked and re-pinned. At
            zero a 3xx is returned as itself, unfollowed.
        max_bytes: The most body bytes a response may carry, or `None` for no cap.
        deadline_seconds: The wall clock budget for one request, every hop included.
        resolver: Resolves a name, in a worker thread; defaults to `system_resolver`.
        prefer_ipv4: Try IPv4 addresses first, falling back to IPv6.
        headers: Default headers for every request.
        transport_for_host: Builds the underlying async transport for one host.
        clock: The monotonic clock the deadline is measured on.

    Returns:
        The client; use it as an async context manager so its pools close.

    Raises:
        ValueError: A cap is out of range.
    """
    limits = _limits(max_redirects, max_bytes, deadline_seconds, clock)
    pinned = AsyncPinnedAddressTransport(
        _vetter(allow_http=allow_http, resolver=resolver, prefer_ipv4=prefer_ipv4),
        transport_for_host=transport_for_host,
    )
    return httpx.AsyncClient(
        transport=_AsyncLimitedTransport(pinned, limits),
        follow_redirects=max_redirects > 0,
        max_redirects=max_redirects,
        timeout=deadline_seconds,
        trust_env=False,
        headers=_client_headers(headers),
    )


def _caused_by_tls(error: BaseException) -> bool:
    """Whether an error, or anything in its cause chain, is a TLS failure.

    Args:
        error: The error to inspect.

    Returns:
        True when an `ssl.SSLError` is in the chain.
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


def classify(error: BaseException) -> ErrorCategory:
    """The category of an error a safe client raised, for a stored delivery status.

    Args:
        error: The error.

    Returns:
        Its own category for a `SafeHttpError`; `timeout`, `redirect_refused`, `tls_error` or
        `connection_failed` for the matching `httpx` errors; `http_error` for anything else,
        a raised `httpx.HTTPStatusError` included.
    """
    if isinstance(error, SafeHttpError):
        return error.category
    if isinstance(error, httpx.TimeoutException):
        return "timeout"
    if isinstance(error, httpx.TooManyRedirects):
        return "redirect_refused"
    if isinstance(error, httpx.TransportError):
        return "tls_error" if _caused_by_tls(error) else "connection_failed"
    return "http_error"


def category_for_response(response: httpx.Response) -> ErrorCategory | None:
    """The failure category a response stands for, or `None` for a 2xx.

    Args:
        response: The response.

    Returns:
        `None` for a 2xx, `redirect_refused` for an unfollowed 3xx, `http_error` otherwise.
    """
    if response.is_success:
        return None
    if response.is_redirect or 300 <= response.status_code < 400:
        return "redirect_refused"
    return "http_error"
