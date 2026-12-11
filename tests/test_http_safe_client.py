"""Tests for the SSRF-safe outbound clients in `webbpulse.http.safe_client`."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
from collections.abc import AsyncIterator, Callable, Iterator, Sequence

import httpx
import pytest

from webbpulse.http.safe_client import (
    DeadlineExceeded,
    PinnedAddressTransport,
    ResponseTooLarge,
    UnsafeDestination,
    async_safe_client,
    category_for_response,
    classify,
    is_public_address,
    parse_destination,
    resolve_public,
    safe_client,
    vet_url,
)

PUBLIC = "93.184.216.34"
SECOND_PUBLIC = "93.184.216.35"
PUBLIC_V6 = "2606:4700::1111"
METADATA = "169.254.169.254"
HOST = "hooks.example.test"
OTHER_HOST = "cdn.example.test"

type Handler = Callable[[httpx.Request], httpx.Response]


def teredo(server: str, client: str) -> str:
    """A Teredo address carrying `server` and the obfuscated `client`.

    Args:
        server: The Teredo server's IPv4 address.
        client: The client's IPv4 address.

    Returns:
        The IPv6 address text.
    """
    value = (0x20010000 << 96) | (int(ipaddress.IPv4Address(server)) << 64)
    value |= int(ipaddress.IPv4Address(client)) ^ 0xFFFFFFFF
    return str(ipaddress.IPv6Address(value))


class ScriptedResolver:
    """A resolver giving each lookup the next scripted answer, recording every lookup."""

    def __init__(self, *answers: Sequence[str]) -> None:
        """Hold the answers in the order lookups receive them.

        Args:
            answers: One answer per lookup; the last repeats once the script runs out.
        """
        self._answers = [list(answer) for answer in answers]
        self.lookups: list[str] = []

    def __call__(self, host: str, port: int) -> list[str]:
        """The next answer.

        Args:
            host: The name looked up.
            port: The port, ignored.

        Returns:
            The scripted addresses.
        """
        self.lookups.append(host)
        if len(self._answers) > 1:
            return self._answers.pop(0)
        return self._answers[0]


class Resolvers:
    """A resolver answering from a fixed table, recording every lookup."""

    def __init__(self, table: dict[str, list[str]]) -> None:
        """Hold the table.

        Args:
            table: Addresses by host name.
        """
        self._table = table
        self.lookups: list[str] = []

    def __call__(self, host: str, port: int) -> list[str]:
        """The table's answer, or a resolution failure.

        Args:
            host: The name looked up.
            port: The port, ignored.

        Returns:
            The addresses.

        Raises:
            OSError: The name is not in the table.
        """
        self.lookups.append(host)
        if host not in self._table:
            msg = "no such host"
            raise OSError(msg)
        return self._table[host]


class Recorder:
    """A mock transport per host that records every request reaching the network."""

    def __init__(self, handler: Handler) -> None:
        """Hold the handler every request is answered by.

        Args:
            handler: Answers each request.
        """
        self._handler = handler
        self.requests: list[httpx.Request] = []

    def _handle(self, request: httpx.Request) -> httpx.Response:
        """Record the request, then answer it.

        Args:
            request: The request as it would reach the network.

        Returns:
            The handler's answer.
        """
        self.requests.append(request)
        return self._handler(request)

    def transport_for_host(self, host: str) -> httpx.BaseTransport:
        """A recording mock transport for one host.

        Args:
            host: The host, ignored.

        Returns:
            The transport.
        """
        return httpx.MockTransport(self._handle)

    def async_transport_for_host(self, host: str) -> httpx.AsyncBaseTransport:
        """A recording async mock transport for one host.

        Args:
            host: The host, ignored.

        Returns:
            The transport.
        """
        return httpx.MockTransport(self._handle)


class FakeClock:
    """A monotonic clock the test moves by hand."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0

    def __call__(self) -> float:
        """The current reading.

        Returns:
            Seconds.
        """
        return self.now


def ok(request: httpx.Request) -> httpx.Response:
    """A plain 200 answer.

    Args:
        request: The request.

    Returns:
        The response.
    """
    return httpx.Response(200, text="ok")


def client_for(recorder: Recorder, resolver: Callable[[str, int], Sequence[str]], **options: object) -> httpx.Client:
    """A safe client whose hosts are the recorder's mocks.

    Args:
        recorder: Receives every request that reaches the network.
        resolver: The stubbed resolver.
        options: Further `safe_client` options.

    Returns:
        The client.
    """
    allow_http = options.get("allow_http", False)
    max_redirects = options.get("max_redirects", 0)
    max_bytes = options.get("max_bytes", 1024)
    assert isinstance(allow_http, bool)
    assert isinstance(max_redirects, int)
    assert max_bytes is None or isinstance(max_bytes, int)
    return safe_client(
        allow_http=allow_http,
        max_redirects=max_redirects,
        max_bytes=max_bytes,
        resolver=resolver,
        transport_for_host=recorder.transport_for_host,
    )


def category_of(error: pytest.ExceptionInfo[UnsafeDestination]) -> str:
    """The category an `UnsafeDestination` carried.

    Args:
        error: The captured error.

    Returns:
        Its category.
    """
    return error.value.category


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "0.0.0.0",
        METADATA,
        "100.64.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "::1",
        "::",
        "fe80::1",
        "fe80::1%eth0",
        "fd00:ec2::254",
        "fc00::1",
        "ff02::1",
        "2001:db8::1",
        "not an address",
    ],
)
def test_private_loopback_link_local_metadata_and_reserved_addresses_are_not_public(address: str) -> None:
    """Every non-public class is refused, the IPv4 and IPv6 metadata endpoints included."""
    assert not is_public_address(address)


@pytest.mark.parametrize(
    "address",
    [
        f"::ffff:{METADATA}",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "2002:5db8:d822::1",
        teredo(PUBLIC, METADATA),
        teredo(METADATA, PUBLIC),
        "::a9fe:a9fe",
        "64:ff9b::5db8:d822",
    ],
)
def test_ipv6_forms_carrying_an_ipv4_address_are_refused(address: str) -> None:
    """Mapped, NAT64, 6to4, Teredo and IPv4-compatible forms never reach a private address."""
    assert not is_public_address(address)


@pytest.mark.parametrize("address", [PUBLIC, PUBLIC_V6, f"::ffff:{PUBLIC}", ipaddress.ip_address(PUBLIC)])
def test_public_unicast_addresses_are_public(address: str | ipaddress.IPv4Address) -> None:
    """A routable address, or one mapped onto a routable IPv4 address, passes."""
    assert is_public_address(address)


@pytest.mark.parametrize(
    "url",
    [
        "https://2130706433/",
        "https://0x7f000001/",
        "https://0x7F.0.0.1/",
        "https://0177.0.0.1/",
        "https://017700000001/",
        "https://127.1/",
        "https://169.254.43518/",
        "https://2852039166/latest/meta-data/",
    ],
)
def test_decimal_octal_and_hex_host_forms_are_refused_before_resolving(url: str) -> None:
    """A numeric host in any form but a dotted quad never reaches the resolver."""
    resolver = ScriptedResolver([PUBLIC])
    with pytest.raises(UnsafeDestination) as error:
        vet_url(url, resolver=resolver)
    assert category_of(error) == "invalid_url"
    assert resolver.lookups == []


@pytest.mark.parametrize(
    "url",
    [
        f"https://{METADATA}/latest/meta-data/",
        f"https://[::ffff:{METADATA}]/",
        "https://[::ffff:a9fe:a9fe]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[::1]:8443/",
        "https://127.0.0.1/",
        "https://localhost/",
        "https://api.localhost/",
    ],
)
def test_literal_and_local_hosts_are_refused_as_non_public(url: str) -> None:
    """An IP literal or `localhost` name pointing inside is refused without a lookup."""
    resolver = ScriptedResolver([PUBLIC])
    with pytest.raises(UnsafeDestination) as error:
        vet_url(url, resolver=resolver)
    assert category_of(error) == "non_public"
    assert resolver.lookups == []


@pytest.mark.parametrize(
    "url",
    [
        f"http://{HOST}/",
        f"ftp://{HOST}/",
        "file:///etc/passwd",
        f"gopher://{HOST}/",
        f"https://user:secret@{HOST}/",
        "https:///path",
        f"https://{HOST}:99999/",
        "https://[fe80::1%25eth0]/",
        f"https://{HOST}/a b",
        "not a url",
    ],
)
def test_unsafe_url_shapes_are_invalid(url: str) -> None:
    """Only https with a plain host and no credentials, zone id or whitespace passes."""
    with pytest.raises(UnsafeDestination) as error:
        parse_destination(url)
    assert category_of(error) == "invalid_url"


def test_http_is_accepted_only_when_allowed() -> None:
    """`allow_http` opens plain http and its default port."""
    destination = parse_destination(f"HTTP://{HOST.upper()}./x", allow_http=True)
    assert (destination.scheme, destination.host, destination.port) == ("http", HOST, 80)
    assert parse_destination(f"https://{HOST}:8443/").port == 8443


def test_one_private_answer_refuses_the_whole_host() -> None:
    """A name cannot mix a public address in to pass the check."""
    with pytest.raises(UnsafeDestination) as error:
        resolve_public(HOST, 443, resolver=ScriptedResolver([PUBLIC, METADATA]))
    assert category_of(error) == "non_public"


def test_a_name_resolving_to_a_mapped_metadata_address_is_refused() -> None:
    """An AAAA answer of `::ffff:169.254.169.254` is judged by the address it carries."""
    with pytest.raises(UnsafeDestination) as error:
        resolve_public(HOST, 443, resolver=ScriptedResolver([f"::ffff:{METADATA}"]))
    assert category_of(error) == "non_public"


@pytest.mark.parametrize("resolver", [Resolvers({}), ScriptedResolver([])])
def test_an_unresolvable_host_is_a_dns_failure(resolver: Callable[[str, int], Sequence[str]]) -> None:
    """A lookup that fails or answers nothing is `dns_failure`, never a connection to nowhere."""
    with pytest.raises(UnsafeDestination) as error:
        resolve_public(HOST, 443, resolver=resolver)
    assert category_of(error) == "dns_failure"


def test_answers_are_deduplicated_and_ipv4_can_come_first() -> None:
    """`prefer_ipv4` orders IPv4 before IPv6 for a network whose IPv6 route is unreliable."""
    answers = [PUBLIC_V6, PUBLIC, PUBLIC_V6, SECOND_PUBLIC]
    natural = resolve_public(HOST, 443, resolver=ScriptedResolver(answers))
    preferred = resolve_public(HOST, 443, resolver=ScriptedResolver(answers), prefer_ipv4=True)
    assert [str(address) for address in natural] == [PUBLIC_V6, PUBLIC, SECOND_PUBLIC]
    assert [str(address) for address in preferred] == [PUBLIC, SECOND_PUBLIC, PUBLIC_V6]


def test_the_request_goes_to_the_vetted_address_with_the_original_host_and_server_name() -> None:
    """The connection target is the IP literal while `Host` and SNI keep the name for TLS."""
    recorder = Recorder(ok)
    with client_for(recorder, ScriptedResolver([PUBLIC])) as client:
        response = client.get(f"https://{HOST}/hook?x=1")
    assert response.text == "ok"
    [sent] = recorder.requests
    assert sent.url.host == PUBLIC
    assert sent.url.path == "/hook"
    assert sent.headers["host"] == HOST
    assert sent.headers["accept-encoding"] == "identity"
    assert sent.extensions["sni_hostname"] == HOST


def test_a_refused_url_never_reaches_the_network() -> None:
    """A decimal-form metadata host raises before any transport sees the request."""
    recorder = Recorder(ok)
    with client_for(recorder, ScriptedResolver([PUBLIC])) as client, pytest.raises(UnsafeDestination) as error:
        client.get("https://2852039166/latest/meta-data/")
    assert category_of(error) == "invalid_url"
    assert recorder.requests == []


def test_dns_rebinding_cannot_swap_the_address_between_check_and_connect() -> None:
    """The host is resolved once per request and the connection goes to that answer.

    The resolver answers public on the first lookup and the metadata address on every later
    one; the request still reaches the public address, because nothing resolves it twice.
    """
    resolver = ScriptedResolver([PUBLIC], [METADATA])
    recorder = Recorder(ok)
    with client_for(recorder, resolver) as client:
        client.get(f"https://{HOST}/hook")
    assert resolver.lookups == [HOST]
    assert [request.url.host for request in recorder.requests] == [PUBLIC]


def test_a_rebound_answer_on_the_next_request_is_refused() -> None:
    """When the second resolution returns a private address, nothing is sent."""
    resolver = ScriptedResolver([PUBLIC], [METADATA])
    recorder = Recorder(ok)
    with client_for(recorder, resolver) as client:
        client.get(f"https://{HOST}/first")
        with pytest.raises(UnsafeDestination) as error:
            client.get(f"https://{HOST}/second")
    assert category_of(error) == "non_public"
    assert [request.url.path for request in recorder.requests] == ["/first"]


def test_a_url_checked_at_save_time_is_checked_again_when_sent() -> None:
    """A product's own `vet_url` at save time does not stand in for the check at send time."""
    resolver = ScriptedResolver([PUBLIC], ["10.0.0.7"])
    assert vet_url(f"https://{HOST}/hook", resolver=resolver) == (PUBLIC,)
    recorder = Recorder(ok)
    with client_for(recorder, resolver) as client, pytest.raises(UnsafeDestination):
        client.get(f"https://{HOST}/hook")
    assert recorder.requests == []


def redirect_to(location: str) -> Handler:
    """A handler that redirects the first host's requests to `location`.

    Args:
        location: The `Location` to send.

    Returns:
        The handler.
    """

    def handle(request: httpx.Request) -> httpx.Response:
        """Redirect requests for `HOST`, answer the rest.

        Args:
            request: The request.

        Returns:
            The response.
        """
        if request.headers["host"] == HOST:
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200, text="final")

    return handle


@pytest.mark.parametrize(
    "location",
    [
        f"http://{METADATA}/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/",
        "http://2852039166/",
        f"https://{OTHER_HOST}/image.png",
    ],
)
def test_a_redirect_to_a_private_destination_is_refused(location: str) -> None:
    """Every hop is re-checked: a public host cannot bounce the request inside."""
    resolver = Resolvers({HOST: [PUBLIC], OTHER_HOST: ["10.1.2.3"]})
    recorder = Recorder(redirect_to(location))
    with (
        client_for(recorder, resolver, allow_http=True, max_redirects=3) as client,
        pytest.raises(UnsafeDestination) as error,
    ):
        client.get(f"https://{HOST}/image")
    assert category_of(error) in {"non_public", "invalid_url"}
    assert [request.headers["host"] for request in recorder.requests] == [HOST]


def test_a_redirect_to_a_public_host_is_followed_and_pinned_again() -> None:
    """A followed hop is resolved, checked and pinned like the first."""
    resolver = Resolvers({HOST: [PUBLIC], OTHER_HOST: [SECOND_PUBLIC]})
    recorder = Recorder(redirect_to(f"https://{OTHER_HOST}/image.png"))
    with client_for(recorder, resolver, max_redirects=1) as client:
        response = client.get(f"https://{HOST}/image")
    assert response.text == "final"
    assert resolver.lookups == [HOST, OTHER_HOST]
    assert [(request.url.host, request.headers["host"]) for request in recorder.requests] == [
        (PUBLIC, HOST),
        (SECOND_PUBLIC, OTHER_HOST),
    ]


def test_a_redirect_downgrading_to_http_is_refused_unless_allowed() -> None:
    """An https URL cannot redirect to plain http by default."""
    resolver = Resolvers({HOST: [PUBLIC], OTHER_HOST: [SECOND_PUBLIC]})
    recorder = Recorder(redirect_to(f"http://{OTHER_HOST}/"))
    with client_for(recorder, resolver, max_redirects=2) as client, pytest.raises(UnsafeDestination) as error:
        client.get(f"https://{HOST}/")
    assert category_of(error) == "invalid_url"


def test_redirects_are_not_followed_by_default() -> None:
    """At `max_redirects=0` a 3xx comes back as itself, categorised as a refused redirect."""
    recorder = Recorder(redirect_to(f"https://{OTHER_HOST}/"))
    with client_for(recorder, ScriptedResolver([PUBLIC])) as client:
        response = client.get(f"https://{HOST}/")
    assert response.status_code == 302
    assert category_for_response(response) == "redirect_refused"
    assert len(recorder.requests) == 1


def test_the_redirect_cap_is_enforced() -> None:
    """A redirect loop stops at the cap and classifies as a refused redirect."""
    recorder = Recorder(lambda request: httpx.Response(302, headers={"location": f"https://{HOST}/again"}))
    with (
        client_for(recorder, ScriptedResolver([PUBLIC]), max_redirects=2) as client,
        pytest.raises(httpx.TooManyRedirects) as error,
    ):
        client.get(f"https://{HOST}/")
    assert classify(error.value) == "redirect_refused"
    assert len(recorder.requests) == 3


def test_a_declared_length_over_the_cap_is_refused_unread() -> None:
    """`Content-Length` over `max_bytes` refuses the response before its body is read."""
    recorder = Recorder(lambda request: httpx.Response(200, content=b"x" * 2048))
    with client_for(recorder, ScriptedResolver([PUBLIC])) as client, pytest.raises(ResponseTooLarge) as error:
        client.get(f"https://{HOST}/")
    assert classify(error.value) == "too_large"


def chunks(count: int, size: int, clock: FakeClock | None = None, step: float = 0.0) -> Iterator[bytes]:
    """A body of `count` chunks of `size` bytes, advancing `clock` by `step` per chunk.

    Args:
        count: How many chunks.
        size: Bytes per chunk.
        clock: The clock to advance, if any.
        step: Seconds per chunk.

    Yields:
        Each chunk.
    """
    for _ in range(count):
        if clock is not None:
            clock.now += step
        yield b"x" * size


def test_a_streamed_body_over_the_cap_is_cut_off() -> None:
    """A body without a declared length stops once it passes `max_bytes`."""
    recorder = Recorder(lambda request: httpx.Response(200, content=chunks(8, 256)))
    with client_for(recorder, ScriptedResolver([PUBLIC])) as client, pytest.raises(ResponseTooLarge):
        client.get(f"https://{HOST}/")


def test_a_body_at_the_cap_is_read_and_no_cap_reads_everything() -> None:
    """Exactly `max_bytes` passes, and `max_bytes=None` removes the cap."""
    recorder = Recorder(lambda request: httpx.Response(200, content=chunks(4, 256)))
    with client_for(recorder, ScriptedResolver([PUBLIC])) as client:
        assert len(client.get(f"https://{HOST}/").content) == 1024
    recorder = Recorder(lambda request: httpx.Response(200, content=chunks(8, 1024)))
    with client_for(recorder, ScriptedResolver([PUBLIC]), max_bytes=None) as client:
        assert len(client.get(f"https://{HOST}/").content) == 8192


def test_a_body_trickling_past_the_deadline_is_cut_off() -> None:
    """One wall clock deadline covers the whole body, however slowly it arrives."""
    clock = FakeClock()
    recorder = Recorder(lambda request: httpx.Response(200, content=chunks(10, 1, clock, step=1.0)))
    client = safe_client(
        deadline_seconds=5.0,
        resolver=ScriptedResolver([PUBLIC]),
        transport_for_host=recorder.transport_for_host,
        clock=clock,
    )
    with client, pytest.raises(DeadlineExceeded) as error:
        client.get(f"https://{HOST}/")
    assert isinstance(error.value, httpx.TimeoutException)
    assert classify(error.value) == "timeout"


def test_the_deadline_spans_every_redirect_hop_and_bounds_each_wait() -> None:
    """Each hop's network timeouts are the time left; a hop after the deadline is never sent."""
    clock = FakeClock()
    timeouts: list[float] = []

    def slow_redirect(request: httpx.Request) -> httpx.Response:
        """Record the hop's read timeout, take three seconds, then redirect.

        Args:
            request: The hop.

        Returns:
            A redirect.
        """
        timeouts.append(request.extensions["timeout"]["read"])
        clock.now += 3.0
        return httpx.Response(302, headers={"location": f"https://{HOST}/next"})

    recorder = Recorder(slow_redirect)
    client = safe_client(
        max_redirects=5,
        deadline_seconds=5.0,
        resolver=ScriptedResolver([PUBLIC]),
        transport_for_host=recorder.transport_for_host,
        clock=clock,
    )
    with client, pytest.raises(DeadlineExceeded):
        client.get(f"https://{HOST}/")
    assert timeouts == [5.0, 2.0]
    assert len(recorder.requests) == 2


def test_environment_proxies_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    """A proxy would connect somewhere other than the vetted address, so none is used."""
    monkeypatch.setenv("HTTPS_PROXY", "http://10.0.0.1:3128")
    recorder = Recorder(ok)
    with client_for(recorder, ScriptedResolver([PUBLIC])) as client:
        client.get(f"https://{HOST}/")
    assert client.trust_env is False
    assert [request.url.host for request in recorder.requests] == [PUBLIC]


def test_the_next_address_is_tried_when_one_refuses_the_connection() -> None:
    """The IPv4-first fallback: an address that will not connect hands over to the next."""
    attempts: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        """Refuse IPv4, answer IPv6.

        Args:
            request: The request.

        Returns:
            The response.

        Raises:
            httpx.ConnectError: For the IPv4 address.
        """
        attempts.append(request.url.host)
        if request.url.host == PUBLIC:
            msg = "refused"
            raise httpx.ConnectError(msg, request=request)
        return httpx.Response(200)

    client = safe_client(
        resolver=ScriptedResolver([PUBLIC_V6, PUBLIC]),
        prefer_ipv4=True,
        transport_for_host=lambda host: httpx.MockTransport(handle),
    )
    with client:
        assert client.get(f"https://{HOST}/").status_code == 200
    assert attempts == [PUBLIC, PUBLIC_V6]


@pytest.mark.parametrize(
    "options",
    [{"max_redirects": -1}, {"max_bytes": 0}, {"deadline_seconds": 0.0}],
)
def test_out_of_range_caps_are_refused(options: dict[str, float]) -> None:
    """A cap that would disable the guard or refuse everything is a programming error."""
    with pytest.raises(ValueError, match="must be"):
        safe_client(
            max_redirects=int(options.get("max_redirects", 0)),
            max_bytes=int(options.get("max_bytes", 1)),
            deadline_seconds=options.get("deadline_seconds", 1.0),
        )


def tls_failure() -> httpx.ConnectError:
    """A connect error caused by a certificate failure, as `httpx` raises it.

    Returns:
        The error.
    """
    try:
        try:
            msg = "certificate verify failed"
            raise ssl.SSLCertVerificationError(msg)
        except ssl.SSLError as cause:
            msg = "handshake failed"
            raise httpx.ConnectError(msg) from cause
    except httpx.ConnectError as error:
        return error


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (tls_failure(), "tls_error"),
        (httpx.ConnectError("refused"), "connection_failed"),
        (httpx.ReadError("reset"), "connection_failed"),
        (httpx.ReadTimeout("slow"), "timeout"),
        (UnsafeDestination("x", category="dns_failure"), "dns_failure"),
        (ValueError("other"), "http_error"),
    ],
)
def test_errors_classify_into_stable_categories(error: BaseException, category: str) -> None:
    """Every failure maps to one category a sender can store as its delivery status."""
    assert classify(error) == category


def test_responses_classify_by_status() -> None:
    """A 2xx is no failure, a 3xx an unfollowed redirect, anything else an HTTP error."""
    assert category_for_response(httpx.Response(204)) is None
    assert category_for_response(httpx.Response(301)) == "redirect_refused"
    assert category_for_response(httpx.Response(503)) == "http_error"


def test_identity_keeps_importing_the_shared_transport() -> None:
    """`webbpulse.identity.pinned_transport` re-exports the one transport."""
    from webbpulse.identity.pinned_transport import PinnedAddressTransport as FromIdentity

    assert FromIdentity is PinnedAddressTransport


def test_the_sso_guard_uses_the_shared_rule() -> None:
    """SSO now refuses the embedded forms its own copy let through, such as Teredo."""
    from webbpulse.identity import PublicUrlGuard, SsoRejected

    guard = PublicUrlGuard(resolver=lambda host: [teredo(PUBLIC, METADATA)])
    with pytest.raises(SsoRejected):
        guard.addresses("https://idp.example.test/")


async def trickle(clock: FakeClock) -> AsyncIterator[bytes]:
    """An async body that takes one second per byte.

    Args:
        clock: The clock to advance.

    Yields:
        One byte at a time.
    """
    for _ in range(10):
        clock.now += 1.0
        yield b"x"


def test_the_async_client_refuses_a_rebound_answer_and_a_redirect_inside() -> None:
    """The async client vets and pins every request and hop like the sync one."""

    async def scenario() -> list[str]:
        """Send a good request, a rebound one and a redirect inside.

        Returns:
            The hosts the network saw.
        """
        resolver = Resolvers({HOST: [PUBLIC], OTHER_HOST: [METADATA]})
        recorder = Recorder(redirect_to(f"https://{OTHER_HOST}/"))
        async with async_safe_client(
            max_redirects=2, resolver=resolver, transport_for_host=recorder.async_transport_for_host
        ) as client:
            with pytest.raises(UnsafeDestination) as error:
                await client.get(f"https://{HOST}/")
            assert error.value.category == "non_public"
        return [request.url.host for request in recorder.requests]

    assert asyncio.run(scenario()) == [PUBLIC]


def test_the_async_client_caps_size_and_time() -> None:
    """The async client enforces `max_bytes` and the deadline on the streamed body."""

    async def scenario() -> tuple[str, str]:
        """Fetch an oversized body, then a trickling one.

        Returns:
            The two categories raised.
        """
        clock = FakeClock()
        big = Recorder(lambda request: httpx.Response(200, content=b"x" * 4096))
        async with async_safe_client(
            max_bytes=1024, resolver=ScriptedResolver([PUBLIC]), transport_for_host=big.async_transport_for_host
        ) as client:
            with pytest.raises(ResponseTooLarge) as large:
                await client.get(f"https://{HOST}/")
        slow = Recorder(lambda request: httpx.Response(200, content=trickle(clock)))
        async with async_safe_client(
            deadline_seconds=5.0,
            resolver=ScriptedResolver([PUBLIC]),
            transport_for_host=slow.async_transport_for_host,
            clock=clock,
        ) as client:
            with pytest.raises(DeadlineExceeded) as late:
                await client.get(f"https://{HOST}/")
        return classify(large.value), classify(late.value)

    assert asyncio.run(scenario()) == ("too_large", "timeout")
