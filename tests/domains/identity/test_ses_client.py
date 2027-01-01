"""Tests for the SES client's time limits and for which failed sends it repeats."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

from webbpulse.identity import (
    BoundedSesClient,
    EmailMessage,
    EmailSendFailed,
    SesV2EmailSender,
    build_ses_client,
    email,
    is_safe_to_resend,
)

URL = "https://email.us-west-2.amazonaws.com"

REQUEST: dict[str, Any] = {
    "FromEmailAddress": "no-reply@example.com",
    "Destination": {"ToAddresses": ["person@example.com"]},
    "Content": {"Simple": {"Subject": {"Data": "Subject"}, "Body": {"Text": {"Data": "Text"}}}},
}


def client_error(code: str) -> ClientError:
    """The `ClientError` boto3 raises for one SES error code."""
    return ClientError({"Error": {"Code": code, "Message": "refused"}}, "SendEmail")


class FakeClock:
    """A clock that moves only when something sleeps on it or advances it."""

    def __init__(self) -> None:
        """Start at a fixed time."""
        self.now = 1000.0

    def __call__(self) -> float:
        """The current time."""
        return self.now

    def advance(self, seconds: float) -> None:
        """Move the time on."""
        self.now += seconds


class ScriptedClient:
    """Raises each scripted failure in turn, then accepts; each call takes `seconds`."""

    def __init__(self, clock: FakeClock, failures: list[Exception], seconds: float = 0.0) -> None:
        """Script the failures."""
        self.clock = clock
        self.failures = failures
        self.seconds = seconds
        self.calls = 0
        self.closes = 0

    def send_email(self, **kwargs: Any) -> Any:
        """Fail as scripted, or accept the message."""
        self.calls += 1
        self.clock.advance(self.seconds)
        if self.failures:
            raise self.failures.pop(0)
        return {"MessageId": "msg-1"}

    def close(self) -> None:
        """Count one drop of the pooled connections."""
        self.closes += 1


def bounded(client: ScriptedClient) -> BoundedSesClient:
    """The client under test, sleeping on the scripted client's clock."""
    return BoundedSesClient(client, sleep=client.clock.advance, clock=client.clock)


SAFE = [
    client_error("TooManyRequestsException"),
    client_error("ThrottlingException"),
    client_error("Throttling"),
    ConnectTimeoutError(endpoint_url=URL),
    EndpointConnectionError(endpoint_url=URL),
]

UNSAFE = [
    client_error("MessageRejected"),
    client_error("InternalServiceErrorException"),
    client_error("500"),
    ReadTimeoutError(endpoint_url=URL),
    ConnectionClosedError(endpoint_url=URL),
    RuntimeError("unexpected"),
]


@pytest.mark.parametrize("failure", SAFE, ids=repr)
def test_a_send_ses_did_not_take_is_tried_again(failure: Exception) -> None:
    """Throttling and a connection never made are retried until SES accepts."""
    client = ScriptedClient(FakeClock(), [failure, failure])

    assert bounded(client).send_email(**REQUEST) == {"MessageId": "msg-1"}
    assert client.calls == 3


@pytest.mark.parametrize("failure", UNSAFE, ids=repr)
def test_a_send_ses_may_have_taken_is_never_repeated(failure: Exception) -> None:
    """A lost answer, a server error and a refusal each reach the caller after one call."""
    client = ScriptedClient(FakeClock(), [failure])

    with pytest.raises(type(failure)):
        bounded(client).send_email(**REQUEST)
    assert client.calls == 1


def test_tries_are_limited() -> None:
    """A send that stays throttled raises the last refusal after the third try."""
    client = ScriptedClient(FakeClock(), [client_error("TooManyRequestsException") for _ in range(10)])

    with pytest.raises(ClientError):
        bounded(client).send_email(**REQUEST)
    assert client.calls == 3


def test_no_try_starts_after_the_retry_window() -> None:
    """Slow failures use up the window, which is what bounds the whole send."""
    client = ScriptedClient(FakeClock(), [ConnectTimeoutError(endpoint_url=URL) for _ in range(10)], seconds=4.0)

    with pytest.raises(ConnectTimeoutError):
        bounded(client).send_email(**REQUEST)
    assert client.calls == 1


def test_only_an_idle_connection_is_dropped() -> None:
    """Back to back sends share a connection; one after a pause gets a new one."""
    client = ScriptedClient(FakeClock(), [])
    sender = bounded(client)

    sender.send_email(**REQUEST)
    sender.send_email(**REQUEST)
    assert client.closes == 0

    client.clock.advance(60)
    sender.send_email(**REQUEST)
    assert client.closes == 1


@pytest.mark.parametrize(("failure", "expected"), [*((f, True) for f in SAFE), *((f, False) for f in UNSAFE)])
def test_a_wrapped_failure_is_read_through_the_sender(failure: Exception, expected: bool) -> None:
    """`is_safe_to_resend` answers the same for the `EmailSendFailed` a product catches."""
    client = ScriptedClient(FakeClock(), [failure])
    sender = SesV2EmailSender(client, from_address="no-reply@example.com")

    with pytest.raises(EmailSendFailed) as caught:
        sender.send(EmailMessage(to="person@example.com", subject="Subject", text="Text", html="<p>Text</p>"))
    assert is_safe_to_resend(caught.value) is expected
    assert is_safe_to_resend(failure) is expected


class LocalSes:
    """A local HTTP server that answers `SendEmail` with scripted statuses."""

    def __init__(self) -> None:
        """Start listening on a free port."""
        self.statuses: list[int] = []
        self.delay = 0.0
        self.requests = 0
        self.connections: set[tuple[str, int]] = set()
        local = self

        class Handler(BaseHTTPRequestHandler):
            """Counts each request and the connection it came on."""

            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                """Answer one request with the next status, or 200."""
                self.rfile.read(int(self.headers["Content-Length"]))
                local.requests += 1
                local.connections.add((self.client_address[0], self.client_address[1]))
                time.sleep(local.delay)
                status = local.statuses.pop(0) if local.statuses else 200
                body = json.dumps({"MessageId": "msg-1"} if status == 200 else {"message": "refused"}).encode()
                self.send_response(status)
                if status == 429:
                    self.send_header("x-amzn-ErrorType", "TooManyRequestsException")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                """Log nothing."""

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def local_ses(monkeypatch: pytest.MonkeyPatch) -> Iterator[LocalSes]:
    """A local SES that clients built during the test talk to."""
    local = LocalSes()
    monkeypatch.setenv("AWS_ENDPOINT_URL_SESV2", f"http://127.0.0.1:{local.server.server_address[1]}")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setattr(email, "SES_RETRY_BASE_DELAY", 0.01)
    yield local
    local.server.shutdown()
    local.server.server_close()


def test_the_built_client_retries_throttling(local_ses: LocalSes) -> None:
    """A throttled request is sent again by the real boto3 client."""
    local_ses.statuses = [429, 429]

    assert build_ses_client("us-west-2").send_email(**REQUEST)["MessageId"] == "msg-1"
    assert local_ses.requests == 3


def test_the_built_client_sends_once_when_ses_errors(local_ses: LocalSes, monkeypatch: pytest.MonkeyPatch) -> None:
    """boto3's own retries stay off, even where the environment asks for them."""
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", "5")
    local_ses.statuses = [500]

    with pytest.raises(ClientError):
        build_ses_client("us-west-2").send_email(**REQUEST)
    assert local_ses.requests == 1


def test_the_built_client_gives_up_on_a_stalled_answer(local_ses: LocalSes, monkeypatch: pytest.MonkeyPatch) -> None:
    """A late answer raises at the read limit and the message is not sent again."""
    monkeypatch.setattr(email, "SES_READ_TIMEOUT", 0.2)
    local_ses.delay = 1.0

    with pytest.raises(ReadTimeoutError):
        build_ses_client("us-west-2").send_email(**REQUEST)
    assert local_ses.requests == 1


def test_the_built_client_reconnects_after_a_pause(local_ses: LocalSes, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sends reuse the connection until it has been idle, then open another."""
    client = build_ses_client("us-west-2")
    client.send_email(**REQUEST)
    client.send_email(**REQUEST)
    assert len(local_ses.connections) == 1

    monkeypatch.setattr(email, "SES_IDLE_LIMIT", 0.0)
    client.send_email(**REQUEST)
    assert len(local_ses.connections) == 2


def test_the_worst_case_fits_a_29_second_function() -> None:
    """The limits leave at least ten seconds for the rest of the function's work."""
    assert email.SES_RETRY_WINDOW + email.SES_CONNECT_TIMEOUT + email.SES_READ_TIMEOUT <= 19
