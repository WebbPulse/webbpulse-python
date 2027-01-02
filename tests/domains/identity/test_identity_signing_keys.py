"""Tests for the signing key store: packaged keys, bounded fetches, rotation and expiry."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from webbpulse.identity.signing_keys import (
    MAX_JWKS_BYTES,
    SigningKeyStore,
    SigningKeysUnavailable,
    fetch_signing_jwks,
    packaged_signing_keys,
)
from webbpulse.jose import kid_for_der


def _public_pem() -> str:
    """A new RSA public key in PEM form."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


PEM_A = _public_pem()
PEM_B = _public_pem()
JWK_A, JWK_B = packaged_signing_keys(PEM_A + PEM_B)
KID_A, KID_B = JWK_A["kid"], JWK_B["kid"]


class Issuer:
    """A published key set whose contents, health and clock a test controls."""

    def __init__(self, *keys: Mapping[str, Any]) -> None:
        """Publish `keys` at time 1000 with no fetch made."""
        self.keys: list[Mapping[str, Any]] = list(keys)
        self.down = False
        self.fetches = 0
        self.now = 1000.0
        self.pending: list[Callable[[], None]] = []

    def fetch(self) -> Sequence[Mapping[str, Any]]:
        """Answer the key set, or fail while down."""
        self.fetches += 1
        if self.down:
            raise OSError
        return list(self.keys)

    def store(self, *packaged: Mapping[str, Any]) -> SigningKeyStore:
        """A store over this issuer whose background refreshes wait in `pending`."""
        return SigningKeyStore(packaged=packaged, fetch=self.fetch, clock=lambda: self.now, spawn=self.pending.append)


def test_packaged_kids_come_from_the_keys_themselves() -> None:
    """A packaged key's id is the hash the issuer publishes for it."""
    public = serialization.load_pem_public_key(PEM_A.encode())
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert kid_for_der(der) == KID_A
    assert packaged_signing_keys("  \n") == []


@pytest.mark.parametrize(
    "bundle", ["not a key", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", PEM_A.replace("MII", "!!!")]
)
def test_an_unreadable_bundle_is_refused(bundle: str) -> None:
    """A bundle that is set and unreadable raises rather than reading as no keys."""
    with pytest.raises(ValueError, match=r".+"):
        packaged_signing_keys(bundle)


def test_a_packaged_key_needs_no_fetch_however_old() -> None:
    """Packaged keys work with the issuer down and never expire with the fetched ones."""
    issuer = Issuer(JWK_B)
    store = issuer.store(JWK_A)
    store.get(KID_B)
    issuer.down = True
    issuer.now += 4000
    assert store.get(KID_A)
    assert issuer.fetches == 1
    with pytest.raises(SigningKeysUnavailable):
        store.get(KID_B)


def test_a_rotation_works_with_both_keys_live_and_then_drops_the_old_one() -> None:
    """A new key is fetched on first sight, and a removed one stops after the next refresh."""
    issuer = Issuer(JWK_A)
    store = issuer.store()
    old = store.get(KID_A)
    issuer.keys = [JWK_B, JWK_A]
    issuer.now += 31
    assert store.get(KID_B).public_numbers() != old.public_numbers()
    assert store.get(KID_A)
    issuer.keys = [JWK_B]
    issuer.now += 600
    assert store.get(KID_A)
    issuer.pending.pop()()
    issuer.now += 31
    with pytest.raises(SigningKeysUnavailable) as refused:
        store.get(KID_A)
    assert refused.value.code == "keys_unavailable"
    assert store.get(KID_B)


def test_made_up_ids_share_one_cooldown() -> None:
    """Many different unknown ids cause one fetch per cooldown between them."""
    issuer = Issuer(JWK_A)
    store = issuer.store()
    for number in range(50):
        with pytest.raises(SigningKeysUnavailable):
            store.get(f"made-up-{number}")
    assert issuer.fetches == 1
    issuer.now += 30
    with pytest.raises(SigningKeysUnavailable):
        store.get("made-up-again")
    assert issuer.fetches == 2


def test_fetched_keys_outlive_a_failing_issuer_only_up_to_the_maximum_age() -> None:
    """A failing refresh keeps the held keys for an hour after the last good fetch."""
    issuer = Issuer(JWK_A)
    store = issuer.store()
    store.get(KID_A)
    issuer.down = True
    issuer.now += 3599
    assert store.get(KID_A)
    issuer.pending.pop()()
    issuer.now += 1
    with pytest.raises(SigningKeysUnavailable):
        store.get(KID_A)


def test_a_fetch_frozen_part_way_does_not_make_old_keys_new() -> None:
    """Keys read before a long freeze count from before the fetch, so they are already too old."""
    issuer = Issuer(JWK_A)

    def frozen() -> Sequence[Mapping[str, Any]]:
        """Read the key set, then lose five hours before returning it."""
        keys = issuer.fetch()
        issuer.now += 18000
        return keys

    store = SigningKeyStore(fetch=frozen, clock=lambda: issuer.now, spawn=issuer.pending.append)
    with pytest.raises(SigningKeysUnavailable):
        store.get(KID_A)


def test_a_held_key_does_not_wait_for_a_running_fetch() -> None:
    """A request for a held key finishes while another request's fetch is stuck."""
    started, release = threading.Event(), threading.Event()

    def slow() -> Sequence[Mapping[str, Any]]:
        """Block until the test lets the fetch finish."""
        started.set()
        release.wait(10)
        return [JWK_B]

    store = SigningKeyStore(packaged=[JWK_A], fetch=slow)
    found: list[Any] = []
    waiting = threading.Thread(target=lambda: found.append(store.get(KID_B)))
    waiting.start()
    try:
        assert started.wait(10)
        assert store.get(KID_A)
        with pytest.raises(SigningKeysUnavailable):
            store.get("another")
        assert not found
    finally:
        release.set()
        waiting.join(10)
    assert found


def test_a_refresh_that_cannot_start_is_tried_again_later() -> None:
    """Failing to start the background refresh leaves the store able to start the next one."""
    issuer = Issuer(JWK_A)
    attempts: list[int] = []

    def refuse(_work: Callable[[], None]) -> None:
        """Fail as a process out of threads does."""
        attempts.append(1)
        raise RuntimeError

    store = SigningKeyStore(fetch=issuer.fetch, clock=lambda: issuer.now, spawn=refuse)
    store.get(KID_A)
    for _ in range(2):
        issuer.now += 700
        assert store.get(KID_A)
    assert len(attempts) == 2


def test_an_unparseable_published_key_is_unavailable_rather_than_refused() -> None:
    """A key that cannot be read says nothing about the token."""
    store = Issuer({**JWK_A, "n": "!"}).store()
    with pytest.raises(SigningKeysUnavailable):
        store.get(KID_A)


class _Handler(BaseHTTPRequestHandler):
    """Serves one fixed answer per path."""

    answers: ClassVar[dict[str, tuple[int, bytes]]] = {
        "/good": (200, json.dumps({"keys": [JWK_A, {**JWK_B, "kty": "EC"}, {**JWK_B, "use": "enc"}]}).encode()),
        "/empty": (200, b'{"keys": []}'),
        "/list": (200, b"[]"),
        "/large": (200, b" " * (MAX_JWKS_BYTES + 1)),
        "/moved": (302, b""),
        "/broken": (500, b""),
    }

    def do_GET(self) -> None:
        """Answer the path's fixed response, redirecting `/moved` to the good one."""
        status, body = self.answers[self.path]
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/good")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the test output quiet."""


@pytest.fixture(scope="module")
def origin() -> Iterator[str]:
    """A local key server's base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    thread.join(5)


def test_a_fetch_keeps_only_rs256_signing_keys(origin: str) -> None:
    """Keys of another type or use are dropped."""
    assert [key["kid"] for key in fetch_signing_jwks(f"{origin}/good")] == [KID_A]


@pytest.mark.parametrize("path", ["/empty", "/list", "/large", "/moved", "/broken"])
def test_a_fetch_refuses_anything_else(origin: str, path: str) -> None:
    """An unusable document, an error and a redirect all fail instead of giving keys."""
    with pytest.raises((ValueError, OSError)):
        fetch_signing_jwks(f"{origin}{path}")


@pytest.mark.parametrize("url", ["http://keys.example.com/jwks", "file:///etc/hosts"])
def test_a_fetch_needs_https_off_this_machine(url: str) -> None:
    """Plain HTTP and other schemes are refused before any request."""
    with pytest.raises(ValueError, match="HTTPS"):
        fetch_signing_jwks(url)
