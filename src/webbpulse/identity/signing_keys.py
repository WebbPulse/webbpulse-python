"""The issuer's public signing keys: the ones shipped with a function, then the ones it publishes.

`SigningKeyStore` answers from keys packaged with the deployment first, so a cold start
needs no network call, and fetches the published key set only for a `kid` it does not hold.

How long a removed key can still be accepted: a fetched key is used for at most
`DEFAULT_MAX_AGE` after the fetch that returned it, and normally stops at the first refresh
after `DEFAULT_REFRESH_AFTER`. A packaged key is accepted until the function is deployed
without it. When a key is compromised, remove it from the gateway's authorizer first.
"""

from __future__ import annotations

import base64
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final
from urllib.parse import urlsplit

from webbpulse.identity.service import InvalidToken
from webbpulse.jose import JWS_ALGORITHM, jwk

__all__ = [
    "DEFAULT_MAX_AGE",
    "DEFAULT_REFRESH_AFTER",
    "DEFAULT_REFRESH_COOLDOWN",
    "SigningKeyStore",
    "SigningKeysUnavailable",
    "fetch_signing_jwks",
    "packaged_signing_keys",
]

DEFAULT_REFRESH_AFTER: Final = 600.0
"""Seconds after which a fetched key set is refreshed in the background."""

DEFAULT_MAX_AGE: Final = 3600.0
"""Seconds after which fetched keys are dropped when no refresh has succeeded."""

DEFAULT_REFRESH_COOLDOWN: Final = 30.0
"""Seconds between fetch attempts, shared by every unknown `kid`."""

DEFAULT_FETCH_TIMEOUT: Final = 3.0
"""Seconds allowed for one fetch of the published key set."""

MAX_JWKS_BYTES: Final = 65_536
"""The largest key set document that is read."""

_PEM_BLOCK: Final = re.compile(r"-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----", re.DOTALL)
_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"localhost", "127.0.0.1", "::1"})

_log = logging.getLogger(__name__)


class SigningKeysUnavailable(InvalidToken):
    """No usable key for the token's `kid`, so the token could not be judged either way.

    A subclass of `InvalidToken`, so a caller that does not tell the two apart still refuses.
    """

    def __init__(self, reason: str) -> None:
        """Record why no key was available, under the `keys_unavailable` code."""
        super().__init__(reason, code="keys_unavailable")


def packaged_signing_keys(pem_bundle: str) -> list[dict[str, str]]:
    """Read a bundle of PEM public keys into JWKs, each `kid` computed from the key itself.

    Args:
        pem_bundle: One or more `PUBLIC KEY` PEM blocks, one after the other. Blank means none.

    Returns:
        One JWK per block, in order.

    Raises:
        ValueError: The bundle is not blank and holds no block, or a block is not an RSA key.
    """
    if not pem_bundle.strip():
        return []
    blocks: list[str] = _PEM_BLOCK.findall(pem_bundle)
    if not blocks:
        msg = "The packaged signing keys hold no PUBLIC KEY block."
        raise ValueError(msg)
    return [jwk(base64.b64decode("".join(block.split()), validate=True)) for block in blocks]


def fetch_signing_jwks(url: str, *, timeout: float = DEFAULT_FETCH_TIMEOUT) -> list[dict[str, Any]]:
    """Fetch the RS256 signing keys a fixed URL publishes, following no redirect.

    Args:
        url: The key set URL. HTTPS, or plain HTTP on a loopback host.
        timeout: Seconds allowed for the request.

    Returns:
        The RSA signing keys in the document that carry a `kid`.

    Raises:
        ValueError: The URL is not allowed, or the document is too large, is not a key set,
            or holds no usable key.
        OSError: The request failed, or answered a redirect or an error status.
    """
    from urllib.request import HTTPRedirectHandler, build_opener  # noqa: PLC0415

    class _NoRedirect(HTTPRedirectHandler):
        """Turns every redirect into the HTTP error it arrived as."""

        def redirect_request(self, *args: Any, **kwargs: Any) -> None:
            """Decline to follow the redirect."""

    parts = urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in _LOOPBACK_HOSTS):
        msg = "The signing key URL must use HTTPS."
        raise ValueError(msg)
    with build_opener(_NoRedirect).open(url, timeout=timeout) as response:
        body = response.read(MAX_JWKS_BYTES + 1)
    if len(body) > MAX_JWKS_BYTES:
        msg = "The signing key document is too large."
        raise ValueError(msg)
    document = json.loads(body)
    entries = document.get("keys") if isinstance(document, dict) else None
    keys = [dict(entry) for entry in entries if _is_signing_key(entry)] if isinstance(entries, list) else []
    if not keys:
        msg = "The signing key document holds no RS256 signing key."
        raise ValueError(msg)
    return keys


def _is_signing_key(entry: object) -> bool:
    """Whether one key set entry is an RSA key this issuer could sign RS256 with."""
    return (
        isinstance(entry, Mapping)
        and entry.get("kty") == "RSA"
        and entry.get("use", "sig") == "sig"
        and entry.get("alg", JWS_ALGORITHM) == JWS_ALGORITHM
        and all(isinstance(entry.get(field), str) and entry[field] for field in ("kid", "n", "e"))
    )


class _Key:
    """One JWK, and the public key parsed from it on first use."""

    __slots__ = ("_jwk", "_parsed")

    def __init__(self, entry: Mapping[str, Any]) -> None:
        """Hold the JWK without parsing it, which would load `cryptography`."""
        self._jwk = dict(entry)
        self._parsed: Any = None

    def public_key(self) -> Any:
        """The parsed public key."""
        if self._parsed is None:
            from jwt import PyJWK  # noqa: PLC0415

            self._parsed = PyJWK(self._jwk, algorithm=JWS_ALGORITHM).key
        return self._parsed


def _start_thread(work: Callable[[], None]) -> None:
    """Run `work` on a daemon thread."""
    threading.Thread(target=work, name="signing-key-refresh", daemon=True).start()


class SigningKeyStore:
    """Public signing keys by `kid`, packaged ones first and published ones on demand.

    The lock is never held during a fetch, so a request whose key is already held never waits
    for one. All unknown `kid` values share one cooldown, so made-up ids cannot flood the key
    endpoint. Build one per process and reuse it.
    """

    def __init__(
        self,
        *,
        packaged: Sequence[Mapping[str, Any]] = (),
        fetch: Callable[[], Sequence[Mapping[str, Any]]],
        refresh_after: float = DEFAULT_REFRESH_AFTER,
        max_age: float = DEFAULT_MAX_AGE,
        cooldown: float = DEFAULT_REFRESH_COOLDOWN,
        clock: Callable[[], float] = time.time,
        spawn: Callable[[Callable[[], None]], None] = _start_thread,
    ) -> None:
        """Hold the packaged keys and the means to fetch the published ones.

        Args:
            packaged: JWKs shipped with the deployment, as `packaged_signing_keys` reads them.
            fetch: Returns the published JWKs, or raises.
            refresh_after: Seconds before a fetched set is refreshed in the background.
            max_age: Seconds a fetched set may be used when refreshing keeps failing.
            cooldown: Seconds between fetch attempts.
            clock: The current time. Wall time, because a monotonic clock can stop while a
                Lambda environment is frozen.
            spawn: Starts the background refresh.
        """
        self._packaged = {str(entry["kid"]): _Key(entry) for entry in packaged}
        self._fetch = fetch
        self._refresh_after = refresh_after
        self._max_age = max_age
        self._cooldown = cooldown
        self._clock = clock
        self._spawn = spawn
        self._lock = threading.Lock()
        self._fetched: dict[str, _Key] = {}
        self._fetched_at = 0.0
        self._attempted_at: float | None = None
        self._fetching = False

    def get(self, kid: str) -> Any:
        """The public key for `kid`, fetching the published set when it is not held.

        Args:
            kid: The key id from the token's header.

        Returns:
            The parsed public key.

        Raises:
            SigningKeysUnavailable: No held key matches, and a fetch failed, did not publish
                it, is already running, or is not allowed yet.
        """
        key, refresh = self._held(kid)
        if refresh and key is not None:
            self._refresh_in_background()
        elif refresh:
            self._refresh()
            key, _ = self._held(kid, may_refresh=False)
        if key is None:
            msg = "no signing key is available for the token's kid"
            raise SigningKeysUnavailable(msg)
        try:
            return key.public_key()
        except Exception as exc:
            msg = "the signing key for the token's kid could not be read"
            raise SigningKeysUnavailable(msg) from exc

    def _held(self, kid: str, *, may_refresh: bool = True) -> tuple[_Key | None, bool]:
        """The held key for `kid`, and whether the caller must now run a refresh."""
        with self._lock:
            packaged = self._packaged.get(kid)
            if packaged is not None:
                return packaged, False
            now = self._clock()
            age = now - self._fetched_at
            if self._fetched and not 0 <= age < self._max_age:
                self._fetched = {}
            key = self._fetched.get(kid)
            if not may_refresh or (key is not None and age < self._refresh_after):
                return key, False
            waiting = self._attempted_at is not None and 0 <= now - self._attempted_at < self._cooldown
            if self._fetching or waiting:
                return key, False
            self._fetching = True
            self._attempted_at = now
            return key, True

    def _refresh_in_background(self) -> None:
        """Start a refresh, giving up this attempt if no thread can be started."""
        try:
            self._spawn(self._refresh)
        except Exception as exc:
            with self._lock:
                self._fetching = False
            self._log_failure(exc)

    def _refresh(self) -> None:
        """Fetch the published set and replace the held one, keeping it when the fetch fails.

        The set's age counts from before the fetch, so an environment frozen in the middle of
        one cannot pass an old answer off as new.
        """
        started = self._clock()
        try:
            fetched = {str(entry["kid"]): _Key(entry) for entry in self._fetch()}
            with self._lock:
                self._fetched = fetched
                self._fetched_at = started
        except Exception as exc:
            self._log_failure(exc)
        finally:
            with self._lock:
                self._fetching = False

    @staticmethod
    def _log_failure(exc: Exception) -> None:
        """Log that a fetch failed, by error type only."""
        _log.warning(
            "Could not refresh the published signing keys.",
            extra={"event": "identity.signing_keys_fetch_failed", "error_type": type(exc).__name__},
        )
