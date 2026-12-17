"""Whether a device login's grant is still live, for a resource server's request path.

A resource server that accepts device login tokens checks each one against its grant, so a
revoked CLI session stops at once rather than when its access token expires. The check
lives apart from `webbpulse.identity.device_grant` so that building
`claims_or_api_key(device_grants=...)` loads neither the grant's routes nor the OAuth
server they share helpers with.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from typing import Any, Final

__all__ = [
    "DEVICE_GRANT_CLAIM",
    "DEVICE_LIVENESS_MAX_CACHE_SECONDS",
    "DeviceGrantLiveness",
    "device_grant_is_live",
]

DEVICE_GRANT_CLAIM: Final = "grant"
DEVICE_LIVENESS_MAX_CACHE_SECONDS: Final = 5.0

_log = logging.getLogger(__name__)


def device_grant_is_live(grants: Any, claims: Mapping[str, Any]) -> bool:
    """Whether the device grant behind an access token is still live.

    True for any token that did not come from a device login. For one that did, the grant
    named by `sid` must exist, belong to `sub`, and be neither revoked nor past its cap. A
    resource server calls this so a revoked CLI session stops working at once rather than
    when its access token expires.

    Args:
        grants: The `DeviceGrantStore` the grant named by `sid` is read from.
        claims: The verified access token claims.

    Returns:
        True when the token is not from a device login or its grant is live; False when the
        grant is missing, belongs to someone else, is revoked or past its cap, or cannot be
        read.
    """
    if str(claims.get(DEVICE_GRANT_CLAIM, "") or "") != "device":
        return True
    grant_id = str(claims.get("sid", "") or "")
    if not grant_id:
        return False
    try:
        record = grants.get(grant_id)
    except Exception as exc:
        _log.warning("Could not load a device grant: %s", type(exc).__name__)
        return False
    return record is not None and record.user_id == str(claims.get("sub", "") or "") and record.live()


class DeviceGrantLiveness:
    """`device_grant_is_live` behind a short cache, for a resource server's hot path.

    A decision is reused for at most `ttl_seconds`, capped at
    `DEVICE_LIVENESS_MAX_CACHE_SECONDS`, so a revocation takes effect within a few seconds
    while a burst of CLI calls costs one read. Tokens that did not come from a device login
    pass without a read.
    """

    def __init__(
        self,
        grants: Any,
        *,
        ttl_seconds: float = DEVICE_LIVENESS_MAX_CACHE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        max_entries: int = 4096,
    ) -> None:
        """Bind the check to the `DeviceGrantStore`, refusing a cache longer than the cap.

        Args:
            grants: The `DeviceGrantStore` each uncached decision reads from.
            ttl_seconds: How long a decision is reused, from 0 up to
                `DEVICE_LIVENESS_MAX_CACHE_SECONDS`.
            clock: The monotonic clock the cache deadlines are measured on.
            max_entries: How many decisions are held before the cache is cleared.

        Raises:
            ValueError: `ttl_seconds` is negative or above the cap.
        """
        if not 0 <= ttl_seconds <= DEVICE_LIVENESS_MAX_CACHE_SECONDS:
            msg = f"ttl_seconds must be between 0 and {DEVICE_LIVENESS_MAX_CACHE_SECONDS}."
            raise ValueError(msg)
        self._grants = grants
        self._ttl = ttl_seconds
        self._clock = clock
        self._max = max_entries
        self._cache: dict[tuple[str, str], tuple[float, bool]] = {}

    def __call__(self, claims: Mapping[str, Any]) -> bool:
        """Whether these claims' device grant is live; True for any other token.

        Args:
            claims: The verified access token claims.

        Returns:
            The cached or freshly read result of `device_grant_is_live`.
        """
        if str(claims.get(DEVICE_GRANT_CLAIM, "") or "") != "device":
            return True
        key = (str(claims.get("sid", "") or ""), str(claims.get("sub", "") or ""))
        moment = self._clock()
        hit = self._cache.get(key)
        if hit is not None and hit[0] > moment:
            return hit[1]
        live = device_grant_is_live(self._grants, claims)
        if self._ttl > 0:
            if len(self._cache) >= self._max:
                self._cache.clear()
            self._cache[key] = (moment + self._ttl, live)
        return live
