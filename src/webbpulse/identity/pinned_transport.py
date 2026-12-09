"""An `httpx` transport that connects only to the addresses a URL guard approved.

The transport now lives in `webbpulse.http.safe_client`, beside the guard every product's
outbound requests share; this module keeps the import path identity and existing products
use. Imported only when a pinned client is built, so it needs `httpx` then.
"""

from __future__ import annotations

from webbpulse.http.safe_client import PinnedAddressTransport

__all__ = ["PinnedAddressTransport"]
