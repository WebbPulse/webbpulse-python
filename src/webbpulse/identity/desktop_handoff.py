"""Browser to desktop or Chrome extension session handoff.

A signed-in browser mints a single-use code bound to a PKCE challenge and a redirect
target, and hands it over. A `RedirectPolicy` decides which targets are allowed:
`DesktopRedirectPolicy`, the default, takes a desktop app's custom URL scheme and the code
goes to `<scheme>://auth/handoff?code=...`; `ChromeExtensionRedirectPolicy` takes a Chrome
extension's `redirect_uri` and the code goes in that URI's fragment. The receiver redeems
the code with its verifier for a session of its own, at the MFA level the browser session
had. Only the code's hash is stored, and neither the code nor the verifier is ever logged
or echoed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Final, Literal, Protocol
from urllib.parse import urlsplit

from webbpulse.dynamodb import now_iso, ttl_in
from webbpulse.identity.oauth import pkce_challenge
from webbpulse.identity.storage import (
    IdentityTokenRecord,
    constant_time_equals,
    hash_token,
    is_expired,
    new_token,
)

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Iterable, Sequence

    from webbpulse.identity.settings import IdentitySettings
    from webbpulse.identity.storage import IdentityTokenStore

__all__ = [
    "HANDOFF_CHALLENGE_METHOD",
    "HANDOFF_INVALID_MESSAGE",
    "HANDOFF_PURPOSE",
    "ChromeExtensionRedirectPolicy",
    "DesktopHandoffService",
    "DesktopRedirectPolicy",
    "HandoffRejected",
    "MintedHandoff",
    "RedeemedHandoff",
    "RedirectPolicy",
    "RedirectTargetField",
    "normalise_extension_id",
    "normalise_scheme",
]

HANDOFF_PURPOSE: Final = "desktop_handoff"

HANDOFF_CHALLENGE_METHOD: Final = "S256"

HANDOFF_INVALID_MESSAGE: Final = "This sign-in handoff is invalid or has expired. Start again from the app."

_CHALLENGE_PATTERN: Final = re.compile(r"^[A-Za-z0-9_-]{43}$")

_VERIFIER_PATTERN: Final = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")

_CODE_MAX_LENGTH: Final = 128

_EXTENSION_ID_PATTERN: Final = re.compile(r"^[a-p]{32}$")

_CHROMIUMAPP_HOST_PATTERN: Final = re.compile(r"^([a-p]{32})\.chromiumapp\.org$")

_REDIRECT_URI_PATTERN: Final = re.compile(r"^[A-Za-z0-9._~:/-]{1,2048}$")

_CHROME_EXTENSION_PREFIX: Final = "chrome-extension://"

type RedirectTargetField = Literal["scheme", "redirect_uri"]


class HandoffRejected(Exception):
    """A handoff mint or exchange was refused, with a fixed message that never names the code."""

    def __init__(self, message: str, *, error_code: str, status_code: int = 400) -> None:
        """Hold the message, the `error_code` a client branches on, and the HTTP status."""
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class MintedHandoff:
    """A freshly minted code and the seconds it stays redeemable."""

    code: str
    expires_in: int


@dataclass(frozen=True, slots=True)
class RedeemedHandoff:
    """What a spent code was bound to: the user, the browser session's sign-in state and the target.

    Attributes:
        user_id: The signed-in user.
        amr: The browser session's authentication methods.
        auth_time: The browser session's original sign-in time, in epoch seconds.
        scheme: The desktop scheme the code was bound to, or `""` under an extension policy.
        source_family_id: The browser session's refresh family.
        redirect_uri: The extension redirect URI the code was bound to, or `""` under a
            desktop policy.
    """

    user_id: str
    amr: tuple[str, ...]
    auth_time: int
    scheme: str
    source_family_id: str
    redirect_uri: str = ""


def normalise_scheme(value: str) -> str:
    """A scheme as the allowlist stores it: trimmed, lower case, without `://` or `:`."""
    return value.strip().lower().removesuffix("://").removesuffix(":")


def normalise_extension_id(value: str) -> str:
    """An extension id as an allowlist stores it.

    Args:
        value: The id as configured, such as `chrome-extension://<id>/`.

    Returns:
        The id trimmed, lower case, without a `chrome-extension://` prefix or a trailing slash.
    """
    return value.strip().lower().removeprefix(_CHROME_EXTENSION_PREFIX).removesuffix("/")


class RedirectPolicy(Protocol):
    """Which redirect targets a handoff code may be bound to, and how a target is canonicalised."""

    @property
    def target_field(self) -> RedirectTargetField:
        """The request field that carries the target: `scheme` or `redirect_uri`."""
        ...

    def canonical_target(self, target: str) -> str | None:
        """The target as a code binds it, or `None` when this policy refuses it.

        Args:
            target: The target as the client sent it.

        Returns:
            The canonical target, or `None` for one off the allowlist or malformed.
        """
        ...


class DesktopRedirectPolicy:
    """The default policy: a desktop app's custom URL scheme, on an allowlist of schemes."""

    def __init__(self, schemes: Iterable[str]) -> None:
        """Hold the allowlist.

        Args:
            schemes: The allowed schemes, normalised as `IdentitySettings.desktop_handoff_schemes`
                stores them. An empty allowlist allows nothing.
        """
        self._schemes: frozenset[str] = frozenset(schemes)

    @property
    def target_field(self) -> RedirectTargetField:
        """The request field that carries the target, always `scheme`."""
        return "scheme"

    def canonical_target(self, target: str) -> str | None:
        """The normalised scheme when it is on the allowlist, else `None`.

        Args:
            target: The scheme, in any form `normalise_scheme` accepts.

        Returns:
            The normalised scheme, or `None`.
        """
        scheme = normalise_scheme(target)
        return scheme if scheme in self._schemes else None


class ChromeExtensionRedirectPolicy:
    """A Chrome extension's redirect URI, for extension ids on an allowlist.

    Only `chrome-extension://<id>/...` and `https://<id>.chromiumapp.org/...` are accepted,
    the latter being what `chrome.identity.getRedirectURL()` returns, and only without
    credentials, a port, a query, a fragment, percent escapes or dot segments. This matches
    `readExtensionHandoffTarget` in `@webbpulse/auth`.

    A product that keeps its ids in a comma separated variable, as CarModPicker does with
    `CHROME_EXTENSION_IDS`, passes that string straight in:
    `ChromeExtensionRedirectPolicy(settings.CHROME_EXTENSION_IDS)`.
    """

    def __init__(self, allowed_ids: str | Iterable[str]) -> None:
        """Normalise and check the allowlist, so a misconfiguration fails at startup.

        Args:
            allowed_ids: The extension ids, as an iterable or one comma separated string.
                Each may carry a `chrome-extension://` prefix and a trailing slash; blank
                entries are skipped. An empty allowlist allows nothing.

        Raises:
            ValueError: An entry is not a 32 character Chrome extension id.
        """
        entries = allowed_ids.split(",") if isinstance(allowed_ids, str) else allowed_ids
        cleaned: list[str] = []
        for entry in entries:
            extension_id = normalise_extension_id(entry)
            if not extension_id:
                continue
            if not _EXTENSION_ID_PATTERN.fullmatch(extension_id):
                msg = f"{extension_id!r} cannot be an extension handoff target: use a 32 character Chrome extension id."
                raise ValueError(msg)
            cleaned.append(extension_id)
        self._allowed_ids: frozenset[str] = frozenset(cleaned)

    @property
    def allowed_ids(self) -> frozenset[str]:
        """The normalised extension id allowlist."""
        return self._allowed_ids

    @property
    def target_field(self) -> RedirectTargetField:
        """The request field that carries the target, always `redirect_uri`."""
        return "redirect_uri"

    def extension_id_for(self, redirect_uri: str) -> str | None:
        """The allow-listed extension id `redirect_uri` names, or `None`.

        Args:
            redirect_uri: The redirect URI the extension asked the code to be sent to.

        Returns:
            The extension id, or `None` when the URI is malformed, on another scheme or
            host, or names an extension off the allowlist.
        """
        canonical = self._parse(redirect_uri)
        return None if canonical is None else canonical[0]

    def canonical_target(self, target: str) -> str | None:
        """The redirect URI as `<scheme>://<host><path>` when it is allowed, else `None`.

        Args:
            target: The redirect URI.

        Returns:
            The canonical URI, lower-case scheme and host with `/` for an empty path, or `None`.
        """
        canonical = self._parse(target)
        return None if canonical is None else canonical[1]

    def _parse(self, redirect_uri: str) -> tuple[str, str] | None:
        """The extension id and canonical URI of an allowed redirect URI, or `None`.

        Args:
            redirect_uri: The redirect URI.

        Returns:
            The id and the canonical URI, or `None`.
        """
        if not _REDIRECT_URI_PATTERN.fullmatch(redirect_uri):
            return None
        parts = urlsplit(redirect_uri)
        host = parts.netloc.lower()
        if parts.scheme == "chrome-extension":
            extension_id = host if _EXTENSION_ID_PATTERN.fullmatch(host) else None
        elif parts.scheme == "https":
            match = _CHROMIUMAPP_HOST_PATTERN.fullmatch(host)
            extension_id = match.group(1) if match else None
        else:
            extension_id = None
        if extension_id is None or extension_id not in self._allowed_ids:
            return None
        path = parts.path or "/"
        if not path.startswith("/") or "//" in path or {".", ".."} & set(path.split("/")):
            return None
        return extension_id, f"{parts.scheme}://{host}{path}"


def _invalid() -> HandoffRejected:
    """The one refusal every failed exchange gets, so no outcome is distinguishable."""
    return HandoffRejected(HANDOFF_INVALID_MESSAGE, error_code="HANDOFF_INVALID")


class DesktopHandoffService:
    """Mint and redeem handoff codes over the `identity-tokens` store, under one redirect policy."""

    def __init__(
        self,
        settings: IdentitySettings,
        store: IdentityTokenStore,
        *,
        redirect_policy: RedirectPolicy | None = None,
    ) -> None:
        """Bind the service to a redirect policy, the code lifetime and the token store.

        Args:
            settings: Supplies `desktop_handoff_code_ttl`, and the default policy's schemes.
            store: The `identity-tokens` store codes are written to and spent from.
            redirect_policy: Which targets a code may be bound to. `None` is a
                `DesktopRedirectPolicy` over `settings.desktop_handoff_schemes`. A Chrome
                extension passes `ChromeExtensionRedirectPolicy(allowed_ids)`.
        """
        self._settings = settings
        self._store = store
        self._policy: RedirectPolicy = redirect_policy or DesktopRedirectPolicy(settings.desktop_handoff_schemes)

    @property
    def redirect_policy(self) -> RedirectPolicy:
        """The policy this service binds codes under."""
        return self._policy

    def allows(self, target: str) -> bool:
        """Whether the policy allows `target`, a scheme or redirect URI. An empty allowlist allows nothing."""
        return self._policy.canonical_target(target) is not None

    def _presented_target(self, scheme: str, redirect_uri: str) -> str | None:
        """The target the policy reads, or `None` when the other field was sent instead or as well.

        Args:
            scheme: The `scheme` field as sent.
            redirect_uri: The `redirect_uri` field as sent.

        Returns:
            The value of the policy's field, or `None`.
        """
        if self._policy.target_field == "redirect_uri":
            return None if scheme else redirect_uri
        return None if redirect_uri else scheme

    def mint(
        self,
        user_id: str,
        *,
        code_challenge: str,
        code_challenge_method: str,
        amr: Sequence[str],
        auth_time: int,
        family_id: str,
        scheme: str = "",
        redirect_uri: str = "",
    ) -> MintedHandoff:
        """Mint a single-use code bound to the user, the session's `amr`, the challenge and the target.

        Refuses a target the policy does not allow, a method other than `S256` and a
        malformed challenge before anything is written.

        Args:
            user_id: The signed-in user, `""` for nobody.
            code_challenge: The base64url SHA-256 of the receiver's PKCE verifier.
            code_challenge_method: Must be `S256`.
            amr: The browser session's authentication methods.
            auth_time: The browser session's sign-in time, in epoch seconds.
            family_id: The browser session's refresh family.
            scheme: The desktop scheme, under a `DesktopRedirectPolicy`.
            redirect_uri: The extension redirect URI, under a `ChromeExtensionRedirectPolicy`.

        Returns:
            The code and its lifetime in seconds.

        Raises:
            HandoffRejected: Nobody is signed in, the target is refused, or the challenge is.
        """
        if not user_id:
            msg = "Sign in first."
            raise HandoffRejected(msg, error_code="NOT_AUTHENTICATED", status_code=401)
        presented = self._presented_target(scheme, redirect_uri)
        normalised = None if presented is None else self._policy.canonical_target(presented)
        if normalised is None:
            msg = "This app is not allowed to receive a sign-in handoff."
            raise HandoffRejected(
                msg,
                error_code="HANDOFF_SCHEME_NOT_ALLOWED",
            )
        if code_challenge_method != HANDOFF_CHALLENGE_METHOD:
            msg = "code_challenge_method must be S256."
            raise HandoffRejected(
                msg,
                error_code="HANDOFF_INVALID_REQUEST",
            )
        if not _CHALLENGE_PATTERN.fullmatch(code_challenge):
            msg = "code_challenge must be the base64url SHA-256 of a PKCE verifier."
            raise HandoffRejected(
                msg,
                error_code="HANDOFF_INVALID_REQUEST",
            )
        ttl_seconds = int(self._settings.desktop_handoff_code_ttl.total_seconds())
        code = new_token()
        self._store.put(
            IdentityTokenRecord(
                token_hash=hash_token(code),
                purpose=HANDOFF_PURPOSE,
                user_id=user_id,
                created_at=now_iso(),
                expires_at=ttl_in(ttl_seconds),
                attributes={
                    "code_challenge": code_challenge,
                    self._policy.target_field: normalised,
                    "amr": list(dict.fromkeys(amr)),
                    "auth_time": int(auth_time),
                    "family_id": family_id,
                },
            )
        )
        return MintedHandoff(code=code, expires_in=ttl_seconds)

    def redeem(
        self,
        code: str,
        *,
        code_verifier: str,
        scheme: str = "",
        redirect_uri: str = "",
        now: datetime | None = None,
    ) -> RedeemedHandoff:
        """Spend a code and return what it was bound to, or raise `HandoffRejected`.

        The code is consumed before the verifier and target are checked, so a wrong guess
        burns it and a stolen code cannot be retried. Every failure is the same refusal. A
        code minted under one policy's field cannot be redeemed under the other's.

        Args:
            code: The handoff code.
            code_verifier: The PKCE verifier whose S256 challenge the code was bound to.
            scheme: The desktop scheme, under a `DesktopRedirectPolicy`.
            redirect_uri: The extension redirect URI, under a `ChromeExtensionRedirectPolicy`.
            now: The moment expiry is judged against, the current time by default.

        Returns:
            The user, sign-in state and target the code was bound to.

        Raises:
            HandoffRejected: The code is unknown, spent, expired or for another target, or
                the verifier does not match its challenge.
        """
        if not code or len(code) > _CODE_MAX_LENGTH:
            raise _invalid()
        record = self._store.consume(hash_token(code))
        if record is None or record.purpose != HANDOFF_PURPOSE:
            raise _invalid()
        if is_expired(record.expires_at, now=now or datetime.now(UTC)):
            raise _invalid()
        attributes = record.attributes
        field = self._policy.target_field
        bound_target = str(attributes.get(field, ""))
        presented = self._presented_target(scheme, redirect_uri)
        canonical = None if presented is None else self._policy.canonical_target(presented)
        if not bound_target or canonical is None or not constant_time_equals(bound_target, canonical):
            raise _invalid()
        if not _VERIFIER_PATTERN.fullmatch(code_verifier):
            raise _invalid()
        challenge = str(attributes.get("code_challenge", ""))
        if not challenge or not constant_time_equals(pkce_challenge(code_verifier), challenge):
            raise _invalid()
        raw_amr = attributes.get("amr") or ()
        return RedeemedHandoff(
            user_id=record.user_id,
            amr=tuple(str(method) for method in raw_amr),
            auth_time=int(attributes.get("auth_time", 0) or 0),
            scheme=bound_target if field == "scheme" else "",
            source_family_id=str(attributes.get("family_id", "")),
            redirect_uri=bound_target if field == "redirect_uri" else "",
        )
