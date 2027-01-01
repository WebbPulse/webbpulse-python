"""OAuth sign-in and account linking: providers, the state store, and the link service.

Synchronous and free of FastAPI; the routes live in `oauth_routes.py`. Auto-link attaches an
identity to an existing account only when both emails are verified.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import random
import secrets
import threading
import time
from abc import ABC, abstractmethod
from concurrent.futures import Future
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol
from urllib.parse import quote, urlencode, urlsplit

from webbpulse.dynamodb import ConditionFailed, now_iso, ttl_in
from webbpulse.identity.crypto import EnvelopeCipher, SealedSecret, SecretMasterKeyCipher, resolve_totp_master_key
from webbpulse.identity.hooks import AuthenticationRefused
from webbpulse.identity.storage import constant_time_equals, is_expired
from webbpulse.pagination import iter_all

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Callable, Mapping

    from webbpulse.dynamodb import Repository
    from webbpulse.identity.crypto import TotpCipher
    from webbpulse.identity.hooks import IdentityHooks
    from webbpulse.identity.settings import IdentitySettings
    from webbpulse.identity.storage import CredentialStore, PasskeyStore

__all__ = [
    "APPLE_PROVIDER",
    "GITHUB_PROVIDER",
    "GOOGLE_PROVIDER",
    "OAUTH_LINKS_TABLE",
    "OAUTH_LINK_BINDING_COOKIE",
    "OAUTH_LINK_USER_INDEX",
    "OAUTH_STATES_TABLE",
    "OAUTH_STATE_TTL_SECONDS",
    "PROVIDERS",
    "PROVIDER_TOKEN_PURPOSE",
    "DynamoOAuthLinkStore",
    "DynamoOAuthStateStore",
    "HttpClient",
    "HttpResponse",
    "HttpxClient",
    "InMemoryOAuthLinkStore",
    "InMemoryOAuthStateStore",
    "OAuthAuthorization",
    "OAuthIdentity",
    "OAuthLinkRecord",
    "OAuthLinkStore",
    "OAuthMode",
    "OAuthProviderConfig",
    "OAuthRejected",
    "OAuthService",
    "OAuthStateRecord",
    "OAuthStateStore",
    "ProviderTokens",
    "link_binding_matches",
    "new_link_binding",
    "provider_account_key",
]

_log = logging.getLogger(__name__)

OAUTH_STATES_TABLE: Final = "oauth-states"
OAUTH_LINKS_TABLE: Final = "oauth-links"

OAUTH_LINK_USER_INDEX: Final = "user_id-index"

OAUTH_STATE_TTL_SECONDS: Final = 600

OAUTH_LINK_BINDING_COOKIE: Final = "wp_oauth_link"
"""The cookie tying a `link` state to the browser that started it."""

GOOGLE_PROVIDER: Final = "google"
GITHUB_PROVIDER: Final = "github"
APPLE_PROVIDER: Final = "apple"

APPLE_ISSUER: Final = "https://appleid.apple.com"

APPLE_CLIENT_SECRET_TTL_SECONDS: Final = 300
"""How long a minted Apple client secret lives. Minted per use, so it need not last."""

PROVIDER_TOKEN_PURPOSE: Final = "oauth-provider-token"
"""The cipher purpose for a provider token, so it never opens as any other sealed secret."""

REVOKE_ATTEMPTS: Final = 3
"""How many times a provider token revoke is sent before it is given up."""

REVOKE_ATTEMPT_SECONDS: Final = 3.0
"""The longest one revoke attempt is waited for, connection and answer together."""

REVOKE_RETRY_BASE_DELAY: Final = 0.25
"""The longest first pause between revoke attempts, in seconds. Each attempt doubles it.

With `REVOKE_ATTEMPTS` and `REVOKE_ATTEMPT_SECONDS` this keeps one token's revoke under ten
seconds, whatever the provider does.
"""

PROFILE_NAME_MAX_LENGTH: Final = 200

type OAuthMode = Literal["login", "link"]

AMR_OAUTH: Final = "oauth"


class OAuthRejected(Exception):
    """An OAuth start, callback, link or unlink was refused.

    Same shape as `LoginRejected` and `MfaRejected` so the router renders all three alike.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "OAUTH_FAILED",
        status_code: int = 400,
    ) -> None:
        """Record the refusal message, its error code and the status to answer with."""
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Just enough of a response for this module: the status and the parsed JSON body.

    Deliberately not a wrapper around `httpx.Response`, so a test can build one directly.
    """

    status_code: int
    json_body: Any

    @property
    def ok(self) -> bool:
        """Whether the status is a 2xx."""
        return 200 <= self.status_code < 300


class HttpClient(Protocol):
    """The two calls this module makes against a provider.

    A Protocol, so `HttpxClient` and a test double satisfy it without inheritance.
    """

    def post_form(self, url: str, *, data: Mapping[str, str], headers: Mapping[str, str]) -> HttpResponse:
        """Post an `application/x-www-form-urlencoded` body. The token exchange."""
        ...

    def get_json(self, url: str, *, headers: Mapping[str, str]) -> HttpResponse:
        """Fetch a JSON document. Userinfo, the GitHub emails list, and a JWKS."""
        ...


class HttpxClient:
    """`HttpClient` over `httpx`, built once and reused.

    Sets an explicit timeout on every call, and builds the client lazily so importing this
    module needs no `httpx`. `transport_factory` supplies the transport the built client uses,
    such as `PublicUrlGuard.transport` to pin each request to an approved address.
    """

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        client: Any = None,
        transport_factory: Callable[[], Any] | None = None,
    ) -> None:
        """Hold the per-call timeout, an already-built client, or a factory for the transport."""
        self._timeout = timeout
        self._client = client
        self._transport_factory = transport_factory

    def _require(self) -> Any:
        """Build the `httpx` client on first use, and return it thereafter."""
        if self._client is None:
            import httpx  # noqa: PLC0415

            transport = self._transport_factory() if self._transport_factory is not None else None
            self._client = httpx.Client(timeout=self._timeout, follow_redirects=False, transport=transport)
        return self._client

    def post_form(self, url: str, *, data: Mapping[str, str], headers: Mapping[str, str]) -> HttpResponse:
        """Post an `application/x-www-form-urlencoded` body."""
        response = self._require().post(url, data=dict(data), headers=dict(headers))
        return _response_from(response)

    def get_json(self, url: str, *, headers: Mapping[str, str]) -> HttpResponse:
        """Fetch a JSON document."""
        response = self._require().get(url, headers=dict(headers))
        return _response_from(response)


def _response_from(response: Any) -> HttpResponse:
    """Read a client library's response into this module's own shape.

    A body that is not JSON becomes `None` rather than raising.
    """
    try:
        body = response.json()
    except Exception:
        body = None
    return HttpResponse(status_code=int(response.status_code), json_body=body)


@dataclass(frozen=True, slots=True)
class OAuthProviderConfig:
    """Everything that differs between one provider and the next, in one place.

    A table rather than a branch per step, so a third provider is a new entry.
    """

    name: str
    authorize_url: str
    token_url: str
    display_name: str = ""
    userinfo_url: str = ""
    emails_url: str = ""
    jwks_url: str = ""
    id_token_issuers: tuple[str, ...] = ()
    scope: str = ""
    supports_pkce: bool = False
    returns_id_token: bool = False
    revoke_url: str = ""
    extra_authorize_params: Mapping[str, str] = field(default_factory=dict)

    @property
    def uses_form_post(self) -> bool:
        """Whether the provider answers with a cross-site POST rather than a redirect."""
        return self.extra_authorize_params.get("response_mode") == "form_post"


PROVIDERS: Final[Mapping[str, OAuthProviderConfig]] = {
    GOOGLE_PROVIDER: OAuthProviderConfig(
        name=GOOGLE_PROVIDER,
        display_name="Google",
        authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
        token_url="https://oauth2.googleapis.com/token",
        jwks_url="https://www.googleapis.com/oauth2/v3/certs",
        id_token_issuers=("https://accounts.google.com", "accounts.google.com"),
        scope="openid email profile",
        supports_pkce=True,
        returns_id_token=True,
        extra_authorize_params={"prompt": "select_account"},
    ),
    GITHUB_PROVIDER: OAuthProviderConfig(
        name=GITHUB_PROVIDER,
        display_name="GitHub",
        authorize_url="https://github.com/login/oauth/authorize",
        token_url="https://github.com/login/oauth/access_token",
        userinfo_url="https://api.github.com/user",
        emails_url="https://api.github.com/user/emails",
        scope="read:user user:email",
        supports_pkce=False,
        returns_id_token=False,
    ),
    APPLE_PROVIDER: OAuthProviderConfig(
        name=APPLE_PROVIDER,
        display_name="Apple",
        authorize_url=f"{APPLE_ISSUER}/auth/authorize",
        token_url=f"{APPLE_ISSUER}/auth/token",
        jwks_url=f"{APPLE_ISSUER}/auth/keys",
        revoke_url=f"{APPLE_ISSUER}/auth/revoke",
        id_token_issuers=(APPLE_ISSUER,),
        scope="name email",
        supports_pkce=False,
        returns_id_token=True,
        extra_authorize_params={"response_mode": "form_post"},
    ),
}


def provider_account_key(provider: str, subject: str) -> str:
    """The `oauth-links` partition key: `"<provider>#<subject>"`.

    The provider is part of the key because a subject is only unique within its provider.
    """
    return f"{provider}#{subject}"


@dataclass(frozen=True, slots=True)
class OAuthStateRecord:
    """One in-flight authorization, written before the redirect and spent by the callback.

    Holds the PKCE verifier and the nonce, which never reach the browser. `return_to` is
    validated against the allow-list when it is stored, so a stored row is safe to use.
    `profile_name` is a name the provider sent with its callback rather than in a token.
    """

    state: str
    provider: str
    mode: OAuthMode
    created_at: str
    expires_at: int
    pkce_verifier: str = ""
    nonce: str = ""
    return_to: str = ""
    user_id: str = ""
    redirect_uri: str = ""
    binding: str = ""
    profile_name: str = ""


@dataclass(frozen=True, slots=True)
class OAuthLinkRecord:
    """One provider identity attached to one local user.

    A provider is an identity source, so no token is stored for signing in. The exception
    is `provider_token`, the sealed refresh token of a provider with a `revoke_url`, kept
    only so account deletion can revoke it. `provider_email_disabled` records the provider
    saying it will not forward mail to this address.
    """

    provider_subject: str
    provider: str
    subject: str
    user_id: str
    linked_at: str
    provider_email: str = ""
    provider_email_verified: bool = False
    last_login_at: str = ""
    provider_login: str = ""
    provider_email_disabled: bool = False
    provider_token: SealedSecret | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class OAuthIdentity:
    """What a provider said about the person who just authenticated.

    Normalised across providers. `email_verified` is `False` unless the provider positively
    asserted otherwise, and the auto-link decision turns on it. `provider_refresh_token` is
    set only for a provider with a `revoke_url`, and is sealed before it is stored.
    """

    provider: str
    subject: str
    email: str
    email_verified: bool
    name: str = ""
    login: str = ""
    provider_refresh_token: str = field(default="", repr=False)

    @property
    def account_key(self) -> str:
        """The `oauth-links` partition key for this identity."""
        return provider_account_key(self.provider, self.subject)


@dataclass(frozen=True, slots=True)
class OAuthAuthorization:
    """The redirect a `start` produces: where to send the browser, and the state it spent."""

    authorization_url: str
    state: str


class OAuthStateStore(ABC):
    """The `oauth-states` table: hash `state`, TTL `expires_at`, ten minutes.

    Single use is enforced by `consume`, which must be one conditional operation.
    """

    @abstractmethod
    def put(self, record: OAuthStateRecord) -> None:
        """Write a fresh state. Called once, immediately before the redirect."""

    @abstractmethod
    def consume(self, state: str) -> OAuthStateRecord | None:
        """Atomically spend a state and return it, or `None` if unknown or expired.

        Expiry is checked here as well as by the table TTL, which is storage reclamation
        rather than an access control.
        """


class OAuthLinkStore(ABC):
    """The `oauth-links` table: hash `provider_subject`, GSI `user_id-index`, no TTL ever.

    Never a TTL: a sign-in method that expires on a schedule locks a user out.
    """

    @abstractmethod
    def get(self, provider_subject: str) -> OAuthLinkRecord | None:
        """The link for a `"<provider>#<subject>"` key, or `None`.

        Must be a strongly consistent read of the base table, since it gates a sign-in.
        """

    @abstractmethod
    def put(self, record: OAuthLinkRecord) -> None:
        """Write or replace a link."""

    @abstractmethod
    def list_for_user(self, user_id: str) -> list[OAuthLinkRecord]:
        """Every link for a user. Backed by the GSI, so it may be slightly stale."""

    @abstractmethod
    def delete(self, provider_subject: str) -> None:
        """Remove a link. Idempotent: removing an absent one is not an error."""

    @abstractmethod
    def claim(self, record: OAuthLinkRecord) -> bool:
        """Write a link only if that provider identity is not already attached to somebody.

        The condition is the security control: two concurrent callbacks for one identity
        must not both succeed. Returns `False` when the key already exists.
        """

    @abstractmethod
    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every link a user holds, returning how many rows went.

        The account deletion purge, which unlinks unconditionally rather than asking
        `has_other_sign_in_method` as `unlink` does. Idempotent: a user with none returns zero.
        """


class InMemoryOAuthStateStore(OAuthStateStore):
    """Dict-backed `OAuthStateStore`, with the same single-use and expiry semantics."""

    def __init__(self) -> None:
        """Start with an empty state table."""
        self._items: dict[str, OAuthStateRecord] = {}

    def put(self, record: OAuthStateRecord) -> None:
        """Write a fresh state."""
        self._items[record.state] = record

    def consume(self, state: str) -> OAuthStateRecord | None:
        """Spend a state, returning `None` when it is unknown or expired."""
        record = self._items.pop(state, None)
        if record is None or is_expired(record.expires_at):
            return None
        return record


class InMemoryOAuthLinkStore(OAuthLinkStore):
    """Dict-backed `OAuthLinkStore`, keyed as the table is."""

    def __init__(self) -> None:
        """Start with an empty link table."""
        self._items: dict[str, OAuthLinkRecord] = {}

    def get(self, provider_subject: str) -> OAuthLinkRecord | None:
        """The link for a provider-subject key, or `None`."""
        return self._items.get(provider_subject)

    def put(self, record: OAuthLinkRecord) -> None:
        """Write or replace a link."""
        self._items[record.provider_subject] = record

    def list_for_user(self, user_id: str) -> list[OAuthLinkRecord]:
        """Every link for a user."""
        return [record for record in self._items.values() if record.user_id == user_id]

    def delete(self, provider_subject: str) -> None:
        """Remove a link, tolerating an absent one."""
        self._items.pop(provider_subject, None)

    def claim(self, record: OAuthLinkRecord) -> bool:
        """Write a link only if that provider identity is not already attached."""
        if record.provider_subject in self._items:
            return False
        self._items[record.provider_subject] = record
        return True

    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every link a user holds, returning how many rows went."""
        keys = [key for key, record in self._items.items() if record.user_id == user_id]
        for key in keys:
            del self._items[key]
        return len(keys)


class DynamoOAuthStateStore(OAuthStateStore):
    """`OAuthStateStore` over a `webbpulse.dynamodb.Repository`.

    Takes the repository rather than building one, so the caller owns the table name.
    """

    def __init__(self, repository: Repository) -> None:
        """Hold the repository the state rows are read from and written to."""
        self._repo = repository

    def put(self, record: OAuthStateRecord) -> None:
        """Write a fresh state row."""
        self._repo.put(
            {
                "state": record.state,
                "provider": record.provider,
                "mode": record.mode,
                "created_at": record.created_at,
                "expires_at": record.expires_at,
                "pkce_verifier": record.pkce_verifier,
                "nonce": record.nonce,
                "return_to": record.return_to,
                "user_id": record.user_id,
                "redirect_uri": record.redirect_uri,
                "binding": record.binding,
                "profile_name": record.profile_name,
            }
        )

    def consume(self, state: str) -> OAuthStateRecord | None:
        """Spend the row with a conditional delete that returns what it deleted.

        `ReturnValues=ALL_OLD` makes this one operation, so a second callback carrying the
        same state finds nothing.
        """
        from botocore.exceptions import ClientError  # noqa: PLC0415

        try:
            response = self._repo.table.delete_item(
                Key={"state": state},
                ConditionExpression="attribute_exists(#s)",
                ExpressionAttributeNames={"#s": "state"},
                ReturnValues="ALL_OLD",
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return None
            raise
        item = response.get("Attributes")
        if not item:
            return None
        record = _state_from_item(item)
        return None if is_expired(record.expires_at) else record


class DynamoOAuthLinkStore(OAuthLinkStore):
    """`OAuthLinkStore` over a `webbpulse.dynamodb.Repository`, with the `user_id-index` GSI."""

    def __init__(self, repository: Repository) -> None:
        """Hold the repository the link rows are read from and written to."""
        self._repo = repository

    def get(self, provider_subject: str) -> OAuthLinkRecord | None:
        """The link for a provider-subject key, read consistently from the base table."""
        item = self._repo.get({"provider_subject": provider_subject}, consistent=True)
        return _link_from_item(item) if item is not None else None

    def put(self, record: OAuthLinkRecord) -> None:
        """Write or replace a link."""
        self._repo.put(_link_to_item(record))

    def list_for_user(self, user_id: str) -> list[OAuthLinkRecord]:
        """Every link for a user, from the GSI, so it may be slightly stale."""
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        return [
            _link_from_item(item)
            for item in iter_all(
                self._repo.query_pages(KeyCondition("user_id").eq(user_id), index_name=OAUTH_LINK_USER_INDEX),
                reason="operator-listing",
            )
        ]

    def delete(self, provider_subject: str) -> None:
        """Remove a link, tolerating an absent one."""
        self._repo.delete({"provider_subject": provider_subject})

    def claim(self, record: OAuthLinkRecord) -> bool:
        """Conditionally write a link, returning `False` when the key already exists."""
        from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

        try:
            self._repo.put(
                _link_to_item(record),
                condition=Attr("provider_subject").not_exists(),
            )
        except ConditionFailed:
            return False
        return True

    def delete_all_for_user(self, user_id: str) -> int:
        """Remove every link a user holds, returning how many rows went.

        Enumerates through the `user_id-index` GSI, whose read may be slightly stale, and
        batches the deletes.
        """
        from boto3.dynamodb.conditions import Key as KeyCondition  # noqa: PLC0415

        keys = [
            {"provider_subject": str(item["provider_subject"])}
            for item in iter_all(
                self._repo.query_pages(
                    KeyCondition("user_id").eq(user_id),
                    index_name=OAUTH_LINK_USER_INDEX,
                    projection="provider_subject",
                ),
                reason="cleanup-sweep",
            )
        ]
        return self._repo.delete_many(keys)


def _link_to_item(record: OAuthLinkRecord) -> dict[str, Any]:
    """Render a link record as the item shape the table stores.

    The token and the disabled flag are written only when set, so a row without them keeps
    the shape it always had.
    """
    item: dict[str, Any] = {
        "provider_subject": record.provider_subject,
        "provider": record.provider,
        "subject": record.subject,
        "user_id": record.user_id,
        "linked_at": record.linked_at,
        "provider_email": record.provider_email,
        "provider_email_verified": record.provider_email_verified,
        "last_login_at": record.last_login_at,
        "provider_login": record.provider_login,
    }
    if record.provider_email_disabled:
        item["provider_email_disabled"] = True
    if record.provider_token is not None:
        item.update(record.provider_token.as_item())
    return item


def _state_from_item(item: Mapping[str, Any]) -> OAuthStateRecord:
    """Read a state row defensively, so a row written by an older version still loads."""
    mode = str(item.get("mode", "login"))
    return OAuthStateRecord(
        state=str(item["state"]),
        provider=str(item.get("provider", "")),
        mode="link" if mode == "link" else "login",
        created_at=str(item.get("created_at", "")),
        expires_at=int(item.get("expires_at", 0)),
        pkce_verifier=str(item.get("pkce_verifier", "")),
        nonce=str(item.get("nonce", "")),
        return_to=str(item.get("return_to", "")),
        user_id=str(item.get("user_id", "")),
        redirect_uri=str(item.get("redirect_uri", "")),
        binding=str(item.get("binding", "")),
        profile_name=str(item.get("profile_name", "")),
    )


def _link_from_item(item: Mapping[str, Any]) -> OAuthLinkRecord:
    """Read a link row into an `OAuthLinkRecord`."""
    return OAuthLinkRecord(
        provider_subject=str(item["provider_subject"]),
        provider=str(item.get("provider", "")),
        subject=str(item.get("subject", "")),
        user_id=str(item.get("user_id", "")),
        linked_at=str(item.get("linked_at", "")),
        provider_email=str(item.get("provider_email", "")),
        provider_email_verified=bool(item.get("provider_email_verified", False)),
        last_login_at=str(item.get("last_login_at", "")),
        provider_login=str(item.get("provider_login", "")),
        provider_email_disabled=bool(item.get("provider_email_disabled", False)),
        provider_token=_sealed_token_from_item(item),
    )


def _sealed_token_from_item(item: Mapping[str, Any]) -> SealedSecret | None:
    """The sealed provider token on a link row, or `None` for a row that carries none."""
    if not item.get("secret_ciphertext"):
        return None
    return SealedSecret.from_item(item)


def new_link_binding() -> tuple[str, str]:
    """A fresh browser secret for a login or link start and the digest the state row keeps.

    The secret goes to the browser in `OAUTH_LINK_BINDING_COOKIE`; only its SHA-256 is
    stored, so a leaked state row cannot be replayed from another browser.
    """
    secret = _b64url(secrets.token_bytes(32))
    return secret, _binding_digest(secret)


def link_binding_matches(record: OAuthStateRecord, presented: str) -> bool:
    """Whether the callback came from the browser that started this state.

    A row with no binding, such as one written by an older version, always matches here;
    the callback route refuses an unbound row itself.
    """
    if not record.binding:
        return True
    if not presented:
        return False
    return constant_time_equals(record.binding, _binding_digest(presented))


def _binding_digest(secret: str) -> str:
    """The SHA-256 of a binding secret, base64url without padding."""
    return _b64url(hashlib.sha256(secret.encode("ascii")).digest())


def _b64url(raw: bytes) -> str:
    """base64url with no padding, which is what RFC 7636 and JWS both want."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def new_pkce_verifier() -> str:
    """A fresh RFC 7636 code verifier: 32 bytes base64url, the RFC's minimum length."""
    return _b64url(secrets.token_bytes(32))


def pkce_challenge(verifier: str) -> str:
    """The `S256` challenge for a verifier: base64url of its SHA-256, never `plain`."""
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def _configured_client_id(settings: IdentitySettings, provider: str) -> str:
    """The configured client id for a provider, or an empty string."""
    if provider == GOOGLE_PROVIDER:
        return settings.google_client_id
    if provider == GITHUB_PROVIDER:
        return settings.github_client_id
    if provider == APPLE_PROVIDER:
        return settings.apple_client_id
    return ""


def _held_secrets(client_secrets: Mapping[str, str] | None) -> Mapping[str, str]:
    """The client secrets to keep, copying a plain map and keeping a `LazySecrets` as it is.

    Copying a `LazySecrets` would call its loader, which is exactly the build-time read it
    exists to defer.
    """
    from webbpulse.security import LazySecrets  # noqa: PLC0415

    if isinstance(client_secrets, LazySecrets):
        return client_secrets
    return dict(client_secrets) if client_secrets is not None else {}


def _has_client_secret(settings: IdentitySettings, client_secrets: Mapping[str, str], provider: str) -> bool:
    """Whether a client secret is configured, without raising or logging.

    Apple's is minted, so it also needs the team and key ids that identify the key.
    """
    if not client_secrets.get(provider, ""):
        return False
    if provider == APPLE_PROVIDER:
        return bool(settings.apple_team_id and settings.apple_key_id)
    return True


def _usable_client_secret(settings: IdentitySettings, client_secrets: Mapping[str, str], provider: str) -> str:
    """The client secret to send a provider, refusing with a 503 when none is configured.

    The refusal deliberately says nothing about how the service is configured; the detail
    goes to the log line instead.
    """
    if not _has_client_secret(settings, client_secrets, provider):
        _log.error(
            "No OAuth client secret configured.",
            extra={"event": "oauth.misconfigured", "provider": provider},
        )
        raise _provider_unavailable()
    secret = client_secrets[provider]
    return _apple_client_secret(settings, secret) if provider == APPLE_PROVIDER else secret


def _apple_client_secret(settings: IdentitySettings, private_key: str) -> str:
    """Mint the short-lived ES256 JWT Apple takes in place of a static client secret.

    A key that will not sign refuses like a missing secret. Only the exception's type reaches
    the log, since its text could quote the key.
    """
    import jwt  # noqa: PLC0415

    now = int(time.time())
    try:
        return jwt.encode(
            {
                "iss": settings.apple_team_id,
                "iat": now,
                "exp": now + APPLE_CLIENT_SECRET_TTL_SECONDS,
                "aud": APPLE_ISSUER,
                "sub": settings.apple_client_id,
            },
            private_key.replace("\\n", "\n"),
            algorithm="ES256",
            headers={"kid": settings.apple_key_id},
        )
    except Exception as exc:
        _log.error(
            "Could not sign the Apple client secret.",
            extra={"event": "oauth.misconfigured", "provider": APPLE_PROVIDER, "reason": type(exc).__name__},
        )
        raise _provider_unavailable() from exc


def published_provider_keys(http: HttpClient, config: OAuthProviderConfig) -> list[Any] | None:
    """A provider's published JWKS entries, or `None` when it answered with something else.

    Fetched per verification so a key rotation needs no invalidation. A transport failure
    propagates, since the caller decides what that means.
    """
    response = http.get_json(config.jwks_url, headers={"accept": "application/json"})
    if not response.ok or not isinstance(response.json_body, dict):
        return None
    keys = response.json_body.get("keys")
    return keys if isinstance(keys, list) else None


def provider_key_for(keys: list[Any], kid: str) -> Any:
    """The public key published under this `kid`, or `None` when it is not published."""
    import jwt  # noqa: PLC0415

    for entry in keys:
        if isinstance(entry, dict) and str(entry.get("kid", "")) == kid:
            return jwt.PyJWK.from_dict(dict(entry)).key
    return None


def _is_transient(exc: Exception) -> bool:
    """Whether a failed request was a timeout or a connection error, so a retry can succeed.

    Args:
        exc: What the HTTP client raised.

    Returns:
        True for a timeout or a connection that failed or was dropped.
    """
    if isinstance(exc, TimeoutError | ConnectionError):
        return True
    try:
        import httpx  # noqa: PLC0415
    except ImportError:
        return False
    return isinstance(exc, httpx.TimeoutException | httpx.NetworkError | httpx.RemoteProtocolError)


def _answer_within(send: Callable[[], HttpResponse], seconds: float) -> HttpResponse:
    """Run one request, waiting at most `seconds` for its answer.

    The wait is on the wall clock because an `httpx` timeout bounds each phase of a request
    rather than the whole. A request that outlasts it is left to finish on its daemon thread.

    Args:
        send: Sends the request.
        seconds: The longest to wait.

    Returns:
        The provider's answer.

    Raises:
        TimeoutError: No answer came in time. Whatever `send` raises also propagates.
    """
    answer: Future[HttpResponse] = Future()

    def run() -> None:
        """Send the request and hand its outcome to the waiting caller."""
        try:
            answer.set_result(send())
        except Exception as exc:
            answer.set_exception(exc)

    threading.Thread(target=run, name="provider-token-revoke", daemon=True).start()
    return answer.result(timeout=seconds)


def _send_with_retries(send: Callable[[], HttpResponse]) -> HttpResponse:
    """Send a revoke, retrying a timeout, a connection error or a 5xx with jittered backoff.

    Args:
        send: Sends the request. Repeating it must be safe, as revoking a token twice is.

    Returns:
        The first answer below 500, or the last attempt's answer whatever it is.

    Raises:
        Exception: The last attempt's failure, or at once any failure a retry cannot fix.
    """
    for attempt in range(REVOKE_ATTEMPTS - 1):
        try:
            response = _answer_within(send, REVOKE_ATTEMPT_SECONDS)
        except Exception as exc:
            if not _is_transient(exc):
                raise
        else:
            if response.status_code < 500:
                return response
        time.sleep(REVOKE_RETRY_BASE_DELAY * (2**attempt) * random.uniform(0.5, 1.0))
    return _answer_within(send, REVOKE_ATTEMPT_SECONDS)


class ProviderTokens:
    """Seal a provider's refresh token onto its link, and revoke it when the link goes.

    Best effort throughout. Neither a sign-in nor a deletion may fail because of this class,
    so every failure becomes a log line carrying the exception type and never its text. The
    cipher is the one `totp_cipher` selects, resolved at use, so a product without one simply
    stores no tokens.
    """

    def __init__(
        self,
        settings: IdentitySettings,
        *,
        links: OAuthLinkStore,
        client_secrets: Mapping[str, str] | None = None,
        http_client: HttpClient | None = None,
        kms_client: Any = None,
    ) -> None:
        """Hold the settings, link store, client secrets, HTTP client and KMS client to use."""
        self._settings = settings
        self._links = links
        self._secrets = _held_secrets(client_secrets)
        self._http = http_client if http_client is not None else HttpxClient()
        self._kms = kms_client

    def _cipher(self) -> TotpCipher | None:
        """The configured cipher, or `None` when this deployment has no key to seal with."""
        if self._settings.totp_cipher == "secret":
            raw = self._settings.totp_master_key_bytes
            if not raw:
                resolved = resolve_totp_master_key()
                raw = base64.b64decode(resolved.encode("ascii"), validate=True) if resolved else b""
            return SecretMasterKeyCipher(raw) if raw else None
        if self._settings.data_key_arn and self._kms is not None:
            return EnvelopeCipher(self._settings.data_key_arn, self._kms)
        return None

    def seal(self, identity: OAuthIdentity, user_id: str) -> SealedSecret | None:
        """Seal the identity's refresh token for this user, or `None` when nothing can be stored."""
        token = identity.provider_refresh_token
        config = PROVIDERS.get(identity.provider)
        if not token or config is None or not config.revoke_url:
            return None
        reason = "no_cipher"
        try:
            cipher = self._cipher()
            if cipher is not None:
                return cipher.seal(token.encode("utf-8"), user_id=user_id, purpose=PROVIDER_TOKEN_PURPOSE)
        except Exception as exc:
            reason = type(exc).__name__
        _log.warning(
            "A provider token could not be stored, so it cannot be revoked at deletion.",
            extra={
                "event": "oauth.provider_token_not_stored",
                "provider": identity.provider,
                "user_id": user_id,
                "reason": reason,
            },
        )
        return None

    def revoke(self, record: OAuthLinkRecord) -> bool:
        """Revoke the token stored on this link, returning whether the provider confirmed it.

        A timeout, a connection error or a 5xx is retried, up to `REVOKE_ATTEMPTS` attempts
        and under ten seconds in all. Any other answer is final, since a 4xx such as
        `invalid_grant` reads the same however often it is asked. Never raises. A link with
        no stored token has nothing to revoke.
        """
        config = PROVIDERS.get(record.provider)
        if config is None or not config.revoke_url:
            return False
        if record.provider_token is None:
            _log.info(
                "A link holds no provider token to revoke.",
                extra={"event": "oauth.provider_token_absent", "provider": record.provider, "user_id": record.user_id},
            )
            return False
        try:
            cipher = self._cipher()
            if cipher is None:
                self._revoke_failed(record, reason="no_cipher")
                return False
            token = cipher.open(record.provider_token, user_id=record.user_id, purpose=PROVIDER_TOKEN_PURPOSE)
            url = config.revoke_url
            form = {
                "client_id": _configured_client_id(self._settings, record.provider),
                "client_secret": _usable_client_secret(self._settings, self._secrets, record.provider),
                "token": token.decode("utf-8"),
                "token_type_hint": "refresh_token",
            }
            response = _send_with_retries(
                lambda: self._http.post_form(url, data=form, headers={"Accept": "application/json"})
            )
        except Exception as exc:
            self._revoke_failed(record, reason=type(exc).__name__)
            return False
        if not response.ok:
            body = response.json_body if isinstance(response.json_body, dict) else {}
            self._revoke_failed(
                record,
                reason="refused",
                status=response.status_code,
                error=str(body.get("error", ""))[:64],
            )
            return False
        _log.info(
            "A provider token was revoked.",
            extra={"event": "oauth.provider_token_revoked", "provider": record.provider, "user_id": record.user_id},
        )
        return True

    def revoke_stored(self, provider_subject: str, *, user_id: str) -> bool:
        """Revoke the token on a link, re-read from the base table.

        The `user_id-index` may not project the token and may be stale, so only the base row
        counts, and only while it still belongs to this user. Never raises.
        """
        try:
            record = self._links.get(provider_subject)
        except Exception as exc:
            _log.warning(
                "A link could not be read to revoke its provider token.",
                extra={
                    "event": "oauth.provider_token_revoke_failed",
                    "user_id": user_id,
                    "reason": type(exc).__name__,
                },
            )
            return False
        if record is None or record.user_id != user_id:
            return False
        return self.revoke(record)

    def revoke_for_user(self, user_id: str) -> int:
        """Revoke every stored token this user holds, returning how many were revoked. Never raises."""
        try:
            listed = self._links.list_for_user(user_id)
        except Exception as exc:
            _log.warning(
                "A user's links could not be listed to revoke their provider tokens.",
                extra={
                    "event": "oauth.provider_token_revoke_failed",
                    "user_id": user_id,
                    "reason": type(exc).__name__,
                },
            )
            return 0
        return sum(1 for record in listed if self.revoke_stored(record.provider_subject, user_id=user_id))

    def _revoke_failed(self, record: OAuthLinkRecord, *, reason: str, status: int = 0, error: str = "") -> None:
        """Log a revoke that did not land, which is the only record of it once the row goes."""
        _log.warning(
            "A provider token could not be revoked.",
            extra={
                "event": "oauth.provider_token_revoke_failed",
                "provider": record.provider,
                "user_id": record.user_id,
                "reason": reason,
                "status": status,
                "error": error,
            },
        )


class OAuthService:
    """Provider start, callback, link, list and unlink, with no FastAPI in sight.

    Built once per execution environment and holds no request state. `client_secrets` is
    kept out of settings so a secret never reaches a `repr` or a log line. Pass a
    `webbpulse.security.LazySecrets` to defer reading them until a sign-in first needs one.
    """

    def __init__(
        self,
        settings: IdentitySettings,
        hooks: IdentityHooks,
        *,
        states: OAuthStateStore,
        links: OAuthLinkStore,
        credentials: CredentialStore | None = None,
        client_secrets: Mapping[str, str] | None = None,
        http_client: HttpClient | None = None,
        passkeys: PasskeyStore | None = None,
        kms_client: Any = None,
    ) -> None:
        """Hold the settings, hooks, stores, client secrets and HTTP client to use.

        `passkeys` lets the unlink guard count a passwordless passkey as a way back in.
        `kms_client` seals a provider token when `totp_cipher` is `kms`.
        """
        self._settings = settings
        self._hooks = hooks
        self._states = states
        self._links = links
        self._credentials = credentials
        self._passkeys = passkeys
        self._secrets = _held_secrets(client_secrets)
        self._http = http_client if http_client is not None else HttpxClient()
        self._tokens = ProviderTokens(
            settings,
            links=links,
            client_secrets=self._secrets,
            http_client=self._http,
            kms_client=kms_client,
        )

    def enabled_providers(self) -> list[str]:
        """The providers this product has both switched on and given a client id.

        This is what decides whether the routes mount at all.
        """
        return [name for name in self._settings.oauth_providers if self._client_id(name)]

    def available_providers(self) -> list[OAuthProviderConfig]:
        """The providers a sign-in button should actually be drawn for.

        Stricter than `enabled_providers`: a provider also needs a client secret to complete
        a sign-in. Returned in the order `PROVIDERS` defines, so the layout is stable.
        """
        return [
            config
            for name, config in PROVIDERS.items()
            if name in self._settings.oauth_providers and self._client_id(name) and self._has_secret(name)
        ]

    def accepts_form_post(self) -> bool:
        """Whether any enabled provider answers its callback with a form post."""
        return any(PROVIDERS[name].uses_form_post for name in self.enabled_providers())

    def _has_secret(self, provider: str) -> bool:
        """Whether a client secret is configured, without raising or logging."""
        return _has_client_secret(self._settings, self._secrets, provider)

    def _provider(self, provider: str) -> OAuthProviderConfig:
        """The config for an enabled provider, refusing an unknown or disabled one."""
        config = PROVIDERS.get(provider)
        if config is None or provider not in self.enabled_providers():
            msg = "That sign-in provider is not available."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_PROVIDER_UNKNOWN",
                status_code=404,
            )
        return config

    def _client_id(self, provider: str) -> str:
        """The configured client id for a provider, or an empty string."""
        return _configured_client_id(self._settings, provider)

    def _client_secret(self, provider: str) -> str:
        """The client secret for a provider, refusing with a 503 when none is configured."""
        return _usable_client_secret(self._settings, self._secrets, provider)

    def start(
        self,
        provider: str,
        *,
        mode: OAuthMode = "login",
        user_id: str = "",
        return_to: str = "",
        redirect_uri: str = "",
        binding: str = "",
    ) -> OAuthAuthorization:
        """Mint a state, write it, and build the URL the browser is redirected to.

        The row is written first and `redirect_uri` is checked against the allow-list here,
        so the callback can trust the stored value. A missing client secret refuses up front.
        `binding` is the digest from `new_link_binding`, kept on the row in either mode. A
        link start for an account the product's `may_authenticate` bars is refused.
        """
        config = self._provider(provider)
        self._client_secret(provider)
        if mode == "link" and not user_id:
            msg = "Sign in first."
            raise OAuthRejected(msg, error_code="NOT_AUTHENTICATED", status_code=401)
        if mode == "link":
            self._refuse_barred(user_id)

        resolved_redirect = self._resolve_redirect_uri(redirect_uri)
        resolved_return = self._resolve_return_to(return_to)

        state = _b64url(secrets.token_bytes(32))
        verifier = new_pkce_verifier() if config.supports_pkce else ""
        nonce = _b64url(secrets.token_bytes(16)) if config.returns_id_token else ""

        self._states.put(
            OAuthStateRecord(
                state=state,
                provider=provider,
                mode=mode,
                created_at=now_iso(),
                expires_at=ttl_in(OAUTH_STATE_TTL_SECONDS),
                pkce_verifier=verifier,
                nonce=nonce,
                return_to=resolved_return,
                user_id=user_id if mode == "link" else "",
                redirect_uri=resolved_redirect,
                binding=binding,
            )
        )

        params: dict[str, str] = {
            "client_id": self._client_id(provider),
            "redirect_uri": resolved_redirect,
            "response_type": "code",
            "scope": config.scope,
            "state": state,
            **dict(config.extra_authorize_params),
        }
        if verifier:
            params["code_challenge"] = pkce_challenge(verifier)
            params["code_challenge_method"] = "S256"
        if nonce:
            params["nonce"] = nonce

        _log.info(
            "OAuth authorization started.",
            extra={"event": "oauth.start", "provider": provider, "mode": mode},
        )
        return OAuthAuthorization(
            authorization_url=f"{config.authorize_url}?{urlencode(params, quote_via=quote)}",
            state=state,
        )

    def _resolve_redirect_uri(self, requested: str) -> str:
        """The redirect URI to send, checked against the allow-list.

        Empty means the issuer plus the callback path. A non-empty value must appear in
        `oauth_redirect_uris` exactly, by string equality and never a prefix match.
        """
        default = f"{self._settings.issuer}/oauth/callback"
        allowed = list(self._settings.oauth_redirect_uris)
        if not requested:
            return allowed[0] if allowed else default
        if requested in allowed or (not allowed and requested == default):
            return requested
        msg = "That redirect URI is not allowed."
        raise OAuthRejected(
            msg,
            error_code="OAUTH_REDIRECT_NOT_ALLOWED",
            status_code=400,
        )

    def _resolve_return_to(self, requested: str) -> str:
        """Where the frontend is sent after the callback, constrained to the frontend.

        Accepts a path resolved against `frontend_base_url`, or an absolute URL on that same
        origin. Anything else, a scheme-relative `//host` included, falls back to the root.
        """
        base = self._settings.frontend_base_url
        if not requested:
            return base
        if requested.startswith("/") and not requested.startswith("//"):
            return f"{base}{requested}"
        if base:
            base_parts = urlsplit(base)
            parts = urlsplit(requested)
            if (parts.scheme, parts.netloc) == (base_parts.scheme, base_parts.netloc):
                return requested
        return base

    def consume_state(self, state: str, *, provider: str = "") -> OAuthStateRecord:
        """Spend a state exactly once, and return what it recorded.

        The row is the authority on which provider the flow belongs to, so `provider` is
        optional and only cross-checked when given. Every failure answers identically.
        """
        if not state:
            msg = "That sign-in attempt is no longer valid. Start again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_STATE_INVALID",
            )
        record = self._states.consume(state)
        if record is None:
            msg = "That sign-in attempt is no longer valid. Start again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_STATE_INVALID",
            )
        if provider and not constant_time_equals(record.provider, provider):
            msg = "That sign-in attempt is no longer valid. Start again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_STATE_INVALID",
            )
        return record

    def keep_form_post_name(self, state: str, user: str) -> None:
        """Keep the name a form post carried on its state row, for the callback to read.

        Apple sends the name once, unsigned, on the first sign-in only, so it can neither
        wait for the token nor travel in the redirect URL. An unusable name or state changes
        nothing, and the callback then refuses a bad state on its one refusal path.
        """
        name = _name_from_form_post_user(user)
        if not name:
            return
        record = self._states.consume(state)
        if record is None:
            return
        config = PROVIDERS.get(record.provider)
        keep = config is not None and config.uses_form_post
        self._states.put(replace(record, profile_name=name) if keep else record)

    def identity_from_callback(self, provider: str, *, code: str, state_record: OAuthStateRecord) -> OAuthIdentity:
        """Exchange the code and turn the provider's answer into an `OAuthIdentity`.

        One method, so a caller need not know whether the identity comes from a verified ID
        token or from authenticated userinfo calls.
        """
        config = self._provider(provider)
        token_body = self._token_body(provider, code=code, state_record=state_record)

        if config.returns_id_token:
            id_token = _require_str(token_body, "id_token", provider)
            identity = self._identity_from_id_token(config, id_token, nonce=state_record.nonce)
            refresh_token = token_body.get("refresh_token") if config.revoke_url else ""
            return replace(
                identity,
                name=state_record.profile_name or identity.name,
                provider_refresh_token=refresh_token if isinstance(refresh_token, str) else "",
            )

        access_token = _require_str(token_body, "access_token", provider)
        return self._identity_from_userinfo(config, access_token)

    def _token_body(self, provider: str, *, code: str, state_record: OAuthStateRecord) -> Mapping[str, Any]:
        """Trade the authorization code for the provider's whole token response body."""
        config = self._provider(provider)
        if not code:
            msg = "The sign-in provider returned no authorization code."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_CODE_MISSING",
            )
        data: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": self._client_id(provider),
            "client_secret": self._client_secret(provider),
            "redirect_uri": state_record.redirect_uri,
        }
        if state_record.pkce_verifier:
            data["code_verifier"] = state_record.pkce_verifier

        response = self._http.post_form(config.token_url, data=data, headers={"Accept": "application/json"})
        body = response.json_body if isinstance(response.json_body, dict) else {}
        if not response.ok or body.get("error"):
            _log.warning(
                "OAuth token exchange failed.",
                extra={
                    "event": "oauth.exchange_failed",
                    "provider": provider,
                    "status": response.status_code,
                    "error": str(body.get("error", ""))[:64],
                },
            )
            msg = "That sign-in could not be completed. Try again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_EXCHANGE_FAILED",
            )
        return body

    def _signing_key_for(self, config: OAuthProviderConfig, id_token: str) -> Any:
        """Find the provider's public key for this token, fetching the JWKS ourselves.

        Fetched through `self._http` so the call carries a timeout. An unpublished `kid` is
        refused.
        """
        import jwt  # noqa: PLC0415

        header = jwt.get_unverified_header(id_token)
        keys = published_provider_keys(self._http, config)
        key = provider_key_for(keys, str(header.get("kid", ""))) if keys is not None else None
        if key is None:
            msg = "That sign-in could not be completed. Try again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_ID_TOKEN_INVALID",
            )
        return key

    def _identity_from_id_token(self, config: OAuthProviderConfig, id_token: str, *, nonce: str) -> OAuthIdentity:
        """Verify an OIDC ID token, then read the identity out of its claims.

        Checks the signature against the published JWKS, then `iss`, `aud`, `exp` and, after
        the signature and never before, the `nonce` this flow generated.
        """
        import jwt  # noqa: PLC0415

        audience = self._client_id(config.name)
        try:
            signing_key = self._signing_key_for(config, id_token)
            claims = jwt.decode(
                id_token,
                signing_key,
                algorithms=["RS256"],
                audience=audience,
                issuer=list(config.id_token_issuers),
                leeway=self._settings.clock_skew_leeway,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
        except Exception as exc:
            _log.warning(
                "OAuth ID token verification failed.",
                extra={
                    "event": "oauth.id_token_invalid",
                    "provider": config.name,
                    "reason": type(exc).__name__,
                },
            )
            msg = "That sign-in could not be completed. Try again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_ID_TOKEN_INVALID",
            ) from exc

        presented = str(claims.get("nonce", ""))
        if nonce and not constant_time_equals(presented, nonce):
            _log.warning(
                "OAuth ID token nonce mismatch.",
                extra={"event": "oauth.nonce_mismatch", "provider": config.name},
            )
            msg = "That sign-in could not be completed. Try again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_NONCE_MISMATCH",
            )

        return OAuthIdentity(
            provider=config.name,
            subject=str(claims.get("sub", "")),
            email=str(claims.get("email", "")).strip().lower(),
            email_verified=_as_bool(claims.get("email_verified")),
            name=str(claims.get("name", "")),
        )

    def _identity_from_userinfo(self, config: OAuthProviderConfig, access_token: str) -> OAuthIdentity:
        """GitHub's identity: the account from `/user`, the address from `/user/emails`.

        Both calls are needed: `/user` gives the immutable subject, and only `/user/emails`
        says which address GitHub has actually confirmed.
        """
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        profile = self._http.get_json(config.userinfo_url, headers=headers)
        if not profile.ok or not isinstance(profile.json_body, dict):
            msg = "That sign-in could not be completed. Try again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_USERINFO_FAILED",
            )
        body = profile.json_body
        subject = str(body.get("id", ""))
        if not subject:
            msg = "That sign-in could not be completed. Try again."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_USERINFO_FAILED",
            )

        email, verified = self._github_primary_email(config, headers)
        return OAuthIdentity(
            provider=config.name,
            subject=subject,
            email=email,
            email_verified=verified,
            name=str(body.get("name", "") or body.get("login", "")),
            login=str(body.get("login", "") or ""),
        )

    def _github_primary_email(self, config: OAuthProviderConfig, headers: Mapping[str, str]) -> tuple[str, bool]:
        """The verified primary address, or the best available with `verified` false.

        Prefers the verified primary, then any verified address, then the primary whatever
        its state. A failed call yields an empty address rather than raising.
        """
        response = self._http.get_json(config.emails_url, headers=headers)
        entries = response.json_body if response.ok else None
        if not isinstance(entries, list):
            return "", False

        primary_unverified = ""
        first_verified = ""
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            address = str(entry.get("email", "")).strip().lower()
            if not address:
                continue
            verified = _as_bool(entry.get("verified"))
            primary = _as_bool(entry.get("primary"))
            if verified and primary:
                return address, True
            if verified and not first_verified:
                first_verified = address
            if primary and not primary_unverified:
                primary_unverified = address
        if first_verified:
            return first_verified, True
        return primary_unverified, False

    def resolve_login(self, identity: OAuthIdentity) -> tuple[Mapping[str, Any], str]:
        """Turn a provider identity into a local user, by link, email match or registration.

        Returns the user and how it was reached: `"linked"` for an existing link,
        `"auto_linked"` for the verified-email attach, `"registered"` for a new account.
        """
        existing = self._links.get(identity.account_key)
        if existing is not None:
            user = self._hooks.load_user_by_id(existing.user_id)
            if user is None:
                self._tokens.revoke(existing)
                self._links.delete(identity.account_key)
                msg = "That account is no longer available."
                raise OAuthRejected(
                    msg,
                    error_code="OAUTH_ACCOUNT_MISSING",
                    status_code=401,
                )
            self._touch(existing, identity)
            return user, "linked"

        if not identity.email:
            msg = (
                "That sign-in provider did not share an email address. Add one to your "
                "provider account, or sign in with a password."
            )
            raise OAuthRejected(
                msg,
                error_code="OAUTH_EMAIL_MISSING",
            )

        matched = self._hooks.load_user_by_email(identity.email)
        if matched is not None:
            self._require_auto_link_allowed(identity, matched)
            record = self._new_link(identity, _user_id(matched))
            if not self._links.claim(record):
                msg = "That provider account is already linked."
                raise OAuthRejected(
                    msg,
                    error_code="OAUTH_ALREADY_LINKED",
                    status_code=409,
                )
            _log.info(
                "OAuth identity auto-linked on a verified email.",
                extra={
                    "event": "oauth.linked",
                    "provider": identity.provider,
                    "user_id": _user_id(matched),
                    "auto": True,
                },
            )
            return matched, "auto_linked"

        return self._register(identity), "registered"

    def _require_auto_link_allowed(self, identity: OAuthIdentity, user: Mapping[str, Any]) -> None:
        """Refuse the auto-link unless both the provider and the local email are verified.

        Both failures answer with the same code and message, so neither confirms whether an
        account exists for that address.
        """
        local_verified = bool(user.get("email_verified", False))
        if identity.email_verified and local_verified:
            return
        _log.warning(
            "OAuth auto-link refused: an unverified email on one side.",
            extra={
                "event": "oauth.autolink_refused",
                "provider": identity.provider,
                "provider_verified": identity.email_verified,
                "local_verified": local_verified,
            },
        )
        msg = (
            "An account already exists for that email address. Sign in with your password "
            "first, then link this provider from your account settings."
        )
        raise OAuthRejected(
            msg,
            error_code="OAUTH_EMAIL_UNVERIFIED",
            status_code=409,
        )

    def _register(self, identity: OAuthIdentity) -> Mapping[str, Any]:
        """Create a local account for a provider identity nobody has seen before.

        Goes through the same `create_user` hook password registration uses, and passes
        `email_verified` through from the provider rather than forcing it true.
        """
        if not self._settings.registration_enabled:
            msg = "This service is not accepting new accounts."
            raise OAuthRejected(
                msg,
                error_code="REGISTRATION_DISABLED",
                status_code=403,
            )
        user = self._hooks.create_user(
            email=identity.email,
            attributes={
                "email_verified": identity.email_verified,
                "name": identity.name,
            },
        )
        user_id = _user_id(user)
        record = self._new_link(identity, user_id)
        if not self._links.claim(record):
            msg = "That provider account is already linked."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_ALREADY_LINKED",
                status_code=409,
            )
        self._hooks.on_user_created(user, identity.provider)
        _log.info(
            "OAuth registration created an account.",
            extra={
                "event": "oauth.linked",
                "provider": identity.provider,
                "user_id": user_id,
                "registered": True,
            },
        )
        return user

    def link(self, identity: OAuthIdentity, *, user_id: str) -> OAuthLinkRecord:
        """Attach a provider identity to the authenticated account that asked for it.

        Needs no email check, since the caller proved they hold both accounts. An identity
        already attached is refused with the same message whoever holds it, and never moved.
        `may_authenticate` is asked again here, so an account disabled since the link began
        gains no way in.
        """
        self._refuse_barred(user_id)
        existing = self._links.get(identity.account_key)
        if existing is not None:
            msg = "That provider account is already linked."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_ALREADY_LINKED",
                status_code=409,
            )
        record = self._new_link(identity, user_id)
        if not self._links.claim(record):
            msg = "That provider account is already linked."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_ALREADY_LINKED",
                status_code=409,
            )
        _log.info(
            "OAuth identity linked.",
            extra={
                "event": "oauth.linked",
                "provider": identity.provider,
                "user_id": user_id,
                "auto": False,
            },
        )
        return record

    def _refuse_barred(self, user_id: str) -> None:
        """Refuse a signed-in caller whose account is gone or barred from signing in.

        The account is judged as if its address were confirmed, since linking needs no
        email check but a disabled account may not change how it is entered.

        Args:
            user_id: The caller's `sub`.

        Raises:
            OAuthRejected: `OAUTH_ACCOUNT_MISSING` with status 401 when the account is gone,
                or the hook's own message and code with status 401 when it refused.
        """
        user = self._hooks.load_user_by_id(user_id) if user_id else None
        if user is None:
            msg = "That account is no longer available."
            raise OAuthRejected(msg, error_code="OAUTH_ACCOUNT_MISSING", status_code=401)
        try:
            self._hooks.may_authenticate({**user, "email_verified": True})
        except AuthenticationRefused as refused:
            _log.info(
                "Account refused by the product's may_authenticate hook.",
                extra={"event": "account.refused", "user_id": user_id, "error_code": refused.error_code},
            )
            raise OAuthRejected(refused.message, error_code=refused.error_code, status_code=401) from refused

    def list_links(self, user_id: str) -> list[OAuthLinkRecord]:
        """Every provider linked to this account, for the settings page."""
        return sorted(self._links.list_for_user(user_id), key=lambda record: record.provider)

    def unlink(self, *, user_id: str, provider: str) -> None:
        """Detach a provider, unless doing so would leave the account with no way in.

        What would remain is counted first: another OAuth link, a password, or anything the
        `has_other_sign_in_method` hook reports. Only a non-empty answer permits the delete.
        An account the product's `may_authenticate` bars is refused, since its sign-in
        methods are frozen.
        """
        self._refuse_barred(user_id)
        target = provider_account_key(provider, "")
        links = [
            record
            for record in self._links.list_for_user(user_id)
            if record.provider == provider or record.provider_subject.startswith(target)
        ]
        if not links:
            msg = "That provider is not linked to this account."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_NOT_LINKED",
                status_code=404,
            )

        removing = {record.provider_subject for record in links}
        remaining = self._other_sign_in_methods(user_id, removing=removing)
        if not remaining:
            msg = "That is the only way to sign in to this account. Set a password or add another sign-in method first."
            raise OAuthRejected(
                msg,
                error_code="OAUTH_LAST_SIGN_IN_METHOD",
                status_code=409,
            )

        for record in links:
            self._tokens.revoke_stored(record.provider_subject, user_id=user_id)
            self._links.delete(record.provider_subject)
        _log.info(
            "OAuth identity unlinked.",
            extra={"event": "oauth.unlinked", "provider": provider, "user_id": user_id},
        )

    def handle_apple_notification(self, payload: str, *, end_sessions: Callable[[str], object]) -> str:
        """Verify and act on one of Apple's account notifications, returning the outcome.

        `end_sessions` signs a user out everywhere, and comes from the flows. See
        `oauth_notifications.AppleNotifications`.
        """
        from webbpulse.identity.oauth_notifications import AppleNotifications  # noqa: PLC0415

        notifications = AppleNotifications(
            self._settings,
            self._hooks,
            links=self._links,
            http_client=self._http,
            other_sign_in=self._other_sign_in_methods,
        )
        return notifications.handle(payload, end_sessions=end_sessions)

    def _other_sign_in_methods(self, user_id: str, *, removing: set[str]) -> bool:
        """Whether anything would still sign this user in after `removing` goes away.

        Each GSI hit is re-read from the base table, since the index may be stale and
        over-counting here is the direction that loses an account.
        """
        for record in self._links.list_for_user(user_id):
            if record.provider_subject in removing:
                continue
            confirmed = self._links.get(record.provider_subject)
            if confirmed is not None and confirmed.user_id == user_id:
                return True

        if self._credentials is not None:
            from webbpulse.identity.flows import PASSWORD_CREDENTIAL_TYPE  # noqa: PLC0415

            password = self._credentials.get(user_id, PASSWORD_CREDENTIAL_TYPE)
            if password is not None and password.secret:
                return True

        if (
            self._passkeys is not None
            and self._settings.passkeys_enabled
            and self._settings.passkeys_passwordless
            and self._passkeys.list_for_user(user_id)
        ):
            return True

        return bool(self._hooks.has_other_sign_in_method(user_id))

    def _new_link(self, identity: OAuthIdentity, user_id: str) -> OAuthLinkRecord:
        """Build a link record attaching this identity to a user, stamped with the time."""
        moment = now_iso()
        return OAuthLinkRecord(
            provider_subject=identity.account_key,
            provider=identity.provider,
            subject=identity.subject,
            user_id=user_id,
            linked_at=moment,
            provider_email=identity.email,
            provider_email_verified=identity.email_verified,
            last_login_at=moment,
            provider_login=identity.login,
            provider_token=self._tokens.seal(identity, user_id),
        )

    def _touch(self, record: OAuthLinkRecord, identity: OAuthIdentity) -> None:
        """Record this login on the link, and refresh what the provider now says.

        Best effort: a write failure here must not fail a sign-in that already succeeded. A
        fresh provider token replaces the stored one without revoking it, since a revoke can
        end the app's whole authorization.
        """
        try:
            self._links.put(
                replace(
                    record,
                    provider_email=identity.email or record.provider_email,
                    provider_email_verified=(
                        identity.email_verified if identity.email else record.provider_email_verified
                    ),
                    last_login_at=now_iso(),
                    provider_login=identity.login or record.provider_login,
                    provider_token=self._tokens.seal(identity, record.user_id) or record.provider_token,
                )
            )
        except Exception:
            _log.warning(
                "Could not record an OAuth login on its link.",
                extra={"event": "oauth.touch_failed", "provider": record.provider},
            )


def _provider_unavailable() -> OAuthRejected:
    """The refusal for a provider this deployment cannot use, naming no configuration."""
    return OAuthRejected(
        "That sign-in provider is not available.",
        error_code="OAUTH_PROVIDER_UNAVAILABLE",
        status_code=503,
    )


def _name_from_form_post_user(user: str) -> str:
    """The display name in Apple's `user` JSON, normalised and capped, or an empty string.

    The field is unsigned and browser-carried, so anything unexpected yields no name.
    """
    try:
        body = json.loads(user) if user else None
    except ValueError:
        return ""
    name = body.get("name") if isinstance(body, dict) else None
    if not isinstance(name, dict):
        return ""
    parts = [name.get("firstName"), name.get("lastName")]
    return " ".join(" ".join(part for part in parts if isinstance(part, str)).split())[:PROFILE_NAME_MAX_LENGTH]


def _as_bool(value: object) -> bool:
    """Read a provider's boolean, which may be a real one or the string spelling of one."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return False


def _require_str(body: Mapping[str, Any], key: str, provider: str) -> str:
    """Read a required non-empty string from a token response, refusing when it is absent."""
    value = body.get(key)
    if not isinstance(value, str) or not value:
        _log.warning(
            "OAuth token response was missing a required field.",
            extra={"event": "oauth.token_incomplete", "provider": provider, "field": key},
        )
        msg = "That sign-in could not be completed. Try again."
        raise OAuthRejected(
            msg,
            error_code="OAUTH_EXCHANGE_FAILED",
        )
    return value


def _user_id(user: Mapping[str, Any]) -> str:
    """The immutable id from a product's user mapping, as `flows._user_id` reads it."""
    value = user.get("id") or user.get("user_id") or ""
    if not value:
        msg = "The product's user record has no id, so no token can be minted for it."
        raise OAuthRejected(
            msg,
            error_code="USER_ID_MISSING",
            status_code=500,
        )
    return str(value)
