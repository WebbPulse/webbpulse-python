"""`IdentitySettings`: the whole configuration surface of the identity application.

A `BaseSettings` with the `IDENTITY_` prefix, validating the issuer, signing keys,
cookie attributes and token lifetimes. Secrets are never fields here.
"""

from __future__ import annotations

import base64
import re
from datetime import timedelta
from typing import Any, Final, Literal
from urllib.parse import parse_qsl, urlparse

from pydantic import Field, InstanceOf, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from webbpulse.email_layout import EmailTheme, normalise_hex

__all__ = [
    "DEFAULT_COOKIE_NAME",
    "MAX_ACCESS_TOKEN_TTL",
    "MAX_AUTHORIZATION_CODE_TTL",
    "MAX_DEVICE_CODE_TTL",
    "MAX_DEVICE_SESSION_TTL",
    "MAX_EMAIL_TOKEN_TTL",
    "MAX_HANDOFF_CODE_TTL",
    "MAX_SIGNING_KEYS",
    "UNSET_ENVIRONMENT",
    "IdentitySettings",
    "OAuthProvider",
    "SignerKind",
    "TotpCipherKind",
]

OAuthProvider = Literal["google", "github", "apple"]

SignerKind = Literal["kms", "local"]

TotpCipherKind = Literal["kms", "secret"]

_DEFAULT_OAUTH_PROVIDERS: Final[list[OAuthProvider]] = ["google", "github", "apple"]

MAX_ACCESS_TOKEN_TTL: Final = timedelta(hours=1)

MAX_SIGNING_KEYS: Final = 4

MAX_AUTHORIZATION_CODE_TTL: Final = timedelta(minutes=10)

MAX_DEVICE_CODE_TTL: Final = timedelta(minutes=30)

MAX_DEVICE_SESSION_TTL: Final = timedelta(hours=24)

MAX_HANDOFF_CODE_TTL: Final = timedelta(minutes=2)

MAX_EMAIL_TOKEN_TTL: Final = timedelta(hours=24)

_HANDOFF_SCHEME_PATTERN: Final = re.compile(r"^[a-z][a-z0-9+.-]*$")

_REFUSED_HANDOFF_SCHEMES: Final[frozenset[str]] = frozenset(
    {"http", "https", "javascript", "data", "file", "blob", "about", "ws", "wss", "mailto", "vbscript", "ftp"}
)

UNSET_ENVIRONMENT: Final = "production"

_PLAINTEXT_ISSUER_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"local", "test"})

_LOCAL_SIGNER_REFUSED_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"production", "prod"})

_E2E_USER_IDS_REFUSED_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"production", "prod"})

DEFAULT_COOKIE_NAME: Final = "wp_refresh"

_UNSUFFIXED_COOKIE_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"production", "prod", "local", "test"})

_DEFAULT_MCP_SCOPES: Final[list[str]] = ["mcp:read", "mcp:write"]

_REGISTERED_CLAIM_NAMES: Final[frozenset[str]] = frozenset(
    {"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "typ", "sid"}
)


class IdentitySettings(BaseSettings):
    """Configuration for one product's identity application.

    Built by the product's composition root or read from `IDENTITY_`-prefixed environment
    variables. List fields accept a JSON array only, never bare CSV.
    """

    model_config = SettingsConfigDict(
        env_prefix="IDENTITY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: str = Field(
        default=UNSET_ENVIRONMENT,
        description=(
            "Which deployment this is. Gates the `http://` issuer allowance and the "
            "local-development fallbacks, and nothing else. Unset or blank reads as "
            "`production`, so a deployment that forgets it gets the strictest checks; a "
            "local stack or test suite sets `local` or `test` explicitly."
        ),
    )
    issuer: str = Field(
        description=(
            "The `iss` claim, the discovery document's `issuer`, and the authorizer's "
            "configured issuer. All three must be this exact string."
        ),
    )
    audience: str = Field(
        description="The `aud` claim, matched by the authorizer. For example 'carmodpicker-api'.",
    )
    signing_key_arns: list[str] = Field(
        default_factory=list,
        description="KMS RSA_2048 signing keys, active signer first. More than one is a rotation.",
    )
    data_key_arn: str = Field(
        default="",
        description=("Symmetric KMS key for TOTP seed envelope encryption. Unused until M4 and optional until then."),
    )
    signer: SignerKind = Field(
        default="kms",
        description=(
            "Which client signs access tokens. `kms` is every deployed environment. `local` "
            "is the in-process `LocalSigner`, for a local stack with no AWS credentials, and "
            "is refused in production."
        ),
    )
    totp_cipher: TotpCipherKind = Field(
        default="kms",
        description=(
            "Which cipher seals TOTP seeds. `kms` wraps a per-seed data key under "
            "`data_key_arn`. `secret` derives a per-seed key from `totp_master_key` with "
            "HKDF and calls no KMS. The two formats are not interchangeable: a seed sealed "
            "under one cipher cannot be opened by the other, so switching means re-enrolment."
        ),
    )
    totp_master_key: str = Field(
        default="",
        description=(
            "Base64 32 byte master key TOTP seed keys are derived from, the `mfa_master_key` "
            "entry of this environment's app secret. Required when `totp_cipher` is `secret`. "
            "Rotating it makes every stored seed unreadable."
        ),
    )
    local_signer_seed: str = Field(
        default="",
        description=(
            "The seed `LocalSigner` derives its keys from, so `kid` is stable across "
            "restarts. Empty takes `DEFAULT_LOCAL_SEED`. Read only when `signer` is `local`."
        ),
    )

    passwords_enabled: bool = True
    registration_enabled: bool = True
    registration_attributes: list[str] = Field(
        default_factory=list,
        description=(
            "The user attributes an anonymous register request may set, such as "
            "`display_name`. The register route drops every other key of the body's "
            "`attributes` object before `create_user` sees it. Empty by default, so a "
            "request cannot write `is_admin` or a billing field through a store that copies "
            "attributes onto the row. Server-set keys such as `email_verified` always win."
        ),
    )
    email_verification_required: bool = True
    unverified_sessions: bool = Field(
        default=False,
        description=(
            "Sign a new account in at registration even while `email_verification_required` "
            "holds its address unconfirmed. The access token then carries `email_verified` "
            "false, and the product gates the routes that need a confirmed address with "
            "`require_verified_email`. Its `may_authenticate` must permit an unverified "
            "account, or the session fails at the next login or refresh. Off by default, so "
            "registration refuses a session until the link is opened."
        ),
    )
    email_request_min_seconds: float = Field(
        default=1.0,
        ge=0,
        description=(
            "The least time the anonymous resend-verification and password-reset requests "
            "take, in seconds. Only the branches for a real account send mail, so without a "
            "floor the provider's latency would tell a caller which addresses have accounts. "
            "Set it above the sender's usual latency; 0 turns it off."
        ),
    )
    totp_enabled: bool = True
    passkeys_enabled: bool = True
    passkeys_passwordless: bool = True
    passkeys_second_factor: bool = Field(
        default=False,
        description=(
            "Count a registered passkey as a second factor on a password or OAuth sign-in: "
            "the MFA challenge then lists `passkey`, and a WebAuthn assertion completes it. "
            "Needs the MFA wiring (TOTP stores) for the ticket. Off by default."
        ),
    )
    oauth_providers: list[OAuthProvider] = Field(default_factory=lambda: _DEFAULT_OAUTH_PROVIDERS.copy())
    password_breach_check: bool = Field(
        default=False,
        description=(
            "Check new passwords against a breach corpus (section 5.2). Off by default: the "
            "2026-09-09 decision was no breach corpus check, so a product opts in explicitly."
        ),
    )
    mfa_required_for_roles: list[str] = Field(default_factory=list)
    ephemeral_users_enabled: bool = Field(
        default=False,
        description=(
            "Mount the admin-only ephemeral e2e user routes. Off by default and set only in "
            "staging: the routes create and delete a verified account without a password "
            "policy prompt or an email round trip, which production must never offer. The "
            "router refuses to mount them in production even when this is true."
        ),
    )
    e2e_user_ids: list[str] = Field(
        default_factory=list,
        description=(
            "Ids of durable e2e users, such as the staging login user the e2e plugin falls back "
            "to when no ephemeral user is minted. `is_e2e_user` is true for them as well as for "
            "a user the ephemeral route marked. Empty by default, and refused in production, "
            "where `is_e2e_user` is always false whatever this holds."
        ),
    )

    access_token_ttl: timedelta = Field(
        default=timedelta(minutes=10),
        description="Section 3.2: ten minutes. Short, because logout cannot revoke one.",
    )
    refresh_token_ttl: timedelta = Field(
        default=timedelta(days=30),
        description="Rolling refresh window, reset on each rotation.",
    )
    refresh_absolute_ttl: timedelta = Field(
        default=timedelta(days=90),
        description="Hard cap after which a full login is required regardless of activity.",
    )
    refresh_reuse_grace: timedelta = Field(
        default=timedelta(seconds=10),
        description=(
            "How long a consumed refresh token replays to the same successor rather than "
            "revoking the family. Zero takes the stricter behaviour."
        ),
    )
    mfa_ticket_ttl: timedelta = Field(default=timedelta(minutes=5))
    email_verification_ttl: timedelta = Field(default=timedelta(hours=24))
    password_reset_ttl: timedelta = Field(default=timedelta(hours=1))
    email_change_ttl: timedelta = Field(
        default=timedelta(hours=1),
        description="How long the confirmation link mailed to a new sign-in address stays valid.",
    )
    email_change_max_age: timedelta = Field(
        default=timedelta(minutes=10),
        description=(
            "The oldest sign-in that may ask to change the sign-in address. An older session "
            "gets a 401 `STEP_UP_REQUIRED` and steps up first. Zero turns the check off."
        ),
    )
    clock_skew_leeway: timedelta = Field(
        default=timedelta(seconds=30),
        description="Tolerance when verifying `exp` and `nbf` locally, for clock skew.",
    )

    cookie_name: str = Field(
        default="",
        description=(
            "The refresh cookie's name. Empty derives it from `environment`: "
            "`wp_refresh` in production, local and test, and `wp_refresh_<environment>` "
            "anywhere else, so a staging host under the production domain never receives "
            "a production cookie under its own name."
        ),
    )
    cookie_domain: str = Field(
        default="",
        description=(
            "The registrable domain, so `www.` and the API host share the cookie. Empty "
            "makes it a host-only cookie, which is correct locally."
        ),
    )
    cookie_path: str = Field(
        default="",
        description=(
            "Scoped so no other domain's function ever receives the refresh cookie. Empty "
            "derives it from the issuer's path, which is where the router mounts, so the "
            "cookie is sent to exactly the routes that spend it. Set it explicitly to "
            "override."
        ),
    )
    cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")
    cookie_secure: bool = Field(default=True)

    rp_id: str = Field(
        default="",
        description=(
            "The WebAuthn Relying Party ID, normally the registrable domain. Hashed into "
            "every credential and immutable for that credential's life."
        ),
    )
    rp_name: str = Field(default="")
    webauthn_origins: list[str] = Field(default_factory=list)

    email_from: str = Field(default="")
    ses_configuration_set: str | None = Field(default=None)
    frontend_base_url: str = Field(default="")
    product_name: str = Field(default="")
    support_email: str = Field(default="")
    logo_url: str | None = Field(
        default=None,
        description="Absolute URL of a PNG or JPEG logo shown in the email header. Email clients drop SVG.",
    )
    email_accent_color: str = Field(
        default="",
        description=(
            "The `#rrggbb` accent for email buttons and links. Empty uses "
            "`webbpulse.email_layout.DEFAULT_ACCENT`; a value that is not a colour is refused."
        ),
    )
    email_legal_line: str = Field(
        default="",
        description="A postal or legal line closing every email footer. Empty shows the product name alone.",
    )
    email_dark_accent_color: str = Field(
        default="",
        description="The `#rrggbb` accent dark-mode email clients show. Empty uses `email_accent_color`.",
    )
    email_theme: InstanceOf[EmailTheme] | None = Field(
        default=None,
        exclude=True,
        description=(
            "The product's email palette, fonts and radii, passed in code rather than the environment. "
            "None uses `webbpulse.email_layout.DEFAULT_THEME`."
        ),
    )

    google_client_id: str = Field(default="")
    github_client_id: str = Field(default="")
    apple_client_id: str = Field(default="", description="The Sign in with Apple Services ID.")
    apple_team_id: str = Field(default="", description="The Apple Developer Team ID that owns the signing key.")
    apple_key_id: str = Field(default="", description="The Key ID of the Sign in with Apple private key.")
    apple_notification_audiences: list[str] = Field(
        default_factory=list,
        description=(
            "More `aud` values an Apple account notification may carry, beside `apple_client_id`. "
            "Set it when notifications are registered on a different App ID."
        ),
    )

    mcp_oauth_enabled: bool = Field(
        default=False,
        description=(
            "Mount the OAuth 2.1 authorization server routes, so a remote MCP server can "
            "accept Claude, an editor or any other MCP client. Off by default: it opens "
            "dynamic client registration and an interactive consent screen, which a product "
            "that hosts no MCP resource should never expose."
        ),
    )
    mcp_resource_url: str = Field(
        default="",
        description=(
            "The canonical URL of this product's MCP resource, the RFC 8707 `resource` a "
            "client must ask for and the `aud` its access token carries. Required when "
            "`mcp_oauth_enabled` is on, and the only value the server will bind a token to."
        ),
    )
    mcp_scopes_supported: list[str] = Field(
        default_factory=lambda: _DEFAULT_MCP_SCOPES.copy(),
        description=(
            "The scopes `/authorize` will grant. A request naming anything outside this list "
            "is refused rather than narrowed, so a client never believes it holds a scope "
            "the server dropped."
        ),
    )
    mcp_registration_enabled: bool = Field(
        default=True,
        description=(
            "Accept RFC 7591 dynamic client registration on `/register`. On by default "
            "because an MCP client that cannot register cannot connect at all; turning it "
            "off leaves `mcp_clients` as the only way in."
        ),
    )
    mcp_clients: list[dict[str, Any]] = Field(
        default_factory=list,
        description=(
            "Pre-registered first-party clients, each a mapping with `client_id` and "
            "`redirect_uris`. They are never TTL reclaimed and need no registration call."
        ),
    )
    mcp_tenant_claim: str = Field(
        default="tenant_id",
        description=(
            "The claim name the consented tenant is written to. A product whose authorizer "
            "and `claims_for` already name a workspace claim sets this to that name, so an "
            "MCP token and a browser token carry the tenant in the same place."
        ),
    )
    mcp_authorization_code_ttl: timedelta = Field(
        default=timedelta(seconds=60),
        description=(
            "How long an authorization code lives. One minute: the code is exchanged "
            "immediately by a client that already holds the verifier, so a longer window "
            "only widens the interception opportunity."
        ),
    )
    mcp_client_ttl: timedelta = Field(
        default=timedelta(days=90),
        description=(
            "How long a dynamically registered client record survives without being used. "
            "A client that still authorizes is refreshed on each `/token`, so this reclaims "
            "only the registrations nothing ever came back for."
        ),
    )
    mcp_login_url: str = Field(
        default="",
        description=(
            "The product's web sign-in page. When `/authorize` has no signed-in user it "
            "redirects here with the full authorization URL in `mcp_login_return_param`, "
            "so the person signs in and comes back. Empty keeps the 401 `login_required` "
            "answer."
        ),
    )
    mcp_login_return_param: str = Field(
        default="returnTo",
        description="The query parameter on `mcp_login_url` that carries the authorization URL back.",
    )
    mcp_consent_max_age: timedelta = Field(
        default=timedelta(0),
        description=(
            "The oldest sign-in that may approve an authorization. A session whose "
            "`auth_time` is older is sent back through `mcp_login_url` with `prompt=login`. "
            "Zero turns the check off."
        ),
    )
    mcp_include_granted_scopes: bool = Field(
        default=False,
        description=(
            "Keep the scopes a client already holds when it authorizes again for more. Off "
            "replaces a standing grant's scopes with those of the latest authorization. On, "
            "a re-authorization for the same user, client, tenant and resource stores the "
            "union of the granted and the approved scopes, limited to "
            "`mcp_scopes_supported`, and the code it issues carries that union. A refresh "
            "never widens a grant either way."
        ),
    )

    oauth_redirect_uris: list[str] = Field(
        default_factory=list,
        description=(
            "Absolute redirect URIs an OAuth start may ask the provider to call back. "
            "Empty means the single default, `<issuer>/oauth/callback`."
        ),
    )
    """The allow-list an OAuth `redirect_uri` is checked against, by exact string equality.

    Exact equality never a prefix, since a prefix check admits an attacker-registrable
    sibling domain. Empty means the single default, `<issuer>/oauth/callback`.
    """

    oauth_link_max_auth_age: timedelta = Field(
        default=timedelta(minutes=10),
        description=(
            "The oldest sign-in that may link or unlink an OAuth provider. An older "
            "`auth_time` is a 401 `STEP_UP_REQUIRED`. Zero turns the check off."
        ),
    )

    device_grant_enabled: bool = Field(
        default=False,
        description=(
            "Mount the RFC 8628 device authorization grant, so a CLI can sign a person in "
            "through the browser. Off by default: it opens a code endpoint and an approval "
            "page, which a product with no CLI should never expose."
        ),
    )
    device_clients: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "The clients allowed to start a device login, as client id to the name the "
            "approval page shows. Required when `device_grant_enabled` is on."
        ),
    )
    device_scopes_supported: list[str] = Field(
        default_factory=list,
        description=(
            "The scopes a device login may be granted. A request naming anything outside "
            "this list is refused. Required when `device_grant_enabled` is on."
        ),
    )
    device_explicit_scopes: list[str] = Field(
        default_factory=list,
        description=(
            "Supported scopes granted only when the client names them, never by default, "
            "such as apply and admin scopes. A request that names no scope gets every "
            "supported scope except these."
        ),
    )
    device_audience: str = Field(
        default="",
        description=(
            "The `aud` a device login's access token carries. Empty means `<issuer>/device`. "
            "It must differ from `audience`, so browser session routes refuse device tokens "
            "by construction; a resource server that serves the CLI accepts it explicitly."
        ),
    )
    device_access_token_ttl: timedelta = Field(
        default=timedelta(hours=1),
        description="How long a device login's access token lives. Capped at an hour.",
    )
    device_session_ttl: timedelta = Field(
        default=timedelta(hours=12),
        description=(
            "The hard cap on a device login: its refresh token rotates on every use and "
            "stops working this long after approval, whatever the activity."
        ),
    )
    device_code_ttl: timedelta = Field(
        default=timedelta(minutes=10),
        description="How long a device code and its user code wait for approval.",
    )
    device_poll_interval: int = Field(
        default=5,
        description="The seconds a client must wait between polls. Polling faster is `slow_down`.",
    )
    device_approval_max_age: timedelta = Field(
        default=timedelta(minutes=10),
        description=(
            "The oldest sign-in that may approve a device login. Approval is a step-up, so "
            "an older session is sent back through `device_login_url` with `prompt=login`."
        ),
    )
    device_login_url: str = Field(
        default="",
        description=(
            "The product's web sign-in page for the device approval page. Empty falls back "
            "to `mcp_login_url`, and then to a 401 `login_required` answer."
        ),
    )
    device_login_return_param: str = Field(
        default="returnTo",
        description="The query parameter on `device_login_url` that carries the approval URL back.",
    )
    desktop_handoff_schemes: list[str] = Field(
        default_factory=list,
        description=(
            "The custom URL schemes a desktop app may receive a session handoff code on, such "
            "as `myapp` or `myapp-staging`, as a JSON array. Empty, the default, leaves the "
            "handoff routes unmounted. Web schemes such as `https` are refused."
        ),
    )
    desktop_handoff_code_ttl: timedelta = Field(
        default=timedelta(seconds=60),
        description="How long a desktop handoff code may wait to be redeemed. Capped at two minutes.",
    )

    @field_validator("environment", mode="before")
    @classmethod
    def _blank_environment_is_production(cls, value: Any) -> Any:
        """Read a blank environment as `UNSET_ENVIRONMENT`, so an empty variable fails closed."""
        if value is None or (isinstance(value, str) and not value.strip()):
            return UNSET_ENVIRONMENT
        return value

    @field_validator("issuer", "frontend_base_url", mode="before")
    @classmethod
    def _strip_trailing_slash(cls, value: object) -> object:
        """Strip trailing slashes so `iss`, discovery and the authorizer agree."""
        return value.rstrip("/") if isinstance(value, str) else value

    @field_validator("email_accent_color", "email_dark_accent_color")
    @classmethod
    def _check_email_accent(cls, value: str, info: ValidationInfo) -> str:
        """Normalise an accent to `#rrggbb`, refusing a value that is not a colour at startup."""
        if not value.strip():
            return ""
        normalised = normalise_hex(value)
        if normalised is None:
            msg = f"{info.field_name} must be a #rrggbb colour, got {value!r}."
            raise ValueError(msg)
        return normalised

    @model_validator(mode="after")
    def _check_issuer_scheme(self) -> IdentitySettings:
        """Require an absolute http(s) issuer, allowing plaintext only locally."""
        parsed = urlparse(self.issuer)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            msg = (
                f"issuer must be an absolute http(s) URL, got {self.issuer!r}. API Gateway "
                "builds the discovery URL by appending "
                "'/.well-known/openid-configuration' to it."
            )
            raise ValueError(msg)
        if parsed.scheme == "http" and self.environment.strip().lower() not in (_PLAINTEXT_ISSUER_ENVIRONMENTS):
            msg = (
                f"issuer {self.issuer!r} is plaintext http in environment "
                f"{self.environment!r}. The JWKS served under this issuer is the trust "
                "anchor for every token this product issues, and over http it is whatever "
                "the network says it is."
            )
            raise ValueError(msg)
        if parsed.query or parsed.fragment:
            msg = f"issuer must have no query string or fragment, got {self.issuer!r}."
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_signer(self) -> IdentitySettings:
        """Refuse the local signer in production, whatever the switch says.

        Mirrors `mint_test_token`: the local signer's private half lives in the process, so
        one editing mistake must not be enough to put it in front of real users.
        """
        if self.signer == "local" and self.environment.strip().lower() in _LOCAL_SIGNER_REFUSED_ENVIRONMENTS:
            msg = (
                f"signer='local' is refused in environment {self.environment!r}. The local "
                "signer holds its private key in the process and derives it from a seed, so "
                "anybody holding the seed can mint a token for every user."
            )
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_totp_cipher(self) -> IdentitySettings:
        """Refuse a master key that is set but unusable.

        An unset key is allowed: in a deployed environment it arrives from the app secret at
        runtime rather than through the environment, so `MfaService` resolves it and raises
        by name if no source has it.
        """
        if self.totp_cipher != "secret":
            return self

        from webbpulse.identity.crypto import MASTER_KEY_BYTES  # noqa: PLC0415

        if not self.totp_master_key:
            return self
        try:
            raw = base64.b64decode(self.totp_master_key.encode("ascii"), validate=True)
        except Exception as exc:
            msg = f"totp_master_key is not valid base64: {exc}"
            raise ValueError(msg) from exc
        if len(raw) != MASTER_KEY_BYTES:
            msg = f"totp_master_key decodes to {len(raw)} bytes, expected {MASTER_KEY_BYTES}."
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_mcp_oauth(self) -> IdentitySettings:
        """Refuse an authorization server that cannot name the resource it protects.

        The `resource` indicator is what stops a token minted for this product being
        replayed against another, so an empty one would defeat the audience binding
        entirely rather than merely leaving a field blank.
        """
        if not self.mcp_oauth_enabled:
            return self
        if not self.mcp_resource_url:
            msg = (
                "mcp_oauth_enabled is on and mcp_resource_url is empty. Every token this "
                "server issues is bound to that resource as its audience, and a client must "
                "name it as the RFC 8707 `resource`, so there is nothing to issue without it."
            )
            raise ValueError(msg)
        parsed = urlparse(self.mcp_resource_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            msg = f"mcp_resource_url must be an absolute http(s) URL, got {self.mcp_resource_url!r}."
            raise ValueError(msg)
        if parsed.fragment:
            msg = (
                f"mcp_resource_url must have no fragment, got {self.mcp_resource_url!r}. RFC 8707 "
                "compares the resource indicator as a whole string, and a fragment is never sent."
            )
            raise ValueError(msg)
        if parsed.scheme == "http" and self.environment.strip().lower() not in _PLAINTEXT_ISSUER_ENVIRONMENTS:
            msg = (
                f"mcp_resource_url {self.mcp_resource_url!r} is plaintext http in environment "
                f"{self.environment!r}. A bearer token bound to an http resource is read by "
                "anything on the path between the client and it."
            )
            raise ValueError(msg)
        if not self.mcp_scopes_supported:
            msg = (
                "mcp_scopes_supported is empty, so `/authorize` could grant nothing and every "
                "authorization would be refused."
            )
            raise ValueError(msg)
        for client in self.mcp_clients:
            if not client.get("client_id"):
                msg = "Every entry in mcp_clients needs a non-empty `client_id`."
                raise ValueError(msg)
            if not client.get("redirect_uris"):
                msg = (
                    f"Pre-registered client {client.get('client_id')!r} lists no redirect_uris. A client "
                    "with none can never complete an authorization, because the redirect is matched exactly."
                )
                raise ValueError(msg)
        if not self.mcp_tenant_claim:
            msg = "mcp_tenant_claim must name the claim the consented tenant is written to."
            raise ValueError(msg)
        if self.mcp_tenant_claim in _REGISTERED_CLAIM_NAMES:
            msg = (
                f"mcp_tenant_claim {self.mcp_tenant_claim!r} is a registered JWT claim, which "
                "`mint_access_token` drops rather than honours, so the tenant would silently "
                "vanish from every token this server issues."
            )
            raise ValueError(msg)
        self._check_mcp_login()
        if self.mcp_authorization_code_ttl <= timedelta(0):
            msg = "mcp_authorization_code_ttl must be positive."
            raise ValueError(msg)
        if self.mcp_authorization_code_ttl > MAX_AUTHORIZATION_CODE_TTL:
            msg = (
                f"mcp_authorization_code_ttl of {self.mcp_authorization_code_ttl} exceeds the "
                f"{MAX_AUTHORIZATION_CODE_TTL} cap. A code is redeemed within seconds by a client "
                "that already holds the verifier, so a long-lived one is only an interception window."
            )
            raise ValueError(msg)
        return self

    @field_validator("desktop_handoff_schemes")
    @classmethod
    def _check_handoff_schemes(cls, value: list[str]) -> list[str]:
        """Normalise the handoff schemes and refuse malformed, web or duplicate entries."""
        cleaned: list[str] = []
        for entry in value:
            scheme = entry.strip().lower().removesuffix("://").removesuffix(":")
            if not _HANDOFF_SCHEME_PATTERN.fullmatch(scheme):
                msg = f"desktop_handoff_schemes entry {entry!r} is not a valid URL scheme."
                raise ValueError(msg)
            if scheme in _REFUSED_HANDOFF_SCHEMES:
                msg = (
                    f"desktop_handoff_schemes entry {scheme!r} is a web or browser scheme. A handoff "
                    "code must go only to an app that registered its own custom scheme."
                )
                raise ValueError(msg)
            if scheme in cleaned:
                msg = f"desktop_handoff_schemes lists {scheme!r} twice."
                raise ValueError(msg)
            cleaned.append(scheme)
        return cleaned

    @field_validator("e2e_user_ids")
    @classmethod
    def _clean_e2e_user_ids(cls, value: list[str]) -> list[str]:
        """Strip each durable e2e user id and drop blank entries."""
        return [cleaned for entry in value if (cleaned := entry.strip())]

    @model_validator(mode="after")
    def _refuse_e2e_user_ids_in_production(self) -> IdentitySettings:
        """Refuse durable e2e user ids in a production environment, so one cannot be configured there."""
        if self.e2e_user_ids and self.environment.strip().lower() in _E2E_USER_IDS_REFUSED_ENVIRONMENTS:
            msg = (
                f"e2e_user_ids is refused in environment {self.environment!r}. Production has no "
                "e2e users, so is_e2e_user is always false there and the list must be empty."
            )
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_desktop_handoff(self) -> IdentitySettings:
        """Refuse a handoff code lifetime that is not positive or outlives its cap."""
        if not timedelta(0) < self.desktop_handoff_code_ttl <= MAX_HANDOFF_CODE_TTL:
            msg = f"desktop_handoff_code_ttl must be positive and at most {MAX_HANDOFF_CODE_TTL}."
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_device_grant(self) -> IdentitySettings:
        """Refuse a device grant that names no client or scope, or outlives its caps."""
        if not self.device_grant_enabled:
            return self
        if not self.device_clients or any(not client_id.strip() for client_id in self.device_clients):
            msg = "device_grant_enabled is on and device_clients names no client, so no CLI could start."
            raise ValueError(msg)
        if not self.device_scopes_supported:
            msg = "device_grant_enabled is on and device_scopes_supported is empty."
            raise ValueError(msg)
        stray = sorted(set(self.device_explicit_scopes) - set(self.device_scopes_supported))
        if stray:
            msg = f"device_explicit_scopes names scopes device_scopes_supported does not: {stray}."
            raise ValueError(msg)
        if not timedelta(0) < self.device_access_token_ttl <= MAX_ACCESS_TOKEN_TTL:
            msg = f"device_access_token_ttl must be positive and at most {MAX_ACCESS_TOKEN_TTL}."
            raise ValueError(msg)
        if not timedelta(0) < self.device_session_ttl <= MAX_DEVICE_SESSION_TTL:
            msg = f"device_session_ttl must be positive and at most {MAX_DEVICE_SESSION_TTL}."
            raise ValueError(msg)
        if self.device_session_ttl < self.device_access_token_ttl:
            msg = "device_session_ttl is shorter than device_access_token_ttl."
            raise ValueError(msg)
        if not timedelta(0) < self.device_code_ttl <= MAX_DEVICE_CODE_TTL:
            msg = f"device_code_ttl must be positive and at most {MAX_DEVICE_CODE_TTL}."
            raise ValueError(msg)
        if not 1 <= self.device_poll_interval <= 60:
            msg = "device_poll_interval must be between 1 and 60 seconds."
            raise ValueError(msg)
        if self.device_approval_max_age <= timedelta(0):
            msg = (
                "device_approval_max_age must be positive. Approving a device login is a step-up, "
                "so there is no setting that turns the recent sign-in check off."
            )
            raise ValueError(msg)
        self._check_login_url("device_login_url", self.device_login_url, self.device_login_return_param)
        if self.device_token_audience in {self.audience, self.mcp_resource_url, self.mfa_ticket_audience}:
            msg = (
                "device_audience must differ from audience, mcp_resource_url and the MFA ticket "
                "audience, or a device token would pass as another kind of token."
            )
            raise ValueError(msg)
        if self.totp_master_key:
            from webbpulse.identity.crypto import MASTER_KEY_BYTES  # noqa: PLC0415

            try:
                raw = base64.b64decode(self.totp_master_key.encode("ascii"), validate=True)
            except Exception as exc:
                msg = f"totp_master_key is not valid base64: {exc}"
                raise ValueError(msg) from exc
            if len(raw) != MASTER_KEY_BYTES:
                msg = (
                    f"totp_master_key decodes to {len(raw)} bytes, expected {MASTER_KEY_BYTES}. "
                    "The device grant derives its approval and refresh keys from it."
                )
                raise ValueError(msg)
        return self

    def _check_login_url(self, name: str, url: str, return_param: str) -> None:
        """Refuse a sign-in redirect target a browser could be sent somewhere unsafe by."""
        if not return_param.strip():
            msg = f"The return parameter for {name} must name the query parameter the sign-in page reads."
            raise ValueError(msg)
        if not url:
            return
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            msg = f"{name} must be an absolute http(s) URL, got {url!r}."
            raise ValueError(msg)
        if parsed.fragment:
            msg = f"{name} must have no fragment, got {url!r}."
            raise ValueError(msg)
        if parsed.scheme == "http" and self.environment.strip().lower() not in _PLAINTEXT_ISSUER_ENVIRONMENTS:
            msg = (
                f"{name} {url!r} is plaintext http in environment {self.environment!r}. "
                "The sign-in page it names collects credentials."
            )
            raise ValueError(msg)
        existing = {key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)}
        if return_param in existing or "prompt" in existing:
            msg = f"{name} {url!r} already carries {return_param!r} or 'prompt', which the redirect writes."
            raise ValueError(msg)

    def _check_mcp_login(self) -> None:
        """Refuse a sign-in redirect a browser could be sent somewhere unsafe by.

        The URL is where an unauthenticated `/authorize` sends the person, so it must be an
        absolute URL on a real host, https outside the local and test environments, and it
        must not already use the return parameter the redirect writes.
        """
        if self.mcp_consent_max_age < timedelta(0):
            msg = "mcp_consent_max_age must be zero, which turns the check off, or positive."
            raise ValueError(msg)
        if self.email_change_max_age < timedelta(0):
            msg = "email_change_max_age must be zero, which turns the check off, or positive."
            raise ValueError(msg)
        if not self.mcp_login_return_param.strip():
            msg = "mcp_login_return_param must name the query parameter the sign-in page reads."
            raise ValueError(msg)
        if not self.mcp_login_url:
            return
        parsed = urlparse(self.mcp_login_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            msg = f"mcp_login_url must be an absolute http(s) URL, got {self.mcp_login_url!r}."
            raise ValueError(msg)
        if parsed.fragment:
            msg = f"mcp_login_url must have no fragment, got {self.mcp_login_url!r}."
            raise ValueError(msg)
        if parsed.scheme == "http" and self.environment.strip().lower() not in _PLAINTEXT_ISSUER_ENVIRONMENTS:
            msg = (
                f"mcp_login_url {self.mcp_login_url!r} is plaintext http in environment "
                f"{self.environment!r}. The sign-in page it names collects credentials."
            )
            raise ValueError(msg)
        existing = {key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)}
        if self.mcp_login_return_param in existing or "prompt" in existing:
            msg = (
                f"mcp_login_url {self.mcp_login_url!r} already carries "
                f"{self.mcp_login_return_param!r} or 'prompt', which the redirect writes itself."
            )
            raise ValueError(msg)

    @field_validator("signing_key_arns")
    @classmethod
    def _check_signing_keys(cls, value: list[str]) -> list[str]:
        """Require at least one signing key, capped and free of duplicates."""
        cleaned = [arn.strip() for arn in value if arn.strip()]
        if not cleaned:
            msg = (
                "signing_key_arns must name at least one KMS key. The first entry is the "
                "active signer; a second is a rotation in progress."
            )
            raise ValueError(msg)
        if len(cleaned) > MAX_SIGNING_KEYS:
            msg = (
                f"signing_key_arns lists {len(cleaned)} keys, more than the "
                f"{MAX_SIGNING_KEYS} a rotation needs. Every key in the list is trusted to "
                "verify a token, so a retired key left here is still a live signer's key."
            )
            raise ValueError(msg)
        if len(set(cleaned)) != len(cleaned):
            msg = (
                "signing_key_arns contains a duplicate. Two entries for one key serve the "
                "same `kid` twice in the JWKS, which some verifiers reject."
            )
            raise ValueError(msg)
        return cleaned

    @model_validator(mode="after")
    def _default_cookie_name_to_environment(self) -> IdentitySettings:
        """Derive `cookie_name` from `environment` when it was not set explicitly.

        A production refresh cookie is scoped to the registrable domain, so the browser also
        sends it to a staging API at `api.staging.<domain>`. Two cookies under one name reach
        that API and only one survives parsing, which signs the staging session out whenever
        the production tab rotates its token. A distinct name per environment keeps them apart.
        """
        if not self.cookie_name.strip():
            environment = self.environment.strip().lower()
            if environment in _UNSUFFIXED_COOKIE_ENVIRONMENTS:
                self.cookie_name = DEFAULT_COOKIE_NAME
            else:
                suffix = re.sub(r"[^a-z0-9_-]", "_", environment)
                self.cookie_name = f"{DEFAULT_COOKIE_NAME}_{suffix}"
        return self

    @model_validator(mode="after")
    def _default_cookie_path_to_issuer_path(self) -> IdentitySettings:
        """Derive `cookie_path` from the issuer when it was not set explicitly.

        Scopes the refresh cookie to where the router mounts, so the two cannot drift.
        Runs before `_check_cookie`, which validates the derived value.
        """
        if not self.cookie_path:
            self.cookie_path = urlparse(self.issuer).path.rstrip("/") or "/"
        return self

    @model_validator(mode="after")
    def _check_cookie(self) -> IdentitySettings:
        """Reject cookie attributes a browser would silently drop the cookie over."""
        if self.cookie_samesite == "none" and not self.cookie_secure:
            msg = (
                "cookie_samesite='none' requires cookie_secure=True. Browsers reject a "
                "SameSite=None cookie without Secure outright, and the symptom is a login "
                "that appears to succeed and never persists."
            )
            raise ValueError(msg)
        if self.cookie_domain:
            domain = self.cookie_domain.strip()
            if domain.startswith("."):
                msg = (
                    f"cookie_domain {self.cookie_domain!r} has a leading dot. The leading "
                    "dot form is obsolete and RFC 6265 gives the bare domain the same "
                    "subdomain-including meaning."
                )
                raise ValueError(msg)
            if "." not in domain and domain != "localhost":
                msg = (
                    f"cookie_domain {self.cookie_domain!r} is a single label. A cookie "
                    "scoped to a public suffix is rejected by every browser."
                )
                raise ValueError(msg)
        if not self.cookie_path.startswith("/"):
            msg = f"cookie_path must be absolute, got {self.cookie_path!r}."
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_oauth_link_window(self) -> IdentitySettings:
        """Refuse a negative link step-up window; zero is the way to turn it off."""
        if self.oauth_link_max_auth_age < timedelta(0):
            msg = "oauth_link_max_auth_age must be zero, which turns the check off, or positive."
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_lifetimes(self) -> IdentitySettings:
        """Keep the access token and emailed links short, and the refresh windows mutually consistent."""
        if self.access_token_ttl <= timedelta(0):
            msg = "access_token_ttl must be positive."
            raise ValueError(msg)
        if self.access_token_ttl > MAX_ACCESS_TOKEN_TTL:
            msg = (
                f"access_token_ttl of {self.access_token_ttl} exceeds the "
                f"{MAX_ACCESS_TOKEN_TTL} cap. A logout cannot revoke an already-issued "
                "access token, and a short lifetime is the whole of the answer to that."
            )
            raise ValueError(msg)
        if self.refresh_absolute_ttl < self.refresh_token_ttl:
            msg = (
                f"refresh_absolute_ttl ({self.refresh_absolute_ttl}) is shorter than "
                f"refresh_token_ttl ({self.refresh_token_ttl}), so the rolling window can "
                "never apply and every session dies at the cap."
            )
            raise ValueError(msg)
        if self.refresh_reuse_grace < timedelta(0):
            msg = "refresh_reuse_grace cannot be negative; zero disables the grace."
            raise ValueError(msg)
        for name in ("email_verification_ttl", "password_reset_ttl", "email_change_ttl"):
            ttl: timedelta = getattr(self, name)
            if not timedelta(0) < ttl <= MAX_EMAIL_TOKEN_TTL:
                msg = (
                    f"{name} must be positive and at most {MAX_EMAIL_TOKEN_TTL}. A purged user's "
                    "emailed links are left to expire, so their lifetime bounds how long they outlive the user."
                )
                raise ValueError(msg)
        return self

    @property
    def totp_master_key_bytes(self) -> bytes:
        """The decoded master key, or empty when none is set.

        Validation has already proved the length, so a caller in `secret` mode can pass this
        straight to `SecretMasterKeyCipher`.
        """
        if not self.totp_master_key:
            return b""
        return base64.b64decode(self.totp_master_key.encode("ascii"), validate=True)

    @property
    def device_token_audience(self) -> str:
        """The `aud` of a device login's access token: `device_audience`, else `<issuer>/device`."""
        return self.device_audience or f"{self.issuer.rstrip('/')}/device"

    @property
    def mfa_ticket_audience(self) -> str:
        """The `aud` of an MFA ticket: `<issuer>/mfa`."""
        return f"{self.issuer.rstrip('/')}/mfa"

    @property
    def local_signer_seed_value(self) -> str:
        """The seed to build a `LocalSigner` with, defaulting when none was configured."""
        from webbpulse.identity.local_signer import DEFAULT_LOCAL_SEED  # noqa: PLC0415

        return self.local_signer_seed or DEFAULT_LOCAL_SEED

    @property
    def active_signing_key_arn(self) -> str:
        """The key new tokens are signed with: the first entry, by the standard's rule."""
        return self.signing_key_arns[0]

    @property
    def previous_signing_key_arns(self) -> list[str]:
        """Keys still served in the JWKS and no longer signing anything."""
        return self.signing_key_arns[1:]

    @property
    def discovery_url(self) -> str:
        """The exact URL API Gateway builds from the issuer at `CreateAuthorizer` time."""
        from webbpulse.identity.tokens import DISCOVERY_PATH  # noqa: PLC0415

        return f"{self.issuer}{DISCOVERY_PATH}"

    @property
    def jwks_url(self) -> str:
        """The `jwks_uri` the discovery document advertises."""
        from webbpulse.identity.tokens import JWKS_PATH  # noqa: PLC0415

        return f"{self.issuer}{JWKS_PATH}"

    def cookie_kwargs(self) -> dict[str, Any]:
        """The keyword arguments for `Response.set_cookie`, minus name and value.

        `httponly` is always `True`: it is what keeps the refresh token out of reach of a
        script on the page, so it is a control rather than a setting.
        """
        kwargs: dict[str, Any] = {
            "httponly": True,
            "secure": self.cookie_secure,
            "samesite": self.cookie_samesite,
            "path": self.cookie_path,
            "max_age": int(self.refresh_token_ttl.total_seconds()),
        }
        if self.cookie_domain:
            kwargs["domain"] = self.cookie_domain
        return kwargs
