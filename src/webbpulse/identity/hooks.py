"""`IdentityHooks`: the seam where a product's own policy lives.

The product decides who may sign in and what they may do; the package decides how
signing in works. Offered both as a Protocol and as a concrete base class.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Protocol, TypedDict, runtime_checkable

from pydantic import JsonValue

__all__ = [
    "SESSION_PAYLOAD_KEYS",
    "AuthenticationRefused",
    "BaseIdentityHooks",
    "EmailChangeHooks",
    "HookNotImplemented",
    "IdentityHooks",
    "ProviderAccountEvent",
    "ProviderAccountEventHooks",
    "SessionPayload",
    "SessionPayloadHooks",
    "SessionPayloadRejected",
    "merge_session_payload",
]

SESSION_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset({"user", "boot"})


class HookNotImplemented(NotImplementedError):
    """A hook the flow needed is not implemented by the product's hooks class.

    Raised at the call rather than at instantiation, so the error names the hook and the
    class while still allowing a partial implementation.
    """


class AuthenticationRefused(Exception):
    """The product's policy refuses this login.

    Raised by `may_authenticate`, carrying a user-facing message and a machine-readable
    code. The message reaches the caller, so it must not distinguish an existing account
    from a missing one.
    """

    def __init__(self, message: str, *, error_code: str = "AUTHENTICATION_REFUSED") -> None:
        """Record the user-facing message and the machine-readable refusal code."""
        super().__init__(message)
        self.message = message
        self.error_code = error_code


@runtime_checkable
class IdentityHooks(Protocol):
    """The product's own identity policy, supplied to `build_identity_router`.

    Structural, so a product's class satisfies it without inheritance. Every method may be
    `def` or `async def`; the flows await whatever comes back.
    """

    def load_user_by_id(self, user_id: str) -> Mapping[str, Any] | None:
        """The user with this id, or `None`.

        `user_id` is the `sub` claim: the user's immutable id, never a username or email.
        """
        ...

    def load_user_by_email(self, email: str) -> Mapping[str, Any] | None:
        """The user with this email address, or `None`.

        `email` arrives already lowercased and stripped. Returning `None` must cost the
        same as returning a user, or the lookup becomes an account enumeration oracle.
        """
        ...

    def may_authenticate(self, user: Mapping[str, Any]) -> None:
        """Raise `AuthenticationRefused` to refuse this login, or return `None` to permit.

        The product owns the policy, since the package knows none of its account flags.
        """
        ...

    def claims_for(self, user: Mapping[str, Any]) -> Mapping[str, Any]:
        """The product's own claims for this user: roles, scopes, tenant.

        Never the registered claims: any of those returned here are dropped rather than
        honoured, since rewriting `iss` or `exp` through this seam would be forgeable.
        """
        ...

    def on_user_created(self, user: Mapping[str, Any], via: str) -> None:
        """Product-side side effects for a new account: default rows, a welcome email.

        `via` names how the account came to exist. Raising here fails the registration.
        """
        ...

    def create_user(self, *, email: str, attributes: Mapping[str, Any]) -> Mapping[str, Any]:
        """Create the user row for a registration and return it.

        The product owns the `users` table and its schema, so it decides what a user record
        is. The returned mapping must carry the immutable user id under `id`.
        """
        ...

    def mark_email_verified(self, user_id: str) -> None:
        """Record that this user's email address is now confirmed.

        Called only after a verification link has been consumed, so it re-checks nothing.
        Raising fails the confirmation after the link is already spent.
        """
        ...

    def delete_user(self, user_id: str) -> bool:
        """Hard-delete the product's users row, returning whether one was there.

        Only the users row: the identity rows are the stream purge's to remove, and doing
        them here would leave the production deletion path untested. Needed only by a
        product that enables `ephemeral_users_enabled`.
        """
        ...

    def user_repository(self) -> object:
        """The product's own users table, as a `webbpulse.dynamodb.Repository`.

        Typed `object` so this module needs no `dynamodb` extra.
        """
        ...

    def has_other_sign_in_method(self, user_id: str) -> bool:
        """Whether this user holds a sign-in method the identity package cannot see.

        Asked by `OAuthService.unlink`, which refuses to remove the last way into an
        account. Do not count OAuth links or the password here: `unlink` counts those.
        """
        ...


@runtime_checkable
class EmailChangeHooks(Protocol):
    """The optional hook a product implements to let a user change their sign-in address.

    Kept out of `IdentityHooks` so a product written before email change existed still
    satisfies that protocol. The email change flow answers 501 when the hooks lack it.
    """

    def change_email(self, user_id: str, email: str) -> None:
        """Move a user's sign-in address to `email` and mark it verified.

        Called only after a confirmation link mailed to `email` has been consumed and the
        address re-checked as unused, so the link itself is the proof of the new mailbox.
        """
        ...


@dataclass(frozen=True, slots=True)
class ProviderAccountEvent:
    """A provider's verified word that something changed on an account linked here.

    `event_type` is the provider's own name for it, such as Apple's `email-disabled`,
    `email-enabled`, `consent-revoked` or `account-deleted`. `event_time` is epoch seconds, 0
    when the provider sent none. `has_other_sign_in` says whether the user could still sign in
    without this link, and is computed only for `consent-revoked` and `account-deleted`.
    """

    provider: str
    event_type: str
    user_id: str
    subject: str = field(default="", repr=False)
    email: str = field(default="", repr=False)
    is_private_email: bool = False
    event_time: int = 0
    jwt_id: str = ""
    has_other_sign_in: bool = False


class SessionPayload(TypedDict, total=False):
    """The product data a successful token response may carry beside the tokens.

    `user` is the caller's own profile as the product shows it, and `boot` whatever else the
    web app needs to draw its first screen. Both are JSON values; neither is required.
    """

    user: JsonValue
    boot: JsonValue


class SessionPayloadRejected(ValueError):
    """A `session_payload` hook returned a key the token response does not accept.

    Only `user` and `boot` are accepted, and neither may replace a key the body already
    holds. A product bug rather than a caller's fault, so it fails the request loudly.
    """


@runtime_checkable
class SessionPayloadHooks(Protocol):
    """The optional hook that adds a product's `user` and `boot` data to token responses.

    Kept out of `IdentityHooks` so a product written before the payload existed still
    satisfies that protocol. Without it every token response is the tokens alone.
    """

    def session_payload(self, user: Mapping[str, Any]) -> SessionPayload | None:
        """The caller's own `user` and `boot` data for a token response, or `None` for none.

        Called synchronously, once per accepted refresh, login, MFA completion, sign-up or
        desktop handoff; a refused request never reaches it. For a login, sign-up, MFA
        completion or desktop handoff it runs before the session is stored, so raising or
        returning a rejected key stores no session. A refresh calls it after rotating the
        session, and a failure there revokes the session. A step-up is not on that list: it
        answers with a fresher access token alone and never calls this. `user` is the row
        the flow already loaded, so build the payload from it and keep any further reads to
        a minimum.

        Return only data about the signed-in user that the user may see. Never a token, a
        secret, a password hash or another user's data: the body reaches the browser and
        may be cached by the web app. Any key but `user` and `boot` fails the request with
        `SessionPayloadRejected`.
        """
        ...


def merge_session_payload(body: Mapping[str, Any], payload: Mapping[str, Any] | None) -> dict[str, Any]:
    """Add a `session_payload` hook's result to a token response body.

    Args:
        body: The success body the flow built: the tokens and anything the flow added.
        payload: The hook's result, or `None` when there is none.

    Returns:
        A new body holding every key of `body` unchanged, plus `user` and `boot` when the
        payload carried them. Equal to `body` when `payload` is `None` or empty.

    Raises:
        SessionPayloadRejected: The payload holds a key other than `user` and `boot`, or
            one the body already holds.
    """
    merged = dict(body)
    if not payload:
        return merged
    unknown = sorted(set(payload) - SESSION_PAYLOAD_KEYS)
    if unknown:
        msg = (
            f"session_payload returned {unknown!r}; a token response accepts only "
            f"{sorted(SESSION_PAYLOAD_KEYS)!r} from it."
        )
        raise SessionPayloadRejected(msg)
    clashing = sorted(set(payload) & set(merged))
    if clashing:
        msg = f"session_payload may not replace {clashing!r}, which the token response already holds."
        raise SessionPayloadRejected(msg)
    merged.update(payload)
    return merged


@runtime_checkable
class ProviderAccountEventHooks(Protocol):
    """The optional hook where a product decides what a provider account change means to it.

    Kept out of `IdentityHooks` so a product written before these events existed still
    satisfies that protocol. Without it the package defaults apply on their own.
    """

    def on_provider_account_event(self, event: ProviderAccountEvent) -> bool | None:
        """React to a verified event for a linked account. Synchronous, and must be idempotent.

        Runs before the package default. Return `True` to skip that default, having handled
        the event in full. Raising answers 503, so the provider may deliver it again.
        """
        ...


class BaseIdentityHooks:
    """A concrete `IdentityHooks` whose unimplemented hooks raise a clear error.

    Subclass it and override what the product needs. Not an ABC on purpose, so a partial
    implementation can exist and fails only at the first call of a missing hook.
    """

    def _not_implemented(self, hook: str) -> HookNotImplemented:
        """Build the error raised for a hook this class does not implement."""
        return HookNotImplemented(
            f"{type(self).__name__} does not implement the {hook!r} hook, and an identity "
            "flow needed it. See section 6.3 of the identity standard for what each hook "
            "owns."
        )

    def load_user_by_id(self, user_id: str) -> Mapping[str, Any] | None:
        """Refuse: the product must implement this hook."""
        msg = "load_user_by_id"
        raise self._not_implemented(msg)

    def load_user_by_email(self, email: str) -> Mapping[str, Any] | None:
        """Refuse: the product must implement this hook."""
        msg = "load_user_by_email"
        raise self._not_implemented(msg)

    def may_authenticate(self, user: Mapping[str, Any]) -> None:
        """Refuse: the product must implement this hook."""
        msg = "may_authenticate"
        raise self._not_implemented(msg)

    def claims_for(self, user: Mapping[str, Any]) -> Mapping[str, Any]:
        """No product claims. Correct for a product with no roles, so it is the default."""
        return {}

    def on_user_created(self, user: Mapping[str, Any], via: str) -> None:
        """Nothing. Correct for a product with no side effects, so it is the default."""
        return None

    def create_user(self, *, email: str, attributes: Mapping[str, Any]) -> Mapping[str, Any]:
        """Refuse: the product must implement this hook."""
        msg = "create_user"
        raise self._not_implemented(msg)

    def mark_email_verified(self, user_id: str) -> None:
        """Refuse: the product must implement this hook."""
        msg = "mark_email_verified"
        raise self._not_implemented(msg)

    def delete_user(self, user_id: str) -> bool:
        """Refuse: a product that enables ephemeral users must implement this hook.

        Raises rather than returning False, because a silent no-op would leave every run's
        user behind while reporting a clean teardown.
        """
        msg = "delete_user"
        raise self._not_implemented(msg)

    def user_repository(self) -> object:
        """Refuse: the product must implement this hook."""
        msg = "user_repository"
        raise self._not_implemented(msg)

    def change_email(self, user_id: str, email: str) -> None:
        """Refuse: a product that offers email change must implement this hook."""
        msg = "change_email"
        raise self._not_implemented(msg)

    def has_other_sign_in_method(self, user_id: str) -> bool:
        """No methods this package cannot see, the conservative default.

        Returns rather than raising, so products written before this hook existed keep
        working on upgrade.
        """
        return False

    def on_provider_account_event(self, event: ProviderAccountEvent) -> bool | None:
        """Nothing, so the package default applies. A product overrides this for its own policy."""
        return None

    def session_payload(self, user: Mapping[str, Any]) -> SessionPayload | None:
        """No payload, so token responses carry the tokens alone. A product overrides this."""
        return None
