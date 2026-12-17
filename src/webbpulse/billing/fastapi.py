"""FastAPI routes for org billing and the `require_entitled` and `require_writable` guards.

`billing_router` serves the billing routes of the shared multi-tenant interface: the org's
`BillingSummary`, a Checkout Session, a customer portal session, and the Stripe webhook. The
checkout and portal routes declare `billing:manage`, so an owner or billing member can still
reach them while the org is suspended. `require_entitled` refuses an org whose plan lacks a
feature, or which cannot work at all, with a 402. `require_writable` makes a lapsed org
read-only, refusing its writes with 402 `billing_lapsed`, the code `org_context_dependency`
also answers once billing has suspended the org.

Import this module directly; `webbpulse.billing` does not import FastAPI.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Final, Protocol

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from webbpulse.billing.core import BillingSummary, Entitlements, UnknownPlan
from webbpulse.billing.stripe import (
    AlreadySubscribed,
    BillingService,
    FreePlanCheckout,
    NoStripeCustomer,
    PriceUnavailable,
    QuantityNotAllowed,
    WebhookOutcome,
)
from webbpulse.billing.usage import UsageReader
from webbpulse.http import ErrorResponse
from webbpulse.identity.claims import AuthorizerClaims
from webbpulse.integrations.stripe import StripeNotConfigured, StripeSignatureError
from webbpulse.messages import STATUS_MESSAGES, conflict, validation_failed
from webbpulse.tenancy.core import OrgContext, OrgId
from webbpulse.tenancy.fastapi import (
    BILLING_LAPSED_ERROR_CODE,
    BILLING_LAPSED_MESSAGE,
    SAFE_METHODS,
    allows_suspended_write,
    org_context_dependency,
    require_org_permission,
)

__all__ = [
    "BILLING_CONFLICT_ERROR_CODE",
    "BILLING_LAPSED_ERROR_CODE",
    "BILLING_LAPSED_RESPONSES",
    "BILLING_UNAVAILABLE_ERROR_CODE",
    "ENTITLEMENT_REQUIRED_ERROR_CODE",
    "INVALID_PLAN_ERROR_CODE",
    "INVALID_SIGNATURE_ERROR_CODE",
    "BillingUrls",
    "CheckoutRequest",
    "EntitlementSource",
    "SessionUrl",
    "billing_router",
    "require_entitled",
    "require_writable",
]

ENTITLEMENT_REQUIRED_ERROR_CODE: Final = "entitlement_required"
"""The error code of the 402 an org gets when its plan does not cover a request."""

INVALID_PLAN_ERROR_CODE: Final = "invalid_plan"
"""The error code of the 422 for a Checkout naming an unknown or free plan, or a bad quantity."""

BILLING_CONFLICT_ERROR_CODE: Final = "billing_conflict"
"""The error code of the 409 for a Checkout on a subscribed org or a portal with no customer."""

BILLING_UNAVAILABLE_ERROR_CODE: Final = "billing_unavailable"
"""The error code of the 503 when Stripe is not configured or has no price for a plan."""

INVALID_SIGNATURE_ERROR_CODE: Final = "invalid_signature"
"""The error code of the 400 for a webhook delivery whose signature does not verify."""

BILLING_LAPSED_RESPONSES: Final[dict[int | str, dict[str, Any]]] = {
    402: {
        "model": ErrorResponse,
        "description": (
            f"`{BILLING_LAPSED_ERROR_CODE}`: the org's subscription lapsed, so it is read-only until "
            "billing is fixed. Reads are unaffected."
        ),
    },
}
"""The OpenAPI `responses` entry for a route guarded by `require_writable`, to pass as `responses=`."""

_PAYMENT_REQUIRED_MESSAGE: Final = "Your plan does not include this. Update billing to continue."


def _https(value: str) -> str:
    """Refuse a redirect URL that is not https.

    Raises:
        ValueError: When `value` does not start with `https://`.
    """
    if not value.startswith("https://"):
        msg = "billing redirect URLs must be https"
        raise ValueError(msg)
    return value


class BillingUrls(BaseModel):
    """Where Stripe sends a customer back to, from the product's configuration.

    Each URL may contain `{org_id}`, replaced with the org's id.

    Attributes:
        success_url: Where Checkout sends the customer after paying.
        cancel_url: Where Checkout sends the customer on cancel.
        return_url: Where the customer portal sends the customer back to.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    success_url: str
    cancel_url: str
    return_url: str

    @field_validator("success_url", "cancel_url", "return_url")
    @classmethod
    def _require_https(cls, value: str) -> str:
        """Refuse a URL that is not https."""
        return _https(value)

    def for_org(self, org_id: OrgId) -> BillingUrls:
        """These URLs with `{org_id}` filled in.

        Args:
            org_id: The org.

        Returns:
            The org's URLs.
        """
        return BillingUrls(
            success_url=self.success_url.replace("{org_id}", org_id),
            cancel_url=self.cancel_url.replace("{org_id}", org_id),
            return_url=self.return_url.replace("{org_id}", org_id),
        )


class CheckoutRequest(BaseModel):
    """The body of `POST /orgs/{org_id}/billing/checkout-session`.

    Attributes:
        lookup_key: The plan's lookup key.
        quantity: The licensed quantity, such as seats.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    lookup_key: str = Field(min_length=1)
    quantity: int = Field(default=1, ge=1)


class SessionUrl(BaseModel):
    """A Stripe-hosted page to send the browser to.

    Attributes:
        url: The https URL of the Checkout or portal session.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    url: str

    @field_validator("url")
    @classmethod
    def _require_https(cls, value: str) -> str:
        """Refuse a URL that is not https."""
        return _https(value)


class EntitlementSource(Protocol):
    """Where `require_entitled` and `require_writable` read an org's entitlements; `BillingService` satisfies it."""

    async def entitlements(self, org_id: OrgId) -> Entitlements:
        """The org's entitlements now."""
        ...


def _refusal(status: int, message: str, error_code: str) -> HTTPException:
    """An `HTTPException` with the shared `{message, error_code}` detail."""
    return HTTPException(status_code=status, detail={"message": message, "error_code": error_code})


def require_entitled(
    feature: str,
    *,
    source: EntitlementSource,
    context_dependency: Callable[..., Awaitable[OrgContext]],
) -> Callable[..., Awaitable[OrgContext]]:
    """Build a dependency refusing, with a 402, an org that cannot use `feature`.

    The org is refused when it cannot work at all (its subscription lapsed or it never had
    one) or when its plan does not include `feature`.

    Args:
        feature: The feature the route needs, such as `tf.policy_checks`.
        source: Where the org's entitlements are read.
        context_dependency: The dependency `org_context_dependency` built.

    Returns:
        An `async def` dependency returning the `OrgContext` it checked.
    """

    async def dependency(ctx: OrgContext = Depends(context_dependency)) -> OrgContext:
        """Return the context when the org is entitled to `feature`, or raise a 402."""
        granted = await source.entitlements(ctx.org_id)
        if not granted.has(feature):
            raise _refusal(402, _PAYMENT_REQUIRED_MESSAGE, ENTITLEMENT_REQUIRED_ERROR_CODE)
        return ctx

    dependency.__name__ = "require_entitled"
    return dependency


def require_writable(
    source: EntitlementSource,
    *,
    context_dependency: Callable[..., Awaitable[OrgContext]],
) -> Callable[..., Awaitable[OrgContext]]:
    """Build a dependency making a lapsed org read-only, refusing its writes with 402 `billing_lapsed`.

    A write is any method outside `SAFE_METHODS`. It is refused only when the org's entitlement
    state is `lapsed`; `entitled`, `grace` and `none` (never subscribed, so on the free plan)
    write as usual. Reads never read billing state. A write that `allows_suspended_write` lets
    into a suspended org, such as a read-only `POST`, a `billing:manage` route or a route marked
    `allow_when_suspended`, is let through without reading billing state either, so a lapsed org
    can still query, pay and revoke credentials.

    The guard covers a `past_due` subscription running past its grace period, which fires no
    webhook and so leaves the org `active`. Once a webhook has suspended the org for billing,
    `org_context_dependency` refuses the write itself with the same 402 `billing_lapsed`.
    Declare `BILLING_LAPSED_RESPONSES` on the guarded routes so OpenAPI documents the 402.

    Args:
        source: Where the org's entitlements are read.
        context_dependency: The dependency `org_context_dependency` built.

    Returns:
        An `async def` dependency returning the `OrgContext` it checked.
    """

    async def dependency(request: Request, ctx: OrgContext = Depends(context_dependency)) -> OrgContext:
        """Return the context unless the request writes to a lapsed org, which raises a 402."""
        if request.method.upper() in SAFE_METHODS or allows_suspended_write(request.scope.get("route"), ctx.role):
            return ctx
        granted = await source.entitlements(ctx.org_id)
        if granted.state == "lapsed":
            raise _refusal(402, BILLING_LAPSED_MESSAGE, BILLING_LAPSED_ERROR_CODE)
        return ctx

    dependency.__name__ = "require_writable"
    return dependency


def _checked_org_prefix(org_prefix: str) -> str:
    """Refuse an org route prefix that would not join cleanly onto `/orgs/...`.

    Raises:
        ValueError: When `org_prefix` is not empty and does not start with `/`, or ends with `/`.
    """
    if org_prefix and (not org_prefix.startswith("/") or org_prefix.endswith("/")):
        msg = "org_prefix must be empty or start with '/' and not end with '/'"
        raise ValueError(msg)
    return org_prefix


def billing_router(
    service: BillingService,
    *,
    urls: BillingUrls,
    claims_dependency: Callable[..., AuthorizerClaims | Awaitable[AuthorizerClaims]] | None = None,
    org_prefix: str = "",
    usage: UsageReader | None = None,
) -> APIRouter:
    """Build the billing routes for one product.

    - `GET {org_prefix}/orgs/{org_id}/billing` (`billing:read`) answers the `BillingSummary`.
    - `POST {org_prefix}/orgs/{org_id}/billing/checkout-session` (`billing:manage`) takes
      `{lookup_key, quantity}` and answers `{url}`, or a 422 `invalid_plan` for a quantity
      above the plan's `max_quantity`.
    - `POST {org_prefix}/orgs/{org_id}/billing/portal-session` (`billing:manage`) answers `{url}`.
    - `POST /billing/stripe/webhook` verifies the `Stripe-Signature` header and answers 200 on
      success, a duplicate, or an ignored event, and 400 on a bad signature. `org_prefix`
      never moves it, since it is the URL Stripe posts to.

    Args:
        service: The product's billing service.
        urls: Where Stripe sends a customer back to.
        claims_dependency: The dependency producing the verified claims, passed to
            `org_context_dependency`.
        org_prefix: A path prefix for the three org routes only, such as `/v1` when only
            `/v1/orgs/...` sits behind the product's authorizer. Empty by default.
        usage: What fills the summary's `usage`, such as a `CounterUsageReader`, in place of
            the service's own reader; None uses the service's.

    Returns:
        The router, to include in the product's app.

    Raises:
        ValueError: When `org_prefix` is not empty and does not start with `/`, or ends with `/`.
    """
    org_billing = f"{_checked_org_prefix(org_prefix)}/orgs/{{org_id}}/billing"
    router = APIRouter()
    org_context = org_context_dependency(service.directory, claims_dependency=claims_dependency)
    can_read = require_org_permission("billing:read", context_dependency=org_context)
    can_manage = require_org_permission("billing:manage", context_dependency=org_context)

    @router.get(org_billing, response_model=BillingSummary)
    async def get_billing(ctx: OrgContext = Depends(can_read)) -> BillingSummary:
        """Answer the org's billing summary."""
        return await service.billing_summary(ctx, usage=usage)

    @router.post(f"{org_billing}/checkout-session", response_model=SessionUrl)
    async def create_checkout_session(body: CheckoutRequest, ctx: OrgContext = Depends(can_manage)) -> SessionUrl:
        """Start a Checkout for a paid plan and answer its URL."""
        org_urls = urls.for_org(ctx.org_id)
        try:
            url = await service.checkout_session(
                ctx,
                lookup_key=body.lookup_key,
                quantity=body.quantity,
                success_url=org_urls.success_url,
                cancel_url=org_urls.cancel_url,
            )
        except (UnknownPlan, FreePlanCheckout) as exc:
            raise _refusal(422, validation_failed("plan"), INVALID_PLAN_ERROR_CODE) from exc
        except QuantityNotAllowed as exc:
            raise _refusal(422, validation_failed("quantity"), INVALID_PLAN_ERROR_CODE) from exc
        except AlreadySubscribed as exc:
            raise _refusal(409, conflict("subscription"), BILLING_CONFLICT_ERROR_CODE) from exc
        except (PriceUnavailable, StripeNotConfigured) as exc:
            raise _refusal(503, STATUS_MESSAGES[503], BILLING_UNAVAILABLE_ERROR_CODE) from exc
        return SessionUrl(url=url)

    @router.post(f"{org_billing}/portal-session", response_model=SessionUrl)
    async def create_portal_session(ctx: OrgContext = Depends(can_manage)) -> SessionUrl:
        """Open the customer portal and answer its URL."""
        try:
            url = await service.portal_session(ctx, return_url=urls.for_org(ctx.org_id).return_url)
        except NoStripeCustomer as exc:
            raise _refusal(409, conflict("billing account"), BILLING_CONFLICT_ERROR_CODE) from exc
        except StripeNotConfigured as exc:
            raise _refusal(503, STATUS_MESSAGES[503], BILLING_UNAVAILABLE_ERROR_CODE) from exc
        return SessionUrl(url=url)

    @router.post("/billing/stripe/webhook", response_model=WebhookOutcome)
    async def stripe_webhook(
        request: Request,
        stripe_signature: str | None = Header(default=None, alias="Stripe-Signature"),
    ) -> WebhookOutcome:
        """Verify and apply one Stripe webhook delivery."""
        payload = await request.body()
        try:
            return await service.handle_webhook(payload, stripe_signature)
        except StripeSignatureError as exc:
            raise _refusal(400, STATUS_MESSAGES[400], INVALID_SIGNATURE_ERROR_CODE) from exc
        except StripeNotConfigured as exc:
            raise _refusal(503, STATUS_MESSAGES[503], BILLING_UNAVAILABLE_ERROR_CODE) from exc

    return router
