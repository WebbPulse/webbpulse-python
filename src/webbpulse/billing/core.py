"""The pure core of billing: plans, limits, billing state, entitlements and meter identifiers.

A product describes what it sells in a `PlanCatalogue`, which is configuration, not code:
prices live in Stripe and are found by lookup key `<product>_<plan>_<interval>`. An org's
`BillingState` is written only by the Stripe webhook or a comp grant, and `entitlements()`
turns it into what the org may do right now.

This module imports only the standard library and pydantic, and nothing from `webbpulse`, so a
product that may not depend on the shared package (Omnissiah) copies the file verbatim. For that
reason org ids are typed `str` here; `webbpulse.tenancy.core.OrgId` is a `str` and passes as one.

The interface is settled in the Standupless document "Shared multi-tenant interface (PLAT-241)",
sections 3.5 and 9.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import Final, Literal, Self, get_args

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = [
    "DEFAULT_GRACE_DAYS",
    "DELETION_AFTER_LAPSE_DAYS",
    "ENTITLED_STATES",
    "SUBSCRIPTION_STATUSES",
    "BillingError",
    "BillingState",
    "BillingSummary",
    "EntitlementState",
    "Entitlements",
    "GrantSource",
    "Limit",
    "LimitKind",
    "LimitView",
    "MeterAggregation",
    "Plan",
    "PlanCatalogue",
    "PlanView",
    "SubscriptionStatus",
    "UnknownPlan",
    "UsageView",
    "billing_summary",
    "deletion_due_at",
    "entitlement_state",
    "entitlements",
    "gauge_event_identifier",
    "grace_ends_at",
    "meter_event_identifier",
    "window_start",
]

SubscriptionStatus = Literal[
    "incomplete",
    "incomplete_expired",
    "trialing",
    "active",
    "past_due",
    "canceled",
    "unpaid",
    "paused",
]

EntitlementState = Literal["entitled", "grace", "lapsed", "none"]

LimitKind = Literal["hard", "queue", "overage"]

MeterAggregation = Literal["sum", "last"]

GrantSource = Literal["stripe", "comp"]

SUBSCRIPTION_STATUSES: Final[tuple[SubscriptionStatus, ...]] = get_args(SubscriptionStatus)
"""Every Stripe subscription status, in the order Stripe documents them."""

ENTITLED_STATES: Final[frozenset[EntitlementState]] = frozenset({"entitled", "grace"})
"""The entitlement states in which an org can do work."""

DEFAULT_GRACE_DAYS: Final = 7
"""How long a `past_due` subscription keeps working before it lapses."""

DELETION_AFTER_LAPSE_DAYS: Final = 30
"""How long after a subscription ends, with no free plan to fall back to, the org is due for deletion."""

_LAPSED_STATUSES: Final[frozenset[SubscriptionStatus]] = frozenset(
    {"unpaid", "paused", "canceled", "incomplete_expired"}
)
_ENDED_STATUSES: Final[frozenset[SubscriptionStatus]] = frozenset({"canceled", "incomplete_expired"})
_FREE_FALLBACK_STATUSES: Final[frozenset[SubscriptionStatus | None]] = frozenset(
    {None, "incomplete", "canceled", "incomplete_expired"}
)
_LOOKUP_KEY: Final = re.compile(r"^[a-z0-9]+(?:_[a-z0-9]+){2,}$")
_PRODUCT: Final = re.compile(r"^[a-z0-9]+$")
_METER: Final = re.compile(r"^[a-z0-9]+\.[a-z0-9_]+$")


class BillingError(Exception):
    """Base class for every error the billing layer raises."""


class UnknownPlan(BillingError, LookupError):
    """A lookup key names no plan in the product's catalogue."""


def _aware(moment: datetime) -> datetime:
    """Refuse a naive datetime and answer an aware one in UTC.

    Args:
        moment: The datetime to check.

    Returns:
        The same instant in UTC.

    Raises:
        ValueError: When `moment` is naive.
    """
    if moment.tzinfo is None:
        msg = "A naive datetime is ambiguous; pass an aware one."
        raise ValueError(msg)
    return moment.astimezone(UTC)


class Limit(BaseModel):
    """One usage limit a plan sets on a meter.

    Attributes:
        meter: The meter, `<product>.<meter>`, such as `tf.runs`.
        kind: `hard` refuses past the limit (402), `queue` is a concurrency ceiling callers
            queue against (429 for synchronous callers), and `overage` never refuses and bills
            the excess through a meter.
        included: The amount included per billing period, or the concurrent ceiling for `queue`.
        per_quantity: Whether `included` scales with the subscription quantity (seats, SMEs).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    meter: str
    kind: LimitKind
    included: int = Field(ge=0)
    per_quantity: bool = False

    @field_validator("meter")
    @classmethod
    def _check_meter(cls, value: str) -> str:
        """Hold `meter` to `<product>.<meter>`."""
        if not _METER.fullmatch(value):
            msg = "A meter is named <product>.<meter>, lowercase."
            raise ValueError(msg)
        return value

    def effective(self, quantity: int) -> int:
        """The amount included for a subscription of `quantity` units.

        Args:
            quantity: The subscription quantity.

        Returns:
            `included`, multiplied by `quantity` when the limit scales with it.
        """
        return self.included * max(quantity, 1) if self.per_quantity else self.included


class Plan(BaseModel):
    """One plan a product sells, or its free plan.

    Attributes:
        lookup_key: The Stripe price lookup key, `<product>_<plan>_<interval>`. A free plan
            follows the same shape but has no Stripe price.
        product: The product the plan belongs to, such as `tf`.
        features: The features the plan grants.
        limits: The usage limits the plan sets, at most one per meter.
        trial_days: Days of free trial a first subscription starts with; 0 for none.
        requires_paid_invoice: Features locked until the org's first paid invoice.
        is_free: Whether this is the product's free plan, which is never sold through Checkout
            and never creates a Stripe customer.
        metered_lookup_keys: Lookup keys of the usage prices Checkout adds alongside the plan's
            licensed price, each attached to a Stripe Billing Meter.
        name: The display name, or None to show the lookup key.
        max_quantity: The most units one Checkout may buy, such as 1 for a plan priced per
            org, or None for no cap.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    lookup_key: str
    product: str
    features: frozenset[str] = frozenset()
    limits: tuple[Limit, ...] = ()
    trial_days: int = Field(default=14, ge=0, le=730)
    requires_paid_invoice: frozenset[str] = frozenset()
    is_free: bool = False
    metered_lookup_keys: tuple[str, ...] = ()
    name: str | None = None
    max_quantity: int | None = Field(default=None, ge=1)

    @field_validator("product")
    @classmethod
    def _check_product(cls, value: str) -> str:
        """Hold `product` to lowercase letters and digits."""
        if not _PRODUCT.fullmatch(value):
            msg = "A product key is lowercase letters and digits."
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _check_plan(self) -> Self:
        """Hold the lookup keys to `<product>_<plan>_<interval>` and the limits to one per meter."""
        for key in (self.lookup_key, *self.metered_lookup_keys):
            if not _LOOKUP_KEY.fullmatch(key) or not key.startswith(f"{self.product}_"):
                msg = f"Lookup key {key!r} is not <product>_<plan>_<interval> for {self.product}."
                raise ValueError(msg)
        meters = [limit.meter for limit in self.limits]
        if len(meters) != len(set(meters)):
            msg = "A plan sets at most one limit per meter."
            raise ValueError(msg)
        if self.is_free and self.metered_lookup_keys:
            msg = "A free plan has no Stripe prices."
            raise ValueError(msg)
        return self

    def limit(self, meter: str) -> Limit | None:
        """The plan's limit on `meter`.

        Args:
            meter: The meter.

        Returns:
            The limit, or None when the plan sets none.
        """
        return next((limit for limit in self.limits if limit.meter == meter), None)


class PlanCatalogue(BaseModel):
    """Every plan one product sells, its grace period and its free plan.

    Attributes:
        product: The product, such as `tf`.
        plans: The plans, each with a unique lookup key.
        grace_days: How long a `past_due` subscription keeps working.
        free_plan: The lookup key of the free plan, or None when the product has none. An org
            with no live subscription falls back to it.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    product: str
    plans: tuple[Plan, ...]
    grace_days: int = Field(default=DEFAULT_GRACE_DAYS, ge=0)
    free_plan: str | None = None

    @model_validator(mode="after")
    def _check_catalogue(self) -> Self:
        """Hold every plan to this product, the lookup keys to unique, and `free_plan` to a free plan."""
        keys = [plan.lookup_key for plan in self.plans]
        if len(keys) != len(set(keys)):
            msg = "Plan lookup keys must be unique."
            raise ValueError(msg)
        if any(plan.product != self.product for plan in self.plans):
            msg = f"Every plan must belong to {self.product}."
            raise ValueError(msg)
        free = [plan.lookup_key for plan in self.plans if plan.is_free]
        if self.free_plan is not None and self.free_plan not in free:
            msg = "free_plan must name a plan marked is_free."
            raise ValueError(msg)
        if len(free) > 1 or (free and self.free_plan is None):
            msg = "A catalogue has at most one free plan, named by free_plan."
            raise ValueError(msg)
        return self

    def plan(self, lookup_key: str) -> Plan:
        """The plan with `lookup_key`.

        Args:
            lookup_key: The plan's lookup key.

        Returns:
            The plan.

        Raises:
            UnknownPlan: When no plan has that lookup key.
        """
        for plan in self.plans:
            if plan.lookup_key == lookup_key:
                return plan
        msg = f"No {self.product} plan {lookup_key!r}."
        raise UnknownPlan(msg)

    def find(self, lookup_key: str | None) -> Plan | None:
        """The plan with `lookup_key`, or None when it is None or unknown.

        Args:
            lookup_key: The plan's lookup key, or None.

        Returns:
            The plan, or None.
        """
        return next((plan for plan in self.plans if plan.lookup_key == lookup_key), None)

    @property
    def free(self) -> Plan | None:
        """The free plan, or None when the product has none."""
        return self.find(self.free_plan)


class BillingState(BaseModel):
    """An org's billing state, stored on its directory record.

    Written only by the Stripe webhook or a comp grant.

    Attributes:
        org_id: The org.
        source: `stripe` for a Stripe subscription, `comp` for a grant.
        stripe_customer_id: The org's Stripe customer, once Checkout has created it.
        stripe_subscription_id: The subscription the state mirrors.
        plan_lookup_key: The plan's lookup key.
        status: The subscription's Stripe status, or None before there is one.
        quantity: The subscription quantity.
        trial_end: When the trial ends.
        current_period_end: When the current billing period ends.
        past_due_since: When the subscription went `past_due`, cleared once it recovers.
        first_paid_invoice_at: When the org first paid a non-zero invoice.
        last_event_created: When the Stripe event that last wrote this state was created.
        ended_at: When the subscription ended, for `canceled` and `incomplete_expired`.
        metered: Whether the subscription carries a metered price.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    org_id: str
    source: GrantSource = "stripe"
    stripe_customer_id: str | None = None
    stripe_subscription_id: str | None = None
    plan_lookup_key: str | None = None
    status: SubscriptionStatus | None = None
    quantity: int = Field(default=1, ge=0)
    trial_end: datetime | None = None
    current_period_end: datetime | None = None
    past_due_since: datetime | None = None
    first_paid_invoice_at: datetime | None = None
    last_event_created: datetime | None = None
    ended_at: datetime | None = None
    metered: bool = False

    @field_validator(
        "trial_end",
        "current_period_end",
        "past_due_since",
        "first_paid_invoice_at",
        "last_event_created",
        "ended_at",
    )
    @classmethod
    def _check_aware(cls, value: datetime | None) -> datetime | None:
        """Hold every timestamp to an aware UTC datetime."""
        return None if value is None else _aware(value)

    def to_item(self) -> dict[str, object]:
        """The state as DynamoDB-serialisable attributes: strings, integers, booleans and None.

        Returns:
            The attributes, with timestamps as ISO strings.
        """
        return dict(self.model_dump(mode="json"))

    @classmethod
    def from_item(cls, item: Mapping[str, object]) -> BillingState:
        """Read a state written by `to_item`, numbers from DynamoDB included.

        Args:
            item: The stored attributes.

        Returns:
            The state.
        """
        return cls.model_validate({name: _plain(value) for name, value in item.items()})


def _plain(value: object) -> object:
    """Turn a DynamoDB `Decimal` holding a whole number into an `int`, leaving other values alone."""
    if isinstance(value, Decimal) and value == value.to_integral_value():
        return int(value)
    return value


class Entitlements(BaseModel):
    """What an org may do right now, derived from its `BillingState` and the catalogue.

    Attributes:
        state: The entitlement state.
        plan: The plan in force, or None.
        features: The features the org may use now: none unless the state can do work, and
            without those locked until the first paid invoice.
        limits: Each limited meter's effective allowance, scaled by quantity where it applies.
        quantity: The subscription quantity.
        is_free: Whether the org is on the product's free plan.
        source: Where the entitlement comes from.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    state: EntitlementState
    plan: Plan | None
    features: frozenset[str]
    limits: Mapping[str, int]
    quantity: int = 1
    is_free: bool = False
    source: GrantSource = "stripe"

    @property
    def can_work(self) -> bool:
        """Whether the org can do work: `entitled` or `grace`."""
        return self.state in ENTITLED_STATES

    def has(self, feature: str) -> bool:
        """Whether the org may use `feature` now.

        Args:
            feature: The feature.

        Returns:
            True when the state can do work and the feature is granted and unlocked.
        """
        return self.can_work and feature in self.features

    def limit(self, meter: str) -> Limit | None:
        """The plan's limit on `meter`, as configured.

        Args:
            meter: The meter.

        Returns:
            The limit, or None when no plan is in force or it sets none. Its effective
            allowance is `limits[meter]`.
        """
        return self.plan.limit(meter) if self.plan is not None else None


def grace_ends_at(state: BillingState, *, grace_days: int) -> datetime | None:
    """When a `past_due` subscription's grace period ends.

    Args:
        state: The billing state.
        grace_days: The catalogue's grace period.

    Returns:
        The end of grace, or None when the state is not `past_due` or the start is unknown.
    """
    if state.status != "past_due" or state.past_due_since is None:
        return None
    return state.past_due_since + timedelta(days=grace_days)


def entitlement_state(state: BillingState, *, now: datetime, grace_days: int) -> EntitlementState:
    """Map a billing state to its entitlement state.

    `trialing` and `active` are entitled, as is any comp grant. `past_due` keeps working for
    `grace_days` after `past_due_since`, then lapses. `unpaid`, `paused`, `canceled` and
    `incomplete_expired` are lapsed; `incomplete` and no subscription are `none`.

    Args:
        state: The billing state.
        now: The current time, aware.
        grace_days: How long `past_due` keeps working.

    Returns:
        The entitlement state.
    """
    if state.source == "comp":
        return "entitled"
    status = state.status
    if status in {"trialing", "active"}:
        return "entitled"
    if status == "past_due":
        ends = grace_ends_at(state, grace_days=grace_days)
        return "grace" if ends is None or _aware(now) < ends else "lapsed"
    if status in _LAPSED_STATUSES:
        return "lapsed"
    return "none"


def _granted(plan: Plan, state: BillingState) -> frozenset[str]:
    """The plan's features, less those locked until a first paid invoice that has not happened."""
    if state.first_paid_invoice_at is not None or state.source == "comp":
        return plan.features
    return plan.features - plan.requires_paid_invoice


def entitlements(state: BillingState, catalogue: PlanCatalogue, *, now: datetime) -> Entitlements:
    """What the org may do now.

    An org with no subscription, an `incomplete` one, or one that has ended falls back to the
    catalogue's free plan when there is one, as `entitled` and `is_free`. An org that owes
    money (`past_due` past grace, `unpaid`, `paused`) does not.

    Args:
        state: The org's billing state.
        catalogue: The product's plans.
        now: The current time, aware.

    Returns:
        The entitlements.
    """
    free = catalogue.free
    if free is not None and state.source == "stripe" and state.status in _FREE_FALLBACK_STATUSES:
        return Entitlements(
            state="entitled",
            plan=free,
            features=free.features,
            limits=MappingProxyType({limit.meter: limit.effective(1) for limit in free.limits}),
            quantity=1,
            is_free=True,
            source="stripe",
        )
    ent_state = entitlement_state(state, now=now, grace_days=catalogue.grace_days)
    plan = catalogue.find(state.plan_lookup_key)
    if plan is None:
        return Entitlements(
            state=ent_state, plan=None, features=frozenset(), limits={}, quantity=state.quantity, source=state.source
        )
    features = _granted(plan, state) if ent_state in ENTITLED_STATES else frozenset[str]()
    return Entitlements(
        state=ent_state,
        plan=plan,
        features=features,
        limits=MappingProxyType({limit.meter: limit.effective(state.quantity) for limit in plan.limits}),
        quantity=state.quantity,
        is_free=plan.is_free,
        source=state.source,
    )


def deletion_due_at(state: BillingState, catalogue: PlanCatalogue) -> datetime | None:
    """When an org whose subscription ended is due for deletion.

    Args:
        state: The org's billing state.
        catalogue: The product's plans.

    Returns:
        `DELETION_AFTER_LAPSE_DAYS` after the subscription ended, or None when it has not
        ended, when the product has a free plan to fall back to, or for a comp grant.
    """
    if state.source == "comp" or catalogue.free is not None or state.status not in _ENDED_STATUSES:
        return None
    if state.ended_at is None:
        return None
    return state.ended_at + timedelta(days=DELETION_AFTER_LAPSE_DAYS)


def window_start(moment: datetime) -> datetime:
    """The UTC hour a usage counter window starts at.

    Args:
        moment: Any aware time inside the window.

    Returns:
        The start of its UTC hour.

    Raises:
        ValueError: When `moment` is naive.
    """
    return _aware(moment).replace(minute=0, second=0, microsecond=0)


def _identifier_time(moment: datetime) -> str:
    """An hour window start as a compact UTC ISO string, such as `2026-12-09T13:00:00Z`."""
    return _aware(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def meter_event_identifier(org_id: str, meter: str, window_start: datetime) -> str:
    """The Stripe meter event identifier of one org's hourly sum for one meter.

    Re-sending a window sends the same identifier, which Stripe deduplicates within its
    24-hour identifier window.

    Args:
        org_id: The org.
        meter: The meter, `<product>.<meter>`.
        window_start: The aware start of the hour.

    Returns:
        `<org_id>:<meter>:<window_start ISO>`.

    Raises:
        ValueError: When `window_start` is naive.
    """
    return f"{org_id}:{meter}:{_identifier_time(window_start)}"


def gauge_event_identifier(org_id: str, meter: str, day: datetime) -> str:
    """The Stripe meter event identifier of one org's daily gauge for one meter.

    Args:
        org_id: The org.
        meter: The meter, `<product>.<meter>`.
        day: Any aware time on the UTC day reported.

    Returns:
        `<org_id>:<meter>:<YYYY-MM-DD>`.

    Raises:
        ValueError: When `day` is naive.
    """
    return f"{org_id}:{meter}:{_aware(day).date().isoformat()}"


class LimitView(BaseModel):
    """One plan limit as the frontend reads it.

    Attributes:
        meter: The meter, `<product>.<meter>`.
        kind: How the limit is enforced.
        included: The amount included per billing period, or the concurrent ceiling for `queue`.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    meter: str
    kind: LimitKind
    included: int


class PlanView(BaseModel):
    """One plan as the frontend reads it.

    Attributes:
        lookup_key: The plan's lookup key.
        name: The display name, the lookup key when the plan has none.
        features: The features the plan grants, sorted.
        limits: The plan's limits, as configured.
        is_free: Whether this is the product's free plan. Always present, because the frontend
            reads a missing value as false.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    lookup_key: str
    name: str
    features: tuple[str, ...]
    limits: tuple[LimitView, ...]
    is_free: bool

    @classmethod
    def from_plan(cls, plan: Plan) -> PlanView:
        """The view of `plan`.

        Args:
            plan: The configured plan.

        Returns:
            The plan as the frontend reads it.
        """
        return cls(
            lookup_key=plan.lookup_key,
            name=plan.name or plan.lookup_key,
            features=tuple(sorted(plan.features)),
            limits=tuple(
                LimitView(meter=limit.meter, kind=limit.kind, included=limit.included) for limit in plan.limits
            ),
            is_free=plan.is_free,
        )


class UsageView(BaseModel):
    """One meter's usage in the current billing period, as the frontend reads it.

    Attributes:
        meter: The meter.
        used: Units used so far this period.
        included: Units included, or None when the plan does not limit the meter.
        period_end: When the period ends.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    meter: str
    used: int = Field(ge=0)
    included: int | None = Field(default=None, ge=0)
    period_end: datetime


class BillingSummary(BaseModel):
    """An org's billing as `GET /orgs/{org_id}/billing` answers it, snake case on the wire.

    Attributes:
        state: The entitlement state.
        status: The subscription's Stripe status, or None with no subscription.
        plan: The plan in force, or None.
        quantity: The subscription quantity.
        trial_end: When the trial ends.
        current_period_end: When the current billing period ends.
        grace_ends_at: When a `past_due` subscription's grace ends.
        source: `stripe` or `comp`.
        usage: Usage per meter this period.
        is_free: Whether the org is on the product's free plan. Always present, because the
            frontend reads a missing value as false.
        deletion_due_at: When an org whose subscription ended is due for deletion.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    state: EntitlementState
    status: SubscriptionStatus | None
    plan: PlanView | None
    quantity: int
    trial_end: datetime | None
    current_period_end: datetime | None
    grace_ends_at: datetime | None
    source: GrantSource
    usage: tuple[UsageView, ...] = ()
    is_free: bool
    deletion_due_at: datetime | None = None


def billing_summary(
    state: BillingState,
    catalogue: PlanCatalogue,
    *,
    now: datetime,
    usage: tuple[UsageView, ...] = (),
) -> BillingSummary:
    """Summarise an org's billing for the frontend.

    Args:
        state: The org's billing state.
        catalogue: The product's plans.
        now: The current time, aware.
        usage: Usage per meter this period, when the caller meters any.

    Returns:
        The summary, with `is_free` set from the entitlements.
    """
    granted = entitlements(state, catalogue, now=now)
    return BillingSummary(
        state=granted.state,
        status=state.status,
        plan=PlanView.from_plan(granted.plan) if granted.plan is not None else None,
        quantity=granted.quantity,
        trial_end=state.trial_end,
        current_period_end=state.current_period_end,
        grace_ends_at=grace_ends_at(state, grace_days=catalogue.grace_days),
        source=state.source,
        usage=usage,
        is_free=granted.is_free,
        deletion_due_at=deletion_due_at(state, catalogue),
    )
