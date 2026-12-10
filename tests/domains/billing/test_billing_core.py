"""Tests for `webbpulse.billing.core`: plans, entitlements, the summary and the vendoring contract."""

from __future__ import annotations

import ast
import importlib.util
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

import webbpulse.billing.core as core
from webbpulse.billing.core import (
    BillingState,
    Limit,
    Plan,
    PlanCatalogue,
    PlanView,
    SubscriptionStatus,
    UnknownPlan,
    billing_summary,
    deletion_due_at,
    entitlement_state,
    entitlements,
    meter_event_identifier,
    window_start,
)

CORE_PATH = Path(core.__file__)
NOW = datetime(2026, 1, 10, 12, 30, tzinfo=UTC)
ORG_ID = "01JTESTORG0000000000000000"
FREE = Plan(lookup_key="tf_free_monthly", product="tf", features=frozenset({"tf.runs"}), trial_days=0, is_free=True)
TEAM = Plan(
    lookup_key="tf_team_monthly",
    product="tf",
    name="Team",
    features=frozenset({"tf.runs", "tf.export"}),
    requires_paid_invoice=frozenset({"tf.export"}),
    limits=(Limit(meter="tf.seats", kind="hard", included=5, per_quantity=True),),
)
WITH_FREE = PlanCatalogue(product="tf", plans=(FREE, TEAM), free_plan="tf_free_monthly")
PAID_ONLY = PlanCatalogue(product="tf", plans=(TEAM,))


def team_state(status: SubscriptionStatus | None, **changes: object) -> BillingState:
    """A Stripe billing state on the team plan with `status`."""
    values: dict[str, object] = {
        "org_id": ORG_ID,
        "plan_lookup_key": "tf_team_monthly",
        "status": status,
        "quantity": 2,
        **changes,
    }
    return BillingState.model_validate(values)


def test_core_imports_only_the_standard_library_and_pydantic() -> None:
    """Omnissiah vendors core.py verbatim, so it may import nothing else."""
    tree = ast.parse(CORE_PATH.read_text())
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "core.py must not use relative imports"
            assert node.module is not None
            roots.add(node.module.split(".")[0])
    foreign = {root for root in roots if root not in sys.stdlib_module_names and root != "pydantic"}
    assert foreign == set()


def test_core_loads_standalone_outside_the_package() -> None:
    """A verbatim copy of core.py imports and works with no webbpulse package around it."""
    spec = importlib.util.spec_from_file_location("vendored_billing_core", CORE_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        assert module.PlanView.from_plan(FREE).is_free is True
    finally:
        del sys.modules[spec.name]


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("trialing", "entitled"),
        ("active", "entitled"),
        ("unpaid", "lapsed"),
        ("paused", "lapsed"),
        ("canceled", "lapsed"),
        ("incomplete_expired", "lapsed"),
        ("incomplete", "none"),
        (None, "none"),
    ],
)
def test_status_maps_to_entitlement_state(status: SubscriptionStatus | None, expected: str) -> None:
    """Each Stripe status has one entitlement state."""
    assert entitlement_state(team_state(status), now=NOW, grace_days=7) == expected


def test_past_due_keeps_working_through_grace() -> None:
    """`past_due` is grace for `grace_days`, then lapsed."""
    state = team_state("past_due", past_due_since=NOW - timedelta(days=3))
    assert entitlement_state(state, now=NOW, grace_days=7) == "grace"
    assert entitlement_state(state, now=NOW + timedelta(days=5), grace_days=7) == "lapsed"


def test_comp_is_entitled_whatever_the_status() -> None:
    """A comp grant is entitled and unlocks invoice-gated features."""
    granted = entitlements(team_state("canceled", source="comp"), PAID_ONLY, now=NOW)
    assert granted.state == "entitled"
    assert granted.features == TEAM.features


def test_invoice_gated_features_wait_for_the_first_paid_invoice() -> None:
    """A trial gets the plan less features that need a paid invoice."""
    trial = entitlements(team_state("trialing"), PAID_ONLY, now=NOW)
    assert trial.features == frozenset({"tf.runs"})
    paid = entitlements(team_state("active", first_paid_invoice_at=NOW), PAID_ONLY, now=NOW)
    assert paid.has("tf.export")
    assert paid.limits["tf.seats"] == 10


def test_no_subscription_falls_back_to_the_free_plan_only_when_there_is_one() -> None:
    """With a free plan an unsubscribed org is free and entitled; without one it can do nothing."""
    free = entitlements(BillingState(org_id=ORG_ID), WITH_FREE, now=NOW)
    assert (free.state, free.is_free, free.can_work) == ("entitled", True, True)
    nothing = entitlements(BillingState(org_id=ORG_ID), PAID_ONLY, now=NOW)
    assert (nothing.state, nothing.can_work) == ("none", False)


def test_unpaid_does_not_fall_back_to_free() -> None:
    """An org that owes money is lapsed, not free."""
    owed = entitlements(team_state("unpaid"), WITH_FREE, now=NOW)
    assert owed.state == "lapsed"
    assert owed.is_free is False


def test_deletion_is_dated_only_without_a_free_plan() -> None:
    """An ended subscription is due for deletion 30 days on, unless a free plan catches the org."""
    ended = team_state("canceled", ended_at=NOW)
    assert deletion_due_at(ended, PAID_ONLY) == NOW + timedelta(days=30)
    assert deletion_due_at(ended, WITH_FREE) is None


def test_summary_carries_is_free_and_the_plan_view() -> None:
    """The summary is snake case and always carries `is_free`, on the summary and the plan."""
    free = billing_summary(BillingState(org_id=ORG_ID), WITH_FREE, now=NOW).model_dump(mode="json")
    assert free["is_free"] is True
    assert free["plan"]["is_free"] is True
    team = billing_summary(team_state("past_due", past_due_since=NOW), WITH_FREE, now=NOW).model_dump(mode="json")
    assert team["is_free"] is False
    assert team["state"] == "grace"
    assert team["grace_ends_at"] == "2026-01-17T12:30:00Z"
    assert team["plan"] == {
        "lookup_key": "tf_team_monthly",
        "name": "Team",
        "features": ["tf.export", "tf.runs"],
        "limits": [{"meter": "tf.seats", "kind": "hard", "included": 5}],
        "is_free": False,
    }


def test_plan_view_names_a_plan_by_its_lookup_key_by_default() -> None:
    """A plan with no display name shows its lookup key."""
    assert PlanView.from_plan(FREE).name == "tf_free_monthly"


def test_state_round_trips_through_a_dynamodb_item() -> None:
    """Numbers come back from DynamoDB as `Decimal` and are read as ints."""
    state = team_state("active", trial_end=NOW, metered=True)
    item = state.to_item()
    item["quantity"] = Decimal(state.quantity)
    assert BillingState.from_item(item) == state


def test_catalogue_validation() -> None:
    """Lookup keys follow `<product>_<plan>_<interval>` and unknown plans raise."""
    with pytest.raises(ValidationError):
        Plan(lookup_key="team", product="tf")
    with pytest.raises(UnknownPlan):
        WITH_FREE.plan("tf_gold_monthly")
    assert WITH_FREE.free == FREE


def test_meter_identifiers_are_stable_per_window() -> None:
    """Every event in one hour shares a window and so an identifier."""
    start = window_start(NOW)
    assert start == datetime(2026, 1, 10, 12, tzinfo=UTC)
    assert meter_event_identifier(ORG_ID, "tf.runs", start) == f"{ORG_ID}:tf.runs:2026-01-10T12:00:00Z"
