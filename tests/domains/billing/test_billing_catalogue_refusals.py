"""Tests for the limits, plans and catalogues `webbpulse.billing.core` refuses to build."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from webbpulse.billing.core import Limit, Plan, PlanCatalogue

FREE = Plan(lookup_key="tf_free_monthly", product="tf", trial_days=0, is_free=True)
TEAM = Plan(lookup_key="tf_team_monthly", product="tf")


def test_a_meter_outside_the_product_naming_is_refused() -> None:
    """A meter is always `<product>.<meter>`, so a bare name is a typo, not a new meter."""
    with pytest.raises(ValidationError, match="A meter is named"):
        Limit(meter="Seats", kind="hard", included=1)


@pytest.mark.parametrize(
    ("values", "match"),
    [
        ({"lookup_key": "tf_team_monthly", "product": "TF"}, "A product key is lowercase"),
        (
            {
                "lookup_key": "tf_team_monthly",
                "product": "tf",
                "limits": (
                    Limit(meter="tf.seats", kind="hard", included=1),
                    Limit(meter="tf.seats", kind="queue", included=2),
                ),
            },
            "at most one limit per meter",
        ),
        (
            {
                "lookup_key": "tf_free_monthly",
                "product": "tf",
                "is_free": True,
                "metered_lookup_keys": ("tf_runs_monthly",),
            },
            "A free plan has no Stripe prices",
        ),
        ({"lookup_key": "tf_team_monthly", "product": "tf", "max_quantity": 0}, "greater than or equal to 1"),
    ],
)
def test_a_malformed_plan_is_refused(values: dict[str, Any], match: str) -> None:
    """Each malformed plan fails when it is declared, with a message naming the problem.

    Args:
        values: The plan's fields.
        match: A fragment of the expected error message.
    """
    with pytest.raises(ValidationError, match=match):
        Plan(**values)


@pytest.mark.parametrize(
    ("values", "match"),
    [
        ({"product": "tf", "plans": (TEAM, TEAM)}, "lookup keys must be unique"),
        (
            {"product": "tf", "plans": (Plan(lookup_key="ci_team_monthly", product="ci"),)},
            "Every plan must belong to tf",
        ),
        ({"product": "tf", "plans": (FREE, TEAM), "free_plan": "tf_team_monthly"}, "free_plan must name"),
        ({"product": "tf", "plans": (FREE, TEAM)}, "at most one free plan"),
    ],
)
def test_a_malformed_catalogue_is_refused(values: dict[str, Any], match: str) -> None:
    """Each malformed catalogue fails when it is declared, with a message naming the problem.

    Args:
        values: The catalogue's fields.
        match: A fragment of the expected error message.
    """
    with pytest.raises(ValidationError, match=match):
        PlanCatalogue(**values)
