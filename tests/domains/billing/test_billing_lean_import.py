"""`webbpulse.billing` loads `webbpulse.billing.metering` only when one of its names is used.

The import checks run in a fresh interpreter, because this test session has already
imported the metering module.
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Final

import pytest

import webbpulse.billing
from webbpulse.billing import metering

METERING: Final = "webbpulse.billing.metering"

BUILD_ROUTER: Final = """
from webbpulse.billing import BillingService, Plan, PlanCatalogue
from webbpulse.billing.fastapi import BillingUrls, billing_router

catalogue = PlanCatalogue(
    product="tf",
    plans=(Plan(lookup_key="tf_free_monthly", product="tf", is_free=True, trial_days=0),),
    free_plan="tf_free_monthly",
)
service = BillingService(object(), object(), catalogue, events=object(), audit=object())
billing_router(
    service,
    urls=BillingUrls(
        success_url="https://app.example.test/done",
        cancel_url="https://app.example.test/cancel",
        return_url="https://app.example.test/return",
    ),
)
"""


def _loaded_after(script: str) -> set[str]:
    """Run a script in a fresh interpreter and report every module it then has loaded.

    Args:
        script: The Python source to run before listing `sys.modules`.

    Returns:
        The names in the child interpreter's `sys.modules`.
    """
    source = f"{script}\nimport json, sys\nprint(json.dumps(sorted(sys.modules)))\n"
    result = subprocess.run([sys.executable, "-c", source], capture_output=True, text=True, check=True)
    return set(json.loads(result.stdout))


def test_importing_the_billing_package_does_not_load_metering() -> None:
    assert METERING not in _loaded_after("import webbpulse.billing")


def test_building_the_billing_router_does_not_load_metering() -> None:
    assert METERING not in _loaded_after(BUILD_ROUTER)


def test_using_a_metering_name_loads_metering() -> None:
    assert METERING in _loaded_after("from webbpulse.billing import UsageBatch")


def test_the_package_exports_every_metering_name_once() -> None:
    exported = webbpulse.billing.__all__
    assert set(metering.__all__) <= set(exported)
    assert len(exported) == len(set(exported))


@pytest.mark.parametrize("name", metering.__all__)
def test_a_metering_name_is_the_metering_object(name: str) -> None:
    assert getattr(webbpulse.billing, name) is getattr(metering, name)


def test_every_exported_name_resolves() -> None:
    missing = [name for name in webbpulse.billing.__all__ if not hasattr(webbpulse.billing, name)]
    assert missing == []


def test_dir_lists_the_lazy_metering_names() -> None:
    assert set(metering.__all__) <= set(dir(webbpulse.billing))


def test_an_unknown_name_raises_attribute_error() -> None:
    name = "no_such_name"
    with pytest.raises(AttributeError, match=name):
        getattr(webbpulse.billing, name)
