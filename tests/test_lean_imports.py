"""The Lambda import path stays lean, and the lazy package re-exports behave like eager ones.

The import checks run in a fresh interpreter, because this test session has already
imported most of the package.
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
from typing import Final

import pytest

import webbpulse.identity
import webbpulse.tenancy
from webbpulse._lazy import lazy_exports
from webbpulse.identity import amr, api_keys, claims, mfa, passkeys, recent_auth

ENTRY_MODULES: Final[tuple[str, ...]] = (
    "webbpulse.config",
    "webbpulse.logging",
    "webbpulse.http",
    "webbpulse.otel",
    "webbpulse.dynamodb",
    "webbpulse.ratelimit",
    "webbpulse.security",
    "webbpulse.lambda_entry",
    "webbpulse.composition",
    "webbpulse.identity.claims",
    "webbpulse.identity.verifier",
    "webbpulse.identity.request_token",
    "webbpulse.identity.signing_keys",
    "webbpulse.identity.workload",
    "webbpulse.identity.scopes",
    "webbpulse.tenancy.core",
)

HEAVY_MODULES: Final[tuple[str, ...]] = (
    "boto3",
    "botocore",
    "cryptography",
    "httpx",
    "jwt",
    "webauthn",
    "stripe",
    "mangum",
    "opentelemetry.sdk",
    "webbpulse.identity.flows",
    "webbpulse.identity.mfa",
    "webbpulse.identity.oauth",
    "webbpulse.identity.oauth_server",
    "webbpulse.identity.passkeys",
    "webbpulse.identity.router",
    "webbpulse.identity.settings",
    "webbpulse.identity.sso",
    "webbpulse.tenancy.crypto",
    "webbpulse.tenancy.kms",
    "webbpulse.tenancy.sealed",
)


def _loaded_after(*modules: str) -> set[str]:
    """Import modules in a fresh interpreter and report every module it then has loaded.

    Args:
        modules: The modules to import, in order.

    Returns:
        The names in the child interpreter's `sys.modules`.
    """
    script = (
        "import importlib, json, sys\n"
        f"for name in {list(modules)!r}:\n"
        "    importlib.import_module(name)\n"
        "print(json.dumps(sorted(sys.modules)))\n"
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    return set(json.loads(result.stdout))


def test_entry_modules_do_not_load_heavy_modules() -> None:
    """A Lambda's init imports pull in no AWS SDK, crypto, HTTP client or unused identity service."""
    loaded = _loaded_after(*ENTRY_MODULES)

    assert set(ENTRY_MODULES) <= loaded
    assert sorted(loaded & set(HEAVY_MODULES)) == []


def test_the_isolation_kit_imports_without_httpx() -> None:
    """`webbpulse.e2e.isolation` loads with only the `testing` extra, which ships no `httpx`."""
    loaded = _loaded_after("webbpulse.e2e.isolation")

    assert "webbpulse.e2e.isolation" in loaded
    assert "httpx" not in loaded


def test_importing_the_identity_package_loads_no_submodule() -> None:
    """`import webbpulse.identity` defers every submodule to first use."""
    loaded = _loaded_after("webbpulse.identity")

    assert sorted(name for name in loaded if name.startswith("webbpulse.identity.")) == []


def test_importing_the_tenancy_package_loads_only_the_core() -> None:
    """`import webbpulse.tenancy` loads the core and defers encryption, KMS and lifecycle."""
    loaded = _loaded_after("webbpulse.tenancy")

    assert sorted(name for name in loaded if name.startswith("webbpulse.tenancy.")) == ["webbpulse.tenancy.core"]


@pytest.mark.parametrize("package", [webbpulse.identity, webbpulse.tenancy], ids=lambda p: p.__name__)
def test_every_exported_name_resolves(package: types.ModuleType) -> None:
    """Each name in `__all__` resolves and is listed by `dir()`."""
    missing = [name for name in package.__all__ if not hasattr(package, name)]

    assert missing == []
    assert set(package.__all__) <= set(dir(package))


def test_a_lazy_name_is_the_submodule_object() -> None:
    """A lazy re-export, renamed or not, is the very object its submodule defines."""
    assert webbpulse.identity.AuthorizerClaims is claims.AuthorizerClaims
    assert webbpulse.identity.mint_api_key is api_keys.mint
    assert webbpulse.tenancy.seal is webbpulse.tenancy.sealed.seal


def test_lazy_maps_name_only_exported_names() -> None:
    """The lazy maps and `__all__` list the same names, so neither drifts from the other."""
    identity_names = {name for names in webbpulse.identity._EXPORTS.values() for name in names}

    assert identity_names | set(webbpulse.identity._ALIASES) == set(webbpulse.identity.__all__)
    assert {name for names in webbpulse.tenancy._EXPORTS.values() for name in names} <= set(webbpulse.tenancy.__all__)


@pytest.mark.parametrize("package", [webbpulse.identity, webbpulse.tenancy], ids=lambda p: p.__name__)
def test_an_unknown_name_raises_attribute_error(package: types.ModuleType) -> None:
    """A name the package does not export is still an `AttributeError`."""
    with pytest.raises(AttributeError, match="no_such_name"):
        _ = package.no_such_name


def test_lazy_exports_refuses_a_name_listed_twice() -> None:
    """Two submodules claiming one name is a mistake caught when the package loads."""
    with pytest.raises(ValueError, match="'seal'"):
        lazy_exports("webbpulse.tenancy", {"sealed": ("seal",)}, {"seal": ("crypto", "seal")})


def test_lazy_exports_resolves_and_caches_an_alias() -> None:
    """An alias resolves to the renamed attribute and is cached on the package."""
    getattr_, dir_ = lazy_exports("webbpulse.tenancy", {}, {"seal_alias": ("sealed", "seal")})
    try:
        assert "seal_alias" in dir_()
        assert getattr_("seal_alias") is webbpulse.tenancy.sealed.seal
        assert vars(webbpulse.tenancy)["seal_alias"] is webbpulse.tenancy.sealed.seal
    finally:
        vars(webbpulse.tenancy).pop("seal_alias", None)


def test_amr_values_are_shared_by_mfa_passkeys_and_recent_auth() -> None:
    """Moving the `amr` values to a leaf module keeps every old import path and value."""
    assert mfa.AMR_OTP is amr.AMR_OTP
    assert mfa.AMR_PASSWORD == "pwd"
    assert passkeys.AMR_PASSKEY == amr.AMR_PASSKEY == "swk"
    assert passkeys.AMR_PIN == "pin"
    assert frozenset({"otp", "recovery", "swk", "hwk"}) == recent_auth.SECOND_FACTOR_METHODS
