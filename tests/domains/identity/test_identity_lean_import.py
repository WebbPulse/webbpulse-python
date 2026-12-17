"""Reading identity scopes and claims leaves the OAuth server unloaded (PLAT-609).

Each check runs in a fresh interpreter, because this test session has long since imported
every identity module and `sys.modules` here says nothing about a cold start.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap

import pytest

OAUTH_SERVER = "webbpulse.identity.oauth_server"


def _loads_oauth_server(script: str) -> bool:
    """Run `script` in a fresh interpreter and report whether it loaded the OAuth server.

    Args:
        script: Python source to run before `sys.modules` is inspected.

    Returns:
        Whether `webbpulse.identity.oauth_server` was in `sys.modules` afterwards.
    """
    probe = textwrap.dedent(script) + f"\nimport sys\nprint({OAUTH_SERVER!r} in sys.modules)\n"
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    return result.stdout.strip().splitlines()[-1] == "True"


@pytest.mark.parametrize("module", ["webbpulse.identity.scopes", "webbpulse.identity.claims"])
def test_importing_scopes_or_claims_leaves_oauth_server_unloaded(module: str) -> None:
    """Importing either module does not load the OAuth server."""
    assert not _loads_oauth_server(f"import {module}")


def test_building_a_device_aware_claims_dependency_leaves_oauth_server_unloaded() -> None:
    """Wiring the device grant liveness check at router build does not load the OAuth server."""
    assert not _loads_oauth_server(
        """
        from webbpulse.identity.device_grant_storage import InMemoryDeviceGrantStore
        from webbpulse.identity.scopes import claims_or_api_key

        claims_or_api_key(device_grants=InMemoryDeviceGrantStore())
        """
    )


def test_reading_liveness_names_from_the_package_leaves_oauth_server_unloaded() -> None:
    """The package's device liveness re-exports resolve without the OAuth server."""
    assert not _loads_oauth_server(
        """
        from webbpulse.identity import DEVICE_GRANT_CLAIM, DeviceGrantLiveness, device_grant_is_live
        """
    )


def test_liveness_names_are_the_same_objects_everywhere() -> None:
    """The package, the device grant module and the liveness module share one set of objects."""
    import webbpulse.identity as identity  # noqa: PLC0415
    from webbpulse.identity import device_grant, device_liveness  # noqa: PLC0415

    assert identity.DeviceGrantLiveness is device_grant.DeviceGrantLiveness is device_liveness.DeviceGrantLiveness
    assert identity.device_grant_is_live is device_grant.device_grant_is_live is device_liveness.device_grant_is_live
    assert identity.DEVICE_GRANT_CLAIM == device_grant.DEVICE_GRANT_CLAIM == "grant"
    assert device_grant.DEVICE_LIVENESS_MAX_CACHE_SECONDS == device_liveness.DEVICE_LIVENESS_MAX_CACHE_SECONDS


def test_the_moved_liveness_check_still_refuses_an_unknown_grant() -> None:
    """The liveness check passes other tokens and refuses a device token with no grant."""
    from webbpulse.identity.device_grant_storage import InMemoryDeviceGrantStore  # noqa: PLC0415
    from webbpulse.identity.device_liveness import DeviceGrantLiveness  # noqa: PLC0415

    live = DeviceGrantLiveness(InMemoryDeviceGrantStore(), ttl_seconds=0)
    assert live({"sub": "u", "grant": "browser"})
    assert not live({"sub": "u", "grant": "device", "sid": "missing"})
