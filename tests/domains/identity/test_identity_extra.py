"""The `identity` extra installs everything its password flows import."""

from importlib.metadata import requires

from packaging.requirements import Requirement


def _extra_requirements(extra: str) -> set[str]:
    """Name every distribution the given extra of `webbpulse` requires.

    Args:
        extra: The extra to read, such as ``identity``.

    Returns:
        The lower-cased project names that extra pulls in.
    """
    names: set[str] = set()
    for line in requires("webbpulse") or []:
        requirement = Requirement(line)
        if requirement.marker is not None and requirement.marker.evaluate({"extra": extra}):
            names.add(requirement.name.lower())
    return names


def test_identity_extra_installs_bcrypt_for_password_hashing() -> None:
    assert "bcrypt" in _extra_requirements("identity")


def test_identity_extra_still_installs_jwt_and_fastapi() -> None:
    assert {"pyjwt", "fastapi"} <= _extra_requirements("identity")
