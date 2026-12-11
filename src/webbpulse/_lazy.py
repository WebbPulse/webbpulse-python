"""Lazy re-exports for the package `__init__` modules on the Lambda import path.

A package such as `webbpulse.identity` re-exports hundreds of names from its submodules.
Importing them eagerly means importing any one submodule, say `webbpulse.identity.claims`,
loads every other submodule too, which a Lambda pays for on every cold start. A package
instead lists its re-exports here and imports each submodule on first attribute access,
while static imports under `TYPE_CHECKING` keep the names visible to type checkers.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Callable, Mapping, Sequence

__all__ = ["lazy_exports"]


def lazy_exports(
    package: str,
    exports: Mapping[str, Sequence[str]],
    aliases: Mapping[str, tuple[str, str]] | None = None,
) -> tuple[Callable[[str], object], Callable[[], list[str]]]:
    """Build a package's module-level `__getattr__` and `__dir__` for lazy re-exports.

    Args:
        package: The package's `__name__`, such as `webbpulse.identity`.
        exports: Each submodule's short name mapped to the names it re-exports unchanged.
        aliases: Each name the package re-exports under a different name, mapped to the
            submodule's short name and the attribute it renames.

    Returns:
        The `__getattr__` and `__dir__` functions to bind at the package's module level.
        `__getattr__` imports the owning submodule on first access and caches the value in
        the package's namespace, so later lookups skip it.

    Raises:
        ValueError: A name is listed for more than one submodule.
    """
    index: dict[str, tuple[str, str]] = {}
    for submodule, names in exports.items():
        for name in names:
            _register(index, name, (submodule, name))
    for name, target in (aliases or {}).items():
        _register(index, name, target)

    def __getattr__(name: str) -> object:
        """Import and cache a lazily re-exported name.

        Args:
            name: The attribute being looked up on the package.

        Returns:
            The submodule attribute the name re-exports.

        Raises:
            AttributeError: The package re-exports no such name.
        """
        target = index.get(name)
        if target is None:
            message = f"module {package!r} has no attribute {name!r}"
            raise AttributeError(message)
        submodule, attribute = target
        value: object = getattr(importlib.import_module(f"{package}.{submodule}"), attribute)
        setattr(sys.modules[package], name, value)
        return value

    def __dir__() -> list[str]:
        """List the package's loaded attributes together with every lazy re-export.

        Returns:
            The sorted attribute names.
        """
        return sorted({*vars(sys.modules[package]), *index})

    return __getattr__, __dir__


def _register(index: dict[str, tuple[str, str]], name: str, target: tuple[str, str]) -> None:
    """Add one re-export to the index, refusing a name that two submodules claim.

    Args:
        index: The name to `(submodule, attribute)` index being built.
        name: The name the package re-exports.
        target: The submodule's short name and the attribute it maps to.

    Raises:
        ValueError: The name is already registered.
    """
    if name in index:
        message = f"lazy re-export {name!r} is listed more than once"
        raise ValueError(message)
    index[name] = target
