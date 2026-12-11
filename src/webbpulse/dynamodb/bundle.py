"""The lazily built, name-scoped repository bundle a process serves its routes from.

A product declares its repositories once in a `RepositoryRegistry`, a map from name to a
`RepositorySpec` that knows the table it owns and how to build it. A `RepositoryBundle`
carries a subset of those names and builds each one on first attribute access, so a
process imports only the data layer its own routes touch. Asking for a repository outside
the set raises `RepositoryNotInBundle` rather than reaching a table the function holds no
IAM grant on, and names marked read only are built with `read_only=True` so a write fails
in a unit test instead of as an AccessDenied in staging.

`bind_repositories` puts a bundle on a FastAPI application and `repositories_for` reads it
back from a request. Importing this module costs no FastAPI or Starlette import: the
request dependency is loaded from `webbpulse.dynamodb._bundle_request` on first use.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Protocol, Self

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Callable, Iterable, Mapping

    from fastapi import FastAPI
    from starlette.applications import Starlette

    from webbpulse.dynamodb._bundle_request import repositories_for

__all__ = [
    "REPOSITORY_BUNDLE_STATE",
    "REPOSITORY_SCOPE_STATE",
    "BuildRepository",
    "RepositoriesNotBound",
    "RepositoryBundle",
    "RepositoryFactory",
    "RepositoryNotInBundle",
    "RepositoryNotReadOnly",
    "RepositoryRegistry",
    "RepositoryScope",
    "RepositorySpec",
    "bind_repositories",
    "bound_repositories",
    "declare_repository_scope",
    "repositories_for",
]

REPOSITORY_BUNDLE_STATE: Final = "repository_bundle"
REPOSITORY_SCOPE_STATE: Final = "repository_scope"


class RepositorySpec(Protocol):
    """How to build one repository, and the table it owns.

    Any object with a `table` and a `build` method qualifies, so a product's existing
    catalogue entries can be handed to `RepositoryRegistry` unchanged.
    """

    @property
    def table(self) -> str:
        """The table this repository owns, as the product names it in Terraform."""
        ...

    def build(self, *, read_only: bool) -> object:
        """Construct the repository.

        Args:
            read_only: Build a repository that refuses writes.

        Returns:
            The repository instance.
        """
        ...


class BuildRepository(Protocol):
    """A callable that constructs one repository, read only on request."""

    def __call__(self, *, read_only: bool) -> object:
        """Construct the repository.

        Args:
            read_only: Build a repository that refuses writes.

        Returns:
            The repository instance.
        """
        ...


@dataclass(frozen=True, slots=True)
class RepositoryFactory:
    """A `RepositorySpec` made from a table name and a build callable.

    Attributes:
        table: The table the repository owns.
        factory: Constructs the repository; it receives `read_only` as a keyword.
    """

    table: str
    factory: BuildRepository

    def build(self, *, read_only: bool) -> object:
        """Construct the repository through `factory`.

        Args:
            read_only: Build a repository that refuses writes.

        Returns:
            Whatever `factory` returned.
        """
        return self.factory(read_only=read_only)


class RepositoryNotInBundle(AttributeError):
    """A caller asked a bundle for a repository it does not carry.

    Subclasses `AttributeError` so `getattr` with a default and `hasattr` keep their usual
    behaviour on a bundle.

    Attributes:
        bundle_name: The bundle that was asked.
        repository: The repository name that was asked for.
        table: The table that repository owns, or `None` when no registry entry has it.
        hint: The registry's hint on where to declare the repository and its grant.
    """

    def __init__(self, bundle_name: str, repository: str, table: str | None = None, hint: str | None = None) -> None:
        """Build the message naming the bundle, the repository and its table.

        Args:
            bundle_name: The bundle that was asked.
            repository: The repository name that was asked for.
            table: The table that repository owns, or `None` when the registry lacks it.
            hint: Appended to the message when the registry knows the repository.
        """
        if table is None:
            message = f"{bundle_name!r} has no repository {repository!r}, and neither does its registry."
        else:
            message = f"{bundle_name!r} does not carry the {repository!r} repository, which owns the {table!r} table."
            if hint:
                message = f"{message} {hint}"
        super().__init__(message)
        self.bundle_name = bundle_name
        self.repository = repository
        self.table = table
        self.hint = hint


class RepositoryNotReadOnly(TypeError):
    """A spec asked for a read-only repository returned one that accepts writes.

    Raised only when the built object exposes a `read_only` attribute that is `False`, so
    a factory that ignores the flag fails loudly instead of granting writes silently.
    """

    def __init__(self, repository: str) -> None:
        """Name the repository whose factory ignored `read_only=True`.

        Args:
            repository: The registry name of the offending repository.
        """
        super().__init__(f"The {repository!r} repository was built with read_only=True but reports read_only=False.")
        self.repository = repository


class RepositoriesNotBound(LookupError):
    """An application was asked for its bundle before `bind_repositories` ran."""

    def __init__(self) -> None:
        """Say which call is missing."""
        super().__init__("No repository bundle is bound to this application; call bind_repositories first.")


class RepositoryRegistry:
    """Every repository a product has, by name, and the process default bundle.

    Reading the registry builds nothing: specs are factories, and the default bundle is
    created on the first `default_bundle()` call and builds its repositories lazily.
    """

    __slots__ = ("_bundle_type", "_default", "_hint", "_lock", "_specs")

    def __init__(
        self,
        specs: Mapping[str, RepositorySpec],
        *,
        hint: str | None = None,
        bundle_type: type[RepositoryBundle] | None = None,
    ) -> None:
        """Record the name-to-spec map.

        Args:
            specs: Each repository name and how to build it, in declaration order.
            hint: Appended to `RepositoryNotInBundle` messages, such as where a domain
                declares its repositories and which Terraform grant must move with them.
            bundle_type: The `RepositoryBundle` subclass `default_bundle` builds, so a
                product can annotate its repositories for the type checker.
        """
        self._specs: dict[str, RepositorySpec] = dict(specs)
        self._hint = hint
        self._bundle_type: type[RepositoryBundle] = bundle_type or RepositoryBundle
        self._default: RepositoryBundle | None = None
        self._lock = threading.Lock()

    @property
    def names(self) -> tuple[str, ...]:
        """Every repository name, in declaration order."""
        return tuple(self._specs)

    @property
    def hint(self) -> str | None:
        """The hint appended to `RepositoryNotInBundle` messages."""
        return self._hint

    def __contains__(self, name: object) -> bool:
        """Whether `name` is a declared repository.

        Args:
            name: The candidate repository name.

        Returns:
            True when the registry has an entry for `name`.
        """
        return name in self._specs

    def spec(self, name: str) -> RepositorySpec:
        """The spec registered under `name`.

        Args:
            name: A declared repository name.

        Returns:
            The registered spec.

        Raises:
            KeyError: `name` is not declared.
        """
        try:
            return self._specs[name]
        except KeyError:
            msg = f"No repository {name!r} is registered."
            raise KeyError(msg) from None

    def table(self, name: str) -> str | None:
        """The table `name` owns, or `None` when it is not declared.

        Args:
            name: A repository name.

        Returns:
            The table, or `None`.
        """
        spec = self._specs.get(name)
        return spec.table if spec is not None else None

    def bundle(
        self,
        names: Iterable[str] | None = None,
        *,
        name: str = "all",
        read_only: Iterable[str] = (),
    ) -> RepositoryBundle:
        """A new bundle carrying `names`, building nothing yet.

        Args:
            names: The repositories to carry; every declared one when `None`.
            name: The bundle's name, used in error messages.
            read_only: Carried names to build read only.

        Returns:
            A bundle of the registry's `bundle_type`.
        """
        return self._bundle_type(self, names, name=name, read_only=read_only)

    def default_bundle(self) -> RepositoryBundle:
        """The memoised process default bundle, carrying every repository.

        Returns:
            The same bundle on every call until `reset_default_bundle`.
        """
        with self._lock:
            if self._default is None:
                self._default = self.bundle()
            return self._default

    def reset_default_bundle(self) -> None:
        """Drop the memoised default bundle, so the next call builds a fresh one.

        The test reset hook: call it between tests that assert laziness or that swap the
        tables a repository resolves.
        """
        with self._lock:
            self._default = None


class RepositoryBundle:
    """The repositories one process may use, each built on first access.

    Attribute access is the whole interface: `repos.users.get(...)`. Subclass it and add
    annotations under `TYPE_CHECKING` to give each name its repository type.
    """

    __slots__ = ("_built", "_lock", "_name", "_names", "_read_only", "_registry", "_shared")

    def __init__(
        self,
        registry: RepositoryRegistry,
        names: Iterable[str] | None = None,
        *,
        name: str = "all",
        read_only: Iterable[str] = (),
        shared: RepositoryBundle | None = None,
    ) -> None:
        """Record the carried names, rejecting any the registry does not declare.

        Args:
            registry: Where each repository's spec comes from.
            names: The repositories to carry; every declared one when `None`.
            name: The bundle's name, used in error messages.
            read_only: Carried names to build read only.
            shared: A bundle whose instances this one reuses for its writable names, which
                is how a scoped view keeps a test fixture's repositories.

        Raises:
            ValueError: A name is not declared, or a read-only name is not carried.
        """
        declared = tuple(dict.fromkeys(registry.names if names is None else names))
        unknown = sorted(item for item in declared if item not in registry)
        if unknown:
            msg = f"{name!r} declares unknown repositories: {', '.join(unknown)}"
            raise ValueError(msg)
        read_set = frozenset(read_only)
        undeclared = sorted(read_set - set(declared))
        if undeclared:
            msg = f"{name!r} marks undeclared repositories read only: {', '.join(undeclared)}"
            raise ValueError(msg)
        self._registry = registry
        self._name = name
        self._names = declared
        self._read_only = read_set
        self._shared = shared
        self._built: dict[str, object] = {}
        self._lock = threading.Lock()

    def scoped(self, names: Iterable[str], *, name: str, read_only: Iterable[str] = ()) -> Self:
        """A view of this bundle carrying only `names`.

        Writable repositories come from this bundle, read-only ones are built fresh, and
        asking the view for anything else raises as it would in the scoped function.

        Args:
            names: The subset of this bundle's names to carry.
            name: The view's name, used in error messages.
            read_only: Names in the view to build read only.

        Returns:
            A bundle of the same type as this one.

        Raises:
            ValueError: `names` includes a repository this bundle does not carry.
        """
        wanted = tuple(dict.fromkeys(names))
        missing = sorted(set(wanted) - set(self._names))
        if missing:
            msg = f"{self._name!r} cannot scope to {name!r}: it lacks {', '.join(missing)}"
            raise ValueError(msg)
        return type(self)(self._registry, wanted, name=name, read_only=read_only, shared=self)

    @property
    def registry(self) -> RepositoryRegistry:
        """The registry this bundle builds from."""
        return self._registry

    @property
    def bundle_name(self) -> str:
        """The bundle's name, used in error messages."""
        return self._name

    @property
    def repository_names(self) -> tuple[str, ...]:
        """The repositories this bundle carries, in declaration order."""
        return self._names

    @property
    def read_only_names(self) -> tuple[str, ...]:
        """The carried repositories this bundle refuses to write, in declaration order."""
        return tuple(item for item in self._names if self.is_read_only(item))

    @property
    def built_names(self) -> tuple[str, ...]:
        """The repositories built so far, sorted."""
        return tuple(sorted(self._built))

    @property
    def tables(self) -> tuple[str, ...]:
        """The tables this bundle can reach, sorted: what the function's IAM policy covers."""
        return tuple(sorted({self._registry.spec(item).table for item in self._names}))

    def is_read_only(self, repository: str) -> bool:
        """Whether this bundle refuses writes through `repository`.

        A name the bundle does not carry answers `True`, the only honest answer for a
        repository that cannot be written here at all.

        Args:
            repository: A repository name.

        Returns:
            True when writes through `repository` are refused.
        """
        if repository not in self._names or repository in self._read_only:
            return True
        return self._shared is not None and self._shared.is_read_only(repository)

    def __getattr__(self, item: str) -> Any:
        """Return a carried repository, building it on first access.

        Args:
            item: The repository name.

        Returns:
            The repository instance, the same one on every access.

        Raises:
            AttributeError: `item` is a private name, which a bundle never carries.
            RepositoryNotInBundle: `item` is not carried by this bundle.
        """
        if item.startswith("_"):
            raise AttributeError(item)
        if item not in self._names:
            raise RepositoryNotInBundle(self._name, item, self._registry.table(item), self._registry.hint)
        with self._lock:
            if item not in self._built:
                self._built[item] = self._build(item)
            return self._built[item]

    def _build(self, item: str) -> object:
        """Construct `item`: read only when declared so, else from the shared bundle.

        Args:
            item: A carried repository name.

        Returns:
            The new or shared repository instance.

        Raises:
            RepositoryNotReadOnly: The spec ignored `read_only=True`.
        """
        if item in self._read_only:
            repository = self._registry.spec(item).build(read_only=True)
            if getattr(repository, "read_only", True) is False:
                raise RepositoryNotReadOnly(item)
            return repository
        if self._shared is not None:
            shared: object = getattr(self._shared, item)
            return shared
        return self._registry.spec(item).build(read_only=False)

    def __dir__(self) -> list[str]:
        """List the carried repositories alongside the normal attributes.

        Returns:
            The sorted attribute names.
        """
        return sorted(set(super().__dir__()) | set(self._names))

    def __repr__(self) -> str:
        """Summarise the bundle's name, its size, and what is built.

        Returns:
            A one-line description.
        """
        return f"<{type(self).__name__} {self._name!r} carries={len(self._names)} built={list(self.built_names)}>"


@dataclass(frozen=True, slots=True)
class RepositoryScope:
    """The repositories one deployed function holds grants on.

    Attributes:
        name: The scope's name, used in error messages.
        names: The repositories the function carries.
        read_only: The carried repositories it holds only read grants on.
    """

    name: str
    names: tuple[str, ...]
    read_only: tuple[str, ...] = ()


def declare_repository_scope(app: Starlette, scope: RepositoryScope) -> None:
    """Record the scope `bind_repositories` narrows every bundle bound to `app` to.

    The application factory declares what the function may reach, so a test binding an
    all-carrying fixture bundle still sees exactly the function's grants.

    Args:
        app: The application.
        scope: The function's repositories.
    """
    setattr(app.state, REPOSITORY_SCOPE_STATE, scope)


def bind_repositories[B: RepositoryBundle](
    app: FastAPI,
    bundle: B,
    *,
    dependency: Callable[..., object] | None = None,
) -> B:
    """Make `app` serve its requests from `bundle`.

    The bundle lives on `app.state`, so the binding is per application rather than per
    process. When `declare_repository_scope` recorded a scope, `bundle` is narrowed to it
    first.

    Args:
        app: The application.
        bundle: The bundle to serve.
        dependency: An existing dependency routes name, such as a product's own
            `get_repositories`; it is overridden on `app` to resolve to the bound bundle.

    Returns:
        The bundle actually bound, which is a scoped view when a scope was declared.
    """
    scope = getattr(app.state, REPOSITORY_SCOPE_STATE, None)
    if isinstance(scope, RepositoryScope):
        bundle = bundle.scoped(scope.names, name=scope.name, read_only=scope.read_only)
    setattr(app.state, REPOSITORY_BUNDLE_STATE, bundle)
    if dependency is not None:
        from webbpulse.dynamodb._bundle_request import repositories_for as request_dependency  # noqa: PLC0415

        app.dependency_overrides[dependency] = request_dependency
    return bundle


def bound_repositories(app: Starlette, default: RepositoryBundle | None = None) -> RepositoryBundle:
    """The bundle bound to `app`.

    Args:
        app: The application.
        default: Returned when nothing is bound, such as a registry's default bundle.

    Returns:
        The bound bundle, else `default`.

    Raises:
        RepositoriesNotBound: Nothing is bound and no default was given.
    """
    bundle = getattr(app.state, REPOSITORY_BUNDLE_STATE, None)
    if isinstance(bundle, RepositoryBundle):
        return bundle
    if default is not None:
        return default
    raise RepositoriesNotBound


def __getattr__(name: str) -> object:
    """Load the FastAPI request dependency on first use, keeping this import Starlette-free.

    Args:
        name: The module attribute being looked up.

    Returns:
        `repositories_for` when that is the name asked for.

    Raises:
        AttributeError: Any other missing name.
    """
    if name == "repositories_for":
        from webbpulse.dynamodb._bundle_request import repositories_for as request_dependency  # noqa: PLC0415

        return request_dependency
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
