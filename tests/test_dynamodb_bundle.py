"""Tests for the lazily built repository bundle in `webbpulse.dynamodb.bundle`."""

from __future__ import annotations

import subprocess
import sys
import threading
from typing import TYPE_CHECKING

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from webbpulse.dynamodb import ReadOnlyTable, Repository
from webbpulse.dynamodb import bundle as bundle_module
from webbpulse.dynamodb.bundle import (
    RepositoriesNotBound,
    RepositoryBundle,
    RepositoryFactory,
    RepositoryNotInBundle,
    RepositoryNotReadOnly,
    RepositoryRegistry,
    RepositoryScope,
    bind_repositories,
    bound_repositories,
    declare_repository_scope,
    repositories_for,
)

if TYPE_CHECKING:
    from collections.abc import Callable

HINT = "Declare it in domains.py and grant the table in Terraform."


class CountingBuilder:
    """Builds a webbpulse `Repository` over one table and counts each build."""

    def __init__(self, table: str) -> None:
        """Remember the table and start counting at zero."""
        self.table = table
        self.calls: list[bool] = []

    def __call__(self, *, read_only: bool) -> Repository:
        """Record the call and build the repository, read only when asked."""
        self.calls.append(read_only)
        return Repository(self.table, prefix="test-", read_only=read_only)


class IgnoresReadOnly:
    """A spec whose build drops the `read_only` flag on the floor."""

    table = "broken"

    def build(self, *, read_only: bool) -> Repository:
        """Build a writable repository whatever was asked."""
        del read_only
        return Repository(self.table)


class PlainObjectSpec:
    """A spec building an object with no `read_only` attribute at all."""

    table = "plain"

    def build(self, *, read_only: bool) -> object:
        """Return a fresh sentinel object."""
        del read_only
        return object()


class TypedBundle(RepositoryBundle):
    """A product bundle subclass, as a product would declare for its type annotations."""


@pytest.fixture
def builders() -> dict[str, CountingBuilder]:
    """One counting builder per repository name."""
    return {"users": CountingBuilder("users"), "teams": CountingBuilder("teams"), "audit": CountingBuilder("audit")}


@pytest.fixture
def registry(builders: dict[str, CountingBuilder]) -> RepositoryRegistry:
    """A registry over the counting builders, with `audit` and `teams` sharing a table."""
    return RepositoryRegistry(
        {
            "users": RepositoryFactory("users", builders["users"]),
            "teams": RepositoryFactory("planning", builders["teams"]),
            "audit": RepositoryFactory("planning", builders["audit"]),
        },
        hint=HINT,
    )


def test_a_repository_builds_once_on_first_access(
    registry: RepositoryRegistry, builders: dict[str, CountingBuilder]
) -> None:
    """Nothing builds at construction, and repeated access returns the first instance."""
    repos = registry.bundle()
    assert builders["users"].calls == []
    assert not repos.built_names
    first = repos.users
    assert repos.users is first
    assert builders["users"].calls == [False]
    assert builders["teams"].calls == []
    assert repos.built_names == ("users",)


def test_concurrent_first_access_builds_once(
    registry: RepositoryRegistry, builders: dict[str, CountingBuilder]
) -> None:
    """Threads racing on a first access all see the one built instance."""
    repos = registry.bundle()
    seen: list[object] = []
    threads = [threading.Thread(target=lambda: seen.append(repos.users)) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len({id(item) for item in seen}) == 1
    assert builders["users"].calls == [False]


def test_an_unknown_name_raises_naming_the_registry(registry: RepositoryRegistry) -> None:
    """A name no registry entry has raises `RepositoryNotInBundle` with no table."""
    repos = registry.bundle()
    with pytest.raises(RepositoryNotInBundle, match="neither does its registry") as caught:
        _ = repos.widgets
    assert caught.value.table is None
    assert caught.value.repository == "widgets"
    assert caught.value.bundle_name == "all"
    assert not hasattr(repos, "widgets")


def test_a_name_outside_the_bundle_names_its_table_and_hint(registry: RepositoryRegistry) -> None:
    """A declared repository the bundle does not carry names its table and the hint."""
    repos = registry.bundle(["users"], name="identity")
    with pytest.raises(RepositoryNotInBundle) as caught:
        _ = repos.audit
    assert caught.value.table == "planning"
    assert caught.value.hint == HINT
    assert str(caught.value) == (
        f"'identity' does not carry the 'audit' repository, which owns the 'planning' table. {HINT}"
    )


def test_a_missing_name_without_a_hint_omits_it() -> None:
    """With no registry hint the message stops after the table."""
    plain = RepositoryRegistry({"users": RepositoryFactory("users", CountingBuilder("users"))})
    repos = RepositoryBundle(plain, [], name="empty")
    with pytest.raises(RepositoryNotInBundle, match=r"owns the 'users' table\.$"):
        _ = repos.users


def test_private_names_are_plain_attribute_errors(registry: RepositoryRegistry) -> None:
    """An underscore name never reaches the registry lookup."""
    repos = registry.bundle()
    with pytest.raises(AttributeError) as caught:
        _ = repos._missing
    assert not isinstance(caught.value, RepositoryNotInBundle)


def test_a_bundle_rejects_unknown_and_undeclared_names(registry: RepositoryRegistry) -> None:
    """Construction refuses names the registry lacks and read-only names it does not carry."""
    with pytest.raises(ValueError, match="'bad' declares unknown repositories: widgets"):
        registry.bundle(["users", "widgets"], name="bad")
    with pytest.raises(ValueError, match="marks undeclared repositories read only: audit"):
        registry.bundle(["users"], name="bad", read_only=["audit"])


def test_a_read_only_repository_refuses_writes(
    registry: RepositoryRegistry, builders: dict[str, CountingBuilder]
) -> None:
    """A name marked read only builds with `read_only=True`, and its writes raise."""
    repos = registry.bundle(read_only=["audit"])
    audit = repos.audit
    assert isinstance(audit, Repository)
    assert builders["audit"].calls == [True]
    with pytest.raises(ReadOnlyTable, match="put"):
        audit.put({"id": "a"})
    assert repos.is_read_only("audit")
    assert not repos.is_read_only("users")
    assert repos.read_only_names == ("audit",)


def test_a_spec_ignoring_read_only_is_refused() -> None:
    """A read-only build that reports `read_only=False` raises instead of granting writes."""
    registry = RepositoryRegistry({"broken": IgnoresReadOnly()})
    repos = registry.bundle(read_only=["broken"])
    with pytest.raises(RepositoryNotReadOnly, match="'broken'") as caught:
        _ = repos.broken
    assert caught.value.repository == "broken"


def test_a_read_only_build_without_the_attribute_is_trusted() -> None:
    """An object exposing no `read_only` attribute is taken as the spec built it."""
    registry = RepositoryRegistry({"plain": PlainObjectSpec()})
    repos = registry.bundle(read_only=["plain"])
    assert repos.plain is repos.plain


def test_a_name_not_carried_is_never_writable(registry: RepositoryRegistry) -> None:
    """`is_read_only` answers True for a repository the bundle cannot reach at all."""
    assert registry.bundle(["users"]).is_read_only("teams")


def test_a_scoped_bundle_shares_writable_and_rebuilds_read_only(
    registry: RepositoryRegistry, builders: dict[str, CountingBuilder]
) -> None:
    """Writable names come from the parent instance; read-only names are fresh and guarded."""
    parent = registry.bundle()
    view = parent.scoped(["users", "audit"], name="worker", read_only=["audit"])
    assert view.bundle_name == "worker"
    assert view.repository_names == ("users", "audit")
    assert view.registry is registry
    assert view.users is parent.users
    assert builders["users"].calls == [False]
    assert view.audit is not parent.audit
    assert builders["audit"].calls == [True, False]
    with pytest.raises(RepositoryNotInBundle):
        _ = view.teams


def test_a_scoped_view_inherits_the_parent_read_only_names(registry: RepositoryRegistry) -> None:
    """A name the parent refuses to write stays refused in a view that lists it writable."""
    parent = registry.bundle(read_only=["teams"])
    view = parent.scoped(["teams", "users"], name="view")
    assert view.is_read_only("teams")
    assert view.read_only_names == ("teams",)


def test_scoping_to_a_name_the_parent_lacks_raises(registry: RepositoryRegistry) -> None:
    """A view can only narrow its parent."""
    parent = registry.bundle(["users"], name="identity")
    with pytest.raises(ValueError, match="'identity' cannot scope to 'wide': it lacks teams"):
        parent.scoped(["users", "teams"], name="wide")


def test_scoped_keeps_the_subclass() -> None:
    """A product's bundle subclass survives `scoped` and the registry's `bundle_type`."""
    registry = RepositoryRegistry(
        {"users": RepositoryFactory("users", CountingBuilder("users"))}, bundle_type=TypedBundle
    )
    repos = registry.bundle()
    assert isinstance(repos, TypedBundle)
    view = repos.scoped(["users"], name="view")
    assert isinstance(view, TypedBundle)
    assert "TypedBundle 'view'" in repr(view)


def test_tables_dir_and_repr_describe_the_bundle(registry: RepositoryRegistry) -> None:
    """Introspection lists the carried names, the reachable tables and what is built."""
    repos = registry.bundle(["teams", "users", "audit"], name="planning")
    assert repos.tables == ("planning", "users")
    assert {"teams", "users", "audit", "scoped"} <= set(dir(repos))
    _ = repos.teams
    assert repr(repos) == "<RepositoryBundle 'planning' carries=3 built=['teams']>"


def test_registry_lookups(registry: RepositoryRegistry) -> None:
    """The registry reports its names, membership, specs and tables."""
    assert registry.names == ("users", "teams", "audit")
    assert "users" in registry
    assert "widgets" not in registry
    assert registry.hint == HINT
    assert registry.spec("teams").table == "planning"
    assert registry.table("widgets") is None
    with pytest.raises(KeyError, match="widgets"):
        registry.spec("widgets")


def test_the_default_bundle_is_memoised_until_reset(registry: RepositoryRegistry) -> None:
    """`default_bundle` returns one bundle carrying everything until the reset hook runs."""
    first = registry.default_bundle()
    assert first.repository_names == registry.names
    assert registry.default_bundle() is first
    registry.reset_default_bundle()
    assert registry.default_bundle() is not first


def build_app(registry: RepositoryRegistry) -> tuple[FastAPI, Callable[[], RepositoryBundle]]:
    """An app whose routes name both `repositories_for` and a product dependency."""
    app = FastAPI()

    def get_repositories() -> RepositoryBundle:
        """A product's existing dependency, defaulting to the registry's bundle."""
        return registry.default_bundle()

    @app.get("/direct")
    def direct(repos: RepositoryBundle = Depends(repositories_for)) -> dict[str, str]:
        """Answer the bound bundle's name through the library dependency."""
        return {"bundle": repos.bundle_name}

    @app.get("/legacy")
    def legacy(repos: RepositoryBundle = Depends(get_repositories)) -> dict[str, str]:
        """Answer the bundle's name through the product dependency."""
        return {"bundle": repos.bundle_name}

    return app, get_repositories


def test_bind_repositories_serves_requests_from_the_bundle(registry: RepositoryRegistry) -> None:
    """Both the library dependency and an overridden product dependency see the binding."""
    app, get_repositories = build_app(registry)
    client = TestClient(app)
    assert client.get("/legacy").json() == {"bundle": "all"}
    bundle = registry.bundle(["users"], name="identity")
    assert bind_repositories(app, bundle, dependency=get_repositories) is bundle
    assert client.get("/direct").json() == {"bundle": "identity"}
    assert client.get("/legacy").json() == {"bundle": "identity"}


def test_bind_repositories_narrows_to_a_declared_scope(registry: RepositoryRegistry) -> None:
    """A declared scope turns the bound bundle into a scoped view of it."""
    app = FastAPI()
    declare_repository_scope(app, RepositoryScope("worker", ("users", "audit"), read_only=("audit",)))
    fixture = registry.bundle()
    bound = bind_repositories(app, fixture)
    assert bound is not fixture
    assert bound.bundle_name == "worker"
    assert bound.repository_names == ("users", "audit")
    assert bound.read_only_names == ("audit",)
    assert bound_repositories(app) is bound


def test_bound_repositories_falls_back_or_raises(registry: RepositoryRegistry) -> None:
    """An unbound application yields the given default, else `RepositoriesNotBound`."""
    app = FastAPI()
    default = registry.default_bundle()
    assert bound_repositories(app, default) is default
    with pytest.raises(RepositoriesNotBound, match="bind_repositories"):
        bound_repositories(app)


def test_an_unbound_request_raises() -> None:
    """A route served before binding fails rather than reaching an unscoped bundle."""
    app = FastAPI()

    @app.get("/")
    def route(repos: RepositoryBundle = Depends(repositories_for)) -> dict[str, str]:
        """Answer the bound bundle's name."""
        return {"bundle": repos.bundle_name}

    with pytest.raises(RepositoriesNotBound):
        TestClient(app).get("/")


def test_the_module_resolves_only_its_lazy_attribute() -> None:
    """`repositories_for` loads lazily; any other missing name is an `AttributeError`."""
    assert bundle_module.repositories_for is repositories_for
    with pytest.raises(AttributeError, match="no attribute 'nothing'"):
        _ = bundle_module.nothing


def test_importing_the_bundle_loads_no_web_framework() -> None:
    """The module stays cold-start lean: no FastAPI or Starlette until the dependency is used."""
    probe = (
        "import sys; import webbpulse.dynamodb.bundle; "
        "print(sorted(m for m in ('fastapi', 'starlette') if m in sys.modules))"
    )
    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True)
    assert result.stdout.strip() == "[]"
