"""Tests for `webbpulse.seed`'s profile model, generation, guard, report and job loading."""

from __future__ import annotations

import random
import sys
import textwrap
from datetime import datetime
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

from webbpulse.seed import (
    EntitySpec,
    Fixed,
    LongTail,
    Profile,
    ProfileError,
    SeedRefused,
    SeedReport,
    Uniform,
    Weighted,
    check_guard,
    entity_id,
    generate,
    load_job,
)

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def _profile(*, workspaces: int = 2, version: int = 1, high: int = 3) -> Profile:
    """A small two-level profile.

    Args:
        workspaces: How many root workspaces.
        version: The profile version.
        high: The most issues per workspace.

    Returns:
        The profile.
    """
    return Profile(
        name="power-user",
        version=version,
        seed=7,
        entities=(
            EntitySpec(type="workspace", count=workspaces),
            EntitySpec(
                type="issue",
                parent="workspace",
                per_parent=Uniform(low=1, high=high),
                sizes={"description": LongTail(median=40, sigma=1.5, maximum=4000)},
            ),
        ),
    )


def test_generation_is_deterministic() -> None:
    """Two generations of one profile yield identical entities."""
    assert generate(_profile()) == generate(_profile())


def test_ids_are_ulids_stable_per_path() -> None:
    """Each id is a 26-character ULID that depends only on name, type and path."""
    profile = _profile()
    first = entity_id(profile, "issue", (0, 1))
    assert len(first) == 26
    assert first.isalnum()
    assert first.isupper()
    assert entity_id(_profile(version=9), "issue", (0, 1)) == first
    assert entity_id(profile, "issue", (0, 2)) != first
    assert entity_id(profile, "workspace", (0, 1)) != first


def test_growing_a_profile_only_appends_entities() -> None:
    """More roots and a wider child range keep every existing entity unchanged."""
    small = {entity.id: entity for entity in generate(_profile(workspaces=2, high=3))}
    large = {entity.id: entity for entity in generate(_profile(workspaces=4, high=3))}
    assert set(small) < set(large)
    for key, entity in small.items():
        assert large[key].sizes == entity.sizes
        assert large[key].path == entity.path


def test_children_carry_their_parent_and_sizes() -> None:
    """A child's path extends its parent's, and its declared sizes are drawn within bounds."""
    issues = [entity for entity in generate(_profile()) if entity.type == "issue"]
    assert issues
    for issue in issues:
        assert issue.parent is not None
        assert issue.ancestor("workspace") is issue.parent
        assert issue.path[:-1] == issue.parent.path
        assert 0 <= issue.sizes["description"] <= 4000
    with pytest.raises(LookupError):
        issues[0].ancestor("team")


@pytest.mark.parametrize(
    "distribution",
    [Fixed(value=4), Uniform(low=2, high=5), LongTail(median=3, maximum=9, minimum=1), Weighted(weights={1: 1, 8: 0})],
)
def test_distributions_draw_within_their_bounds(distribution: Fixed | Uniform | LongTail | Weighted) -> None:
    """Every distribution stays inside its declared range."""
    rng = random.Random(1)
    for _ in range(200):
        value = distribution.draw(rng)
        if isinstance(distribution, Fixed):
            assert value == 4
        elif isinstance(distribution, Uniform):
            assert 2 <= value <= 5
        elif isinstance(distribution, LongTail):
            assert 1 <= value <= 9
        else:
            assert value == 1


@pytest.mark.parametrize(
    "build",
    [
        lambda: Uniform(low=5, high=2),
        lambda: LongTail(median=3, minimum=9, maximum=2),
        lambda: Weighted(weights={1: 0}),
        lambda: EntitySpec(type="issue"),
        lambda: EntitySpec(type="issue", count=1, parent="workspace", per_parent=Fixed(value=1)),
        lambda: Profile(name="p", version=1, entities=(EntitySpec(type="a", count=1), EntitySpec(type="a", count=1))),
        lambda: Profile(name="p", version=1, entities=(EntitySpec(type="b", parent="a", per_parent=Fixed(value=1)),)),
        lambda: Profile(name="Bad Name", version=1, entities=(EntitySpec(type="a", count=1),)),
        lambda: Profile(name="p", version=1, epoch=datetime(2026, 1, 1), entities=(EntitySpec(type="a", count=1),)),
    ],
)
def test_malformed_declarations_are_rejected(build: object) -> None:
    """Invalid ranges, shapes, duplicates, orderings, names and naive epochs fail validation."""
    assert callable(build)
    with pytest.raises(ValidationError):
        build()


def test_content_hash_tracks_the_profile() -> None:
    """The content hash is stable for one profile and changes with its content."""
    assert _profile().content_hash == _profile().content_hash
    assert _profile(high=4).content_hash != _profile().content_hash


@pytest.mark.parametrize("environment", ["local", "test", "staging"])
def test_guard_allows_seedable_environments(environment: str) -> None:
    """The guard passes only the exact non-production environment names."""
    check_guard(environment=environment)


@pytest.mark.parametrize("environment", [None, "production", "prod", "Staging", "dev", ""])
def test_guard_refuses_production_and_unknown_environments(environment: str | None) -> None:
    """Unset reads as production, and any other value fails closed."""
    with pytest.raises(SeedRefused):
        check_guard(environment=environment)


def test_guard_refuses_a_listed_or_unknown_account() -> None:
    """With production accounts declared, a listed or unresolvable account is refused."""
    accounts = frozenset({"111111111111"})
    check_guard(environment="staging", production_account_ids=accounts, account_id=lambda: "222222222222")
    with pytest.raises(SeedRefused, match="production account"):
        check_guard(environment="staging", production_account_ids=accounts, account_id=lambda: "111111111111")
    with pytest.raises(SeedRefused, match="could not be resolved"):
        check_guard(environment="staging", production_account_ids=accounts, account_id=lambda: None)


def test_report_renders_a_summary_and_markdown() -> None:
    """The summary is one line and the Markdown carries every count."""
    report = SeedReport(
        profile="power-user",
        version=2,
        content_hash="a" * 64,
        outcome="seeded",
        dry_run=False,
        planned=10,
        written=4,
        skipped=6,
        reads=3,
        elapsed_ms=12.5,
    )
    assert "\n" not in report.summary()
    assert "written 4" in report.summary()
    markdown = report.to_markdown()
    assert "`power-user` v2" in markdown
    assert "| **Total** | | 10 | 4 | 6 |" in markdown


@pytest.fixture
def module_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A working directory holding an importable seed module, removed from `sys.modules` after.

    Yields:
        The directory.
    """
    (tmp_path / "seedmod_plat713.py").write_text(
        textwrap.dedent(
            """
            from webbpulse.seed import EntitySpec, Profile, SeedItem, SeedJob
            JOB = SeedJob(
                profile=Profile(name="mod", version=1, entities=(EntitySpec(type="thing", count=1),)),
                writers={"thing": lambda entity: [SeedItem(table="items", key={"pk": entity.id})]},
                manifest_table="items",
                manifest_key={"pk": "SEED#mod"},
            )
            NOT_A_JOB = 3
            def job_factory():
                return JOB
            class Holder:
                job = JOB
            """
        )
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    yield tmp_path
    sys.modules.pop("seedmod_plat713", None)


def test_load_job_imports_from_the_current_directory(module_dir: Path) -> None:
    """`module:obj` resolves from the working directory, dotted and through a factory."""
    job = load_job("seedmod_plat713:Holder.job")
    assert job.profile.name == "mod"
    assert load_job("seedmod_plat713:job_factory") is job
    assert sys.path[0] == str(module_dir)


@pytest.mark.parametrize(
    "reference", ["seedmod_plat713", "seedmod_plat713.py:JOB", "missing_mod_plat713:JOB", "seedmod_plat713:NOPE"]
)
def test_load_job_rejects_bad_references(module_dir: Path, reference: str) -> None:
    """A file path, a missing colon, module or attribute raises `ProfileError`."""
    with pytest.raises(ProfileError):
        load_job(reference)


def test_load_job_rejects_a_non_job(module_dir: Path) -> None:
    """An attribute that is not a `SeedJob` raises `ProfileError`."""
    with pytest.raises(ProfileError, match=r"not a webbpulse\.seed\.SeedJob"):
        load_job("seedmod_plat713:NOT_A_JOB")
