"""Tests for `webbpulse.seed.run` and `purge` against moto DynamoDB."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from botocore.client import BaseClient

from webbpulse.seed import (
    EntitySpec,
    Fixed,
    LongTail,
    Profile,
    ProfileError,
    SeedItem,
    SeedJob,
    SeedRefused,
    Uniform,
    purge,
    run,
)
from webbpulse.testing import count_dynamodb_reads, create_table

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from mypy_boto3_dynamodb.service_resource import Table

    from webbpulse.seed import Entity, EntityWriter

STAGING = {"ENVIRONMENT": "staging"}
WRITE_OPERATIONS = frozenset({"PutItem", "BatchWriteItem", "UpdateItem", "DeleteItem", "TransactWriteItems"})


def _profile(*, workspaces: int = 2, version: int = 1) -> Profile:
    """A three-type profile across two tables.

    Args:
        workspaces: How many root workspaces.
        version: The profile version.

    Returns:
        The profile.
    """
    return Profile(
        name="power-user",
        version=version,
        seed=3,
        entities=(
            EntitySpec(type="workspace", count=workspaces),
            EntitySpec(
                type="issue",
                parent="workspace",
                per_parent=Uniform(low=2, high=4),
                sizes={"description": LongTail(median=20, maximum=200)},
            ),
            EntitySpec(type="label", parent="workspace", per_parent=Fixed(value=2)),
        ),
    )


def _workspace(entity: Entity) -> list[SeedItem]:
    """The workspace's item.

    Args:
        entity: The workspace.

    Returns:
        Its item.
    """
    return [SeedItem(table="main", key={"pk": f"WS#{entity.id}", "sk": "META"}, attributes={"name": entity.id})]


def _issue(entity: Entity) -> list[SeedItem]:
    """The issue's item, under its workspace's partition.

    Args:
        entity: The issue.

    Returns:
        Its item.
    """
    workspace = entity.ancestor("workspace")
    return [
        SeedItem(
            table="main",
            key={"pk": f"WS#{workspace.id}", "sk": f"ISSUE#{entity.id}"},
            attributes={"description": "x" * entity.sizes["description"], "number": entity.index + 1},
        )
    ]


def _label(entity: Entity) -> list[SeedItem]:
    """The label's item in the second table.

    Args:
        entity: The label.

    Returns:
        Its item.
    """
    return [SeedItem(table="labels", key={"id": entity.id}, attributes={"score": 1.5})]


def _job(profile: Profile | None = None, *, conditional: bool = False, **writers: EntityWriter) -> SeedJob:
    """A job over the `main` and `labels` tables.

    Args:
        profile: The profile, or the default one.
        conditional: Whether writes are conditional.
        writers: Writers to override.

    Returns:
        The job.
    """
    return SeedJob(
        profile=profile or _profile(),
        writers={"workspace": _workspace, "issue": _issue, "label": _label, **writers},
        manifest_table="main",
        manifest_key={"pk": "SEED#power-user", "sk": "MANIFEST"},
        conditional=conditional,
        prefix="",
    )


@pytest.fixture
def tables(dynamodb_resource: Any) -> tuple[Table, Table]:
    """The `main` (pk, sk) and `labels` (id) tables.

    Returns:
        Both tables.
    """
    return (
        create_table(dynamodb_resource, "main", hash_key="pk", range_key="sk"),
        create_table(dynamodb_resource, "labels", hash_key="id"),
    )


@pytest.fixture
def operations(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record the name of every AWS API call made during the test.

    Returns:
        The operation names, appended in call order.
    """
    recorded: list[str] = []
    original: Callable[..., Any] = BaseClient._make_api_call  # type: ignore[attr-defined]

    def record(self: BaseClient, operation_name: str, api_params: Any) -> Any:
        """Record the call and pass it through.

        Args:
            self: The client.
            operation_name: The API operation.
            api_params: Its parameters.

        Returns:
            The original call's result.
        """
        recorded.append(operation_name)
        return original(self, operation_name, api_params)

    monkeypatch.setattr(BaseClient, "_make_api_call", record)
    return recorded


def _scan(table: Table) -> list[dict[str, Any]]:
    """Every item in a table.

    Args:
        table: The table.

    Returns:
        The items.
    """
    return list(table.scan()["Items"])


def _writes(names: Iterable[str]) -> list[str]:
    """Only the write operations.

    Args:
        names: Operation names.

    Returns:
        The write operations among them.
    """
    return [name for name in names if name in WRITE_OPERATIONS]


def test_first_run_writes_every_item_with_tags(tables: tuple[Table, Table]) -> None:
    """A first run writes all N items, each tagged, and the manifest last."""
    main, labels = tables
    report = run(_job(), environ=STAGING)
    assert report.outcome == "seeded"
    assert report.written == report.planned > 0
    assert report.skipped == 0
    seeded = [item for item in _scan(main) if item["sk"] != "MANIFEST"] + _scan(labels)
    assert len(seeded) == report.planned
    assert {item["seed_profile"] for item in seeded} == {"power-user"}
    assert {item["seed_version"] for item in seeded} == {1}
    assert all(item["seed_id"] for item in seeded)
    by_type = {row.type: row for row in report.entities}
    assert by_type["workspace"].entities == 2
    assert by_type["label"].planned == 4
    manifest = main.get_item(Key={"pk": "SEED#power-user", "sk": "MANIFEST"})["Item"]
    assert manifest["seed_version"] == 1
    assert manifest["content_hash"] == _profile().content_hash
    assert manifest["item_count"] == report.planned


def test_second_run_costs_one_read_and_no_writes(tables: tuple[Table, Table], operations: list[str]) -> None:
    """With the manifest current, a rerun is exactly one GetItem."""
    run(_job(), environ=STAGING)
    operations.clear()
    with count_dynamodb_reads() as reads:
        report = run(_job(), environ=STAGING)
    assert report.outcome == "up_to_date"
    assert (report.reads, report.written, report.planned) == (1, 0, 0)
    assert reads.count == 1
    assert operations == ["GetItem"]


def test_version_bump_writes_only_the_delta(tables: tuple[Table, Table], operations: list[str]) -> None:
    """Growing the profile under a new version writes only the new entities' items."""
    main, labels = tables
    first = run(_job(), environ=STAGING)
    before = {(item["pk"], item["sk"]): item for item in _scan(main)}
    operations.clear()
    second = run(_job(_profile(workspaces=3, version=2)), environ=STAGING)
    assert second.planned > first.planned
    assert second.written == second.planned - first.planned
    assert second.skipped == first.planned
    assert "BatchWriteItem" in operations
    after = _scan(main)
    for item in after:
        if item["sk"] == "MANIFEST":
            assert item["seed_version"] == 2
        elif (item["pk"], item["sk"]) in before:
            assert item["seed_version"] == 1
        else:
            assert item["seed_version"] == 2
    assert len([item for item in after if item["sk"] != "MANIFEST"]) + len(_scan(labels)) == second.planned


def test_partial_seed_fills_only_the_gaps(tables: tuple[Table, Table]) -> None:
    """After an interrupted run, the next run writes exactly the missing items."""
    main, labels = tables
    first = run(_job(), environ=STAGING)
    main.delete_item(Key={"pk": "SEED#power-user", "sk": "MANIFEST"})
    issues = [item for item in _scan(main) if str(item["sk"]).startswith("ISSUE#")]
    for item in issues[:2]:
        main.delete_item(Key={"pk": item["pk"], "sk": item["sk"]})
    labels.delete_item(Key={"id": _scan(labels)[0]["id"]})
    report = run(_job(), environ=STAGING)
    assert report.written == 3
    assert report.skipped == first.planned - 3
    assert report.reads > 1


def test_same_version_with_changed_content_reruns(tables: tuple[Table, Table]) -> None:
    """A content change without a version bump still re-plans, because the hash differs."""
    run(_job(), environ=STAGING)
    report = run(_job(_profile(workspaces=3)), environ=STAGING)
    assert report.outcome == "seeded"
    assert report.written > 0


def test_force_checks_every_key(tables: tuple[Table, Table]) -> None:
    """`force` bypasses a matching manifest and restores items deleted behind its back."""
    main, _ = tables
    run(_job(), environ=STAGING)
    issue = next(item for item in _scan(main) if str(item["sk"]).startswith("ISSUE#"))
    main.delete_item(Key={"pk": issue["pk"], "sk": issue["sk"]})
    assert run(_job(), environ=STAGING).outcome == "up_to_date"
    assert run(_job(), environ=STAGING, force=True).written == 1


def test_dry_run_writes_nothing(tables: tuple[Table, Table], operations: list[str]) -> None:
    """A dry run reads and plans, but writes neither items nor the manifest."""
    main, _ = tables
    report = run(_job(), environ=STAGING, dry_run=True)
    assert report.outcome == "planned"
    assert report.written == 0
    assert report.skipped == 0
    assert report.planned > 0
    assert _writes(operations) == []
    assert _scan(main) == []


def test_conditional_mode_uses_conditional_puts(tables: tuple[Table, Table], operations: list[str]) -> None:
    """With `conditional`, each missing item is a conditional PutItem, and an existing one is skipped."""
    main, _ = tables
    first = run(_job(conditional=True), environ=STAGING)
    assert first.written == first.planned
    assert "BatchWriteItem" not in operations
    assert _writes(operations).count("PutItem") == first.planned + 1
    main.delete_item(Key={"pk": "SEED#power-user", "sk": "MANIFEST"})
    second = run(_job(conditional=True), environ=STAGING)
    assert (second.written, second.skipped) == (0, first.planned)


@pytest.mark.parametrize("environ", [{}, {"ENVIRONMENT": "production"}, {"ENVIRONMENT": "prod"}])
def test_guard_refuses_before_any_call(
    tables: tuple[Table, Table],
    operations: list[str],
    environ: dict[str, str],
) -> None:
    """Production and unknown environments are refused before DynamoDB is touched."""
    with pytest.raises(SeedRefused):
        run(_job(), environ=environ)
    with pytest.raises(SeedRefused):
        purge(_job(), environ=environ)
    assert operations == []


def test_guard_reads_os_environ_by_default(tables: tuple[Table, Table], monkeypatch: pytest.MonkeyPatch) -> None:
    """Without `environ`, the guard reads `ENVIRONMENT` from the process."""
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    with pytest.raises(SeedRefused):
        run(_job())
    monkeypatch.setenv("ENVIRONMENT", "test")
    assert run(_job()).outcome == "seeded"


def test_production_account_list_is_checked(tables: tuple[Table, Table]) -> None:
    """A job naming production accounts refuses when the resolved account is one of them."""
    job = SeedJob(**{**_job().__dict__, "production_account_ids": frozenset({"123456789012"})})
    with pytest.raises(SeedRefused):
        run(job, environ=STAGING, account_id=lambda: "123456789012")
    assert run(job, environ=STAGING, account_id=lambda: "999999999999").outcome == "seeded"


def test_a_missing_writer_is_rejected(tables: tuple[Table, Table]) -> None:
    """Every entity type needs a writer."""
    job = SeedJob(**{**_job().__dict__, "writers": {"workspace": _workspace}})
    with pytest.raises(ProfileError, match="no writer"):
        run(job, environ=STAGING)


def test_a_writer_may_not_set_a_tag(tables: tuple[Table, Table]) -> None:
    """A writer that sets a seed-owned attribute is rejected."""

    def tagging(entity: Entity) -> list[SeedItem]:
        """Set a tag the seed owns.

        Args:
            entity: The label.

        Returns:
            Its item.
        """
        return [SeedItem(table="labels", key={"id": entity.id}, attributes={"seed_version": 9})]

    with pytest.raises(ProfileError, match="seed_version"):
        run(_job(label=tagging), environ=STAGING)


def test_duplicate_keys_are_rejected(tables: tuple[Table, Table]) -> None:
    """Two items with one table and key are a writer bug, not two writes."""

    def same(entity: Entity) -> list[SeedItem]:
        """Map every label to one key.

        Args:
            entity: The label.

        Returns:
            Its item.
        """
        return [SeedItem(table="labels", key={"id": "same"})]

    with pytest.raises(ProfileError, match="share table"):
        run(_job(label=same), environ=STAGING)


def test_purge_removes_every_tagged_item(tables: tuple[Table, Table]) -> None:
    """Purge deletes everything the profile tagged, including a larger earlier version's items."""
    main, labels = tables
    main.put_item(Item={"pk": "OTHER", "sk": "KEEP"})
    labels.put_item(Item={"id": "keep-me", "seed_profile": "another"})
    run(_job(_profile(workspaces=4, version=2)), environ=STAGING)
    planned = run(_job(_profile(workspaces=4, version=2)), environ=STAGING, force=True).planned

    preview = purge(_job(), environ=STAGING, dry_run=True)
    assert preview.deleted == planned + 1
    assert len(_scan(main)) + len(_scan(labels)) == planned + 3

    report = purge(_job(), environ=STAGING)
    assert report.deleted == planned + 1
    assert set(report.tables) == {"main", "labels"}
    assert _scan(main) == [{"pk": "OTHER", "sk": "KEEP"}]
    assert _scan(labels) == [{"id": "keep-me", "seed_profile": "another"}]
