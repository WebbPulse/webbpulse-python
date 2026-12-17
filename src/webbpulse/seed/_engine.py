"""The operational half of `webbpulse.seed`: generation, the guard, `run` and `purge`."""

from __future__ import annotations

import hashlib
import importlib
import logging
import os
import random
import sys
import time
from collections import Counter
from functools import partial
from typing import TYPE_CHECKING, Final

from webbpulse.config import Environment
from webbpulse.dynamodb import BATCH_GET_LIMIT, ConditionFailed, Repository, gather_reads, now_iso
from webbpulse.seed._model import (
    SEED_ID_ATTRIBUTE,
    SEED_PROFILE_ATTRIBUTE,
    SEED_VERSION_ATTRIBUTE,
    TAG_ATTRIBUTES,
    Entity,
    EntityCounts,
    EntitySpec,
    ProfileError,
    PurgeReport,
    SeedItem,
    SeedJob,
    SeedRefused,
    SeedReport,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from webbpulse.dynamodb import Item
    from webbpulse.seed._model import AccountResolver, KeyValue, Profile

ENVIRONMENT_ENV: Final = "ENVIRONMENT"
"""The variable the guard reads, the same one `webbpulse.config` reads."""

SEEDABLE_ENVIRONMENTS: Final[frozenset[Environment]] = frozenset({"local", "test", "staging"})
"""The only `ENVIRONMENT` values a run or purge proceeds in; unset reads as production."""

MANIFEST_CONTENT_HASH: Final = "content_hash"
"""The manifest attribute holding the profile's content hash."""

_CROCKFORD: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ULID_LENGTH: Final = 26
_ULID_RANDOM_BITS: Final = 80
_COUNT_FIELD: Final = "\x00count"

_log = logging.getLogger("webbpulse.seed")

type _KeyIdentity = tuple[tuple[str, KeyValue], ...]


def _digest(*parts: object) -> bytes:
    """A SHA-256 digest of `parts`, joined unambiguously.

    Args:
        parts: The values to hash.

    Returns:
        The digest.
    """
    return hashlib.sha256("\x1f".join(repr(part) for part in parts).encode()).digest()


def _rng(profile: Profile, entity_type: str, path: tuple[int, ...], name: str) -> random.Random:
    """The random source for one draw, keyed so adding entities never shifts existing draws.

    Args:
        profile: The profile.
        entity_type: The entity type.
        path: The entity's path.
        name: What is being drawn: a field name, or the child count.

    Returns:
        A seeded `random.Random`.
    """
    return random.Random(int.from_bytes(_digest(profile.seed, profile.name, entity_type, path, name)[:8], "big"))


def entity_id(profile: Profile, entity_type: str, path: tuple[int, ...]) -> str:
    """The deterministic id of the entity at `path`.

    Args:
        profile: The profile.
        entity_type: The entity type.
        path: The ordinals from the root down to the entity.

    Returns:
        A 26-character ULID whose time half is `profile.epoch`.
    """
    milliseconds = int(profile.epoch.timestamp() * 1000)
    random_bits = int.from_bytes(_digest(profile.name, entity_type, path)[: _ULID_RANDOM_BITS // 8], "big")
    value = (milliseconds << _ULID_RANDOM_BITS) | random_bits
    return "".join(_CROCKFORD[(value >> shift) & 0x1F] for shift in range((_ULID_LENGTH - 1) * 5, -1, -5))


def _entity(profile: Profile, spec: EntitySpec, index: int, parent: Entity | None) -> Entity:
    """Build one entity with its id, sizes and writer seed.

    Args:
        profile: The profile.
        spec: The entity's type.
        index: Its ordinal among its siblings.
        parent: Its parent, or `None` for a root.

    Returns:
        The entity.
    """
    path = (*parent.path, index) if parent is not None else (index,)
    sizes = {name: dist.draw(_rng(profile, spec.type, path, name)) for name, dist in sorted(spec.sizes.items())}
    return Entity(
        type=spec.type,
        id=entity_id(profile, spec.type, path),
        index=index,
        path=path,
        parent=parent,
        sizes=sizes,
        seed=int.from_bytes(_digest(profile.seed, profile.name, spec.type, path)[8:16], "big"),
    )


def generate(profile: Profile) -> tuple[Entity, ...]:
    """Every entity the profile declares, type by type in profile order.

    Args:
        profile: The profile.

    Returns:
        The entities; each parent precedes its children.
    """
    by_type: dict[str, list[Entity]] = {}
    for spec in profile.entities:
        generated: list[Entity] = []
        if spec.count is not None:
            generated = [_entity(profile, spec, index, None) for index in range(spec.count)]
        elif spec.parent is not None and spec.per_parent is not None:
            for parent in by_type[spec.parent]:
                count = spec.per_parent.draw(_rng(profile, spec.type, parent.path, _COUNT_FIELD))
                generated.extend(_entity(profile, spec, index, parent) for index in range(count))
        by_type[spec.type] = generated
    return tuple(entity for spec in profile.entities for entity in by_type[spec.type])


def _caller_account() -> str | None:
    """The account id STS reports for the current credentials, or `None` when it cannot tell.

    Returns:
        The account id, or `None`.
    """
    try:
        import boto3  # noqa: PLC0415

        account = boto3.client("sts").get_caller_identity().get("Account")
    except Exception:
        return None
    return account or None


def check_guard(
    *,
    environment: str | None,
    production_account_ids: frozenset[str] = frozenset(),
    account_id: AccountResolver | None = None,
) -> None:
    """Refuse unless the environment is seedable and the account is not a production one.

    Args:
        environment: The raw `ENVIRONMENT` value; `None` reads as production.
        production_account_ids: Accounts to refuse; when empty the account is not checked.
        account_id: Resolves the current account; defaults to STS `GetCallerIdentity`.

    Raises:
        SeedRefused: When the environment is not exactly `local`, `test` or `staging`, or
            the account is listed or cannot be resolved.
    """
    resolved = environment if environment is not None else "production"
    if resolved not in SEEDABLE_ENVIRONMENTS:
        msg = f"{ENVIRONMENT_ENV} is {resolved!r}; seeding runs only in {', '.join(sorted(SEEDABLE_ENVIRONMENTS))}"
        raise SeedRefused(msg)
    if not production_account_ids:
        return
    account = (account_id or _caller_account)()
    if not account:
        msg = "the AWS account could not be resolved, so it cannot be told apart from production"
        raise SeedRefused(msg)
    if account in production_account_ids:
        msg = f"account {account} is a production account"
        raise SeedRefused(msg)


def _guard(job: SeedJob, environ: Mapping[str, str] | None, account_id: AccountResolver | None) -> None:
    """Run `check_guard` for a job.

    Args:
        job: The job.
        environ: The environment to read, or `None` for `os.environ`.
        account_id: The account resolver, or `None` for STS.
    """
    source = environ if environ is not None else os.environ
    check_guard(
        environment=source.get(ENVIRONMENT_ENV),
        production_account_ids=job.production_account_ids,
        account_id=account_id,
    )


def _repository(job: SeedJob, table: str) -> Repository:
    """A repository over one of the job's tables.

    Args:
        job: The job.
        table: The logical table name.

    Returns:
        The repository.
    """
    return Repository(table, prefix=job.prefix, region_name=job.region_name, endpoint_url=job.endpoint_url)


def _identity(key: Mapping[str, KeyValue]) -> _KeyIdentity:
    """A hashable identity for a primary key.

    Args:
        key: The key.

    Returns:
        Its attribute and value pairs, sorted.
    """
    return tuple(sorted(key.items()))


def _planned_items(job: SeedJob) -> tuple[list[tuple[str, SeedItem, Entity]], dict[str, int]]:
    """Generate every entity and map it through its writer.

    Args:
        job: The job.

    Returns:
        Each item with its entity type and entity, and how many entities each type has.

    Raises:
        ProfileError: When a type has no writer, an item sets a tag attribute, or two items
            share a table and key.
    """
    missing = [spec.type for spec in job.profile.entities if spec.type not in job.writers]
    if missing:
        msg = f"no writer for entity type(s) {', '.join(missing)}"
        raise ProfileError(msg)
    planned: list[tuple[str, SeedItem, Entity]] = []
    seen: set[tuple[str, _KeyIdentity]] = set()
    entities: Counter[str] = Counter()
    for entity in generate(job.profile):
        entities[entity.type] += 1
        for item in job.writers[entity.type](entity):
            clash = TAG_ATTRIBUTES.intersection(item.attributes) | TAG_ATTRIBUTES.intersection(item.key)
            if clash:
                msg = f"the {entity.type} writer sets {', '.join(sorted(clash))}, which the seed owns"
                raise ProfileError(msg)
            identity = (item.table, _identity(item.key))
            if identity in seen:
                msg = f"two items share table {item.table!r} and key {dict(item.key)!r}"
                raise ProfileError(msg)
            seen.add(identity)
            planned.append((entity.type, item, entity))
    return planned, {spec.type: entities[spec.type] for spec in job.profile.entities}


def _existing(job: SeedJob, items: Sequence[SeedItem]) -> tuple[set[tuple[str, _KeyIdentity]], int]:
    """Which planned keys already exist, read in concurrent `BatchGetItem` chunks.

    Args:
        job: The job.
        items: The planned items.

    Returns:
        The table and key identity of every item found, and how many batch reads were sent.
    """
    by_table: dict[str, list[Mapping[str, KeyValue]]] = {}
    for item in items:
        by_table.setdefault(item.table, []).append(item.key)
    calls: list[Callable[[], list[Item]]] = []
    chunk_info: list[tuple[str, tuple[str, ...]]] = []
    for table, keys in by_table.items():
        repository = _repository(job, table)
        names = tuple(keys[0])
        for start in range(0, len(keys), BATCH_GET_LIMIT):
            calls.append(partial(repository.batch_get, keys[start : start + BATCH_GET_LIMIT], consistent=True))
            chunk_info.append((table, names))
    found: set[tuple[str, _KeyIdentity]] = set()
    for (table, names), rows in zip(chunk_info, gather_reads(calls), strict=True):
        for row in rows:
            found.add((table, _identity({name: row[name] for name in names if name in row})))
    return found, len(calls)


def _tagged(job: SeedJob, item: SeedItem, entity: Entity) -> Item:
    """The full item to write: its key, attributes and the seed's tags.

    Args:
        job: The job.
        item: The planned item.
        entity: The entity it came from.

    Returns:
        The item.
    """
    return {
        **item.attributes,
        **item.key,
        SEED_PROFILE_ATTRIBUTE: job.profile.name,
        SEED_VERSION_ATTRIBUTE: job.profile.version,
        SEED_ID_ATTRIBUTE: entity.id,
    }


def _write(job: SeedJob, pending: Sequence[tuple[SeedItem, Item]]) -> list[bool]:
    """Write the missing items in bulk, or one conditional put each with `job.conditional`.

    Args:
        job: The job.
        pending: Each missing item with its full tagged body.

    Returns:
        Whether each item was written, in order; a conditional put that lost a race was not.
    """
    if not job.conditional:
        by_table: dict[str, list[Item]] = {}
        for item, body in pending:
            by_table.setdefault(item.table, []).append(body)
        for table, bodies in by_table.items():
            _repository(job, table).put_many(bodies)
        return [True] * len(pending)

    from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

    repositories = {item.table: _repository(job, item.table) for item, _ in pending}

    def put(item: SeedItem, body: Item) -> bool:
        """Create one item unless it exists.

        Args:
            item: The planned item.
            body: Its full body.

        Returns:
            Whether it was written.
        """
        try:
            repositories[item.table].put(body, condition=Attr(next(iter(item.key))).not_exists())
        except ConditionFailed:
            return False
        return True

    return gather_reads([partial(put, item, body) for item, body in pending])


def _elapsed_ms(started: float) -> float:
    """Milliseconds since `started`.

    Args:
        started: A `time.perf_counter()` reading.

    Returns:
        The elapsed time, rounded to a tenth of a millisecond.
    """
    return round((time.perf_counter() - started) * 1000, 1)


def _emit(report: SeedReport) -> SeedReport:
    """Log the report as one structured record and return it.

    Args:
        report: The report.

    Returns:
        The same report.
    """
    _log.info(
        report.summary(),
        extra={
            "seed_profile": report.profile,
            "seed_version": report.version,
            "seed_outcome": report.outcome,
            "seed_dry_run": report.dry_run,
            "seed_planned": report.planned,
            "seed_written": report.written,
            "seed_skipped": report.skipped,
            "seed_reads": report.reads,
            "seed_elapsed_ms": report.elapsed_ms,
        },
    )
    return report


def run(
    job: SeedJob,
    *,
    dry_run: bool = False,
    force: bool = False,
    environ: Mapping[str, str] | None = None,
    account_id: AccountResolver | None = None,
) -> SeedReport:
    """Seed the job's profile, writing only what is missing.

    One consistent `GetItem` reads the manifest; when its version and content hash match
    the profile the run returns at once, so a run with nothing to do costs one read and no
    writes. Otherwise it generates every item, batch-reads which keys exist, writes only
    the missing ones, and writes the manifest last, so an interrupted run resumes.

    Args:
        job: The job.
        dry_run: Read and plan, but write nothing, the manifest included.
        force: Skip the manifest shortcut and check every key, for a table something
            deleted seeded items from.
        environ: The environment to read `ENVIRONMENT` from; `None` for `os.environ`.
        account_id: Resolves the current account for the guard; see `check_guard`.

    Returns:
        The report, also logged on `webbpulse.seed`.

    Raises:
        SeedRefused: When the guard refuses.
        ProfileError: When a writer is missing or an item sets a tag attribute.
        UnprocessedItems: When DynamoDB kept shedding a batch past its retries.
    """
    started = time.perf_counter()
    _guard(job, environ, account_id)
    profile = job.profile
    manifest_repository = _repository(job, job.manifest_table)
    manifest = manifest_repository.get(job.manifest_key, consistent=True)
    reads = 1
    if (
        not force
        and manifest is not None
        and manifest.get(SEED_VERSION_ATTRIBUTE) == profile.version
        and manifest.get(MANIFEST_CONTENT_HASH) == profile.content_hash
    ):
        return _emit(
            SeedReport(
                profile=profile.name,
                version=profile.version,
                content_hash=profile.content_hash,
                outcome="up_to_date",
                dry_run=dry_run,
                planned=0,
                written=0,
                skipped=0,
                reads=reads,
                elapsed_ms=_elapsed_ms(started),
            )
        )

    planned, entity_counts = _planned_items(job)
    found, batch_reads = _existing(job, [item for _, item, _ in planned])
    reads += batch_reads
    pending: list[tuple[str, SeedItem, Entity]] = [
        row for row in planned if (row[1].table, _identity(row[1].key)) not in found
    ]
    written_by_type: Counter[str] = Counter()
    if not dry_run and pending:
        flags = _write(job, [(item, _tagged(job, item, entity)) for _, item, entity in pending])
        written_by_type.update(entity_type for (entity_type, _, _), flag in zip(pending, flags, strict=True) if flag)
    written = sum(written_by_type.values())
    if not dry_run:
        manifest_repository.put(
            {
                **job.manifest_key,
                SEED_PROFILE_ATTRIBUTE: profile.name,
                SEED_VERSION_ATTRIBUTE: profile.version,
                MANIFEST_CONTENT_HASH: profile.content_hash,
                "item_count": len(planned),
                "updated_at": now_iso(),
            }
        )

    planned_by_type = Counter(entity_type for entity_type, _, _ in planned)
    landed_by_type = Counter(entity_type for entity_type, _, _ in pending) if dry_run else written_by_type
    entities = tuple(
        EntityCounts(
            type=spec.type,
            entities=entity_counts[spec.type],
            planned=planned_by_type[spec.type],
            written=written_by_type[spec.type],
            skipped=planned_by_type[spec.type] - landed_by_type[spec.type],
        )
        for spec in profile.entities
    )
    return _emit(
        SeedReport(
            profile=profile.name,
            version=profile.version,
            content_hash=profile.content_hash,
            outcome="planned" if dry_run else "seeded",
            dry_run=dry_run,
            planned=len(planned),
            written=written,
            skipped=sum(counts.skipped for counts in entities),
            reads=reads,
            elapsed_ms=_elapsed_ms(started),
            entities=entities,
        )
    )


def purge(
    job: SeedJob,
    *,
    dry_run: bool = False,
    environ: Mapping[str, str] | None = None,
    account_id: AccountResolver | None = None,
) -> PurgeReport:
    """Delete every item tagged with the job's profile name, then its manifest.

    It scans each table the profile's writers target, filtered on `seed_profile`, so items
    a larger earlier version wrote are found too. Behind the same guard as `run`.

    Args:
        job: The job.
        dry_run: Count what would go, delete nothing.
        environ: The environment to read `ENVIRONMENT` from; `None` for `os.environ`.
        account_id: Resolves the current account for the guard; see `check_guard`.

    Returns:
        The report.

    Raises:
        SeedRefused: When the guard refuses.
    """
    from boto3.dynamodb.conditions import Attr  # noqa: PLC0415

    started = time.perf_counter()
    _guard(job, environ, account_id)
    key_names: dict[str, tuple[str, ...]] = {job.manifest_table: tuple(job.manifest_key)}
    for _, item, _ in _planned_items(job)[0]:
        key_names.setdefault(item.table, tuple(item.key))
    deleted = 0
    physical: list[str] = []
    for table, names in key_names.items():
        repository = _repository(job, table)
        physical.append(repository.table_name)
        keys = [
            {name: row[name] for name in names}
            for row in repository.iter_scan(
                filter_expression=Attr(SEED_PROFILE_ATTRIBUTE).eq(job.profile.name), page_size=None
            )
            if all(name in row for name in names)
        ]
        if not dry_run:
            repository.delete_many(keys)
        deleted += len(keys)
    report = PurgeReport(
        profile=job.profile.name,
        tables=tuple(physical),
        deleted=deleted,
        dry_run=dry_run,
        elapsed_ms=_elapsed_ms(started),
    )
    _log.info(
        "seed purge %s: %d item(s)%s",
        report.profile,
        report.deleted,
        " (dry run)" if dry_run else "",
        extra={"seed_profile": report.profile, "seed_deleted": report.deleted, "seed_dry_run": dry_run},
    )
    return report


def load_job(reference: str) -> SeedJob:
    """Import the `SeedJob` a `module:obj` reference names, with the current directory first on `sys.path`.

    `obj` may be dotted, and may name a `SeedJob` or a zero-argument callable returning one.

    Args:
        reference: The reference, such as `app.seed:POWER_USER`.

    Returns:
        The job.

    Raises:
        ProfileError: When the reference is malformed, cannot be imported, or is not a job.
    """
    module_name, colon, attribute_path = reference.partition(":")
    if not colon or not module_name or not attribute_path:
        msg = f"--profile takes module:obj, got {reference!r}"
        raise ProfileError(msg)
    cwd = os.getcwd()
    if not sys.path or sys.path[0] != cwd:
        sys.path.insert(0, cwd)
    try:
        target: object = importlib.import_module(module_name)
    except ImportError as exc:
        msg = f"cannot import {module_name!r} for --profile {reference!r}: {exc}"
        raise ProfileError(msg) from exc
    for part in attribute_path.split("."):
        try:
            target = getattr(target, part)
        except AttributeError:
            msg = f"--profile {reference!r}: {part!r} is not defined"
            raise ProfileError(msg) from None
    if not isinstance(target, SeedJob) and callable(target):
        target = target()
    if not isinstance(target, SeedJob):
        msg = f"--profile {reference!r} is a {type(target).__name__}, not a webbpulse.seed.SeedJob"
        raise ProfileError(msg)
    return target
