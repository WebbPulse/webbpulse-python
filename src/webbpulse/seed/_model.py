"""The declarative half of `webbpulse.seed`: profiles, generated entities, items and reports.

Nothing here reaches AWS. A `Profile` declares what a seeded environment holds, a
`SeedJob` binds it to the product's writers and tables, and `SeedReport` and
`PurgeReport` describe what a run did.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Annotated, Final, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator

if TYPE_CHECKING:
    import random

SEED_PROFILE_ATTRIBUTE: Final = "seed_profile"
"""The attribute every seeded item carries, holding its profile's name."""

SEED_VERSION_ATTRIBUTE: Final = "seed_version"
"""The attribute every seeded item carries, holding the profile version that first wrote it."""

SEED_ID_ATTRIBUTE: Final = "seed_id"
"""The attribute every seeded item carries, holding the generated entity's id."""

TAG_ATTRIBUTES: Final[frozenset[str]] = frozenset({SEED_PROFILE_ATTRIBUTE, SEED_VERSION_ATTRIBUTE, SEED_ID_ATTRIBUTE})
"""The attributes the seed owns on every item; a writer may not set them."""

DEFAULT_EPOCH: Final = datetime(2026, 1, 1, tzinfo=UTC)
"""The timestamp half of every generated id unless a profile names its own."""

type KeyValue = str | int | Decimal | bytes
"""A DynamoDB primary key attribute value."""

type Outcome = Literal["up_to_date", "seeded", "planned"]
"""What a run did: nothing because the manifest matched, wrote the gaps, or only planned them."""

_NAME_PATTERN: Final = r"^[a-z][a-z0-9-]{0,62}$"
_ENTITY_PATTERN: Final = r"^[a-z][a-z0-9_]{0,62}$"


class SeedError(Exception):
    """A seed run or purge could not complete."""


class ProfileError(SeedError, ValueError):
    """A profile, job or writer output is malformed, such as a missing writer or a tag clash."""


class SeedRefused(SeedError):
    """The production guard refused to seed or purge this environment or account."""


class _Frozen(BaseModel):
    """A frozen Pydantic model that rejects unknown fields."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Fixed(_Frozen):
    """Always the same value.

    Attributes:
        kind: The discriminator.
        value: The value drawn every time.
    """

    kind: Literal["fixed"] = "fixed"
    value: Annotated[int, Field(ge=0)]

    def draw(self, rng: random.Random) -> int:
        """The fixed value.

        Args:
            rng: Unused; present so every distribution draws the same way.

        Returns:
            `value`.
        """
        return self.value


class Uniform(_Frozen):
    """An integer drawn uniformly from `low` to `high`, both inclusive.

    Attributes:
        kind: The discriminator.
        low: The smallest value.
        high: The largest value.
    """

    kind: Literal["uniform"] = "uniform"
    low: Annotated[int, Field(ge=0)]
    high: Annotated[int, Field(ge=0)]

    @model_validator(mode="after")
    def _ordered(self) -> Uniform:
        """Reject a range whose `low` exceeds its `high`.

        Returns:
            The model.

        Raises:
            ValueError: When `low` is above `high`.
        """
        if self.low > self.high:
            msg = f"uniform low {self.low} is above high {self.high}"
            raise ValueError(msg)
        return self

    def draw(self, rng: random.Random) -> int:
        """Draw one value.

        Args:
            rng: The entity's random source.

        Returns:
            An integer in `[low, high]`.
        """
        return rng.randint(self.low, self.high)


class LongTail(_Frozen):
    """A log-normal long tail around `median`, clipped to `[minimum, maximum]`.

    For lengths and counts where most rows are small and a few are very large, such as
    description length or comments per issue.

    Attributes:
        kind: The discriminator.
        median: The median value before clipping.
        sigma: The log-space standard deviation; larger means a longer tail.
        minimum: The smallest value returned.
        maximum: The largest value returned.
    """

    kind: Literal["long_tail"] = "long_tail"
    median: Annotated[float, Field(gt=0)]
    sigma: Annotated[float, Field(ge=0)] = 1.0
    minimum: Annotated[int, Field(ge=0)] = 0
    maximum: Annotated[int, Field(ge=0)]

    @model_validator(mode="after")
    def _ordered(self) -> LongTail:
        """Reject bounds whose `minimum` exceeds `maximum`.

        Returns:
            The model.

        Raises:
            ValueError: When `minimum` is above `maximum`.
        """
        if self.minimum > self.maximum:
            msg = f"long_tail minimum {self.minimum} is above maximum {self.maximum}"
            raise ValueError(msg)
        return self

    def draw(self, rng: random.Random) -> int:
        """Draw one value.

        Args:
            rng: The entity's random source.

        Returns:
            A rounded log-normal draw clipped to the bounds.
        """
        value = round(self.median * math.exp(self.sigma * rng.gauss(0.0, 1.0)))
        return max(self.minimum, min(self.maximum, value))


class Weighted(_Frozen):
    """One of a fixed set of values, each with a relative weight.

    Attributes:
        kind: The discriminator.
        weights: Each value and its relative weight; at least one weight is positive.
    """

    kind: Literal["weighted"] = "weighted"
    weights: Annotated[dict[Annotated[int, Field(ge=0)], Annotated[float, Field(ge=0)]], Field(min_length=1)]

    @model_validator(mode="after")
    def _some_weight(self) -> Weighted:
        """Reject a table whose weights are all zero.

        Returns:
            The model.

        Raises:
            ValueError: When no weight is positive.
        """
        if not any(weight > 0 for weight in self.weights.values()):
            msg = "weighted needs at least one positive weight"
            raise ValueError(msg)
        return self

    def draw(self, rng: random.Random) -> int:
        """Draw one value.

        Args:
            rng: The entity's random source.

        Returns:
            One of the keys of `weights`.
        """
        values = sorted(self.weights)
        return rng.choices(values, weights=[self.weights[value] for value in values], k=1)[0]


type Distribution = Annotated[Fixed | Uniform | LongTail | Weighted, Field(discriminator="kind")]
"""How an integer, such as a field's size or a parent's child count, is drawn."""


class EntitySpec(_Frozen):
    """One entity type in a profile.

    A root type has a `count`. A child type names its `parent` type and draws how many
    children each parent gets from `per_parent`.

    Attributes:
        type: The entity type, such as `issue`; lowercase, digits and underscores.
        count: How many root entities; set only on a root type.
        parent: The parent entity type, declared earlier in the profile; set only on a child.
        per_parent: How many children each parent gets; set only on a child.
        sizes: Per-field size distributions, such as `{"description": LongTail(...)}`. Each
            entity carries one drawn value per field in `Entity.sizes`.
    """

    type: Annotated[str, Field(pattern=_ENTITY_PATTERN)]
    count: Annotated[int, Field(ge=0)] | None = None
    parent: str | None = None
    per_parent: Distribution | None = None
    sizes: dict[str, Distribution] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _root_or_child(self) -> EntitySpec:
        """Require exactly one of a root `count` or a child `parent` with `per_parent`.

        Returns:
            The model.

        Raises:
            ValueError: When the fields mix the two shapes.
        """
        root = self.count is not None and self.parent is None and self.per_parent is None
        child = self.count is None and self.parent is not None and self.per_parent is not None
        if not (root or child):
            msg = f"entity {self.type!r} needs either count, or parent together with per_parent"
            raise ValueError(msg)
        return self


class Profile(_Frozen):
    """A named, versioned declaration of what a seeded environment holds.

    Generation is deterministic: the same profile always yields the same entities, ids and
    sizes, because every draw comes from a random source keyed by the profile's `seed`, the
    entity's type and its path. Raising `count` or a `per_parent` bound appends entities and
    leaves the existing ones untouched, so a version bump writes only the delta.

    Attributes:
        name: The profile name, such as `power-user`; it tags every item and keys the manifest.
        version: Bump it whenever the profile or its writers change what should exist.
        seed: The random seed every draw derives from.
        epoch: The timestamp half of every generated id.
        entities: The entity types, each parent declared before its children.
    """

    name: Annotated[str, Field(pattern=_NAME_PATTERN)]
    version: Annotated[int, Field(ge=1)]
    seed: int = 0
    epoch: datetime = DEFAULT_EPOCH
    entities: Annotated[tuple[EntitySpec, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _well_ordered(self) -> Profile:
        """Require unique entity types, parents declared before children, and an aware epoch.

        Returns:
            The model.

        Raises:
            ValueError: When a type repeats, a parent is unknown or declared later, or the
                epoch is naive.
        """
        if self.epoch.tzinfo is None:
            msg = "epoch must be an aware datetime"
            raise ValueError(msg)
        seen: set[str] = set()
        for spec in self.entities:
            if spec.type in seen:
                msg = f"entity type {spec.type!r} is declared twice"
                raise ValueError(msg)
            if spec.parent is not None and spec.parent not in seen:
                msg = f"entity {spec.type!r} names parent {spec.parent!r}, which is not declared before it"
                raise ValueError(msg)
            seen.add(spec.type)
        return self

    @property
    def content_hash(self) -> str:
        """A SHA-256 hex digest of the profile's canonical JSON, stored in the manifest."""
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


@dataclass(frozen=True)
class Entity:
    """One generated entity, handed to its type's writer.

    Attributes:
        type: The entity type.
        id: The deterministic id: a 26-character ULID whose time half is the profile's
            `epoch` and whose random half is hashed from the profile name, type and path.
        index: The ordinal among its siblings: among all roots for a root type, or among
            its parent's children of this type.
        path: The ordinals from the root down to this entity, such as `(3, 0, 7)`.
        parent: The parent entity, or `None` for a root.
        sizes: One drawn value per field in the spec's `sizes`.
        seed: A deterministic integer for the writer's own draws, via `random.Random(seed)`.
    """

    type: str
    id: str
    index: int
    path: tuple[int, ...]
    parent: Entity | None
    sizes: Mapping[str, int]
    seed: int

    def ancestor(self, entity_type: str) -> Entity:
        """The nearest ancestor of a type, for writers whose keys embed a grandparent's id.

        Args:
            entity_type: The ancestor's entity type.

        Returns:
            The ancestor.

        Raises:
            LookupError: When no ancestor has that type.
        """
        current = self.parent
        while current is not None:
            if current.type == entity_type:
                return current
            current = current.parent
        msg = f"{self.type} {self.id} has no {entity_type} ancestor"
        raise LookupError(msg)


@dataclass(frozen=True)
class SeedItem:
    """One table item a writer maps an entity to.

    The seed adds `seed_profile`, `seed_version` and `seed_id` to the written item; the
    writer must not set them.

    Attributes:
        table: The table's logical name, resolved with the job's prefix as `Repository` does.
        key: The item's full primary key.
        attributes: Every other attribute. Floats are encoded to `Decimal` on write.
    """

    table: str
    key: Mapping[str, KeyValue]
    attributes: Mapping[str, object] = field(default_factory=dict)


class EntityWriter(Protocol):
    """Maps one generated entity to the table items that represent it.

    A plain function with this signature satisfies it. It must be pure: the same entity
    always maps to the same keys, or a rerun would see gaps that are not there.
    """

    def __call__(self, entity: Entity, /) -> Iterable[SeedItem]:
        """The items for one entity.

        Args:
            entity: The generated entity.

        Returns:
            Its items, possibly in several tables.
        """
        ...


type AccountResolver = Callable[[], str | None]
"""Answers the AWS account id the run would write to, or `None` when it cannot tell."""


@dataclass(frozen=True)
class SeedJob:
    """A profile bound to the product's writers and tables; what `--profile module:obj` names.

    Attributes:
        profile: The profile.
        writers: One writer per entity type in the profile.
        manifest_table: The logical table holding the manifest item.
        manifest_key: The manifest item's full primary key, conventionally embedding
            `SEED#<profile name>`.
        conditional: Write missing items one at a time with `attribute_not_exists` instead
            of in `BatchWriteItem` chunks, for a table another writer may fill concurrently.
        production_account_ids: Account ids the run must never write to. When non-empty the
            guard also resolves the current account and refuses when it is listed or unknown.
        prefix: The table prefix, or `None` for `DYNAMODB_TABLE_PREFIX`.
        region_name: The AWS region, or `None` for the default chain.
        endpoint_url: An endpoint override such as DynamoDB Local, or `None`.
    """

    profile: Profile
    writers: Mapping[str, EntityWriter]
    manifest_table: str
    manifest_key: Mapping[str, KeyValue]
    conditional: bool = False
    production_account_ids: frozenset[str] = frozenset()
    prefix: str | None = None
    region_name: str | None = None
    endpoint_url: str | None = None


class EntityCounts(_Frozen):
    """What a run planned, wrote and skipped for one entity type.

    Attributes:
        type: The entity type.
        entities: How many entities the profile generates.
        planned: How many items their writers produced.
        written: How many items this run wrote.
        skipped: How many items already existed, or lost a conditional race.
    """

    type: str
    entities: int
    planned: int
    written: int
    skipped: int


class SeedReport(_Frozen):
    """What one `run` did; returned, logged and rendered by the CLI.

    Attributes:
        profile: The profile name.
        version: The profile version.
        content_hash: The profile's content hash.
        outcome: `up_to_date` when the manifest matched, `seeded` after writing, `planned` on
            a dry run.
        dry_run: Whether writes were suppressed.
        planned: Items the profile maps to; 0 when the manifest matched and nothing was generated.
        written: Items written, manifest excluded.
        skipped: Items that already existed or lost a conditional race.
        reads: DynamoDB read requests made, the manifest `GetItem` included.
        elapsed_ms: Wall time in milliseconds.
        entities: Per-type counts, in profile order; empty when the manifest matched.
    """

    profile: str
    version: int
    content_hash: str
    outcome: Outcome
    dry_run: bool
    planned: int
    written: int
    skipped: int
    reads: int
    elapsed_ms: float
    entities: tuple[EntityCounts, ...] = ()

    def summary(self) -> str:
        """One line for stderr and logs.

        Returns:
            The summary line.
        """
        suffix = " (dry run)" if self.dry_run else ""
        return (
            f"seed {self.profile} v{self.version}: {self.outcome}{suffix}; planned {self.planned}, "
            f"written {self.written}, skipped {self.skipped}, reads {self.reads}, {self.elapsed_ms:.0f} ms"
        )

    def to_markdown(self) -> str:
        """The Markdown report `--report` writes.

        Returns:
            A heading, the profile and version, and a table of planned, written and skipped counts.
        """
        suffix = " (dry run)" if self.dry_run else ""
        lines = [
            f"## Seed profile `{self.profile}` v{self.version}",
            "",
            f"Outcome: **{self.outcome}**{suffix}. Content hash `{self.content_hash[:12]}`, "
            f"{self.reads} read request(s), {self.elapsed_ms:.0f} ms.",
            "",
        ]
        if self.outcome == "up_to_date":
            lines.append("The manifest matched this version, so nothing was planned or written.")
            return "\n".join(lines) + "\n"
        lines += ["| Entity | Entities | Planned | Written | Skipped |", "|---|---:|---:|---:|---:|"]
        lines += [
            f"| {row.type} | {row.entities} | {row.planned} | {row.written} | {row.skipped} |" for row in self.entities
        ]
        lines.append(f"| **Total** | | {self.planned} | {self.written} | {self.skipped} |")
        return "\n".join(lines) + "\n"


class PurgeReport(_Frozen):
    """What one `purge` did.

    Attributes:
        profile: The profile name purged.
        tables: The physical tables scanned.
        deleted: Items deleted, the manifest included.
        dry_run: Whether deletes were suppressed; `deleted` then counts what would go.
        elapsed_ms: Wall time in milliseconds.
    """

    profile: str
    tables: tuple[str, ...]
    deleted: int
    dry_run: bool
    elapsed_ms: float
