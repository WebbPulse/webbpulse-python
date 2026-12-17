"""Idempotent, manifest-gated seeding of a declared data profile into DynamoDB, for staging.

A product declares a `Profile` (entity types, counts, size distributions, a version),
supplies one `EntityWriter` per type that maps a generated `Entity` to its table items, and
binds both in a `SeedJob`. `run` reads one manifest item and returns at once when it
matches; otherwise it writes only the items that are missing, tags each with
`seed_profile`, `seed_version` and `seed_id`, and updates the manifest last. `purge` removes
everything a profile tagged. Both refuse unless `ENVIRONMENT` is exactly `local`, `test` or
`staging`. `python -m webbpulse.seed --profile module:obj` is the CLI. Needs the `dynamodb`
extra to run; importing this package loads no AWS SDK.
"""

from __future__ import annotations

from webbpulse.seed._engine import (
    ENVIRONMENT_ENV,
    SEEDABLE_ENVIRONMENTS,
    check_guard,
    entity_id,
    generate,
    load_job,
    purge,
    run,
)
from webbpulse.seed._model import (
    DEFAULT_EPOCH,
    SEED_ID_ATTRIBUTE,
    SEED_PROFILE_ATTRIBUTE,
    SEED_VERSION_ATTRIBUTE,
    TAG_ATTRIBUTES,
    AccountResolver,
    Distribution,
    Entity,
    EntityCounts,
    EntitySpec,
    EntityWriter,
    Fixed,
    KeyValue,
    LongTail,
    Outcome,
    Profile,
    ProfileError,
    PurgeReport,
    SeedError,
    SeedItem,
    SeedJob,
    SeedRefused,
    SeedReport,
    Uniform,
    Weighted,
)

__all__ = [
    "DEFAULT_EPOCH",
    "ENVIRONMENT_ENV",
    "SEEDABLE_ENVIRONMENTS",
    "SEED_ID_ATTRIBUTE",
    "SEED_PROFILE_ATTRIBUTE",
    "SEED_VERSION_ATTRIBUTE",
    "TAG_ATTRIBUTES",
    "AccountResolver",
    "Distribution",
    "Entity",
    "EntityCounts",
    "EntitySpec",
    "EntityWriter",
    "Fixed",
    "KeyValue",
    "LongTail",
    "Outcome",
    "Profile",
    "ProfileError",
    "PurgeReport",
    "SeedError",
    "SeedItem",
    "SeedJob",
    "SeedRefused",
    "SeedReport",
    "Uniform",
    "Weighted",
    "check_guard",
    "entity_id",
    "generate",
    "load_job",
    "purge",
    "run",
]
