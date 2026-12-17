"""The operational half of `webbpulse.seed`: generation, the guard, `run` and `purge`."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from webbpulse.config import Environment

if TYPE_CHECKING:
    from collections.abc import Mapping

    from webbpulse.seed._model import AccountResolver, Entity, Profile, PurgeReport, SeedJob, SeedReport

ENVIRONMENT_ENV: Final = "ENVIRONMENT"
"""The variable the guard reads, the same one `webbpulse.config` reads."""

SEEDABLE_ENVIRONMENTS: Final[frozenset[Environment]] = frozenset({"local", "test", "staging"})
"""The only `ENVIRONMENT` values a run or purge proceeds in; unset reads as production."""


def entity_id(profile: Profile, entity_type: str, path: tuple[int, ...]) -> str:
    """The deterministic id of the entity at `path`.

    Args:
        profile: The profile.
        entity_type: The entity type.
        path: The ordinals from the root down to the entity.

    Returns:
        A 26-character ULID.
    """
    raise NotImplementedError


def generate(profile: Profile) -> tuple[Entity, ...]:
    """Every entity the profile declares, parents before children, in profile order.

    Args:
        profile: The profile.

    Returns:
        The entities.
    """
    raise NotImplementedError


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
    raise NotImplementedError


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
    raise NotImplementedError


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
    raise NotImplementedError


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
    raise NotImplementedError
