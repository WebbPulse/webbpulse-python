"""Queued whole-tenant data export: a job, a queue hand-off, a zip in S3 and a short-lived link.

A tenant owner starts an export, the start answers with a queued `ExportJob`, and a worker
behind an SQS queue builds the bundle: a zip of `manifest.json` plus one NDJSON file per
declared entity, filled from every registered `ExportSource`. Each read of a ready job mints
a fresh presigned link with a short TTL, so a leaked link dies within minutes while the
bundle itself stays fetchable for the retention window.

`S3ExportStore` keeps each job as `job.json` beside its `bundle.zip` under
`exports/<tenant_id>/<export_id>/`, so the bucket's lifecycle rule on the prefix is the one
retention mechanism for both and no table is needed. Any other `ExportStore` works with
`TenantExporter` unchanged.

Products register their sources, decide who may start and read an export, and keep their own
routes. `TenantExporter.register_consumer` mounts the worker on a FastAPI router and
`TenantExporter.handle_batch` serves a plain Lambda. Needs the `tenancy` extra for boto3; no
client is built until a call needs one.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import zipfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal, Protocol, TextIO

from pydantic import AliasChoices, BaseModel, Field

from webbpulse.dynamodb import new_ulid
from webbpulse.events import EventEnvelope, QueueClient, enqueue, handle_records
from webbpulse.storage import PresignedDownload, S3Presigner, presigned_get

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import APIRouter
    from mypy_boto3_s3.client import S3Client

__all__ = [
    "BUNDLE_FILE",
    "DEFAULT_DOWNLOAD_EXPIRES_IN",
    "DEFAULT_LIST_LIMIT",
    "DEFAULT_RETENTION",
    "DEFAULT_STALE_AFTER",
    "EXPORT_EVENT",
    "EXPORT_PREFIX",
    "JOB_FILE",
    "MANIFEST_FILE",
    "MAX_DOWNLOAD_EXPIRES_IN",
    "ExportDownload",
    "ExportInProgress",
    "ExportJob",
    "ExportRead",
    "ExportRow",
    "ExportSource",
    "ExportStatus",
    "ExportStore",
    "ExportUnavailable",
    "S3ExportStore",
    "TenantExporter",
]

_log = logging.getLogger(__name__)

type ExportStatus = Literal["queued", "running", "ready", "failed"]
"""Where one export is: waiting on the queue, being built, downloadable, or given up on."""

type ExportRow = tuple[str, Mapping[str, object]]
"""One row a source yields: the declared file it belongs to and its JSON-ready fields."""

EXPORT_EVENT: Final = "tenant.export"
"""The `EventEnvelope.name` of the queue message that asks the worker to build one export."""

EXPORT_PREFIX: Final = "exports/"
"""The key prefix every tenant's exports live under in the bucket."""

JOB_FILE: Final = "job.json"

BUNDLE_FILE: Final = "bundle.zip"

MANIFEST_FILE: Final = "manifest.json"

DEFAULT_DOWNLOAD_EXPIRES_IN: Final = 900
"""Seconds a bundle's download link stays valid; a later read of the job mints a fresh one."""

MAX_DOWNLOAD_EXPIRES_IN: Final = 3600
"""The longest a bundle's download link may stay valid, so a leaked link dies within the hour."""

DEFAULT_RETENTION: Final = timedelta(days=7)
"""How long a finished bundle is kept, which the bucket's lifecycle rule has to match."""

DEFAULT_STALE_AFTER: Final = timedelta(hours=1)
"""How long a queued or running job blocks a new one before it is presumed lost."""

DEFAULT_LIST_LIMIT: Final = 20

ACTIVE_CHECK_LIMIT: Final = 3
"""How many of a tenant's newest jobs `start_export` reads to find one still in flight."""

_FILE_NAME: Final = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_SAFE_SEGMENT: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_MISSING_KEY_CODES: Final = frozenset({"NoSuchKey", "404", "NotFound"})


def _utc_now() -> datetime:
    """The current moment as an aware UTC datetime."""
    return datetime.now(UTC)


class ExportUnavailable(Exception):
    """Exports are not configured in this environment."""


class ExportInProgress(Exception):
    """An export of this tenant is already queued or running."""


class ExportJob(BaseModel):
    """One export: whose tenant, who asked, what state it is in, and what it produced.

    A product that needs more on the job, such as the requester's role or the teams they could
    see, subclasses this and hands the subclass to its store. `tenant_id` also reads from a
    stored `workspace_id`, so jobs Standupless wrote before the hoist stay readable.
    """

    export_id: str = Field(default_factory=new_ulid)
    tenant_id: str = Field(validation_alias=AliasChoices("tenant_id", "workspace_id"))
    requested_by: str
    status: ExportStatus = "queued"
    created_at: datetime = Field(default_factory=_utc_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    expires_at: datetime | None = None
    size_bytes: int = 0
    counts: dict[str, int] = Field(default_factory=dict)
    error: str | None = None

    def is_active(self, now: datetime, stale_after: timedelta = DEFAULT_STALE_AFTER) -> bool:
        """Whether this job still blocks a new one.

        Args:
            now: The moment to judge at.
            stale_after: How long a queued or running job may go unfinished before it is
                presumed lost and stops blocking.

        Returns:
            True when the job is queued or running and younger than `stale_after`.
        """
        return self.status in ("queued", "running") and now - self.created_at < stale_after


@dataclass(frozen=True, slots=True)
class ExportDownload:
    """A presigned link to one finished bundle and when it stops working."""

    url: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ExportRead[JobT: ExportJob]:
    """One job as a read answers it, with a freshly minted link once it is ready."""

    job: JobT
    download: ExportDownload | None


class ExportSource[JobT: ExportJob](Protocol):
    """Something that contributes rows to a tenant's bundle.

    A source yields `(file, row)` pairs, so one walk may interleave several files, such as an
    issue followed by its comments. Every file named must be one the exporter declares.
    """

    def rows(self, job: JobT) -> Iterable[ExportRow]:
        """Yield every row this source holds for the job's tenant.

        Args:
            job: The export being built, carrying the tenant and the requester.

        Returns:
            The rows, each paired with the declared file it is written to.
        """
        ...


class ExportStore[JobT: ExportJob](Protocol):
    """Where jobs and their bundles are kept."""

    def save(self, job: JobT) -> JobT:
        """Write one job, replacing what was there, and return it."""
        ...

    def load(self, tenant_id: str, export_id: str) -> JobT | None:
        """One job of one tenant, or `None` when it does not exist or is another tenant's."""
        ...

    def list_recent(self, tenant_id: str, *, limit: int) -> list[JobT]:
        """A tenant's newest jobs, newest first, at most `limit` of them."""
        ...

    def upload_bundle(self, job: JobT, path: Path) -> None:
        """Store the finished zip at `path` as the job's bundle."""
        ...

    def presign_bundle(self, job: JobT, *, expires_in: int, filename: str) -> PresignedDownload:
        """Mint a short-lived link that downloads the job's bundle as `filename`."""
        ...


def _check_download_expires_in(expires_in: int) -> None:
    """Refuse a download link lifetime outside 1 to `MAX_DOWNLOAD_EXPIRES_IN` seconds.

    Args:
        expires_in: Seconds the link would stay valid.

    Raises:
        ValueError: When `expires_in` is outside 1 to `MAX_DOWNLOAD_EXPIRES_IN`.
    """
    if not 1 <= expires_in <= MAX_DOWNLOAD_EXPIRES_IN:
        msg = f"download_expires_in must be between 1 and {MAX_DOWNLOAD_EXPIRES_IN} seconds, got {expires_in}."
        raise ValueError(msg)


def _safe_segment(value: str) -> bool:
    """Whether `value` can stand as one key segment without escaping its prefix."""
    return bool(_SAFE_SEGMENT.fullmatch(value))


@dataclass
class S3ExportStore[JobT: ExportJob]:
    """Jobs and bundles side by side in one bucket, under `<prefix><tenant_id>/<export_id>/`.

    Export ids are ULIDs, so listing a tenant's prefix lists its jobs in creation order and the
    newest are the last listed.

    Attributes:
        bucket: The bucket exports are written to.
        job_type: The `ExportJob` class, or a product's subclass, that stored jobs parse into.
        prefix: The key prefix every tenant's exports share.
        client: An S3 client; built on first use in `region_name` when omitted.
        presigner: What mints download links; `webbpulse.storage`'s cached signing client
            in `region_name` when omitted.
        region_name: The region of the default client and the default presigner.

    Raises:
        ExportUnavailable: When `bucket` is empty, which is how an environment without exports
            is configured.
    """

    bucket: str
    job_type: type[JobT]
    prefix: str = EXPORT_PREFIX
    client: S3Client | None = None
    presigner: S3Presigner | None = None
    region_name: str | None = None

    def __post_init__(self) -> None:
        """Refuse an unset bucket and a prefix that does not end in a slash."""
        self.bucket = self.bucket.strip()
        if not self.bucket:
            msg = "Tenant exports are not configured for this environment"
            raise ExportUnavailable(msg)
        if not self.prefix.endswith("/"):
            msg = f"The export prefix must end in '/', got {self.prefix!r}."
            raise ValueError(msg)

    @cached_property
    def _s3(self) -> S3Client:
        """The S3 client, built once on first use."""
        if self.client is not None:
            return self.client
        import boto3  # noqa: PLC0415

        client: S3Client = boto3.client("s3", region_name=self.region_name)
        return client

    def tenant_prefix(self, tenant_id: str) -> str:
        """The key prefix every export of one tenant shares."""
        return f"{self.prefix}{tenant_id}/"

    def job_key(self, tenant_id: str, export_id: str) -> str:
        """The key of one export's job object."""
        return f"{self.tenant_prefix(tenant_id)}{export_id}/{JOB_FILE}"

    def bundle_key(self, tenant_id: str, export_id: str) -> str:
        """The key of one export's bundle."""
        return f"{self.tenant_prefix(tenant_id)}{export_id}/{BUNDLE_FILE}"

    def _checked_keys(self, job: JobT) -> None:
        """Refuse a job whose ids would escape its tenant's prefix."""
        if not (_safe_segment(job.tenant_id) and _safe_segment(job.export_id)):
            msg = "An export's tenant_id and export_id must each be one safe key segment."
            raise ValueError(msg)

    def save(self, job: JobT) -> JobT:
        """Write one job object, replacing what was there.

        Args:
            job: The job to write.

        Returns:
            The job as written.

        Raises:
            ValueError: When the tenant or export id is not one safe key segment.
        """
        self._checked_keys(job)
        self._s3.put_object(
            Bucket=self.bucket,
            Key=self.job_key(job.tenant_id, job.export_id),
            Body=job.model_dump_json().encode(),
            ContentType="application/json",
        )
        return job

    def load(self, tenant_id: str, export_id: str) -> JobT | None:
        """One job, held to its tenant.

        Args:
            tenant_id: The tenant asking.
            export_id: The export it names.

        Returns:
            The job, or `None` when either id is not a safe key segment, no such job exists, or
            the stored job belongs to another tenant.
        """
        from botocore.exceptions import ClientError  # noqa: PLC0415

        if not (_safe_segment(tenant_id) and _safe_segment(export_id)):
            return None
        try:
            body = self._s3.get_object(Bucket=self.bucket, Key=self.job_key(tenant_id, export_id))["Body"].read()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in _MISSING_KEY_CODES:
                return None
            raise
        job = self.job_type.model_validate_json(body)
        return job if job.tenant_id == tenant_id and job.export_id == export_id else None

    def list_recent(self, tenant_id: str, *, limit: int = DEFAULT_LIST_LIMIT) -> list[JobT]:
        """A tenant's newest jobs, newest first.

        Args:
            tenant_id: The tenant whose jobs to list.
            limit: The most jobs to answer.

        Returns:
            Up to `limit` jobs, newest first; none for an id that is not a safe key segment.
        """
        if not _safe_segment(tenant_id) or limit <= 0:
            return []
        prefix = self.tenant_prefix(tenant_id)
        export_ids: list[str] = []
        for page in self._s3.get_paginator("list_objects_v2").paginate(
            Bucket=self.bucket, Prefix=prefix, Delimiter="/"
        ):
            export_ids.extend(entry["Prefix"][len(prefix) :].rstrip("/") for entry in page.get("CommonPrefixes", []))
        jobs: list[JobT] = []
        for export_id in sorted(export_ids, reverse=True):
            if len(jobs) >= limit:
                break
            job = self.load(tenant_id, export_id)
            if job is not None:
                jobs.append(job)
        return jobs

    def upload_bundle(self, job: JobT, path: Path) -> None:
        """Upload the finished zip at `path` as the job's bundle.

        Raises:
            ValueError: When the tenant or export id is not one safe key segment.
        """
        self._checked_keys(job)
        self._s3.upload_file(
            str(path),
            self.bucket,
            self.bundle_key(job.tenant_id, job.export_id),
            ExtraArgs={"ContentType": "application/zip"},
        )

    def presign_bundle(self, job: JobT, *, expires_in: int, filename: str) -> PresignedDownload:
        """Mint a presigned GET for the job's bundle that saves as `filename`.

        Raises:
            ValueError: When the tenant or export id is not one safe key segment, or when
                `expires_in` is outside 1 to `MAX_DOWNLOAD_EXPIRES_IN`.
        """
        self._checked_keys(job)
        _check_download_expires_in(expires_in)
        return presigned_get(
            self.bucket,
            self.bundle_key(job.tenant_id, job.export_id),
            expires_in,
            response_content_type="application/zip",
            response_content_disposition=f'attachment; filename="{filename}"',
            client=self.presigner,
            region_name=self.region_name,
        )


@dataclass
class _BundleWriter:
    """One NDJSON file per declared entity under a scratch directory, counting rows."""

    root: Path
    files: Sequence[str]
    handles: dict[str, TextIO] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)

    def open(self) -> None:
        """Open every declared file, so an empty entity still ships as an empty file."""
        for name in self.files:
            self.handles[name] = (self.root / f"{name}.ndjson").open("w", encoding="utf-8")
            self.counts[name] = 0

    def write(self, name: str, row: Mapping[str, object]) -> None:
        """Append one row to one declared file.

        Raises:
            KeyError: When `name` is not a declared file.
        """
        if name not in self.handles:
            msg = f"An export source wrote to {name!r}, which the exporter does not declare."
            raise KeyError(msg)
        handle = self.handles[name]
        handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True, default=str))
        handle.write("\n")
        self.counts[name] += 1

    def close(self) -> None:
        """Flush and close every file."""
        for handle in self.handles.values():
            handle.close()


def _payload_ids(record: Mapping[str, object]) -> tuple[str, str] | None:
    """The tenant and export ids one SQS record names, or `None` when it names none."""
    raw = record.get("body")
    if not isinstance(raw, str):
        return None
    try:
        envelope = json.loads(raw)
    except ValueError:
        return None
    payload = envelope.get("payload") if isinstance(envelope, Mapping) else None
    if not isinstance(payload, Mapping):
        return None
    tenant_id = payload.get("tenant_id") or payload.get("workspace_id")
    export_id = payload.get("export_id")
    if not isinstance(tenant_id, str) or not isinstance(export_id, str) or not tenant_id or not export_id:
        return None
    return tenant_id, export_id


@dataclass(frozen=True)
class TenantExporter[JobT: ExportJob]:
    """Starts, builds and serves one product's tenant exports.

    Attributes:
        store: Where jobs and bundles are kept.
        sources: Every source a bundle is filled from, walked in order.
        files: Every NDJSON file a bundle carries, in the order the manifest lists them.
        queue_url: The SQS queue the worker reads. When `None`, `start_export` builds the
            export inline, which suits local development and nothing deployed.
        queue_client: The SQS client to send through; built on first use when omitted.
        event_name: The queue message's event name.
        download_expires_in: Seconds each minted download link stays valid.
        retention: How long a ready bundle is kept; must match the bucket's lifecycle rule.
        stale_after: How long an unfinished job blocks a new one.
        filename_prefix: The download's filename is `<filename_prefix>-<export_id>.zip`.
        manifest: Extra manifest fields for one job, merged over the base ones.
        on_finished: Called with each job that ends ready or failed, such as to notify the
            requester.
        clock: The current moment, for tests.

    Raises:
        ValueError: When `files` is empty, repeats a name or holds a name that is not lower
            case letters, digits, `_` and `-`, when `filename_prefix` is not a safe filename,
            or when `download_expires_in` is outside 1 to `MAX_DOWNLOAD_EXPIRES_IN`.
    """

    store: ExportStore[JobT]
    sources: Sequence[ExportSource[JobT]]
    files: Sequence[str]
    queue_url: str | None = None
    queue_client: QueueClient | None = None
    event_name: str = EXPORT_EVENT
    download_expires_in: int = DEFAULT_DOWNLOAD_EXPIRES_IN
    retention: timedelta = DEFAULT_RETENTION
    stale_after: timedelta = DEFAULT_STALE_AFTER
    filename_prefix: str = "export"
    manifest: Callable[[JobT], Mapping[str, object]] | None = None
    on_finished: Callable[[JobT], None] | None = None
    clock: Callable[[], datetime] = _utc_now

    def __post_init__(self) -> None:
        """Refuse a configuration that would build a malformed bundle or link."""
        if not self.files:
            msg = "A tenant exporter needs at least one declared file."
            raise ValueError(msg)
        if len(set(self.files)) != len(self.files):
            msg = "A tenant exporter's files must not repeat."
            raise ValueError(msg)
        bad = [name for name in self.files if not _FILE_NAME.fullmatch(name)]
        if bad:
            msg = f"Export file names must be lower case letters, digits, '_' and '-', got {bad!r}."
            raise ValueError(msg)
        if not _safe_segment(self.filename_prefix):
            msg = f"filename_prefix must be a safe filename, got {self.filename_prefix!r}."
            raise ValueError(msg)
        _check_download_expires_in(self.download_expires_in)

    def start_export(self, job: JobT) -> JobT:
        """Queue an export, or build it inline where no queue is configured.

        The job is written before the message is sent, and the message carries only the two
        ids, so the worker reads the requester's state from the job and never from the queue.

        Args:
            job: A new queued job, built by the caller with whatever its subclass carries.

        Returns:
            The queued job, or the finished one when it was built inline.

        Raises:
            ExportInProgress: When another export of the tenant is queued or running.
            ValueError: When `job` is not queued.
        """
        if job.status != "queued":
            msg = f"start_export takes a queued job, got one that is {job.status}."
            raise ValueError(msg)
        now = self.clock()
        recent = self.store.list_recent(job.tenant_id, limit=ACTIVE_CHECK_LIMIT)
        if any(existing.is_active(now, self.stale_after) for existing in recent):
            msg = "An export of this tenant is already running"
            raise ExportInProgress(msg)
        queued = self.store.save(job)
        if self.queue_url is None:
            return self.run_export(queued.tenant_id, queued.export_id) or queued
        enqueue(
            self.queue_url,
            EventEnvelope(
                name=self.event_name,
                payload={"tenant_id": queued.tenant_id, "export_id": queued.export_id},
                scope=queued.tenant_id,
            ),
            client=self.queue_client,
        )
        return queued

    def run_export(self, tenant_id: str, export_id: str) -> JobT | None:
        """Build one queued export, upload it and report the finished job.

        A job already ready or failed is left alone, so a redelivered message builds nothing
        twice. A failure marks the job failed rather than raising, because a retry would
        rebuild a whole tenant for an error that is rarely transient.

        Args:
            tenant_id: The tenant the export belongs to.
            export_id: The export to build.

        Returns:
            The finished job, the untouched one when it had already finished, or `None` when
            no such job exists for the tenant.
        """
        job = self.store.load(tenant_id, export_id)
        if job is None or job.status in ("ready", "failed"):
            return job
        job = self.store.save(job.model_copy(update={"status": "running", "started_at": self.clock()}))
        try:
            with tempfile.TemporaryDirectory(prefix="tenant-export-") as scratch:
                archive, counts = self._build_bundle(job, Path(scratch))
                size = archive.stat().st_size
                self.store.upload_bundle(job, archive)
        except Exception as exc:
            _log.exception(
                "A tenant export failed.",
                extra={"event": "tenant.export.failed", "tenant_id": tenant_id, "export_id": export_id},
            )
            finished = self.store.save(
                job.model_copy(update={"status": "failed", "finished_at": self.clock(), "error": type(exc).__name__})
            )
        else:
            done = self.clock()
            finished = self.store.save(
                job.model_copy(
                    update={
                        "status": "ready",
                        "finished_at": done,
                        "expires_at": done + self.retention,
                        "size_bytes": size,
                        "counts": counts,
                    }
                )
            )
        if self.on_finished is not None:
            self.on_finished(finished)
        return finished

    def _build_bundle(self, job: JobT, scratch: Path) -> tuple[Path, dict[str, int]]:
        """Write one tenant's bundle under `scratch`, answering the zip's path and row counts.

        Each file is spooled to disk while the sources run and zipped once at the end, so
        memory stays flat however large the tenant is.
        """
        entities = scratch / "entities"
        entities.mkdir()
        writer = _BundleWriter(entities, self.files)
        writer.open()
        try:
            for source in self.sources:
                for name, row in source.rows(job):
                    writer.write(name, row)
        finally:
            writer.close()
        manifest: dict[str, object] = {
            "export_id": job.export_id,
            "exported_at": self.clock().isoformat(),
            "requested_by": job.requested_by,
            "files": [{"name": f"{name}.ndjson", "rows": writer.counts[name]} for name in self.files],
        }
        if self.manifest is not None:
            manifest.update(self.manifest(job))
        archive = scratch / BUNDLE_FILE
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr(MANIFEST_FILE, json.dumps(manifest, indent=2, sort_keys=True, default=str))
            for name in self.files:
                bundle.write(entities / f"{name}.ndjson", f"{name}.ndjson")
        return archive, dict(writer.counts)

    def download_for(self, job: JobT) -> ExportDownload | None:
        """Mint a fresh short-lived link to a ready bundle.

        Args:
            job: The job to link.

        Returns:
            A new link on every call, or `None` while the job is not ready or once its
            retention has passed and the bundle is gone.
        """
        now = self.clock()
        if job.status != "ready" or (job.expires_at is not None and job.expires_at <= now):
            return None
        link = self.store.presign_bundle(
            job,
            expires_in=self.download_expires_in,
            filename=f"{self.filename_prefix}-{job.export_id}.zip",
        )
        return ExportDownload(url=link.url, expires_at=now + timedelta(seconds=link.expires_in))

    def read_export(self, tenant_id: str, export_id: str) -> ExportRead[JobT] | None:
        """One export of one tenant, with a fresh download link once it is ready.

        Args:
            tenant_id: The tenant the caller is authorised for.
            export_id: The export it asks for.

        Returns:
            The job and its link, or `None` when the tenant has no such export, including when
            the export belongs to another tenant.
        """
        job = self.store.load(tenant_id, export_id)
        if job is None:
            return None
        return ExportRead(job=job, download=self.download_for(job))

    def list_exports(self, tenant_id: str, *, limit: int = DEFAULT_LIST_LIMIT) -> list[JobT]:
        """A tenant's newest exports, newest first, without download links."""
        return self.store.list_recent(tenant_id, limit=limit)

    def handle_record(self, record: Mapping[str, object]) -> None:
        """Build the export one SQS record names; a record naming none is dropped.

        A message Standupless queued before the hoist names `workspace_id` rather than
        `tenant_id`, and is read the same way.
        """
        ids = _payload_ids(record)
        if ids is None:
            _log.warning("An export record named no export.", extra={"event": "tenant.export.unparseable"})
            return
        self.run_export(*ids)

    def handle_batch(self, event: object) -> dict[str, list[dict[str, str]]]:
        """Run one SQS batch as a plain Lambda handler and answer its batch failure envelope."""
        return handle_records(event, self.handle_record, log_event="tenant.export.batch")

    def register_consumer(self, router: APIRouter, *, path: str | None = None) -> None:
        """Mount the worker's queue route on `router`, the way every stream consumer is mounted.

        Args:
            router: The FastAPI router of the export function.
            path: The route's path; `webbpulse.events.events_path()` when omitted.
        """
        from webbpulse.events import register_stream_consumer  # noqa: PLC0415

        register_stream_consumer(router, self.handle_record, path=path, log_event="tenant.export.batch")
