"""Tests for `webbpulse.tenancy.export` against moto S3 and a recording SQS fake."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from pydantic import Field

from webbpulse.tenancy.export import (
    DEFAULT_DOWNLOAD_EXPIRES_IN,
    DEFAULT_RETENTION,
    EXPORT_EVENT,
    MAX_DOWNLOAD_EXPIRES_IN,
    ExportInProgress,
    ExportJob,
    ExportRow,
    ExportUnavailable,
    S3ExportStore,
    TenantExporter,
)
from webbpulse.testing import FakeQueue

if TYPE_CHECKING:
    from mypy_boto3_s3.client import S3Client

BUCKET = "tenant-exports"
REGION: Final = "us-west-2"
TENANT = "01M9CSTD79807C31CYYGK897N9"
OTHER_TENANT = "01M9CSTD79807C31CYYGK897NA"
USER = "user-1"
QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/000000000000/tenant-export"
FILES = ("projects", "comments", "notes")
START = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


@dataclass
class Clock:
    """A clock a test moves by hand."""

    now: datetime = START

    def __call__(self) -> datetime:
        """The current test moment."""
        return self.now

    def advance(self, delta: timedelta) -> None:
        """Move the clock forward by `delta`."""
        self.now += delta


@dataclass
class ListSource:
    """An `ExportSource` that yields fixed rows and counts how often it was walked."""

    rows_to_yield: list[ExportRow]
    walks: list[str] = field(default_factory=list)

    def rows(self, job: ExportJob) -> Iterable[ExportRow]:
        """Record the walk and yield the fixed rows."""
        self.walks.append(job.export_id)
        yield from self.rows_to_yield


@dataclass
class FailingSource:
    """An `ExportSource` that breaks partway through its walk."""

    def rows(self, job: ExportJob) -> Iterable[ExportRow]:
        """Yield one row, then fail."""
        yield ("projects", {"id": job.export_id})
        msg = "the table went away"
        raise RuntimeError(msg)


@dataclass
class RecordingPresigner:
    """An `S3Presigner` that signs through a real client and keeps every call."""

    client: S3Client
    calls: list[dict[str, Any]] = field(default_factory=list)

    def generate_presigned_url(
        self,
        ClientMethod: str,
        Params: dict[str, Any],
        ExpiresIn: int,
        HttpMethod: str | None = None,
    ) -> str:
        """Record the call and sign it."""
        self.calls.append({"ClientMethod": ClientMethod, "Params": Params, "ExpiresIn": ExpiresIn})
        return self.client.generate_presigned_url(ClientMethod, Params=Params, ExpiresIn=ExpiresIn)


class WorkspaceExportJob(ExportJob):
    """A product job that carries more than the base, the way Standupless's does."""

    requester_role: str
    team_ids: list[str] = Field(default_factory=list)
    emails_masked: bool = False


@dataclass
class World:
    """The moto bucket, the store, the queue fake and the clock one test works with."""

    s3: S3Client
    store: S3ExportStore[ExportJob]
    presigner: RecordingPresigner
    queue: FakeQueue
    clock: Clock
    finished: list[ExportJob]

    def exporter(
        self,
        *sources: Any,
        queue: bool = False,
        files: tuple[str, ...] = FILES,
    ) -> TenantExporter[ExportJob]:
        """An exporter over this world's store, inline unless `queue` is set."""
        return TenantExporter(
            store=self.store,
            sources=list(sources),
            files=files,
            queue_url=QUEUE_URL if queue else None,
            queue_client=self.queue,
            filename_prefix="acme-export",
            manifest=lambda job: {"tenant": {"id": job.tenant_id}},
            on_finished=self.finished.append,
            clock=self.clock,
        )

    def bundle(self, job: ExportJob) -> zipfile.ZipFile:
        """The uploaded bundle of `job`, opened."""
        body = self.s3.get_object(Bucket=BUCKET, Key=self.store.bundle_key(job.tenant_id, job.export_id))["Body"]
        return zipfile.ZipFile(io.BytesIO(body.read()))


@pytest.fixture
def world(aws_credentials: None) -> Iterator[World]:
    """A moto S3 bucket with a store, a presigner and a queue fake over it."""
    with mock_aws():
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
        presigner = RecordingPresigner(s3)
        store = S3ExportStore(bucket=BUCKET, job_type=ExportJob, client=s3, presigner=presigner)
        yield World(s3=s3, store=store, presigner=presigner, queue=FakeQueue(), clock=Clock(), finished=[])


def new_job(tenant_id: str = TENANT) -> ExportJob:
    """A fresh queued job for `tenant_id`."""
    return ExportJob(tenant_id=tenant_id, requested_by=USER, created_at=START)


def sqs_event(*bodies: object) -> dict[str, Any]:
    """An SQS batch event carrying each body as one record."""
    return {
        "Records": [
            {"messageId": f"m-{index}", "body": body if isinstance(body, str) else json.dumps(body)}
            for index, body in enumerate(bodies)
        ]
    }


SAMPLE_ROWS: list[ExportRow] = [
    ("projects", {"id": "p1", "name": "Ünïcode"}),
    ("comments", {"id": "c1", "project_id": "p1"}),
    ("projects", {"id": "p2", "when": START}),
]


def test_an_inline_export_runs_its_whole_lifecycle_into_a_zip(world: World) -> None:
    """Without a queue the start builds the bundle at once: every file, the manifest, the counts."""
    source = ListSource(SAMPLE_ROWS)
    exporter = world.exporter(source)

    job = exporter.start_export(new_job())

    assert job.status == "ready"
    assert job.started_at == START
    assert job.finished_at == START
    assert job.expires_at == START + DEFAULT_RETENTION
    assert job.counts == {"projects": 2, "comments": 1, "notes": 0}
    assert job.error is None
    assert world.finished == [job]
    assert world.queue.requests == []
    bundle = world.bundle(job)
    assert bundle.namelist() == ["manifest.json", "projects.ndjson", "comments.ndjson", "notes.ndjson"]
    assert (
        job.size_bytes
        == world.s3.head_object(Bucket=BUCKET, Key=world.store.bundle_key(TENANT, job.export_id))["ContentLength"]
    )
    projects = [json.loads(line) for line in bundle.read("projects.ndjson").decode().splitlines()]
    assert projects == [{"id": "p1", "name": "Ünïcode"}, {"id": "p2", "when": str(START)}]
    assert bundle.read("notes.ndjson") == b""
    manifest = json.loads(bundle.read("manifest.json"))
    assert manifest == {
        "export_id": job.export_id,
        "exported_at": START.isoformat(),
        "requested_by": USER,
        "tenant": {"id": TENANT},
        "files": [
            {"name": "projects.ndjson", "rows": 2},
            {"name": "comments.ndjson", "rows": 1},
            {"name": "notes.ndjson", "rows": 0},
        ],
    }
    stored = world.store.load(TENANT, job.export_id)
    assert stored == job


def test_a_queued_export_waits_for_the_worker_and_is_built_once(world: World) -> None:
    """The start enqueues only the ids; the worker builds it, and a redelivery builds nothing."""
    source = ListSource(SAMPLE_ROWS)
    exporter = world.exporter(source, queue=True)

    job = exporter.start_export(new_job())

    assert job.status == "queued"
    assert source.walks == []
    assert world.store.load(TENANT, job.export_id) == job
    body = world.queue.last_body
    assert body["name"] == EXPORT_EVENT
    assert body["scope"] == TENANT
    assert body["payload"] == {"tenant_id": TENANT, "export_id": job.export_id}
    assert world.queue.requests[0]["QueueUrl"] == QUEUE_URL

    message = world.queue.requests[0]["MessageBody"]
    assert exporter.handle_batch(sqs_event(message)) == {"batchItemFailures": []}
    assert exporter.handle_batch(sqs_event(message)) == {"batchItemFailures": []}

    ready = world.store.load(TENANT, job.export_id)
    assert ready is not None
    assert ready.status == "ready"
    assert source.walks == [job.export_id]
    assert world.finished == [ready]


def test_a_second_export_is_refused_until_the_first_finishes_or_goes_stale(world: World) -> None:
    """One export per tenant at a time, unless the running one is presumed lost."""
    exporter = world.exporter(ListSource([]), queue=True)
    exporter.start_export(new_job())

    with pytest.raises(ExportInProgress):
        exporter.start_export(new_job())
    other = exporter.start_export(new_job(OTHER_TENANT))
    assert other.status == "queued"

    world.clock.advance(timedelta(hours=1))
    assert exporter.start_export(new_job()).status == "queued"


def test_start_export_refuses_a_job_that_is_not_queued(world: World) -> None:
    """A caller cannot start an export from a job that already ran."""
    exporter = world.exporter(ListSource([]))
    with pytest.raises(ValueError, match="queued job"):
        exporter.start_export(new_job().model_copy(update={"status": "ready"}))


def test_a_failing_source_marks_the_job_failed_without_a_bundle(world: World) -> None:
    """A source error ends the job failed with the error's type, and nothing raises."""
    exporter = world.exporter(FailingSource())

    job = exporter.start_export(new_job())

    assert job.status == "failed"
    assert job.error == "RuntimeError"
    assert job.finished_at == START
    assert job.expires_at is None
    assert world.finished == [job]
    listed = world.s3.list_objects_v2(Bucket=BUCKET, Prefix=world.store.tenant_prefix(TENANT))
    assert [entry["Key"] for entry in listed.get("Contents", [])] == [world.store.job_key(TENANT, job.export_id)]
    read = exporter.read_export(TENANT, job.export_id)
    assert read is not None
    assert read.download is None


def test_a_row_for_an_undeclared_file_fails_the_export(world: World) -> None:
    """A source cannot add a file the manifest does not list."""
    exporter = world.exporter(ListSource([("secrets", {"id": "s1"})]))

    job = exporter.start_export(new_job())

    assert job.status == "failed"
    assert job.error == "KeyError"


def test_every_read_of_a_ready_export_mints_a_fresh_short_lived_link(world: World) -> None:
    """The link is signed per read for the bundle alone, as an attachment, with a short TTL."""
    exporter = world.exporter(ListSource(SAMPLE_ROWS))
    job = exporter.start_export(new_job())

    first = exporter.read_export(TENANT, job.export_id)
    world.clock.advance(timedelta(minutes=5))
    second = exporter.read_export(TENANT, job.export_id)

    assert first is not None
    assert second is not None
    assert first.job == job
    assert first.download is not None
    assert second.download is not None
    assert first.download.expires_at == START + timedelta(seconds=DEFAULT_DOWNLOAD_EXPIRES_IN)
    assert second.download.expires_at == START + timedelta(minutes=5, seconds=DEFAULT_DOWNLOAD_EXPIRES_IN)
    assert len(world.presigner.calls) == 2
    call = world.presigner.calls[0]
    assert call["ClientMethod"] == "get_object"
    assert call["ExpiresIn"] == DEFAULT_DOWNLOAD_EXPIRES_IN
    assert call["Params"] == {
        "Bucket": BUCKET,
        "Key": f"exports/{TENANT}/{job.export_id}/bundle.zip",
        "ResponseContentType": "application/zip",
        "ResponseContentDisposition": f'attachment; filename="acme-export-{job.export_id}.zip"',
    }
    assert urlsplit(first.download.url).path.endswith(f"/{TENANT}/{job.export_id}/bundle.zip")


def test_a_queued_export_reads_without_a_link(world: World) -> None:
    """Nothing is signed before the bundle exists."""
    exporter = world.exporter(ListSource([]), queue=True)
    job = exporter.start_export(new_job())

    read = exporter.read_export(TENANT, job.export_id)

    assert read is not None
    assert read.job.status == "queued"
    assert read.download is None
    assert world.presigner.calls == []


def test_a_bundle_past_its_retention_reads_without_a_link(world: World) -> None:
    """Once the lifecycle rule may have deleted the bundle, no link to it is minted."""
    exporter = world.exporter(ListSource([]))
    job = exporter.start_export(new_job())

    world.clock.advance(DEFAULT_RETENTION)
    read = exporter.read_export(TENANT, job.export_id)

    assert read is not None
    assert read.download is None


def test_a_read_is_held_to_the_callers_tenant(world: World) -> None:
    """Another tenant's export id, a forged job body and a path-like id all read as missing."""
    exporter = world.exporter(ListSource(SAMPLE_ROWS))
    job = exporter.start_export(new_job())

    assert exporter.read_export(OTHER_TENANT, job.export_id) is None
    forged = job.model_copy(update={"export_id": "01M9CSTD79807C31CYYGK897NZ", "tenant_id": OTHER_TENANT})
    world.s3.put_object(
        Bucket=BUCKET, Key=world.store.job_key(TENANT, forged.export_id), Body=forged.model_dump_json().encode()
    )
    assert exporter.read_export(TENANT, forged.export_id) is None
    assert exporter.read_export(TENANT, f"../{job.export_id}") is None
    assert exporter.read_export(TENANT, f"{job.export_id}/x") is None
    assert exporter.read_export(f"{TENANT}/{job.export_id}", "bundle.zip") is None
    assert exporter.read_export(TENANT, "") is None
    assert exporter.read_export(TENANT, "01M9CSTD79807C31CYYGK897N0") is None
    assert world.presigner.calls == []


def test_a_store_refuses_to_write_outside_a_tenants_prefix(world: World) -> None:
    """A tenant or export id that is not one key segment never reaches S3."""
    with pytest.raises(ValueError, match="safe key segment"):
        world.store.save(ExportJob(tenant_id="a/b", requested_by=USER))
    with pytest.raises(ValueError, match="safe key segment"):
        world.store.save(ExportJob(export_id="..", tenant_id=TENANT, requested_by=USER))


def test_list_exports_answers_a_tenants_newest_first(world: World) -> None:
    """Listing is per tenant, newest first, and bounded."""
    exporter = world.exporter(ListSource([]))
    ids = []
    for _ in range(3):
        ids.append(exporter.start_export(new_job()).export_id)
    exporter.start_export(new_job(OTHER_TENANT))

    assert [job.export_id for job in exporter.list_exports(TENANT)] == sorted(ids, reverse=True)
    assert [job.export_id for job in exporter.list_exports(TENANT, limit=2)] == sorted(ids, reverse=True)[:2]
    assert exporter.list_exports(TENANT, limit=0) == []
    assert exporter.list_exports("../x") == []
    assert len(exporter.list_exports(OTHER_TENANT)) == 1


def test_a_job_standupless_stored_before_the_hoist_stays_readable(world: World) -> None:
    """A legacy `workspace_id` job, with the product's own fields, parses into the product's subclass."""
    store = S3ExportStore(bucket=BUCKET, job_type=WorkspaceExportJob, client=world.s3)
    export_id = "01M9CSTD79807C31CYYGK897NB"
    legacy = {
        "export_id": export_id,
        "workspace_id": TENANT,
        "status": "ready",
        "format_version": 1,
        "requested_by": USER,
        "requester_role": "owner",
        "team_ids": ["t1"],
        "emails_masked": True,
        "created_at": START.isoformat(),
        "finished_at": START.isoformat(),
        "expires_at": (START + DEFAULT_RETENTION).isoformat(),
        "size_bytes": 10,
        "counts": {"teams": 1},
        "error": None,
    }
    world.s3.put_object(Bucket=BUCKET, Key=f"exports/{TENANT}/{export_id}/job.json", Body=json.dumps(legacy).encode())

    job = store.load(TENANT, export_id)

    assert isinstance(job, WorkspaceExportJob)
    assert job.tenant_id == TENANT
    assert job.requester_role == "owner"
    assert job.team_ids == ["t1"]
    assert job.emails_masked is True
    assert job.counts == {"teams": 1}
    assert [listed.export_id for listed in store.list_recent(TENANT, limit=5)] == [export_id]


def test_a_message_queued_before_the_hoist_is_still_built(world: World) -> None:
    """A payload naming `workspace_id` reaches the same export."""
    source = ListSource([])
    exporter = world.exporter(source, queue=True)
    job = exporter.start_export(new_job())

    exporter.handle_batch(
        sqs_event({"name": "workspace.export", "payload": {"workspace_id": TENANT, "export_id": job.export_id}})
    )

    assert source.walks == [job.export_id]


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        [],
        {"payload": "nope"},
        {"payload": {"tenant_id": TENANT}},
        {"payload": {"export_id": "x"}},
        {"payload": {"tenant_id": 3, "export_id": "x"}},
        {"payload": {"tenant_id": TENANT, "export_id": ""}},
    ],
)
def test_a_record_that_names_no_export_is_dropped(world: World, body: object) -> None:
    """A malformed message is logged and acknowledged, so it is never retried forever."""
    source = ListSource([])
    exporter = world.exporter(source, queue=True)

    assert exporter.handle_batch(sqs_event(body)) == {"batchItemFailures": []}
    exporter.handle_record({"messageId": "m", "body": None})
    assert source.walks == []


def test_a_record_for_a_missing_export_builds_nothing(world: World) -> None:
    """A message naming an export that does not exist is a no-op."""
    source = ListSource([])
    exporter = world.exporter(source, queue=True)

    exporter.handle_batch(sqs_event({"payload": {"tenant_id": TENANT, "export_id": "01M9CSTD79807C31CYYGK897N0"}}))

    assert source.walks == []
    assert world.finished == []


def test_the_consumer_route_builds_a_queued_export(world: World) -> None:
    """`register_consumer` mounts the worker the way every stream consumer is mounted."""
    pytest.importorskip("fastapi")
    from fastapi import APIRouter, FastAPI  # noqa: PLC0415
    from fastapi.testclient import TestClient  # noqa: PLC0415

    source = ListSource(SAMPLE_ROWS)
    exporter = world.exporter(source, queue=True)
    job = exporter.start_export(new_job())
    router = APIRouter()
    exporter.register_consumer(router, path="/export-events")
    app = FastAPI()
    app.include_router(router)

    with TestClient(app) as client:
        response = client.post("/export-events", json=sqs_event(world.queue.requests[0]["MessageBody"]))

    assert response.status_code == 200
    assert response.json() == {"batchItemFailures": []}
    assert source.walks == [job.export_id]


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"files": ()}, "at least one"),
        ({"files": ("a", "a")}, "must not repeat"),
        ({"files": ("Bad",)}, "lower case"),
        ({"files": ("../x",)}, "lower case"),
        ({"filename_prefix": "a b"}, "safe filename"),
        ({"filename_prefix": ""}, "safe filename"),
        ({"download_expires_in": 0}, "between 1 and"),
        ({"download_expires_in": 604_801}, "between 1 and"),
        ({"download_expires_in": 3601}, "between 1 and 3600"),
        ({"download_expires_in": 604_800}, "between 1 and 3600"),
    ],
)
def test_an_exporter_refuses_a_malformed_configuration(world: World, overrides: dict[str, Any], message: str) -> None:
    """A configuration that would build a malformed bundle or link is refused up front."""
    settings: dict[str, Any] = {"store": world.store, "sources": [], "files": FILES, **overrides}
    with pytest.raises(ValueError, match=message):
        TenantExporter(**settings)


def test_an_exporter_mints_links_up_to_one_hour(world: World) -> None:
    """The one-hour ceiling itself is allowed and is the lifetime the presigned link carries."""
    exporter = TenantExporter(
        store=world.store,
        sources=[ListSource([])],
        files=FILES,
        download_expires_in=MAX_DOWNLOAD_EXPIRES_IN,
        clock=world.clock,
    )
    job = exporter.start_export(new_job())

    read = exporter.read_export(TENANT, job.export_id)

    assert MAX_DOWNLOAD_EXPIRES_IN == 3600
    assert read is not None
    assert read.download is not None
    assert read.download.expires_at == START + timedelta(hours=1)
    assert world.presigner.calls[-1]["ExpiresIn"] == 3600


@pytest.mark.parametrize("expires_in", [0, 3601, 604_800])
def test_a_store_refuses_a_link_outside_one_hour(world: World, expires_in: int) -> None:
    """A direct presign through the store is held to the same ceiling and mints nothing."""
    job = world.exporter(ListSource([])).start_export(new_job())
    calls_before = len(world.presigner.calls)

    with pytest.raises(ValueError, match="between 1 and 3600"):
        world.store.presign_bundle(job, expires_in=expires_in, filename="export.zip")

    assert len(world.presigner.calls) == calls_before


def test_an_unset_bucket_means_exports_are_unavailable() -> None:
    """An environment without exports configures an empty bucket and gets a typed refusal."""
    with pytest.raises(ExportUnavailable):
        S3ExportStore(bucket="  ", job_type=ExportJob)
    with pytest.raises(ValueError, match="end in '/'"):
        S3ExportStore(bucket=BUCKET, job_type=ExportJob, prefix="exports")


def test_a_store_builds_its_own_client_on_first_use(world: World) -> None:
    """With no client given, the store builds one lazily and reads what another wrote."""
    exporter = world.exporter(ListSource([]))
    job = exporter.start_export(new_job())
    store = S3ExportStore(bucket=BUCKET, job_type=ExportJob, region_name=REGION)

    assert store.load(TENANT, job.export_id) == job


def test_a_store_error_other_than_a_missing_job_is_not_hidden(world: World) -> None:
    """A missing bucket raises rather than reading as an export that does not exist."""
    store = S3ExportStore(bucket="no-such-bucket", job_type=ExportJob, client=world.s3)

    with pytest.raises(ClientError):
        store.load(TENANT, "01M9CSTD79807C31CYYGK897N0")


def test_a_bare_exporter_writes_the_base_manifest(world: World) -> None:
    """Without a manifest hook or a finish hook the bundle carries only the base fields."""
    exporter = TenantExporter(store=world.store, sources=[ListSource(SAMPLE_ROWS)], files=FILES)

    job = exporter.start_export(new_job())

    assert job.status == "ready"
    manifest = json.loads(world.bundle(job).read("manifest.json"))
    assert sorted(manifest) == ["export_id", "exported_at", "files", "requested_by"]
    read = exporter.read_export(TENANT, job.export_id)
    assert read is not None
    assert read.download is not None
    assert f"filename%3D%22export-{job.export_id}.zip" in read.download.url
