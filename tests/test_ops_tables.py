"""Tests for the `webbpulse-tables` CLI in `webbpulse.ops.tables`.

Every DynamoDB call is answered by moto. The CLI is pointed at a local-looking endpoint, and
a botocore handler rewrites that URL to the AWS host moto intercepts just before sending, so
the endpoint guard sees an override while nothing leaves the process.
"""

from __future__ import annotations

import io
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import botocore.handlers
import pytest
from moto import mock_aws
from pytest import MonkeyPatch

import webbpulse.security
from webbpulse.dynamodb import IndexSpec, KeyAttribute, TableSpec, reset_resource_cache
from webbpulse.ops.tables import (
    EXIT_FAILED,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_STALE,
    EXIT_USAGE,
    identity_table_specs,
    main,
    render_table_definitions,
)
from webbpulse.security import verify_password

REGION = "us-west-2"
LOCAL = "http://localhost:8000"
AWS_HOST = f"https://dynamodb.{REGION}.amazonaws.com"
PASSWORD = "correct horse battery staple"

SPECS_SOURCE = """
from webbpulse.dynamodb import IndexSpec, KeyAttribute, TableSpec

ITEMS = TableSpec(
    logical_name="items",
    partition_key=KeyAttribute("workspace_id"),
    sort_key=KeyAttribute("item_id"),
    gsis=(IndexSpec(name="by-owner", hash_key=KeyAttribute("owner_id"), range_key=KeyAttribute("created_at")),),
    stream_view_type="NEW_AND_OLD_IMAGES",
)
SESSIONS = TableSpec(logical_name="sessions", ttl_attribute="expires_at")
TABLES = (ITEMS, SESSIONS)
USERS = TableSpec(logical_name="users", partition_key=KeyAttribute("user_id"))
WITH_USERS = (*TABLES, USERS)
CLASHING = (TableSpec(logical_name="items"),)
NOT_SPECS = ("items",)
COUNT = 3


def build():
    return TABLES
"""


def _rewrite_local(request: Any, **_: Any) -> None:
    """Send a request addressed to the local endpoint to the AWS host moto intercepts.

    Args:
        request: The prepared botocore request.
        **_: The event's other keyword arguments.
    """
    if request.url.startswith(LOCAL):
        request.url = AWS_HOST + request.url[len(LOCAL) :]


@pytest.fixture(autouse=True)
def _aws(monkeypatch: MonkeyPatch) -> Iterator[None]:
    """Run each test under moto with fake credentials, cheap bcrypt and no ambient endpoint."""
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "DYNAMODB_ENDPOINT_URL", "DYNAMODB_TABLE_PREFIX"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.setattr(webbpulse.security, "DEFAULT_ROUNDS", 4)
    monkeypatch.setattr(
        botocore.handlers,
        "BUILTIN_HANDLERS",
        [("before-send.dynamodb", _rewrite_local), *botocore.handlers.BUILTIN_HANDLERS],
    )
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    reset_resource_cache()
    with mock_aws():
        yield
    reset_resource_cache()


@pytest.fixture
def specs_module(tmp_path: Path) -> tuple[str, Path]:
    """Write a product tables module under a unique name and return it with its directory."""
    name = f"product_tables_{uuid.uuid4().hex}"
    (tmp_path / f"{name}.py").write_text(SPECS_SOURCE, encoding="utf-8")
    return name, tmp_path


def run(*argv: str) -> tuple[int, str, str]:
    """Run the CLI, returning the exit code, stdout and stderr."""
    stdout, stderr = io.StringIO(), io.StringIO()
    code = main(list(argv), stdout=stdout, stderr=stderr)
    return code, stdout.getvalue(), stderr.getvalue()


def table_names() -> set[str]:
    """Every table moto holds."""
    client = boto3.client("dynamodb", region_name=REGION)
    return set(client.list_tables()["TableNames"])


def ttl_of(table: str) -> dict[str, Any]:
    """The TTL description moto reports for one table."""
    client = boto3.client("dynamodb", region_name=REGION)
    return dict(client.describe_time_to_live(TableName=table)["TimeToLiveDescription"])


def create(module: str, directory: Path, *extra: str) -> tuple[int, str, str]:
    """Run `create-local` against the local endpoint with the module's `TABLES`."""
    return run(
        "create-local", "--specs", f"{module}:TABLES", "--import-path", str(directory), "--endpoint-url", LOCAL, *extra
    )


def test_create_local_refuses_without_an_endpoint(specs_module: tuple[str, Path]) -> None:
    """With no `--endpoint-url` and no `DYNAMODB_ENDPOINT_URL`, nothing is created."""
    module, directory = specs_module
    code, _, stderr = run("create-local", "--specs", f"{module}:TABLES", "--import-path", str(directory))
    assert code == EXIT_REFUSED
    assert "no endpoint override" in stderr
    assert table_names() == set()


@pytest.mark.parametrize("endpoint", [AWS_HOST, "https://dynamodb.us-gov-west-1.amazonaws.com", "https://x.api.aws"])
def test_create_local_refuses_an_aws_endpoint(specs_module: tuple[str, Path], endpoint: str) -> None:
    """An endpoint naming an AWS host is refused even when given explicitly."""
    module, directory = specs_module
    code, _, stderr = run(
        "create-local", "--specs", f"{module}:TABLES", "--import-path", str(directory), "--endpoint-url", endpoint
    )
    assert code == EXIT_REFUSED
    assert "AWS endpoint" in stderr
    assert table_names() == set()


def test_create_local_reads_the_endpoint_from_the_environment(
    specs_module: tuple[str, Path], monkeypatch: MonkeyPatch
) -> None:
    """`DYNAMODB_ENDPOINT_URL` stands in for `--endpoint-url`, as the products' env files set it."""
    module, directory = specs_module
    monkeypatch.setenv("DYNAMODB_ENDPOINT_URL", LOCAL)
    code, _, _ = run("create-local", "--specs", f"{module}:TABLES", "--import-path", str(directory), "--no-identity")
    assert code == EXIT_OK
    assert table_names() == {"items", "sessions"}


def test_create_local_creates_product_and_identity_tables_with_ttl(specs_module: tuple[str, Path]) -> None:
    """Product and identity tables are created under the prefix, and every declared TTL is on."""
    module, directory = specs_module
    code, stdout, _ = create(module, directory, "--prefix", "stup-local")
    assert code == EXIT_OK
    identity = identity_table_specs()
    expected = {"stup-local-items", "stup-local-sessions"} | {spec.table_name("stup-local") for spec in identity}
    assert table_names() == expected
    assert set(stdout.split()) == expected
    assert ttl_of("stup-local-sessions") == {"TimeToLiveStatus": "ENABLED", "AttributeName": "expires_at"}
    with_ttl = [spec for spec in identity if spec.ttl_attribute]
    assert with_ttl
    for spec in with_ttl:
        assert ttl_of(spec.table_name("stup-local"))["AttributeName"] == spec.ttl_attribute
    assert ttl_of("stup-local-items")["TimeToLiveStatus"] == "DISABLED"


def test_create_local_is_idempotent(specs_module: tuple[str, Path]) -> None:
    """A second run creates nothing and still succeeds."""
    module, directory = specs_module
    assert create(module, directory)[0] == EXIT_OK
    before = table_names()
    code, stdout, stderr = create(module, directory)
    assert code == EXIT_OK
    assert stdout == ""
    assert "created 0 table(s)" in stderr
    assert table_names() == before


def test_create_local_repairs_a_missing_ttl(specs_module: tuple[str, Path]) -> None:
    """A table that exists without its TTL gets it on the next run."""
    module, directory = specs_module
    client = boto3.client("dynamodb", region_name=REGION)
    client.create_table(**TableSpec(logical_name="sessions").create_table_request())
    assert create(module, directory, "--no-identity")[0] == EXIT_OK
    assert ttl_of("sessions") == {"TimeToLiveStatus": "ENABLED", "AttributeName": "expires_at"}


def test_a_product_users_table_replaces_the_identity_one(specs_module: tuple[str, Path]) -> None:
    """A product naming its own `users` keeps its keys instead of the identity package's."""
    module, directory = specs_module
    code, _, _ = run(
        "create-local", "--specs", f"{module}:WITH_USERS", "--import-path", str(directory), "--endpoint-url", LOCAL
    )
    assert code == EXIT_OK
    client = boto3.client("dynamodb", region_name=REGION)
    schema = client.describe_table(TableName="users")["Table"]["KeySchema"]
    assert schema == [{"AttributeName": "user_id", "KeyType": "HASH"}]


def test_identity_tables_take_their_own_prefix(specs_module: tuple[str, Path]) -> None:
    """`--identity-prefix` names the identity tables apart from the product's."""
    module, directory = specs_module
    code, _, _ = create(module, directory, "--prefix", "tf-local", "--identity-prefix", "tf-identity")
    assert code == EXIT_OK
    names = table_names()
    assert {"tf-local-items", "tf-local-sessions", "tf-identity-credentials", "tf-identity-users"} <= names
    assert "tf-local-credentials" not in names


def test_no_identity_creates_only_the_product_tables(specs_module: tuple[str, Path]) -> None:
    """`--no-identity` leaves the identity tables out."""
    module, directory = specs_module
    assert create(module, directory, "--no-identity")[0] == EXIT_OK
    assert table_names() == {"items", "sessions"}


@pytest.mark.parametrize(
    ("reference", "message"),
    [
        ("{module}", "module:ATTR"),
        ("no_such_module_anywhere:TABLES", "cannot import"),
        ("{module}:MISSING", "'MISSING' is not defined"),
        ("{module}:NOT_SPECS", "expected webbpulse.dynamodb.TableSpec"),
        ("{module}:COUNT", "is a int, not TableSpec values"),
    ],
)
def test_a_bad_specs_reference_is_a_usage_error(specs_module: tuple[str, Path], reference: str, message: str) -> None:
    """A malformed, unimportable or wrongly typed `--specs` exits with the usage code."""
    module, directory = specs_module
    code, _, stderr = run(
        "export-json",
        "--specs",
        reference.format(module=module),
        "--import-path",
        str(directory),
        "--out",
        str(directory / "out.json"),
    )
    assert code == EXIT_USAGE
    assert message in stderr


def test_two_different_specs_under_one_name_are_refused(specs_module: tuple[str, Path]) -> None:
    """Merging spec lists refuses a logical name declared twice with different keys."""
    module, directory = specs_module
    code, _, stderr = run(
        "export-json",
        "--specs",
        f"{module}:TABLES",
        "--specs",
        f"{module}:CLASHING",
        "--import-path",
        str(directory),
        "--out",
        str(directory / "out.json"),
    )
    assert code == EXIT_USAGE
    assert "'items'" in stderr


def test_export_json_writes_the_terraform_shape(specs_module: tuple[str, Path]) -> None:
    """The file is sorted, two-space indented JSON with one trailing newline, in the Terraform shape."""
    module, directory = specs_module
    out = directory / "dynamodb_tables.json"
    code, _, _ = run("export-json", "--specs", f"{module}:build", "--import-path", str(directory), "--out", str(out))
    assert code == EXIT_OK
    text = out.read_text(encoding="utf-8")
    assert text.endswith("}\n")
    assert json.loads(text) == {
        "items": {
            "attributes": [
                {"name": "workspace_id", "type": "S"},
                {"name": "item_id", "type": "S"},
                {"name": "owner_id", "type": "S"},
                {"name": "created_at", "type": "S"},
            ],
            "global_secondary_indexes": [
                {"hash_key": "owner_id", "name": "by-owner", "projection_type": "ALL", "range_key": "created_at"}
            ],
            "hash_key": "workspace_id",
            "range_key": "item_id",
            "stream_view_type": "NEW_AND_OLD_IMAGES",
            "ttl_attribute": None,
        },
        "sessions": {
            "attributes": [{"name": "id", "type": "S"}],
            "global_secondary_indexes": [],
            "hash_key": "id",
            "range_key": None,
            "stream_view_type": None,
            "ttl_attribute": "expires_at",
        },
    }
    assert text == json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"


def test_export_json_is_stable_and_check_detects_drift(specs_module: tuple[str, Path]) -> None:
    """Two exports are byte-identical, `--check` passes on them and fails once the file drifts."""
    module, directory = specs_module
    out = directory / "dynamodb_tables.json"
    base = ("export-json", "--specs", f"{module}:TABLES", "--import-path", str(directory), "--out", str(out))
    assert run(*base)[0] == EXIT_OK
    first = out.read_bytes()
    assert run(*base)[0] == EXIT_OK
    assert out.read_bytes() == first
    assert run(*base, "--check")[0] == EXIT_OK
    out.write_text(first.decode("utf-8").replace("expires_at", "ttl"), encoding="utf-8")
    code, _, stderr = run(*base, "--check")
    assert code == EXIT_STALE
    assert "out of date" in stderr
    assert "expires_at" not in out.read_text(encoding="utf-8")


def test_export_json_check_fails_on_a_missing_file(specs_module: tuple[str, Path]) -> None:
    """`--check` against a file that does not exist reports it stale and writes nothing."""
    module, directory = specs_module
    out = directory / "missing.json"
    code, _, _ = run(
        "export-json", "--specs", f"{module}:TABLES", "--import-path", str(directory), "--out", str(out), "--check"
    )
    assert code == EXIT_STALE
    assert not out.exists()


def test_export_json_can_leave_out_the_stream_view_type(specs_module: tuple[str, Path]) -> None:
    """`--no-stream-view-type` keeps the shape of a Terraform module that predates streams."""
    module, directory = specs_module
    out = directory / "dynamodb_tables.json"
    code, _, _ = run(
        "export-json",
        "--specs",
        f"{module}:TABLES",
        "--import-path",
        str(directory),
        "--out",
        str(out),
        "--no-stream-view-type",
    )
    assert code == EXIT_OK
    assert all("stream_view_type" not in table for table in json.loads(out.read_text(encoding="utf-8")).values())


def test_render_carries_include_projection_attributes() -> None:
    """An `INCLUDE` index exports its projected attributes; other indexes carry no such key."""
    spec = TableSpec(
        logical_name="docs",
        gsis=(
            IndexSpec(
                name="by-title",
                hash_key=KeyAttribute("title"),
                projection="INCLUDE",
                non_key_attributes=("summary", "owner"),
            ),
        ),
    )
    exported = json.loads(render_table_definitions([spec]))
    assert exported["docs"]["global_secondary_indexes"] == [
        {
            "hash_key": "title",
            "name": "by-title",
            "non_key_attributes": ["summary", "owner"],
            "projection_type": "INCLUDE",
            "range_key": None,
        }
    ]


def seed(monkeypatch: MonkeyPatch, *extra: str, password: str = PASSWORD) -> tuple[int, str, str]:
    """Create the tables, then run `seed-user` with the password in the environment."""
    client = boto3.client("dynamodb", region_name=REGION)
    if "users" not in set(client.list_tables()["TableNames"]):
        for spec in identity_table_specs():
            client.create_table(**spec.create_table_request())
    monkeypatch.setenv("E2E_USER_PASSWORD", password)
    return run("seed-user", "--endpoint-url", LOCAL, "--email", "E2E@Example.com", *extra)


def stored_user(user_id: str) -> dict[str, Any]:
    """One `users` row as stored."""
    table = boto3.resource("dynamodb", region_name=REGION).Table("users")
    return dict(table.get_item(Key={"id": user_id})["Item"])


def stored_secret(user_id: str) -> str:
    """The stored password hash for one user."""
    table = boto3.resource("dynamodb", region_name=REGION).Table("credentials")
    item = table.get_item(Key={"user_id": user_id, "credential_type": "password"})["Item"]
    return str(item["secret"])


def test_seed_user_creates_a_verified_user_with_a_password(monkeypatch: MonkeyPatch) -> None:
    """The user is verified, not an admin, and the stored hash verifies the password."""
    code, stdout, stderr = seed(monkeypatch)
    assert code == EXIT_OK
    user_id = stdout.strip()
    row = stored_user(user_id)
    assert row["email_lower"] == "e2e@example.com"
    assert row["email_verified"] is True
    assert row["is_admin"] is False
    assert row["disabled"] is False
    assert verify_password(PASSWORD, stored_secret(user_id))
    assert "created user E***@E***.com" in stderr
    assert PASSWORD not in stdout + stderr
    assert "E2E@Example.com" not in stdout + stderr


def test_seed_user_is_rerunnable_and_updates_in_place(monkeypatch: MonkeyPatch) -> None:
    """A second run keeps the id, applies `--admin` and `--set`, and rotates the password."""
    first_code, first_out, _ = seed(monkeypatch)
    assert first_code == EXIT_OK
    user_id = first_out.strip()
    code, stdout, stderr = seed(monkeypatch, "--admin", "--set", "username=e2e", password="another long password")
    assert code == EXIT_OK
    assert stdout.strip() == user_id
    assert "updated admin" in stderr
    row = stored_user(user_id)
    assert row["is_admin"] is True
    assert row["username"] == "e2e"
    assert verify_password("another long password", stored_secret(user_id))
    assert not verify_password(PASSWORD, stored_secret(user_id))


def test_seed_user_refuses_an_aws_endpoint(monkeypatch: MonkeyPatch) -> None:
    """`seed-user` never writes a credential to an AWS endpoint."""
    monkeypatch.setenv("E2E_USER_PASSWORD", PASSWORD)
    code, _, stderr = run("seed-user", "--endpoint-url", AWS_HOST, "--email", "e2e@example.com")
    assert code == EXIT_REFUSED
    assert "AWS endpoint" in stderr


def test_seed_user_refuses_without_an_endpoint(monkeypatch: MonkeyPatch) -> None:
    """`seed-user` with no endpoint override writes nothing."""
    monkeypatch.setenv("E2E_USER_PASSWORD", PASSWORD)
    code, _, _ = run("seed-user", "--email", "e2e@example.com")
    assert code == EXIT_REFUSED


@pytest.mark.parametrize(
    ("argv", "password", "message"),
    [
        (("--email", "e2e@example.com"), "", "E2E_USER_PASSWORD is not set"),
        (("--email", "  "), PASSWORD, "no address"),
        (("--email", "e2e@example.com"), "short", "password was rejected"),
        (("--email", "e2e@example.com", "--set", "novalue"), PASSWORD, "KEY=VALUE"),
    ],
)
def test_seed_user_usage_errors(monkeypatch: MonkeyPatch, argv: tuple[str, ...], password: str, message: str) -> None:
    """A missing password, empty address, rejected password or bad `--set` is a usage error."""
    monkeypatch.setenv("E2E_USER_PASSWORD", password)
    code, _, stderr = run("seed-user", "--endpoint-url", LOCAL, *argv)
    assert code == EXIT_USAGE
    assert message in stderr
    assert password not in stderr or not password


def test_specs_may_name_a_single_table(specs_module: tuple[str, Path]) -> None:
    """`module:ATTR` naming one `TableSpec` exports just that table."""
    module, directory = specs_module
    out = directory / "one.json"
    code, _, _ = run("export-json", "--specs", f"{module}:SESSIONS", "--import-path", str(directory), "--out", str(out))
    assert code == EXIT_OK
    assert list(json.loads(out.read_text(encoding="utf-8"))) == ["sessions"]


def test_create_local_without_a_region_is_a_usage_error(
    specs_module: tuple[str, Path], monkeypatch: MonkeyPatch
) -> None:
    """With no `--region` and none in the environment, the command says how to set one."""
    module, directory = specs_module
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(directory / "absent-config"))
    code, _, stderr = create(module, directory)
    assert code == EXIT_USAGE
    assert "--region" in stderr


def test_seed_user_without_tables_reports_the_dynamodb_error(monkeypatch: MonkeyPatch) -> None:
    """A stack whose tables were never created fails with the DynamoDB error, not a traceback."""
    monkeypatch.setenv("E2E_USER_PASSWORD", PASSWORD)
    code, _, stderr = run("seed-user", "--endpoint-url", LOCAL, "--email", "not-an-address")
    assert code == EXIT_FAILED
    assert "webbpulse-tables:" in stderr


def test_seed_user_masks_a_malformed_address_whole(monkeypatch: MonkeyPatch) -> None:
    """An address without a domain is printed as `***`, never raw."""
    code, _, stderr = seed(monkeypatch, "--email", "not-an-address")
    assert code == EXIT_OK
    assert "created user *** at" in stderr
    assert "not-an-address" not in stderr
