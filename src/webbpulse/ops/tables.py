"""`webbpulse-tables`: create local tables, export them for Terraform and seed the e2e user.

One CLI replaces the per-product `scripts/` that each product kept for its local DynamoDB.
Every command runs off the product's `webbpulse.dynamodb.TableSpec` list, named as
`module:ATTR`:

    uv run webbpulse-tables create-local --specs app.common.db.dynamo.tables:TABLES
    uv run webbpulse-tables export-json --specs app.common.db.dynamo.tables:TABLES \\
        --out ../terraform/dynamodb_tables.json
    E2E_USER_EMAIL=... E2E_USER_PASSWORD=... uv run webbpulse-tables seed-user

`python -m webbpulse.ops.tables` is the same CLI.

`create-local` and `seed-user` write only to an endpoint override such as DynamoDB Local:
each refuses to run without `--endpoint-url` (or `DYNAMODB_ENDPOINT_URL`) and refuses one
that names an AWS host, because deployed tables and users belong to Terraform and the
identity flows. Neither takes a profile. `export-json` reaches nothing at all. The password
`seed-user` stores is read from an environment variable, never from argv, and no command
prints it. Each product keeps its own port in its own compose file or environment.

Diagnostics go to stderr and data to stdout. The exit codes are the `EXIT_*` constants.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING, Final, Literal, NotRequired, TypedDict

from webbpulse.dynamodb import TableResolver, TableSpec, create_tables, is_aws_endpoint

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.client import DynamoDBClient

PROG: Final = "webbpulse-tables"

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_USAGE: Final = 2
EXIT_REFUSED: Final = 3
EXIT_STALE: Final = 4

ENDPOINT_ENV: Final = "DYNAMODB_ENDPOINT_URL"
PREFIX_ENV: Final = "DYNAMODB_TABLE_PREFIX"
EMAIL_ENV: Final = "E2E_USER_EMAIL"
PASSWORD_ENV: Final = "E2E_USER_PASSWORD"

CREATE_LOCAL: Final = "create-local"
EXPORT_JSON: Final = "export-json"
SEED_USER: Final = "seed-user"


class TablesToolError(Exception):
    """A failure the CLI reports as one line on stderr with its own exit code."""

    exit_code: int = EXIT_FAILED


class UsageError(TablesToolError):
    """The arguments or environment do not describe a runnable command."""

    exit_code = EXIT_USAGE


class EndpointRefused(TablesToolError):
    """A writing command was given no endpoint override, or one that names AWS."""

    exit_code = EXIT_REFUSED


class TerraformAttribute(TypedDict):
    """One key attribute in the shape the Terraform table modules read."""

    name: str
    type: Literal["S", "N", "B"]


class TerraformIndex(TypedDict):
    """One global secondary index in the shape the Terraform table modules read."""

    name: str
    hash_key: str
    range_key: str | None
    projection_type: Literal["ALL", "KEYS_ONLY", "INCLUDE"]
    non_key_attributes: NotRequired[list[str]]


class TerraformTable(TypedDict):
    """One table's keys, indexes, TTL and stream in the shape the Terraform table modules read."""

    hash_key: str
    range_key: str | None
    attributes: list[TerraformAttribute]
    global_secondary_indexes: list[TerraformIndex]
    ttl_attribute: str | None
    stream_view_type: NotRequired[str | None]


@dataclass(frozen=True, slots=True)
class SeededUser:
    """The outcome of `seed_user`.

    Attributes:
        user_id: The id of the seeded `users` row.
        created: True when the row was created, False when an existing one was updated.
    """

    user_id: str
    created: bool


def load_specs(reference: str) -> tuple[TableSpec, ...]:
    """Import the table specs a `module:ATTR` reference names.

    `ATTR` may be dotted, and may name one `TableSpec`, an iterable of them, or a callable
    taking no arguments that returns either.

    Args:
        reference: The reference, such as `app.common.db.dynamo.tables:TABLES`.

    Returns:
        The specs, in declaration order.

    Raises:
        UsageError: When the reference is malformed, cannot be imported, or does not resolve
            to `webbpulse.dynamodb.TableSpec` values.
    """
    module_name, colon, attribute_path = reference.partition(":")
    if not colon or not module_name or not attribute_path:
        msg = f"--specs takes module:ATTR, got {reference!r}"
        raise UsageError(msg)
    try:
        target: object = importlib.import_module(module_name)
    except ImportError as exc:
        msg = f"cannot import {module_name!r} for --specs {reference!r}: {exc}"
        raise UsageError(msg) from exc
    for part in attribute_path.split("."):
        try:
            target = getattr(target, part)
        except AttributeError:
            msg = f"--specs {reference!r}: {part!r} is not defined"
            raise UsageError(msg) from None
    if callable(target) and not isinstance(target, TableSpec):
        target = target()
    candidates: tuple[object, ...]
    if isinstance(target, TableSpec):
        candidates = (target,)
    elif isinstance(target, Iterable) and not isinstance(target, str | bytes | Mapping):
        candidates = tuple(target)
    else:
        msg = f"--specs {reference!r} is a {type(target).__name__}, not TableSpec values"
        raise UsageError(msg)
    specs: list[TableSpec] = []
    for candidate in candidates:
        if not isinstance(candidate, TableSpec):
            msg = f"--specs {reference!r} holds a {type(candidate).__name__}; expected webbpulse.dynamodb.TableSpec"
            raise UsageError(msg)
        specs.append(candidate)
    return tuple(specs)


def merge_specs(groups: Iterable[Iterable[TableSpec]]) -> tuple[TableSpec, ...]:
    """Concatenate spec lists, keeping the first spec under each logical name.

    The same spec named twice is kept once. Two different specs under one logical name are
    a mistake in the product's lists, so they are refused rather than resolved by order.

    Args:
        groups: The spec lists, in the order they were given.

    Returns:
        The specs, each logical name once, in first-seen order.

    Raises:
        UsageError: When two different specs share a logical name.
    """
    merged: dict[str, TableSpec] = {}
    for group in groups:
        for spec in group:
            existing = merged.setdefault(spec.logical_name, spec)
            if existing != spec:
                msg = f"two different specs are named {spec.logical_name!r}"
                raise UsageError(msg)
    return tuple(merged.values())


def identity_table_specs() -> tuple[TableSpec, ...]:
    """Every table the shared identity package reads, as a local stack needs them.

    That is `webbpulse.identity.storage.TABLES`, the shared `users` table, the authorization
    server's tables and the device grant's tables. A local stack creates them all, since the
    flags that mount those routes are on locally and a missing table answers 500, not 404.

    Returns:
        The identity specs, in that order.
    """
    from webbpulse.identity.device_grant_storage import DEVICE_GRANT_TABLES  # noqa: PLC0415
    from webbpulse.identity.oauth_server_storage import OAUTH_SERVER_TABLES  # noqa: PLC0415
    from webbpulse.identity.storage import TABLES  # noqa: PLC0415
    from webbpulse.identity.users import USERS_TABLE_SPEC  # noqa: PLC0415

    return (*TABLES, USERS_TABLE_SPEC, *OAUTH_SERVER_TABLES, *DEVICE_GRANT_TABLES)


def table_definition(spec: TableSpec, *, include_stream: bool = True) -> TerraformTable:
    """One table's keys, indexes, TTL and stream in the shape Terraform reads.

    Args:
        spec: The table to describe.
        include_stream: Whether to carry `stream_view_type`. A product whose Terraform JSON
            predates streams leaves it out, so its exported file stays byte-identical.

    Returns:
        The table definition.
    """
    indexes: list[TerraformIndex] = []
    for index in spec.gsis:
        entry: TerraformIndex = {
            "name": index.name,
            "hash_key": index.hash_key.name,
            "range_key": index.range_key.name if index.range_key is not None else None,
            "projection_type": index.projection,
        }
        if index.non_key_attributes:
            entry["non_key_attributes"] = list(index.non_key_attributes)
        indexes.append(entry)
    definition: TerraformTable = {
        "hash_key": spec.partition_key.name,
        "range_key": spec.sort_key.name if spec.sort_key is not None else None,
        "attributes": [
            {"name": attribute["AttributeName"], "type": attribute["AttributeType"]}
            for attribute in spec.attribute_definitions()
        ],
        "global_secondary_indexes": indexes,
        "ttl_attribute": spec.ttl_attribute,
    }
    if include_stream:
        definition["stream_view_type"] = spec.stream_view_type
    return definition


def export_table_definitions(specs: Iterable[TableSpec], *, include_stream: bool = True) -> dict[str, TerraformTable]:
    """Every table's definition keyed by logical name, for Terraform to consume.

    Args:
        specs: The tables to export.
        include_stream: Whether each definition carries `stream_view_type`.

    Returns:
        One definition per table.
    """
    return {spec.logical_name: table_definition(spec, include_stream=include_stream) for spec in specs}


def render_table_definitions(specs: Iterable[TableSpec], *, include_stream: bool = True) -> str:
    """The exported JSON text: two-space indented, keys sorted, one trailing newline.

    A product's up-to-date test compares its committed file with this string.

    Args:
        specs: The tables to export.
        include_stream: Whether each definition carries `stream_view_type`.

    Returns:
        The JSON document as written to disk.
    """
    definitions = export_table_definitions(specs, include_stream=include_stream)
    return json.dumps(definitions, indent=2, sort_keys=True) + "\n"


def require_local_endpoint(endpoint_url: str | None) -> str:
    """The endpoint override a writing command runs against, refusing AWS and an unset one.

    Args:
        endpoint_url: The endpoint from `--endpoint-url` or `DYNAMODB_ENDPOINT_URL`.

    Returns:
        The endpoint, stripped.

    Raises:
        EndpointRefused: When no endpoint is set, or it names an AWS host.
    """
    endpoint = (endpoint_url or "").strip()
    if not endpoint:
        msg = (
            f"no endpoint override; pass --endpoint-url or set {ENDPOINT_ENV}. "
            "This command never writes to a real AWS account, where the tables are Terraform's."
        )
        raise EndpointRefused(msg)
    if is_aws_endpoint(endpoint):
        msg = f"{endpoint!r} is an AWS endpoint; this command writes only to a local DynamoDB"
        raise EndpointRefused(msg)
    return endpoint


def create_local_tables(
    client: DynamoDBClient,
    specs: Iterable[TableSpec],
    prefix: str,
    *,
    identity_prefix: str | None = None,
    include_identity: bool = True,
) -> list[str]:
    """Create the product's tables and the identity package's tables, then converge every TTL.

    Re-running is safe: an existing table is left as it is and only its TTL is converged. A
    product table under the same logical name as an identity table, such as a product's own
    `users`, replaces the identity one.

    Args:
        client: A DynamoDB client pointed at an endpoint override.
        specs: The product's tables.
        prefix: The prefix the product's physical table names take.
        identity_prefix: The prefix the identity tables take, or `None` for `prefix`.
        include_identity: Whether to create the identity package's tables too.

    Returns:
        The physical names this call created: the product's first, then the identity ones.

    Raises:
        RealAwsRefused: When the client targets an AWS endpoint.
    """
    product = tuple(specs)
    created = create_tables(client, product, prefix, wait=False)
    if include_identity:
        taken = {spec.logical_name for spec in product}
        identity = tuple(spec for spec in identity_table_specs() if spec.logical_name not in taken)
        resolved_prefix = prefix if identity_prefix is None else identity_prefix
        created.extend(create_tables(client, identity, resolved_prefix, wait=False))
    return created


def seed_user(
    email: str,
    password: str,
    *,
    endpoint_url: str,
    prefix: str = "",
    identity_prefix: str | None = None,
    region_name: str | None = None,
    admin: bool = False,
    attributes: Mapping[str, str] | None = None,
) -> SeededUser:
    """Create or update a verified user with a password credential in a local stack.

    The `users` row is written through `DynamoUsersRepository` and the bcrypt hash through
    `DynamoCredentialStore`, the same rows the identity flows read. An existing row with the
    same address is updated rather than recreated, so a warm stack is not an error.

    Args:
        email: The address to sign in with.
        password: The plaintext password; only its bcrypt hash is stored.
        endpoint_url: The local DynamoDB endpoint.
        prefix: The prefix of the `users` table.
        identity_prefix: The prefix of the `credentials` table, or `None` for `prefix`.
        region_name: The region, or `None` for boto3's own resolution.
        admin: Whether the user is an admin. The durable e2e user is not, by default.
        attributes: Extra string attributes for the `users` row, for a product whose model
            requires a field the shared one does not have.

    Returns:
        The user's id and whether the row was created.

    Raises:
        EndpointRefused: When the endpoint is unset or names AWS.
        UsageError: When the address is empty or the password policy rejects the password.
    """
    from webbpulse.dynamodb import Repository, now_iso  # noqa: PLC0415
    from webbpulse.identity.flows import PASSWORD_CREDENTIAL_TYPE  # noqa: PLC0415
    from webbpulse.identity.passwords import PasswordRejected, check_password  # noqa: PLC0415
    from webbpulse.identity.storage import CREDENTIALS_TABLE, CredentialRecord, DynamoCredentialStore  # noqa: PLC0415
    from webbpulse.identity.users import DynamoUsersRepository, User  # noqa: PLC0415
    from webbpulse.security import hash_password  # noqa: PLC0415

    endpoint = require_local_endpoint(endpoint_url)
    address = email.strip()
    if not address:
        msg = f"no address; pass --email or set {EMAIL_ENV}"
        raise UsageError(msg)
    try:
        checked = check_password(password)
    except PasswordRejected as exc:
        msg = f"the password was rejected: {exc}"
        raise UsageError(msg) from None

    users: DynamoUsersRepository[User] = DynamoUsersRepository(
        prefix=prefix, region_name=region_name, endpoint_url=endpoint
    )
    existing = users.get_by_email(address)
    created = existing is None
    if existing is None:
        user_id = users.create(User(email=address, display_name=address.split("@", 1)[0], email_verified=True)).id
    else:
        user_id = existing.id
    users.update(user_id, email_verified=True, disabled=False, is_admin=admin, **dict(attributes or {}))

    credentials = DynamoCredentialStore(
        Repository(
            CREDENTIALS_TABLE,
            prefix=prefix if identity_prefix is None else identity_prefix,
            region_name=region_name,
            endpoint_url=endpoint,
        )
    )
    stamp = now_iso()
    credentials.put(
        CredentialRecord(
            user_id=user_id,
            credential_type=PASSWORD_CREDENTIAL_TYPE,
            secret=hash_password(checked),
            created_at=stamp,
            updated_at=stamp,
        )
    )
    return SeededUser(user_id=user_id, created=created)


def mask_email(email: str) -> str:
    """Mask an address to its first local and first domain character, keeping the TLD.

    Args:
        email: The address.

    Returns:
        `t***@g***.com` for `tyler@gmail.com`, or `***` for anything that is not an address.
    """
    local, at, domain = email.strip().partition("@")
    host, dot, tld = domain.rpartition(".")
    if not at or not local or not dot or not host or not tld:
        return "***"
    return f"{local[0]}***@{host[0]}***.{tld}"


def _parse_attributes(pairs: Sequence[str]) -> dict[str, str]:
    """Parse repeated `KEY=VALUE` options into a mapping.

    Args:
        pairs: The raw `--set` values.

    Returns:
        The attributes, later keys winning.

    Raises:
        UsageError: When a value has no `=` or an empty key.
    """
    attributes: dict[str, str] = {}
    for pair in pairs:
        key, equals, value = pair.partition("=")
        if not equals or not key.strip():
            msg = f"--set takes KEY=VALUE, got {pair!r}"
            raise UsageError(msg)
        attributes[key.strip()] = value
    return attributes


def _add_endpoint_options(parser: argparse.ArgumentParser) -> None:
    """Add the endpoint, region and prefix options the writing commands share.

    Args:
        parser: The subcommand parser.
    """
    parser.add_argument(
        "--endpoint-url",
        default=os.environ.get(ENDPOINT_ENV),
        help=f"local DynamoDB endpoint; defaults to ${ENDPOINT_ENV}, and is required",
    )
    parser.add_argument("--region", default=None, help="AWS region; defaults to boto3's own resolution")
    parser.add_argument(
        "--prefix",
        default=os.environ.get(PREFIX_ENV, ""),
        help=f"physical table name prefix; defaults to ${PREFIX_ENV}, else none",
    )
    parser.add_argument(
        "--identity-prefix",
        default=None,
        help="prefix of the identity tables when it differs from --prefix",
    )


def _add_specs_option(parser: argparse.ArgumentParser, *, required: bool) -> None:
    """Add the repeatable `--specs` and its `--import-path`.

    Args:
        parser: The subcommand parser.
        required: Whether at least one `--specs` must be given.
    """
    parser.add_argument(
        "--specs",
        action="append",
        default=[],
        required=required,
        metavar="MODULE:ATTR",
        help="the product's TableSpec list; repeatable",
    )
    parser.add_argument(
        "--import-path",
        default=".",
        help="directory put first on sys.path to import --specs from; defaults to the current one",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the `webbpulse-tables` command surface.

    Returns:
        The parser, with one subcommand per action.
    """
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Create local DynamoDB tables, export them for Terraform, and seed the local e2e user.",
        epilog=(
            f"exit codes: {EXIT_OK} ok, {EXIT_FAILED} DynamoDB error, {EXIT_USAGE} usage, "
            f"{EXIT_REFUSED} endpoint refused, {EXIT_STALE} exported file out of date"
        ),
    )
    actions = parser.add_subparsers(
        dest="action", required=True, metavar=f"{{{CREATE_LOCAL},{EXPORT_JSON},{SEED_USER}}}"
    )

    create = actions.add_parser(CREATE_LOCAL, help="create missing tables and their TTL in a local DynamoDB")
    _add_specs_option(create, required=True)
    _add_endpoint_options(create)
    create.add_argument("--no-identity", action="store_true", help="skip the identity package's tables")

    export = actions.add_parser(EXPORT_JSON, help="write the table definitions Terraform reads")
    _add_specs_option(export, required=True)
    export.add_argument("--out", required=True, type=Path, help="the JSON file to write")
    export.add_argument("--check", action="store_true", help="write nothing; fail when --out is out of date")
    export.add_argument(
        "--no-stream-view-type",
        action="store_true",
        help="leave stream_view_type out, for a Terraform module that does not read it",
    )

    seed = actions.add_parser(SEED_USER, help="create or update a verified user with a password in a local stack")
    _add_endpoint_options(seed)
    seed.add_argument(
        "--email",
        default=os.environ.get(EMAIL_ENV, ""),
        help=f"the address to sign in with; defaults to ${EMAIL_ENV}",
    )
    seed.add_argument(
        "--password-env",
        default=PASSWORD_ENV,
        help=f"the environment variable holding the password; defaults to {PASSWORD_ENV}",
    )
    seed.add_argument("--admin", action="store_true", help="make the user an admin")
    seed.add_argument(
        "--set",
        dest="attributes",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="an extra string attribute on the users row; repeatable",
    )
    return parser


def _import_specs(references: Sequence[str], import_path: str) -> tuple[TableSpec, ...]:
    """Load and merge every `--specs` reference, importing from `import_path` first.

    Args:
        references: The `module:ATTR` references.
        import_path: The directory to put first on `sys.path`.

    Returns:
        The merged specs.
    """
    resolved = str(Path(import_path).resolve())
    if resolved not in sys.path:
        sys.path.insert(0, resolved)
    return merge_specs(load_specs(reference) for reference in references)


def _local_client(endpoint_url: str, region_name: str | None) -> DynamoDBClient:
    """A DynamoDB client for a local endpoint.

    Args:
        endpoint_url: The checked local endpoint.
        region_name: The region, or `None` for boto3's own resolution.

    Returns:
        The client behind the package's cached resource for that endpoint.

    Raises:
        UsageError: When boto3 resolves no region.
    """
    from botocore.exceptions import NoRegionError  # noqa: PLC0415

    try:
        return TableResolver(region_name=region_name, endpoint_url=endpoint_url).client
    except NoRegionError:
        msg = "no AWS region resolved; pass --region or set AWS_REGION"
        raise UsageError(msg) from None


def _run_create(args: argparse.Namespace, stdout: IO[str], stderr: IO[str]) -> int:
    """Run `create-local`.

    Args:
        args: The parsed arguments.
        stdout: Where each created table's name goes.
        stderr: Where the summary goes.

    Returns:
        `EXIT_OK`.
    """
    endpoint = require_local_endpoint(args.endpoint_url)
    specs = _import_specs(args.specs, args.import_path)
    client = _local_client(endpoint, args.region)
    created = create_local_tables(
        client,
        specs,
        args.prefix,
        identity_prefix=args.identity_prefix,
        include_identity=not args.no_identity,
    )
    for name in created:
        print(name, file=stdout)
    print(f"created {len(created)} table(s) at {endpoint}; existing tables kept, TTL converged", file=stderr)
    return EXIT_OK


def _run_export(args: argparse.Namespace, stderr: IO[str]) -> int:
    """Run `export-json`.

    Args:
        args: The parsed arguments.
        stderr: Where the outcome goes.

    Returns:
        `EXIT_OK`, or `EXIT_STALE` when `--check` finds the file out of date.
    """
    specs = _import_specs(args.specs, args.import_path)
    rendered = render_table_definitions(specs, include_stream=not args.no_stream_view_type)
    out: Path = args.out
    if args.check:
        current = out.read_text(encoding="utf-8") if out.is_file() else None
        if current != rendered:
            print(f"{out} is out of date; run {PROG} {EXPORT_JSON} without --check", file=stderr)
            return EXIT_STALE
        print(f"{out} is up to date ({len(specs)} table(s))", file=stderr)
        return EXIT_OK
    out.write_text(rendered, encoding="utf-8")
    print(f"wrote {out} ({len(specs)} table(s), {len(rendered.encode('utf-8'))} bytes)", file=stderr)
    return EXIT_OK


def _run_seed(args: argparse.Namespace, stdout: IO[str], stderr: IO[str]) -> int:
    """Run `seed-user`.

    Args:
        args: The parsed arguments.
        stdout: Where the user id goes.
        stderr: Where the summary goes, with the address masked.

    Returns:
        `EXIT_OK`.

    Raises:
        UsageError: When the password variable is unset.
    """
    endpoint = require_local_endpoint(args.endpoint_url)
    password = os.environ.get(args.password_env, "")
    if not password:
        msg = f"{args.password_env} is not set; the password is read from the environment only"
        raise UsageError(msg)
    seeded = seed_user(
        args.email,
        password,
        endpoint_url=endpoint,
        prefix=args.prefix,
        identity_prefix=args.identity_prefix,
        region_name=args.region,
        admin=args.admin,
        attributes=_parse_attributes(args.attributes),
    )
    print(seeded.user_id, file=stdout)
    verb = "created" if seeded.created else "updated"
    role = "admin" if args.admin else "user"
    print(f"{verb} {role} {mask_email(args.email)} at {endpoint}", file=stderr)
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    """Run the CLI and return its exit code.

    Args:
        argv: The arguments, or `None` for `sys.argv[1:]`.
        stdout: Where data goes, or `None` for `sys.stdout`.
        stderr: Where diagnostics go, or `None` for `sys.stderr`.

    Returns:
        One of the `EXIT_*` codes.
    """
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    args = build_parser().parse_args(argv)
    commands: dict[str, Callable[[], int]] = {
        CREATE_LOCAL: lambda: _run_create(args, out, err),
        EXPORT_JSON: lambda: _run_export(args, err),
        SEED_USER: lambda: _run_seed(args, out, err),
    }
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        print(f"{PROG}: needs boto3; install webbpulse[dynamodb]", file=err)
        return EXIT_FAILED
    try:
        return commands[args.action]()
    except TablesToolError as exc:
        print(f"{PROG}: {exc}", file=err)
        return exc.exit_code
    except (BotoCoreError, ClientError) as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
