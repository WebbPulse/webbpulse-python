"""`python -m webbpulse.seed --profile module:obj [--dry-run] [--report PATH]`.

Exit codes: `EXIT_OK` (0) on success, a no-op and a dry run included; `EXIT_REFUSED` (2)
when the production guard refuses; `EXIT_FAILED` (1) for anything else, argument errors
included. One summary line always goes to stderr. `--report PATH` also writes the Markdown
report there; nothing is written to `GITHUB_STEP_SUMMARY`.

`--profile` names the SeedJob, not an AWS profile; AWS credentials come from the SDK's
chain, so choose them with `AWS_PROFILE`. Use the staging account's read-only
`<Account>/AgentToolkit` profile for `--dry-run` and its `<Account>/AdministratorAccess`
profile only for a run that writes:

    AWS_PROFILE=CarModPicker-Staging/AgentToolkit python -m webbpulse.seed --profile app.seed:JOB --dry-run
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import IO, TYPE_CHECKING, Final, NoReturn

from webbpulse.dynamodb import DynamoError
from webbpulse.seed._engine import load_job, run
from webbpulse.seed._model import SeedError, SeedRefused

if TYPE_CHECKING:
    from collections.abc import Sequence

PROG: Final = "python -m webbpulse.seed"

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_REFUSED: Final = 2


class _UsageError(Exception):
    """The arguments did not parse."""


class _Parser(argparse.ArgumentParser):
    """An argument parser that raises instead of exiting 2, which is the guard's code."""

    def error(self, message: str) -> NoReturn:
        """Raise the parse error for `main` to report.

        Args:
            message: argparse's message.

        Raises:
            _UsageError: Always.
        """
        raise _UsageError(message)


def build_parser() -> argparse.ArgumentParser:
    """The CLI's argument parser.

    Returns:
        The parser.
    """
    parser = _Parser(
        prog=PROG,
        description="Seed a declared data profile into DynamoDB, writing only what is missing.",
        epilog=(
            "AWS credentials come from AWS_PROFILE: <Account>/AgentToolkit for --dry-run, "
            "<Account>/AdministratorAccess for a run that writes."
        ),
    )
    parser.add_argument("--profile", required=True, help="the SeedJob to run, as module:obj")
    parser.add_argument("--dry-run", action="store_true", help="read and plan, write nothing")
    parser.add_argument("--report", type=Path, default=None, help="also write the Markdown report to this path")
    return parser


def main(argv: Sequence[str] | None = None, *, stderr: IO[str] | None = None) -> int:
    """Run the CLI and return its exit code.

    Args:
        argv: The arguments, or `None` for `sys.argv[1:]`.
        stderr: Where the summary and diagnostics go, or `None` for `sys.stderr`.

    Returns:
        One of the `EXIT_*` codes.
    """
    err = stderr if stderr is not None else sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except _UsageError as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_FAILED
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:
        print(f"{PROG}: needs boto3; install webbpulse[dynamodb]", file=err)
        return EXIT_FAILED
    try:
        report = run(load_job(args.profile), dry_run=args.dry_run)
        if args.report is not None:
            args.report.write_text(report.to_markdown(), encoding="utf-8")
    except SeedRefused as exc:
        print(f"{PROG}: refused: {exc}", file=err)
        return EXIT_REFUSED
    except (SeedError, DynamoError, BotoCoreError, ClientError, OSError, ValueError) as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_FAILED
    print(report.summary(), file=err)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
