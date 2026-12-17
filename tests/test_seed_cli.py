"""Tests for `python -m webbpulse.seed`: exit codes, profile import and the report file."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import textwrap
from typing import TYPE_CHECKING, Any

import pytest

from webbpulse.seed.__main__ import EXIT_FAILED, EXIT_OK, EXIT_REFUSED, build_parser, main
from webbpulse.testing import create_table

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

MODULE = "seedcli_plat713"

SOURCE = textwrap.dedent(
    """
    from webbpulse.seed import EntitySpec, Fixed, Profile, SeedItem, SeedJob

    JOB = SeedJob(
        profile=Profile(
            name="cli",
            version=1,
            entities=(
                EntitySpec(type="workspace", count=2),
                EntitySpec(type="issue", parent="workspace", per_parent=Fixed(value=3)),
            ),
        ),
        writers={
            "workspace": lambda entity: [SeedItem(table="main", key={"pk": "WS#" + entity.id})],
            "issue": lambda entity: [SeedItem(table="main", key={"pk": "ISSUE#" + entity.id})],
        },
        manifest_table="main",
        manifest_key={"pk": "SEED#cli"},
        prefix="",
    )
    """
)


@pytest.fixture
def workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A working directory holding the job module, with `GITHUB_STEP_SUMMARY` pointed at a file.

    Yields:
        The directory.
    """
    (tmp_path / f"{MODULE}.py").write_text(SOURCE)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "step-summary.md"))
    yield tmp_path
    sys.modules.pop(MODULE, None)


@pytest.fixture
def staging(dynamodb_resource: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """A moto `main` table and `ENVIRONMENT=staging`."""
    create_table(dynamodb_resource, "main")
    monkeypatch.setenv("ENVIRONMENT", "staging")


def _main(*argv: str) -> tuple[int, str]:
    """Run the CLI in-process.

    Args:
        argv: The arguments.

    Returns:
        The exit code and stderr.
    """
    err = io.StringIO()
    code = main(list(argv), stderr=err)
    return code, err.getvalue()


def test_success_prints_one_line_and_writes_no_file_by_default(workdir: Path, staging: None) -> None:
    """A seed exits 0, prints one summary line, and writes nothing without `--report`."""
    code, err = _main("--profile", f"{MODULE}:JOB")
    assert code == EXIT_OK
    assert err.count("\n") == 1
    assert "seeded" in err
    assert "written 8" in err
    assert sorted(path.name for path in workdir.iterdir() if path.suffix == ".md") == []


def test_report_flag_writes_markdown_and_never_the_step_summary(workdir: Path, staging: None) -> None:
    """`--report` writes the Markdown report to the path and leaves `GITHUB_STEP_SUMMARY` alone."""
    target = workdir / "seed-report.md"
    code, _ = _main("--profile", f"{MODULE}:JOB", "--report", str(target))
    assert code == EXIT_OK
    text = target.read_text()
    assert "`cli` v1" in text
    assert "| **Total** | | 8 | 8 | 0 |" in text
    assert not (workdir / "step-summary.md").exists()


def test_noop_and_dry_run_exit_zero(workdir: Path, staging: None) -> None:
    """A dry run and a no-op rerun both succeed."""
    dry, err = _main("--profile", f"{MODULE}:JOB", "--dry-run")
    assert dry == EXIT_OK
    assert "planned" in err
    assert _main("--profile", f"{MODULE}:JOB")[0] == EXIT_OK
    again, err = _main("--profile", f"{MODULE}:JOB")
    assert again == EXIT_OK
    assert "up_to_date" in err


@pytest.mark.parametrize("environment", [None, "production", "dev"])
def test_guard_refusal_exits_two(workdir: Path, monkeypatch: pytest.MonkeyPatch, environment: str | None) -> None:
    """An unset, production or unknown environment exits 2 and touches no table."""
    if environment is None:
        monkeypatch.delenv("ENVIRONMENT", raising=False)
    else:
        monkeypatch.setenv("ENVIRONMENT", environment)
    code, err = _main("--profile", f"{MODULE}:JOB")
    assert code == EXIT_REFUSED
    assert "refused" in err


@pytest.mark.parametrize(
    "argv",
    [
        (),
        ("--profile", f"{MODULE}.py"),
        ("--profile", f"{MODULE}.py:JOB"),
        ("--profile", "no_such_module_plat713:JOB"),
        ("--profile", f"{MODULE}:MISSING"),
        ("--bogus",),
    ],
)
def test_other_errors_exit_one(workdir: Path, staging: None, argv: tuple[str, ...]) -> None:
    """Argument errors, file paths and unimportable references exit 1, not the guard's 2."""
    code, err = _main(*argv)
    assert code == EXIT_FAILED
    assert err


def test_a_dynamodb_error_exits_one(workdir: Path, dynamodb_resource: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """An AWS error, here a missing table, exits 1."""
    monkeypatch.setenv("ENVIRONMENT", "staging")
    code, _ = _main("--profile", f"{MODULE}:JOB")
    assert code == EXIT_FAILED


def test_module_entry_point_imports_from_the_working_directory(workdir: Path) -> None:
    """`python -m webbpulse.seed` resolves the profile from the cwd and exits 2 without ENVIRONMENT."""
    environ = {key: value for key, value in os.environ.items() if key != "ENVIRONMENT"}
    result = subprocess.run(
        [sys.executable, "-m", "webbpulse.seed", "--profile", f"{MODULE}:JOB"],
        cwd=workdir,
        env=environ,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == EXIT_REFUSED, result.stderr
    assert "ENVIRONMENT is 'production'" in result.stderr


def test_importing_the_package_and_cli_loads_no_aws_sdk() -> None:
    """`webbpulse.seed` and its CLI module import without boto3 or botocore (the cold-start rule)."""
    probe = (
        "import sys, webbpulse.seed, webbpulse.seed.__main__; "
        "print(sorted(m for m in ('boto3', 'botocore') if m in sys.modules))"
    )
    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True, timeout=60)
    assert result.stdout.strip() == "[]"


def test_help_names_the_aws_profile_for_each_mode() -> None:
    """`--help` says AWS credentials come from `AWS_PROFILE` and names the profile per mode."""
    text = " ".join(build_parser().format_help().split())
    assert "AWS credentials come from AWS_PROFILE" in text
    assert "<Account>/AgentToolkit for --dry-run" in text
    assert "<Account>/AdministratorAccess for a run that writes" in text
