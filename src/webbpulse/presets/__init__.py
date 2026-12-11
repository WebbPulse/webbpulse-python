"""`webbpulse-presets`: vendor the WebbPulse ruff and pyright presets into a repository.

The org Python standard is ruff starting from `ALL` with the Google docstring convention, and
pyright at `standard`. This package ships both presets as package data. A consumer vendors
them byte-for-byte as `.webbpulse/ruff.toml` and `.webbpulse/pyrightconfig.json`, extends
them from its own configs, and records the webbpulse version in `.github/standards.toml`
under `[presets] python`. The shared Standards check fails when a vendored copy drifts from
the preset published at that version.

    uvx --from webbpulse webbpulse-presets sync
    uvx --from webbpulse webbpulse-presets check

`sync` writes a missing copy and leaves an identical one alone. It refuses to overwrite a
copy that differs from this version's preset unless `--force` is given, so a hand edit is
never lost silently; pass `--force` when upgrading to a newer preset. `check` changes
nothing and fails when a copy is missing or differs.

The preset's per-file ignores, which give `e2e/` suites the same test idioms as `tests/`, are
written `../**/tests/**` and `../**/e2e/**` because ruff resolves globs in an
extended config from that config's own directory, here `.webbpulse/`.

Diagnostics go to stderr and the per-file report to stdout. The exit codes are the `EXIT_*`
constants.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import IO, TYPE_CHECKING, Final, Literal

if TYPE_CHECKING:
    from collections.abc import Sequence

__all__ = [
    "EXIT_DRIFT",
    "EXIT_OK",
    "PRESET_NAMES",
    "VENDOR_DIRECTORY",
    "Outcome",
    "PresetResult",
    "check",
    "main",
    "preset_bytes",
    "sync",
]

PROG: Final = "webbpulse-presets"
VENDOR_DIRECTORY: Final = ".webbpulse"
PRESET_NAMES: Final = ("ruff.toml", "pyrightconfig.json")
EXIT_OK: Final = 0
EXIT_DRIFT: Final = 1

type Outcome = Literal["written", "unchanged", "overwritten", "refused", "missing", "differs"]


@dataclass(frozen=True, slots=True)
class PresetResult:
    """What happened to one vendored preset.

    Attributes:
        path: The vendored copy's path.
        outcome: `written`, `unchanged` or `overwritten` after a successful sync; `refused`
            when sync left a modified copy alone; `missing` or `differs` from check.
    """

    path: Path
    outcome: Outcome

    @property
    def ok(self) -> bool:
        """Whether this preset is in place and identical to the packaged one."""
        return self.outcome in {"written", "unchanged", "overwritten"}


def preset_bytes(name: str) -> bytes:
    """Read one packaged preset.

    Args:
        name: A member of `PRESET_NAMES`.

    Returns:
        The preset's exact bytes.

    Raises:
        ValueError: If `name` is not a preset.
    """
    if name not in PRESET_NAMES:
        msg = f"unknown preset {name!r}; expected one of {', '.join(PRESET_NAMES)}"
        raise ValueError(msg)
    return resources.files(__name__).joinpath(name).read_bytes()


def _existing(path: Path) -> bytes | None:
    """Read a vendored copy, or None when it is absent.

    Args:
        path: The vendored copy's path.

    Returns:
        Its bytes, or None.
    """
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def sync(root: Path, *, force: bool = False) -> list[PresetResult]:
    """Write every preset into `<root>/.webbpulse/`.

    Args:
        root: The repository, or the project directory whose configs extend the presets.
        force: Overwrite a copy that differs from the packaged preset.

    Returns:
        One result per preset, in `PRESET_NAMES` order.
    """
    directory = root / VENDOR_DIRECTORY
    results: list[PresetResult] = []
    for name in PRESET_NAMES:
        path = directory / name
        wanted = preset_bytes(name)
        current = _existing(path)
        if current == wanted:
            results.append(PresetResult(path, "unchanged"))
            continue
        if current is not None and not force:
            results.append(PresetResult(path, "refused"))
            continue
        directory.mkdir(parents=True, exist_ok=True)
        path.write_bytes(wanted)
        results.append(PresetResult(path, "written" if current is None else "overwritten"))
    return results


def check(root: Path) -> list[PresetResult]:
    """Compare every vendored copy under `<root>/.webbpulse/` with the packaged preset.

    Args:
        root: The repository, or the project directory whose configs extend the presets.

    Returns:
        One result per preset, in `PRESET_NAMES` order: `unchanged`, `missing` or `differs`.
    """
    results: list[PresetResult] = []
    for name in PRESET_NAMES:
        path = root / VENDOR_DIRECTORY / name
        current = _existing(path)
        if current is None:
            results.append(PresetResult(path, "missing"))
        elif current == preset_bytes(name):
            results.append(PresetResult(path, "unchanged"))
        else:
            results.append(PresetResult(path, "differs"))
    return results


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser.

    Returns:
        The parser for `webbpulse-presets`.
    """
    parser = argparse.ArgumentParser(prog=PROG, description="Vendor the WebbPulse ruff and pyright presets.")
    commands = parser.add_subparsers(dest="command", required=True)
    sync_parser = commands.add_parser("sync", help="write the presets into .webbpulse/")
    sync_parser.add_argument("--force", action="store_true", help="overwrite copies that differ from this version")
    check_parser = commands.add_parser("check", help="fail when a vendored copy is missing or differs")
    for sub in (sync_parser, check_parser):
        sub.add_argument("--root", type=Path, default=Path(), help="directory that holds .webbpulse/ (default: .)")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    """Run the CLI.

    Args:
        argv: Arguments after the program name; defaults to `sys.argv[1:]`.
        stdout: Stream for the per-file report.
        stderr: Stream for diagnostics.

    Returns:
        `EXIT_OK` when every preset is in place and identical, otherwise `EXIT_DRIFT`.
    """
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    args = build_parser().parse_args(argv)
    root: Path = args.root
    results = sync(root, force=args.force) if args.command == "sync" else check(root)
    for result in results:
        print(f"{result.outcome} {result.path}", file=out)
    if all(result.ok for result in results):
        return EXIT_OK
    if args.command == "sync":
        print(f"{PROG}: a vendored copy differs from this version's preset; rerun with --force", file=err)
    else:
        print(f"{PROG}: run `{PROG} sync` to vendor this version's presets", file=err)
    return EXIT_DRIFT
