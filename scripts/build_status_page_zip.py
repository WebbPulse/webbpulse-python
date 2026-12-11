"""Build the status-page generator Lambda zip for arm64 and python3.13, reproducibly.

The zip holds the `webbpulse` wheel built from the checkout plus the exact dependency set the
`status-page` extra pins in `uv.lock`, installed as aarch64 manylinux wheels. Lambda loads the
handler `webbpulse.status_page.handler.handler`. Install-time noise that differs between
machines (bytecode caches, console scripts, uv's install lock and cache stamp, `RECORD` and
`direct_url.json`) is removed, and the archive is written with sorted entries, a fixed
timestamp and fixed permissions, so the same commit and lockfile always give the same bytes
and the same `source_code_hash`.

Run it from the repository root: `uv run --no-project python scripts/build_status_page_zip.py`.
A checkout without the status_page package is skipped with a notice rather than failed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

ZIP_NAME: Final[str] = "status_page_generator.zip"
HANDLER_SOURCE: Final[Path] = Path("src/webbpulse/status_page/handler.py")
EXTRA: Final[str] = "status-page"
PYTHON_PLATFORM: Final[str] = "aarch64-manylinux2014"
PYTHON_VERSION: Final[str] = "3.13"
ZIP_DATE_TIME: Final[tuple[int, int, int, int, int, int]] = (1980, 1, 1, 0, 0, 0)
ZIP_FILE_MODE: Final[int] = 0o100644
ZIP_CREATE_SYSTEM_UNIX: Final[int] = 3
ZIP_COMPRESS_LEVEL: Final[int] = 9
PRUNED_TOP_LEVEL: Final[frozenset[str]] = frozenset({"bin", ".lock"})
PRUNED_DIRECTORIES: Final[frozenset[str]] = frozenset({"__pycache__"})
PRUNED_SUFFIXES: Final[frozenset[str]] = frozenset({".pyc", ".pyo"})
PRUNED_DIST_INFO_FILES: Final[frozenset[str]] = frozenset(
    {"RECORD", "INSTALLER", "REQUESTED", "direct_url.json", "uv_cache.json"}
)


@dataclass(frozen=True, slots=True)
class Checksums:
    """The SHA-256 of a built zip in the two encodings its consumers read.

    Attributes:
        hex: The lowercase hex digest, as `sha256sum` prints it.
        base64: The base64 digest, as Terraform's `source_code_hash` expects it.
    """

    hex: str
    base64: str


def checksums(path: Path) -> Checksums:
    """Hash a file with SHA-256.

    Args:
        path: The file to hash.

    Returns:
        The digest in hex and in base64.
    """
    digest = hashlib.sha256(path.read_bytes()).digest()
    return Checksums(hex=digest.hex(), base64=base64.b64encode(digest).decode("ascii"))


def write_sha256_file(zip_path: Path) -> Path:
    """Write a `sha256sum`-format checksum file next to a zip.

    Args:
        zip_path: The zip to hash.

    Returns:
        The path of the written `<zip>.sha256` file.
    """
    sha_path = zip_path.with_name(f"{zip_path.name}.sha256")
    sha_path.write_text(f"{checksums(zip_path).hex}  {zip_path.name}\n", encoding="ascii")
    return sha_path


def prune_tree(root: Path) -> None:
    """Remove install artifacts that vary between machines or that Lambda never reads.

    Args:
        root: The `--target` directory the wheels were installed into.
    """
    for name in PRUNED_TOP_LEVEL:
        path = root / name
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
    for directory in sorted(root.rglob("*"), reverse=True):
        if directory.is_dir() and directory.name in PRUNED_DIRECTORIES:
            shutil.rmtree(directory)
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        in_dist_info = path.parent.name.endswith(".dist-info")
        if path.suffix in PRUNED_SUFFIXES or (in_dist_info and path.name in PRUNED_DIST_INFO_FILES):
            path.unlink()


def deterministic_zip(source: Path, destination: Path) -> None:
    """Zip every file under a directory so that equal contents give equal bytes.

    Entries are sorted by their POSIX path and carry a fixed timestamp, fixed `0644` Unix
    permissions and a fixed compression level, so file mtimes, modes and walk order on the
    building machine do not reach the archive.

    Args:
        source: The directory whose files become the archive's root.
        destination: The zip file to write; it is replaced if it exists.
    """
    files = sorted(
        (path for path in source.rglob("*") if path.is_file()), key=lambda p: p.relative_to(source).as_posix()
    )
    with zipfile.ZipFile(destination, "w") as archive:
        for path in files:
            info = zipfile.ZipInfo(path.relative_to(source).as_posix(), date_time=ZIP_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = ZIP_CREATE_SYSTEM_UNIX
            info.external_attr = ZIP_FILE_MODE << 16
            archive.writestr(info, path.read_bytes(), compresslevel=ZIP_COMPRESS_LEVEL)


def _run(command: Sequence[str], cwd: Path) -> None:
    """Run a build command, echoing it first, and fail on a non-zero exit.

    Args:
        command: The command and its arguments.
        cwd: The directory to run it in.

    Raises:
        subprocess.CalledProcessError: If the command exits non-zero.
    """
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, check=True)


def install_tree(project_dir: Path, target: Path, work_dir: Path) -> None:
    """Install the webbpulse wheel and its locked status-page dependencies into a directory.

    Args:
        project_dir: The repository root holding `pyproject.toml` and `uv.lock`.
        target: The empty directory to install into.
        work_dir: A scratch directory for the exported requirements and the built wheel.

    Raises:
        RuntimeError: If `uv build` does not produce exactly one wheel.
    """
    requirements = work_dir / "requirements.txt"
    wheel_dir = work_dir / "wheel"
    _run(
        [
            "uv",
            "export",
            "--frozen",
            "--no-dev",
            "--no-emit-project",
            "--extra",
            EXTRA,
            "--format",
            "requirements.txt",
            "--output-file",
            str(requirements),
        ],
        project_dir,
    )
    _run(["uv", "build", "--wheel", "--out-dir", str(wheel_dir)], project_dir)
    wheels = sorted(wheel_dir.glob("webbpulse-*.whl"))
    if len(wheels) != 1:
        msg = f"expected one webbpulse wheel in {wheel_dir}, found {len(wheels)}"
        raise RuntimeError(msg)
    platform_args = [
        "--target",
        str(target),
        "--python-platform",
        PYTHON_PLATFORM,
        "--python-version",
        PYTHON_VERSION,
        "--only-binary",
        ":all:",
        "--no-deps",
    ]
    _run(["uv", "pip", "install", *platform_args, "--require-hashes", "-r", str(requirements)], project_dir)
    _run(["uv", "pip", "install", *platform_args, str(wheels[0])], project_dir)


def build(project_dir: Path, output_dir: Path) -> Path:
    """Build the status-page generator zip and its checksum file.

    Args:
        project_dir: The repository root.
        output_dir: The directory to write the zip and `.sha256` file into.

    Returns:
        The path of the written zip.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    zip_path = output_dir / ZIP_NAME
    with tempfile.TemporaryDirectory(prefix="status-page-zip-") as scratch:
        work_dir = Path(scratch)
        target = work_dir / "package"
        target.mkdir()
        install_tree(project_dir, target, work_dir)
        prune_tree(target)
        deterministic_zip(target, zip_path)
    write_sha256_file(zip_path)
    return zip_path


def _write_github_outputs(outputs: dict[str, str]) -> None:
    """Append step outputs to `$GITHUB_OUTPUT` when running in GitHub Actions.

    Args:
        outputs: The output names and values.
    """
    output_file = os.environ.get("GITHUB_OUTPUT")
    if not output_file:
        return
    with Path(output_file).open("a", encoding="utf-8") as handle:
        for name, value in outputs.items():
            handle.write(f"{name}={value}\n")


def main(argv: Sequence[str] | None = None) -> int:
    """Build the zip, or skip with a notice when the checkout has no status_page package.

    Args:
        argv: Command-line arguments; defaults to `sys.argv[1:]`.

    Returns:
        The process exit code.
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--project-dir", type=Path, default=Path.cwd(), help="Repository root.")
    parser.add_argument("--output-dir", type=Path, default=Path("dist/lambda"), help="Where to write the zip.")
    args = parser.parse_args(argv)
    project_dir: Path = args.project_dir.resolve()
    output_dir: Path = args.output_dir.resolve()

    if not (project_dir / HANDLER_SOURCE).is_file():
        print(
            f"::notice title=Status page zip skipped::{HANDLER_SOURCE} is not in this commit, "
            "so there is no status-page generator to build."
        )
        _write_github_outputs({"built": "false"})
        return 0

    zip_path = build(project_dir, output_dir)
    sums = checksums(zip_path)
    print(f"{zip_path.name} sha256 {sums.hex} source_code_hash {sums.base64}")
    _write_github_outputs({"built": "true", "zip": str(zip_path), "sha256": sums.hex, "source-code-hash": sums.base64})
    return 0


if __name__ == "__main__":
    sys.exit(main())
