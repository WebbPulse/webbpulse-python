"""Tests for `scripts/build_status_page_zip.py`, the reproducible Lambda zip builder."""

from __future__ import annotations

import base64
import hashlib
import os
import zipfile
from pathlib import Path

from pytest import CaptureFixture, MonkeyPatch

from build_status_page_zip import (
    ZIP_DATE_TIME,
    ZIP_NAME,
    checksums,
    deterministic_zip,
    main,
    prune_tree,
    write_sha256_file,
)

TREE: dict[str, bytes] = {
    "webbpulse/__init__.py": b"VERSION = 1\n",
    "webbpulse/status_page/handler.py": b"def handler(event, context):\n    return event\n",
    "pydantic/main.py": b"class BaseModel: ...\n",
    "aaa_first.py": b"",
}


def _write_tree(root: Path, mtime: int, mode: int) -> None:
    """Write the sample tree with every file stamped with one mtime and one mode.

    Args:
        root: The directory to write into.
        mtime: The modification time, in seconds since the epoch, for every file.
        mode: The permission bits for every file.
    """
    names = list(TREE) if mtime % 2 else list(reversed(TREE))
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(TREE[name])
        path.chmod(mode)
        os.utime(path, (mtime, mtime))


def test_same_contents_with_different_mtimes_and_modes_give_identical_zips(tmp_path: Path) -> None:
    """Rebuilding the same tree later, elsewhere, must reproduce the same bytes and hash."""
    first_tree, second_tree = tmp_path / "one", tmp_path / "two"
    _write_tree(first_tree, mtime=1_000_000_001, mode=0o600)
    _write_tree(second_tree, mtime=1_700_000_000, mode=0o755)
    first_zip, second_zip = tmp_path / "one.zip", tmp_path / "two.zip"

    deterministic_zip(first_tree, first_zip)
    deterministic_zip(second_tree, second_zip)

    assert first_zip.read_bytes() == second_zip.read_bytes()
    assert checksums(first_zip) == checksums(second_zip)


def test_zip_entries_are_sorted_with_fixed_time_and_mode(tmp_path: Path) -> None:
    """Every entry carries the fixed timestamp and 0644, in sorted path order."""
    tree = tmp_path / "tree"
    _write_tree(tree, mtime=1_234_567_890, mode=0o700)
    zip_path = tmp_path / "out.zip"

    deterministic_zip(tree, zip_path)

    with zipfile.ZipFile(zip_path) as archive:
        infos = archive.infolist()
        assert [info.filename for info in infos] == sorted(TREE)
        assert {info.date_time for info in infos} == {ZIP_DATE_TIME}
        assert {info.external_attr >> 16 for info in infos} == {0o100644}
        assert {name: archive.read(name) for name in archive.namelist()} == TREE


def test_checksum_file_uses_sha256sum_format_and_base64_matches(tmp_path: Path) -> None:
    """The `.sha256` file verifies with `sha256sum -c`, and the base64 form is the same digest."""
    zip_path = tmp_path / ZIP_NAME
    zip_path.write_bytes(b"zip bytes")
    digest = hashlib.sha256(b"zip bytes").digest()

    sha_path = write_sha256_file(zip_path)

    assert sha_path.name == f"{ZIP_NAME}.sha256"
    assert sha_path.read_text(encoding="ascii") == f"{digest.hex()}  {ZIP_NAME}\n"
    assert checksums(zip_path).base64 == base64.b64encode(digest).decode("ascii")


def test_prune_removes_machine_specific_install_artifacts(tmp_path: Path) -> None:
    """Bytecode, console scripts and per-install dist-info files go; code and METADATA stay."""
    kept = ["webbpulse/__init__.py", "webbpulse-1.0.dist-info/METADATA", "pydantic/bin/data.txt"]
    removed = [
        "bin/wp-tf",
        ".lock",
        "webbpulse-1.0.dist-info/uv_cache.json",
        "webbpulse/__pycache__/__init__.cpython-313.pyc",
        "pydantic/stray.pyc",
        "webbpulse-1.0.dist-info/RECORD",
        "webbpulse-1.0.dist-info/INSTALLER",
        "webbpulse-1.0.dist-info/REQUESTED",
        "webbpulse-1.0.dist-info/direct_url.json",
    ]
    for name in kept + removed:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")

    prune_tree(tmp_path)

    remaining = sorted(path.relative_to(tmp_path).as_posix() for path in tmp_path.rglob("*") if path.is_file())
    assert remaining == sorted(kept)
    assert not (tmp_path / "webbpulse/__pycache__").exists()


def test_main_skips_with_a_notice_when_status_page_is_absent(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    """A commit without the status_page package builds nothing and reports `built=false`."""
    github_output = tmp_path / "github_output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(github_output))
    output_dir = tmp_path / "out"

    exit_code = main(["--project-dir", str(tmp_path), "--output-dir", str(output_dir)])

    assert exit_code == 0
    assert github_output.read_text(encoding="utf-8") == "built=false\n"
    assert not output_dir.exists()
    assert "::notice title=Status page zip skipped::" in capsys.readouterr().out
