"""Tests for the packaged ruff and pyright presets and the `webbpulse-presets` CLI."""

from __future__ import annotations

import io
import json
import tomllib
from pathlib import Path

import pytest

from webbpulse import presets

SOURCE = Path(presets.__file__).parent


def run(*argv: str) -> tuple[int, str, str]:
    """Run the CLI and capture its exit code, stdout and stderr."""
    out, err = io.StringIO(), io.StringIO()
    code = presets.main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def test_ruff_preset_selects_all_with_the_google_convention() -> None:
    config = tomllib.loads(presets.preset_bytes("ruff.toml").decode())
    assert config["lint"]["select"] == ["ALL"]
    assert config["lint"]["pydocstyle"]["convention"] == "google"
    assert set(config["lint"]["ignore"]) == {"COM812", "CPY001", "ISC001"}
    assert "ERA001" not in config["lint"]["ignore"]


def test_ruff_preset_per_file_ignores_reach_out_of_the_vendor_directory() -> None:
    per_file = tomllib.loads(presets.preset_bytes("ruff.toml").decode())["lint"]["per-file-ignores"]
    assert set(per_file) == {"../**/tests/**", "../**/e2e/**", "../**/scripts/**"}
    assert set(per_file["../**/tests/**"]) == {"ANN", "D", "INP001", "PLR2004", "S101", "SLF001"}
    assert per_file["../**/e2e/**"] == per_file["../**/tests/**"]
    assert set(per_file["../**/scripts/**"]) == {"INP001", "T201"}


def test_pyright_preset_is_standard_on_python_3_13() -> None:
    config = json.loads(presets.preset_bytes("pyrightconfig.json"))
    assert config == {
        "typeCheckingMode": "standard",
        "pythonVersion": "3.13",
        "reportUnnecessaryTypeIgnoreComment": "error",
    }


def test_preset_bytes_refuses_an_unknown_name() -> None:
    with pytest.raises(ValueError, match="unknown preset"):
        presets.preset_bytes("mypy.ini")


def test_sync_writes_byte_identical_copies(tmp_path: Path) -> None:
    code, out, err = run("sync", "--root", str(tmp_path))
    assert (code, err) == (presets.EXIT_OK, "")
    for name in presets.PRESET_NAMES:
        assert (tmp_path / ".webbpulse" / name).read_bytes() == (SOURCE / name).read_bytes()
        assert f"written {tmp_path / '.webbpulse' / name}" in out


def test_sync_is_idempotent(tmp_path: Path) -> None:
    presets.sync(tmp_path)
    results = presets.sync(tmp_path)
    assert [r.outcome for r in results] == ["unchanged", "unchanged"]


def test_sync_refuses_to_overwrite_a_modified_copy(tmp_path: Path) -> None:
    presets.sync(tmp_path)
    edited = tmp_path / ".webbpulse" / "ruff.toml"
    edited.write_text('[lint]\nselect = ["E"]\n')
    code, out, err = run("sync", "--root", str(tmp_path))
    assert code == presets.EXIT_DRIFT
    assert f"refused {edited}" in out
    assert "--force" in err
    assert edited.read_text() == '[lint]\nselect = ["E"]\n'


def test_sync_force_overwrites_a_modified_copy(tmp_path: Path) -> None:
    presets.sync(tmp_path)
    edited = tmp_path / ".webbpulse" / "pyrightconfig.json"
    edited.write_text("{}")
    code, out, _ = run("sync", "--force", "--root", str(tmp_path))
    assert code == presets.EXIT_OK
    assert f"overwritten {edited}" in out
    assert edited.read_bytes() == presets.preset_bytes("pyrightconfig.json")


def test_check_passes_on_identical_copies(tmp_path: Path) -> None:
    presets.sync(tmp_path)
    assert run("check", "--root", str(tmp_path))[0] == presets.EXIT_OK


def test_check_fails_on_a_missing_or_modified_copy_without_writing(tmp_path: Path) -> None:
    code, out, err = run("check", "--root", str(tmp_path))
    assert code == presets.EXIT_DRIFT
    assert out.count("missing ") == len(presets.PRESET_NAMES)
    assert "sync" in err
    assert not (tmp_path / ".webbpulse").exists()
    presets.sync(tmp_path)
    (tmp_path / ".webbpulse" / "ruff.toml").write_text("")
    results = presets.check(tmp_path)
    assert [r.outcome for r in results] == ["differs", "unchanged"]
