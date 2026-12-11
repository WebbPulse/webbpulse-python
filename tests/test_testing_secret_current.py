"""Tests for the autouse fixture that serves AWSCURRENT to stage-less moto secret reads.

moto moves the AWSCURRENT label on `UpdateSecretVersionStage` but keeps serving the version
it last made current itself, so a read naming no version or stage would miss a `SecretStore`
write. The plugin's fixture is loaded by `tests/conftest.py`, so each test here runs under it.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from typing import Any

import boto3
import pytest
from moto import mock_aws
from moto.secretsmanager.models import SecretsManagerBackend

from webbpulse.ops.config import SecretStore
from webbpulse.testing import serve_current_secret_version

_REGION = "us-west-2"
_NAME = "service/config"


@pytest.fixture
def client(aws_credentials: None) -> Iterator[Any]:
    """A moto Secrets Manager client holding one secret whose value is `{"A": "1"}`."""
    with mock_aws():
        low_level = boto3.client("secretsmanager", region_name=_REGION)
        low_level.create_secret(Name=_NAME, SecretString=json.dumps({"A": "1"}))
        yield low_level


def _stage_less(client: Any) -> dict[str, str]:
    """The secret's value as a read that names no version or stage sees it."""
    value: dict[str, str] = json.loads(client.get_secret_value(SecretId=_NAME)["SecretString"])
    return value


def _current_version(client: Any) -> str:
    """The id of the version that holds the AWSCURRENT label."""
    versions = client.list_secret_version_ids(SecretId=_NAME)["Versions"]
    current: str = next(version["VersionId"] for version in versions if "AWSCURRENT" in version["VersionStages"])
    return current


def test_a_stage_less_read_sees_a_secret_store_write(client: Any) -> None:
    SecretStore(client, _NAME).set_many({"B": "2"})

    assert _stage_less(client) == {"A": "1", "B": "2"}


def test_a_stage_less_read_follows_a_label_moved_by_hand(client: Any) -> None:
    base = _current_version(client)
    pending = client.put_secret_value(
        SecretId=_NAME, SecretString=json.dumps({"C": "3"}), VersionStages=["AWSPENDING"]
    )["VersionId"]

    client.update_secret_version_stage(
        SecretId=_NAME, VersionStage="AWSCURRENT", MoveToVersionId=pending, RemoveFromVersionId=base
    )

    assert _stage_less(client) == {"C": "3"}


def test_moving_another_label_leaves_the_served_version_alone(client: Any) -> None:
    pending = client.put_secret_value(
        SecretId=_NAME, SecretString=json.dumps({"C": "3"}), VersionStages=["AWSPENDING"]
    )["VersionId"]

    client.update_secret_version_stage(SecretId=_NAME, VersionStage="AWSPENDING", RemoveFromVersionId=pending)

    assert _stage_less(client) == {"A": "1"}


def test_removing_the_current_label_outright_leaves_the_served_version_alone(client: Any) -> None:
    client.update_secret_version_stage(
        SecretId=_NAME, VersionStage="AWSCURRENT", RemoveFromVersionId=_current_version(client)
    )

    assert _stage_less(client) == {"A": "1"}


def test_the_patch_installs_when_moto_is_present() -> None:
    patcher = pytest.MonkeyPatch()
    try:
        assert serve_current_secret_version(patcher) is True
    finally:
        patcher.undo()


def test_the_patch_does_nothing_without_moto(monkeypatch: pytest.MonkeyPatch) -> None:
    original = SecretsManagerBackend.update_secret_version_stage
    with monkeypatch.context() as scoped:
        scoped.setitem(sys.modules, "moto.secretsmanager.models", None)
        patcher = pytest.MonkeyPatch()
        assert serve_current_secret_version(patcher) is False
        patcher.undo()
    assert SecretsManagerBackend.update_secret_version_stage is original
