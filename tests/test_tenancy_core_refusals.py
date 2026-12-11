"""Tests for the org ids and KEK references `webbpulse.tenancy.core` refuses to build."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from webbpulse.tenancy.core import KekRef, OrgId, WrappedKek, new_org_id

ORG = OrgId("01M9CSTD79807C31CYYGK897N9")


def test_a_naive_moment_is_refused_for_a_new_org_id() -> None:
    """An org id records an instant, and a naive datetime names none."""
    with pytest.raises(ValueError, match="requires an aware datetime"):
        new_org_id(datetime(2026, 12, 10, 12, 0))


def test_a_kek_ref_version_below_one_is_refused() -> None:
    """KEK versions count from 1, so 0 can only be a bug."""
    with pytest.raises(ValidationError, match="A KEK version starts at 1"):
        KekRef(org_id=ORG, mode="pooled", version=0, kid=f"kek/{ORG}/0")


def test_a_wrapped_kek_version_below_one_is_refused() -> None:
    """A stored KEK at version 0 could never be named by a key id."""
    with pytest.raises(ValidationError, match="A KEK version starts at 1"):
        WrappedKek(
            org_id=ORG,
            version=0,
            wrapped=b"wrapped",
            cmk_arn="arn:aws:kms:us-west-2:111122223333:key/cmk",
            created_at=datetime(2026, 12, 10, tzinfo=UTC),
        )
