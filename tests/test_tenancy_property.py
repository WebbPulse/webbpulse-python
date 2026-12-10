"""Property tests for the tenancy primitives in `webbpulse.tenancy`.

Org ids, org-scoped keys and the permission matrix are what keeps one tenant's data out of
another's reach, so each is held to its invariant across generated inputs rather than a
handful of examples: ids parse and sort by creation time, a key never escapes its org's
prefix, and no role or org status ever grants more than the shared matrix allows.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from webbpulse.tenancy import (
    ORG_PERMISSIONS,
    ORG_ROLES,
    ORG_STATUSES,
    ROLE_PERMISSIONS,
    SUSPENDED_ORG_PERMISSIONS,
    InvalidOrgId,
    OrgId,
    OrgPermission,
    OrgRole,
    OrgStatus,
    can_in_org,
    new_org_id,
    org_key_prefix,
    org_s3_prefix,
    parse_org_id,
    partition_key,
)

pytestmark = pytest.mark.property

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

moments = st.datetimes(
    min_value=EPOCH.replace(tzinfo=None),
    max_value=datetime(9999, 1, 1, tzinfo=UTC).replace(tzinfo=None),
    timezones=st.just(UTC),
)
org_ids = moments.map(new_org_id)
entities = st.from_regex(r"\A[A-Z][A-Z0-9_]{0,15}\Z")
key_parts = st.text(min_size=1, max_size=20).filter(lambda part: "#" not in part)
roles: st.SearchStrategy[OrgRole] = st.sampled_from(ORG_ROLES)
statuses: st.SearchStrategy[OrgStatus] = st.sampled_from(ORG_STATUSES)
permissions: st.SearchStrategy[OrgPermission] = st.sampled_from(ORG_PERMISSIONS)


@given(moment=moments)
def test_minted_org_ids_parse_as_canonical(moment: datetime) -> None:
    """Every minted org id is accepted by `parse_org_id` unchanged.

    Args:
        moment: The creation time the id records.
    """
    org_id = new_org_id(moment)

    assert len(org_id) == 26
    assert parse_org_id(org_id) == org_id


@given(
    start=st.integers(min_value=0, max_value=2**47),
    gap=st.integers(min_value=2, max_value=2**40),
)
def test_org_ids_sort_by_creation_time(start: int, gap: int) -> None:
    """An org minted later sorts after one minted earlier.

    The gap is at least two milliseconds, so the float conversion inside `new_org_id`
    cannot collapse the two moments into the same millisecond.

    Args:
        start: Milliseconds after the epoch the first org is minted at.
        gap: Milliseconds between the two mints.
    """
    earlier = new_org_id(EPOCH + timedelta(milliseconds=start))
    later = new_org_id(EPOCH + timedelta(milliseconds=start + gap))

    assert earlier < later


@given(org_id=org_ids)
def test_lowercased_org_ids_are_refused(org_id: OrgId) -> None:
    """Only the uppercase spelling of an org id is accepted, so no org has two spellings.

    Args:
        org_id: A canonical org id.
    """
    lowered = org_id.lower()
    assume(lowered != org_id)

    with pytest.raises(InvalidOrgId):
        parse_org_id(lowered)


@given(value=st.one_of(st.none(), st.integers(), st.binary(), st.text(max_size=40)))
def test_parse_org_id_accepts_only_what_it_returns_unchanged(value: object) -> None:
    """`parse_org_id` either refuses a value or returns the very same string.

    Args:
        value: An arbitrary untrusted value.
    """
    try:
        parsed = parse_org_id(value)
    except InvalidOrgId:
        return

    assert isinstance(value, str)
    assert parsed == value
    assert len(parsed) == 26


@given(org_id=org_ids, entity=entities, parts=st.lists(key_parts, max_size=4))
def test_partition_keys_stay_inside_their_org_prefix(org_id: OrgId, entity: str, parts: list[str]) -> None:
    """A partition key starts with its org's prefix and splits back into what built it.

    Args:
        org_id: The org the key belongs to.
        entity: The entity name.
        parts: Parent identifiers, none containing the delimiter.
    """
    key = partition_key(org_id, entity, *parts)

    assert key.startswith(org_key_prefix(org_id))
    assert key.split("#") == [org_id, entity, *parts]


@given(org_id=org_ids, other=org_ids, entity=entities, parts=st.lists(key_parts, max_size=4))
def test_no_key_falls_under_another_orgs_prefix(org_id: OrgId, other: OrgId, entity: str, parts: list[str]) -> None:
    """A key built for one org never matches a different org's key or S3 prefix.

    Args:
        org_id: The org the key belongs to.
        other: A second org.
        entity: The entity name.
        parts: Parent identifiers, none containing the delimiter.
    """
    assume(org_id != other)

    key = partition_key(org_id, entity, *parts)

    assert not key.startswith(org_key_prefix(other))
    assert not org_s3_prefix(org_id).startswith(org_s3_prefix(other))


@given(
    org_id=org_ids,
    entity=entities,
    before=st.text(max_size=10),
    after=st.text(max_size=10),
)
def test_a_part_carrying_the_delimiter_is_refused(org_id: OrgId, entity: str, before: str, after: str) -> None:
    """A caller-supplied part that contains `#` cannot forge a key.

    Args:
        org_id: The org the key belongs to.
        entity: The entity name.
        before: Text ahead of the delimiter.
        after: Text after the delimiter.
    """
    with pytest.raises(ValueError, match="#"):
        partition_key(org_id, entity, f"{before}#{after}")


@given(role=roles, status=statuses, permission=permissions)
def test_can_in_org_never_grants_beyond_the_role(role: OrgRole, status: OrgStatus, permission: OrgPermission) -> None:
    """No org status widens a role, suspension narrows it, and a deleting org allows nothing.

    Args:
        role: The member's role.
        status: The org's status.
        permission: The permission asked for.
    """
    granted = can_in_org(role, status, permission)

    if granted:
        assert permission in ROLE_PERMISSIONS[role]
    if granted and status == "suspended":
        assert permission in SUSPENDED_ORG_PERMISSIONS
    if status in {"deleting", "deleted"}:
        assert not granted
    if status in {"pending", "active"}:
        assert granted == (permission in ROLE_PERMISSIONS[role])
