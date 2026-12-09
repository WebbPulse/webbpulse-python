"""Tests for `webbpulse.tenancy.core`: ids, keys, the role matrix and the vendoring contract."""

from __future__ import annotations

import ast
import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from webbpulse.tenancy import core
from webbpulse.tenancy.core import (
    ORG_PERMISSIONS,
    ORG_ROLES,
    ORG_STATUSES,
    ROLE_PERMISSIONS,
    SUSPENDED_ORG_PERMISSIONS,
    Forbidden,
    InvalidOrgId,
    InvalidSlug,
    LastOwnerError,
    Membership,
    Org,
    OrgContext,
    OrgId,
    OrgPermission,
    OrgRole,
    OrgStatus,
    assert_not_last_owner,
    can_in_org,
    new_org_id,
    org_key_prefix,
    org_s3_prefix,
    parse_org_id,
    partition_key,
    require_permission,
    validate_slug,
)

CORE_PATH = Path(core.__file__)
NOW = datetime(2026, 12, 9, tzinfo=UTC)
ORG_ID = OrgId("01JF0000000000000000000000")

EXPECTED_MATRIX: dict[OrgRole, set[OrgPermission]] = {
    "owner": set(ORG_PERMISSIONS),
    "admin": set(ORG_PERMISSIONS) - {"org:delete", "billing:manage"},
    "billing": {"org:read", "members:read", "billing:read", "billing:manage"},
    "member": {"org:read", "members:read", "billing:read", "data:read", "data:write"},
    "viewer": {"org:read", "members:read", "data:read"},
}


def make_org(status: str = "active") -> Org:
    """An org with fixed identifiers."""
    return Org.model_validate({"org_id": ORG_ID, "slug": "acme", "name": "Acme", "status": status, "created_at": NOW})


def member(user_id: str, role: OrgRole, org_id: OrgId = ORG_ID) -> Membership:
    """A membership in the fixed org."""
    return Membership(org_id=org_id, user_id=user_id, role=role, created_at=NOW)


def test_core_imports_only_the_standard_library_and_pydantic() -> None:
    """Omnissiah vendors core.py verbatim, so it may import nothing else."""
    tree = ast.parse(CORE_PATH.read_text())
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "core.py must not use relative imports"
            assert node.module is not None
            roots.add(node.module.split(".")[0])
    foreign = {root for root in roots if root not in sys.stdlib_module_names and root != "pydantic"}
    assert foreign == set()


def test_core_loads_standalone_outside_the_package() -> None:
    """A verbatim copy of core.py imports and works with no webbpulse package around it."""
    spec = importlib.util.spec_from_file_location("vendored_tenancy_core", CORE_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        assert module.parse_org_id(module.new_org_id()) is not None
    finally:
        del sys.modules[spec.name]


def test_role_matrix_matches_the_interface() -> None:
    """Every role grants exactly the permissions section 7 of the interface lists."""
    assert set(ROLE_PERMISSIONS) == set(ORG_ROLES)
    assert {role: set(perms) for role, perms in ROLE_PERMISSIONS.items()} == EXPECTED_MATRIX


def test_new_org_id_is_a_canonical_time_ordered_ulid() -> None:
    """Generated ids parse, have 26 characters and sort by creation time."""
    earlier = new_org_id(datetime(2026, 1, 1, tzinfo=UTC))
    later = new_org_id(datetime(2026, 6, 1, tzinfo=UTC))
    assert len(earlier) == 26
    assert parse_org_id(earlier) == earlier
    assert earlier < later


@pytest.mark.parametrize(
    "value",
    ["", "01jf0000000000000000000000", "81JF0000000000000000000000", "01JF000000000000000000000I", "01JF", 42],
)
def test_parse_org_id_refuses_non_canonical_values(value: object) -> None:
    """Lowercase, overflowing, ambiguous-letter, short and non-string values are refused."""
    with pytest.raises(InvalidOrgId):
        parse_org_id(value)


@pytest.mark.parametrize("value", ["acme", "a1b", "acme-corp", "a" * 40])
def test_validate_slug_accepts_valid_slugs(value: str) -> None:
    """Lowercase slugs of 3 to 40 characters with inner hyphens pass unchanged."""
    assert validate_slug(value) == value


@pytest.mark.parametrize("value", ["ab", "-acme", "acme-", "Acme", "ac_me", "a" * 41, None])
def test_validate_slug_refuses_invalid_slugs(value: object) -> None:
    """Short, edge-hyphenated, uppercase, underscored, long and non-string slugs are refused."""
    with pytest.raises(InvalidSlug):
        validate_slug(value)


def test_partition_key_leads_with_the_org_id() -> None:
    """Keys are `<org_id>#<ENTITY>[#parent...]`."""
    assert partition_key(ORG_ID, "WORKSPACE") == f"{ORG_ID}#WORKSPACE"
    assert partition_key(ORG_ID, "RUN", "ws-1") == f"{ORG_ID}#RUN#ws-1"
    assert org_key_prefix(ORG_ID) == f"{ORG_ID}#"
    assert org_s3_prefix(ORG_ID) == f"orgs/{ORG_ID}/"


@pytest.mark.parametrize(("entity", "parts"), [("workspace", ()), ("RUN", ("a#b",)), ("RUN", ("",))])
def test_partition_key_refuses_malformed_entities_and_parts(entity: str, parts: tuple[str, ...]) -> None:
    """Lowercase entities and parts that are empty or carry the delimiter are refused."""
    with pytest.raises(ValueError):
        partition_key(ORG_ID, entity, *parts)


def test_partition_key_refuses_an_invalid_org_id() -> None:
    """A key cannot be built for an org id that is not a canonical ULID."""
    with pytest.raises(InvalidOrgId):
        partition_key(OrgId("other"), "WORKSPACE")


def test_org_model_validates_ids_and_defaults_to_a_pooled_key() -> None:
    """An org refuses a bad id or slug, defaults to a pooled key and holds no key ARN."""
    org = make_org()
    assert (org.key_mode, org.kek_version) == ("pooled", None)
    assert not any("kms" in name or "arn" in name for name in Org.model_fields)
    assert make_org().model_copy(update={"kek_version": 2}).kek_version == 2
    with pytest.raises(ValidationError):
        Org.model_validate({**org.model_dump(), "kms_key_arn": "arn:aws:kms:us-east-1:1:key/x"})
    with pytest.raises(ValidationError):
        Org.model_validate({**org.model_dump(), "kek_version": 0})
    with pytest.raises(ValidationError):
        Org.model_validate({**org.model_dump(), "key_mode": "per-org"})
    with pytest.raises(ValidationError):
        Org.model_validate({"org_id": "bad", "slug": "acme", "name": "A", "status": "active", "created_at": NOW})
    with pytest.raises(ValidationError):
        Org.model_validate({"org_id": ORG_ID, "slug": "A", "name": "A", "status": "active", "created_at": NOW})


@pytest.mark.parametrize("role", ORG_ROLES)
def test_require_permission_follows_the_matrix(role: OrgRole) -> None:
    """Granted permissions pass and the rest raise `Forbidden` naming the permission."""
    ctx = OrgContext(org=make_org(), user_id="u1", role=role)
    assert ctx.org_id == ORG_ID
    for permission in ORG_PERMISSIONS:
        if permission in EXPECTED_MATRIX[role]:
            require_permission(ctx, permission)
        else:
            with pytest.raises(Forbidden) as caught:
                require_permission(ctx, permission)
            assert caught.value.permission == permission


def test_suspended_permissions_match_the_typescript_package() -> None:
    """A suspended org keeps the reads and `billing:manage`, as `@webbpulse/tenancy` does."""
    assert {"org:read", "members:read", "billing:read", "billing:manage", "data:read"} == SUSPENDED_ORG_PERMISSIONS


@pytest.mark.parametrize("status", ORG_STATUSES)
@pytest.mark.parametrize("role", ORG_ROLES)
def test_can_in_org_narrows_the_role_by_status(role: OrgRole, status: OrgStatus) -> None:
    """Active and pending orgs follow the role, suspended ones narrow it, deleting ones allow nothing."""
    allowed = {permission for permission in ORG_PERMISSIONS if can_in_org(role, status, permission)}
    if status in {"pending", "active"}:
        assert allowed == EXPECTED_MATRIX[role]
    elif status == "suspended":
        assert allowed == EXPECTED_MATRIX[role] & SUSPENDED_ORG_PERMISSIONS
    else:
        assert allowed == set()


def test_only_owner_and_billing_can_manage_billing_in_a_suspended_org() -> None:
    """The roles that may pay to lift a suspension are exactly owner and billing."""
    assert {role for role in ORG_ROLES if can_in_org(role, "suspended", "billing:manage")} == {"owner", "billing"}


def test_last_owner_cannot_be_demoted_or_removed() -> None:
    """Demoting or removing the only owner raises, and a second owner lifts the guard."""
    sole = [member("u1", "owner"), member("u2", "member")]
    with pytest.raises(LastOwnerError):
        assert_not_last_owner(sole, member("u1", "admin"))
    with pytest.raises(LastOwnerError):
        assert_not_last_owner(sole, member("u1", "owner"), remove=True)
    assert_not_last_owner(sole, member("u2", "admin"))
    assert_not_last_owner(sole, member("u2", "owner"))
    two = [*sole, member("u3", "owner")]
    assert_not_last_owner(two, member("u1", "viewer"))
    assert_not_last_owner(two, member("u1", "owner"), remove=True)


def test_last_owner_ignores_owners_of_other_orgs() -> None:
    """An owner of another org does not count toward this org's owners."""
    other = OrgId("01JF0000000000000000000001")
    members = [member("u1", "owner"), member("u9", "owner", org_id=other)]
    with pytest.raises(LastOwnerError):
        assert_not_last_owner(members, member("u1", "member"))
