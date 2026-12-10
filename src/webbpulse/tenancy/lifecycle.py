"""Org key provisioning and deletion: the start and the end of an org's KEK.

`provision_org_key` runs at org creation: it provisions the org's KEK and records its
version on the org. `delete_org` runs on an owner's delete request, or thirty days after a
subscription ends: the org goes `deleting`, which closes its export window because a
deleting org resolves to 404, then its KEK is shredded, the org goes `deleted`, and a
best-effort hard delete removes its items and objects. Anything the hard delete misses was
sealed under the shredded KEK and is unreadable once the key store's recovery window passes.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Final

from webbpulse.tenancy.core import (
    AuditSink,
    KekRef,
    OrgDirectory,
    OrgId,
    ShredReceipt,
    parse_org_id,
)

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Awaitable, Callable

    from webbpulse.tenancy.crypto import TenantKeyring

__all__ = [
    "ORG_DELETED_ACTION",
    "delete_org",
    "provision_org_key",
]

ORG_DELETED_ACTION: Final = "org.deleted"
"""The audit action `delete_org` records once the org's KEK is shredded."""

_log = logging.getLogger(__name__)


async def provision_org_key(org_id: OrgId, *, directory: OrgDirectory, keyring: TenantKeyring) -> KekRef:
    """Provision the org's KEK and record its version on the org. Idempotent.

    Args:
        org_id: The org, just created.
        directory: The org directory.
        keyring: The product's keyring.

    Returns:
        The org's latest KEK.

    Raises:
        InvalidOrgId: When `org_id` is not a canonical ULID.
        OrgNotFound: When the org is absent or deleted.
    """
    org_id = parse_org_id(org_id)
    ref = await keyring.ensure_org_key(org_id)
    await directory.set_kek_version(org_id, ref.version)
    return ref


async def delete_org(
    org_id: OrgId,
    *,
    directory: OrgDirectory,
    keyring: TenantKeyring,
    purge: Callable[[OrgId], Awaitable[None]],
    audit: AuditSink,
    actor: str = "system",
) -> ShredReceipt:
    """Delete an org: close it, shred its KEK, mark it deleted, then hard-delete its data.

    A retry after a failure part way through resumes: an org left `deleting` can be
    deleted again, and shredding an org with no KEK left deletes nothing.

    Args:
        org_id: The org.
        directory: The org directory.
        keyring: The product's keyring.
        purge: Hard-deletes the org's items and objects. Best effort: a failure is
            logged, not raised, because the shred has already made the data unreadable.
        audit: Where the deletion is recorded.
        actor: Who asked for the deletion, for the audit event.

    Returns:
        The shred receipt.

    Raises:
        InvalidOrgId: When `org_id` is not a canonical ULID.
        OrgNotFound: When the org is absent or already deleted.
    """
    org_id = parse_org_id(org_id)
    await directory.set_status(org_id, "deleting")
    receipt = await keyring.shred(org_id)
    await directory.set_status(org_id, "deleted")
    await audit.emit(
        org_id,
        actor=actor,
        action=ORG_DELETED_ACTION,
        target=org_id,
        detail={
            "versions_deleted": str(receipt.versions_deleted),
            "shredded_at": receipt.shredded_at.isoformat(),
            "unrecoverable_by": receipt.unrecoverable_by.isoformat(),
        },
    )
    try:
        await purge(org_id)
    except Exception as exc:
        _log.warning("Hard delete of shredded org %s failed: %s", org_id, type(exc).__name__)
    return receipt
