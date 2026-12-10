"""FastAPI routes an operator uses to suspend and unsuspend an org by hand.

`abuse_admin_router` serves `POST /admin/orgs/{org_id}/suspend` and
`POST /admin/orgs/{org_id}/unsuspend` over a `SuspensionService`. The product supplies the
operator dependency, which authenticates the caller as an operator, refuses anyone else, and
answers the `AuditActor` each change is recorded under.

Import this module directly; `webbpulse.abuse` does not import FastAPI.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Final

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from webbpulse.abuse.suspension import MAX_REASON_LENGTH, SuspensionChange, SuspensionConflict, SuspensionService
from webbpulse.audit import AuditActor
from webbpulse.messages import conflict, not_found
from webbpulse.tenancy.core import InvalidOrgId, OrgId, OrgNotFound, OrgStatus, parse_org_id

__all__ = [
    "ORG_NOT_FOUND_ERROR_CODE",
    "SUSPENSION_CONFLICT_ERROR_CODE",
    "SuspensionRequest",
    "SuspensionResponse",
    "abuse_admin_router",
]

ORG_NOT_FOUND_ERROR_CODE: Final = "org_not_found"
"""The error code of the 404 for an org id that is malformed, absent or deleted."""

SUSPENSION_CONFLICT_ERROR_CODE: Final = "suspension_conflict"
"""The error code of the 409 for an org whose status the transition cannot leave."""


class SuspensionRequest(BaseModel):
    """The body of a suspend or unsuspend: why the operator is doing it."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=MAX_REASON_LENGTH, pattern=r"\S")


class SuspensionResponse(BaseModel):
    """The org's status after the call, and whether the call changed it."""

    org_id: str
    status: OrgStatus
    previous_status: OrgStatus
    changed: bool
    reason: str

    @classmethod
    def of(cls, change: SuspensionChange) -> SuspensionResponse:
        """The response for one change.

        Args:
            change: The change the service made.

        Returns:
            The response body.
        """
        return cls(
            org_id=change.org.org_id,
            status=change.org.status,
            previous_status=change.previous_status,
            changed=change.changed,
            reason=change.reason,
        )


def _refusal(status: int, message: str, error_code: str) -> HTTPException:
    """An `HTTPException` with the shared `{message, error_code}` detail."""
    return HTTPException(status_code=status, detail={"message": message, "error_code": error_code})


async def _run(org_id: str, call: Callable[[OrgId], Awaitable[SuspensionChange]]) -> SuspensionResponse:
    """Parse the org id, make one service call, and map its refusals to HTTP errors.

    Raises:
        HTTPException: 404 for a malformed, absent or deleted org, 409 for a status conflict.
    """
    try:
        change = await call(parse_org_id(org_id))
    except (InvalidOrgId, OrgNotFound) as exc:
        raise _refusal(404, not_found("org"), ORG_NOT_FOUND_ERROR_CODE) from exc
    except SuspensionConflict as exc:
        raise _refusal(409, conflict("org status"), SUSPENSION_CONFLICT_ERROR_CODE) from exc
    return SuspensionResponse.of(change)


def abuse_admin_router(
    service: SuspensionService,
    *,
    operator_dependency: Callable[..., Awaitable[AuditActor]],
    prefix: str = "/admin",
) -> APIRouter:
    """Build the operator suspension routes for one product.

    - `POST {prefix}/orgs/{org_id}/suspend` takes `{reason}` and suspends a pending or active org.
    - `POST {prefix}/orgs/{org_id}/unsuspend` takes `{reason}` and returns a suspended org to active.

    Both answer `SuspensionResponse`; a repeat answers 200 with `changed` false. Each change is
    audited under the operator's actor and counted in the abuse metrics.

    Args:
        service: The product's suspension service.
        operator_dependency: Authenticates an operator, raising 401 or 403 for anyone else,
            and answers the actor to audit under.
        prefix: The path prefix of the admin routes.

    Returns:
        The router, to include in the product's app.
    """
    router = APIRouter(prefix=prefix, tags=["abuse"])

    @router.post("/orgs/{org_id}/suspend", response_model=SuspensionResponse)
    async def suspend_org(
        org_id: str,
        body: SuspensionRequest,
        operator: AuditActor = Depends(operator_dependency),
    ) -> SuspensionResponse:
        """Suspend the org on the operator's word."""
        return await _run(org_id, lambda target: service.suspend(target, reason=body.reason, actor=operator))

    @router.post("/orgs/{org_id}/unsuspend", response_model=SuspensionResponse)
    async def unsuspend_org(
        org_id: str,
        body: SuspensionRequest,
        operator: AuditActor = Depends(operator_dependency),
    ) -> SuspensionResponse:
        """Return the org to active on the operator's word."""
        return await _run(org_id, lambda target: service.unsuspend(target, reason=body.reason, actor=operator))

    return router
