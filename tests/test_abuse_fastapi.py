"""Tests for the operator suspension routes in `webbpulse.abuse.fastapi`, over moto."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from webbpulse.abuse import ABUSE_AUDIT_ACTIONS, ORG_SUSPENDED_ACTION, ORG_UNSUSPENDED_ACTION, SuspensionService
from webbpulse.abuse.fastapi import ORG_NOT_FOUND_ERROR_CODE, SUSPENSION_CONFLICT_ERROR_CODE, abuse_admin_router
from webbpulse.audit import AuditActor, AuditCatalogue, AuditRecorder, InMemoryAuditLogStore
from webbpulse.dynamodb import Repository, create_tables
from webbpulse.tenancy.core import Org, new_org_id
from webbpulse.tenancy.store import DynamoOrgDirectory, directory_table_spec, org_scoped_table_spec

MEMBERS_TABLE = "org-members"
OPERATOR_HEADERS = {"x-operator": "operator-1"}


async def operator(request: Request) -> AuditActor:
    """Accept a caller carrying `x-operator` as that operator, and refuse anyone else."""
    name = request.headers.get("x-operator")
    if not name:
        raise HTTPException(status_code=403)
    return AuditActor(id=name, kind="user", source="admin")


class App:
    """The routes mounted on an app over a moto-backed directory."""

    def __init__(self) -> None:
        """Create the tables, the service and the client."""
        self.directory = DynamoOrgDirectory(
            Repository(directory_table_spec().logical_name, prefix=""), Repository(MEMBERS_TABLE, prefix="")
        )
        self.audit = InMemoryAuditLogStore()
        recorder = AuditRecorder(self.audit, AuditCatalogue(ABUSE_AUDIT_ACTIONS), best_effort=False)
        service = SuspensionService(self.directory, recorder, metrics_enabled=False)
        app = FastAPI()
        app.include_router(abuse_admin_router(service, operator_dependency=operator))
        self.client = TestClient(app)

    def org(self, slug: str, *, deleting: bool = False) -> Org:
        """Create an active org, or one being deleted."""
        org = asyncio.run(self.directory.create_org(slug=slug, name=slug, owner_user_id="owner-1"))
        return asyncio.run(self.directory.set_status(org.org_id, "deleting" if deleting else "active"))


@pytest.fixture
def app(dynamodb_resource: Any) -> App:
    """The app, with the directory tables created inside the moto mock."""
    create_tables(
        dynamodb_resource.meta.client,
        [directory_table_spec(), org_scoped_table_spec(MEMBERS_TABLE)],
        "",
        wait=False,
        allow_aws=True,
    )
    return App()


def test_an_operator_suspends_and_unsuspends_with_an_audited_reason(app: App) -> None:
    """Both routes move the org, answer the change, and audit it under the operator."""
    org = app.org("alpha")
    suspended = app.client.post(
        f"/admin/orgs/{org.org_id}/suspend", json={"reason": "Chargeback fraud."}, headers=OPERATOR_HEADERS
    )
    assert suspended.status_code == 200
    assert suspended.json() == {
        "org_id": org.org_id,
        "status": "suspended",
        "previous_status": "active",
        "changed": True,
        "reason": "Chargeback fraud.",
    }
    again = app.client.post(f"/admin/orgs/{org.org_id}/suspend", json={"reason": "Again."}, headers=OPERATOR_HEADERS)
    assert again.json()["changed"] is False

    restored = app.client.post(
        f"/admin/orgs/{org.org_id}/unsuspend", json={"reason": "Cleared."}, headers=OPERATOR_HEADERS
    )
    assert restored.json()["status"] == "active"
    assert [(e.action, e.actor.id) for e in app.audit.events] == [
        (ORG_SUSPENDED_ACTION, "operator-1"),
        (ORG_UNSUSPENDED_ACTION, "operator-1"),
    ]


def test_a_caller_who_is_not_an_operator_is_refused_before_anything_moves(app: App) -> None:
    """The product's operator dependency gates both routes."""
    org = app.org("alpha")
    response = app.client.post(f"/admin/orgs/{org.org_id}/suspend", json={"reason": "Fraud."})
    assert response.status_code == 403
    assert app.audit.events == []


def test_refusals_map_to_404_409_and_422(app: App) -> None:
    """A missing or malformed org is 404, a deleting org 409, and a blank reason 422."""
    for org_id in (new_org_id(), "not-an-org"):
        missing = app.client.post(f"/admin/orgs/{org_id}/suspend", json={"reason": "x"}, headers=OPERATOR_HEADERS)
        assert missing.status_code == 404
        assert missing.json()["detail"]["error_code"] == ORG_NOT_FOUND_ERROR_CODE

    deleting = app.org("gone", deleting=True)
    conflict = app.client.post(f"/admin/orgs/{deleting.org_id}/suspend", json={"reason": "x"}, headers=OPERATOR_HEADERS)
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["error_code"] == SUSPENSION_CONFLICT_ERROR_CODE

    org = app.org("alpha")
    blank = app.client.post(f"/admin/orgs/{org.org_id}/suspend", json={"reason": "   "}, headers=OPERATOR_HEADERS)
    assert blank.status_code == 422
