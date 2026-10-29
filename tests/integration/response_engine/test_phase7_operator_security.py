"""Phase 7.5: the operator API's authorization matrix and request validation, on PostgreSQL.

Every read route is tried by every role, by an unprovisioned subject and without a token;
every command by every role on a ``block`` and an ``isolate`` response. The database is
the source of truth for the outcome: a refused command leaves the response untouched and
writes an ``authorization.denied`` audit entry; nothing the API does calls the lab.
"""

from pathlib import Path
from uuid import UUID, uuid4

import pytest

from packages.database import Database
from packages.database.models import ResponseActionRecord
from packages.database.repositories import SecurityEventRepository
from packages.events.canonical import parse_canonical_event
from tests.e2e.phase7.support import operator_api
from tests.integration.response_engine.support import (
    Action,
    FaultyLab,
    audit_events,
    build_engine,
    lab_settings,
    lab_workspace,
    make_decision,
    response_for,
)
from tests.unit.events.canonical.samples import authentication

pytestmark = pytest.mark.integration

VIEWER, ANALYST, ADMIN, STRANGER = (str(uuid4()) for _ in range(4))
ROLES = {VIEWER: "viewer", ANALYST: "analyst", ADMIN: "admin"}
REASON = {"reason": "Reviewed against the lab runbook"}
WORKSPACE = "X-ADIS-Workspace"
"""Seeded data belongs to no network, so these operators work in the lab workspace."""


async def pending(
    database: Database, tmp_path: Path, action: Action, seed: int
) -> tuple[UUID, FaultyLab]:
    """A high-impact response waiting for approval, with a recording lab."""
    settings = lab_settings(tmp_path, response_operators=ROLES)
    decision = await make_decision(database, action=action, seed=seed)
    lab = FaultyLab()
    await build_engine(database, settings, lab=lab).run_once()
    response = await response_for(database, decision.decision_id)
    assert response.status == "pending_approval"
    return response.id, lab


async def status_of(database: Database, response: UUID) -> str:
    """The stored status of a response."""
    async with database.session() as session:
        row = await session.get(ResponseActionRecord, response)
    assert row is not None
    return row.status


async def test_every_read_route_needs_a_provisioned_operator(
    migrated_database: Database, tmp_path: Path
) -> None:
    response_id, _ = await pending(migrated_database, tmp_path, "block", 1)
    reads = [
        "/me",
        "/status",
        "/overview?range_hours=24",
        "/events",
        "/anomalies",
        "/threats?range_hours=24",
        "/memory",
        "/models",
        "/agents",
        "/responses",
        f"/responses/{response_id}",
        "/audit",
    ]
    lab = {WORKSPACE: await lab_workspace(migrated_database, *ROLES)}
    async with operator_api(migrated_database, ROLES) as operator:
        for route in reads:
            url = f"/api/v1/operator{route}"
            for subject in ROLES:
                assert (
                    await operator.client.get(url, headers={**operator.headers(subject), **lab})
                ).status_code == 200, (route, ROLES[subject])
            assert (
                await operator.client.get(url, headers=operator.headers(STRANGER))
            ).status_code == 401, route
            assert (await operator.client.get(url)).status_code == 401, route
        # The role a token claims never counts: a viewer claiming admin is a viewer.
        me = await operator.client.get(
            "/api/v1/operator/me", headers=operator.headers(VIEWER, role="admin")
        )
        assert me.json()["role"] == "viewer"


async def test_commands_follow_the_phase4_permissions(
    migrated_database: Database, tmp_path: Path
) -> None:
    block, block_lab = await pending(migrated_database, tmp_path, "block", 2)
    isolate, isolate_lab = await pending(migrated_database, tmp_path, "isolate", 3)
    lab = {WORKSPACE: await lab_workspace(migrated_database, *ROLES)}
    async with operator_api(migrated_database, ROLES) as operator:

        async def command(response: UUID, name: str, subject: str) -> int:
            reply = await operator.client.post(
                f"/api/v1/operator/responses/{response}/{name}",
                headers={**operator.headers(subject), **lab},
                json=REASON,
            )
            return reply.status_code

        for name in ("approve", "reject", "rollback"):
            assert await command(block, name, VIEWER) == 403
            assert await command(block, name, STRANGER) == 401
        # Isolation needs an admin: an analyst's approval is refused.
        assert await command(isolate, "approve", ANALYST) == 403
        assert await command(isolate, "approve", ADMIN) == 200
        assert await command(block, "approve", ANALYST) == 200
        # One decision per response: a second approval is a conflict, not a second record.
        assert await command(block, "approve", ADMIN) == 409
    assert "authorization.denied" in await audit_events(migrated_database, block)
    assert "authorization.denied" in await audit_events(migrated_database, isolate)
    assert block_lab.applies == isolate_lab.applies == []  # the API never calls the lab


async def test_the_audit_journal_and_responses_cannot_be_changed_over_http(
    migrated_database: Database, tmp_path: Path
) -> None:
    response_id, _ = await pending(migrated_database, tmp_path, "block", 4)
    async with operator_api(migrated_database, ROLES) as operator:
        headers = operator.headers(ADMIN)
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            for route in ("/audit", f"/responses/{response_id}", "/threats", "/models", "/memory"):
                reply = await operator.client.request(
                    method, f"/api/v1/operator{route}", headers=headers
                )
                assert reply.status_code in (404, 405), (method, route)


async def test_requests_are_validated_before_any_work(
    migrated_database: Database, tmp_path: Path
) -> None:
    response_id, lab = await pending(migrated_database, tmp_path, "block", 5)
    async with operator_api(migrated_database, ROLES) as operator:
        headers = operator.headers(ANALYST)
        cases = [
            ("POST", "/responses/not-a-uuid/approve", REASON),
            ("POST", f"/responses/{response_id}/execute", REASON),
            ("POST", f"/responses/{response_id}/approve", {"reason": "short"}),
            ("POST", f"/responses/{response_id}/approve", {"reason": "x" * 1001}),
            ("POST", f"/responses/{response_id}/approve", {"why": "Reviewed against the runbook"}),
            ("GET", "/threats?range_hours=2", None),
            ("GET", "/threats?size=101", None),
            ("GET", "/threats?page=0", None),
            ("GET", "/threats?search=" + "a" * 65, None),
            ("GET", "/threats/not-a-uuid", None),
            ("GET", "/events?page=1001", None),
        ]
        for method, route, body in cases:
            reply = await operator.client.request(
                method, f"/api/v1/operator{route}", headers=headers, json=body
            )
            assert reply.status_code == 422, (method, route, reply.status_code)
        malformed = await operator.client.post(
            f"/api/v1/operator/responses/{response_id}/approve",
            headers={**headers, "Content-Type": "application/json"},
            content=b'{"reason": ',
        )
        assert malformed.status_code == 422
    assert await status_of(migrated_database, response_id) == "pending_approval"
    assert lab.applies == []


async def test_a_search_matches_its_text_literally(migrated_database: Database) -> None:
    """ADIS-P7-012: ``%`` and ``_`` in a search are characters, not LIKE wildcards."""
    events = [parse_canonical_event(authentication(host_id=host)) for host in ("web_1", "webx1")]
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
    lab = {WORKSPACE: await lab_workspace(migrated_database, VIEWER)}

    async def hosts(search: str) -> list[str]:
        response = await operator.client.get(
            "/api/v1/operator/events",
            params={"search": search},
            headers={**operator.headers(VIEWER), **lab},
        )
        assert response.status_code == 200
        return sorted(item["host_id"] for item in response.json()["items"])

    async with operator_api(migrated_database, ROLES) as operator:
        assert await hosts("b_1") == ["web_1"]
        assert await hosts("%") == []
        assert await hosts("WEB") == ["web_1", "webx1"]  # still case-insensitive
