"""Workspaces on PostgreSQL: each account sees only its own networks and their telemetry."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select, update

from packages.database import Database
from packages.database.models import (
    AgentRecord,
    AuditLogRecord,
    ControlJobRecord,
    ControlWorkerRecord,
    SecurityEventRecord,
    WorkspaceRecord,
)
from packages.security.authorization import operator_principal
from packages.workspaces.access import ensure_defaults
from tests.integration.response_engine.support import database_now, stored_anomaly
from tests.integration.response_engine.test_operator_control import _client, _network, _token

pytestmark = pytest.mark.integration


async def _workspaces(client: object, headers: dict[str, str]) -> dict[str, str]:
    response = await client.get("/api/v1/operator/workspaces", headers=headers)  # type: ignore[attr-defined]
    assert response.status_code == 200, response.text
    return {item["kind"]: item["id"] for item in response.json()["items"]}


async def _attribute(database: Database, event_id: UUID, network_id: str) -> None:
    async with database.transaction() as session:
        await session.execute(
            update(SecurityEventRecord)
            .where(SecurityEventRecord.event_id == event_id)
            .values(network_id=UUID(network_id))
        )


async def test_default_workspaces_survive_many_calls_on_one_connection(
    migrated_database: Database,
) -> None:
    """Creating the default workspaces again and again on one connection keeps working.

    Regression: from its sixth run on a connection the prepared insert used a generic plan,
    whose bound ``kind`` no longer matched the partial index ("no unique or exclusion
    constraint matching the ON CONFLICT specification").
    """
    actor = str(uuid4())
    principal = operator_principal(actor, {actor: "admin"})
    async with migrated_database.transaction() as session:
        for _ in range(8):
            await ensure_defaults(session, principal)
        kinds = sorted(
            (
                await session.execute(
                    select(WorkspaceRecord.kind).where(WorkspaceRecord.created_by == actor)
                )
            ).scalars()
        )
    assert kinds.count("personal") == 1


async def test_two_accounts_never_see_each_others_networks_or_telemetry(
    migrated_database: Database, tmp_path: Path
) -> None:
    alice, bob = str(uuid4()), str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {alice: "admin", bob: "viewer"})
    as_alice = {"Authorization": f"Bearer {_token(alice)}"}
    as_bob = {"Authorization": f"Bearer {_token(bob)}"}
    now = await database_now(migrated_database)
    host = f"home-pc-{uuid4().hex[:6]}"
    _, home_event = await stored_anomaly(migrated_database, host=host, at=now, score=0.9, seed=7)
    lab_host = f"replay-{uuid4().hex[:6]}"
    await stored_anomaly(migrated_database, host=lab_host, at=now, score=0.4, seed=8)
    async with jwks, client:
        alice_spaces = await _workspaces(client, as_alice)
        assert set(alice_spaces) == {"personal", "lab"}  # a platform admin also joins the lab
        assert set(await _workspaces(client, as_bob)) == {"personal"}

        created = await client.post(
            "/api/v1/operator/networks", json=_network(tmp_path), headers=as_alice
        )
        assert created.status_code == 201, created.text
        network = created.json()
        assert network["workspace_id"] == alice_spaces["personal"]
        await _attribute(migrated_database, home_event, network["id"])

        mine = (await client.get("/api/v1/operator/anomalies", headers=as_alice)).json()
        assert {item["host_id"] for item in mine["items"]} == {host}
        events = (await client.get("/api/v1/operator/events", headers=as_alice)).json()
        assert {item["host_id"] for item in events["items"]} == {host}
        overview = await client.get("/api/v1/operator/overview?range_hours=1", headers=as_alice)
        assert overview.json()["anomalies"] == 1

        lab = {**as_alice, "X-ADIS-Workspace": alice_spaces["lab"]}
        lab_hosts = {
            item["host_id"]
            for item in (await client.get("/api/v1/operator/anomalies", headers=lab)).json()[
                "items"
            ]
        }
        assert lab_host in lab_hosts
        assert host not in lab_hosts  # claimed by a network, so not lab data

        bobs = (await client.get("/api/v1/operator/anomalies", headers=as_bob)).json()
        assert bobs["items"] == []
        assert (await client.get("/api/v1/operator/networks", headers=as_bob)).json()["items"] == []
        assert (
            await client.get(f"/api/v1/operator/networks/{network['id']}", headers=as_bob)
        ).status_code == 404
        intruding = {**as_bob, "X-ADIS-Workspace": alice_spaces["personal"]}
        assert (await client.get("/api/v1/operator/events", headers=intruding)).status_code == 404
        assert (await client.get("/api/v1/operator/memory/aggregates", headers=lab)).json().get(
            "restricted"
        ) is None  # platform admins read the shared memory


async def test_a_new_account_opening_many_pages_at_once_gets_one_workspace(
    migrated_database: Database, tmp_path: Path
) -> None:
    alice = str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {alice: "admin"})
    headers = {"Authorization": f"Bearer {_token(alice)}"}
    async with jwks, client:
        replies = await asyncio.gather(
            *(
                client.get(f"/api/v1/operator/{route}", headers=headers)
                for route in ("workspaces", "overview", "networks", "workspaces", "events") * 2
            )
        )
        assert [reply.status_code for reply in replies] == [200] * 10
        spaces = (await client.get("/api/v1/operator/workspaces", headers=headers)).json()
    assert sorted(item["kind"] for item in spaces["items"]) == ["lab", "personal"]
    async with migrated_database.session() as session:
        created = (
            await session.execute(
                select(func.count())
                .select_from(AuditLogRecord)
                .where(
                    AuditLogRecord.event_type == "workspace.created",
                    AuditLogRecord.actor_id == alice,
                )
            )
        ).scalar_one()
    assert created == 2  # one personal, one lab: never twice


async def test_a_sensor_agent_attributes_its_events_to_its_network(
    migrated_database: Database, tmp_path: Path
) -> None:
    alice = str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {alice: "admin"})
    headers = {"Authorization": f"Bearer {_token(alice)}"}
    async with jwks, client:
        created = await client.post(
            "/api/v1/operator/networks", json=_network(tmp_path), headers=headers
        )
    network = created.json()
    agent_id = UUID(network["agent_id"])
    now = datetime.now(UTC)
    async with migrated_database.transaction() as session:
        session.add(
            AgentRecord(
                id=agent_id,
                name=network["name"],
                hostname="home-pc",
                os_type="windows",
                agent_version="test",
                status="active",
            )
        )
        await session.flush()
        event = SecurityEventRecord(
            event_id=uuid4(),
            timestamp=now,
            received_at=now,
            event_type="authentication",
            source_type="windows_event_log",
            source_name="System",
            agent_id=agent_id,
            host_id="home-pc",
            payload={},
        )
        session.add(event)
    async with migrated_database.session() as session:
        stored = await session.scalar(
            select(SecurityEventRecord.network_id).where(
                SecurityEventRecord.event_id == event.event_id
            )
        )
    assert stored == UUID(network["id"])  # set by trigger assign_event_network


async def test_connect_this_device_registers_the_detected_network_and_starts_its_sensor(
    migrated_database: Database, tmp_path: Path
) -> None:
    alice, bob = str(uuid4()), str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {alice: "admin", bob: "viewer"})
    as_alice = {"Authorization": f"Bearer {_token(alice)}"}
    body = {"name": "home", "authorized": True}
    async with jwks, client:
        offline = await client.post(
            "/api/v1/operator/networks/this-device", json=body, headers=as_alice
        )
        assert offline.status_code == 409  # no control worker yet
        async with migrated_database.transaction() as session:
            now = datetime.now(UTC)
            session.add(
                ControlWorkerRecord(
                    worker_id=f"control-{uuid4().hex[:6]}",
                    hostname="home-pc",
                    started_at=now,
                    heartbeat_at=now,
                    report={
                        "interfaces": {
                            "available": True,
                            "capture_available": False,
                            "local_network": {
                                "interface": "Wi-Fi",
                                "description": "Wireless adapter",
                                "address": "192.168.8.169",
                                "gateway": "192.168.8.1",
                                "cidr": "192.168.8.0/24",
                            },
                        }
                    },
                )
            )
        assert (
            await client.post(
                "/api/v1/operator/networks/this-device",
                json={**body, "authorized": False},
                headers=as_alice,
            )
        ).status_code == 422
        assert (
            await client.post(
                "/api/v1/operator/networks/this-device",
                json=body,
                headers={"Authorization": f"Bearer {_token(bob)}"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/operator/networks/this-device",
                json={**body, "capture": "packets"},
                headers=as_alice,
            )
        ).status_code == 409  # Npcap missing
        connected = await client.post(
            "/api/v1/operator/networks/this-device", json=body, headers=as_alice
        )
        assert connected.status_code == 201, connected.text
        result = connected.json()
        assert result["network"]["cidrs"] == ["192.168.8.0/24"]
        assert result["network"]["source_kind"] == "windows_logs"  # no capture available
        assert result["job"]["kind"] == "start_sensor"
        assert result["job"]["status"] == "queued"
        again = await client.post(
            "/api/v1/operator/networks/this-device", json=body, headers=as_alice
        )
        assert again.status_code == 409  # the name is taken in this workspace
    async with migrated_database.session() as session:
        job = await session.get(ControlJobRecord, UUID(result["job"]["id"]))
    assert job is not None
    assert str(job.workspace_id) == result["network"]["workspace_id"]
