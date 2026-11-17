"""The control plane on PostgreSQL: admin-only requests, audit, the job guard, the worker."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from apps.control_worker.settings import ControlWorkerSettings
from apps.control_worker.worker import ControlWorker
from apps.operator_api.app import create_app
from apps.operator_api.settings import OperatorApiSettings
from packages.control.repository import ControlRepository
from packages.database import Database
from packages.database.models import AuditLogRecord, ControlJobRecord, ControlWorkerRecord
from tests.integration.response_engine.support import database_now, lab_settings, stored_anomaly

pytestmark = pytest.mark.integration
ISSUER = "https://auth.example/auth/v1"
PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _token(subject: str) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": subject,
            "iss": ISSUER,
            "aud": "authenticated",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
        PRIVATE,
        algorithm="RS256",
        headers={"kid": "control-key"},
    )


def _client(
    database: Database, tmp_path: Path, roles: dict[str, str]
) -> tuple[httpx.AsyncClient, httpx.AsyncClient]:
    settings = lab_settings(tmp_path, response_operators=roles)
    api_settings = OperatorApiSettings.model_validate(
        {**settings.model_dump(), "jwt_issuer": ISSUER, "jwt_audience": "authenticated"}
    )
    public = json.loads(RSAAlgorithm.to_jwk(PRIVATE.public_key()))
    public.update({"kid": "control-key", "alg": "RS256", "use": "sig"})
    jwks = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"keys": [public]}))
    )
    app = create_app(api_settings, database=database, client=jwks)
    return jwks, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def _network(tmp_path: Path) -> dict[str, object]:
    log = tmp_path / "app.log"
    log.write_text("service started\n", encoding="utf-8")
    return {
        "name": f"lab-{uuid4().hex[:6]}",
        "description": "Integration test network",
        "source_kind": "log_files",
        "cidrs": ["192.168.56.0/24"],
        "settings": {"files": [str(log)]},
        "authorization_note": "Disposable test lab owned by the test suite",
        "authorized": True,
    }


async def test_only_admins_change_the_system_and_every_change_is_audited(
    migrated_database: Database, tmp_path: Path
) -> None:
    admin, viewer = str(uuid4()), str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {admin: "admin", viewer: "viewer"})
    as_admin = {"Authorization": f"Bearer {_token(admin)}"}
    as_viewer = {"Authorization": f"Bearer {_token(viewer)}"}
    network = _network(tmp_path)
    async with jwks, client:
        assert (
            await client.post("/api/v1/operator/networks", json=network, headers=as_viewer)
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/operator/networks", json={**network, "authorized": False}, headers=as_admin
            )
        ).status_code == 422
        created = await client.post("/api/v1/operator/networks", json=network, headers=as_admin)
        assert created.status_code == 201, created.text
        network_id = created.json()["id"]
        assert created.json()["deployment"] == "this_host"
        assert (
            await client.post("/api/v1/operator/networks", json=network, headers=as_admin)
        ).status_code == 409

        assert (
            await client.get(f"/api/v1/operator/networks/{network_id}", headers=as_viewer)
        ).status_code == 404  # another account's network
        env = await client.get(
            f"/api/v1/operator/networks/{network_id}/agent-env", headers=as_admin
        )
        assert env.status_code == 200
        assert created.json()["agent_id"] in env.text
        assert "AGENT_LOG_FILES=" in env.text
        assert "AGENT_TOKEN=<" in env.text

        request = {
            "kind": "service_action",
            "params": {"service": "fusion", "action": "restart"},
            "reason": "Integration test: restart after model activation",
        }
        assert (
            await client.post("/api/v1/operator/control/jobs", json=request, headers=as_viewer)
        ).status_code == 403
        bad = {**request, "params": {"service": "kafka", "action": "stop"}}
        assert (
            await client.post("/api/v1/operator/control/jobs", json=bad, headers=as_admin)
        ).status_code == 422
        job = await client.post("/api/v1/operator/control/jobs", json=request, headers=as_admin)
        assert job.status_code == 201, job.text
        assert job.json()["status"] == "queued"
        duplicate = await client.post(
            "/api/v1/operator/control/jobs", json=request, headers=as_admin
        )
        assert duplicate.status_code == 409

        cancelled = await client.post(
            f"/api/v1/operator/control/jobs/{job.json()['id']}/cancel",
            json={"reason": "Integration test: not needed after all"},
            headers=as_admin,
        )
        assert cancelled.json()["status"] == "cancelled"
        listing = await client.get("/api/v1/operator/control/jobs", headers=as_admin)
        assert listing.json()["items"][0]["id"] == job.json()["id"]
        hidden = await client.get("/api/v1/operator/control/jobs", headers=as_viewer)
        assert hidden.json()["items"] == []  # platform jobs: platform admins only
        missing = await client.post(
            "/api/v1/operator/control/jobs",
            json={
                "kind": "activate_model",
                "params": {"model_name": "nope", "version": "v1"},
                "reason": "Integration test: unknown model",
            },
            headers=as_admin,
        )
        assert missing.status_code == 404
        overview = await client.get("/api/v1/operator/control/overview", headers=as_admin)
        assert overview.json()["jobs"] == {"cancelled": 1}
        viewer_view = await client.get("/api/v1/operator/control/overview", headers=as_viewer)
        assert viewer_view.json()["jobs"] == {}

    async with migrated_database.session() as session:
        events = list(
            (
                await session.execute(
                    select(AuditLogRecord.event_type, AuditLogRecord.actor_id).order_by(
                        AuditLogRecord.seq
                    )
                )
            ).all()
        )
    assert ("network.registered", admin) in events
    assert ("control.requested", admin) in events
    assert ("control.cancelled", admin) in events
    assert all(actor != viewer for event, actor in events if not event.startswith("workspace."))


async def test_a_job_request_never_changes_and_is_never_deleted(
    migrated_database: Database,
) -> None:
    async with migrated_database.transaction() as session:
        job = await ControlRepository(session).enqueue(
            kind="service_action",
            params={"service": "fusion", "action": "restart"},
            requested_by="admin-1",
            reason="Integration test: immutable request",
        )
        job_id = job.id
    for statement in (
        "UPDATE adis.control_jobs SET params = '{}'::jsonb WHERE id = :id",
        "UPDATE adis.control_jobs SET reason = 'changed afterwards!' WHERE id = :id",
        "DELETE FROM adis.control_jobs WHERE id = :id",
    ):
        with pytest.raises(DBAPIError):
            async with migrated_database.transaction() as session:
                await session.execute(text(statement), {"id": job_id})
    async with migrated_database.transaction() as session:
        repository = ControlRepository(session)
        claimed = await repository.claim_next("worker-a")
        assert claimed is not None
        assert claimed.id == job_id
        assert await repository.claim_next("worker-b") is None
        await repository.append_log(job_id, "x" * 70_000)
        await repository.finish(job_id, status="succeeded", result={"ok": True})
    async with migrated_database.session() as session:
        stored = await session.get(ControlJobRecord, job_id)
        assert stored is not None
        assert stored.status == "succeeded"
        assert len(stored.log) == 65_536
    with pytest.raises(DBAPIError):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.control_jobs SET status = 'failed' WHERE id = :id"),
                {"id": job_id},
            )


async def test_training_readiness_applies_the_split_rules(
    migrated_database: Database, tmp_path: Path
) -> None:
    viewer = str(uuid4())
    now = await database_now(migrated_database)
    await stored_anomaly(migrated_database, host="ready-host", at=now, score=0.4, seed=7)
    jwks, client = _client(migrated_database, tmp_path, {viewer: "viewer"})
    plan = {
        "since": (now - timedelta(days=14)).isoformat(),
        "train_until": (now - timedelta(days=6)).isoformat(),
        "validation_until": (now - timedelta(days=3)).isoformat(),
        "test_until": (now + timedelta(hours=1)).isoformat(),
        "model_name": "network",
        "model_version": "it-v1",
    }
    async with jwks, client:
        headers = {"Authorization": f"Bearer {_token(viewer)}"}
        response = await client.post(
            "/api/v1/operator/training/readiness",
            json={"kind": "train", "params": plan},
            headers=headers,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["ready"] is False
        assert body["partitions"]["test"]["rows"] >= 1
        assert "training partition has fewer than 2 vectors" in body["problems"]
        data = await client.get("/api/v1/operator/training/data-range", headers=headers)
        assert data.json()["vectors"] >= 1
        baseline = await client.post(
            "/api/v1/operator/training/readiness",
            json={
                "kind": "baseline",
                "params": {"since": plan["since"], "until": plan["test_until"]},
            },
            headers=headers,
        )
        assert baseline.json()["ready"] is False


async def test_the_worker_starts_and_stops_a_sensor_and_reports_it(
    migrated_database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {admin: "admin"})
    headers = {"Authorization": f"Bearer {_token(admin)}"}
    async with jwks, client:
        created = await client.post(
            "/api/v1/operator/networks", json=_network(tmp_path), headers=headers
        )
        network_id = created.json()["id"]
        for kind in ("start_sensor", "stop_sensor"):
            response = await client.post(
                "/api/v1/operator/control/jobs",
                json={
                    "kind": kind,
                    "params": {"network_id": network_id},
                    "reason": f"Integration test: {kind}",
                },
                headers=headers,
            )
            assert response.status_code == 201, response.text
    database_url = migrated_database.engine.url.render_as_string(hide_password=False)
    monkeypatch.setenv("SUPABASE_DB_URL", database_url)
    settings = ControlWorkerSettings.model_validate(
        {
            "supabase_db_url": SecretStr(database_url),
            "db_ssl_mode": "disable",
            "control_worker_id": "control-it",
            "control_project_root": Path.cwd(),
            "control_work_dir": tmp_path / "control",
            "control_sensor_server_url": "http://127.0.0.1:9",
            "agent_token": SecretStr("integration-test-token-0123456789"),
            "control_docker_bin": "docker-not-installed",
        }
    )
    worker = ControlWorker(settings, migrated_database)
    assert await worker.run_next()
    assert worker.sensors.report()[0]["running"] is True
    identity = tmp_path / "control" / "sensors" / network_id / "data" / "agent_id"
    assert identity.read_text(encoding="utf-8").strip() == created.json()["agent_id"]
    assert await worker.run_next()
    assert worker.sensors.report()[0]["running"] is False
    assert worker.sensors.report()[0]["stopped"] is True
    await worker.heartbeat()
    async with migrated_database.session() as session:
        jobs = list(
            (
                await session.execute(
                    select(ControlJobRecord).order_by(ControlJobRecord.created_at)
                )
            ).scalars()
        )
        report = await session.get(ControlWorkerRecord, "control-it")
    assert [job.status for job in jobs] == ["succeeded", "succeeded"], [job.error for job in jobs]
    assert "started (pid" in jobs[0].log
    assert report is not None
    assert report.report["sensors"][0]["name"] == created.json()["name"]
    assert report.report["services"]["available"] is False


async def test_lifecycle_jobs_belong_to_the_network_s_workspace(
    migrated_database: Database, tmp_path: Path
) -> None:
    admin, viewer = str(uuid4()), str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {admin: "admin", viewer: "viewer"})
    as_admin = {"Authorization": f"Bearer {_token(admin)}"}
    as_viewer = {"Authorization": f"Bearer {_token(viewer)}"}
    async with jwks, client:
        created = await client.post(
            "/api/v1/operator/networks", json=_network(tmp_path), headers=as_admin
        )
        network_id = created.json()["id"]
        request = {
            "kind": "set_detection_mode",
            "params": {"network_id": network_id, "mode": "shadow"},
            "reason": "Integration test: run the bundle in shadow",
        }
        assert (
            await client.post("/api/v1/operator/control/jobs", json=request, headers=as_viewer)
        ).status_code == 403
        unknown = {**request, "params": {"network_id": str(uuid4()), "mode": "shadow"}}
        assert (
            await client.post("/api/v1/operator/control/jobs", json=unknown, headers=as_admin)
        ).status_code == 404
        bad = {**request, "params": {"network_id": network_id, "mode": "promoted"}}
        assert (
            await client.post("/api/v1/operator/control/jobs", json=bad, headers=as_admin)
        ).status_code == 422
        job = await client.post("/api/v1/operator/control/jobs", json=request, headers=as_admin)
        assert job.status_code == 201, job.text
    async with migrated_database.session() as session:
        row = await session.get(ControlJobRecord, job.json()["id"])
    assert row is not None
    assert row.workspace_id is not None


async def test_the_worker_schedules_monitoring_of_enforcing_networks_once(
    migrated_database: Database, tmp_path: Path
) -> None:
    admin = str(uuid4())
    jwks, client = _client(migrated_database, tmp_path, {admin: "admin"})
    async with jwks, client:
        created = await client.post(
            "/api/v1/operator/networks",
            json=_network(tmp_path),
            headers={"Authorization": f"Bearer {_token(admin)}"},
        )
        enforcing = created.json()["id"]
        other = await client.post(
            "/api/v1/operator/networks",
            json=_network(tmp_path),
            headers={"Authorization": f"Bearer {_token(admin)}"},
        )
        assert other.status_code == 201
    async with migrated_database.transaction() as session:
        await session.execute(
            text("UPDATE adis.network_profiles SET detection_mode = 'enforcing' WHERE id = :id"),
            {"id": enforcing},
        )
    settings = ControlWorkerSettings.model_validate(
        {
            "supabase_db_url": SecretStr(
                migrated_database.engine.url.render_as_string(hide_password=False)
            ),
            "db_ssl_mode": "disable",
            "control_worker_id": "control-it",
            "control_work_dir": tmp_path / "control",
        }
    )
    worker = ControlWorker(settings, migrated_database)
    assert await worker.schedule_monitoring() == 1
    assert await worker.schedule_monitoring() == 0  # one is already queued
    async with migrated_database.session() as session:
        jobs = list((await session.scalars(select(ControlJobRecord))).all())
    assert [(job.kind, job.params) for job in jobs] == [
        ("monitor_detection", {"network_id": enforcing})
    ]
    assert jobs[0].requested_by == "system:control-worker"


async def test_the_console_reads_detection_state_incidents_and_records_verdicts(
    migrated_database: Database, tmp_path: Path
) -> None:
    from packages.database.models import EventLabelRecord
    from packages.fusion.storage import DatabaseFusionStore
    from tests.integration.detector.test_network_fusion import POLICY, _decide_and_save, _scan

    admin, viewer = str(uuid4()), str(uuid4())  # an account sees only its own networks
    jwks, client = _client(migrated_database, tmp_path, {admin: "admin", viewer: "viewer"})
    as_admin = {"Authorization": f"Bearer {_token(admin)}"}
    async with jwks, client:
        created = await client.post(
            "/api/v1/operator/networks", json=_network(tmp_path), headers=as_admin
        )
        network_id = created.json()["id"]
        vectors = await _scan(migrated_database, UUID(network_id), range(0, 30))
        store = DatabaseFusionStore(migrated_database, incidents=POLICY)
        for vector in vectors:
            await _decide_and_save(store, vector)
        state = await client.get(
            f"/api/v1/operator/networks/{network_id}/detection", headers=as_admin
        )
        assert state.status_code == 200, state.text
        body = state.json()
        assert body["mode"] == "learning"
        assert body["data"]["complete"] == len(vectors)
        assert [step["key"] for step in body["steps"]][:3] == [
            "data_collected",
            "week_covered",
            "bundle_active",
        ]
        assert not any(step["met"] for step in body["steps"][2:])
        listing = await client.get(
            f"/api/v1/operator/networks/{network_id}/incidents", headers=as_admin
        )
        assert listing.status_code == 200, listing.text
        [incident] = listing.json()["items"]
        assert incident["activities"]
        detail = await client.get(f"/api/v1/operator/incidents/{incident['id']}", headers=as_admin)
        results = detail.json()["results"]
        assert results
        assert all(item["label"] is None for item in results)
        verdict = {"verdict": "malicious", "reason": "Integration test: a confirmed port scan"}
        refused = await client.post(
            f"/api/v1/operator/incidents/{incident['id']}/verdict",
            json=verdict,
            headers={"Authorization": f"Bearer {_token(viewer)}"},
        )
        assert refused.status_code == 403
        labelled = await client.post(
            f"/api/v1/operator/incidents/{incident['id']}/verdict",
            json=verdict,
            headers=as_admin,
        )
        assert labelled.status_code == 200, labelled.text
        events = labelled.json()["events"]
        assert labelled.json()["labelled"] == events
        again = await client.post(
            f"/api/v1/operator/incidents/{incident['id']}/verdict",
            json={**verdict, "verdict": "benign"},
            headers=as_admin,
        )
        assert again.json() == {
            **labelled.json(),
            "verdict": "benign",
            "labelled": 0,
            "already_labelled": events,
        }
        other = await client.get(f"/api/v1/operator/networks/{uuid4()}/detection", headers=as_admin)
        assert other.status_code == 404
    async with migrated_database.session() as session:
        labels = list((await session.scalars(select(EventLabelRecord))).all())
        audited = list(
            (
                await session.execute(
                    select(AuditLogRecord.event_type, AuditLogRecord.actor_id).where(
                        AuditLogRecord.event_type == "network.incident_labelled"
                    )
                )
            ).all()
        )
    assert {label.label for label in labels} == {"malicious"}  # the first verdict stands
    assert {label.source for label in labels} == {"analyst"}
    assert audited == [("network.incident_labelled", admin)] * 2
