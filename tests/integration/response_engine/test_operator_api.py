"""A verified JWT reaches Phase 4 operations without bypassing its permissions or gate."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from apps.operator_api.app import create_app
from apps.operator_api.settings import OperatorApiSettings
from packages.database import Database
from tests.integration.response_engine.support import (
    FaultyLab,
    audit_events,
    build_engine,
    database_now,
    lab_settings,
    lab_workspace,
    make_decision,
    response_for,
    stored_anomaly,
)

pytestmark = pytest.mark.integration
ISSUER = "https://auth.example/auth/v1"


async def test_viewer_direct_approval_denied_then_analyst_approval_runs_through_gate(
    migrated_database: Database, tmp_path: Path
) -> None:
    """Direct HTTP cannot promote a viewer; a permitted approval still needs the worker."""
    viewer, analyst = str(uuid4()), str(uuid4())
    roles = {viewer: "viewer", analyst: "analyst"}
    settings = lab_settings(tmp_path, response_operators=roles)
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    engine = build_engine(migrated_database, settings, lab=lab)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "pending_approval"
    assert lab.applies == []

    api_settings = OperatorApiSettings.model_validate(
        {**settings.model_dump(), "jwt_issuer": ISSUER, "jwt_audience": "authenticated"}
    )
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    public.update({"kid": "integration-key", "alg": "RS256", "use": "sig"})
    jwks = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"keys": [public]}))
    )
    app = create_app(api_settings, database=migrated_database, client=jwks)

    def token(subject: str) -> str:
        now = datetime.now(UTC)
        return jwt.encode(
            {
                "sub": subject,
                "iss": ISSUER,
                "aud": "authenticated",
                "iat": now,
                "exp": now + timedelta(minutes=5),
                "role": "admin",
            },
            private,
            algorithm="RS256",
            headers={"kid": "integration-key"},
        )

    url = f"/api/v1/operator/responses/{response.id}/approve"
    in_lab = {"X-ADIS-Workspace": await lab_workspace(migrated_database, viewer, analyst)}
    async with (
        jwks,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        overview = await client.get(
            "/api/v1/operator/overview?range_hours=24",
            headers={"Authorization": f"Bearer {token(viewer)}", **in_lab},
        )
        assert overview.status_code == 200
        assert overview.json()["range_hours"] == 24
        assert isinstance(overview.json()["event_trend"], list)
        assert (
            await client.get(
                "/api/v1/operator/threats?range_hours=24",
                headers={"Authorization": f"Bearer {token(viewer)}"},
            )
        ).status_code == 200
        assert (
            await client.get(
                "/api/v1/operator/overview?range_hours=2",
                headers={"Authorization": f"Bearer {token(viewer)}"},
            )
        ).status_code == 422
        hidden = await client.post(
            url,
            headers={"Authorization": f"Bearer {token(viewer)}"},
            json={"reason": "Reviewed in the lab runbook"},
        )
        assert hidden.status_code == 404  # not in the viewer's personal workspace
        denied = await client.post(
            url,
            headers={"Authorization": f"Bearer {token(viewer)}", **in_lab},
            json={"reason": "Reviewed in the lab runbook"},
        )
        assert denied.status_code == 403
        assert (
            await response_for(migrated_database, decision.decision_id)
        ).status == "pending_approval"
        assert lab.applies == []
        assert "authorization.denied" in await audit_events(migrated_database, response.id)

        approved = await client.post(
            url,
            headers={"Authorization": f"Bearer {token(analyst)}", **in_lab},
            json={"reason": "Reviewed in the lab runbook"},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "approved"
        assert lab.applies == []  # API records only; it never calls the adapter
    for _ in range(3):
        await engine.run_once()
    finished = await response_for(migrated_database, decision.decision_id)
    assert finished.status == "successful"
    assert finished.approved_by == analyst
    assert len(lab.applies) == 1


async def test_detection_overview_anomaly_filters_and_memory_aggregates(
    migrated_database: Database, tmp_path: Path
) -> None:
    """The console's detection views read stored fusion results and Phase 5 memory."""
    viewer = str(uuid4())
    settings = lab_settings(tmp_path, response_operators={viewer: "viewer"})
    now = await database_now(migrated_database)
    hosts = (f"detect-a-{uuid4().hex[:6]}", f"detect-b-{uuid4().hex[:6]}")
    await stored_anomaly(migrated_database, host=hosts[0], at=now, score=0.9, seed=3)
    await stored_anomaly(migrated_database, host=hosts[0], at=now, score=0.8, seed=4)
    await stored_anomaly(migrated_database, host=hosts[1], at=now, score=0.2, seed=5)

    api_settings = OperatorApiSettings.model_validate(
        {**settings.model_dump(), "jwt_issuer": ISSUER, "jwt_audience": "authenticated"}
    )
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    public.update({"kid": "integration-key", "alg": "RS256", "use": "sig"})
    jwks = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"keys": [public]}))
    )
    app = create_app(api_settings, database=migrated_database, client=jwks)
    issued = datetime.now(UTC)
    token = jwt.encode(
        {
            "sub": viewer,
            "iss": ISSUER,
            "aud": "authenticated",
            "iat": issued,
            "exp": issued + timedelta(minutes=5),
        },
        private,
        algorithm="RS256",
        headers={"kid": "integration-key"},
    )
    personal = {"Authorization": f"Bearer {token}"}
    headers = {**personal, "X-ADIS-Workspace": await lab_workspace(migrated_database, viewer)}
    async with (
        jwks,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        mine = await client.get("/api/v1/operator/overview?range_hours=1", headers=personal)
        assert mine.status_code == 200
        assert mine.json()["anomalies"] == 0  # unattributed test data is lab data
        overview = await client.get("/api/v1/operator/overview?range_hours=1", headers=headers)
        assert overview.status_code == 200
        body = overview.json()
        assert body["anomalies"] >= 3
        assert sum(body["detection_levels"].values()) == body["anomalies"]
        assert sum(item["count"] for item in body["anomaly_trend"]) == body["anomalies"]
        assert 0.0 <= body["detector_means"]["final"] <= 1.0
        assert body["latest_event_at"] is not None
        assert body["latest_anomaly_at"] is not None
        assert len(body["top_hosts"]) <= 5
        assert body["top_hosts"][0]["anomalies"] >= 2

        by_host = await client.get(f"/api/v1/operator/anomalies?host={hosts[0]}", headers=headers)
        assert by_host.status_code == 200
        assert {item["host_id"] for item in by_host.json()["items"]} == {hosts[0]}
        assert len(by_host.json()["items"]) == 2
        level = by_host.json()["items"][0]["detection_level"]
        filtered = await client.get(
            "/api/v1/operator/anomalies",
            params={"host": hosts[0], "level": level or "unleveled"},
            headers=headers,
        )
        assert filtered.status_code == 200
        assert all(item["detection_level"] == level for item in filtered.json()["items"])
        assert (
            await client.get("/api/v1/operator/anomalies?level=severe", headers=headers)
        ).status_code == 422

        memory = await client.get("/api/v1/operator/memory/aggregates", headers=headers)
        assert memory.status_code == 200
        assert memory.json()["page"] == 1
        assert memory.json()["restricted"] is True  # shared memory: platform admins only
        for item in memory.json()["items"]:
            assert "metadata" not in item
            assert set(item["actions"]) == {"rate_limit", "deploy_honeypot", "block", "isolate"}
        assert (await client.get("/api/v1/operator/memory/aggregates")).status_code == 401
