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
    lab_settings,
    make_decision,
    response_for,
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
    async with (
        jwks,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        overview = await client.get(
            "/api/v1/operator/overview?range_hours=24",
            headers={"Authorization": f"Bearer {token(viewer)}"},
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
        denied = await client.post(
            url,
            headers={"Authorization": f"Bearer {token(viewer)}"},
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
            headers={"Authorization": f"Bearer {token(analyst)}"},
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
