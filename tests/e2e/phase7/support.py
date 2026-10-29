"""Deploy the frozen Phase 7.2 lab candidate, seed host history, and act as an operator.

Everything here targets the disposable test services of ``tests/e2e``: the database of
``TEST_DATABASE_URL`` (migrated and emptied by the fixtures), the broker of
``TEST_KAFKA_BOOTSTRAP_SERVERS`` and, when used, the Redis of ``TEST_REDIS_URL`` under a
unique key prefix. Nothing reaches a hosted project or a real network.
"""

import asyncio
import hashlib
import json
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from uuid import NAMESPACE_URL, UUID, uuid5

import httpx
import httpx2
import jwt
import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from apps.operator_api.app import create_app
from apps.operator_api.settings import OperatorApiSettings
from ml.datasets.benchmarks.lab import feature_vectors, on_time
from ml.datasets.lab_scenarios import LabScenarioConfig, generate, lab_host
from ml.evaluation.detection.lab import AE_VERSION, IF_VERSION
from packages.autoencoder.artifacts import deserialize_model as load_autoencoder
from packages.autoencoder.preprocessing import PREPROCESSING_VERSION
from packages.calibration import CalibrationTargets, LabelledScore, calibrate, detector_identity
from packages.database import Database
from packages.database.models import AnomalyResultRecord
from packages.database.repositories import (
    CalibrationRepository,
    FeatureVectorRepository,
    SecurityEventRepository,
)
from packages.detection.artifacts import deserialize_model as load_forest
from packages.features import FEATURE_SET_V2, FEATURE_SET_VERSION
from packages.model_registry.autoencoder import AutoencoderValidator
from packages.model_registry.domain import AuditContext, ModelKey, TrainingRun
from packages.model_registry.isolation_forest import IsolationForestValidator
from packages.model_registry.service import ModelRegistry
from tests.integration.response_engine.support import lab_workspace
from tests.unit.model_registry.helpers import MemoryStorage

REPO: Final = Path(__file__).resolve().parents[3]
PHASE7: Final = REPO / "ml" / "experiments" / "phase7"
PHASE7R: Final = REPO / "ml" / "experiments" / "phase7r"
ISSUER: Final = "https://auth.lab.test/auth/v1"
OP_B: Final = "OP-B validation-max-F1"


@dataclass(frozen=True)
class Candidate:
    """A frozen lab candidate: its freeze, its cached artifacts and their versions."""

    name: str
    freeze: Path
    cache: Path
    if_version: str
    ae_version: str
    feature_set: str


LAB_V1: Final = Candidate(
    "the Phase 7.2 lab candidate",
    PHASE7 / "detection" / "adis_lab_v1" / "freeze.json",
    PHASE7 / "cache" / "adis_lab_v1",
    IF_VERSION,
    AE_VERSION,
    FEATURE_SET_VERSION,
)
LAB_V2: Final = Candidate(
    "the remediation's lab candidate (feature set 2.0)",
    PHASE7R / "detection" / "adis_lab_v2" / "freeze.json",
    PHASE7R / "cache" / "adis_lab_v2",
    "p7r-lab-if-v2",
    "p7r-lab-ae-v2",
    FEATURE_SET_V2,
)
LAB_FREEZE: Final = LAB_V1.freeze
LAB_CACHE: Final = LAB_V1.cache


def frozen(candidate: Candidate = LAB_V1) -> dict[str, Any]:
    """A frozen lab candidate, or skip when it has not been produced."""
    if not candidate.freeze.is_file():
        pytest.skip(f"{candidate.name} has not been frozen yet")
    document: dict[str, Any] = json.loads(candidate.freeze.read_text(encoding="utf-8"))
    return document


def fusion_threshold(candidate: Candidate = LAB_V1) -> float:
    """The frozen OP-B fusion threshold: the operating point deployed as the threat cut-off."""
    value = frozen(candidate)["detectors"]["fusion"]["thresholds"][OP_B]["threshold"]
    assert isinstance(value, float)
    return value


def fusion_environment(candidate: Candidate) -> dict[str, str]:
    """``FUSION_*_WEIGHT`` settings of a candidate frozen with chosen weights (else none)."""
    fusion = frozen(candidate)["fusion"]
    if "if_weight" not in fusion:
        return {}
    return {
        "FUSION_IF_WEIGHT": repr(fusion["if_weight"]),
        "FUSION_AE_WEIGHT": repr(fusion["ae_weight"]),
        "FUSION_STAT_WEIGHT": repr(fusion["stat_weight"]),
    }


async def frozen_registry(database: Database, candidate: Candidate = LAB_V1) -> ModelRegistry:
    """A registry whose active versions are the frozen lab artifacts (checksums verified)."""
    document = frozen(candidate)
    registry = ModelRegistry(
        database,
        MemoryStorage(),
        validators={
            "isolation_forest": IsolationForestValidator(),
            "autoencoder": AutoencoderValidator(),
        },
    )
    audit = AuditContext(actor="phase7-e2e", reason="Deploy the frozen Phase 7.2 lab candidate")
    for model_type, file_name, version, preprocessing in (
        ("isolation_forest", "forest.adis", candidate.if_version, "iforest-1.0"),
        ("autoencoder", "autoencoder.adis", candidate.ae_version, PREPROCESSING_VERSION),
    ):
        data = (candidate.cache / file_name).read_bytes()
        expected = document["detectors"][model_type]["artifacts"][file_name]
        assert hashlib.sha256(data).hexdigest() == expected, f"{file_name} differs from its freeze"
        # The registry records what the artifact says, exactly as the training path does.
        artifact_metadata = (
            load_forest(data, expected_version=version).metadata
            if model_type == "isolation_forest"
            else load_autoencoder(data, expected_version=version).metadata
        )
        key = ModelKey(model_type=model_type, model_name=model_type, version=version)
        await registry.register_training_run(
            TrainingRun(
                key=key,
                feature_schema_version=candidate.feature_set,
                preprocessing_version=preprocessing,
                training_dataset={"source": f"TRAIN of {candidate.name}"},
                hyperparameters=artifact_metadata.parameters.model_dump(mode="json"),
                training_started_at=datetime.now(UTC),
            ),
            audit=audit,
        )
        await registry.register_model_version(
            key,
            data,
            metadata={"artifact_metadata": artifact_metadata.model_dump(mode="json")},
            metrics={"phase7_freeze": document["created_at"]},
            audit=audit,
        )
        await registry.mark_candidate(key, audit=audit)
        await registry.activate_version(key, audit=audit)
    return registry


async def seed_history(
    database: Database,
    host_indexes: Sequence[int],
    *,
    until: datetime,
    minutes: int = 180,
    feature_set_version: str = FEATURE_SET_VERSION,
) -> int:
    """Lab-profile benign activity of each host up to ``until``, stored as the pipeline would.

    The same simulator as ADIS-LAB-v1 (no attacks), replayed on time, with the reference
    extractor's vectors: the hosts look like the hosts the frozen models learned.
    """
    run = generate(
        LabScenarioConfig(
            run_id="p7-sim-history",
            start=until - timedelta(minutes=minutes),
            duration_minutes=minutes,
            hosts=max(host_indexes),
            attacks=0,
            seed=73,
        )
    )
    wanted = {lab_host(index) for index in host_indexes}
    events = [event for event in on_time(run.events) if event.host_id in wanted]
    vectors = feature_vectors(events, feature_set_version=feature_set_version)
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await FeatureVectorRepository(session).store_vectors(vectors)
    return len(events)


async def post_all(
    client: httpx2.AsyncClient,
    events: Sequence[Mapping[str, Any]],
    token: str,
    *,
    attempts: int = 30,
) -> int:
    """Post in batches of 50, retrying 429 and 503; returns the events accepted.

    ``attempts`` bounds the retries of one batch (about two seconds apart at most), as a
    client with a retry budget would; outage tests give it more than an outage lasts.
    """
    accepted = 0
    for first in range(0, len(events), 50):
        body = {"events": list(events[first : first + 50])}
        for attempt in range(attempts):
            response = await client.post(
                "/api/v1/events/batch", json=body, headers={"Authorization": f"Bearer {token}"}
            )
            if response.status_code in (429, 503):
                await asyncio.sleep(min(2.0, 0.2 * (attempt + 1)))
                continue
            assert response.status_code == 202, response.text
            assert response.json()["rejected_count"] == 0
            accepted += int(response.json()["accepted_count"])
            break
        else:
            pytest.fail("the API stayed unavailable")
    return accepted


async def settle(
    probe: Callable[[], Awaitable[object]], *, quiet_seconds: float = 3.0, limit: float = 120.0
) -> None:
    """Wait until ``probe`` returns the same value for ``quiet_seconds``."""
    async with asyncio.timeout(limit):
        previous = await probe()
        stable_since = asyncio.get_running_loop().time()
        while asyncio.get_running_loop().time() - stable_since < quiet_seconds:
            await asyncio.sleep(0.5)
            current = await probe()
            if current != previous:
                previous, stable_since = current, asyncio.get_running_loop().time()


@dataclass(frozen=True)
class Operator:
    """An in-process operator API with locally signed Supabase-style tokens.

    Simulated telemetry belongs to no network, so requests act in the lab workspace,
    which every given role joins.
    """

    client: httpx.AsyncClient
    sign: Callable[..., str]
    workspace: str | None = None

    def headers(self, subject: str, **claims: object) -> dict[str, str]:
        """Authorization headers for ``subject`` (extra or overriding ``claims``)."""
        headers = {"Authorization": f"Bearer {self.sign(subject, **claims)}"}
        if self.workspace is not None:
            headers["X-ADIS-Workspace"] = self.workspace
        return headers


@asynccontextmanager
async def operator_api(
    database: Database, roles: Mapping[str, str], **settings: object
) -> AsyncIterator[Operator]:
    """The operator API over ``database``, trusting one generated RSA key (mocked JWKS).

    ``sign(subject, key=..., **claims)`` signs with the trusted key unless another
    private key is given (an attacker's key for negative tests).
    """
    api_settings = OperatorApiSettings.model_validate(
        {
            "app_env": "test",
            "supabase_db_url": "postgresql://unused:unused@127.0.0.1:1/unused",
            "jwt_issuer": ISSUER,
            "jwt_audience": "authenticated",
            "response_operators": dict(roles),
            **settings,
        }
    )
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    public.update({"kid": "phase7-key", "alg": "RS256", "use": "sig"})
    jwks = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"keys": [public]}))
    )
    app = create_app(api_settings, database=database, client=jwks)

    def sign(subject: str, *, key: rsa.RSAPrivateKey | None = None, **claims: object) -> str:
        now = datetime.now(UTC)
        payload: dict[str, object] = {
            "sub": subject,
            "iss": ISSUER,
            "aud": "authenticated",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            **claims,
        }
        return jwt.encode(payload, key or private, algorithm="RS256", headers={"kid": "phase7-key"})

    async with (
        jwks,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        yield Operator(client, sign, await lab_workspace(database, *roles))


async def approve_frozen_calibration(database: Database, anomaly_id: UUID) -> UUID:
    """Approve the Step 7.2 tier calibration for the live deployment, as an operator would.

    The ``cp-fpr-v1`` thresholds are recomputed from the saved validation scores, so they
    equal the freeze's OP-C; only the detector identity (registry version ids) is the
    live one.
    """
    document = frozen()
    scores = np.load(LAB_CACHE / "validation_scores.npz", allow_pickle=False)
    async with database.session() as session:
        anomaly = await session.get(AnomalyResultRecord, anomaly_id)
    assert anomaly is not None
    samples = [
        LabelledScore(
            event_id=uuid5(NAMESPACE_URL, str(vector)),
            score=float(score),
            label="malicious" if truth else "benign",
        )
        for vector, score, truth in zip(
            scores["vector_ids"], scores["fusion"], scores["truth"], strict=True
        )
    ]
    result = calibrate(
        samples,
        CalibrationTargets(),
        fusion_version=anomaly.fusion_version,
        model_versions=detector_identity(anomaly.model_versions),
        environment="lab",
        label_sources=[("lab_scenario", "p7-lab-v1")],
    )
    frozen_tiers = document["detectors"]["fusion"]["thresholds"]
    for tier, value in result.tiers.items():
        assert value.threshold == frozen_tiers[f"OP-C {tier}"]["threshold"], tier
    async with database.transaction() as session:
        repository = CalibrationRepository(session)
        await repository.store(result, created_by="phase7-e2e")
        await repository.approve(
            result.id,
            actor="phase7-e2e",
            reason="Phase 7.2 frozen lab calibration, reviewed for the lab",
            now=datetime.now(UTC),
        )
    return result.id
