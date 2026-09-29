"""DQN CLIs with private Storage: training seals, only passing the gates makes a candidate."""

import asyncio
import json
import sys
from pathlib import Path
from uuid import uuid4

import numpy as np
import pytest

from ml.evaluation.policies.gates import AcceptanceGates
from ml.evaluation.policies.report import PolicyComparisonReport
from packages.database import Database
from packages.dqn.artifacts import deserialize_policy
from packages.dqn.metadata import DQNParameters
from packages.model_registry.bootstrap import create_registry
from packages.model_registry.domain import ModelKey
from packages.model_registry.errors import NoActiveModelError
from packages.model_registry.storage import SupabaseArtifactStorage
from tests.services import require_variable

pytestmark = [pytest.mark.integration, pytest.mark.storage]


async def run(*arguments: str) -> int:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        *arguments,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        await asyncio.wait_for(process.communicate(), timeout=180)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    assert process.returncode is not None
    return process.returncode


async def test_dqn_clis_seal_evaluate_and_gate_without_promotion(
    migrated_database: Database,
    storage: SupabaseArtifactStorage,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SUPABASE_URL", require_variable("TEST_SUPABASE_STORAGE_URL"))
    monkeypatch.setenv(
        "SUPABASE_SERVICE_ROLE_KEY", require_variable("TEST_STORAGE_SERVICE_ROLE_KEY")
    )
    monkeypatch.setenv("MODEL_LOCAL_CACHE", str(tmp_path / "models"))
    parameters, report = tmp_path / "parameters.json", tmp_path / "report.json"
    parameters.write_text(
        DQNParameters(
            hidden_dims=(16,),
            batch_size=16,
            replay_capacity=400,
            warmup_steps=32,
            episodes=4,
            evaluation_interval=2,
            evaluation_episodes=2,
            test_episodes=2,
        ).model_dump_json(),
        encoding="utf-8",
    )
    version = uuid4().hex

    code = await run(
        "ml.training.dqn",
        "--model-version",
        version,
        "--parameters",
        str(parameters),
        "--checkpoint-every",
        "2",
        "--report",
        str(report),
    )

    assert code == 0
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["registry"]["status"] == "training"  # sealed; gates decide candidacy
    assert document["registry"]["is_active"] is False
    assert document["registry"]["artifact_bucket"] == "adis-models"
    assert document["metadata"]["execution"] == "recommendation_only"
    assert len(document["history"]) == 4
    assert set(document["test"]) == {"dqn", "baseline", "random"}
    assert (tmp_path / "models" / "dqn" / "dqn" / version / "checkpoint.pt").is_file()

    registry = create_registry(migrated_database, storage)
    key = ModelKey(model_type="dqn", model_name="dqn", version=version)
    resolved = await registry.resolve_artifact(key)
    policy = deserialize_policy(resolved.data, expected_version=version)
    assert policy.policy_version == document["policy_version"]
    assert policy.recommend(np.zeros(16, dtype=np.float32)).execution == "recommendation_only"
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version("dqn")

    # The same version cannot be trained again, and nothing was overwritten.
    assert (
        await run(
            "ml.training.dqn", "--model-version", version, "--report", str(tmp_path / "again.json")
        )
        == 2
    )
    assert await storage.read(key.artifact_path) == resolved.data

    # Evaluation against the rule policy; open gates make the version a candidate.
    gates = tmp_path / "gates.json"
    gates.write_text(
        AcceptanceGates(
            min_scenarios=10,
            min_threats=0,
            min_reward_improvement=None,
            max_correct_decision_rate_drop=None,
            max_false_positive_rate_increase=None,
            max_unnecessary_escalation_rate_increase=None,
            max_unsafe_action_rate_increase=None,
            max_missed_threat_rate_increase=None,
            max_missed_attack_step_rate_increase=None,
            max_response_cost_increase=None,
        ).model_dump_json(),
        encoding="utf-8",
    )
    evaluation = [
        "ml.evaluation.policies",
        "--model-version",
        version,
        "--episodes",
        "10",
        "--gates",
        str(gates),
        "--output-dir",
        str(tmp_path / "evaluation"),
    ]
    assert await run(*evaluation, "--report-only") == 0
    stem = tmp_path / "evaluation" / f"dqn-{version}-evaluation"
    assert (await registry.get_version(key)).status == "training"
    assert await run(*evaluation) == 2  # the reports exist: never overwritten
    for suffix in (".json", ".md"):
        stem.with_suffix(suffix).rename(tmp_path / f"report-only{suffix}")

    assert await run(*evaluation) == 0
    evaluated = PolicyComparisonReport.model_validate_json(
        stem.with_suffix(".json").read_text(encoding="utf-8")
    )
    assert evaluated.eligible_for_candidate
    assert evaluated.subject.registry_status == "candidate"
    assert evaluated.subject.policy_version == policy.policy_version
    assert "**Verdict: ELIGIBLE" in stem.with_suffix(".md").read_text(encoding="utf-8")
    assert (await registry.get_version(key)).status == "candidate"
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version("dqn")


async def test_failing_the_gates_exits_1_and_fails_the_version(
    migrated_database: Database,
    storage: SupabaseArtifactStorage,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SUPABASE_URL", require_variable("TEST_SUPABASE_STORAGE_URL"))
    monkeypatch.setenv(
        "SUPABASE_SERVICE_ROLE_KEY", require_variable("TEST_STORAGE_SERVICE_ROLE_KEY")
    )
    monkeypatch.setenv("MODEL_LOCAL_CACHE", str(tmp_path / "models"))
    parameters, gates = tmp_path / "parameters.json", tmp_path / "gates.json"
    parameters.write_text(
        DQNParameters(
            hidden_dims=(8,),
            batch_size=16,
            replay_capacity=200,
            warmup_steps=32,
            episodes=2,
            evaluation_interval=2,
            evaluation_episodes=1,
            test_episodes=1,
        ).model_dump_json(),
        encoding="utf-8",
    )
    gates.write_text(
        AcceptanceGates(
            min_scenarios=10, min_threats=0, min_reward_improvement=1_000.0
        ).model_dump_json(),
        encoding="utf-8",
    )
    version = uuid4().hex
    assert (
        await run(
            "ml.training.dqn",
            "--model-version",
            version,
            "--parameters",
            str(parameters),
            "--report",
            str(tmp_path / "training.json"),
        )
        == 0
    )

    code = await run(
        "ml.evaluation.policies",
        "--model-version",
        version,
        "--episodes",
        "10",
        "--gates",
        str(gates),
        "--output-dir",
        str(tmp_path),
    )

    assert code == 1
    registry = create_registry(migrated_database, storage)
    key = ModelKey(model_type="dqn", model_name="dqn", version=version)
    assert (await registry.get_version(key)).status == "failed"
    text = (tmp_path / f"dqn-{version}-evaluation.md").read_text(encoding="utf-8")
    assert "**Verdict: REJECTED: failed gates:" in text
    assert "`reward_improvement`" in text
