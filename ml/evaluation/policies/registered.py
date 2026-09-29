"""Gate a registered DQN: evaluate it against the rule policy, then decide its candidacy.

``gate_version`` is the only path by which a DQN becomes a registry candidate:

1. the version must be a sealed DQN artifact still in ``training``;
2. the artifact is resolved (registry checksum and DQN validator) and evaluated against
   the rule policy on identical scenarios;
3. the report summary is stored in the version's metrics;
4. if every enabled gate passed, the version becomes a ``candidate``; otherwise it is
   marked ``failed`` with the failed gates as the journal reason.

It never activates a model. ``report_only`` evaluates any sealed version without
changing its state.
"""

import asyncio
from typing import Any

from ml.evaluation.policies.comparison import compare
from ml.evaluation.policies.gates import AcceptanceGates
from ml.evaluation.policies.report import PolicyComparisonReport, Subject
from ml.evaluation.policies.scenarios import ScenarioSet
from packages.database.models.model_versions import ModelStatus
from packages.dqn.artifacts import deserialize_policy
from packages.model_registry.domain import AuditContext, ModelKey, ModelVersion
from packages.model_registry.errors import InvalidTransitionError
from packages.model_registry.service import ModelRegistry
from packages.response import ResponsePolicy

MAX_REASON = 512


async def gate_version(
    registry: ModelRegistry,
    key: ModelKey,
    scenarios: ScenarioSet,
    *,
    rule_policy: ResponsePolicy,
    gates: AcceptanceGates,
    seed: int,
    actor: str,
    report_only: bool = False,
) -> tuple[PolicyComparisonReport, ModelVersion]:
    """Evaluate ``key`` against ``rule_policy`` and, unless ``report_only``, decide candidacy.

    Raises:
        ValueError: ``key`` is not a DQN identity.
        InvalidTransitionError: The version has no artifact, or (when gating) is not
            a sealed version still in training.
        RegistryError: A registry operation or artifact validation failed.
    """
    if key.model_type != "dqn":
        raise ValueError("policy evaluation requires model_type=dqn")
    entry = await registry.get_version(key)
    if entry.artifact_checksum is None:
        raise InvalidTransitionError("the version has no sealed artifact to evaluate")
    if not report_only and entry.status != ModelStatus.TRAINING:
        raise InvalidTransitionError("only a sealed DQN still in training can be gated")
    resolved = await registry.resolve_artifact(key)
    policy = await asyncio.to_thread(
        deserialize_policy, resolved.data, expected_version=key.version
    )
    training = policy.metadata.training

    def subject(status: str) -> Subject:
        return Subject(
            model_name=key.model_name,
            model_version=key.version,
            registry_version_id=entry.id,
            registry_status=status,
            policy_version=policy.policy_version,
            trained_reward_version=training.reward_version,
            trained_scenario_kind=training.scenario_kind,
        )

    report = await asyncio.to_thread(
        compare,
        scenarios,
        policy,
        rule_policy=rule_policy,
        gates=gates,
        seed=seed,
        subject=subject(entry.status.value),
        training_dataset=entry.training_dataset,
    )
    if report_only:
        return report, entry
    metrics: dict[str, Any] = {**entry.metrics, "acceptance": report.summary()}
    await registry.store_metrics(
        key,
        metrics,
        audit=AuditContext(actor=actor, reason="evaluated against the rule policy"),
    )
    if report.eligible_for_candidate:
        decided = await registry.mark_candidate(
            key,
            audit=AuditContext(actor=actor, reason=f"acceptance gates passed ({gates.version})"),
        )
    else:
        reason = "acceptance gates failed: " + ", ".join(report.failed_gates)
        decided = await registry.mark_failed(
            key, audit=AuditContext(actor=actor, reason=reason[:MAX_REASON])
        )
    final = report.model_copy(update={"subject": subject(decided.status.value)})
    return PolicyComparisonReport.model_validate(final.model_dump()), decided
