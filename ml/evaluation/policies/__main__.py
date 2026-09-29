"""Evaluate a registered DQN against the rule policy: python -m ml.evaluation.policies --help.

Both policies play identical scenarios: simulated (--episodes, optionally configured with
--simulation) or every episode of labelled historical JSONL (--historical). The rule
policy is the configured baseline (RESPONSE_POLICY_*). A JSON and a Markdown report are
written to --output-dir (never overwritten). Unless --report-only, the version (a sealed
DQN still in training) becomes a candidate when every enabled acceptance gate passes and
is marked failed otherwise. The DQN is never activated.

Exit codes: 0 eligible (gates passed), 1 not eligible (gates failed), 2 error.
"""

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from ml.evaluation.policies.gates import AcceptanceGates
from ml.evaluation.policies.registered import gate_version
from ml.evaluation.policies.report import PolicyComparisonReport, write_reports
from ml.evaluation.policies.scenarios import ScenarioSet
from ml.rl import (
    EnvironmentConfig,
    HistoricalScenarioSource,
    SimulationConfig,
    load_historical_jsonl,
)
from packages.config import ConfigurationError, ResponsePolicySettings, load_settings
from packages.database import Database
from packages.dqn.errors import DQNError
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.model_registry.domain import ModelKey
from packages.model_registry.errors import RegistryError
from packages.observability import configure_logging
from packages.response import ResponsePolicy

logger = logging.getLogger("adis.policy_evaluation")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-name", default="dqn")
    parser.add_argument("--model-version", required=True)
    parser.add_argument("--gates", type=Path, help="AcceptanceGates JSON; strict defaults")
    parser.add_argument("--environment", type=Path, help="EnvironmentConfig JSON (reward)")
    scenarios = parser.add_mutually_exclusive_group()
    scenarios.add_argument("--historical", type=Path, help="Labelled HistoricalStep JSONL")
    scenarios.add_argument("--episodes", type=int, default=200, help="Simulated scenarios")
    parser.add_argument("--simulation", type=Path, help="SimulationConfig JSON")
    parser.add_argument("--seed", type=int, default=2026, help="Evaluation seed")
    parser.add_argument("--actor", default="adis-evaluation")
    parser.add_argument("--report-only", action="store_true", help="Do not change the registry")
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser


def _scenarios(args: argparse.Namespace) -> ScenarioSet:
    environment = (
        EnvironmentConfig()
        if args.environment is None
        else EnvironmentConfig.model_validate_json(args.environment.read_bytes())
    )
    if args.historical is not None:
        if args.simulation is not None:
            raise ValueError("--simulation applies to simulated scenarios only")
        source = HistoricalScenarioSource(load_historical_jsonl(args.historical))
        return ScenarioSet.historical(source, seed=args.seed, environment=environment)
    simulation = (
        SimulationConfig()
        if args.simulation is None
        else SimulationConfig.model_validate_json(args.simulation.read_bytes())
    )
    return ScenarioSet.simulated(
        count=args.episodes, seed=args.seed, simulation=simulation, environment=environment
    )


def main() -> int:
    """Evaluate, write both reports and decide candidacy; see the module docstring."""
    args = _parser().parse_args()
    try:
        settings = load_settings(RegistrySettings)
        configure_logging(settings)
        stem = f"{args.model_name}-{args.model_version}-evaluation"
        for suffix in (".json", ".md"):
            if (args.output_dir / f"{stem}{suffix}").exists():
                raise ValueError("an evaluation report with this name already exists")
        rule_policy = ResponsePolicy.from_settings(load_settings(ResponsePolicySettings))
        gates = (
            AcceptanceGates()
            if args.gates is None
            else AcceptanceGates.model_validate_json(args.gates.read_bytes())
        )
        scenarios = _scenarios(args)
        report = asyncio.run(_evaluate(settings, args, scenarios, rule_policy, gates))
        json_path, markdown_path = write_reports(report, args.output_dir, stem)
    except (
        ConfigurationError,
        ValidationError,
        DQNError,
        RegistryError,
        SQLAlchemyError,
        ValueError,
        OSError,
    ) as error:
        logger.error(
            "policy evaluation failed",
            extra={"action": "policy_evaluation_failed", "error_type": type(error).__name__},
        )
        return 2
    logger.info(
        "policy evaluation finished",
        extra={
            "action": "policy_evaluation_finished",
            "model_version": args.model_version,
            "eligible": report.eligible_for_candidate,
            "failed_gates": list(report.failed_gates),
            "registry_status": report.subject.registry_status,
            "report_json": str(json_path),
            "report_markdown": str(markdown_path),
        },
    )
    return 0 if report.eligible_for_candidate else 1


async def _evaluate(
    settings: RegistrySettings,
    args: argparse.Namespace,
    scenarios: ScenarioSet,
    rule_policy: ResponsePolicy,
    gates: AcceptanceGates,
) -> PolicyComparisonReport:
    key = ModelKey(model_type="dqn", model_name=args.model_name, version=args.model_version)
    async with (
        Database.from_settings(settings, application_name=settings.app_name) as database,
        create_storage(settings) as storage,
    ):
        report, _ = await gate_version(
            create_registry(database, storage),
            key,
            scenarios,
            rule_policy=rule_policy,
            gates=gates,
            seed=args.seed,
            actor=args.actor,
            report_only=args.report_only,
        )
    return report


if __name__ == "__main__":
    sys.exit(main())
