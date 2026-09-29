"""The machine-readable and human-readable evaluation reports."""

from pathlib import Path
from typing import Final

import pytest
from pydantic import ValidationError

from ml.evaluation.policies.comparison import compare
from ml.evaluation.policies.gates import AcceptanceGates
from ml.evaluation.policies.report import (
    PolicyComparisonReport,
    render_markdown,
    write_reports,
)
from ml.evaluation.policies.scenarios import ScenarioSet
from ml.rl import ACTIONS
from packages.model_registry.domain import checked_json
from packages.response import ResponsePolicy
from tests.unit.policy_evaluation.support import always, subject

SCENARIOS: Final = ScenarioSet.simulated(count=30, seed=8)


@pytest.fixture(scope="module")
def rejected() -> PolicyComparisonReport:
    dqn = always("isolate")
    return compare(
        SCENARIOS,
        dqn,
        rule_policy=ResponsePolicy(),
        gates=AcceptanceGates(min_scenarios=30, min_threats=5),
        seed=8,
        subject=subject(dqn),
        training_dataset=None,
    )


@pytest.fixture(scope="module")
def eligible() -> PolicyComparisonReport:
    dqn = always("monitor")
    return compare(
        SCENARIOS,
        dqn,
        rule_policy=ResponsePolicy(),
        gates=AcceptanceGates(
            min_scenarios=30,
            min_threats=0,
            min_reward_improvement=None,
            max_correct_decision_rate_drop=None,
            max_missed_threat_rate_increase=None,
            max_missed_attack_step_rate_increase=None,
            max_response_cost_increase=None,
        ),
        seed=8,
        subject=subject(dqn),
        training_dataset=None,
    )


def test_json_report_round_trips(rejected: PolicyComparisonReport) -> None:
    restored = PolicyComparisonReport.model_validate_json(rejected.model_dump_json())

    assert restored == rejected
    assert restored.format_version == "adis-policy-evaluation-v1"
    assert len(restored.scenarios) == 30


def test_verdict_must_match_the_gates(rejected: PolicyComparisonReport) -> None:
    fields = rejected.model_dump()

    for change in (
        {"eligible_for_candidate": True},
        {"failed_gates": ()},
        {"gates_version": "gates-v1:" + "0" * 64},
        {"promotion": "activated"},
    ):
        with pytest.raises(ValidationError):
            PolicyComparisonReport.model_validate({**fields, **change})


def test_summary_is_bounded_for_the_registry(rejected: PolicyComparisonReport) -> None:
    summary = rejected.summary()

    assert "scenarios" not in summary
    assert checked_json(summary) == summary
    assert summary["eligible_for_candidate"] is False
    assert summary["gates_version"] == rejected.gates.version


def test_markdown_states_the_rejection(rejected: PolicyComparisonReport) -> None:
    text = render_markdown(rejected)

    assert "**Verdict: REJECTED: failed gates:" in text
    assert "`unsafe_action_rate_increase`" in text
    assert "**not promoted**" in text
    for result in rejected.gate_results:
        assert f"| `{result.name}` | {result.status.upper()} |" in text
    for action in ACTIONS:
        assert f"| `{action}` |" in text
    assert "| Correct decision rate |" in text
    assert "| Average response cost (per decision) |" in text
    assert "| Average reward (per scenario) |" in text
    assert rejected.scenario_set["fingerprint"] in text


def test_markdown_states_eligibility(eligible: PolicyComparisonReport) -> None:
    text = render_markdown(eligible)

    assert eligible.eligible_for_candidate
    assert "**Verdict: ELIGIBLE for candidacy" in text
    assert "DISABLED" in text
    assert "**not promoted**" in text


def test_markdown_lists_the_largest_regressions(rejected: PolicyComparisonReport) -> None:
    text = render_markdown(rejected, regressions=3)
    worst = sorted(rejected.scenarios, key=lambda row: row.reward_difference)[:3]

    for row in worst:
        assert f"| `{row.scenario_id}` |" in text


def test_reports_are_written_create_only(rejected: PolicyComparisonReport, tmp_path: Path) -> None:
    json_path, markdown_path = write_reports(rejected, tmp_path / "reports", "dqn-v1-evaluation")

    assert PolicyComparisonReport.model_validate_json(json_path.read_text("utf-8")) == rejected
    assert markdown_path.read_text("utf-8") == render_markdown(rejected)
    with pytest.raises(FileExistsError):
        write_reports(rejected, tmp_path / "reports", "dqn-v1-evaluation")


def test_an_existing_markdown_report_blocks_both(
    rejected: PolicyComparisonReport, tmp_path: Path
) -> None:
    (tmp_path / "dqn-v1-evaluation.md").write_text("earlier review", encoding="utf-8")

    with pytest.raises(FileExistsError):
        write_reports(rejected, tmp_path, "dqn-v1-evaluation")
    assert not (tmp_path / "dqn-v1-evaluation.json").exists()
    assert (tmp_path / "dqn-v1-evaluation.md").read_text("utf-8") == "earlier review"
