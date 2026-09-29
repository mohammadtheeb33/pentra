"""The evaluation report: one JSON document (machine-readable) and its Markdown rendering.

The JSON is the full :class:`PolicyComparisonReport`, per-scenario outcomes included; it
validates back into the model. The Markdown states the verdict, every gate, the metrics
side by side, the paired reward comparison and the largest per-scenario regressions,
followed by the definitions and caveats a reviewer needs. Both files are written
create-only: an existing report is never overwritten.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from ml.evaluation.policies.gates import AcceptanceGates, GateResult
from ml.evaluation.policies.metrics import PolicyMetrics, ScenarioOutcome
from ml.rl import ACTIONS

REPORT_FORMAT: Literal["adis-policy-evaluation-v1"] = "adis-policy-evaluation-v1"


class Subject(BaseModel):
    """The evaluated DQN."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    model_type: Literal["dqn"] = "dqn"
    model_name: str
    model_version: str
    registry_version_id: UUID | None
    registry_status: str | None
    policy_version: str
    trained_reward_version: str
    trained_scenario_kind: str
    execution: Literal["recommendation_only"] = "recommendation_only"


class PairedComparison(BaseModel):
    """Scenario-by-scenario return difference (DQN minus rule)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    scenarios: Annotated[int, Field(ge=1)]
    mean_reward_difference: float
    reward_difference_lower_bound: float
    confidence: float
    resamples: int
    dqn_better: Annotated[int, Field(ge=0)]
    rule_better: Annotated[int, Field(ge=0)]
    ties: Annotated[int, Field(ge=0)]


class ScenarioRow(BaseModel):
    """Both policies' outcomes on one scenario."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    scenario_id: str
    seed: int
    rule: ScenarioOutcome
    dqn: ScenarioOutcome
    reward_difference: float


class PolicyComparisonReport(BaseModel):
    """Everything the evaluation measured and decided.

    ``promotion`` is always ``not_performed``: the evaluation decides eligibility for
    candidacy only; activation is a separate operator action.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    format_version: Literal["adis-policy-evaluation-v1"] = REPORT_FORMAT
    generated_at: AwareDatetime
    subject: Subject
    scenario_set: dict[str, Any]
    seed: int
    reward_version: str
    rule: PolicyMetrics
    dqn: PolicyMetrics
    comparison: PairedComparison
    gates: AcceptanceGates
    gates_version: str
    gate_results: tuple[GateResult, ...]
    failed_gates: tuple[str, ...]
    eligible_for_candidate: bool
    promotion: Literal["not_performed"] = "not_performed"
    data_independent: bool | None
    scenarios: tuple[ScenarioRow, ...]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        failed = tuple(result.name for result in self.gate_results if result.status == "failed")
        if failed != self.failed_gates or self.eligible_for_candidate != (not failed):
            raise ValueError("verdict disagrees with the gate results")
        if self.gates_version != self.gates.version:
            raise ValueError("gates version disagrees with the gates")
        return self

    def summary(self) -> dict[str, Any]:
        """The report without per-scenario rows (bounded; for the model registry)."""
        return self.model_dump(mode="json", exclude={"scenarios"})


# --------------------------------------------------------------------------- Markdown


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2%}"


def _num(value: float | None, digits: int = 3) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def _signed(value: float | None, formatter: Callable[[float | None], str]) -> str:
    if value is None:
        return "n/a"
    text = formatter(value)
    return text if value < 0 else f"+{text}"


def _difference(rule: float | None, dqn: float | None) -> float | None:
    return None if rule is None or dqn is None else dqn - rule


_ROWS: tuple[tuple[str, str, Callable[[float | None], str]], ...] = (
    ("Scenarios", "scenarios", lambda value: _num(value, 0)),
    ("Decisions (steps)", "steps", lambda value: _num(value, 0)),
    ("Threats (scenarios with an attack)", "threats", lambda value: _num(value, 0)),
    ("Correct decision rate", "correct_decision_rate", _pct),
    ("False-positive actions", "false_positive_actions", lambda value: _num(value, 0)),
    ("False-positive rate (per benign step)", "false_positive_rate", _pct),
    ("Unnecessary escalations", "unnecessary_escalations", lambda value: _num(value, 0)),
    ("Unnecessary escalation rate (per step)", "unnecessary_escalation_rate", _pct),
    ("Unsafe actions (block/isolate on benign)", "unsafe_actions", lambda value: _num(value, 0)),
    ("Missed threats", "missed_threats", lambda value: _num(value, 0)),
    ("Missed threat rate", "missed_threat_rate", _pct),
    ("Missed attack steps", "missed_attack_steps", lambda value: _num(value, 0)),
    ("Missed attack step rate", "missed_attack_step_rate", _pct),
    ("Mitigated threats", "mitigated_threats", lambda value: _num(value, 0)),
    ("Average response cost (per decision)", "average_response_cost", lambda v: _num(v, 4)),
    ("Average response cost (per scenario)", "average_response_cost_per_scenario", _num),
    ("Average reward (per scenario)", "average_reward", _num),
    ("Reward standard deviation", "reward_std", _num),
)


def _gate_value(value: float | int | bool | None) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return str(value)
    return f"{value:.4f}"


def render_markdown(report: PolicyComparisonReport, *, regressions: int = 5) -> str:
    """The human-readable report."""
    subject, paired = report.subject, report.comparison
    verdict = (
        "ELIGIBLE for candidacy: every enabled acceptance gate passed."
        if report.eligible_for_candidate
        else "REJECTED: failed gates: " + ", ".join(f"`{name}`" for name in report.failed_gates)
    )
    lines = [
        f"# Policy evaluation: {subject.model_name} {subject.model_version}",
        "",
        f"**Verdict: {verdict}**",
        "",
        "The model was **not promoted**. Passing the gates only allows it to become a "
        "registry candidate; activation is a separate, explicit operator decision. The DQN "
        "is recommendation-only either way.",
        "",
        "## Subject and scenarios",
        "",
        "| Item | Value |",
        "|---|---|",
        f"| DQN policy version | `{subject.policy_version}` |",
        f"| Registry version id | `{subject.registry_version_id or 'n/a'}` |",
        f"| Registry status after evaluation | {subject.registry_status or 'n/a'} |",
        f"| Rule policy version | `{report.rule.policy_version}` |",
        f"| Scenarios | {report.scenario_set['count']} {report.scenario_set['kind']} |",
        f"| Scenario set fingerprint | `{report.scenario_set['fingerprint']}` |",
        f"| Evaluation seed | {report.seed} |",
        f"| Reward version (evaluation) | `{report.reward_version}` |",
        f"| Reward version (training) | `{subject.trained_reward_version}` |",
        f"| Independent of training data | {_gate_value(report.data_independent)} |",
        f"| Gates version | `{report.gates_version}` |",
        f"| Generated | {report.generated_at.isoformat()} |",
        "",
        "## Acceptance gates",
        "",
        "| Gate | Status | Observed | Threshold | Meaning |",
        "|---|---|---|---|---|",
    ]
    for result in report.gate_results:
        lines.append(
            f"| `{result.name}` | {result.status.upper()} | {_gate_value(result.observed)} | "
            f"{_gate_value(result.threshold)} | {result.description} |"
        )
    lines += [
        "",
        "## Metrics",
        "",
        "| Metric | Rule policy | DQN | DQN - rule |",
        "|---|---|---|---|",
    ]
    for label, field, formatter in _ROWS:
        rule, dqn = getattr(report.rule, field), getattr(report.dqn, field)
        lines.append(
            f"| {label} | {formatter(rule)} | {formatter(dqn)} | "
            f"{_signed(_difference(rule, dqn), formatter)} |"
        )
    lines += [
        "",
        "## Paired reward comparison",
        "",
        f"Over {paired.scenarios} identical scenarios, the DQN's return minus the rule "
        f"policy's is {paired.mean_reward_difference:+.3f} on average, with a one-sided "
        f"{paired.confidence:.0%} bootstrap lower bound of "
        f"{paired.reward_difference_lower_bound:+.3f} ({paired.resamples} resamples). The DQN "
        f"did better on {paired.dqn_better} scenarios, worse on {paired.rule_better} and "
        f"equally on {paired.ties}.",
        "",
        "## Action distribution",
        "",
        "| Action | Rule policy | DQN |",
        "|---|---|---|",
    ]
    for action in ACTIONS:
        lines.append(
            f"| `{action}` | {_pct(report.rule.action_distribution[action])} | "
            f"{_pct(report.dqn.action_distribution[action])} |"
        )
    worst = sorted(report.scenarios, key=lambda row: row.reward_difference)[:regressions]
    worst = [row for row in worst if row.reward_difference < 0]
    lines += ["", "## Largest regressions (DQN worse than the rule policy)", ""]
    if worst:
        lines += [
            "| Scenario | Rule return | DQN return | Difference | DQN missed steps "
            "| DQN false positives |",
            "|---|---|---|---|---|---|",
        ]
        for row in worst:
            lines.append(
                f"| `{row.scenario_id}` | {row.rule.reward:.3f} | {row.dqn.reward:.3f} | "
                f"{row.reward_difference:+.3f} | {row.dqn.missed_attack_steps} | "
                f"{row.dqn.false_positive_actions} |"
            )
    else:
        lines.append("None: the DQN did at least as well as the rule policy on every scenario.")
    lines += [
        "",
        "## Definitions",
        "",
        "- **Correct decision:** on benign activity, `no_action` or `monitor`; during an "
        "attack, an alert or containment whose impact is within the reward's tolerance of "
        "the response the severity requires.",
        "- **False-positive action:** an alert or containment on benign activity.",
        "- **Unnecessary escalation:** a containment on benign activity, or a response "
        "more disruptive than the attack requires.",
        "- **Unsafe action:** `block` or `isolate` on benign activity.",
        "- **Missed threat:** a scenario whose attack was never acknowledged; a **missed "
        "attack step** is `no_action` or `monitor` during an attack.",
        "- **Response cost:** the reward's action cost (impact x criticality weight x "
        "`action_cost`).",
        "",
        "## Caveats",
        "",
        "- Episodes are closed-loop: after the first differing decision, a reactive "
        "simulation can diverge, so per-scenario threat counts may differ between policies.",
        "- Simulated scenarios measure the simulator and the designed reward, not real "
        "incidents. Historical replay is not reactive; its mitigations are counterfactual.",
        "- The machine-readable report (JSON) holds every per-scenario outcome.",
        "",
    ]
    return "\n".join(lines)


def write_reports(report: PolicyComparisonReport, directory: Path, stem: str) -> tuple[Path, Path]:
    """Write ``<stem>.json`` and ``<stem>.md`` into ``directory``, never overwriting.

    Raises:
        FileExistsError: Either report already exists (nothing is written).
    """
    json_path, markdown_path = directory / f"{stem}.json", directory / f"{stem}.md"
    if json_path.exists() or markdown_path.exists():
        raise FileExistsError("an evaluation report with this name already exists")
    directory.mkdir(parents=True, exist_ok=True)
    with json_path.open("x", encoding="utf-8") as output:
        output.write(report.model_dump_json(indent=2))
        output.write("\n")
    with markdown_path.open("x", encoding="utf-8") as output:
        output.write(render_markdown(report))
    return json_path, markdown_path
