"""The action registry: the fixed plan of every Phase 3 action.

No string from input is ever turned into runtime behavior except through
:func:`resolve_action`, which accepts exactly the six action names and nothing else (no
case folding, no alias). Each action's plan is code: an ordered tuple of effects, the safe
(internal) ones first and at most one gated (external) effect last.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, cast

from pydantic import JsonValue

from packages.execution.contracts import (
    ACTION_TYPES,
    ActionParameters,
    ActionType,
    EffectName,
    HoneypotTemplate,
    Impact,
    MutationScope,
    Reversibility,
    Severity,
)
from packages.execution.errors import InvalidRequestError
from packages.response.eligibility import ACTIVE_RESPONSES
from packages.security.authorization import Permission


@dataclass(frozen=True, slots=True)
class EffectSpec:
    """One step of a plan.

    Attributes:
        name: The effect.
        scope: ``internal`` effects write ADIS's own records; ``external`` ones may change
            a lab target and run only with a permit from the safety gate.
        reversibility: Whether the effect can be undone (internal records cannot).
    """

    name: EffectName
    scope: MutationScope
    reversibility: Reversibility

    @property
    def gated(self) -> bool:
        """Whether the effect needs the safety gate (it may change something outside ADIS)."""
        return self.scope == "external"


@dataclass(frozen=True, slots=True)
class ActionSpec:
    """An action's plan and the rules that govern it."""

    action: ActionType
    impact: Impact
    effects: tuple[EffectSpec, ...]
    approve_permission: Permission | None
    may_be_automatic: bool

    @property
    def gated_effect(self) -> EffectSpec | None:
        """The effect that needs the safety gate, if any (always the last)."""
        last = self.effects[-1]
        return last if last.gated else None

    @property
    def reversibility(self) -> Reversibility:
        """The reversibility of the gated effect (``not_applicable`` for safe actions)."""
        gated = self.gated_effect
        return "not_applicable" if gated is None else gated.reversibility

    @property
    def safe_effects(self) -> tuple[EffectSpec, ...]:
        """The internal effects, in order."""
        return tuple(effect for effect in self.effects if not effect.gated)

    def describe(self) -> dict[str, JsonValue]:
        """A JSON description of the plan (stored with every response)."""
        return {
            "action": self.action,
            "impact": self.impact,
            "reversibility": self.reversibility,
            "effects": [
                {
                    "effect": effect.name,
                    "scope": effect.scope,
                    "reversibility": effect.reversibility,
                }
                for effect in self.effects
            ],
        }


def _safe(name: EffectName) -> EffectSpec:
    return EffectSpec(name, "internal", "not_applicable")


_AWARENESS: Final = (_safe("log_event"), _safe("create_alert"), _safe("notify_operator"))

ACTION_REGISTRY: Final[Mapping[ActionType, ActionSpec]] = MappingProxyType(
    {
        "monitor": ActionSpec(
            "monitor",
            "safe",
            (_safe("log_event"), _safe("increase_monitoring")),
            approve_permission=None,
            may_be_automatic=True,
        ),
        "alert": ActionSpec(
            "alert", "safe", _AWARENESS, approve_permission=None, may_be_automatic=True
        ),
        "rate_limit": ActionSpec(
            "rate_limit",
            "high",
            (*_AWARENESS, EffectSpec("rate_limit", "external", "reversible")),
            approve_permission="responses:approve",
            may_be_automatic=True,
        ),
        "deploy_honeypot": ActionSpec(
            "deploy_honeypot",
            "high",
            (*_AWARENESS, EffectSpec("deploy_honeypot", "external", "partially_reversible")),
            approve_permission="responses:approve",
            may_be_automatic=False,
        ),
        "block": ActionSpec(
            "block",
            "high",
            (*_AWARENESS, EffectSpec("block", "external", "reversible")),
            approve_permission="responses:approve",
            may_be_automatic=False,
        ),
        "isolate": ActionSpec(
            "isolate",
            "high",
            (*_AWARENESS, EffectSpec("isolate", "external", "partially_reversible")),
            approve_permission="responses:approve_isolation",
            may_be_automatic=False,
        ),
    }
)
"""Every action's plan. High-impact actions are exactly ``ACTIVE_RESPONSES``."""

HIGH_IMPACT_ACTIONS: Final[frozenset[ActionType]] = frozenset(
    action for action, spec in ACTION_REGISTRY.items() if spec.impact == "high"
)
NEVER_AUTOMATIC: Final[frozenset[ActionType]] = frozenset(
    action for action, spec in ACTION_REGISTRY.items() if not spec.may_be_automatic
)

if HIGH_IMPACT_ACTIONS != ACTIVE_RESPONSES or tuple(ACTION_REGISTRY) != ACTION_TYPES:
    raise RuntimeError("the action registry must cover the Phase 3 action domain exactly")

_SEVERITY: Final[Mapping[ActionType, Severity]] = MappingProxyType(
    {
        "monitor": "low",
        "alert": "medium",
        "rate_limit": "high",
        "deploy_honeypot": "high",
        "block": "high",
        "isolate": "critical",
    }
)


def resolve_action(value: object) -> ActionSpec:
    """The plan of ``value``, which must be exactly one of the six action names.

    Raises:
        InvalidRequestError: For anything else (``no_action``, aliases, other case, or a
            non-string). The message does not echo the value.
    """
    if not isinstance(value, str) or value not in ACTION_REGISTRY:
        raise InvalidRequestError("not an action of the Phase 3 action domain")
    return ACTION_REGISTRY[cast(ActionType, value)]


def severity_of(action: ActionType) -> Severity:
    """The severity of the alert an action raises."""
    return _SEVERITY[action]


def parameters_for(
    action: ActionType,
    *,
    rate_limit_per_minute: int,
    block_duration_seconds: int,
    honeypot_template: HoneypotTemplate,
    monitoring_seconds: int,
) -> ActionParameters:
    """The configured parameters of ``action`` (only the ones it uses)."""
    if action == "monitor":
        return ActionParameters(monitoring_seconds=monitoring_seconds)
    if action == "rate_limit":
        return ActionParameters(limit_per_minute=rate_limit_per_minute)
    if action == "block":
        return ActionParameters(duration_seconds=block_duration_seconds, scope="inbound")
    if action == "isolate":
        return ActionParameters(mode="network_quarantine")
    if action == "deploy_honeypot":
        return ActionParameters(template=honeypot_template)
    return ActionParameters()
