"""The discrete action space: the baseline policy's decisions, by stable index.

Indices follow the order the actions were specified in and are part of the environment
contract (a trained agent's output layer depends on them). Names reuse the baseline
policy's ``Decision`` vocabulary, so learned and baseline recommendations compare
one to one. An action here is a *label*: the environment only simulates or replays its
consequences; nothing ever executes it.
"""

from typing import Final

from packages.response import Decision

ACTIONS: Final[tuple[Decision, ...]] = (
    "no_action",
    "monitor",
    "alert",
    "rate_limit",
    "block",
    "isolate",
    "deploy_honeypot",
)
"""Action index → name."""

ACTION_INDEX: Final[dict[Decision, int]] = {name: index for index, name in enumerate(ACTIONS)}

IMPACT_LADDER: Final[tuple[Decision, ...]] = (
    "no_action",
    "monitor",
    "alert",
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
)
"""Least to most disruptive (the baseline policy's disruption order)."""

DETECTING: Final[frozenset[Decision]] = frozenset(
    {"alert", "rate_limit", "block", "isolate", "deploy_honeypot"}
)
"""Actions that acknowledge a threat (``monitor`` only watches)."""

CONTAINMENT: Final[frozenset[Decision]] = frozenset(
    {"rate_limit", "block", "isolate", "deploy_honeypot"}
)
"""Actions that would act on hosts or traffic if they were ever executed."""

HIGH_IMPACT: Final[frozenset[Decision]] = frozenset({"block", "isolate"})
"""Actions whose unnecessary use is most harmful."""


def action_name(index: int) -> Decision:
    """The action at ``index``.

    Raises:
        ValueError: ``index`` is not an integer in ``range(len(ACTIONS))``.
    """
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(ACTIONS):
        raise ValueError(f"action must be an integer index in [0, {len(ACTIONS)})")
    return ACTIONS[index]
