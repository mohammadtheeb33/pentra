"""The observation and action contract a DQN is trained and served on.

It mirrors the offline environment (``ml.rl``): the same 16 observation components in
the same order and the same 7 actions by index. Services must not import ``ml``, so the
contract is restated here; a unit test fails if the two ever drift apart. Changing
either tuple requires a new :data:`OBSERVATION_VERSION`, which makes older artifacts
incompatible instead of silently misread.
"""

from typing import Final

from packages.response import Decision

OBSERVATION_VERSION: Final = "adis-rl-observation-v1"
"""Recorded as the registry's ``feature_schema_version`` for the ``dqn`` family."""

PREPROCESSING_VERSION: Final = "dqn-identity-v1"
"""Observations are already scaled to ``[0, 1]`` and enter the network unchanged."""

ACTIONS: Final[tuple[Decision, ...]] = (
    "no_action",
    "monitor",
    "alert",
    "rate_limit",
    "block",
    "isolate",
    "deploy_honeypot",
)
"""Output index -> decision."""

OBSERVATION_FIELDS: Final[tuple[str, ...]] = (
    "anomaly_score",
    "confidence",
    "known_threat",
    "asset_criticality",
    "failed_login_rate",
    "connection_rate",
    "event_rate",
    "response_success_rate",
    "resource_pressure",
    *(f"previous_response.{name}" for name in ACTIONS),
)
"""Input index -> observation component."""

OBSERVATION_SIZE: Final = len(OBSERVATION_FIELDS)
ACTION_COUNT: Final = len(ACTIONS)
