"""Response engine configuration and its fingerprint (``config_version``).

The engine needs the database only: it reads decisions from PostgreSQL and publishes
nothing to Kafka (OD-33, OD-35), so it holds no broker or Storage credential.
"""

import hashlib
import json

from pydantic import JsonValue

from packages.config import AppSettings, DatabaseSettings, ResponseEngineSettings


class ResponseEngineServiceSettings(AppSettings, DatabaseSettings, ResponseEngineSettings):
    """The response engine worker and its operator commands."""


def _strings(values: frozenset[str]) -> list[JsonValue]:
    ordered: list[JsonValue] = [*sorted(values)]
    return ordered


def safety_configuration(settings: ResponseEngineServiceSettings) -> dict[str, JsonValue]:
    """Every setting that governs what the engine may do (no secret among them)."""
    return {
        "app_env": settings.app_env.value,
        "dry_run": settings.dry_run,
        "lab_mode": settings.response_lab_mode,
        "lab_targets": _strings(settings.lab_targets()),
        "enabled_actions": _strings(settings.enabled_actions()),
        "automatic_actions": _strings(settings.automatic_actions()),
        "operators": dict(sorted(settings.response_operators.items())),
        "approval_ttl_seconds": settings.response_approval_ttl_seconds,
        "decision_max_age_seconds": settings.response_decision_max_age_seconds,
        "execution_timeout_seconds": settings.response_execution_timeout_seconds,
        "max_attempts": settings.response_max_attempts,
        "rate_limit_per_minute": settings.response_rate_limit_per_minute,
        "block_duration_seconds": settings.response_block_duration_seconds,
        "monitoring_duration_seconds": settings.response_monitoring_duration_seconds,
        "honeypot_template": settings.response_honeypot_template,
    }


def config_version(settings: ResponseEngineServiceSettings) -> str:
    """SHA-256 of :func:`safety_configuration`: recorded with every response and approval."""
    document = json.dumps(safety_configuration(settings), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(document.encode()).hexdigest()
