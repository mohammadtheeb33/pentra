"""Role models: when a role gets its own pair, bundle identity (Step 2.21-a)."""

import json
from datetime import timedelta
from uuid import UUID, uuid4, uuid5

import pytest

from ml.training.role_detectors import _fallback, role_model_name
from ml.training.split import SplitPlan
from packages.config import DetectionLifecycleSettings, Environment
from packages.features.roles import ROLES
from packages.model_registry.bundles import BUNDLE_NAMESPACE, bundle_id
from tests.unit.fusion.window_samples import START, window

NETWORK = UUID("6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d")
PLAN = SplitPlan(
    since=START,
    train_until=START + timedelta(days=7),
    validation_until=START + timedelta(days=8),
    test_until=START + timedelta(days=9),
    embargo_seconds=6 * 3600,
)


def _settings(**changes: int) -> DetectionLifecycleSettings:
    return DetectionLifecycleSettings.model_validate({"app_env": Environment.TEST, **changes})


def _week(entities: int, *, hours: int = 7 * 24) -> list[object]:
    return [
        window(hour * 60, entity=f"ip:10.20.0.{index + 1}")
        for hour in range(hours)
        for index in range(entities)
    ]


def test_a_role_with_enough_data_gets_its_own_models() -> None:
    reason, measured = _fallback(
        _week(3),  # type: ignore[arg-type]
        PLAN,
        ("ip:10.20.0.1",),
        _settings(detection_role_min_entities=3, detection_role_min_vectors=500),
    )
    assert reason is None
    assert measured == {
        "entities": 3,
        "train_windows": 3 * 7 * 24,
        "weekdays": 7,
        "hours": 24,
        "normal_hosts": 1,
    }


@pytest.mark.parametrize(
    ("entities", "hours", "cohort", "expected"),
    [
        (2, 7 * 24, ("ip:10.20.0.1",), "ROLE_TOO_FEW_ENTITIES"),
        (3, 7 * 24, ("ip:10.20.0.1",), "ROLE_TOO_FEW_WINDOWS"),
        (6, 5 * 24, ("ip:10.20.0.1",), "ROLE_CALENDAR_UNCOVERED"),
        (4, 7 * 24, (), "ROLE_NO_NORMAL_HOSTS"),
    ],
)
def test_a_role_without_enough_data_uses_the_networks_models(
    entities: int, hours: int, cohort: tuple[str, ...], expected: str
) -> None:
    settings = _settings(detection_role_min_entities=3, detection_role_min_vectors=600)
    reason, _ = _fallback(_week(entities, hours=hours), PLAN, cohort, settings)  # type: ignore[arg-type]
    assert reason == expected


def test_role_model_names_fit_the_registry() -> None:
    for role in ROLES:
        for family in ("isolation_forest", "autoencoder"):
            name = role_model_name(family, NETWORK, role)
            assert len(name) <= 64
            assert name.endswith(f"-{role}")


def test_bundles_without_role_models_keep_their_identity() -> None:
    members = {"isolation_forest": uuid4(), "autoencoder": uuid4()}
    earlier = uuid5(
        BUNDLE_NAMESPACE,
        json.dumps(
            {
                "network_id": str(NETWORK),
                "members": {family: str(version) for family, version in sorted(members.items())},
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
    )
    assert bundle_id(NETWORK, members) == earlier
    roles = {"lab": {"isolation_forest": uuid4(), "autoencoder": uuid4()}}
    with_roles = bundle_id(NETWORK, members, roles=roles, fingerprint="a" * 64)
    assert with_roles != earlier
    assert bundle_id(NETWORK, members, roles=roles, fingerprint="b" * 64) != with_roles
    assert bundle_id(NETWORK, members, fingerprint="a" * 64) not in (earlier, with_roles)
