"""Synthetic campaigns of derived feature values: test fixtures, never benchmark data."""

import random
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import NAMESPACE_URL, UUID, uuid5

from packages.clustering import CLUSTER_FEATURES, AnomalyPoint

START: Final = datetime(2026, 9, 27, tzinfo=UTC)
END: Final = START + timedelta(hours=24)

Profile = Callable[[random.Random], dict[str, float]]


def _quiet(rng: random.Random) -> dict[str, float]:
    base = dict.fromkeys(CLUSTER_FEATURES, 0.0)
    base.update(
        successful_logins_5m=rng.randint(0, 2),
        connection_count_1m=rng.randint(1, 5),
        connection_count_5m=rng.randint(5, 20),
        bytes_sent_5m=rng.randint(10_000, 50_000),
        bytes_received_5m=rng.randint(50_000, 200_000),
        unique_destination_ports_5m=rng.randint(1, 4),
        event_rate=rng.uniform(1, 5),
    )
    return base


def brute_force(rng: random.Random) -> dict[str, float]:
    """Many failed logins from many addresses."""
    values = _quiet(rng)
    failed = rng.randint(40, 80)
    values.update(
        failed_logins_1m=failed,
        failed_logins_5m=failed * rng.randint(4, 5),
        unique_source_ips_5m=rng.randint(15, 30),
        event_rate=failed * rng.uniform(4, 5),
    )
    return values


def port_scan(rng: random.Random) -> dict[str, float]:
    """Connections to many destination ports."""
    values = _quiet(rng)
    connections = rng.randint(400, 900)
    values.update(
        connection_count_1m=connections,
        connection_count_5m=connections * rng.randint(4, 5),
        unique_destination_ports_5m=rng.randint(700, 1500),
        event_rate=connections * rng.uniform(4, 5),
    )
    return values


def exfiltration(rng: random.Random) -> dict[str, float]:
    """Very large uploads."""
    values = _quiet(rng)
    values.update(bytes_sent_5m=rng.randint(2_000_000_000, 5_000_000_000))
    return values


def one_off(rng: random.Random) -> dict[str, float]:
    """An isolated anomaly: every feature at a random order of magnitude."""
    return {name: float(round(10 ** rng.uniform(0, 7))) for name in CLUSTER_FEATURES}


PROFILES: Final[dict[str, Profile]] = {
    "brute_force": brute_force,
    "port_scan": port_scan,
    "exfiltration": exfiltration,
}


def point(
    name: str,
    index: int,
    values: dict[str, float],
    *,
    host: str,
    rng: random.Random,
    reasons: tuple[str, ...] = ("HIGH_AE_RECONSTRUCTION_ERROR",),
    tops: tuple[str, ...] = (),
) -> AnomalyPoint:
    """An anomaly point with a deterministic id."""
    observed = START + timedelta(minutes=rng.randint(0, 24 * 60 - 1))
    return AnomalyPoint(
        anomaly_result_id=uuid5(NAMESPACE_URL, f"adis-clustering-test/{name}/{index}"),
        host_id=host,
        observed_at=observed,
        detected_at=observed + timedelta(seconds=5),
        final_score=round(rng.uniform(0.7, 1.0), 4),
        features=values,
        reason_codes=reasons,
        statistical_top_features=tops,
    )


def campaigns(
    seed: int = 1, *, per_campaign: int = 12, one_offs: int = 8
) -> tuple[list[AnomalyPoint], dict[UUID, str]]:
    """Three campaigns across several hosts plus scattered one-off anomalies.

    Returns the points and their true campaign (``"one_off"`` for isolated anomalies).
    """
    rng = random.Random(seed)
    points: list[AnomalyPoint] = []
    truth: dict[UUID, str] = {}
    for name, profile in PROFILES.items():
        for index in range(per_campaign):
            anomaly = point(
                name,
                index,
                profile(rng),
                host=f"{name}-host-{index % 4}",
                rng=rng,
                reasons=("HIGH_AE_RECONSTRUCTION_ERROR", "MULTI_MODEL_AGREEMENT"),
                tops=("failed_logins_1m",) if name == "brute_force" else (),
            )
            points.append(anomaly)
            truth[anomaly.anomaly_result_id] = name
    for index in range(one_offs):
        anomaly = point("one_off", index, one_off(rng), host=f"lone-{index}", rng=rng)
        points.append(anomaly)
        truth[anomaly.anomaly_result_id] = "one_off"
    return points, truth
