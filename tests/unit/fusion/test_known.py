"""Known-threat evidence in a ``weighted-mean-v6`` decision (Step 2.13, annex F-b)."""

from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from apps.detector.fusion_pipeline import _incident
from packages.fusion.contracts import FusionResult
from packages.fusion.known import effective_threshold, known_score
from packages.fusion.network import KnownInput, OperatingPoint
from packages.fusion.storage import VectorScope
from tests.unit.fusion.test_network_decision import NETWORK, decide
from tests.unit.fusion.test_novelty import host

MODEL = uuid4()


def known(probability: float, *, eligible: bool, threshold: float = 0.6) -> KnownInput:
    return KnownInput(
        probability=probability,
        threshold=threshold,
        eligible=eligible,
        model_name="known-x",
        model_version="v1",
        registry_version_id=MODEL,
    )


def test_the_score_starts_at_medium_and_reaches_critical_at_certainty() -> None:
    assert known_score(0.59, 0.6, medium=0.5, critical=0.9) == 0.0
    assert known_score(0.6, 0.6, medium=0.5, critical=0.9) == 0.5
    assert known_score(1.0, 0.6, medium=0.5, critical=0.9) == pytest.approx(0.9)
    assert effective_threshold(0.6, None) == 0.6
    assert effective_threshold(0.6, OperatingPoint(scale=1.0)) == pytest.approx(0.8)


def test_an_eligible_model_raises_the_level() -> None:
    quiet = decide()
    found = decide(known=known(0.99, eligible=True))
    assert found.known is not None
    assert found.known.enforced
    assert found.decision is not None
    assert found.detection_level in {"high", "critical"}
    assert found.detection_level != quiet.detection_level
    assert "KNOWN_THREAT" in found.reason_codes


def test_an_ineligible_model_is_shadow_evidence_only() -> None:
    quiet = decide()
    shadow = decide(known=known(0.99, eligible=False))
    assert shadow.known is not None
    assert shadow.known.score > 0
    assert not shadow.known.enforced
    assert shadow.detection_level == quiet.detection_level
    assert shadow.final_anomaly_score == quiet.final_anomaly_score
    assert "KNOWN_THREAT" not in shadow.reason_codes


def test_the_calibrated_scale_raises_the_threshold() -> None:
    below = decide(known=known(0.7, eligible=True), operating_point=OperatingPoint(scale=1.0))
    assert below.known is not None
    assert below.known.effective_threshold == pytest.approx(0.8)
    assert below.known.score == 0.0


def test_no_known_evidence_while_learning_and_none_stored_without_a_model() -> None:
    learning = decide(known=known(0.99, eligible=True), requested_mode="learning")
    assert learning.known is None
    assert "known" not in decide().evidence()


@pytest.mark.parametrize(
    "tamper",
    [{"score": 0.0}, {"probability": 0.1}, {"effective_threshold": 0.9}, {"enforced": False}],
)
def test_tampered_known_evidence_is_refused(tamper: dict[str, Any]) -> None:
    forged = decide(known=known(0.99, eligible=True)).evidence()
    forged["known"] = {**forged["known"], **tamper}
    with pytest.raises(ValidationError):
        FusionResult.model_validate(forged)


def test_a_round_trip_keeps_the_known_evidence() -> None:
    result = decide(known=known(0.95, eligible=True))
    assert FusionResult.model_validate(result.evidence()) == result


def test_an_eligible_known_detection_is_its_own_activity() -> None:
    result = decide(known=known(0.99, eligible=True))
    scope = VectorScope(network_id=NETWORK, state_complete=True, ingest=None, source_ip="10.0.0.9")
    incident = _incident(host(), result, scope)
    assert incident is not None
    assert "known_threat" in incident.classes
