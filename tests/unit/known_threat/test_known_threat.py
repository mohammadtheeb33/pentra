"""Graded labels, eligibility, weighted fitting and the registry validator (Step 2.13)."""

from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import numpy as np
import pytest

from apps.detector.network_detectors import KnownModel
from packages.database.models import ModelStatus
from packages.known_threat.eligibility import EligibilityRules, HoldoutEvidence, eligibility
from packages.known_threat.labels import Label, LabelWeights, card
from packages.known_threat.model_input import matrix, schema_of
from packages.model_registry.detection_artifacts import KnownThreatValidator
from packages.model_registry.domain import ModelVersion
from packages.model_registry.errors import CompatibilityError, IntegrityError
from packages.supervised import (
    SupervisedModel,
    SupervisedParameters,
    Targets,
    select_operating_point,
)
from tests.unit.fusion.test_novelty import host

RULES = EligibilityRules(min_confirmed=20, min_test_confirmed=5, fpr_max=0.005, min_added_share=0.1)
GOOD = HoldoutEvidence(
    confirmed_groups_trained=25,
    confirmed_groups_test=6,
    negatives=10_000,
    false_positives=20,
    confirmed_positives=100,
    found_not_by_rules=30,
)


def test_the_card_counts_grades_classes_and_groups() -> None:
    labels = [
        Label(uuid4(), True, "confirmed", "threat:a"),
        Label(uuid4(), True, "confirmed", "threat:a"),
        Label(uuid4(), True, "synthetic", "lab:1"),
        Label(uuid4(), True, "weak", "vector:x"),
        Label(uuid4(), False, "presumed_benign", "vector:y"),
    ]
    summary = card(labels)
    assert summary["confirmed"] == {"malicious": 2, "benign": 0, "malicious_groups": 1}
    assert summary["weak"]["malicious"] == 1
    weights = LabelWeights(synthetic=0.5, weak=0.0, presumed_benign=1.0)
    assert [weights.of(label.grade) for label in labels] == [1.0, 1.0, 0.5, 0.0, 1.0]


def test_every_condition_is_needed_for_eligibility() -> None:
    assert eligibility(RULES, GOOD)["eligible"]
    for change, word in (
        ({"confirmed_groups_trained": 19}, "to learn from"),
        ({"confirmed_groups_test": 4}, "in TEST"),
        ({"false_positives": 60}, "false-positive"),
        ({"found_not_by_rules": 9}, "beyond the danger rules"),
    ):
        verdict = eligibility(RULES, replace(GOOD, **change))
        assert not verdict["eligible"]
        assert any(word in reason for reason in verdict["reasons"])


def test_the_model_reads_no_calendar_feature() -> None:
    schema = schema_of("3.0")
    assert "hour_of_day" not in schema.numeric
    assert "day_of_week" not in schema.numeric
    assert matrix(schema, [host(), host()]).shape == (2, len(schema.numeric))


def _model(feature_set: str = "3.0") -> SupervisedModel:
    rng = np.random.default_rng(3)
    schema = schema_of(feature_set)
    x = rng.normal(size=(400, len(schema.numeric))).astype(np.float32)
    y = (x[:, 0] > 0.8).astype(np.int8)
    weight = np.where(y == 1, 1.0, 0.5)
    model = SupervisedModel.fit(
        schema,
        x[:300],
        y[:300],
        x[300:],
        y[300:],
        model_version="v1",
        parameters=SupervisedParameters(n_estimators=20, n_jobs=1),
        fit_weight=weight[:300],
        valid_weight=weight[300:],
    )
    point = select_operating_point(
        model.predict_proba(x[300:]), y[300:], Targets(recall_min=0, f1_min=0, fpr_max=0.05)
    )
    return model.with_operating_point(point)


def test_weights_must_be_positive_and_one_per_row() -> None:
    schema = schema_of("3.0")
    x = np.zeros((4, len(schema.numeric)), dtype=np.float32)
    y = np.asarray([0, 1, 0, 1], dtype=np.int8)
    with pytest.raises(ValueError, match="positive"):
        SupervisedModel.fit(schema, x, y, x, y, model_version="v1", fit_weight=np.zeros(4))


def _entry(**changes: object) -> ModelVersion:
    now = datetime.now(UTC)
    values: dict[str, object] = {
        "id": uuid4(),
        "model_type": "known_threat",
        "model_name": "known-x",
        "version": "v1",
        "artifact_bucket": None,
        "artifact_path": None,
        "artifact_checksum": None,
        "feature_schema_version": "3.0",
        "preprocessing_version": "known-threat-v1",
        "training_dataset": {},
        "training_started_at": now,
        "training_completed_at": None,
        "metrics": {},
        "hyperparameters": {},
        "metadata": {"known_eligible": False},
        "status": ModelStatus.TRAINING,
        "is_active": False,
        "validated_at": None,
        "activated_at": None,
        "created_at": now,
        "updated_at": now,
        "network_id": uuid4(),
    }
    return ModelVersion.model_validate(values | changes)


def test_the_validator_accepts_only_network_models_of_the_version_s_feature_set() -> None:
    data = _model().to_bytes()
    KnownThreatValidator().validate(data, _entry())
    with pytest.raises(CompatibilityError):
        KnownThreatValidator().validate(data, _entry(network_id=None))
    with pytest.raises(IntegrityError):
        KnownThreatValidator().validate(data, _entry(feature_schema_version="4.0"))
    with pytest.raises(IntegrityError):
        KnownThreatValidator().validate(data, _entry(metadata={}))
    with pytest.raises(IntegrityError):
        KnownThreatValidator().validate(b"{}", _entry())


def test_the_runtime_skips_vectors_of_another_feature_set() -> None:
    model = _model()
    known = KnownModel(model, True, "known-x", "v1", uuid4())
    view = known.view(host())
    assert view is not None
    assert 0 <= view.probability <= 1
    assert view.eligible
    other = KnownModel(_model("4.0"), True, "known-x", "v1", uuid4())
    assert other.view(host()) is None  # a 3.0 vector, a 4.0 model
