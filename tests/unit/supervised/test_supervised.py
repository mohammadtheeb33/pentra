"""Supervised XGBoost classifier: schema encoding, fitting, operating points, artifacts."""

import base64
import json

import numpy as np
import pytest

from packages.supervised import (
    SupervisedArtifactError,
    SupervisedModel,
    SupervisedParameters,
    TabularSchema,
    Targets,
    select_operating_point,
)

PARAMETERS = SupervisedParameters(n_estimators=40, max_depth=3, n_jobs=1, early_stopping_rounds=5)


def data(rows: int, seed: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    labels = (rng.random(rows) < 0.3).astype(np.int8)
    numeric = rng.normal(size=(rows, 3)) + labels[:, None] * 3.0
    numeric[::17, 1] = np.inf  # non-finite values become missing, never errors
    categorical = np.where(labels[:, None] == 1, "tcp", rng.choice(["udp", "icmp"], (rows, 1)))
    return numeric, categorical.astype(np.str_), labels


@pytest.fixture(scope="module")
def model() -> tuple[SupervisedModel, TabularSchema]:
    x, c, y = data(800, 1)
    vx, vc, vy = data(300, 2)
    schema = TabularSchema.fit(("a", "b", "c"), ("proto",), c)
    fitted = SupervisedModel.fit(
        schema,
        schema.encode(x, c),
        y,
        schema.encode(vx, vc),
        vy,
        model_version="test-v1",
        parameters=PARAMETERS,
    )
    return fitted, schema


def test_schema_encodes_missing_and_unknown_values() -> None:
    schema = TabularSchema.fit(("a",), ("proto",), np.asarray([["tcp"], ["udp"]]))
    matrix = schema.encode(np.asarray([[np.inf], [1.0]]), np.asarray([["tcp"], ["sctp"]]))
    assert schema.matrix_names == ("a", "proto=tcp", "proto=udp", "proto=__unknown__")
    assert np.isnan(matrix[0, 0])
    assert matrix[0, 1] == 1
    assert matrix[1].tolist() == [1.0, 0.0, 0.0, 1.0]
    with pytest.raises(ValueError, match="numeric columns"):
        schema.encode(np.zeros((1, 2)), np.asarray([["tcp"]]))


def test_classifier_separates_the_classes(model: tuple[SupervisedModel, TabularSchema]) -> None:
    fitted, schema = model
    x, c, y = data(400, 3)
    scores = fitted.predict_proba(schema.encode(x, c))
    assert scores.shape == (400,)
    assert np.all((scores >= 0) & (scores <= 1))
    point = select_operating_point(scores, y)
    assert point.feasible
    assert point.recall >= 0.95
    assert point.fpr < 0.05
    assert fitted.importance()[0][1] > 0


def test_recall_objective_spends_the_false_positive_budget() -> None:
    scores = np.asarray([0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.05] * 10)
    truth = np.asarray([1, 1, 1, 0, 1, 0, 0, 0, 0, 0] * 10, dtype=np.int64)
    f1 = select_operating_point(scores, truth, Targets(fpr_max=0.2))
    recall = select_operating_point(scores, truth, Targets(fpr_max=0.2), objective="recall")
    assert recall.recall >= f1.recall
    assert recall.fpr < 0.2
    with pytest.raises(ValueError, match="finite scores"):
        select_operating_point(np.asarray([0.1, np.nan]), np.asarray([0, 1], dtype=np.int64))


def test_artifact_round_trip_and_tamper_detection(
    model: tuple[SupervisedModel, TabularSchema],
) -> None:
    fitted, schema = model
    x, c, _ = data(50, 4)
    point = select_operating_point(
        fitted.predict_proba(schema.encode(x, c)), np.asarray([0, 1] * 25, dtype=np.int64)
    )
    fitted = fitted.with_operating_point(point)
    restored = SupervisedModel.from_bytes(fitted.to_bytes(), expected_version="test-v1")
    matrix = schema.encode(x, c)
    np.testing.assert_array_equal(restored.predict_proba(matrix), fitted.predict_proba(matrix))
    assert restored.metadata.operating_point == point
    document = json.loads(fitted.to_bytes())
    raw = bytearray(base64.b64decode(document["booster"]))
    raw[len(raw) // 2] ^= 0xFF
    document["booster"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(SupervisedArtifactError, match="checksum"):
        SupervisedModel.from_bytes(json.dumps(document).encode())
    with pytest.raises(SupervisedArtifactError, match="version"):
        SupervisedModel.from_bytes(fitted.to_bytes(), expected_version="other")
    with pytest.raises(SupervisedArtifactError):
        SupervisedModel.from_bytes(b"not json")


def test_fit_requires_both_classes_and_a_safe_version() -> None:
    schema = TabularSchema(numeric=("a",))
    x = np.zeros((10, 1), dtype=np.float32)
    with pytest.raises(ValueError, match="both classes"):
        SupervisedModel.fit(
            schema,
            x,
            np.zeros(10, np.int8),
            x,
            np.zeros(10, np.int8),
            model_version="v1",
            parameters=PARAMETERS,
        )
    with pytest.raises(ValueError, match="model version"):
        SupervisedModel.fit(
            schema,
            x,
            np.zeros(10, np.int8),
            x,
            np.zeros(10, np.int8),
            model_version="../escape",
            parameters=PARAMETERS,
        )


def test_single_row_latency_is_reported(model: tuple[SupervisedModel, TabularSchema]) -> None:
    fitted, schema = model
    x, c, _ = data(5, 5)
    timings = fitted.latency_ms(schema.encode(x, c), repeats=20)
    assert 0 < timings["p50"] <= timings["p95"] <= timings["p99"]
