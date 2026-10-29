"""Real training, chronological separation and held-out metrics without label leakage."""

from datetime import datetime, timedelta
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from ml.evaluation.isolation_forest import evaluate
from ml.training.isolation_forest import TrainingResult, train, train_from_source
from ml.training.split import CalendarCoverage, SplitPlan, calendar_coverage, split_vectors
from packages.detection.model import ForestParameters, ModelScore
from packages.features import EventFeatureVector
from tests.unit.detection.samples import PLAN, START, WEEK_PLAN, dataset, hourly, sample


def test_training_and_evaluation_succeed(trained: TrainingResult) -> None:
    provenance = trained.model.metadata.provenance
    assert (
        provenance.training_count,
        provenance.validation_count,
        provenance.test_count,
        provenance.purged_count,
    ) == (90, 40, 40, 10)
    assert trained.validation.labeled is None
    assert trained.test.count == 40
    assert trained.test.score_min <= trained.test.score_mean <= trained.test.score_max
    assert 0 <= trained.test.predicted_anomaly_ratio <= 1
    assert trained.model.metadata.anomaly_threshold == 0.5


def test_training_is_reproducible_and_held_out_data_cannot_change_fit(
    trained: TrainingResult,
) -> None:
    records = dataset()
    for i in range(90, len(records)):
        records[i] = sample(i, attack=True)
    again = train(
        list(reversed(records)),
        plan=PLAN,
        model_version="test-v1",
        parameters=trained.model.metadata.parameters,
    )
    assert (
        again.model.metadata.provenance.training_sha256
        == trained.model.metadata.provenance.training_sha256
    )
    probes = (sample(3).to_vector(), sample(179, attack=True).to_vector())
    for vector in probes:
        # The trees never see held-out rows; the score mapping is fitted on validation.
        assert again.model.score(vector).raw_score == trained.model.score(vector).raw_score
    test_only = dataset()
    for i in range(135, len(test_only)):
        test_only[i] = sample(i, attack=True)
    unchanged = train(
        test_only, plan=PLAN, model_version="test-v1", parameters=trained.model.metadata.parameters
    )
    for vector in probes:
        assert unchanged.model.score(vector) == trained.model.score(vector)


def test_splits_have_no_shared_history_and_purge_late_receipts() -> None:
    records = dataset()
    late = records[89].model_copy(update={"known_at": PLAN.validation_until})
    records[89] = late
    splits = split_vectors(records, PLAN)
    assert late.id not in {
        r.id for part in (splits.training, splits.validation, splits.test) for r in part
    }
    assert max(r.known_at for r in splits.training) < min(r.window_start for r in splits.validation)
    assert max(r.known_at for r in splits.validation) < min(r.window_start for r in splits.test)
    assert splits.purged_count == 11


def test_training_must_cover_every_weekday_and_hour_by_default() -> None:
    """ADIS-P2-006: calendar features are model inputs, so training spans the whole week."""
    default = SplitPlan.model_validate(PLAN.model_dump(exclude={"require_calendar_coverage"}))
    assert default.require_calendar_coverage is True

    with pytest.raises(ValueError, match=r"weekdays 1/7, hours 2/24"):
        split_vectors(dataset(), default)

    six_days = WEEK_PLAN.model_copy(
        update={
            "train_until": START + timedelta(days=6),
            "validation_until": START + timedelta(days=7),
            "test_until": START + timedelta(days=8),
        }
    )
    with pytest.raises(ValueError, match=r"weekdays 6/7, hours 24/24"):
        split_vectors(hourly(), six_days)


def test_a_full_week_of_training_data_is_accepted_and_recorded() -> None:
    splits = split_vectors(hourly(), WEEK_PLAN)
    assert calendar_coverage(splits.training) == CalendarCoverage(weekdays=7, hours=24)

    result = train(hourly(), plan=WEEK_PLAN, model_version="week-v1")

    provenance = result.model.metadata.provenance
    assert provenance.require_calendar_coverage is True
    assert (provenance.training_weekdays, provenance.training_hours) == (7, 24)


def test_an_explicit_calendar_opt_out_is_recorded(trained: TrainingResult) -> None:
    provenance = trained.model.metadata.provenance
    assert provenance.require_calendar_coverage is False
    assert (provenance.training_weekdays, provenance.training_hours) == (1, 2)


def test_a_session_is_never_evaluated_after_it_was_seen() -> None:
    """ADIS-P2-013: optional group ids purge sessions that straddle a split boundary."""
    records = dataset()
    long_session = {row.id: "session-a" for row in records[80:100]}  # train → validation
    later_session = {row.id: "session-b" for row in records[130:150]}  # validation → test
    groups = {**long_session, **later_session, records[170].id: "session-c"}

    plain = split_vectors(records, PLAN)
    grouped = split_vectors(records, PLAN, groups=groups)

    assert grouped.training == plain.training
    assert {row.id for row in grouped.validation} == {
        row.id for row in plain.validation if row.id not in long_session
    }
    assert {row.id for row in grouped.test} == {
        row.id for row in plain.test if row.id not in later_session
    }
    assert records[170].id in {row.id for row in grouped.test}  # confined to one partition
    # session-a: validation rows 95-99; session-b: test rows 140-149.
    assert grouped.purged_count == plain.purged_count + 5 + 10


def test_duplicate_rows_and_insufficient_splits_fail() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        split_vectors([*dataset(), sample(1)], PLAN)
    with pytest.raises(ValueError, match="insufficient"):
        split_vectors(dataset()[:90], PLAN)


@pytest.mark.parametrize(
    "change",
    [
        {"embargo_seconds": 0},
        {"embargo_seconds": float("nan")},
        {"train_until": PLAN.test_until},
        {"validation_until": PLAN.train_until + timedelta(minutes=1)},
    ],
)
def test_bad_split_plans_fail(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        SplitPlan.model_validate({**PLAN.model_dump(), **change})


@pytest.mark.parametrize(
    "change",
    [
        {"n_estimators": 0},
        {"contamination": 0},
        {"contamination": 0.6},
        {"max_samples": 0},
        {"max_features": True},
        {"random_state": None},
        {"max_samples": "0.5"},
    ],
)
def test_hyperparameters_are_validated(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ForestParameters.model_validate(change)


def test_explicit_hyperparameters_and_threshold_are_recorded() -> None:
    parameters = ForestParameters(
        n_estimators=8,
        max_samples=0.8,
        max_features=0.5,
        bootstrap=True,
        contamination=0.1,
        random_state=7,
    )
    result = train(
        dataset(), plan=PLAN, model_version="params", parameters=parameters, anomaly_threshold=0.7
    )
    assert result.model.metadata.parameters == parameters
    assert result.validation.threshold == 0.7


@pytest.mark.parametrize(
    "parameters", [ForestParameters(max_samples=1000), ForestParameters(max_features=100)]
)
def test_impossible_sampling_configuration_is_refused(parameters: ForestParameters) -> None:
    with pytest.raises(ValueError, match="exceeds"):
        train(dataset(), plan=PLAN, model_version="bad", parameters=parameters)


@pytest.mark.parametrize("fraction", [0.001, 0.02])
def test_fractional_sampling_must_select_at_least_two_rows(fraction: float) -> None:
    with pytest.raises(ValueError, match="at least two"):
        train(
            dataset(),
            plan=PLAN,
            model_version="bad",
            parameters=ForestParameters(max_samples=fraction),
        )


def test_labeled_metrics_match_a_known_confusion_matrix(trained: TrainingResult) -> None:
    records = [sample(i) for i in range(140, 144)]
    labels = {r.id: int(i >= 2) for i, r in enumerate(records)}
    scores = tuple(ModelScore(-s, s) for s in (0.1, 0.8, 0.9, 0.2))
    with patch.object(trained.model, "score_many", return_value=scores):
        report = evaluate(trained.model, records, labels=labels)
    assert report.labeled is not None
    assert report.labeled.model_dump() == {
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
        "false_positive_rate": 0.5,
        "roc_auc": 0.75,
    }


def test_labeled_metrics_are_evaluation_only(trained: TrainingResult) -> None:
    records = [sample(140), sample(141), sample(142, attack=True), sample(143, attack=True)]
    labels = {r.id: int(i >= 2) for i, r in enumerate(records)}
    report = evaluate(trained.model, records, labels=labels)
    assert report.labeled is not None
    for value in report.labeled.model_dump().values():
        assert value is not None
        assert 0 <= value <= 1
    assert report.labeled.roc_auc == 1.0  # Synthetic separability, not real-world accuracy.
    assert list(report.threshold_ratios.values()) == sorted(
        report.threshold_ratios.values(), reverse=True
    )


def test_single_class_auc_and_fpr_are_explicitly_undefined(trained: TrainingResult) -> None:
    records = [sample(140), sample(141)]
    report = evaluate(trained.model, records, labels={r.id: 1 for r in records})
    assert report.labeled is not None
    assert report.labeled.roc_auc is None
    assert report.labeled.false_positive_rate is None
    with pytest.raises(ValueError, match="exactly cover"):
        evaluate(trained.model, records, labels={})
    with pytest.raises(ValueError, match="thresholds"):
        evaluate(trained.model, records, thresholds=[float("nan")])


async def test_training_loads_the_existing_feature_source(trained: TrainingResult) -> None:
    class Source:
        async def load(
            self, *, since: datetime, until: datetime, feature_schema_version: str
        ) -> list[EventFeatureVector]:
            assert (since, until, feature_schema_version) == (PLAN.since, PLAN.test_until, "1.0")
            return dataset()

    result = await train_from_source(
        Source(), plan=PLAN, model_version="source", parameters=trained.model.metadata.parameters
    )
    assert result.model.score(sample(1).to_vector()) == trained.model.score(sample(1).to_vector())
