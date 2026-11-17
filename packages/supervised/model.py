"""XGBoost binary classifier with a frozen schema, operating point and safe artifacts.

Artifacts are one JSON document: a manifest and the booster in XGBoost's UBJSON model
format (data only, never pickle), with a SHA-256 checksum of the booster bytes. The
checksum detects corruption, not malicious replacement: deploy artifacts only from an
operator-controlled store.
"""

import base64
import hashlib
import json
import math
import re
import time
from importlib.metadata import version
from typing import Annotated, Any, Literal

import numpy as np
import xgboost as xgb
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from packages.supervised.calibration import OperatingPoint
from packages.supervised.tabular import TabularSchema

FORMAT: Literal["adis-supervised-v1"] = "adis-supervised-v1"
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")


class SupervisedArtifactError(ValueError):
    """The artifact is malformed, corrupt or from an incompatible XGBoost."""


class SupervisedParameters(BaseModel):
    """Gradient-boosting hyperparameters (defaults suit tabular flow data)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    n_estimators: Annotated[int, Field(ge=1, le=5000)] = 400
    max_depth: Annotated[int, Field(ge=1, le=20)] = 8
    learning_rate: Annotated[float, Field(gt=0, le=1)] = 0.1
    subsample: Annotated[float, Field(gt=0, le=1)] = 0.8
    colsample_bytree: Annotated[float, Field(gt=0, le=1)] = 0.8
    min_child_weight: Annotated[float, Field(ge=0)] = 1.0
    reg_lambda: Annotated[float, Field(ge=0)] = 1.0
    max_bin: Annotated[int, Field(ge=16, le=1024)] = 256
    early_stopping_rounds: Annotated[int, Field(ge=1, le=500)] = 30
    balanced: bool = True
    """Weight classes equally, so rare attacks are not traded for majority accuracy."""
    seed: int = 20261027
    n_jobs: Annotated[int, Field(ge=1, le=256)] = 4


class SupervisedMetadata(BaseModel):
    """What the model is, how it was trained and how its scores are to be read."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    format: Literal["adis-supervised-v1"] = FORMAT
    model_name: str = "supervised"
    model_version: str
    schema_: TabularSchema = Field(alias="schema")
    parameters: SupervisedParameters
    operating_point: OperatingPoint | None = None
    best_iteration: Annotated[int, Field(ge=0)]
    training_rows: Annotated[int, Field(ge=2)]
    training_positives: Annotated[int, Field(ge=1)]
    xgboost_version: str
    booster_sha256: str = ""
    description: str = ""


def _weights(
    labels: NDArray[np.int8], balanced: bool, sample: NDArray[np.float64] | None = None
) -> NDArray[np.float64] | None:
    """Class balance (by total sample weight per class) times the per-row ``sample`` weights."""
    if sample is not None and (sample.shape != labels.shape or (sample <= 0).any()):
        raise ValueError("sample weights must be positive, one per row")
    if not balanced:
        return sample
    rows = np.ones(len(labels)) if sample is None else sample
    positives, negatives = float(rows[labels == 1].sum()), float(rows[labels == 0].sum())
    total = positives + negatives
    return rows * np.where(labels == 1, total / (2 * positives), total / (2 * negatives))


class SupervisedModel:
    """A fitted booster bound to its schema; inference never updates the model."""

    def __init__(self, booster: xgb.Booster, metadata: SupervisedMetadata) -> None:
        if booster.num_features() != len(metadata.schema_.matrix_names):
            raise SupervisedArtifactError("booster width disagrees with its schema")
        self._booster = booster
        self.metadata = metadata
        self._iterations = (0, metadata.best_iteration + 1)

    @classmethod
    def fit(
        cls,
        schema: TabularSchema,
        fit_x: NDArray[np.float32],
        fit_y: NDArray[np.int8],
        valid_x: NDArray[np.float32],
        valid_y: NDArray[np.int8],
        *,
        model_version: str,
        parameters: SupervisedParameters | None = None,
        description: str = "",
        fit_weight: NDArray[np.float64] | None = None,
        valid_weight: NDArray[np.float64] | None = None,
    ) -> "SupervisedModel":
        """Fit on ``fit_*`` with early stopping on ``valid_*`` (validation is never fitted).

        ``fit_weight`` and ``valid_weight`` weight rows (graded labels, Step 2.13); class
        balance then uses each class's total weight. Without them every row weighs 1.

        Raises:
            ValueError: Invalid version, shapes, or a class missing from either partition.
        """
        if not _VERSION.fullmatch(model_version):
            raise ValueError("model version must be 1-64 alphanumeric, '_' or '-' characters")
        params = parameters or SupervisedParameters()
        width = len(schema.matrix_names)
        for x, y in ((fit_x, fit_y), (valid_x, valid_y)):
            if x.ndim != 2 or x.shape[1] != width or len(x) != len(y):
                raise ValueError("matrix does not match the schema or labels")
            if set(np.unique(y).tolist()) != {0, 1}:
                raise ValueError("both classes are required in training and validation")
        fit = xgb.DMatrix(fit_x, label=fit_y, weight=_weights(fit_y, params.balanced, fit_weight))
        valid = xgb.DMatrix(
            valid_x, label=valid_y, weight=_weights(valid_y, params.balanced, valid_weight)
        )
        booster = xgb.train(
            {
                "objective": "binary:logistic",
                "eval_metric": "logloss",
                "tree_method": "hist",
                "max_depth": params.max_depth,
                "eta": params.learning_rate,
                "subsample": params.subsample,
                "colsample_bytree": params.colsample_bytree,
                "min_child_weight": params.min_child_weight,
                "lambda": params.reg_lambda,
                "max_bin": params.max_bin,
                "seed": params.seed,
                "nthread": params.n_jobs,
            },
            fit,
            num_boost_round=params.n_estimators,
            evals=[(valid, "validation")],
            early_stopping_rounds=params.early_stopping_rounds,
            verbose_eval=False,
        )
        best = (
            booster.best_iteration
            if booster.best_iteration is not None
            else params.n_estimators - 1
        )
        metadata = SupervisedMetadata(
            model_version=model_version,
            schema=schema,
            parameters=params,
            best_iteration=int(best),
            training_rows=len(fit_y),
            training_positives=int(fit_y.sum()),
            xgboost_version=version("xgboost"),
            description=description,
        )
        return cls(booster, metadata)

    def with_operating_point(self, point: OperatingPoint) -> "SupervisedModel":
        """The same model with a validation-chosen threshold recorded in its metadata."""
        return SupervisedModel(
            self._booster, self.metadata.model_copy(update={"operating_point": point})
        )

    def predict_proba(self, matrix: NDArray[np.float32]) -> NDArray[np.float64]:
        """Probability of the malicious class for each encoded row."""
        if matrix.ndim != 2 or matrix.shape[1] != len(self.metadata.schema_.matrix_names):
            raise ValueError("matrix does not match the schema")
        if not len(matrix):
            return np.zeros(0)
        raw = self._booster.inplace_predict(matrix, iteration_range=self._iterations)
        scores = np.asarray(raw, dtype=np.float64)
        if scores.shape != (len(matrix),) or not np.isfinite(scores).all():
            raise ValueError("classifier returned invalid scores")
        return scores

    def flags(self, matrix: NDArray[np.float32]) -> NDArray[np.bool_]:
        """Rows at or above the recorded operating threshold."""
        point = self.metadata.operating_point
        if point is None:
            raise ValueError("the model has no operating point")
        return self.predict_proba(matrix) >= point.threshold

    def importance(self, top: int = 15) -> list[tuple[str, float]]:
        """The ``top`` encoded columns by total gain, named."""
        gains = self._booster.get_score(importance_type="total_gain")
        names = self.metadata.schema_.matrix_names
        ranked = sorted(
            (
                (names[int(key[1:])], float(value if isinstance(value, float) else sum(value)))
                for key, value in gains.items()
            ),
            key=lambda item: -item[1],
        )
        return ranked[:top]

    def latency_ms(self, matrix: NDArray[np.float32], repeats: int = 200) -> dict[str, float]:
        """Single-row inference latency (p50/p95/p99 in milliseconds) on sample rows."""
        rows = matrix[np.arange(repeats) % len(matrix)]
        timings = []
        for row in rows:
            started = time.perf_counter()
            self.predict_proba(row[None, :])
            timings.append((time.perf_counter() - started) * 1000)
        values = np.asarray(timings)
        return {
            "p50": float(np.percentile(values, 50)),
            "p95": float(np.percentile(values, 95)),
            "p99": float(np.percentile(values, 99)),
        }

    def to_bytes(self) -> bytes:
        """The artifact: manifest plus base64 UBJSON booster and its checksum."""
        raw = bytes(self._booster.save_raw(raw_format="ubj"))
        manifest = self.metadata.model_copy(
            update={"booster_sha256": hashlib.sha256(raw).hexdigest()}
        )
        document: dict[str, Any] = {
            "manifest": manifest.model_dump(mode="json", by_alias=True),
            "booster": base64.b64encode(raw).decode("ascii"),
        }
        return json.dumps(document, sort_keys=True, allow_nan=False).encode("utf-8")

    @classmethod
    def from_bytes(cls, data: bytes, *, expected_version: str | None = None) -> "SupervisedModel":
        """Load and verify an artifact; refuse anything malformed or mismatched.

        Raises:
            SupervisedArtifactError: Size, format, checksum, version or width mismatch.
        """
        if len(data) > MAX_ARTIFACT_BYTES:
            raise SupervisedArtifactError("artifact too large")
        try:
            document = json.loads(data.decode("utf-8"))
            metadata = SupervisedMetadata.model_validate(document["manifest"])
            raw = base64.b64decode(document["booster"], validate=True)
        except (ValueError, KeyError, TypeError, ValidationError, UnicodeDecodeError):
            raise SupervisedArtifactError("malformed supervised artifact") from None
        if hashlib.sha256(raw).hexdigest() != metadata.booster_sha256:
            raise SupervisedArtifactError("booster checksum mismatch")
        if expected_version is not None and metadata.model_version != expected_version:
            raise SupervisedArtifactError("unexpected model version")
        if metadata.xgboost_version.split(".")[0] != version("xgboost").split(".")[0]:
            raise SupervisedArtifactError("artifact from an incompatible XGBoost major version")
        booster = xgb.Booster()
        try:
            booster.load_model(bytearray(raw))
        except xgb.core.XGBoostError:
            raise SupervisedArtifactError("unreadable booster") from None
        booster.set_param({"nthread": metadata.parameters.n_jobs})
        model = cls(booster, metadata)
        point = metadata.operating_point
        if point is not None and not math.isfinite(point.threshold):
            raise SupervisedArtifactError("invalid operating point")
        return model
