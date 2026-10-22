"""Ground-truth labels and detection calibration, without I/O.

``contracts`` defines labels, calibration targets and measured calibrations; ``compute``
turns labelled final anomaly scores into per-tier thresholds with a bounded
false-positive rate. Persistence lives in ``packages.database``, the operator commands in
``ml.datasets.labels`` and ``ml.evaluation.calibration``, and the use of an approved
calibration in the immune engine's execution interlock (``packages.response.eligibility``).
Nothing here reads telemetry features or trains a model.
"""

from packages.calibration.compute import calibrate, dataset_sha256, false_positive_rate_upper
from packages.calibration.contracts import (
    CALIBRATION_VERSION,
    UNIT_CALIBRATION_VERSION,
    CalibrationEnvironment,
    CalibrationResult,
    CalibrationTargets,
    CalibrationVersion,
    EventLabel,
    LabelledScore,
    LabelSource,
    LabelValue,
    TierCalibration,
    calibration_id,
    detector_identity,
)
from packages.response.contracts import RESPONSE_TIERS, ResponseTier

__all__ = [
    "CALIBRATION_VERSION",
    "RESPONSE_TIERS",
    "UNIT_CALIBRATION_VERSION",
    "CalibrationEnvironment",
    "CalibrationResult",
    "CalibrationTargets",
    "CalibrationVersion",
    "EventLabel",
    "LabelSource",
    "LabelValue",
    "LabelledScore",
    "ResponseTier",
    "TierCalibration",
    "calibrate",
    "calibration_id",
    "dataset_sha256",
    "detector_identity",
    "false_positive_rate_upper",
]
