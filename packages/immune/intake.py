"""The Phase 2 → Phase 3 contract: only final fused anomalies enter threat processing.

A record is accepted only if all of these hold:

- it decodes as an ADIS event envelope;
- its ``event_type`` is ``detector.anomaly_fused``, the final Fusion output. Component
  detector scores (``detector.isolation_forest_scored``, ``detector.autoencoder_scored``,
  ``detector.statistical_scored``) are refused wherever they appear;
- its ``event_version`` is 1, 2 or 3, and the one its result has (3 for a per-network
  decision, fusion ``weighted-mean-v6``; 2 for a levelled result, ``weighted-mean-v3`` to
  ``v5``; 1 for earlier algorithms);
- its payload is a valid :class:`~packages.fusion.contracts.FusionResult`: every score in
  ``[0, 1]`` and finite, the final score consistent with the stored evidence, the
  degradation consistent with the missing detectors, a detection level consistent with
  its thresholds;
- its identity is consistent: the envelope's ``event_id``, the payload's ``id`` and
  ``uuid5(feature_vector_id / fusion_version)`` all agree.

Everything else raises :class:`RejectedAnomalyError` with a bounded, value-free reason.
"""

from dataclasses import dataclass
from typing import Any, Final, Literal
from uuid import UUID

from pydantic import ValidationError

from packages.fusion.contracts import FusionResult
from packages.kafka import DeserializationError, deserialize_envelope

FINAL_EVENT_TYPE: Final = "detector.anomaly_fused"
FINAL_EVENT_VERSION: Final = 1
"""The version of results without a detection level (fusion v1/v2)."""
FINAL_EVENT_VERSIONS: Final = frozenset({1, 2, 3})
"""Every accepted version; 2 carries a detection level (fusion ``weighted-mean-v3``), 3 the
network decision (``weighted-mean-v6``: severity, mode and response eligibility)."""
COMPONENT_EVENT_TYPES: Final = frozenset(
    {
        "detector.isolation_forest_scored",
        "detector.autoencoder_scored",
        "detector.statistical_scored",
    }
)

RejectReason = Literal[
    "undecodable",
    "component_score",
    "wrong_event_type",
    "unsupported_version",
    "invalid_result",
    "identity_mismatch",
]


class RejectedAnomalyError(ValueError):
    """The record is not an acceptable final anomaly; it must never be processed."""

    def __init__(self, reason: RejectReason, message: str) -> None:
        super().__init__(message)
        self.reason: RejectReason = reason


@dataclass(frozen=True, slots=True)
class FinalAnomaly:
    """An accepted final anomaly and the trace it belongs to."""

    result: FusionResult
    trace_id: str

    @property
    def id(self) -> UUID:
        """The ``adis.anomaly_results`` id."""
        return self.result.id


def parse_final_anomaly(value: bytes | None) -> FinalAnomaly:
    """Accept ``value`` only if it is a valid final fused anomaly.

    Raises:
        RejectedAnomalyError: For anything else; see the module documentation.
    """
    try:
        envelope = deserialize_envelope(value)
    except DeserializationError:
        raise RejectedAnomalyError("undecodable", "not a valid ADIS event envelope") from None
    if envelope.event_type in COMPONENT_EVENT_TYPES:
        raise RejectedAnomalyError(
            "component_score", "a component detector score is not a final anomaly"
        )
    if envelope.event_type != FINAL_EVENT_TYPE:
        raise RejectedAnomalyError("wrong_event_type", "not a detector.anomaly_fused event")
    if envelope.event_version not in FINAL_EVENT_VERSIONS:
        raise RejectedAnomalyError("unsupported_version", "unsupported final anomaly version")
    payload: dict[str, Any] = dict(envelope.payload)
    claimed = payload.pop("id", None)
    try:
        result = FusionResult.model_validate(payload)
    except (ValidationError, TypeError, ValueError):
        raise RejectedAnomalyError(
            "invalid_result", "the final anomaly result is invalid"
        ) from None
    if envelope.event_version != result.event_version:
        raise RejectedAnomalyError("unsupported_version", "the version disagrees with the result")
    if envelope.event_id != result.id or claimed != str(result.id):
        raise RejectedAnomalyError("identity_mismatch", "the anomaly identity is inconsistent")
    return FinalAnomaly(result=result, trace_id=envelope.trace_id)
