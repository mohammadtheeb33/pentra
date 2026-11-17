"""Whether a response executor may act on a decision: the pre-Phase-4 interlock (no I/O).

A rule decision says what the evidence suggests. Acting on it for real changes a host or
the network, so an *active response* (rate limit, honeypot, block, isolate) is executable
only when all of these hold, and each failure is recorded as a blocker:

1. **Calibrated detection.** An approved calibration exists for the anomaly's fusion
   version in this environment (``DETECTION_NOT_CALIBRATED``), it was measured on the same
   detectors (``CALIBRATION_MODEL_MISMATCH``), its tier has a threshold
   (``NO_CALIBRATED_THRESHOLD``), and the anomaly score reaches it
   (``SCORE_BELOW_CALIBRATED_THRESHOLD``). The threshold bounds the false-positive rate
   measured on labelled benign observations.
2. **Complete detection.** All three detectors contributed (``DEGRADED_DETECTION``): a
   degraded result is fused from fewer detectors than the calibration measured.
3. **Trusted evidence.** Every event in the anomaly's feature window came from a source
   trusted for the host (``UNTRUSTED_SOURCE_IN_EVIDENCE``): a client bound to this host
   alone, or a multi-host client the operator explicitly trusts for actions. Windowed
   features aggregate every event of the host, so a single untrusted event could have
   shaped the score; requiring all of them to be trusted means no client that can write
   other hosts' telemetry can drive an action against this one. Evidence that cannot be
   found blocks too (``NO_EVIDENCE``).
4. **Unrestricted detection.** Under fusion ``weighted-mean-v6`` the decision itself may
   restrict automated response (``DETECTION_RESTRICTED``): the network is not enforcing,
   the features were incomplete, a critical result's calibration is unverified, or only
   ingest surge was seen. The severity it published is unchanged; only acting is held.

Passive decisions (no action, monitor, alert) have nothing to execute and are never
eligible; they carry no blockers. Nothing here executes anything.
"""

from collections.abc import Mapping
from typing import Annotated, Final, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from packages.response.contracts import Decision, ResponseTier

ASSESSMENT_VERSION: Final = "eligibility-v1"

ACTIVE_RESPONSES: Final[frozenset[Decision]] = frozenset(
    {"rate_limit", "deploy_honeypot", "block", "isolate"}
)
"""Decisions that would change a host or the network if executed."""

TIER_OF: Final[Mapping[Decision, ResponseTier]] = {
    "rate_limit": "rate_limit",
    "deploy_honeypot": "block",
    "block": "block",
    "isolate": "isolate",
}
"""The calibration tier each active response must pass."""

Blocker = Literal[
    "DETECTION_NOT_CALIBRATED",
    "CALIBRATION_MODEL_MISMATCH",
    "NO_CALIBRATED_THRESHOLD",
    "SCORE_BELOW_CALIBRATED_THRESHOLD",
    "DEGRADED_DETECTION",
    "NO_EVIDENCE",
    "UNTRUSTED_SOURCE_IN_EVIDENCE",
    "DETECTION_RESTRICTED",
]
"""The bounded vocabulary of reasons an active response may not be executed."""

Count = Annotated[StrictInt, Field(ge=0)]
MAX_LISTED_CLIENTS: Final = 32


class EvidenceSources(BaseModel):
    """Who submitted the events of an anomaly's feature window, by trust for the host.

    Attributes:
        exclusive: Events from clients bound to this host alone.
        trusted_shared: Events from multi-host clients the operator trusts for actions.
        untrusted_shared: Events from other multi-host clients.
        unbound: Events from unrestricted clients, or without provenance.
        clients: The distinct submitting clients (at most 32 are listed).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    exclusive: Count = 0
    trusted_shared: Count = 0
    untrusted_shared: Count = 0
    unbound: Count = 0
    clients: Annotated[tuple[str, ...], Field(max_length=MAX_LISTED_CLIENTS)] = ()

    @property
    def total(self) -> int:
        """Events in the window."""
        return self.exclusive + self.trusted_shared + self.untrusted_shared + self.unbound

    @property
    def trusted(self) -> bool:
        """Whether every event came from a source trusted for the host."""
        return self.total > 0 and self.untrusted_shared == 0 and self.unbound == 0


class CalibrationView(BaseModel):
    """The approved calibration that applies to an anomaly, as the interlock needs it."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    calibration_id: UUID
    thresholds: dict[ResponseTier, float | None]
    same_detectors: StrictBool


class Eligibility(BaseModel):
    """The interlock's verdict on one decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    assessment_version: Literal["eligibility-v1"] = ASSESSMENT_VERSION
    decision: Decision
    eligible: StrictBool
    blockers: tuple[Blocker, ...]
    tier: ResponseTier | None
    threshold: float | None
    calibration_id: UUID | None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        active = self.decision in ACTIVE_RESPONSES
        if self.eligible != (active and not self.blockers):
            raise ValueError("eligible exactly for an active response without blockers")
        if not active and self.blockers:
            raise ValueError("a passive decision has nothing to block")
        if self.eligible and self.calibration_id is None:
            raise ValueError("an eligible decision relies on a calibration")
        return self


def assess(
    decision: Decision,
    *,
    anomaly_score: float,
    degraded: bool,
    sources: EvidenceSources,
    calibration: CalibrationView | None,
    restricted: bool = False,
) -> Eligibility:
    """The interlock's verdict on ``decision`` (see the module documentation)."""
    if decision not in ACTIVE_RESPONSES:
        return Eligibility(
            decision=decision,
            eligible=False,
            blockers=(),
            tier=None,
            threshold=None,
            calibration_id=None,
        )
    tier = TIER_OF[decision]
    blockers: list[Blocker] = []
    threshold: float | None = None
    if calibration is None:
        blockers.append("DETECTION_NOT_CALIBRATED")
    else:
        if not calibration.same_detectors:
            blockers.append("CALIBRATION_MODEL_MISMATCH")
        threshold = calibration.thresholds.get(tier)
        if threshold is None:
            blockers.append("NO_CALIBRATED_THRESHOLD")
        elif anomaly_score < threshold:
            blockers.append("SCORE_BELOW_CALIBRATED_THRESHOLD")
    if degraded:
        blockers.append("DEGRADED_DETECTION")
    if sources.total == 0:
        blockers.append("NO_EVIDENCE")
    elif not sources.trusted:
        blockers.append("UNTRUSTED_SOURCE_IN_EVIDENCE")
    if restricted:
        blockers.append("DETECTION_RESTRICTED")
    return Eligibility(
        decision=decision,
        eligible=not blockers,
        blockers=tuple(blockers),
        tier=tier,
        threshold=threshold,
        calibration_id=None if calibration is None else calibration.calibration_id,
    )
