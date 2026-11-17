"""Repositories over the ADIS schema. They never commit; the caller's unit of work does."""

from packages.database.repositories.agents import AgentRegistration, AgentRepository
from packages.database.repositories.audit import AuditRepository
from packages.database.repositories.calibration import (
    CalibrationRepository,
    CalibrationStateError,
    LabelImportError,
    LabelImportResult,
    LabelledAnomaly,
    LabelRepository,
)
from packages.database.repositories.clusters import ClusterRepository
from packages.database.repositories.feature_vectors import (
    FeatureStateGapRepository,
    FeatureVectorRepository,
    StateGap,
    VectorStoreResult,
    feature_vector_row,
)
from packages.database.repositories.immune import (
    DecisionRow,
    ImmuneRepository,
    SourceCount,
    StoredAnomaly,
    decision_id,
)
from packages.database.repositories.immune_memory import (
    AppendResult,
    EncounterRow,
    ImmuneMemoryRepository,
    LearningCandidate,
    LearningState,
    MemoryConflictError,
    MemoryHeader,
    NewEncounter,
    OpeningEvidence,
    Recomputed,
    StoredFingerprint,
    encounter_row_id,
    fingerprint_row_id,
    memory_row_id,
)
from packages.database.repositories.network_scope import LAB_SCOPE, NetworkScope
from packages.database.repositories.responses import (
    LIVE_CONTROL_STATUSES,
    PendingDecision,
    ResponseRepository,
)
from packages.database.repositories.security_events import (
    DEFAULT_QUERY_LIMIT,
    MAX_QUERY_LIMIT,
    BatchStoreResult,
    EventCursor,
    SecurityEventRepository,
    security_event_row,
)
from packages.database.repositories.threats import (
    ThreatEventsAdded,
    ThreatRepository,
    event_cursor,
    threat_cursor,
)

__all__ = [
    "DEFAULT_QUERY_LIMIT",
    "LAB_SCOPE",
    "LIVE_CONTROL_STATUSES",
    "MAX_QUERY_LIMIT",
    "AgentRegistration",
    "AgentRepository",
    "AppendResult",
    "AuditRepository",
    "BatchStoreResult",
    "CalibrationRepository",
    "CalibrationStateError",
    "ClusterRepository",
    "DecisionRow",
    "EncounterRow",
    "EventCursor",
    "FeatureStateGapRepository",
    "FeatureVectorRepository",
    "ImmuneMemoryRepository",
    "ImmuneRepository",
    "LabelImportError",
    "LabelImportResult",
    "LabelRepository",
    "LabelledAnomaly",
    "LearningCandidate",
    "LearningState",
    "MemoryConflictError",
    "MemoryHeader",
    "NetworkScope",
    "NewEncounter",
    "OpeningEvidence",
    "PendingDecision",
    "Recomputed",
    "ResponseRepository",
    "SecurityEventRepository",
    "SourceCount",
    "StateGap",
    "StoredAnomaly",
    "StoredFingerprint",
    "ThreatEventsAdded",
    "ThreatRepository",
    "VectorStoreResult",
    "decision_id",
    "encounter_row_id",
    "event_cursor",
    "feature_vector_row",
    "fingerprint_row_id",
    "memory_row_id",
    "security_event_row",
    "threat_cursor",
]
