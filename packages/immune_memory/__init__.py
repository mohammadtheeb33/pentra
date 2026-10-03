"""Immune memory: threat fingerprints and the rules memory is built with.

Memory is long-term defensive experience: for a behavior (a fingerprint), which threats
showed it, how analysts classified them, which responses were executed and whether they
were verified to work. Supabase holds it (``packages.database``); Redis may cache it.
This package holds the rules: ``fingerprint`` (deterministic, versioned, privacy-safe
behavior fingerprints), ``memory`` (aggregates of encounters, the outcome vocabulary
and ``best-action-v1``), ``learning`` (eligibility and ``action-outcome-v1``) and
``recognition`` (``recognition-v1`` and the typed memory context of a decision), without
I/O; and ``cache``, the revision-guarded Redis copy through the shared client (imported
explicitly, never by this package). Nothing here
executes or authorizes a response. See docs/IMMUNE_MEMORY.md.
"""

from packages.immune_memory.fingerprint import (
    ACTIVITY_FEATURES,
    BEHAVIOR_FEATURE_SET,
    BEHAVIOR_V1,
    CURRENT_BEHAVIOR_VERSION,
    FINGERPRINT_PATTERN,
    FINGERPRINT_TYPES,
    SUPPORTED_VERSIONS,
    BehaviorEvidence,
    BehaviorFingerprint,
    Fingerprint,
    FingerprintError,
    FingerprintInputError,
    FingerprintType,
    UnsupportedFingerprintVersionError,
    behavior_evidence,
    canonical_json,
    evidence_from_event,
    fingerprint_behavior,
    require_supported,
)
from packages.immune_memory.memory import (
    ACTION_OUTCOMES,
    BEST_ACTION_MIN_SAMPLES,
    BEST_ACTION_RULE,
    CLASSIFICATIONS,
    CONTAINMENT_ACTIONS,
    MAX_SEVERITY_RANK,
    OUTCOME_RULE,
    SAMPLE_OUTCOMES,
    SEVERITY_RANKS,
    SEVERITY_SCALE,
    ActionOutcome,
    ActionStats,
    Aggregate,
    Classification,
    ContainmentAction,
    Contribution,
    MemorySnapshot,
    Severity,
    best_action,
    sample_success,
)
from packages.immune_memory.recognition import (
    RECOGNITION_RULE,
    ActionHistory,
    EvidenceStrength,
    MemoryContext,
    MemoryStatus,
    Recognition,
    RecognitionPolicy,
    recognize,
    without,
)

__all__ = [
    "ACTION_OUTCOMES",
    "ACTIVITY_FEATURES",
    "BEHAVIOR_FEATURE_SET",
    "BEHAVIOR_V1",
    "BEST_ACTION_MIN_SAMPLES",
    "BEST_ACTION_RULE",
    "CLASSIFICATIONS",
    "CONTAINMENT_ACTIONS",
    "CURRENT_BEHAVIOR_VERSION",
    "FINGERPRINT_PATTERN",
    "FINGERPRINT_TYPES",
    "MAX_SEVERITY_RANK",
    "OUTCOME_RULE",
    "RECOGNITION_RULE",
    "SAMPLE_OUTCOMES",
    "SEVERITY_RANKS",
    "SEVERITY_SCALE",
    "SUPPORTED_VERSIONS",
    "ActionHistory",
    "ActionOutcome",
    "ActionStats",
    "Aggregate",
    "BehaviorEvidence",
    "BehaviorFingerprint",
    "Classification",
    "ContainmentAction",
    "Contribution",
    "EvidenceStrength",
    "Fingerprint",
    "FingerprintError",
    "FingerprintInputError",
    "FingerprintType",
    "MemoryContext",
    "MemorySnapshot",
    "MemoryStatus",
    "Recognition",
    "RecognitionPolicy",
    "Severity",
    "UnsupportedFingerprintVersionError",
    "behavior_evidence",
    "best_action",
    "canonical_json",
    "evidence_from_event",
    "fingerprint_behavior",
    "recognize",
    "require_supported",
    "sample_success",
    "without",
]
