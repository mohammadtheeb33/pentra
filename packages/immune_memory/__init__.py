"""Immune memory without I/O: threat fingerprints and the rules memory is built with.

Memory is long-term defensive experience: for a behavior (a fingerprint), which threats
showed it, how analysts classified them, which responses were executed and whether they
were verified to work. Supabase holds it (``packages.database``); Redis may cache it.
This package holds the pure parts: ``fingerprint`` (deterministic, versioned,
privacy-safe behavior fingerprints). Nothing here executes or authorizes a response.
See docs/IMMUNE_MEMORY.md.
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

__all__ = [
    "ACTIVITY_FEATURES",
    "BEHAVIOR_FEATURE_SET",
    "BEHAVIOR_V1",
    "CURRENT_BEHAVIOR_VERSION",
    "FINGERPRINT_PATTERN",
    "FINGERPRINT_TYPES",
    "SUPPORTED_VERSIONS",
    "BehaviorEvidence",
    "BehaviorFingerprint",
    "Fingerprint",
    "FingerprintError",
    "FingerprintInputError",
    "FingerprintType",
    "UnsupportedFingerprintVersionError",
    "behavior_evidence",
    "canonical_json",
    "evidence_from_event",
    "fingerprint_behavior",
    "require_supported",
]
