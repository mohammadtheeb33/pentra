"""ORM models of the ADIS schema. Importing this package registers every table."""

from packages.database.models.agents import AgentRecord, AgentStatus, OsType
from packages.database.models.anomaly_results import AnomalyResultRecord
from packages.database.models.audit import AuditLogRecord
from packages.database.models.calibration import DetectionCalibrationRecord, EventLabelRecord
from packages.database.models.clusters import (
    ClusterMemberRecord,
    ClusterRecord,
    ClusterRunRecord,
)
from packages.database.models.control import (
    ControlJobRecord,
    ControlWorkerRecord,
    NetworkProfileRecord,
)
from packages.database.models.detection_context import (
    DetectionContextEntryRecord,
    SensorGapRecord,
)
from packages.database.models.detection_scope import (
    BUNDLE_MEMBERS,
    DetectionActivityMemberRecord,
    DetectionActivityRecord,
    DetectionIncidentRecord,
    DetectorBundleRecord,
    DetectorBundleRoleRecord,
    NetworkActiveBundleRecord,
    NetworkDetectionEventRecord,
)
from packages.database.models.feature_vectors import (
    EntityDailyProfileRecord,
    FeatureStateGapRecord,
    FeatureVectorRecord,
    ProfileSnapshotRecord,
)
from packages.database.models.immune import (
    ClusterNoiseRecord,
    ExecutionEligibilityRecord,
    PolicyDecisionRecord,
    ThreatAnomalyRecord,
)
from packages.database.models.immune_memory import (
    ImmuneMemoryEncounterRecord,
    ImmuneMemoryLearningRecord,
    ImmuneMemoryRecord,
    ThreatFingerprintRecord,
)
from packages.database.models.model_versions import (
    ModelStatus,
    ModelVersionEventRecord,
    ModelVersionRecord,
)
from packages.database.models.responses import (
    AlertRecord,
    DefensiveEventRecord,
    MonitoringRequestRecord,
    OperatorNotificationRecord,
    ResponseActionRecord,
    ResponseApprovalRecord,
)
from packages.database.models.security_events import SecurityEventRecord
from packages.database.models.threats import ThreatEventRecord, ThreatRecord
from packages.database.models.workspaces import WorkspaceMemberRecord, WorkspaceRecord

__all__ = [
    "BUNDLE_MEMBERS",
    "AgentRecord",
    "AgentStatus",
    "AlertRecord",
    "AnomalyResultRecord",
    "AuditLogRecord",
    "ClusterMemberRecord",
    "ClusterNoiseRecord",
    "ClusterRecord",
    "ClusterRunRecord",
    "ControlJobRecord",
    "ControlWorkerRecord",
    "DefensiveEventRecord",
    "DetectionActivityMemberRecord",
    "DetectionActivityRecord",
    "DetectionCalibrationRecord",
    "DetectionContextEntryRecord",
    "DetectionIncidentRecord",
    "DetectorBundleRecord",
    "DetectorBundleRoleRecord",
    "EntityDailyProfileRecord",
    "EventLabelRecord",
    "ExecutionEligibilityRecord",
    "FeatureStateGapRecord",
    "FeatureVectorRecord",
    "ImmuneMemoryEncounterRecord",
    "ImmuneMemoryLearningRecord",
    "ImmuneMemoryRecord",
    "ModelStatus",
    "ModelVersionEventRecord",
    "ModelVersionRecord",
    "MonitoringRequestRecord",
    "NetworkActiveBundleRecord",
    "NetworkDetectionEventRecord",
    "NetworkProfileRecord",
    "OperatorNotificationRecord",
    "OsType",
    "PolicyDecisionRecord",
    "ProfileSnapshotRecord",
    "ResponseActionRecord",
    "ResponseApprovalRecord",
    "SecurityEventRecord",
    "SensorGapRecord",
    "ThreatAnomalyRecord",
    "ThreatEventRecord",
    "ThreatFingerprintRecord",
    "ThreatRecord",
    "WorkspaceMemberRecord",
    "WorkspaceRecord",
]
