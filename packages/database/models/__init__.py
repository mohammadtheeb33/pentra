"""ORM models of the ADIS schema. Importing this package registers every table."""

from packages.database.models.agents import AgentRecord, AgentStatus, OsType
from packages.database.models.anomaly_results import AnomalyResultRecord
from packages.database.models.clusters import (
    ClusterMemberRecord,
    ClusterRecord,
    ClusterRunRecord,
)
from packages.database.models.feature_vectors import FeatureVectorRecord
from packages.database.models.immune import (
    ClusterNoiseRecord,
    PolicyDecisionRecord,
    ThreatAnomalyRecord,
)
from packages.database.models.model_versions import (
    ModelStatus,
    ModelVersionEventRecord,
    ModelVersionRecord,
)
from packages.database.models.security_events import SecurityEventRecord
from packages.database.models.threats import ThreatEventRecord, ThreatRecord

__all__ = [
    "AgentRecord",
    "AgentStatus",
    "AnomalyResultRecord",
    "ClusterMemberRecord",
    "ClusterNoiseRecord",
    "ClusterRecord",
    "ClusterRunRecord",
    "FeatureVectorRecord",
    "ModelStatus",
    "ModelVersionEventRecord",
    "ModelVersionRecord",
    "OsType",
    "PolicyDecisionRecord",
    "SecurityEventRecord",
    "ThreatAnomalyRecord",
    "ThreatEventRecord",
    "ThreatRecord",
]
