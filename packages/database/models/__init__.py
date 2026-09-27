"""ORM models of the ADIS schema. Importing this package registers every table."""

from packages.database.models.agents import AgentRecord, AgentStatus, OsType
from packages.database.models.anomaly_results import AnomalyResultRecord
from packages.database.models.feature_vectors import FeatureVectorRecord
from packages.database.models.model_versions import (
    ModelStatus,
    ModelVersionEventRecord,
    ModelVersionRecord,
)
from packages.database.models.security_events import SecurityEventRecord

__all__ = [
    "AgentRecord",
    "AgentStatus",
    "AnomalyResultRecord",
    "FeatureVectorRecord",
    "ModelStatus",
    "ModelVersionEventRecord",
    "ModelVersionRecord",
    "OsType",
    "SecurityEventRecord",
]
