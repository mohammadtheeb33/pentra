"""DQN adapter for the single registry: recommendation-only tensor artifacts."""

import numpy as np

from packages.dqn.artifacts import deserialize_policy
from packages.dqn.contract import OBSERVATION_SIZE, OBSERVATION_VERSION, PREPROCESSING_VERSION
from packages.dqn.errors import DQNCompatibilityError, DQNError
from packages.model_registry.domain import ModelVersion
from packages.model_registry.errors import CompatibilityError, IntegrityError
from packages.model_registry.records import describes


class DQNValidator:
    """Validate DQN bundles on CPU before candidate promotion and any loading."""

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        """Reject another contract or runtime, a corrupt bundle, or registry disagreement."""
        if (
            entry.model_type != "dqn"
            or entry.feature_schema_version != OBSERVATION_VERSION
            or entry.preprocessing_version != PREPROCESSING_VERSION
        ):
            raise CompatibilityError("unsupported DQN observation or preprocessing contract")
        try:
            policy = deserialize_policy(data, expected_version=entry.version)
            probe = policy.q_values(np.zeros((1, OBSERVATION_SIZE), dtype=np.float32))
        except DQNCompatibilityError:
            raise CompatibilityError("DQN artifact is incompatible with this runtime") from None
        except DQNError:
            raise IntegrityError("DQN artifact validation failed") from None
        metadata = policy.metadata
        if (
            metadata.model_name != entry.model_name
            or metadata.execution != "recommendation_only"
            or not describes(entry.hyperparameters, metadata.parameters)
            or not describes(entry.metadata.get("artifact_metadata"), metadata)
            or not np.isfinite(probe).all()
        ):
            raise IntegrityError("DQN artifact metadata disagrees with the registry")
