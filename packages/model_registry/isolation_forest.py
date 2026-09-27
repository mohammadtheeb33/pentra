"""Isolation Forest compatibility adapter for the single generic registry."""

import json

from packages.detection.artifacts import deserialize_model
from packages.detection.errors import DetectionError, ModelVersionError, SchemaMismatchError
from packages.features import FEATURE_SET_VERSION
from packages.model_registry.domain import ModelVersion
from packages.model_registry.errors import CompatibilityError, IntegrityError


class IsolationForestValidator:
    """Use the existing strict skops loader and compare its metadata to the registry."""

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        """Validate the current feature contract before promotion or runtime loading."""
        if (
            entry.model_type != "isolation_forest"
            or entry.feature_schema_version != FEATURE_SET_VERSION
            or entry.preprocessing_version != "iforest-1.0"
        ):
            raise CompatibilityError("unsupported Isolation Forest feature or preprocessing schema")
        try:
            model = deserialize_model(data, expected_version=entry.version)
        except (SchemaMismatchError, ModelVersionError):
            raise CompatibilityError(
                "Isolation Forest artifact is incompatible with this runtime"
            ) from None
        except DetectionError:
            raise IntegrityError("Isolation Forest artifact validation failed") from None
        if (
            json.dumps(model.metadata.parameters.model_dump(), sort_keys=True)
            != json.dumps(entry.hyperparameters, sort_keys=True)
            or model.metadata.model_dump(mode="json") != entry.metadata.get("artifact_metadata")
            or model.metadata.preprocessing.feature_schema_version != entry.feature_schema_version
            or model.metadata.preprocessing.preprocessing_version != entry.preprocessing_version
        ):
            raise IntegrityError("Isolation Forest artifact metadata disagrees with the registry")
