"""Autoencoder adapter for the existing single registry and private artifact lifecycle."""

from packages.autoencoder.artifacts import deserialize_model
from packages.autoencoder.preprocessing import PREPROCESSING_VERSION
from packages.detection.errors import DetectionError, ModelVersionError, SchemaMismatchError
from packages.features import SUPPORTED_FEATURE_SCHEMA_VERSIONS
from packages.model_registry.domain import ModelVersion
from packages.model_registry.errors import CompatibilityError, IntegrityError
from packages.model_registry.records import describes


class AutoencoderValidator:
    """Validate tensor-only bundles on CPU before candidate promotion and runtime loading."""

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        """Reject family/schema/architecture/scaler/calibration or registry disagreement."""
        if (
            entry.model_type != "autoencoder"
            or entry.feature_schema_version not in SUPPORTED_FEATURE_SCHEMA_VERSIONS
            or entry.preprocessing_version != PREPROCESSING_VERSION
        ):
            raise CompatibilityError("unsupported Autoencoder feature or preprocessing schema")
        try:
            model = deserialize_model(data, expected_version=entry.version)
        except (SchemaMismatchError, ModelVersionError):
            raise CompatibilityError("Autoencoder artifact is incompatible with runtime") from None
        except DetectionError:
            raise IntegrityError("Autoencoder artifact validation failed") from None
        metadata = model.metadata
        if (
            metadata.model_name != entry.model_name
            or not describes(entry.hyperparameters, metadata.parameters)
            or not describes(entry.metadata.get("artifact_metadata"), metadata)
            or metadata.preprocessing.feature_schema_version != entry.feature_schema_version
            or metadata.preprocessing.preprocessing_version != entry.preprocessing_version
        ):
            raise IntegrityError("Autoencoder artifact metadata disagrees with registry")
