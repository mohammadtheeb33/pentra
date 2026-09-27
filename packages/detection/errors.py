"""Value-free errors at model, feature and artifact boundaries."""


class DetectionError(Exception):
    """Base class for expected detection failures, safe to log."""


class InvalidFeatureError(DetectionError):
    """A feature vector violates the numeric contract."""


class SchemaMismatchError(InvalidFeatureError):
    """The input or preprocessing schema is incompatible with this model."""


class ArtifactError(DetectionError):
    """An artifact cannot be used."""


class ArtifactMissingError(ArtifactError):
    """The requested version does not exist."""


class ArtifactCorruptError(ArtifactError):
    """An artifact failed structural or integrity validation."""


class ModelVersionError(ArtifactError):
    """Artifact version or runtime dependencies do not match the requested version."""


class ArtifactStorageError(ArtifactError):
    """The artifact store is unavailable or the version already exists."""


class InvalidScoreError(DetectionError):
    """The estimator produced an invalid score."""
