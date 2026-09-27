"""Value-free registry failures, safe for structured logs and backend callers."""


class RegistryError(Exception):
    """An expected registry operation failed; never fall back to a different model."""


class UnknownVersionError(RegistryError):
    """No version exists for the requested identity."""


class NoActiveModelError(RegistryError):
    """The family has no active version matching the requested identity."""


class RegistryConflictError(RegistryError):
    """A version already exists or a concurrent write violated a database invariant."""


class InvalidTransitionError(RegistryError):
    """The requested operation is not valid in this lifecycle state."""


class CompatibilityError(RegistryError):
    """The runtime cannot validate this model family, schema or preprocessing version."""


class IntegrityError(RegistryError):
    """Artifact content or metadata disagrees with the authoritative registry."""


class StorageError(RegistryError):
    """Private artifact storage is unavailable or misconfigured."""


class ArtifactNotFoundError(StorageError):
    """The registered artifact does not exist in private storage."""


class ArtifactExistsError(StorageError):
    """An immutable object already exists at this path."""


class RegistryDatabaseError(RegistryError):
    """The authoritative metadata database is unavailable or rejected the operation."""
