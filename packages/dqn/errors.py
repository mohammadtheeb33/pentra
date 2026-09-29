"""Explicit, value-free DQN failures."""


class DQNError(Exception):
    """A DQN operation failed; no recommendation may be fabricated."""


class DQNArtifactError(DQNError):
    """A DQN artifact or checkpoint is malformed, oversized or fails its checksums."""


class DQNCompatibilityError(DQNError):
    """A DQN artifact targets another version, contract or runtime than the one installed."""


class DQNInputError(DQNError):
    """An observation does not match the observation contract."""
