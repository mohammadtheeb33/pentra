"""Errors of the feature generator and how failures are classified.

- **Transient** failures (database or broker unreachable, timeouts, lock conflicts) are
  outages: they are retried until they recover, and never cost a vector.
- Everything else is treated as a problem with specific vectors: the batch is split and
  each vector is retried a bounded number of times before its event is dead-lettered.
"""

from typing import Self

from packages.database.errors import is_transient_database_error, sqlstate_of
from packages.kafka import is_transient_transport_error


class VectorPersistenceError(Exception):
    """A feature vector could not be stored or published, permanently.

    The message names the error type and SQLSTATE only: database messages can quote
    values.
    """

    @classmethod
    def from_error(cls, error: BaseException) -> Self:
        """Describe ``error`` without its message."""
        sqlstate = sqlstate_of(error)
        details = f" (SQLSTATE {sqlstate})" if sqlstate else ""
        return cls(f"feature vector could not be stored: {type(error).__name__}{details}")


class NetworkIdentityMissingError(Exception):
    """The event's agent belongs to no registered network and unscoped events are refused.

    ``DETECTION_UNSCOPED_POLICY=reject`` (the default outside development and test):
    telemetry from an unknown source never shares detection state with a network.
    """


def is_transient_error(error: BaseException) -> bool:
    """Whether ``error`` is an outage worth retrying until it recovers."""
    if isinstance(error, BaseExceptionGroup):
        return all(is_transient_error(member) for member in error.exceptions)
    return is_transient_transport_error(error) or is_transient_database_error(error)
