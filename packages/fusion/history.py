"""Earlier final scores for dynamic levels: PostgreSQL snapshots, never a cache.

The protocols name the per-event vector, as every source written for them does; the
database sources read any vector by its id, host, time and receipt, so they also serve
the entity windows of Step 2.21 (:class:`WindowScoreHistory`, :class:`WindowCorroboration`).
"""

from typing import Protocol

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from packages.database import Database
from packages.database.repositories.corroboration_history import CorroborationHistoryRepository
from packages.database.repositories.score_history import ScoreHistoryRepository
from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector
from packages.fusion.corroboration import Window
from packages.fusion.errors import ScoreHistoryIntegrityError, ScoreHistoryUnavailableError
from packages.fusion.levels import LevelPolicy, ScoreSample


class ScoreHistorySource(Protocol):
    """Replaceable source of a host's causal earlier final scores."""

    async def load(
        self, vector: EventFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """Return the bounded causal samples :func:`packages.fusion.levels.adapt` reads."""
        ...


class WindowScoreHistory(Protocol):
    """A score history that also reads entity windows' earlier scores."""

    async def load(
        self, vector: AnyFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """As :meth:`ScoreHistorySource.load`, for either kind of vector."""
        ...


class DatabaseScoreHistorySource:
    """Read the samples from one read-only snapshot of ``anomaly_results``."""

    def __init__(self, database: Database) -> None:
        self._database = database

    async def load(
        self, vector: AnyFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """Raises ``ScoreHistoryUnavailableError`` (retry) or ``ScoreHistoryIntegrityError``."""
        try:
            async with self._database.read_only() as session:
                return await ScoreHistoryRepository(session).history(
                    vector, fusion_version=fusion_version, policy=policy
                )
        except ValidationError:
            raise ScoreHistoryIntegrityError("a stored final score is invalid") from None
        except (SQLAlchemyError, OSError, TimeoutError):
            raise ScoreHistoryUnavailableError("final score history is unavailable") from None


class CorroborationHistorySource(Protocol):
    """Replaceable source of an entity's earlier ``weighted-mean-v7`` windows."""

    async def windows(
        self, vector: EventFeatureVector, *, fusion_version: str, limit: int
    ) -> list[Window]:
        """The entity's windows of the last day before ``vector``, oldest first."""
        ...


class WindowCorroboration(Protocol):
    """A corroboration history that also reads entity windows' earlier windows."""

    async def windows(
        self, vector: AnyFeatureVector, *, fusion_version: str, limit: int
    ) -> list[Window]:
        """As :meth:`CorroborationHistorySource.windows`, for either kind of vector."""
        ...


class DatabaseCorroborationHistorySource:
    """Read the windows from one read-only snapshot of ``anomaly_results``."""

    def __init__(self, database: Database) -> None:
        self._database = database

    async def windows(
        self, vector: AnyFeatureVector, *, fusion_version: str, limit: int
    ) -> list[Window]:
        """Raises ``ScoreHistoryUnavailableError`` (retry) or ``ScoreHistoryIntegrityError``."""
        try:
            async with self._database.read_only() as session:
                return await CorroborationHistoryRepository(session).windows(
                    vector, fusion_version=fusion_version, limit=limit
                )
        except ValidationError:
            raise ScoreHistoryIntegrityError("stored corroboration evidence is invalid") from None
        except (SQLAlchemyError, OSError, TimeoutError):
            raise ScoreHistoryUnavailableError("corroboration history is unavailable") from None
