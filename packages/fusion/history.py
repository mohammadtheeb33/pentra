"""Earlier final scores for dynamic levels: PostgreSQL snapshots, never a cache."""

from typing import Protocol

from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from packages.database import Database
from packages.database.repositories.score_history import ScoreHistoryRepository
from packages.features import EventFeatureVector
from packages.fusion.errors import ScoreHistoryIntegrityError, ScoreHistoryUnavailableError
from packages.fusion.levels import LevelPolicy, ScoreSample


class ScoreHistorySource(Protocol):
    """Replaceable source of a host's causal earlier final scores."""

    async def load(
        self, vector: EventFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """Return the bounded causal samples :func:`packages.fusion.levels.adapt` reads."""
        ...


class DatabaseScoreHistorySource:
    """Read the samples from one read-only snapshot of ``anomaly_results``."""

    def __init__(self, database: Database) -> None:
        self._database = database

    async def load(
        self, vector: EventFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """Raises ``ScoreHistoryUnavailableError`` (retry) or ``ScoreHistoryIntegrityError``."""
        try:
            async with self._database.transaction() as session:
                await session.execute(text("SET TRANSACTION READ ONLY"))
                return await ScoreHistoryRepository(session).history(
                    vector, fusion_version=fusion_version, policy=policy
                )
        except ValidationError:
            raise ScoreHistoryIntegrityError("a stored final score is invalid") from None
        except (SQLAlchemyError, OSError, TimeoutError):
            raise ScoreHistoryUnavailableError("final score history is unavailable") from None
