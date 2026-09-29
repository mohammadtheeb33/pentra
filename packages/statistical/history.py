"""Historical feature source: PostgreSQL snapshots, never Redis-only baseline state."""

from datetime import timedelta
from typing import Protocol

from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from packages.database import Database
from packages.database.repositories.statistical_history import StatisticalHistoryRepository
from packages.features import EventFeatureVector, FeatureVector, FeatureVectorError
from packages.statistical.errors import (
    BaselineIntegrityError,
    BaselineSourceNotCommittedError,
    BaselineUnavailableError,
)


class BaselineSource(Protocol):
    """Replaceable history scope/source, initially host plus canonical feature version."""

    async def load(
        self, current: EventFeatureVector, *, history_seconds: int, max_samples: int
    ) -> list[FeatureVector]:
        """Return bounded causal candidates; the pure scorer rechecks time/host constraints."""
        ...

    async def healthy(self) -> bool:
        """Whether authoritative history is currently reachable."""
        ...


class DatabaseBaselineSource:
    """Rebuild each baseline from a consistent read-only snapshot of stored vectors.

    Feature publication precedes the feature generator's transaction commit. Refuse
    scoring until the current vector is visible; a retry takes a fresh snapshot. Source
    event projections recover known_at without reading raw telemetry or recomputing it.
    """

    def __init__(self, database: Database) -> None:
        self._database = database

    async def load(
        self, current: EventFeatureVector, *, history_seconds: int, max_samples: int
    ) -> list[FeatureVector]:
        """Read the current vector and eligible history from one repeatable-read snapshot."""
        try:
            async with self._database.transaction() as session:
                await session.execute(
                    text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                )
                repo = StatisticalHistoryRepository(session)
                stored = await repo.current(current)
                if stored is None:
                    raise BaselineSourceNotCommittedError(
                        "current feature vector is not committed or retained"
                    )
                if stored != current:
                    raise BaselineIntegrityError(
                        "current feature disagrees with stored source of truth"
                    )
                candidates = await repo.history(
                    current,
                    since=current.window_end - timedelta(seconds=history_seconds),
                    max_samples=max_samples,
                )
                return [candidate.to_vector() for candidate in candidates]
        except (FeatureVectorError, ValidationError):
            raise BaselineIntegrityError(
                "stored baseline features or provenance are invalid"
            ) from None
        except (SQLAlchemyError, OSError, TimeoutError):
            raise BaselineUnavailableError("statistical baseline database is unavailable") from None

    async def healthy(self) -> bool:
        """Report database availability; warm-up sufficiency is a separate per-host outcome."""
        return (await self._database.health_check()).healthy
