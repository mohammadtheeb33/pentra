"""Immune memory at runtime: cache-aside reads and revision-safe writes (docs/IMMUNE_MEMORY.md §5).

Supabase is the source of truth; Redis (optional) only holds expiring copies.

- **Read** (:meth:`MemoryStore.read`): Redis first; a hit (positive or negative) is
  returned. A miss, a fence, a corrupt value (discarded) or an unavailable Redis (counted
  as a fallback) reads Supabase. Concurrent misses for one fingerprint share one database
  read (single flight). The value read is then offered to Redis, which keeps it only if
  nothing newer is cached or fenced. Database errors propagate: a lookup that cannot
  reach the authority fails, it never invents an answer.
- **Write** (:meth:`MemoryStore.write`): the caller's work runs in one database
  transaction; if it changed a memory, the new revision is fenced in Redis before the
  commit and written to Redis after it. A Redis failure never fails the write: the
  refresh is retried on the next :meth:`MemoryStore.retry_refreshes`, and the fence or
  the TTL bounds how long an old value can be served.
"""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from apps.immune_engine.metrics import ImmuneMetrics
from packages.config import ImmuneMemorySettings, RedisSettings
from packages.database import Database
from packages.database.repositories import ImmuneMemoryRepository
from packages.immune_memory import (
    Fingerprint,
    MemoryContext,
    MemorySnapshot,
    RecognitionPolicy,
    recognize,
    without,
)
from packages.immune_memory.cache import CACHE_NAMESPACE, MemoryCache
from packages.redis import RedisClient, RedisUnavailableError

logger = logging.getLogger(__name__)

Source = Literal["cache", "database"]


def cache_from_settings(
    settings: ImmuneMemorySettings, redis: RedisSettings | None
) -> MemoryCache | None:
    """The Redis cache when ``IMMUNE_MEMORY_CACHE_ENABLED``, else ``None`` (Supabase only).

    The caller owns the returned cache's client (``cache.client.close()`` at shutdown).

    Raises:
        ValueError: The cache is enabled without Redis settings.
    """
    if not settings.immune_memory_cache_enabled:
        return None
    if redis is None:
        raise ValueError("the immune memory cache needs the REDIS_* settings")
    return MemoryCache(
        RedisClient.from_settings(redis, namespace=CACHE_NAMESPACE),
        ttl_seconds=settings.immune_memory_cache_ttl_seconds,
    )


@dataclass(frozen=True, slots=True)
class MemoryRead:
    """A memory (``None``: the fingerprint has none) and where it was read."""

    memory: MemorySnapshot | None
    source: Source


class MemoryStore:
    """Reads and writes of immune memory through an optional Redis cache."""

    def __init__(
        self,
        database: Database,
        *,
        cache: MemoryCache | None,
        metrics: ImmuneMetrics,
        retry_seconds: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """A store over ``database``, with ``cache`` in front of it if given.

        ``retry_seconds``: after a Redis failure, how long the cache is bypassed
        (``IMMUNE_MEMORY_CACHE_RETRY_SECONDS``; ``0`` tries Redis every time).
        """
        if retry_seconds < 0:
            raise ValueError("retry_seconds must not be negative")
        self._database = database
        self._cache = cache
        self._metrics = metrics
        self._retry_seconds = retry_seconds
        self._clock = clock
        self._redis_retry_at = float("-inf")
        self._inflight: dict[Fingerprint, asyncio.Future[MemorySnapshot | None]] = {}
        self._pending: dict[Fingerprint, int] = {}

    @property
    def database(self) -> Database:
        """The authoritative database."""
        return self._database

    @property
    def cache(self) -> MemoryCache | None:
        """The Redis cache, if enabled."""
        return self._cache

    def _usable(self) -> MemoryCache | None:
        """The cache, unless Redis failed within the last ``retry_seconds`` (ADIS-P45-004).

        A Redis that does not answer costs each call its timeouts; after one failure the
        cache is bypassed for a while instead of every lookup and write waiting for it.
        """
        if self._cache is None or self._clock() < self._redis_retry_at:
            return None
        return self._cache

    def _redis_failed(self) -> None:
        self._redis_retry_at = self._clock() + self._retry_seconds

    @property
    def pending_refreshes(self) -> int:
        """Memories whose post-commit cache refresh failed and will be retried."""
        return len(self._pending)

    async def read(self, fingerprint: Fingerprint) -> MemoryRead:
        """The memory of ``fingerprint``: Redis if it holds a valid value, else Supabase."""
        started = time.perf_counter()
        fillable = False
        cache = self._usable()
        if self._cache is not None and cache is None:
            self._metrics.memory_redis_fallbacks.inc()
            self._metrics.memory_cache.labels("bypassed").inc()
        if cache is not None:
            try:
                state, cached = await cache.get(fingerprint)
            except RedisUnavailableError:
                self._redis_failed()
                self._metrics.memory_redis_fallbacks.inc()
                logger.warning(
                    "immune memory cache unavailable; reading Supabase",
                    extra={"action": "memory_cache_fallback"},
                )
            else:
                self._metrics.memory_cache.labels(state).inc()
                if state == "hit":
                    return self._done(MemoryRead(cached, "cache"), started)
                if state == "corrupt":
                    await self._discard(fingerprint)
                fillable = True
        memory = await self._single_flight(fingerprint)
        if fillable:
            await self._fill(fingerprint, memory)
        return self._done(MemoryRead(memory, "database"), started)

    def _done(self, read: MemoryRead, started: float) -> MemoryRead:
        self._metrics.memory_lookups.labels(
            read.source, "found" if read.memory is not None else "not_found"
        ).inc()
        self._metrics.memory_lookup_seconds.labels(read.source).observe(
            time.perf_counter() - started
        )
        return read

    async def _single_flight(self, fingerprint: Fingerprint) -> MemorySnapshot | None:
        running = self._inflight.get(fingerprint)
        if running is not None:
            return await asyncio.shield(running)
        future: asyncio.Future[MemorySnapshot | None] = asyncio.get_running_loop().create_future()
        self._inflight[fingerprint] = future
        try:
            self._metrics.memory_database_reads.inc()
            async with self._database.session() as session:
                memory = await ImmuneMemoryRepository(session).memory(fingerprint)
        except asyncio.CancelledError:
            future.cancel()  # followers are cancelled with the leader
            raise
        except Exception as error:
            future.set_exception(error)
            future.exception()  # retrieved: followers re-raise it, nobody else has to
            raise
        else:
            future.set_result(memory)
            return memory
        finally:
            del self._inflight[fingerprint]

    async def _fill(self, fingerprint: Fingerprint, memory: MemorySnapshot | None) -> None:
        cache = self._usable()
        if cache is None:
            return
        try:
            stored = await cache.put(fingerprint, memory)
        except RedisUnavailableError:
            self._redis_failed()
            self._metrics.memory_cache.labels("fill_failed").inc()
            return
        self._metrics.memory_cache.labels("fill" if stored else "fill_refused").inc()

    async def _discard(self, fingerprint: Fingerprint) -> None:
        cache = self._usable()
        if cache is None:
            return
        try:
            await cache.discard(fingerprint)
        except RedisUnavailableError:
            self._redis_failed()
            return
        self._metrics.memory_cache.labels("discard").inc()
        logger.warning(
            "corrupt immune memory cache value discarded",
            extra={"action": "memory_cache_corrupt", "fingerprint": fingerprint.value},
        )

    async def invalidate(self, fingerprint: Fingerprint) -> bool:
        """Drop the cached value of ``fingerprint`` (explicit invalidation); whether one existed.

        Raises:
            packages.redis.RedisUnavailableError: Redis did not answer.
        """
        if self._cache is None:
            return False
        existed = await self._cache.discard(fingerprint)
        self._metrics.memory_cache.labels("invalidation").inc()
        return existed

    async def write[T](
        self,
        work: Callable[[AsyncSession], Awaitable[T]],
        *,
        changed: Callable[[T], MemorySnapshot | None],
    ) -> T:
        """Run ``work`` in one transaction; fence before and refresh after a memory change.

        ``changed`` extracts, from the work's result, the memory it changed (``None`` when
        nothing changed).
        """
        async with self._database.transaction() as session:
            result = await work(session)
            snapshot = changed(result)
            if snapshot is not None:
                await self._fence(snapshot)
        if snapshot is not None:
            await self._refresh(snapshot.fingerprint, snapshot.revision, snapshot)
        return result

    async def _fence(self, snapshot: MemorySnapshot) -> None:
        if self._cache is None:
            return
        cache = self._usable()
        if cache is None:  # Redis failed moments ago: like a failed fence, never waited for
            self._metrics.memory_cache.labels("fence_failed").inc()
            return
        try:
            await cache.fence(snapshot.fingerprint, snapshot.revision)
        except RedisUnavailableError:
            self._redis_failed()
            self._metrics.memory_cache.labels("fence_failed").inc()
            return
        self._metrics.memory_cache.labels("fence").inc()

    async def _refresh(
        self, fingerprint: Fingerprint, revision: int, snapshot: MemorySnapshot | None
    ) -> None:
        if self._cache is None:
            return
        cache = self._usable()
        try:
            if cache is None:  # Redis failed moments ago: queue it without waiting
                raise RedisUnavailableError("the memory cache is bypassed after a failure")
            if snapshot is None or snapshot.revision < revision:
                async with self._database.session() as session:
                    snapshot = await ImmuneMemoryRepository(session).memory(fingerprint)
            stored = await cache.put(fingerprint, snapshot)
        except RedisUnavailableError:
            if cache is not None:
                self._redis_failed()
            self._metrics.memory_cache.labels("refresh_failed").inc()
            self._pending[fingerprint] = max(revision, self._pending.get(fingerprint, 0))
            logger.warning(
                "immune memory cache refresh failed; it will be retried",
                extra={"action": "memory_cache_refresh_failed", "fingerprint": fingerprint.value},
            )
            return
        self._pending.pop(fingerprint, None)
        self._metrics.memory_cache.labels("refresh" if stored else "refresh_refused").inc()

    async def retry_refreshes(self) -> int:
        """Retry the cache refreshes that failed; how many are still pending."""
        if self._usable() is None:
            return len(self._pending)
        for fingerprint, revision in list(self._pending.items()):
            await self._refresh(fingerprint, revision, None)
        return len(self._pending)


class MemoryLookup:
    """Known-threat lookup: a fingerprint's memory read through the store, recognized.

    Read-only: a lookup never appends, updates or audits memory (only the cache may be
    filled). A database failure raises, so the caller never records an invented answer.
    """

    def __init__(
        self, store: MemoryStore, *, policy: RecognitionPolicy, metrics: ImmuneMetrics
    ) -> None:
        self._store = store
        self._policy = policy
        self._metrics = metrics

    @property
    def store(self) -> MemoryStore:
        """The store lookups read through."""
        return self._store

    @property
    def policy(self) -> RecognitionPolicy:
        """The recognition thresholds."""
        return self._policy

    async def lookup(
        self, fingerprint: Fingerprint, *, as_of: datetime, threat_id: UUID | None = None
    ) -> MemoryContext:
        """The memory context of ``fingerprint`` for a decision observed at ``as_of``.

        ``threat_id`` is the deciding threat: if memory already learned it (a reopened
        threat, or an anomaly decided again under a new policy version), its own
        encounter is left out, so a threat's outcome is never evidence about itself
        (ADIS-P45-003). A stored memory that fails validation (it cannot be written
        through the repository) is reported as ``invalid`` and never used. Database
        errors raise.
        """
        try:
            read = await self._store.read(fingerprint)
            memory, excluded = read.memory, False
            if memory is not None and threat_id is not None:
                memory, excluded = await self._without_own(memory, threat_id)
        except ValidationError:
            logger.error(
                "stored immune memory failed validation; deciding without it",
                extra={"action": "memory_invalid", "fingerprint": fingerprint.value},
            )
            context = MemoryContext.unavailable("invalid")
        else:
            context = recognize(
                memory,
                fingerprint,
                policy=self._policy,
                as_of=as_of,
                source=read.source,
                own_encounter_excluded=excluded,
            )
        self.count(context)
        return context

    async def _without_own(
        self, memory: MemorySnapshot, threat_id: UUID
    ) -> tuple[MemorySnapshot, bool]:
        """``memory`` without the threat's encounter current at the memory's revision."""
        async with self._store.database.session() as session:
            own = await ImmuneMemoryRepository(session).current_encounter_as_of(
                memory.memory_id, threat_id, memory.revision
            )
        if own is None or own.classification == "retracted":
            return memory, False
        return without(memory, own.contribution()), True

    def count(self, context: MemoryContext) -> None:
        """Count one decision's memory context (also those without a lookup)."""
        self._metrics.memory_recognitions.labels(
            context.status, context.recognition or "none"
        ).inc()
