"""Redis in front of immune memory: cache-aside, revision guards, outages, corruption.

Real Redis and PostgreSQL. Supabase stays the source of truth: every test ends with the
database's answer, whatever Redis held.
"""

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable
from typing import Any

import pytest
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from apps.immune_engine.memory import MemoryStore
from apps.immune_engine.metrics import ImmuneMetrics
from packages.config import DatabaseSettings, RedisSettings
from packages.database import Database
from packages.database.repositories import AppendResult, ImmuneMemoryRepository
from packages.immune_memory import Fingerprint, MemorySnapshot
from packages.immune_memory.cache import CACHE_FORMAT, CACHE_NAMESPACE, MemoryCache, cache_parts
from packages.redis import RedisClient
from tests.integration.immune_memory.test_memory_store import FINGERPRINT, blocked

pytestmark = pytest.mark.integration


class SwitchableConnection:
    """The real Redis connection, made unreachable on demand (an outage)."""

    def __init__(self, inner: Redis) -> None:
        self.inner = inner
        self.down = False

    def _check(self) -> None:
        if self.down:
            raise RedisConnectionError("injected: redis is down")

    async def get(self, name: str) -> bytes | None:
        self._check()
        value = await self.inner.get(name)
        return value.encode() if isinstance(value, str) else value

    async def set(self, name: str, value: bytes, *, px: int) -> object:
        self._check()
        return await self.inner.set(name, value, px=px)

    async def delete(self, *names: str) -> int:
        self._check()
        return int(await self.inner.delete(*names))

    async def ping(self) -> object:
        self._check()
        return await self.inner.ping()

    async def eval(self, script: str, numkeys: int, *keys_and_args: str | int) -> object:
        self._check()
        reply: Awaitable[object] = self.inner.eval(script, numkeys, *keys_and_args)
        return await reply

    async def aclose(self) -> None:
        await self.inner.aclose()


@pytest.fixture
async def connection(redis_settings: RedisSettings) -> AsyncIterator[SwitchableConnection]:
    raw = Redis.from_url(redis_settings.redis_url.get_secret_value())
    switchable = SwitchableConnection(raw)
    try:
        yield switchable
    finally:
        switchable.down = False
        keys = [key async for key in raw.scan_iter(f"{redis_settings.redis_key_prefix}:*")]
        if keys:
            await raw.delete(*keys)
        await raw.aclose()


def cache_of(
    connection: SwitchableConnection, settings: RedisSettings, *, ttl: float = 60.0
) -> MemoryCache:
    client = RedisClient(
        connection,
        prefix=settings.redis_key_prefix,
        namespace=CACHE_NAMESPACE,
        health_timeout_seconds=1.0,
    )
    return MemoryCache(client, ttl_seconds=ttl)


async def learn(store: MemoryStore, database: Database, host: str) -> AppendResult:
    """Learn one more verified, successfully blocked threat through the store."""
    _, item = await blocked(database, host)

    async def work(session: Any) -> AppendResult:  # noqa: ANN401
        return await ImmuneMemoryRepository(session).append_encounter(FINGERPRINT, item)

    return await store.write(work, changed=lambda result: result.memory if result.changed else None)


async def cached(
    connection: SwitchableConnection, settings: RedisSettings
) -> dict[str, Any] | None:
    key = ":".join((settings.redis_key_prefix, CACHE_NAMESPACE, *cache_parts(FINGERPRINT)))
    raw = await connection.inner.get(key)
    return None if raw is None else json.loads(raw)


def counted(metrics: ImmuneMetrics, name: str, **labels: str) -> float:
    """A sample of the worker's registry (0 when never incremented)."""
    return metrics.registry.get_sample_value(name, labels) or 0.0


def cache_events(metrics: ImmuneMetrics, event: str) -> float:
    return counted(metrics, "adis_immune_memory_cache_total", event=event)


async def test_a_miss_reads_supabase_then_hits_redis(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    metrics = ImmuneMetrics()
    store = MemoryStore(
        migrated_database, cache=cache_of(connection, redis_settings), metrics=metrics
    )
    unknown = await store.read(FINGERPRINT)
    assert (unknown.memory, unknown.source) == (None, "database")
    negative = await cached(connection, redis_settings)
    assert negative is not None
    assert (negative["format"], negative["version"], negative["found"]) == (CACHE_FORMAT, 0, False)
    assert (await store.read(FINGERPRINT)).source == "cache"  # the negative value is a hit
    learned = await learn(store, migrated_database, "web-1")
    first = await store.read(FINGERPRINT)
    assert (first.source, first.memory) == ("cache", learned.memory)  # refreshed on write
    assert counted(metrics, "adis_immune_memory_database_reads_total") == 1


async def test_values_expire_with_the_configured_ttl(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    store = MemoryStore(
        migrated_database,
        cache=cache_of(connection, redis_settings, ttl=0.3),
        metrics=ImmuneMetrics(),
    )
    await learn(store, migrated_database, "web-2")
    assert (await store.read(FINGERPRINT)).source == "cache"
    await asyncio.sleep(0.5)
    assert await cached(connection, redis_settings) is None
    assert (await store.read(FINGERPRINT)).source == "database"


async def test_explicit_invalidation_and_authoritative_updates(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    store = MemoryStore(
        migrated_database, cache=cache_of(connection, redis_settings), metrics=ImmuneMetrics()
    )
    await learn(store, migrated_database, "web-3")
    # A change made behind the store's back (no refresh) is invisible until invalidated:
    # the cache is a copy, never consulted to decide anything authoritative.
    async with migrated_database.transaction() as session:
        await session.execute(
            text(
                "UPDATE adis.immune_memory SET revision = revision + 1, "
                "metadata = jsonb_build_object('note', 'out of band')"
            )
        )
    assert (await store.read(FINGERPRINT)).memory.revision == 1  # type: ignore[union-attr]
    assert await store.invalidate(FINGERPRINT)
    fresh = await store.read(FINGERPRINT)
    assert (fresh.source, fresh.memory.revision) == ("database", 2)  # type: ignore[union-attr]
    # An authoritative update through the store refreshes Redis at once (revision 3).
    updated = await learn(store, migrated_database, "web-4")
    assert updated.memory.revision == 3
    held = await cached(connection, redis_settings)
    assert held is not None
    assert (held["version"], held.get("fence", False)) == (3, False)
    assert (await store.read(FINGERPRINT)).memory == updated.memory


async def test_a_redis_outage_falls_back_to_supabase_and_recovers(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    metrics = ImmuneMetrics()
    store = MemoryStore(
        migrated_database, cache=cache_of(connection, redis_settings), metrics=metrics
    )
    await learn(store, migrated_database, "web-5")
    connection.down = True
    during = await store.read(FINGERPRINT)
    assert during.source == "database"
    assert during.memory is not None
    assert during.memory.revision == 1
    assert counted(metrics, "adis_immune_memory_redis_fallbacks_total") == 1
    # Learning does not depend on Redis: it commits, and the refresh is queued.
    result = await learn(store, migrated_database, "web-6")
    assert result.memory.revision == 2
    assert cache_events(metrics, "fence_failed") == cache_events(metrics, "refresh_failed") == 1
    assert store.pending_refreshes == 1
    connection.down = False
    # The old cached revision (1) is still there: the queued refresh replaces it.
    assert (await cached(connection, redis_settings) or {})["version"] == 1
    assert await store.retry_refreshes() == 0
    assert (await cached(connection, redis_settings) or {})["version"] == 2
    after = await store.read(FINGERPRINT)
    assert (after.source, after.memory) == ("cache", result.memory)


class CountingConnection(SwitchableConnection):
    """The switchable connection, counting every command that reaches it."""

    def __init__(self, inner: Redis) -> None:
        super().__init__(inner)
        self.calls = 0

    def _check(self) -> None:
        self.calls += 1
        super()._check()


async def test_after_a_redis_failure_the_cache_is_bypassed_for_the_retry_interval(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    """ADIS-P45-004: a Redis that fails is not asked again for every lookup and write.

    A Redis that does not answer costs each call its timeouts (6.3 s per lookup with the
    defaults, measured). After one failure the store reads Supabase directly and skips
    the cache for ``retry_seconds``; writes queue their refresh without waiting.
    """
    now = [0.0]
    metrics = ImmuneMetrics()
    counting = CountingConnection(connection.inner)
    store = MemoryStore(
        migrated_database,
        cache=cache_of(counting, redis_settings),
        metrics=metrics,
        retry_seconds=5.0,
        clock=lambda: now[0],
    )
    await learn(store, migrated_database, "web-90")  # revision 1, cached
    counting.down = True
    calls = counting.calls
    first = await store.read(FINGERPRINT)
    assert (first.source, counting.calls) == ("database", calls + 1)  # one attempt
    for _ in range(5):
        read = await store.read(FINGERPRINT)
        assert read.memory is not None
        assert (read.source, read.memory.revision) == ("database", 1)
    assert counting.calls == calls + 1  # bypassed: Redis was not asked again
    assert cache_events(metrics, "bypassed") == 5
    assert counted(metrics, "adis_immune_memory_redis_fallbacks_total") == 6
    result = await learn(store, migrated_database, "web-91")  # revision 2
    assert (result.memory.revision, counting.calls) == (2, calls + 1)
    assert store.pending_refreshes == 1
    assert await store.retry_refreshes() == 1  # still within the interval: not tried
    assert counting.calls == calls + 1
    counting.down = False
    now[0] += 5.0  # the interval passed: Redis is tried again, and answers
    assert await store.retry_refreshes() == 0
    after = await store.read(FINGERPRINT)
    assert after.memory is not None
    assert (after.source, after.memory.revision) == ("cache", 2)


async def test_a_crash_between_commit_and_refresh_never_serves_the_old_revision(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    """Crash point H: the memory committed, the process died before refreshing Redis.

    The fence written before the commit outlives the process: the next lookup reads
    Supabase (the new revision) and fills the cache; the old revision is never served.
    """
    cache = cache_of(connection, redis_settings)
    await learn(
        MemoryStore(migrated_database, cache=cache, metrics=ImmuneMetrics()),
        migrated_database,
        "web-95",
    )
    assert (await cached(connection, redis_settings) or {})["version"] == 1

    class DiesAfterCommit(MemoryStore):
        async def _refresh(self, *args: Any, **kwargs: Any) -> None:  # noqa: ANN401
            raise SystemExit("the process died after the commit")

    with pytest.raises(SystemExit):
        await learn(
            DiesAfterCommit(migrated_database, cache=cache, metrics=ImmuneMetrics()),
            migrated_database,
            "web-96",
        )
    held = await cached(connection, redis_settings) or {}
    assert (held["version"], held.get("fence")) == (2, True)
    restarted = MemoryStore(migrated_database, cache=cache, metrics=ImmuneMetrics())
    first = await restarted.read(FINGERPRINT)
    second = await restarted.read(FINGERPRINT)
    assert first.memory is not None
    assert second.memory is not None
    assert (first.source, first.memory.revision) == ("database", 2)
    assert (second.source, second.memory.revision) == ("cache", 2)


@pytest.mark.parametrize(
    "corrupt",
    [
        b"not json at all",
        b'{"format": "something-else", "version": 1}',
        b'{"format": "adis.immune-memory.v1", "version": 1, "found": true}',
        b"[1, 2, 3]",
    ],
)
async def test_corrupt_values_are_discarded_and_supabase_is_read(
    migrated_database: Database,
    connection: SwitchableConnection,
    redis_settings: RedisSettings,
    corrupt: bytes,
) -> None:
    metrics = ImmuneMetrics()
    store = MemoryStore(
        migrated_database, cache=cache_of(connection, redis_settings), metrics=metrics
    )
    await learn(store, migrated_database, "web-7")
    key = ":".join((redis_settings.redis_key_prefix, CACHE_NAMESPACE, *cache_parts(FINGERPRINT)))
    await connection.inner.set(key, corrupt)
    read = await store.read(FINGERPRINT)
    assert read.source == "database"
    assert read.memory is not None
    assert read.memory.revision == 1
    assert cache_events(metrics, "corrupt") == 1
    held = await cached(connection, redis_settings)
    assert held is not None
    assert held["version"] == 1  # discarded, then refilled with the database's value


async def test_a_tampered_snapshot_is_corrupt(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    metrics = ImmuneMetrics()
    store = MemoryStore(
        migrated_database, cache=cache_of(connection, redis_settings), metrics=metrics
    )
    await learn(store, migrated_database, "web-8")
    held = await cached(connection, redis_settings)
    assert held is not None
    held["memory"]["best_action"] = "isolate"  # disagrees with the counts it travels with
    key = ":".join((redis_settings.redis_key_prefix, CACHE_NAMESPACE, *cache_parts(FINGERPRINT)))
    await connection.inner.set(key, json.dumps(held))
    read = await store.read(FINGERPRINT)
    assert read.source == "database"
    assert read.memory is not None
    assert read.memory.best_action is None
    assert cache_events(metrics, "corrupt") == 1


async def test_an_old_revision_cannot_overwrite_a_newer_one(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    cache = cache_of(connection, redis_settings)
    store = MemoryStore(migrated_database, cache=cache, metrics=ImmuneMetrics())
    first = await learn(store, migrated_database, "web-9")
    old: MemorySnapshot = first.memory  # a reader read revision 1 from Supabase ...
    second = await learn(store, migrated_database, "web-10")  # ... the learner commits 2
    assert await cache.put(FINGERPRINT, old) is False  # ... the reader's late fill is refused
    assert await cache.put(FINGERPRINT, None) is False  # so is a late "no memory"
    assert (await cached(connection, redis_settings) or {})["version"] == 2
    # A fence announces revision 3 before it commits: revision 2 can no longer be cached.
    await connection.inner.delete(
        ":".join((redis_settings.redis_key_prefix, CACHE_NAMESPACE, *cache_parts(FINGERPRINT)))
    )
    assert await cache.fence(FINGERPRINT, 3)
    assert await cache.put(FINGERPRINT, second.memory) is False
    assert (await cache.get(FINGERPRINT))[0] == "fenced"
    assert (await store.read(FINGERPRINT)).source == "database"  # a fence is a miss
    third = await learn(store, migrated_database, "web-11")
    assert third.memory.revision == 3
    assert (await cache.get(FINGERPRINT)) == ("hit", third.memory)  # the value replaces it


async def test_concurrent_misses_share_one_database_read(migrated_database: Database) -> None:
    metrics = ImmuneMetrics()
    store = MemoryStore(migrated_database, cache=None, metrics=metrics)
    await learn(store, migrated_database, "web-12")
    reads = await asyncio.gather(*(store.read(FINGERPRINT) for _ in range(20)))
    assert reads[0].memory is not None
    assert all(read.memory == reads[0].memory for read in reads)
    assert counted(metrics, "adis_immune_memory_database_reads_total") == 1


async def test_an_unreachable_database_fails_every_waiter_without_an_answer() -> None:
    settings = DatabaseSettings.model_validate(
        {
            "supabase_db_url": "postgresql://adis:unused@127.0.0.1:1/adis",
            "db_connect_timeout_seconds": 1.0,
        }
    )
    async with Database.from_settings(settings, application_name="memory-test") as unreachable:
        store = MemoryStore(unreachable, cache=None, metrics=ImmuneMetrics())
        broken = Fingerprint.of("behavior", 1, "0" * 64)
        results = await asyncio.gather(
            *(store.read(broken) for _ in range(5)), return_exceptions=True
        )
    # A lookup that cannot reach the authority fails: it never answers "no memory".
    assert all(isinstance(result, OSError | SQLAlchemyError) for result in results), results


async def test_losing_the_cache_loses_no_memory(
    migrated_database: Database, connection: SwitchableConnection, redis_settings: RedisSettings
) -> None:
    store = MemoryStore(
        migrated_database, cache=cache_of(connection, redis_settings), metrics=ImmuneMetrics()
    )
    learned = await learn(store, migrated_database, "web-13")
    keys = [key async for key in connection.inner.scan_iter(f"{redis_settings.redis_key_prefix}:*")]
    assert keys
    await connection.inner.delete(*keys)  # the whole cache is gone
    read = await store.read(FINGERPRINT)
    assert (read.source, read.memory) == ("database", learned.memory)
