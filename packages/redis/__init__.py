"""Redis access for caching, fast immune memory lookup, transient state and rate counters.

Redis is never a source of truth; Supabase PostgreSQL is. Every value expires, and
callers must keep working (degraded) when Redis is unavailable.
"""

from packages.redis.client import (
    RedisClient,
    RedisConnection,
    RedisHealth,
    RedisUnavailableError,
    WindowUsage,
)

__all__ = [
    "RedisClient",
    "RedisConnection",
    "RedisHealth",
    "RedisUnavailableError",
    "WindowUsage",
]
