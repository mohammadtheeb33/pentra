"""Immune memory in Redis: a bounded, revisioned copy of aggregates (never the truth).

Keys are ``<REDIS_KEY_PREFIX>:immune-memory:<type>:v<version>:<fingerprint>`` through the
shared :class:`~packages.redis.RedisClient`. A value is a :class:`CachedMemory`: the
memory's snapshot (counts, best action, seen interval, revision; never its encounters)
with ``version`` = its revision, or a *negative* value (``found`` false, version 0) for a
fingerprint without memory, or a *fence* (``fence`` true, version = a revision about to
be committed).

Every write goes through :meth:`RedisClient.set_json_versioned`, which refuses to replace
a value of an equal or newer version, and a value of a fence newer than itself. So a
reader that read an old revision can never put it back after a newer one was committed
and written, or fenced (docs/IMMUNE_MEMORY.md §5). Anything that does not decode to this
exact format (garbage, another format, an inconsistent snapshot, another fingerprint) is
*corrupt*: callers discard it and read Supabase. Redis failures raise
:class:`~packages.redis.RedisUnavailableError` so callers can fall back.
"""

import json
from typing import Annotated, Final, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    ValidationError,
    model_validator,
)

from packages.immune_memory.fingerprint import Fingerprint
from packages.immune_memory.memory import MemorySnapshot
from packages.redis import RedisClient

CACHE_NAMESPACE: Final = "immune-memory"
CACHE_FORMAT: Final = "adis.immune-memory.v1"

CacheRead = Literal["hit", "miss", "fenced", "corrupt"]
"""What a cache read found: a usable value (``hit``, possibly negative), nothing, a fence
(a newer revision is being committed), or something that is not a valid value."""


class CachedMemory(BaseModel):
    """The cached document; strict, so anything else is corrupt."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    format: Literal["adis.immune-memory.v1"]
    version: Annotated[StrictInt, Field(ge=0)]
    fence: StrictBool = False
    found: StrictBool = False
    memory: MemorySnapshot | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.fence:
            if self.found or self.memory is not None or self.version < 1:
                raise ValueError("a fence holds no memory")
        elif self.found != (self.memory is not None):
            raise ValueError("found must match the presence of a memory")
        elif self.memory is not None and self.memory.revision != self.version:
            raise ValueError("the version must be the memory's revision")
        elif self.memory is None and self.version != 0:
            raise ValueError("a negative value has version 0")
        return self


def cache_parts(fingerprint: Fingerprint) -> tuple[str, str, str]:
    """The key parts of a fingerprint: type, ``v<version>`` and digest."""
    return (
        fingerprint.fingerprint_type,
        f"v{fingerprint.fingerprint_version}",
        fingerprint.value,
    )


class MemoryCache:
    """Reads and revision-guarded writes of cached memory for one Redis namespace."""

    def __init__(self, client: RedisClient, *, ttl_seconds: float) -> None:
        if ttl_seconds <= 0:
            raise ValueError("the cache TTL must be positive")
        self._client = client
        self._ttl = ttl_seconds

    @property
    def client(self) -> RedisClient:
        """The shared Redis client."""
        return self._client

    @property
    def ttl_seconds(self) -> float:
        """Lifetime of every value written."""
        return self._ttl

    async def get(self, fingerprint: Fingerprint) -> tuple[CacheRead, MemorySnapshot | None]:
        """What the cache holds for ``fingerprint``; a ``hit`` may carry ``None`` (negative).

        Raises:
            packages.redis.RedisUnavailableError: Redis did not answer.
        """
        try:
            raw = await self._client.get_json(*cache_parts(fingerprint))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return "corrupt", None
        if raw is None:
            return "miss", None
        try:
            document = CachedMemory.model_validate(raw)
        except ValidationError:
            return "corrupt", None
        if document.fence:
            return "fenced", None
        if document.memory is not None and document.memory.fingerprint != fingerprint:
            return "corrupt", None
        return "hit", document.memory

    async def put(self, fingerprint: Fingerprint, memory: MemorySnapshot | None) -> bool:
        """Cache ``memory`` (``None``: no memory) unless an equal or newer version is held.

        Returns whether it was stored. Raises:
            packages.redis.RedisUnavailableError: Redis did not answer.
        """
        if memory is not None and memory.fingerprint != fingerprint:
            raise ValueError("the memory belongs to another fingerprint")
        document = CachedMemory(
            format=CACHE_FORMAT,
            version=0 if memory is None else memory.revision,
            found=memory is not None,
            memory=memory,
        )
        return await self._client.set_json_versioned(
            *cache_parts(fingerprint),
            value=document.model_dump(mode="json"),
            version=document.version,
            ttl_seconds=self._ttl,
        )

    async def fence(self, fingerprint: Fingerprint, revision: int) -> bool:
        """Announce ``revision``: older values can no longer be cached for this fingerprint.

        Raises:
            packages.redis.RedisUnavailableError: Redis did not answer.
        """
        document = CachedMemory(format=CACHE_FORMAT, version=revision, fence=True)
        return await self._client.set_json_versioned(
            *cache_parts(fingerprint),
            value=document.model_dump(mode="json"),
            version=revision,
            ttl_seconds=self._ttl,
            fence=True,
        )

    async def discard(self, fingerprint: Fingerprint) -> bool:
        """Delete the cached value (corrupt entries); whether one existed.

        Raises:
            packages.redis.RedisUnavailableError: Redis did not answer.
        """
        return await self._client.delete(*cache_parts(fingerprint))
