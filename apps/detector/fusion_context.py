"""Context entries for fusion: each network's entries, re-read at most every refresh interval.

A revoked or new entry takes effect within ``refresh_seconds`` (30 by default). Decisions
use the entries by event time (packages/fusion/context.py), so a result decided under a
cached list is the one a replay of the same window gives once the list is current.
"""

import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from typing import Protocol
from uuid import UUID

from packages.fusion.context import ContextEntry


class ContextReader(Protocol):
    """Where a network's entries come from (``packages.database.detection_context``)."""

    async def entries(self, network_id: UUID) -> Sequence[ContextEntry]:
        """The network's active or recently expired entries."""
        ...


class CachedContextSource:
    """A bounded per-network cache of a :class:`ContextReader`."""

    def __init__(
        self,
        reader: ContextReader,
        *,
        refresh_seconds: float,
        cache_size: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if refresh_seconds <= 0 or cache_size < 1:
            raise ValueError("refresh_seconds and cache_size must be positive")
        self._reader = reader
        self._refresh = refresh_seconds
        self._size = cache_size
        self._clock = clock
        self._cache: OrderedDict[UUID, tuple[float, tuple[ContextEntry, ...]]] = OrderedDict()

    async def entries(self, network_id: UUID) -> tuple[ContextEntry, ...]:
        """The network's entries, read again once the cached list is older than the refresh."""
        now = self._clock()
        cached = self._cache.get(network_id)
        if cached is not None and now - cached[0] < self._refresh:
            self._cache.move_to_end(network_id)
            return cached[1]
        entries = tuple(await self._reader.entries(network_id))
        self._cache[network_id] = (now, entries)
        self._cache.move_to_end(network_id)
        while len(self._cache) > self._size:
            self._cache.popitem(last=False)
        return entries
