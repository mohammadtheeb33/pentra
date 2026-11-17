"""Which network an agent's telemetry belongs to: the detection scope of its events.

The rule is the one trigger ``assign_event_network`` applies when an event is stored: the
network profile whose ``agent_id`` is the event's agent. The feature generator resolves
it from the agent rather than from the stored event row, because the normalizer publishes
an event before its transaction commits (the row may not be visible yet).

A binding never changes once set (trigger ``guard_network_agent``), so a resolved network
is remembered for the life of the process. An agent bound to no network is remembered
as unbound only briefly (``DETECTION_NETWORK_CACHE_SECONDS``): it may be bound later.
Events an agent sent before it was bound stay in the lab scope in the database; the
first events after binding open the network's own scope.
"""

import time
from collections.abc import Callable, Iterable, Mapping
from typing import Final, Protocol
from uuid import UUID

from sqlalchemy import select

from packages.database import Database
from packages.database.models import NetworkProfileRecord
from packages.features.entity import EntityScope

MAX_REMEMBERED: Final = 100_000
"""Agents remembered at most; beyond it the cache starts over (lookups are cheap)."""


class NetworkLookup(Protocol):
    """Resolves agents to their networks (``None``: bound to no network)."""

    async def networks(self, agent_ids: Iterable[UUID]) -> Mapping[UUID, UUID | None]:
        """The network of every given agent."""
        ...


class NetworkResolver:
    """:class:`NetworkLookup` over ``network_profiles``, one query per batch of unknowns.

    Args:
        database: The source of truth.
        unbound_seconds: How long an unbound agent stays remembered as unbound.
        clock: Monotonic seconds.
    """

    def __init__(
        self,
        database: Database,
        *,
        unbound_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._database = database
        self._unbound_seconds = unbound_seconds
        self._clock = clock
        self._bound: dict[UUID, UUID] = {}
        self._unbound: dict[UUID, float] = {}

    async def networks(self, agent_ids: Iterable[UUID]) -> Mapping[UUID, UUID | None]:
        """See :class:`NetworkLookup`."""
        now = self._clock()
        wanted = set(agent_ids)
        unknown = {
            agent
            for agent in wanted
            if agent not in self._bound
            and (agent not in self._unbound or now - self._unbound[agent] >= self._unbound_seconds)
        }
        if unknown:
            async with self._database.session() as session:
                rows = await session.execute(
                    select(NetworkProfileRecord.agent_id, NetworkProfileRecord.id).where(
                        NetworkProfileRecord.agent_id.in_(unknown)
                    )
                )
                found = {agent: network for agent, network in rows if agent is not None}
            if len(self._bound) + len(found) > MAX_REMEMBERED:
                self._bound.clear()
            if len(self._unbound) + len(unknown) > MAX_REMEMBERED:
                self._unbound.clear()
            self._bound.update(found)
            for agent in unknown - set(found):
                self._unbound[agent] = now
            for agent in found:
                self._unbound.pop(agent, None)
        return {agent: self._bound.get(agent) for agent in wanted}


class ScopeLookup(Protocol):
    """A network's detection scope: ``None`` per host, an :class:`EntityScope` per address."""

    async def scopes(self, network_ids: Iterable[UUID]) -> Mapping[UUID, EntityScope | None]:
        """The scope of every given network (unknown networks: per host)."""
        ...


class ScopeResolver:
    """:class:`ScopeLookup` over ``network_profiles`` (Step 2.19), re-read every ``ttl_seconds``.

    Unlike agent bindings, a network's address ranges may be edited, so a scope is
    remembered only for ``ttl_seconds`` (``DETECTION_NETWORK_CACHE_SECONDS``).
    """

    def __init__(
        self,
        database: Database,
        *,
        ttl_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._database = database
        self._ttl = ttl_seconds
        self._clock = clock
        self._known: dict[UUID, tuple[float, EntityScope | None]] = {}

    async def scopes(self, network_ids: Iterable[UUID]) -> Mapping[UUID, EntityScope | None]:
        """See :class:`ScopeLookup`."""
        now = self._clock()
        wanted = set(network_ids)
        stale = {
            network
            for network in wanted
            if network not in self._known or now - self._known[network][0] >= self._ttl
        }
        if stale:
            async with self._database.session() as session:
                rows = await session.execute(
                    select(
                        NetworkProfileRecord.id,
                        NetworkProfileRecord.scope_mode,
                        NetworkProfileRecord.cidrs,
                    ).where(NetworkProfileRecord.id.in_(stale))
                )
                found = {
                    network: EntityScope.of(cidrs) if mode == "entity" else None
                    for network, mode, cidrs in rows
                }
            if len(self._known) + len(stale) > MAX_REMEMBERED:
                self._known.clear()
            for network in stale:
                self._known[network] = (now, found.get(network))
        return {network: self._known[network][1] for network in wanted}
