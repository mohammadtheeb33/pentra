"""The network a detection query is confined to (docs/PHASE2_DEVELOPMENT_PLAN.md 2.9).

Detection state is keyed by ``(network_id, host_id)``: two networks may report the same
host name, and neither may see the other's history. ``network_id`` NULL is the lab, so a
scope is an explicit value object: "the lab" (``IS NULL``) is never confused with "no
filter", which callers express by passing no scope at all.
"""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import ColumnElement, SQLColumnExpression, select
from sqlalchemy.orm import aliased

from packages.database.models import FeatureVectorRecord


@dataclass(frozen=True, slots=True)
class NetworkScope:
    """One network, or the lab when ``network_id`` is None."""

    network_id: UUID | None

    def condition(self, column: SQLColumnExpression[UUID | None]) -> ColumnElement[bool]:
        """``column`` belongs to this scope."""
        if self.network_id is None:
            return column.is_(None)
        return column == self.network_id


LAB_SCOPE = NetworkScope(None)
"""Events, vectors and results no registered network claims."""


def same_network_as_vector(
    vector_id: UUID, column: SQLColumnExpression[UUID | None]
) -> ColumnElement[bool]:
    """``column`` is the network the stored vector ``vector_id`` belongs to (or both the lab).

    The scope is read from the database in the same statement, so history queries need no
    extra round trip and no caller can pass a network that disagrees with the vector. The
    vector must be committed (fusion and the statistical worker wait for that); otherwise
    the subquery is NULL and the query reads the lab.
    """
    current = aliased(FeatureVectorRecord, name="scope_vector")
    network = select(current.network_id).where(current.id == vector_id).scalar_subquery()
    return column.is_not_distinct_from(network)
