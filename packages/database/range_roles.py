"""The ``set_range_roles`` control job: roles of a network's address ranges (Step 2.21-a).

Roles group a network's addresses into peers (servers, laboratory, staff, Wi-Fi,
infrastructure) for role models (packages/features/roles.py). The job replaces the
network's assignments in one transaction; the stored job (actor, reason, parameters and
this report) is its audit record. A role change does not retrain anything: the active
bundle's models were trained for the earlier grouping, which fusion detects by the scope
fingerprint (``SCOPE_DEFINITION_CHANGED``, never enforcing until trained again).
"""

import logging
from datetime import UTC, datetime
from typing import Any

from packages.control.contracts import RangeRolesParams
from packages.database.database import Database
from packages.database.models import NetworkProfileRecord
from packages.features.roles import RoleError, RoleMap, scope_fingerprint

logger = logging.getLogger(__name__)


class RangeRolesError(RuntimeError):
    """The request cannot apply to this network (unknown network, scope or ranges)."""


class RangeRolesStore:
    """Writes the role assignments of a network profile."""

    def __init__(self, database: Database) -> None:
        self._database = database

    async def apply(self, params: RangeRolesParams, *, actor: str) -> dict[str, Any]:
        """Replace the network's role assignments; returns the job's report.

        Raises:
            RangeRolesError: An unknown network, a network not in entity scope, or ranges
                inconsistent with the network's (:class:`RoleError`).
        """
        async with self._database.transaction() as session:
            profile = await session.get(
                NetworkProfileRecord, params.network_id, with_for_update=True
            )
            if profile is None:
                raise RangeRolesError("unknown network")
            if profile.scope_mode != "entity":
                raise RangeRolesError("roles group the addresses of an entity-scoped network")
            try:
                roles = RoleMap.of(profile.cidrs, [item.model_dump() for item in params.ranges])
            except RoleError as error:
                raise RangeRolesError(str(error)) from None
            previous = scope_fingerprint(profile.cidrs, profile.range_roles)
            profile.range_roles = roles.as_json()
            profile.updated_at = datetime.now(UTC)
        logger.info(
            "network range roles set",
            extra={
                "action": "range_roles_set",
                "network_id": str(params.network_id),
                "actor": actor,
                "roles": len(roles.assignments),
            },
        )
        return {
            "network_id": str(params.network_id),
            "range_roles": roles.as_json(),
            "roles": list(roles.roles),
            "scope_fingerprint": roles.fingerprint,
            "previous_scope_fingerprint": previous,
            "changed": previous != roles.fingerprint,
        }
