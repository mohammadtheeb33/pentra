"""Roles of a network's address ranges: peer groups for role models (Step 2.21-a).

docs/PHASE2_UNIVERSITY_PLAN.md 2.21-a. A server, a laboratory machine and a Wi-Fi laptop
behave differently, so one model of the whole network learns a mix of them. An
administrator assigns a **role** to address ranges of an entity-scoped network
(``network_profiles.range_roles``); the detectors of feature set 5.0 are trained per role,
and a role without enough data uses the network's models (the training report says so).

* Every assigned range lies inside one of the network's registered ranges; ranges may
  nest, and an address takes the role of the **most specific** range containing it.
  Unassigned addresses have no role (the network's models).
* :func:`scope_fingerprint` digests the ranges and their roles. A bundle records the
  fingerprint it was trained with; when the network's ranges or roles change, its models
  describe another peer grouping, and fusion keeps the network out of ``enforcing``
  (``SCOPE_DEFINITION_CHANGED``) until it is trained again.

Roles are suggested to the operator, never assigned silently (the suggestion is the
console's, Step 2.25).
"""

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Final, Literal, Self, get_args

from packages.features.entity import EntityScope, IpAddress, Network, entity_address

type RoleName = Literal["servers", "lab", "staff", "wifi", "infrastructure"]
"""Roles an address range may have (the pilot inventory, docs/UNIVERSITY_PILOT.md)."""
ROLES: Final[tuple[str, ...]] = get_args(RoleName.__value__)
MAX_ASSIGNMENTS: Final = 64


class RoleError(ValueError):
    """A role assignment is inconsistent with the network's ranges."""


def _inside(inner: Network, outer: Network) -> bool:
    if isinstance(inner, IPv4Network) and isinstance(outer, IPv4Network):
        return inner.subnet_of(outer)
    if isinstance(inner, IPv6Network) and isinstance(outer, IPv6Network):
        return inner.subnet_of(outer)
    return False


@dataclass(frozen=True, slots=True)
class RangeRole:
    """One assigned range and its role."""

    network: Network
    role: str

    def as_json(self) -> dict[str, str]:
        """The stored form (``network_profiles.range_roles`` items)."""
        return {"cidr": self.network.with_prefixlen, "role": self.role}


@dataclass(frozen=True, slots=True)
class RoleMap:
    """A network's ranges and the roles of its assigned ranges."""

    ranges: tuple[Network, ...]
    assignments: tuple[RangeRole, ...]

    @classmethod
    def of(cls, cidrs: Sequence[str], assignments: Sequence[Mapping[str, object]]) -> Self:
        """Validate stored assignments against the network's ranges.

        Raises:
            RoleError: An unknown role, a malformed or duplicate range, or a range outside
                the network's registered ranges.
        """
        scope = EntityScope.of(cidrs)
        if len(assignments) > MAX_ASSIGNMENTS:
            raise RoleError(f"at most {MAX_ASSIGNMENTS} ranges may have a role")
        parsed: list[RangeRole] = []
        for item in assignments:
            role, cidr = item.get("role"), item.get("cidr")
            if role not in ROLES:
                raise RoleError(f"the role must be one of {', '.join(ROLES)}")
            if not isinstance(cidr, str):
                raise RoleError("a range must be a CIDR string")
            try:
                network = ip_network(cidr, strict=True)
            except ValueError:
                raise RoleError("a range must be a CIDR without host bits") from None
            if not any(_inside(network, outer) for outer in scope.networks):
                raise RoleError("an assigned range must lie inside the network's ranges")
            parsed.append(RangeRole(network, str(role)))
        if len({entry.network for entry in parsed}) != len(parsed):
            raise RoleError("a range may have one role only")
        ordered = sorted(parsed, key=lambda entry: (entry.network.version, str(entry.network)))
        return cls(ranges=scope.networks, assignments=tuple(ordered))

    def role_of_address(self, address: IpAddress) -> str | None:
        """The role of the most specific assigned range containing ``address``."""
        best: RangeRole | None = None
        for entry in self.assignments:
            if (
                address.version == entry.network.version
                and address in entry.network
                and (best is None or entry.network.prefixlen > best.network.prefixlen)
            ):
                best = entry
        return None if best is None else best.role

    def role_of(self, host_id: str) -> str | None:
        """The role of an entity (``ip:<address>``); ``None`` for any other host."""
        address = entity_address(host_id)
        return None if address is None else self.role_of_address(address)

    @property
    def roles(self) -> tuple[str, ...]:
        """The roles in use, in :data:`ROLES` order."""
        used = {entry.role for entry in self.assignments}
        return tuple(role for role in ROLES if role in used)

    def as_json(self) -> list[dict[str, str]]:
        """The stored assignments, in canonical order."""
        return [entry.as_json() for entry in self.assignments]

    @property
    def fingerprint(self) -> str:
        """:func:`scope_fingerprint` of this map."""
        return scope_fingerprint(
            [network.with_prefixlen for network in self.ranges], self.as_json()
        )


def scope_fingerprint(cidrs: Sequence[str], assignments: Sequence[Mapping[str, object]]) -> str:
    """SHA-256 of the network's ranges and role assignments, independent of their order."""
    ranges = sorted({ip_network(cidr, strict=False).with_prefixlen for cidr in cidrs})
    roles = sorted(
        (ip_network(str(item["cidr"]), strict=False).with_prefixlen, str(item["role"]))
        for item in assignments
    )
    content = json.dumps({"ranges": ranges, "roles": roles}, separators=(",", ":"))
    return hashlib.sha256(content.encode()).hexdigest()
