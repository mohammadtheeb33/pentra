"""Entity scope: detection per internal address for sensors that see a whole network.

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.19. A NetFlow exporter or a capture sensor reports
every flow of a network under one ``host_id`` (the device that observed it). Keyed by that
host, one state aggregates the whole network: host-level rules (port scan, host sweep,
connection flood) fire on nearly every vector, and models learn a mix of every machine.
In a network whose ``scope_mode`` is ``entity``, detection is keyed by the *internal
address* of each flow instead:

* **Orientation.** A bidirectional record (live capture, IPFIX biflow) names its initiator
  as ``src``. A unidirectional record is either a request or a reply; :func:`orient` finds
  the service side (port below 1024 against one above; else the lower port; ICMP replies
  by type) and turns a reply into the initiator's view: endpoints swapped, its bytes
  counted as received. A reply is not a second connection: :func:`orient` reports it, and
  the feature generator leaves it out of the features (its request already counts).
* **Projection.** :func:`entities` names the internal endpoints of an oriented flow, the
  initiator first: an internal initiator and an internal responder both see the flow.
  "Internal" means inside the network's registered address ranges, not merely private.
  A flow with no internal endpoint concerns no entity.
* **Identity.** An entity's ``host_id`` is ``ip:<address>``; the event as an entity sees it
  is :func:`view` (only ``host_id`` changes after orientation). Stored events keep the
  exporter as their host, so provenance checks accept a vector of an entity whose address
  is the event's source or destination (:func:`same_source`).

Everything is pure and deterministic, so the live generator, the backfill and offline
evaluation agree.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from typing import Final, Self

from packages.events.canonical import CanonicalEvent, NetworkFlowEvent

ENTITY_PREFIX: Final = "ip:"
WELL_KNOWN_PORTS: Final = 1_024
ICMP_REPLY_TYPES: Final = frozenset({0, 14, 16, 18, 129})
"""ICMP echo, timestamp, information and address-mask replies; ICMPv6 echo reply (129)."""

type IpAddress = IPv4Address | IPv6Address
type Network = IPv4Network | IPv6Network


def entity_id(address: IpAddress) -> str:
    """The ``host_id`` of the entity at ``address``."""
    return f"{ENTITY_PREFIX}{address.compressed}"


def entity_address(host_id: str | None) -> IpAddress | None:
    """The address of an entity ``host_id``; ``None`` for any other host."""
    if host_id is None or not host_id.startswith(ENTITY_PREFIX):
        return None
    try:
        return ip_address(host_id.removeprefix(ENTITY_PREFIX))
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class EntityScope:
    """A network's registered address ranges: the inside of its entity scope."""

    networks: tuple[Network, ...]

    @classmethod
    def of(cls, cidrs: Sequence[str]) -> Self:
        """Ranges from CIDR strings (host bits allowed, as ``network_profiles.cidrs`` stores)."""
        return cls(tuple(ip_network(cidr, strict=False) for cidr in cidrs))

    def internal(self, address: IpAddress) -> bool:
        """Whether ``address`` lies inside one of the ranges."""
        return any(address.version == net.version and address in net for net in self.networks)


@dataclass(frozen=True, slots=True)
class Oriented:
    """A flow as its initiator sees it, and whether the record was a reply."""

    event: NetworkFlowEvent
    reply: bool


def _icmp_type(event: NetworkFlowEvent) -> int | None:
    value = (event.metadata or {}).get("icmp_type")
    return value if isinstance(value, int) else None


def is_reply(event: NetworkFlowEvent) -> bool:
    """Whether a unidirectional record goes from the service side back to its client."""
    if (event.metadata or {}).get("direction_model") != "unidirectional":
        return False
    if event.src_port is None or event.dst_port is None:
        icmp = _icmp_type(event)
        return icmp is not None and icmp in ICMP_REPLY_TYPES
    src, dst = event.src_port, event.dst_port
    if (src < WELL_KNOWN_PORTS) != (dst < WELL_KNOWN_PORTS):
        return src < WELL_KNOWN_PORTS
    return src < dst


def orient(event: NetworkFlowEvent) -> Oriented:
    """The flow from its initiator's side (see the module docstring)."""
    if not is_reply(event):
        return Oriented(event, reply=False)
    swapped = event.model_copy(
        update={
            "src_ip": event.dst_ip,
            "dst_ip": event.src_ip,
            "src_port": event.dst_port,
            "dst_port": event.src_port,
            "bytes_sent": 0,
            "bytes_received": event.bytes_sent,
        }
    )
    return Oriented(swapped, reply=True)


def entities(event: NetworkFlowEvent, scope: EntityScope) -> tuple[str, ...]:
    """The internal endpoints of an oriented flow, its initiator first (may be empty)."""
    found: list[str] = []
    for address in (event.src_ip, event.dst_ip):
        if scope.internal(address) and (name := entity_id(address)) not in found:
            found.append(name)
    return tuple(found)


def view[E: CanonicalEvent](event: E, entity: str) -> E:
    """``event`` as ``entity``'s own (its ``host_id`` replaced)."""
    return event.model_copy(update={"host_id": entity})


def same_source(
    vector_host: str,
    event_host: str | None,
    src_ip: IpAddress | str | None,
    dst_ip: IpAddress | str | None,
) -> bool:
    """Whether a vector of ``vector_host`` may come from an event with this provenance.

    The vector's host is the event's host, or an entity whose address is one of the
    event's endpoints (entity scope).
    """
    if vector_host == event_host:
        return True
    address = entity_address(vector_host)
    if address is None:
        return False
    for value in (src_ip, dst_ip):
        if value is None:
            continue
        try:
            if ip_address(str(value)) == address:
                return True
        except ValueError:
            continue
    return False
