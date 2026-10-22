"""Network interfaces of this computer, and whether live capture is possible at all.

Interfaces are listed through Scapy (Windows API); capturing needs a libpcap provider, which on
Windows is Npcap. ADIS never installs Npcap or changes its settings.
"""

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from adis.collectors.pcap.packets import scapy_namespace

LOOPBACK_ADDRESSES = frozenset({"127.0.0.1", "::1"})

NPCAP_MISSING = (
    "Live capture needs Npcap, which is not installed on this computer. Install it yourself "
    "from https://npcap.com (administrator rights needed) and run this again. ADIS does not "
    "install capture drivers. Offline processing of PCAP files keeps working without it: "
    "python -m adis.collectors.pcap <file>."
)


class InterfaceSelectionError(Exception):
    """The --interface value matches no interface, or several."""


@dataclass(frozen=True)
class InterfaceInfo:
    index: int
    name: str
    description: str
    addresses: tuple[str, ...]  # IPv4 first, then IPv6, without zone suffixes

    @property
    def is_loopback(self) -> bool:
        return "loopback" in f"{self.name} {self.description}".lower() or (
            bool(self.addresses) and set(self.addresses) <= LOOPBACK_ADDRESSES
        )


def _plain_address(address: str) -> str | None:
    try:
        return str(ipaddress.ip_address(address.split("%", 1)[0]))
    except ValueError:
        return None


def _scapy_interfaces() -> list[Any]:
    scapy_namespace()  # quiet Scapy's start-up warnings first
    import scapy.arch  # noqa: F401  (loads the platform's interface provider)
    from scapy.config import conf

    return list(conf.ifaces.values())


def list_interfaces() -> list[InterfaceInfo]:
    interfaces = []
    for iface in _scapy_interfaces():
        ips = getattr(iface, "ips", {}) or {}
        addresses = [_plain_address(a) for a in [*ips.get(4, []), *ips.get(6, [])]]
        interfaces.append(
            InterfaceInfo(
                index=int(iface.index),
                name=str(iface.name),
                description=str(iface.description),
                addresses=tuple(dict.fromkeys(a for a in addresses if a)),
            )
        )
    return sorted(interfaces, key=lambda info: info.index)


def scapy_interface(info: InterfaceInfo) -> Any:
    """The Scapy interface object for ``info`` (what the capture socket needs)."""
    from scapy.config import conf

    return conf.ifaces.dev_from_index(info.index)


def resolve_interface(selector: str, interfaces: Sequence[InterfaceInfo]) -> InterfaceInfo:
    """Find the interface the user named: its name, its index, or its description.

    Matching is exact (case-insensitive) so that capture never starts on a guessed interface.
    """
    wanted = selector.strip().lstrip("#").lower()
    for attribute in ("name", "index", "description"):
        matches = [i for i in interfaces if str(getattr(i, attribute)).lower() == wanted]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            names = ", ".join(f"#{m.index} {m.name}" for m in matches)
            raise InterfaceSelectionError(f"'{selector}' matches several interfaces ({names}).")
    raise InterfaceSelectionError(
        f"No interface is called '{selector}'. Run with --list-interfaces to see the names."
    )


def capture_available() -> tuple[bool, str]:
    """Whether a libpcap provider (Npcap on Windows) is usable, and why not if it isn't."""
    scapy_namespace()
    import scapy.arch  # noqa: F401
    from scapy.config import conf

    if not conf.use_pcap:
        return False, NPCAP_MISSING
    try:
        from scapy.arch.libpcap import L2pcapListenSocket  # noqa: F401
    except ImportError:
        return False, NPCAP_MISSING
    return True, "Npcap (libpcap provider) is available."
