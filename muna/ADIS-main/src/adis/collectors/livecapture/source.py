"""Live packet source: Npcap through Scapy, headers only, bounded queue.

Safeguards applied while capturing:
* promiscuous mode is off unless explicitly enabled;
* a capture filter restricts packets to this computer's addresses (or to allowed networks in
  promiscuous mode) inside the driver, and leaves out ADIS's own gateway and Kafka traffic;
* only the first ``snaplen`` bytes of each packet are captured, and Scapy decodes only link,
  IP and TCP/UDP headers, so payloads are never parsed; each packet is dropped as soon as its
  metadata is taken;
* the same address check is repeated in Python, as a second line of defence.
"""

import ipaddress
import logging
import queue
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from adis.collectors.livecapture.interfaces import (
    LOOPBACK_ADDRESSES,
    InterfaceInfo,
    capture_available,
    scapy_interface,
)
from adis.collectors.pcap.packets import (
    MALFORMED,
    NON_IP,
    PacketMeta,
    header_only_dissection,
    packet_metadata,
)

logger = logging.getLogger(__name__)

ETH_P_ALL = 0x0003


class CaptureUnavailable(Exception):
    """Capture cannot start: no Npcap, no permission, bad filter, or adapter error."""


@dataclass
class CaptureStats:
    captured: int = 0  # frames handed over by the driver
    ip_packets: int = 0  # accepted for flow aggregation
    non_ip: int = 0
    malformed: int = 0
    not_local: int = 0  # neither address belongs to this computer (second-line check)
    queue_drops: int = 0  # aggregation could not keep up; counted, never silent


def build_capture_filter(
    *,
    local_addresses: Iterable[str] = (),
    networks: Sequence[Any] = (),
    exclude_endpoints: Iterable[tuple[str, int]] = (),
    exclude_tcp_ports: Iterable[int] = (),
    extra: str = "",
) -> str:
    """Compose the BPF capture filter applied inside the driver."""
    parts = ["(ip or ip6)"]
    hosts = sorted(set(local_addresses))
    if hosts:
        parts.append("(" + " or ".join(f"host {address}" for address in hosts) + ")")
    if networks:
        parts.append("(" + " or ".join(f"net {network}" for network in networks) + ")")
    for host, port in sorted(set(exclude_endpoints)):
        parts.append(f"not (tcp port {port} and host {host})")
    for port in sorted(set(exclude_tcp_ports)):
        parts.append(f"not tcp port {port}")
    if extra.strip():
        parts.append(f"({extra.strip()})")
    return " and ".join(parts)


def local_address_set(interface: InterfaceInfo) -> frozenset[str]:
    return frozenset(interface.addresses) | LOOPBACK_ADDRESSES


class ScapyLiveSource:
    """Captures on one interface in a background thread and queues packet metadata."""

    def __init__(
        self,
        interface: InterfaceInfo,
        *,
        promiscuous: bool,
        snaplen: int,
        capture_filter: str,
        local_addresses: frozenset[str] | None,
        queue_size: int,
    ) -> None:
        self.interface = interface
        self.promiscuous = promiscuous
        self.snaplen = snaplen
        self.capture_filter = capture_filter
        self.stats = CaptureStats()
        self.snaplen_applied = False
        self._local = (
            frozenset(_normalize(a) for a in local_addresses) if local_addresses else None
        )
        self._queue: queue.Queue[PacketMeta] = queue.Queue(maxsize=queue_size)
        self._sniffer: Any = None
        self._socket: Any = None
        self._dissection: Any = None

    @property
    def error(self) -> str | None:
        exception = getattr(self._sniffer, "exception", None)
        return f"{type(exception).__name__}: {exception}" if exception else None

    def start(self) -> None:
        available, reason = capture_available()
        if not available:
            raise CaptureUnavailable(reason)
        from scapy.sendrecv import AsyncSniffer

        self._dissection = header_only_dissection()
        self._dissection.__enter__()
        try:
            self._socket, self.snaplen_applied = _open_socket(
                scapy_interface(self.interface), self.promiscuous, self.snaplen, self.capture_filter
            )
        except Exception as exc:
            self._dissection.__exit__(None, None, None)
            raise CaptureUnavailable(_open_error(self.interface, exc)) from exc
        self._sniffer = AsyncSniffer(
            opened_socket=self._socket, prn=self.handle_packet, store=False
        )
        self._sniffer.start()

    def handle_packet(self, packet: Any) -> None:
        """Called by the capture thread for every frame: keep header metadata only."""
        self.stats.captured += 1
        meta = packet_metadata(packet)
        if meta == NON_IP:
            self.stats.non_ip += 1
            return
        if meta == MALFORMED:
            self.stats.malformed += 1
            return
        assert isinstance(meta, PacketMeta)
        if self._local is not None and not (
            _normalize(meta.src_ip) in self._local or _normalize(meta.dst_ip) in self._local
        ):
            self.stats.not_local += 1
            return
        try:
            self._queue.put_nowait(meta)
        except queue.Full:
            self.stats.queue_drops += 1
            return
        self.stats.ip_packets += 1

    def get(self, timeout: float) -> PacketMeta | None:
        try:
            if timeout <= 0:
                return self._queue.get_nowait()
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def stop(self) -> None:
        if self._sniffer is not None and self._sniffer.running:
            try:
                self._sniffer.stop()
            except Exception:
                logger.debug("Ignoring an error while stopping the sniffer.", exc_info=True)
        if self._socket is not None:
            try:
                self._socket.close()
            except Exception:
                logger.debug("Ignoring an error while closing the capture socket.", exc_info=True)
        if self._dissection is not None:
            self._dissection.__exit__(None, None, None)
            self._dissection = None


def _normalize(address: str) -> str:
    try:
        return str(ipaddress.ip_address(address.split("%", 1)[0]))
    except ValueError:
        return address


def _open_error(interface: InterfaceInfo, exc: Exception) -> str:
    text = str(exc)
    if "denied" in text.lower() or "permission" in text.lower():
        return (
            f"Npcap refused access to '{interface.name}' ({text}). Npcap was probably installed "
            "with 'Restrict Npcap driver's access to Administrators only': run from an elevated "
            "PowerShell or reinstall Npcap without that option. ADIS does not change it."
        )
    if "syntax" in text.lower() or "filter" in text.lower():
        return f"The capture filter was rejected by Npcap: {text}"
    return f"Could not open '{interface.name}' for capture: {text}"


def _open_socket(iface: Any, promiscuous: bool, snaplen: int, bpf: str) -> tuple[Any, bool]:
    """A capture socket with the given snaplen; falls back to Scapy's own socket if needed."""
    from scapy.arch.libpcap import L2pcapListenSocket

    try:
        socket_class = _header_only_socket_class()
        return socket_class(iface, promiscuous, bpf, snaplen), True
    except (TypeError, AttributeError, ImportError) as exc:
        logger.warning(
            "Could not limit the capture size (%s); whole packets are captured, but payloads "
            "are still never parsed or stored.",
            exc,
        )
        return L2pcapListenSocket(iface=iface, promisc=promiscuous, filter=bpf), False


_SOCKET_CLASS: Any = None


def _header_only_socket_class() -> Any:
    """Scapy's libpcap listen socket with a custom snaplen and the wire length kept.

    Scapy's own socket always captures 65535 bytes and drops the original packet length;
    this subclass opens the adapter with ``snaplen`` and records the length from the pcap
    header, so flow byte counts stay correct.
    """
    global _SOCKET_CLASS
    if _SOCKET_CLASS is not None:
        return _SOCKET_CLASS
    from scapy.arch.libpcap import L2pcapListenSocket, _L2libpcapSocket, open_pcap
    from scapy.data import MTU

    class HeaderOnlyListenSocket(L2pcapListenSocket):
        def __init__(self, iface: Any, promisc: bool, bpf: str, snaplen: int) -> None:
            self.type = ETH_P_ALL
            self.outs = None
            self.iface = iface
            self.promisc = promisc
            self.monitor = None
            self.last_wire_length: int | None = None
            fd = open_pcap(device=iface, snaplen=snaplen, promisc=promisc, to_ms=100, monitor=None)
            _L2libpcapSocket.__init__(self, fd)
            if bpf:
                self.pcap_fd.setfilter(bpf)

        def recv_raw(self, x: int = MTU) -> Any:
            cls, data, ts = super().recv_raw(x)
            self.last_wire_length = int(self.pcap_fd.header.contents.len) if data else None
            return cls, data, ts

        def recv(self, x: int = MTU, **kwargs: Any) -> Any:
            packet = super().recv(x, **kwargs)
            if packet is not None and self.last_wire_length:
                packet.wirelen = self.last_wire_length
            return packet

    _SOCKET_CLASS = HeaderOnlyListenSocket
    return _SOCKET_CLASS
