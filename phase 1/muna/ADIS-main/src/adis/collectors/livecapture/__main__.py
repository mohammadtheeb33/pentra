"""Live capture of packet headers on one explicitly chosen interface, sent as flow events.

    python -m adis.collectors.livecapture --list-interfaces
    python -m adis.collectors.livecapture --interface "Wi-Fi 3" --duration 60 \
        --gateway-url http://127.0.0.1:8010/api/security-event

Only capture on your own computer or on lab networks you are authorized to monitor. Needs
Npcap (installed by you); this program never installs drivers or asks for elevation.
"""

import argparse
import logging
import socket
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from urllib.parse import urlsplit

from adis.collectors.cli import (
    CONFIG_ERRORS,
    build_sender,
    config_path,
    gateway_url_override,
)
from adis.collectors.livecapture.collector import LiveFlowCollector
from adis.collectors.livecapture.config import LiveCaptureConfig, load_live_config
from adis.collectors.livecapture.interfaces import (
    InterfaceInfo,
    InterfaceSelectionError,
    capture_available,
    list_interfaces,
    resolve_interface,
)
from adis.collectors.livecapture.source import (
    CaptureUnavailable,
    ScapyLiveSource,
    build_capture_filter,
    local_address_set,
)
from adis.common.log import configure_logging

logger = logging.getLogger("adis.collectors.livecapture")

DEFAULT_CONFIG = Path("config/live_capture.toml")
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_NO_CAPTURE = 3
EXIT_NOT_DELIVERED = 4
EXIT_CAPTURE_ERROR = 5


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-live-capture",
        description=(
            "Capture packet headers on one explicitly chosen interface, aggregate them into "
            "flows and send them to the ADIS gateway (Kafka topic network_flows). Payloads are "
            "never parsed or stored. Requires Npcap."
        ),
    )
    parser.add_argument("--list-interfaces", action="store_true", help="Show interfaces and exit.")
    parser.add_argument(
        "--all", action="store_true", help="With --list-interfaces: include interfaces without IPs."
    )
    parser.add_argument(
        "--interface", help="Interface to capture on: name, #index or description (required)."
    )
    parser.add_argument("--duration", type=float, help="Seconds to capture (bounded by config).")
    parser.add_argument("--max-packets", type=int, help="Stop after this many IP packets.")
    parser.add_argument("--filter", dest="capture_filter", help="Extra BPF capture filter.")
    parser.add_argument(
        "--promiscuous",
        action="store_true",
        help="Also see other devices' traffic on the segment. Only on lab networks you are "
        "authorized to monitor; requires --allow-network (or allowed_networks).",
    )
    parser.add_argument(
        "--allow-network",
        action="append",
        metavar="CIDR",
        help="Only capture traffic of this network; repeatable (overrides the config file).",
    )
    parser.add_argument("--yes", action="store_true", help="Confirm without the prompt.")
    parser.add_argument(
        "--config",
        type=Path,
        help=f"TOML configuration file (default: {DEFAULT_CONFIG} if it exists).",
    )
    parser.add_argument("--gateway-url", help="Override gateway_url.")
    parser.add_argument("--sensor", help="Capture point name sent as hostname (default: this PC).")
    parser.add_argument("--status-file", type=Path, help="Override status_file.")
    parser.add_argument(
        "--dry-run", action="store_true", help="Print the flow events instead of sending them."
    )
    parser.add_argument(
        "--allow-validated-only",
        action="store_true",
        help="Count 'validated_only' gateway answers as delivered (testing without Kafka).",
    )
    parser.add_argument(
        "--log-level", default="info", choices=["debug", "info", "warning", "error"]
    )
    return parser


def print_interfaces(interfaces: Sequence[InterfaceInfo], *, show_all: bool) -> None:
    shown = [i for i in interfaces if show_all or i.addresses]
    print(f"{'#':>4}  {'Name':<32} {'Description':<44} Addresses")
    for info in shown:
        addresses = ", ".join(info.addresses) or "-"
        print(f"{info.index:>4}  {info.name[:32]:<32} {info.description[:44]:<44} {addresses}")
    hidden = len(interfaces) - len(shown)
    if hidden:
        print(f"({hidden} interfaces without IP addresses hidden; add --all to show them)")


def _gateway_endpoints(url: str) -> set[tuple[str, int]]:
    """IP addresses and port of the gateway, so its own traffic is never captured."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parts.hostname or "", port, proto=socket.IPPROTO_TCP)
    except OSError:
        return set()
    return {(str(info[4][0]).split("%", 1)[0], port) for info in infos}


def capture_plan(
    config: LiveCaptureConfig, interface: InterfaceInfo, duration: float, bpf: str, dry_run: bool
) -> str:
    if config.promiscuous:
        mode = (
            "promiscuous ON: other devices' traffic on this segment is captured, limited to "
            + ", ".join(str(n) for n in config.allowed_networks)
        )
    else:
        mode = "promiscuous OFF: only traffic to or from this computer"
    destination = "the console (dry run)" if dry_run else config.gateway_url
    return "\n".join(
        [
            "About to capture network packet HEADERS:",
            f"  interface : #{interface.index} {interface.name} ({interface.description})",
            f"  addresses : {', '.join(interface.addresses) or '-'}",
            f"  mode      : {mode}",
            f"  duration  : {duration:g} s (Ctrl+C stops earlier)",
            f"  per packet: first {config.snaplen} bytes; payloads are never parsed or stored",
            f"  filter    : {bpf}",
            f"  sending to: {destination}",
            "Only capture on your own computer or lab networks you are authorized to monitor.",
        ]
    )


def confirm(
    plan: str,
    assume_yes: bool,
    *,
    ask: Callable[[str], str] = input,
    interactive: Callable[[], bool] = lambda: sys.stdin.isatty(),
) -> bool:
    print(plan, flush=True)
    if assume_yes:
        logger.info("Confirmed with --yes.")
        return True
    if not interactive():
        logger.error(
            "Confirmation needed: run in an interactive window and type YES, or pass --yes."
        )
        return False
    return ask("Type YES to start capturing: ").strip() == "YES"


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    try:
        config = load_live_config(config_path(args.config, DEFAULT_CONFIG))
        overrides = {
            "gateway_url": gateway_url_override(args.gateway_url),
            "sensor_name": args.sensor,
            "capture_filter": args.capture_filter,
            "promiscuous": True if args.promiscuous else None,
            "allowed_networks": args.allow_network,
            "status_file": args.status_file,
            "require_published": False if args.allow_validated_only else None,
        }
        updates = {key: value for key, value in overrides.items() if value is not None}
        config = LiveCaptureConfig.model_validate({**config.model_dump(), **updates})
    except CONFIG_ERRORS as exc:
        logger.error("Invalid configuration: %s", exc)
        return EXIT_USAGE

    interfaces = list_interfaces()
    available, availability = capture_available()
    if args.list_interfaces:
        print_interfaces(interfaces, show_all=args.all)
        print(f"Live capture available: {'yes' if available else 'no'}. {availability}")
        return EXIT_OK

    if not args.interface:
        logger.error("Choose the interface explicitly with --interface (see --list-interfaces).")
        return EXIT_USAGE
    try:
        interface = resolve_interface(args.interface, interfaces)
    except InterfaceSelectionError as exc:
        logger.error("%s", exc)
        return EXIT_USAGE
    if config.allowed_interfaces and interface.name not in config.allowed_interfaces:
        logger.error(
            "Interface '%s' is not in allowed_interfaces (%s).",
            interface.name,
            ", ".join(config.allowed_interfaces),
        )
        return EXIT_USAGE
    if config.promiscuous and not config.allowed_networks:
        logger.error(
            "Promiscuous mode captures other devices' traffic: name the authorized lab "
            "networks with --allow-network CIDR (or allowed_networks)."
        )
        return EXIT_USAGE
    local_only = config.local_traffic_only and not config.promiscuous
    if local_only and not interface.addresses and not interface.is_loopback:
        logger.error(
            "Interface '%s' has no IP address, so capture cannot be limited to this "
            "computer's traffic.",
            interface.name,
        )
        return EXIT_USAGE
    duration = args.duration if args.duration is not None else config.default_duration_seconds
    if not 0 < duration <= config.max_duration_seconds:
        logger.error(
            "--duration must be between 0 and %g seconds (max_duration_seconds).",
            config.max_duration_seconds,
        )
        return EXIT_USAGE
    if not available:
        logger.error("%s", availability)
        return EXIT_NO_CAPTURE

    local_addresses = local_address_set(interface) if local_only else None
    bpf = build_capture_filter(
        local_addresses=local_addresses or (),
        networks=config.allowed_networks,
        exclude_endpoints=_gateway_endpoints(config.gateway_url),
        exclude_tcp_ports=config.exclude_tcp_ports,
        extra=config.capture_filter,
    )
    if not confirm(capture_plan(config, interface, duration, bpf, args.dry_run), args.yes):
        logger.info("Capture not started.")
        return EXIT_USAGE

    sensor = config.sensor_name or socket.gethostname()
    send, _ = build_sender(config, dry_run=args.dry_run, keep_checkpoints=False)
    source = ScapyLiveSource(
        interface,
        promiscuous=config.promiscuous,
        snaplen=config.snaplen,
        capture_filter=bpf,
        local_addresses=local_addresses,
        queue_size=config.queue_size,
    )
    collector = LiveFlowCollector(
        config,
        source,
        send,
        sensor=sensor,
        interface_name=interface.name,
        snaplen_applied=lambda: source.snaplen_applied,
        status_file=config.status_file,
    )
    try:
        summary = collector.run(duration=duration, max_packets=args.max_packets)
    except CaptureUnavailable as exc:
        logger.error("%s", exc)
        return EXIT_NO_CAPTURE

    logger.info("Stopped (%s).", summary.stop_reason)
    if summary.topics:
        logger.info("Kafka topics: %s.", dict(summary.topics))
    if summary.first_delivery:
        logger.info("First flow in Kafka: %s.", summary.first_delivery)
    if summary.stop_reason == "capture_error":
        logger.error("Capture failed: %s", summary.last_error)
        return EXIT_CAPTURE_ERROR
    if summary.undelivered or summary.stop_reason == "gateway_unavailable":
        logger.error(
            "%d finished flows could not be delivered (%s).",
            summary.undelivered,
            summary.last_error,
        )
        return EXIT_NOT_DELIVERED
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
