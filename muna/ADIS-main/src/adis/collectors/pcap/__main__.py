"""Process PCAP/PCAPNG files offline and send their flows to the ADIS ingestion gateway.

    python -m adis.collectors.pcap capture.pcapng --gateway-url http://127.0.0.1:8010/api/security-event
    python -m adis.collectors.pcap capture.pcap --dry-run

Only process captures you own or are authorized to analyze. Only packet headers are read.
"""

import argparse
import logging
import socket
import sys
from collections.abc import Sequence
from pathlib import Path

from adis.collectors.cli import (
    CONFIG_ERRORS,
    build_sender,
    config_path,
    gateway_url_override,
)
from adis.collectors.pcap.config import load_pcap_config
from adis.collectors.pcap.packets import CaptureFileError
from adis.collectors.pcap.processor import DeliveryAborted, PcapProcessor
from adis.common.log import configure_logging

logger = logging.getLogger("adis.collectors.pcap")

DEFAULT_CONFIG = Path("config/pcap.toml")
EXIT_BAD_INPUT = 2
EXIT_NOT_DELIVERED = 4


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-pcap",
        description=(
            "Read PCAP/PCAPNG files offline, aggregate packets into directional flows and send "
            "them to the ADIS ingestion gateway (Kafka topic network_flows). Only packet headers "
            "are read; payloads are never inspected."
        ),
    )
    parser.add_argument("captures", nargs="+", type=Path, help="PCAP or PCAPNG file(s).")
    parser.add_argument(
        "--config",
        type=Path,
        help=f"TOML configuration file (default: {DEFAULT_CONFIG} if it exists).",
    )
    parser.add_argument("--gateway-url", help="Override gateway_url.")
    parser.add_argument("--sensor", help="Capture point name sent as hostname (default: this PC).")
    parser.add_argument("--idle-timeout", type=float, help="Override idle_timeout_seconds.")
    parser.add_argument("--active-timeout", type=float, help="Override active_timeout_seconds.")
    parser.add_argument(
        "--allow-network",
        action="append",
        metavar="CIDR",
        help="Only report flows touching this network; repeat for several (overrides the file).",
    )
    parser.add_argument("--max-packets", type=int, help="Stop after this many packets per file.")
    parser.add_argument("--give-up-after", type=float, help="Override give_up_after_seconds.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the flow events instead of sending them.",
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


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    try:
        config = load_pcap_config(config_path(args.config, DEFAULT_CONFIG))
        overrides = {
            "gateway_url": gateway_url_override(args.gateway_url),
            "sensor_name": args.sensor,
            "idle_timeout_seconds": args.idle_timeout,
            "active_timeout_seconds": args.active_timeout,
            "allowed_networks": args.allow_network,
            "give_up_after_seconds": args.give_up_after,
            "require_published": False if args.allow_validated_only else None,
        }
        updates = {key: value for key, value in overrides.items() if value is not None}
        config = type(config).model_validate({**config.model_dump(), **updates})
    except CONFIG_ERRORS as exc:
        logger.error("Invalid configuration: %s", exc)
        return EXIT_BAD_INPUT

    sensor = config.sensor_name or socket.gethostname()
    send, _ = build_sender(config, dry_run=args.dry_run, keep_checkpoints=False)
    processor = PcapProcessor(config, send, sensor=sensor)
    logger.info(
        "Flows: idle timeout %gs, active timeout %gs; capture point '%s'; sending to %s.",
        config.idle_timeout_seconds,
        config.active_timeout_seconds,
        sensor,
        "the console (dry run)" if args.dry_run else config.gateway_url,
    )

    exit_code = 0
    for capture in args.captures:
        try:
            summary = processor.process(capture, max_packets=args.max_packets)
        except CaptureFileError as exc:
            logger.error("%s", exc)
            exit_code = EXIT_BAD_INPUT
            continue
        except DeliveryAborted as exc:
            logger.error(
                "Stopped: the gateway did not accept a flow for %gs (%s). %d flows of %s were "
                "delivered before that. Run the same command again later; flows already sent "
                "get the same event_uid, so duplicates can be recognised.",
                config.give_up_after_seconds,
                exc.detail.rstrip("."),
                exc.summary.delivered,
                capture.name,
            )
            return EXIT_NOT_DELIVERED
        logger.info("Done: %s.", summary)
        if summary.read.damaged:
            logger.warning("%s: %s", capture.name, summary.read.damaged)
        if summary.topics:
            logger.info("Kafka topics: %s.", dict(summary.topics))
        if summary.first_delivery:
            logger.info("First flow in Kafka: %s.", summary.first_delivery)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
