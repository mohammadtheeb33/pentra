"""Command-line plumbing shared by the collectors."""

import argparse
import json
import logging
import os
import sys
import tomllib
from pathlib import Path
from typing import Any, TypeVar

from pydantic import ValidationError

from adis.collectors.base_config import GatewayConfig
from adis.collectors.checkpoint import CheckpointStore
from adis.collectors.gateway_client import Delivery, DeliveryResult, GatewayClient
from adis.collectors.windows_eventlog.collector import Sender, WindowsEventLogCollector
from adis.collectors.windows_eventlog.config import PollingConfig

logger = logging.getLogger("adis.collectors")

CONFIG_ERRORS = (OSError, tomllib.TOMLDecodeError, ValidationError)
ConfigT = TypeVar("ConfigT", bound=PollingConfig)
# Set once per PowerShell window to point every collector at the gateway, e.g.
# $env:ADIS_GATEWAY_URL = "http://127.0.0.1:8010/api/security-event"
GATEWAY_URL_ENV = "ADIS_GATEWAY_URL"


def gateway_url_override(cli_value: str | None) -> str | None:
    """The gateway URL from --gateway-url, else from ADIS_GATEWAY_URL, else None (config file)."""
    return cli_value or os.environ.get(GATEWAY_URL_ENV) or None


def add_common_arguments(parser: argparse.ArgumentParser, default_config: Path) -> None:
    parser.add_argument(
        "--config",
        type=Path,
        help=f"TOML configuration file (default: {default_config} if it exists).",
    )
    parser.add_argument(
        "--gateway-url", help=f"Override gateway_url (or set {GATEWAY_URL_ENV})."
    )
    parser.add_argument("--state-file", type=Path, help="Override state_file (checkpoints).")
    parser.add_argument(
        "--backfill-minutes",
        type=int,
        help="Override initial_backfill_minutes (only used for channels without a checkpoint).",
    )
    parser.add_argument("--poll-interval", type=float, help="Override poll_interval_seconds.")
    parser.add_argument("--once", action="store_true", help="Poll once, then exit.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the events that would be sent; send nothing and save no checkpoint.",
    )
    parser.add_argument(
        "--allow-validated-only",
        action="store_true",
        help="Count 'validated_only' gateway answers as delivered (testing without Kafka). "
        "Use with a separate --state-file.",
    )
    parser.add_argument(
        "--log-level", default="info", choices=["debug", "info", "warning", "error"]
    )


def config_path(path: Path | None, default: Path) -> Path | None:
    """The file to load: the given one, else the default if it exists, else None (defaults)."""
    if path is not None:
        return path
    if default.is_file():
        return default
    logger.info("No configuration file found; using built-in defaults.")
    return None


def apply_overrides(config: ConfigT, args: argparse.Namespace) -> ConfigT:
    overrides: dict[str, Any] = {
        "gateway_url": gateway_url_override(args.gateway_url),
        "state_file": args.state_file,
        "initial_backfill_minutes": args.backfill_minutes,
        "poll_interval_seconds": args.poll_interval,
        "require_published": False if args.allow_validated_only else None,
    }
    updates = {key: value for key, value in overrides.items() if value is not None}
    return type(config).model_validate({**config.model_dump(), **updates})


def print_payload(payload: dict[str, Any]) -> DeliveryResult:
    print(json.dumps(payload, indent=2, ensure_ascii=False), flush=True)
    return DeliveryResult(Delivery.DELIVERED, "printed (dry run, nothing sent)")


def build_sender(
    config: GatewayConfig, *, dry_run: bool, keep_checkpoints: bool = True
) -> tuple[Sender, CheckpointStore | None]:
    """How payloads leave the collector, and where checkpoints are kept (none in dry runs)."""
    if dry_run:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")
        logger.info("DRY RUN: events are printed here; nothing is sent, no checkpoint is saved.")
        return print_payload, None
    client = GatewayClient(
        config.gateway_url,
        timeout_seconds=config.request_timeout_seconds,
        require_published=config.require_published,
    )
    if not keep_checkpoints:
        return client.send, None
    state_file = config.state_file  # type: ignore[attr-defined]  # PollingConfig
    logger.info("Checkpoints are kept in %s.", state_file)
    return client.send, CheckpointStore(state_file)


def run_collector(collector: WindowsEventLogCollector, *, once: bool) -> int:
    try:
        collector.run(once=once)
    except KeyboardInterrupt:
        logger.info("Stopped. Checkpoints: %s", collector.checkpoints)
    return 0
