"""Run the Windows Event Log collector (System and Application logs).

    python -m adis.collectors.windows_eventlog --config config/windows_eventlog.toml
    python -m adis.collectors.windows_eventlog --dry-run --once --backfill-minutes 60
"""

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from adis.collectors.cli import (
    CONFIG_ERRORS,
    add_common_arguments,
    apply_overrides,
    build_sender,
    config_path,
    run_collector,
)
from adis.collectors.windows_eventlog.collector import WindowsEventLogCollector
from adis.collectors.windows_eventlog.config import load_config
from adis.common.log import configure_logging

logger = logging.getLogger("adis.collectors.windows_eventlog")

DEFAULT_CONFIG = Path("config/windows_eventlog.toml")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-winlog",
        description=(
            "Collect System and Application events from this computer's Windows Event Log "
            "and send them to the ADIS ingestion gateway."
        ),
    )
    add_common_arguments(parser, DEFAULT_CONFIG)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    if sys.platform != "win32":
        logger.error("The Windows Event Log collector only runs on Windows.")
        return 2
    try:
        config = apply_overrides(load_config(config_path(args.config, DEFAULT_CONFIG)), args)
    except CONFIG_ERRORS as exc:
        logger.error("Invalid configuration: %s", exc)
        return 2

    from adis.collectors.windows_eventlog.reader import WindowsEventLogReader

    reader = WindowsEventLogReader(include_message=config.privacy.include_message)
    send, store = build_sender(config, dry_run=args.dry_run)
    return run_collector(WindowsEventLogCollector(config, reader, send, store), once=args.once)


if __name__ == "__main__":
    sys.exit(main())
