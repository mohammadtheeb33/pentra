"""Run the Windows authentication collector (Security log).

    python -m adis.collectors.windows_auth --config config/windows_auth.toml
    python -m adis.collectors.windows_auth --dry-run --once --backfill-minutes 60
    python -m adis.collectors.windows_auth --evtx C:\\exports\\security.evtx --dry-run

Reading the live Security log needs administrator rights (an elevated PowerShell) or
membership of the local "Event Log Readers" group. This program never changes either.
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
from adis.collectors.windows_auth.config import load_auth_config
from adis.collectors.windows_auth.mapping import AuthEventMapper
from adis.collectors.windows_eventlog.collector import WindowsEventLogCollector
from adis.collectors.windows_eventlog.reader import ChannelUnavailable
from adis.common.log import configure_logging

logger = logging.getLogger("adis.collectors.windows_auth")

DEFAULT_CONFIG = Path("config/windows_auth.toml")
EXIT_NO_ACCESS = 3

ACCESS_HELP = (
    "The Security log can only be read with administrator rights or by a member of the local "
    "'Event Log Readers' group. Either start PowerShell with 'Run as administrator', or have an "
    "administrator add your account to 'Event Log Readers' and then sign out and in again. "
    "This collector never changes these settings itself."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-winauth",
        description=(
            "Collect authentication events (4624, 4625, 4634, 4648, 4740) from this computer's "
            "Security log and send them to the ADIS ingestion gateway."
        ),
    )
    add_common_arguments(parser, DEFAULT_CONFIG)
    parser.add_argument(
        "--evtx",
        type=Path,
        help="Read an exported .evtx file of this computer's Security log instead of the live "
        "log. The file is read once, from its start.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    if sys.platform != "win32":
        logger.error("The Windows authentication collector only runs on Windows.")
        return 2
    try:
        config = apply_overrides(load_auth_config(config_path(args.config, DEFAULT_CONFIG)), args)
    except CONFIG_ERRORS as exc:
        logger.error("Invalid configuration: %s", exc)
        return 2

    from adis.collectors.windows_eventlog.reader import WindowsEventLogReader

    from_file = args.evtx is not None
    if from_file:
        config = config.model_copy(update={"channel": str(args.evtx.resolve())})
    reader = WindowsEventLogReader(from_files=from_file)
    try:
        reader.newest_record_id(config.channel)
    except ChannelUnavailable as exc:
        logger.error(exc.reason)
        if exc.access_denied:
            logger.error(ACCESS_HELP)
            return EXIT_NO_ACCESS
        return 2

    send, store = build_sender(config, dry_run=args.dry_run)
    collector = WindowsEventLogCollector(
        config,
        reader,
        send,
        store,
        mapper=AuthEventMapper(config),
        start_from_oldest=from_file,
    )
    return run_collector(collector, once=args.once or from_file)


if __name__ == "__main__":
    sys.exit(main())
