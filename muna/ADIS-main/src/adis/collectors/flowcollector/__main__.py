"""adis-flow-collector: centralized NetFlow v5/v9 and IPFIX collection for ADIS.

    .\\.venv\\Scripts\\adis-flow-collector.exe --config config\\flow_collector.toml
    .\\.venv\\Scripts\\adis-flow-collector.exe --duration 60          # stop after 60 s
    .\\.venv\\Scripts\\adis-flow-collector.exe --input goflow2.jsonl  # GoFlow2 run elsewhere
    .\\.venv\\Scripts\\adis-flow-collector.exe --replay .adis\\flow_collector_undelivered.jsonl

Exports are received only on the configured address and only from the configured exporters.
Nothing on the network is scanned, contacted or reconfigured.
"""

import argparse
import json
import logging
import re
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any

from adis.collectors.cli import CONFIG_ERRORS, config_path, gateway_url_override
from adis.collectors.flowcollector.config import FlowCollectorConfig, load_flow_collector_config
from adis.collectors.flowcollector.goflow2 import (
    GoFlow2Process,
    GoFlow2Unavailable,
    command_line,
    fetch_metrics,
)
from adis.collectors.flowcollector.service import (
    FlowCollectorPipeline,
    status_line,
    write_status,
)
from adis.collectors.gateway_client import BatchDelivery, Delivery, DeliveryResult, GatewayClient
from adis.common.log import configure_logging

logger = logging.getLogger("adis.flowcollector")

PROJECT_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_CONFIG = Path("config") / "flow_collector.toml"
EXIT_OK, EXIT_USAGE, EXIT_GOFLOW2, EXIT_UNDELIVERED = 0, 2, 3, 4
_GOFLOW2_LEVEL = re.compile(r"level=(\w+)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-flow-collector",
        description="Receive NetFlow v5/v9 and IPFIX exports from authorized network devices "
        "(decoded by GoFlow2), normalize them and send them to the ADIS gateway.",
    )
    parser.add_argument("--config", type=Path, help=f"TOML file (default: {DEFAULT_CONFIG}).")
    parser.add_argument("--gateway-url", help="Override gateway_url (or set ADIS_GATEWAY_URL).")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--input", metavar="FILE",
        help="Read GoFlow2 JSON lines from FILE ('-' = standard input) instead of starting "
        "GoFlow2, e.g. output of a GoFlow2 running in Docker.",
    )  # fmt: skip
    source.add_argument(
        "--replay", metavar="FILE", type=Path,
        help="Send events written to the undelivered file by an earlier run.",
    )  # fmt: skip
    parser.add_argument("--duration", type=float, help="Stop after this many seconds.")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print the normalized events instead of sending them.",
    )  # fmt: skip
    parser.add_argument(
        "--allow-validated-only", action="store_true",
        help="Count 'validated_only' gateway answers as delivered (testing without Kafka).",
    )  # fmt: skip
    parser.add_argument(
        "--print-command", action="store_true", help="Show the GoFlow2 command line and exit."
    )
    parser.add_argument(
        "--log-level", default="info", choices=["debug", "info", "warning", "error"]
    )
    return parser


def load_config(args: argparse.Namespace) -> FlowCollectorConfig:
    path = config_path(args.config, PROJECT_ROOT / DEFAULT_CONFIG)
    config = load_flow_collector_config(path)
    updates: dict[str, Any] = {}
    if url := gateway_url_override(args.gateway_url):
        updates["gateway_url"] = url
    if args.allow_validated_only:
        updates["require_published"] = False
    if updates:
        config = FlowCollectorConfig.model_validate({**config.model_dump(), **updates})
    return config


def print_batch(payloads: Sequence[dict[str, Any]]) -> BatchDelivery:
    for payload in payloads:
        print(json.dumps(payload, indent=2, ensure_ascii=False), flush=True)
    printed = DeliveryResult(Delivery.DELIVERED, "printed (dry run, nothing sent)")
    return BatchDelivery([printed] * len(payloads))


def _pump(stream: IO[bytes], pipeline: FlowCollectorPipeline) -> None:
    for line in stream:
        pipeline.handle_line(line)


def _relay_goflow2_log(stream: IO[bytes]) -> None:
    for raw in stream:
        line = raw.decode("utf-8", "replace").rstrip()
        match = _GOFLOW2_LEVEL.search(line)
        level = (match.group(1) if match else "INFO").upper()
        log_level = logging.WARNING if level in ("WARN", "WARNING", "ERROR") else logging.INFO
        logger.log(log_level, "GoFlow2: %s", line)


def _status_loop(
    pipeline: FlowCollectorPipeline,
    config: FlowCollectorConfig,
    goflow2: GoFlow2Process | None,
    done: threading.Event,
) -> None:
    while not done.wait(config.status_interval_seconds):
        metrics = fetch_metrics(config.goflow2.metrics_address) if goflow2 else None
        snapshot = pipeline.snapshot(goflow2=metrics, state="running")
        write_status(config.status_file, snapshot)
        logger.info("Status: %s", status_line(snapshot))


def run(args: argparse.Namespace, config: FlowCollectorConfig) -> int:
    if args.dry_run:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")
        send_batch = print_batch
        logger.info("DRY RUN: normalized flows are printed; nothing is sent.")
    else:
        client = GatewayClient(
            config.gateway_url,
            timeout_seconds=config.request_timeout_seconds,
            require_published=config.require_published,
        )

        def send_batch(payloads: Sequence[dict[str, Any]]) -> BatchDelivery:
            return client.send_batch(payloads, batch_url=config.batch_url)

    pipeline = FlowCollectorPipeline(config, send_batch)
    sender = threading.Thread(target=pipeline.run_sender, name="flow-sender", daemon=True)
    sender.start()
    goflow2: GoFlow2Process | None = None
    done = threading.Event()
    exit_code = EXIT_OK

    try:
        if args.replay:
            with args.replay.open(encoding="utf-8") as handle:
                pipeline.replay(json.loads(line) for line in handle if line.strip())
        elif args.input:
            handle = sys.stdin.buffer if args.input == "-" else open(args.input, "rb")  # noqa: SIM115
            with handle:
                _pump(handle, pipeline)
        else:
            goflow2 = GoFlow2Process(command_line(config.goflow2, config.listen, PROJECT_ROOT))
            goflow2.start()
            assert goflow2.process is not None and goflow2.process.stdout and goflow2.process.stderr
            threading.Thread(
                target=_relay_goflow2_log, args=(goflow2.process.stderr,), daemon=True
            ).start()
            reader = threading.Thread(
                target=_pump, args=(goflow2.process.stdout, pipeline), name="flow-reader",
                daemon=True,
            )  # fmt: skip
            reader.start()
            threading.Thread(
                target=_status_loop, args=(pipeline, config, goflow2, done), daemon=True
            ).start()
            logger.info(
                "Receiving NetFlow v5/v9 and IPFIX on %s:%s%s (GoFlow2 pid %s); %d authorized "
                "exporter(s): %s. Ctrl+C to stop.",
                config.listen.address,
                config.listen.netflow_port,
                f", sFlow on port {config.listen.sflow_port}" if config.listen.sflow_port else "",
                goflow2.pid,
                len(config.exporters),
                ", ".join(f"{e.id} ({e.address})" for e in config.exporters) or "none",
            )
            started = time.monotonic()
            while goflow2.running():
                if args.duration is not None and time.monotonic() - started >= args.duration:
                    break
                time.sleep(0.2)
            else:
                logger.error("GoFlow2 exited with code %s; see the messages above.",
                             goflow2.process.returncode)
                exit_code = EXIT_GOFLOW2
            goflow2.stop()
            reader.join(timeout=10)
    except GoFlow2Unavailable as exc:
        logger.error("%s", exc)
        exit_code = EXIT_GOFLOW2
    except KeyboardInterrupt:
        logger.info("Stopping (Ctrl+C).")
        if goflow2:
            goflow2.stop()
    finally:
        done.set()
        pipeline.finish_input()
        sender.join(timeout=config.shutdown_timeout_seconds + 10)
        written = pipeline.write_undelivered(config.undelivered_file)
        metrics = None
        if goflow2 and goflow2.running():
            metrics = fetch_metrics(config.goflow2.metrics_address)
        snapshot = pipeline.snapshot(goflow2=metrics, state="stopped")
        if not args.dry_run:
            write_status(config.status_file, snapshot)
        logger.info("Final: %s", status_line(snapshot))
        if written:
            logger.error(
                "%d flows could not be delivered and were written to %s. Send them later with: "
                "adis-flow-collector --replay %s",
                written, config.undelivered_file, config.undelivered_file,
            )  # fmt: skip
            exit_code = exit_code or EXIT_UNDELIVERED
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    try:
        config = load_config(args)
    except CONFIG_ERRORS as exc:
        logger.error("Configuration error: %s", exc)
        return EXIT_USAGE
    if args.print_command:
        print(" ".join(command_line(config.goflow2, config.listen, PROJECT_ROOT)))
        return EXIT_OK
    if not config.exporters and not (args.replay or args.dry_run):
        logger.error(
            "No exporters are configured. List each authorized device under [[exporters]] in "
            "the configuration file; records from unlisted addresses are refused."
        )
        return EXIT_USAGE
    return run(args, config)


if __name__ == "__main__":
    sys.exit(main())
