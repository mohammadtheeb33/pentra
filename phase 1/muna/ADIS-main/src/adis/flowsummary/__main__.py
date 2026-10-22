"""adis-flow-summary: windowed traffic summaries of the network_flows topic (JSON).

    .\\.venv\\Scripts\\adis-flow-summary.exe --from-beginning --pretty
    .\\.venv\\Scripts\\adis-flow-summary.exe --follow --output-dir .adis\\flow-summaries
    .\\.venv\\Scripts\\adis-flow-summary.exe --input events.jsonl   # one event per line

Summaries describe observed traffic; they are not a security assessment. The consumer joins no
consumer group and commits no offsets.
"""

import argparse
import asyncio
import json
import sys
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

from aiokafka import AIOKafkaConsumer
from aiokafka.errors import KafkaError

from adis.common.config import get_settings
from adis.flowsummary.aggregate import SummaryEngine
from adis.flowsummary.config import SummaryConfig, load_summary_config
from adis.kafka.publisher import describe_error

DEFAULT_CONFIG = Path("config") / "flow_summary.toml"
EXIT_OK, EXIT_USAGE, EXIT_KAFKA = 0, 2, 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-flow-summary",
        description="Summarize network flows over 1- and 5-minute windows (configurable).",
    )
    parser.add_argument("--config", type=Path, help=f"TOML file (default: {DEFAULT_CONFIG}).")
    parser.add_argument("--input", type=Path, help="Normalized events, one JSON object per line.")
    parser.add_argument("--bootstrap-servers", help="Kafka address (default: gateway settings).")
    parser.add_argument(
        "--from-beginning", action="store_true", help="Read network_flows from the oldest record."
    )
    parser.add_argument(
        "--idle-timeout", type=float, default=5.0,
        help="Without --follow: stop after this many seconds without new flows (default 5).",
    )  # fmt: skip
    parser.add_argument(
        "--follow", action="store_true",
        help="Keep running; print each window once allowed_lateness has passed.",
    )  # fmt: skip
    parser.add_argument("--output-dir", type=Path, help="Also write each summary to a file here.")
    parser.add_argument("--pretty", action="store_true", help="Indented JSON.")
    parser.add_argument(
        "--anonymize", choices=["none", "truncate", "hash"], help="Override anonymization.mode."
    )
    return parser


def load(args: argparse.Namespace) -> SummaryConfig:
    path = args.config or (DEFAULT_CONFIG if DEFAULT_CONFIG.is_file() else None)
    config = load_summary_config(path)
    if args.anonymize:
        data = config.model_dump()
        data["anonymization"]["mode"] = args.anonymize
        config = SummaryConfig.model_validate(data)
    return config


class Output:
    def __init__(self, args: argparse.Namespace, config: SummaryConfig) -> None:
        self.pretty = args.pretty
        self.directory: Path | None = args.output_dir
        self.keep = config.max_summary_files
        self.count = 0

    def __call__(self, summary: dict[str, Any]) -> None:
        self.count += 1
        text = json.dumps(summary, indent=2 if self.pretty else None, ensure_ascii=False)
        print(text, flush=True)
        if self.directory is None:
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        start = summary["window"]["start"].replace(":", "").replace("-", "")
        name = f"flow-summary-{summary['window']['seconds']}s-{start}.json"
        (self.directory / name).write_text(json.dumps(summary, indent=2), encoding="utf-8")
        if self.keep:
            files = sorted(self.directory.glob("flow-summary-*.json"))
            for old in files[: max(len(files) - self.keep, 0)]:
                old.unlink()


def from_file(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8-sig") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


async def from_kafka(
    args: argparse.Namespace,
    engine: SummaryEngine,
    emit: Callable[[dict[str, Any]], None],
    *,
    consumer_factory: Callable[..., Any] = AIOKafkaConsumer,
) -> int:
    servers = args.bootstrap_servers or get_settings().kafka_bootstrap_servers
    consumer = consumer_factory(
        "network_flows",
        bootstrap_servers=servers,
        group_id=None,
        enable_auto_commit=False,
        auto_offset_reset="earliest" if args.from_beginning else "latest",
        client_id="adis-flow-summary",
    )
    try:
        await asyncio.wait_for(consumer.start(), timeout=10)
    except (KafkaError, OSError, TimeoutError) as exc:
        print(f"Cannot connect to Kafka at {servers}: {describe_error(exc)}", file=sys.stderr)
        return EXIT_KAFKA
    idle = 0.0
    try:
        while args.follow or idle < args.idle_timeout:
            batches = await consumer.getmany(timeout_ms=1000, max_records=1000)
            records = [record for batch in batches.values() for record in batch]
            if not records:
                idle += 1.0
                continue
            idle = 0.0
            for record in records:
                try:
                    engine.add(json.loads(record.value))
                except (ValueError, TypeError):
                    engine.events_ignored += 1
            if args.follow:
                for summary in engine.close_ready():
                    emit(summary)
    finally:
        await consumer.stop()
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        config = load(args)
    except (OSError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    engine = SummaryEngine(config)
    emit = Output(args, config)
    code = EXIT_OK
    try:
        if args.input:
            for event in from_file(args.input):
                engine.add(event)
        else:
            code = asyncio.run(from_kafka(args, engine, emit))
    except KeyboardInterrupt:
        pass
    for summary in engine.close_all():
        emit(summary)
    print(
        f"{engine.events_read} events read, {engine.events_ignored} not usable as flows, "
        f"{emit.count} summaries.",
        file=sys.stderr,
    )
    return code


if __name__ == "__main__":
    sys.exit(main())
