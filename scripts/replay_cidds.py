"""Replay recorded CIDDS-001 NetFlow through the live ADIS ingestion API.

This streams already-captured flows (benign and the dataset's recorded attacks: DoS,
port scan, ping scan, brute force) as canonical ``network.flow`` events to
``POST /api/v1/events/batch``. It launches nothing and generates no traffic of its own;
it only replays rows that exist in the dataset, so the live pipeline (normalizer ->
feature generator -> fusion) can be exercised end-to-end on an independent network.

Each flow becomes a :class:`~packages.events.canonical.v1.NetworkFlowEvent`:

* ``host_id`` is the source endpoint, so the feature generator builds per-source host
  vectors; a scanning source then shows the high ``unique_destination_ports_1m`` /
  ``unique_destination_ips_1m`` that feature set 3.0 captures.
* ``timestamp`` is the flow's recorded ``Date first seen`` (UTC), so rolling windows use
  event time, not wall-clock: replay speed does not change the features.
* CIDDS anonymises external endpoints to tokens (``EXT_SERVER`` ...); these are mapped to
  deterministic synthetic addresses in the RFC 2544 benchmarking range ``198.18.0.0/15``.
* ground truth (``class``/``attackType``) is carried in ``metadata`` for offline scoring;
  detection itself is unsupervised.

The bearer token is read from the environment (``API_INGEST_TOKENS`` or ``AGENT_TOKEN``)
and never printed. ``--dry-run`` builds and validates every event and prints a summary
without opening any connection.

Usage::

    python scripts/replay_cidds.py --file <week1.csv> --dry-run --limit 200000
    python scripts/replay_cidds.py --file <week1.csv> --limit 200000
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import ipaddress
import json
import os
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from ml.datasets.benchmarks.cidds_001 import COLUMNS, parse_bytes
from packages.config.sections import parse_ingest_tokens
from packages.events.canonical.v1 import (
    MAX_METADATA_BYTES,
    EventCategory,
    NetworkFlowEvent,
)

_PORT_PROTOCOLS: Final = {"tcp", "udp", "sctp"}
_SYNTHETIC_NET: Final = ipaddress.ip_network("198.18.0.0/15")
_SYNTHETIC_SPAN: Final = _SYNTHETIC_NET.num_addresses
_DEFAULT_SERVER: Final = "http://127.0.0.1:8000"
_SOURCE_TYPE: Final = "netflow"
_MAX_SEND_ATTEMPTS: Final = 20
_MAX_RETRY_AFTER_SECONDS: Final = 120.0


@dataclass(frozen=True, slots=True)
class _Row:
    """The fields of one CIDDS flow the replay needs, already typed."""

    timestamp: datetime
    protocol: str
    src: str
    dst: str
    src_port: int | None
    dst_port: int | None
    byte_count: int
    packets: int
    duration: float
    flags: str
    category: str


def _synthetic_ip(token: str) -> str:
    """Map an anonymised endpoint token to a stable address in ``198.18.0.0/15``."""
    digest = hashlib.sha256(token.encode("utf-8")).digest()
    offset = int.from_bytes(digest[:4], "big") % _SYNTHETIC_SPAN
    return str(_SYNTHETIC_NET[offset])


def _endpoint(value: str, mapping: dict[str, str]) -> str:
    """Return a valid IP for ``value`` (real IPs pass through; tokens are mapped)."""
    text = value.strip()
    try:
        ipaddress.ip_address(text)
    except ValueError:
        resolved = mapping.get(text)
        if resolved is None:
            resolved = _synthetic_ip(text)
            mapping[text] = resolved
        return resolved
    return text


def _port(value: str) -> int | None:
    try:
        port = int(float(value.strip()))
    except ValueError:
        return None
    return port if 0 <= port <= 65_535 else None


def _protocol(value: str) -> str:
    return value.strip().lower()


def _category(cls: str, attack: str) -> str:
    name = cls.strip()
    if name == "normal":
        return "benign"
    if name in ("attacker", "victim"):
        return attack.strip().lower() or "attack"
    return name or "unknown"


def _timestamp(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.strip()).replace(tzinfo=UTC)


def _rows(path: Path, mapping: dict[str, str], limit: int | None) -> Iterator[_Row]:
    """Parse the CIDDS CSV lazily into typed rows (header is validated once)."""
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header != list(COLUMNS):
            raise SystemExit(f"{path.name} does not have the expected CIDDS-001 header")
        emitted = 0
        for raw in reader:
            if len(raw) != len(COLUMNS):
                continue
            protocol = _protocol(raw[2])
            ports = protocol in _PORT_PROTOCOLS
            yield _Row(
                timestamp=_timestamp(raw[0]),
                protocol=protocol,
                src=_endpoint(raw[3], mapping),
                dst=_endpoint(raw[5], mapping),
                src_port=_port(raw[4]) if ports else None,
                dst_port=_port(raw[6]) if ports else None,
                byte_count=int(parse_bytes(raw[8])),
                packets=int(parse_bytes(raw[7])),
                duration=float(raw[1].strip() or "0"),
                flags=raw[10].strip(),
                category=_category(raw[12], raw[13]),
            )
            emitted += 1
            if limit is not None and emitted >= limit:
                return


def _event(row: _Row) -> NetworkFlowEvent:
    """Build and validate a canonical flow event from a typed CIDDS row."""
    metadata: dict[str, object] = {
        "dataset": "cidds_001",
        "cidds_class": row.category,
        "label": 0 if row.category == "benign" else 1,
        "packets": row.packets,
        "duration_s": row.duration,
    }
    if row.flags:
        metadata["tcp_flags"] = row.flags
    fields: dict[str, object] = {
        "event_type": "network.flow",
        "category": EventCategory.NETWORK,
        "timestamp": row.timestamp,
        "source_type": _SOURCE_TYPE,
        "source_name": "cidds-replay@lab",
        "host_id": row.src,
        "src_ip": row.src,
        "dst_ip": row.dst,
        "protocol": row.protocol,
        "bytes_sent": row.byte_count,
        "metadata": metadata,
    }
    if row.src_port is not None and row.dst_port is not None:
        fields["src_port"] = row.src_port
        fields["dst_port"] = row.dst_port
    return NetworkFlowEvent.model_validate(fields)


def _ingest_token() -> str:
    """The ingestion bearer token, from the environment; never logged."""
    raw = os.environ.get("API_INGEST_TOKENS")
    if raw:
        tokens = parse_ingest_tokens(raw)
        if tokens:
            return next(iter(tokens.values()))
    agent = os.environ.get("AGENT_TOKEN")
    if agent:
        return agent
    raise SystemExit("No ingestion token: set API_INGEST_TOKENS or AGENT_TOKEN in the environment")


def _load_dotenv(path: Path) -> None:
    """Load KEY=VALUE lines from .env into the environment if not already set."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        os.environ.setdefault(key.strip(), value.strip())


def _build(rows: Iterator[_Row]) -> tuple[list[NetworkFlowEvent], Counter[str], Counter[str]]:
    """Construct events from rows, tallying categories and rejections."""
    events: list[NetworkFlowEvent] = []
    categories: Counter[str] = Counter()
    rejected: Counter[str] = Counter()
    for row in rows:
        categories[row.category] += 1
        try:
            events.append(_event(row))
        except ValidationError as error:
            first = error.errors()[0]
            rejected[first.get("type", "invalid")] += 1
    return events, categories, rejected


def _summary(
    events: list[NetworkFlowEvent],
    categories: Counter[str],
    rejected: Counter[str],
    mapping: dict[str, str],
) -> dict[str, object]:
    hosts = {event.host_id for event in events}
    times = [event.timestamp for event in events]
    oversize = sum(
        1
        for event in events
        if len(json.dumps(event.metadata).encode("utf-8")) > MAX_METADATA_BYTES
    )
    return {
        "events_built": len(events),
        "distinct_source_hosts": len(hosts),
        "categories": dict(categories),
        "rejected": dict(rejected),
        "mapped_anonymised_endpoints": len(mapping),
        "metadata_oversize": oversize,
        "time_span": (
            {"start": min(times).isoformat(), "end": max(times).isoformat()} if times else None
        ),
    }


def _retry_after(response: object) -> float:
    """Seconds to wait from a 429 ``Retry-After`` header, bounded and at least one."""
    header = getattr(response, "headers", {}).get("Retry-After", "")
    try:
        seconds = float(header)
    except (TypeError, ValueError):
        seconds = 1.0
    return min(max(seconds, 1.0), _MAX_RETRY_AFTER_SECONDS)


async def _send(
    events: list[NetworkFlowEvent], server: str, batch_size: int, delay: float = 0.0
) -> dict[str, int]:
    """POST events in time order as batches, honouring 429/503; pause ``delay`` between batches.

    A positive ``delay`` throttles the replay so the downstream pipeline (normalizer and
    feature generator) can commit each flow's source event before fusion reads it, which
    matters against a remote database where write visibility lags under a burst.
    """
    import httpx

    events.sort(key=lambda event: event.timestamp)
    token = _ingest_token()
    url = server.rstrip("/") + "/api/v1/events/batch"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    accepted = 0
    rejected = 0
    async with httpx.AsyncClient(timeout=30.0) as client:
        for start in range(0, len(events), batch_size):
            chunk = events[start : start + batch_size]
            body = {"events": [event.model_dump(mode="json") for event in chunk]}
            # The ingestion API rate-limits by event count and returns 429 with a
            # Retry-After header; honouring it paces the replay to the allowed budget
            # instead of failing. 503 (publish timeout) gets a short bounded retry.
            for attempt in range(1, _MAX_SEND_ATTEMPTS + 1):
                response = await client.post(url, headers=headers, json=body)
                if response.status_code == 202:
                    break
                if response.status_code == 429 and attempt < _MAX_SEND_ATTEMPTS:
                    await asyncio.sleep(_retry_after(response))
                    continue
                if response.status_code == 503 and attempt < _MAX_SEND_ATTEMPTS:
                    await asyncio.sleep(1.0)
                    continue
                detail = response.text[:200]
                raise SystemExit(
                    f"ingest failed at offset {start}: HTTP {response.status_code} {detail}"
                )
            payload = response.json()
            accepted += int(payload.get("accepted_count", len(chunk)))
            rejected += int(payload.get("rejected_count", 0))
            sys.stdout.write(f"\rsent {start + len(chunk)}/{len(events)}")
            sys.stdout.flush()
            if delay > 0 and start + batch_size < len(events):
                await asyncio.sleep(delay)
    sys.stdout.write("\n")
    return {"accepted": accepted, "rejected": rejected}


def main() -> None:
    """Parse arguments, build events from the CIDDS file, then dry-run or replay them."""
    root = Path(__file__).resolve().parents[1]
    _load_dotenv(root / ".env")
    default_dir = os.environ.get("ADIS_PUBLIC_DATASETS_DIR", "")
    default_file = (
        Path(default_dir) / "cidds_001/CIDDS-001/traffic/OpenStack/CIDDS-001-internal-week1.csv"
        if default_dir
        else None
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        type=Path,
        default=default_file,
        required=default_file is None,
        help="A CIDDS-001 internal NetFlow CSV (week1 or week2 contain attacks).",
    )
    parser.add_argument("--server", default=os.environ.get("AGENT_SERVER_URL", _DEFAULT_SERVER))
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument("--limit", type=int, default=None, help="Replay at most this many flows.")
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Seconds to pause between batches, to let the pipeline keep up (default 0).",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Build and validate events but send nothing."
    )
    args = parser.parse_args()

    if not args.file or not args.file.exists():
        raise SystemExit(f"CIDDS file not found: {args.file}")

    mapping: dict[str, str] = {}
    events, categories, rejected = _build(_rows(args.file, mapping, args.limit))
    summary = _summary(events, categories, rejected, mapping)

    if args.dry_run:
        summary["mode"] = "dry-run"
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        return

    result = asyncio.run(_send(events, args.server, args.batch_size, args.delay))
    summary["mode"] = "sent"
    summary["ingest"] = result
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
