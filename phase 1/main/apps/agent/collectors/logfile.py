"""Application and system log file collector.

Tails files by polling, without inotify or privileged access:

- Each complete line becomes a ``system.log_entry`` event. A partial last line waits
  for its newline.
- The position (device, inode, rotation generation, offset) is checkpointed in the same
  spool transaction as the events it covers. Restarts resume exactly where they stopped.
- Rotation (a new inode) and truncation (the file shrank) restart from the beginning of
  the file under a new generation.
- Event ids are UUIDv5 of the agent id, file identity, generation and offset, so a
  replay after a crash yields the same ids and is deduplicated rather than duplicated.
- Lines are scrubbed of credentials (authorization headers, ``password=``-style pairs,
  URL credentials, private keys, JWTs) before they leave the host, and are capped at
  16 KiB.
- New files start at their end, unless ``read_from_start``; checkpointed files always
  resume from their checkpoint.
"""

import asyncio
import json
import logging
import os
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final
from uuid import uuid5

from apps.agent.collectors.base import CollectorContext, EventSink
from packages.events.canonical import SeverityHint, SystemEvent
from packages.observability import redact_text

logger = logging.getLogger(__name__)

MAX_LINE_BYTES: Final = 16_384
MAX_READ_BYTES: Final = 1_048_576
SOURCE_TYPE: Final = "logfile"
EVENT_TYPE: Final = "system.log_entry"

_SEVERITY_PATTERNS: Final = (
    (re.compile(r"\b(emerg|emergency|alert|crit|critical|fatal|panic)\b", re.I), SeverityHint.HIGH),
    (re.compile(r"\b(err|error|fail|failed|failure)\b", re.I), SeverityHint.MEDIUM),
    (re.compile(r"\b(warn|warning)\b", re.I), SeverityHint.LOW),
)

Sleep = Callable[[float], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class FilePosition:
    """Where reading resumes in one file."""

    device: int
    inode: int
    generation: int
    offset: int

    def encode(self) -> str:
        """Checkpoint representation."""
        return json.dumps(
            {
                "device": self.device,
                "inode": self.inode,
                "generation": self.generation,
                "offset": self.offset,
            }
        )

    @classmethod
    def decode(cls, value: str) -> "FilePosition | None":
        """Parse a checkpoint; ``None`` if it is unreadable."""
        try:
            data = json.loads(value)
            return cls(
                int(data["device"]),
                int(data["inode"]),
                int(data["generation"]),
                int(data["offset"]),
            )
        except (ValueError, KeyError, TypeError):
            return None


class LogFileCollector:
    """Tails ``paths`` and emits one event per line."""

    name = "logfile"

    def __init__(
        self,
        paths: Sequence[Path],
        context: CollectorContext,
        *,
        poll_interval_seconds: float,
        read_from_start: bool,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._paths = [Path(path) for path in paths]
        self._context = context
        self._poll_interval = poll_interval_seconds
        self._read_from_start = read_from_start
        self._sleep = sleep
        self._positions: dict[Path, FilePosition] = {}
        self._missing: set[Path] = set()

    async def run(self, sink: EventSink) -> None:
        """Poll every file until cancelled."""
        while True:
            await self.poll(sink)
            await self._sleep(self._poll_interval)

    async def poll(self, sink: EventSink) -> int:
        """Read new complete lines of every file once; returns how many events were spooled."""
        emitted = 0
        for path in self._paths:
            emitted += await self._poll_file(path, sink)
        return emitted

    async def _poll_file(self, path: Path, sink: EventSink) -> int:
        try:
            status = await asyncio.to_thread(os.stat, path)
        except FileNotFoundError:
            if path not in self._missing:
                self._missing.add(path)
                logger.warning(
                    "log file not found; waiting for it",
                    extra={"action": "agent_logfile_missing", "path": str(path)},
                )
            return 0
        self._missing.discard(path)
        position = await self._position(path, status, sink)
        if status.st_size <= position.offset:
            return 0
        chunk = await asyncio.to_thread(_read, path, position.offset, MAX_READ_BYTES)
        lines, consumed = _complete_lines(chunk)
        if not consumed:
            return 0
        events = []
        offset = position.offset
        for line in lines:
            if line.strip():
                events.append(self._event(path, line, replace(position, offset=offset)))
            offset += len(line)
        advanced = replace(position, offset=position.offset + consumed)
        await sink.submit(events, checkpoints={_key(path): advanced.encode()})
        self._positions[path] = advanced
        return len(events)

    async def _position(self, path: Path, status: os.stat_result, sink: EventSink) -> FilePosition:
        known = self._positions.get(path)
        if known is None:
            stored = await sink.checkpoint(_key(path))
            known = FilePosition.decode(stored) if stored is not None else None
        if known is None:
            start = 0 if self._read_from_start else status.st_size
            known = FilePosition(status.st_dev, status.st_ino, 0, start)
        elif (known.device, known.inode) != (status.st_dev, status.st_ino) or (
            status.st_size < known.offset
        ):
            logger.info(
                "log file rotated or truncated; reading it from the start",
                extra={"action": "agent_logfile_rotated", "path": str(path)},
            )
            known = FilePosition(status.st_dev, status.st_ino, known.generation + 1, 0)
        self._positions[path] = known
        return known

    def _event(self, path: Path, raw: bytes, position: FilePosition) -> SystemEvent:
        text = raw.rstrip(b"\r\n").decode("utf-8", errors="replace")
        message = redact_text(text)
        identity = self._context.identity
        return SystemEvent(
            event_id=uuid5(
                identity.agent_id,
                f"logfile:{position.device}:{position.inode}:{position.generation}:{position.offset}",
            ),
            event_type=EVENT_TYPE,
            timestamp=datetime.now(UTC),
            source_type=SOURCE_TYPE,
            source_name=self._context.source_name(self.name),
            host_id=identity.host_id,
            agent_id=self._context.agent_id,
            severity_hint=_severity(message),
            metadata={"path": str(path), "offset": position.offset, "message": message},
        )


def _read(path: Path, offset: int, limit: int) -> bytes:
    with path.open("rb") as handle:
        handle.seek(offset)
        return handle.read(limit)


def _complete_lines(chunk: bytes) -> tuple[list[bytes], int]:
    """Complete lines of ``chunk`` (newline included) and the bytes they span.

    A line longer than :data:`MAX_LINE_BYTES` without a newline is emitted in pieces so a
    single huge line cannot stall the file.
    """
    lines: list[bytes] = []
    consumed = 0
    while consumed < len(chunk):
        newline = chunk.find(b"\n", consumed, consumed + MAX_LINE_BYTES)
        if newline == -1:
            if len(chunk) - consumed >= MAX_LINE_BYTES:
                lines.append(chunk[consumed : consumed + MAX_LINE_BYTES])
                consumed += MAX_LINE_BYTES
                continue
            break
        lines.append(chunk[consumed : newline + 1])
        consumed = newline + 1
    return lines, consumed


def _severity(message: str) -> SeverityHint:
    for pattern, severity in _SEVERITY_PATTERNS:
        if pattern.search(message):
            return severity
    return SeverityHint.INFO


def _key(path: Path) -> str:
    return f"logfile:{path.resolve()}"
