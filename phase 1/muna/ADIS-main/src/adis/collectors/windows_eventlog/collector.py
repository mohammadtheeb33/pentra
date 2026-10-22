"""Continuous Windows Event Log collection: read -> filter -> normalize -> send -> checkpoint.

The loop is shared by every Event Log based collector; an ``EventMapper`` decides which
channels are read, which events are wanted and which payloads each event becomes.

Delivery is at-least-once. The checkpoint for a channel only moves past an event once that
event has been handled (all its payloads sent and acknowledged, or filtered out, or
permanently rejected). When the gateway or Kafka is unavailable, the collector stops, waits,
and resumes from the same event; the Windows log itself keeps the events in the meantime.
A resent payload has the same event_uid, so duplicates can be recognised downstream.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from pydantic import ValidationError

from adis.collectors.checkpoint import CheckpointStore
from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.windows_eventlog.config import CollectorConfig, PollingConfig
from adis.collectors.windows_eventlog.mapping import SystemLogMapper
from adis.collectors.windows_eventlog.parser import (
    EventParseError,
    WindowsEvent,
    parse_event_xml,
    record_id_hint,
)
from adis.collectors.windows_eventlog.reader import ChannelUnavailable, EventSource, RawEvent
from adis.common.schema import SecurityEvent

logger = logging.getLogger(__name__)

Sender = Callable[[dict[str, Any]], DeliveryResult]


class EventMapper(Protocol):
    """Which channels to read, which events to keep, and the payloads each event becomes."""

    @property
    def channels(self) -> list[str]: ...

    def event_ids(self, channel: str) -> list[int] | None: ...

    def select(self, channel: str, event: WindowsEvent) -> bool: ...

    def to_payloads(self, event: WindowsEvent, message: str | None) -> list[dict[str, Any]]: ...


@dataclass
class PollStats:
    read: int = 0
    delivered: int = 0
    filtered: int = 0
    rejected: int = 0
    unparsed: int = 0
    waiting_for_gateway: bool = False

    def __str__(self) -> str:
        return (
            f"read={self.read} delivered={self.delivered} filtered={self.filtered} "
            f"rejected={self.rejected} unparsed={self.unparsed}"
        )


class WindowsEventLogCollector:
    def __init__(
        self,
        config: PollingConfig,
        source: EventSource,
        send: Sender,
        store: CheckpointStore | None = None,
        *,
        mapper: EventMapper | None = None,
        start_from_oldest: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if mapper is None:
            if not isinstance(config, CollectorConfig):
                raise TypeError("a mapper is required for this configuration")
            mapper = SystemLogMapper(config)
        self._config = config
        self._source = source
        self._send = send
        self._store = store
        self._mapper = mapper
        self._start_from_oldest = start_from_oldest
        self._clock = clock
        self._checkpoints: dict[str, int] = store.load() if store else {}
        self._channel_retry_at: dict[str, float] = {}
        self._gateway_retry_at = 0.0
        self._retry_delay = config.retry_initial_seconds
        # Payloads of an event whose delivery was interrupted, and how many were delivered.
        self._pending: dict[tuple[str, int], tuple[list[dict[str, Any]], int]] = {}

    @property
    def checkpoints(self) -> dict[str, int]:
        return dict(self._checkpoints)

    def run(self, *, once: bool = False) -> None:
        """Poll until interrupted (Ctrl+C), or a single time with ``once``."""
        logger.info(
            "Collecting %s %s; sending to %s.",
            ", ".join(self._mapper.channels),
            "once" if once else f"every {self._config.poll_interval_seconds:g}s",
            self._config.gateway_url,
        )
        while True:
            stats = self.poll_once()
            if once or stats.read or stats.waiting_for_gateway:
                logger.info("Poll finished: %s.", stats)
            if once:
                return
            time.sleep(self._config.poll_interval_seconds)

    def poll_once(self) -> PollStats:
        stats = PollStats()
        if self._clock() < self._gateway_retry_at:
            stats.waiting_for_gateway = True
            return stats
        try:
            for channel in self._mapper.channels:
                if self._clock() < self._channel_retry_at.get(channel, 0):
                    continue
                try:
                    if not self._poll_channel(channel, stats):
                        stats.waiting_for_gateway = True
                        break
                except ChannelUnavailable as exc:
                    self._channel_retry_at[channel] = (
                        self._clock() + self._config.channel_retry_seconds
                    )
                    logger.warning(
                        "%s Trying again in %gs.", exc.reason, self._config.channel_retry_seconds
                    )
        finally:
            self._save()
        return stats

    def _poll_channel(self, channel: str, stats: PollStats) -> bool:
        """Handle new events of one channel. False means: stop, the gateway needs a pause."""
        if channel not in self._checkpoints:
            self._checkpoints[channel] = self._initial_checkpoint(channel)
        checkpoint = self._check_continuity(channel, self._checkpoints[channel])
        raw_events = self._source.read_after(
            channel,
            checkpoint,
            self._config.max_events_per_poll,
            event_ids=self._mapper.event_ids(channel),
        )
        for raw in raw_events:
            stats.read += 1
            if not self._handle(channel, raw, stats):
                return False
        return True

    def _initial_checkpoint(self, channel: str) -> int:
        if self._start_from_oldest:
            oldest = self._source.oldest_record_id(channel)
            logger.info("%s: reading all events from the start.", channel)
            return oldest - 1 if oldest else 0
        minutes = self._config.initial_backfill_minutes
        if minutes > 0:
            first = self._source.first_record_id_since(channel, minutes)
            if first is not None:
                logger.info(
                    "%s: first run; collecting events from the last %d minutes (from record %d).",
                    channel,
                    minutes,
                    first,
                )
                return first - 1
        newest = self._source.newest_record_id(channel) or 0
        logger.info(
            "%s: first run; starting after record %d. Older events are not collected.",
            channel,
            newest,
        )
        return newest

    def _check_continuity(self, channel: str, checkpoint: int) -> int:
        newest = self._source.newest_record_id(channel)
        if checkpoint > 0 and (newest is None or newest < checkpoint):
            logger.warning(
                "%s: the log's newest record (%s) is older than the checkpoint (%d), so the "
                "log was cleared. Collecting the new log from its start.",
                channel,
                newest,
                checkpoint,
            )
            self._checkpoints[channel] = 0
            return 0
        oldest = self._source.oldest_record_id(channel)
        if checkpoint > 0 and oldest is not None and oldest > checkpoint + 1:
            logger.warning(
                "%s: records %d to %d were overwritten before they could be collected "
                "(the log is full and wrapped around). Continuing from record %d.",
                channel,
                checkpoint + 1,
                oldest - 1,
                oldest,
            )
        return checkpoint

    def _handle(self, channel: str, raw: RawEvent, stats: PollStats) -> bool:
        try:
            event = parse_event_xml(raw.xml)
        except EventParseError as exc:
            record_id = record_id_hint(raw.xml)
            stats.unparsed += 1
            logger.warning(
                "%s: skipping unreadable record %s (%s).", channel, record_id or "?", exc
            )
            if record_id is not None:
                self._advance(channel, record_id)
            return True

        if not self._mapper.select(channel, event):
            stats.filtered += 1
            self._advance(channel, event.record_id)
            return True

        key = (channel, event.record_id)
        payloads, start = self._pending.pop(key, (None, 0))
        if payloads is None:
            payloads = self._valid_payloads(channel, event, raw.message)
            if not payloads:
                stats.rejected += 1
                self._advance(channel, event.record_id)
                return True

        for index in range(start, len(payloads)):
            payload = payloads[index]
            result = self._send(payload)
            if result.outcome is Delivery.RETRY:
                self._pending[key] = (payloads, index)
                self._pause_sending(channel, event, result.detail)
                return False
            if result.outcome is Delivery.REJECTED:
                stats.rejected += 1
                logger.warning(
                    "%s: gateway rejected record %d (event %d, %s): %s. Skipping it.",
                    channel,
                    event.record_id,
                    event.event_id,
                    payload["event_type"],
                    result.detail.rstrip("."),
                )
            else:
                stats.delivered += 1
                self._retry_delay = self._config.retry_initial_seconds
                logger.info(
                    "%s: record %d (event %d, %s) %s.",
                    channel,
                    event.record_id,
                    event.event_id,
                    payload["event_type"],
                    _where(result),
                )
        self._advance(channel, event.record_id)
        return True

    def _valid_payloads(
        self, channel: str, event: WindowsEvent, message: str | None
    ) -> list[dict[str, Any]]:
        valid = []
        for payload in self._mapper.to_payloads(event, message):
            try:
                SecurityEvent.model_validate(payload)
            except ValidationError as exc:
                problems = ", ".join(sorted({str(error["type"]) for error in exc.errors()}))
                logger.warning(
                    "%s: skipping %s from record %d (event %d): it does not fit the ADIS "
                    "schema (%s).",
                    channel,
                    payload.get("event_type", "payload"),
                    event.record_id,
                    event.event_id,
                    problems,
                )
                continue
            valid.append(payload)
        return valid

    def _pause_sending(self, channel: str, event: WindowsEvent, detail: str) -> None:
        delay = self._retry_delay
        self._gateway_retry_at = self._clock() + delay
        self._retry_delay = min(delay * 2, self._config.retry_max_seconds)
        logger.warning(
            "%s: record %d (event %d) was not delivered: %s. Retrying from this record in %gs.",
            channel,
            event.record_id,
            event.event_id,
            detail.rstrip("."),
            delay,
        )

    def _advance(self, channel: str, record_id: int) -> None:
        self._checkpoints[channel] = max(self._checkpoints.get(channel, 0), record_id)

    def _save(self) -> None:
        if self._store is None:
            return
        try:
            self._store.save(self._checkpoints)
        except OSError as exc:
            logger.error(
                "Could not save the checkpoint to %s (%s). After a restart some events may be "
                "sent again (with the same event_uid).",
                self._store.path,
                exc,
            )


def _where(result: DeliveryResult) -> str:
    kafka = result.kafka
    if kafka:
        return (
            f"published to Kafka topic {kafka.get('topic')}, partition {kafka.get('partition')}, "
            f"offset {kafka.get('offset')}"
        )
    return result.detail
