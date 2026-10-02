"""The response engine worker: lifecycle, configuration audit, health and metrics."""

import asyncio
import contextlib
import json
import logging
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from apps.response_engine.service import ResponseService, default_lab
from packages.database import Database
from packages.database.models import AuditLogRecord
from packages.observability import JsonFormatter
from tests.integration.response_engine.support import (
    RecordingNotifier,
    engine_settings,
    lab_settings,
    make_decision,
    response_for,
)
from tests.unit.log_capture import JsonLogCapture

pytestmark = pytest.mark.integration
WAIT_SECONDS = 30.0


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


async def _get(port: int, path: str) -> tuple[int, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(f"GET {path} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
        await writer.drain()
        raw = await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    head, _, body = raw.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), body


@pytest.fixture
def info_logs() -> Iterator[JsonLogCapture]:
    """Production logging: JSON lines at INFO (the default ``LOG_LEVEL``).

    pytest leaves the root logger at WARNING, so a log call that fails only when its level
    is enabled (an ``extra`` key that clashes with a ``LogRecord`` attribute raises
    ``KeyError``) would pass unnoticed without this (ADIS-P4-001).
    """
    capture = JsonLogCapture()
    handler = logging.StreamHandler(capture.stream)
    handler.setFormatter(JsonFormatter(service="adis-test", environment="test"))
    root = logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    try:
        yield capture
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


async def test_the_worker_serves_health_readiness_and_metrics(
    migrated_database: Database, info_logs: JsonLogCapture
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    port = _free_port()
    settings = engine_settings(
        response_engine_health_port=port, response_engine_poll_interval_seconds=0.05
    )
    service = ResponseService.from_settings(
        settings, migrated_database, notifier=RecordingNotifier()
    )
    stop = asyncio.Event()
    task = asyncio.create_task(service.run(stop))
    ready: tuple[int, bytes] = (0, b"")
    try:
        async with asyncio.timeout(WAIT_SECONDS):
            while True:
                assert not task.done(), "the response engine stopped"
                with contextlib.suppress(OSError):
                    ready = await _get(port, "/ready")
                    if ready[0] == 200:
                        break
                await asyncio.sleep(0.05)
            while True:
                assert not task.done(), "the response engine stopped"
                response = await response_for(migrated_database, decision.decision_id)
                if response.status == "successful":
                    break
                await asyncio.sleep(0.05)
            # The cycle that did the work logs its summary once it returns.
            while not info_logs.with_message("response engine cycle"):
                assert not task.done(), "the response engine stopped after a productive cycle"
                await asyncio.sleep(0.05)
        await asyncio.sleep(0.2)  # a few more (idle) cycles
        assert not task.done(), "the response engine stopped after a productive cycle"
        health = await _get(port, "/health")
        page = await _get(port, "/metrics")
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=WAIT_SECONDS)

    assert health == (200, b'{"status":"ok"}')
    body: dict[str, Any] = json.loads(ready[1])
    assert (body["status"], body["database"], body["dry_run"], body["lab_mode"]) == (
        "ready",
        True,
        True,
        False,
    )
    assert page[0] == 200
    assert b"adis_response_dry_run 1.0" in page[1]
    assert b'adis_response_created_total{action="alert"} 1.0' in page[1]
    assert b'adis_response_transitions_total{action="alert",status="successful"} 1.0' in page[1]
    async with migrated_database.session() as session:
        configuration = list(
            (
                await session.execute(
                    select(AuditLogRecord).where(AuditLogRecord.event_type == "config.loaded")
                )
            ).scalars()
        )
    assert len(configuration) == 1
    assert configuration[0].resource_id == body["config_version"]
    cycle = info_logs.with_message("response engine cycle")[0]
    assert (cycle["responses_created"], cycle["succeeded"]) == (1, 1)
    with pytest.raises(ConnectionRefusedError):  # the listener closes with the worker
        await _get(port, "/health")


async def test_the_lab_controller_exists_only_in_lab_mode(tmp_path: Path) -> None:
    assert default_lab(engine_settings()) is None
    lab = default_lab(lab_settings(tmp_path))
    assert lab is not None
    assert lab.name == "simulated"
    # It knows the allowlisted targets only.
    assert (await lab.describe("lab-host-01")).controls == ()


async def test_a_stop_before_start_returns_at_once(migrated_database: Database) -> None:
    stop = asyncio.Event()
    stop.set()
    service = ResponseService.from_settings(
        engine_settings(response_engine_health_port=0), migrated_database
    )
    await asyncio.wait_for(service.run(stop), timeout=5)
