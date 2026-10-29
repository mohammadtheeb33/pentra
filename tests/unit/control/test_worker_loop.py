"""A briefly unreachable database pauses the control worker; it never ends it."""

import asyncio
import contextlib
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr

from apps.control_worker import worker as worker_module
from apps.control_worker.settings import ControlWorkerSettings
from apps.control_worker.worker import ControlWorker


class FakeDatabase:
    """Transactions that hold nothing."""

    @contextlib.asynccontextmanager
    async def transaction(self) -> AsyncIterator[object]:
        yield object()


class FakeRepository:
    """Only what the worker calls at start."""

    def __init__(self, session: object) -> None:
        self.session = session

    async def fail_abandoned(self, worker_id: str) -> int:
        return 0


def _worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ControlWorker:
    settings = ControlWorkerSettings.model_validate(
        {
            "supabase_db_url": SecretStr("postgresql+asyncpg://adis:unused@127.0.0.1:1/adis"),
            "db_ssl_mode": "disable",
            "control_worker_id": "control-unit",
            "control_work_dir": tmp_path,
            "control_poll_seconds": 0.01,
        }
    )
    monkeypatch.setattr(worker_module, "ControlRepository", FakeRepository)
    worker = ControlWorker(settings, FakeDatabase())  # type: ignore[arg-type]

    async def nothing() -> None:
        return None

    monkeypatch.setattr(worker, "restore_sensors", nothing)
    monkeypatch.setattr(worker, "heartbeat", nothing)
    monkeypatch.setattr(worker.sensors, "stop_all", nothing)
    return worker


async def test_the_job_loop_survives_a_database_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = _worker(tmp_path, monkeypatch)
    stop = asyncio.Event()
    calls = 0

    async def flaky_run_next() -> bool:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise TimeoutError
        stop.set()
        return False

    monkeypatch.setattr(worker, "run_next", flaky_run_next)
    await asyncio.wait_for(worker.run(stop), timeout=5)
    assert calls == 2


async def test_a_finished_job_is_recorded_after_a_failed_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = _worker(tmp_path, monkeypatch)
    job_id = uuid4()
    recorded: list[tuple[UUID, str]] = []

    class ClaimingRepository(FakeRepository):
        async def claim_next(self, worker_id: str) -> SimpleNamespace:
            return SimpleNamespace(
                id=job_id, kind="stop_sensor", params={}, requested_by="admin", reason="unit test"
            )

        async def audit(self, **_: object) -> None:
            return None

    async def execute(*_: object, **__: object) -> dict[str, Any]:
        return {"ok": True}

    async def record_finish(
        finished: UUID, kind: str, status: str, result: object, error: str | None
    ) -> None:
        if not recorded:
            recorded.append((finished, "lost"))
            raise TimeoutError
        recorded.append((finished, status))

    monkeypatch.setattr(worker_module, "ControlRepository", ClaimingRepository)
    monkeypatch.setattr(worker, "execute", execute)
    monkeypatch.setattr(worker, "_record_finish", record_finish)
    assert await worker.run_next() is True
    assert recorded == [(job_id, "lost"), (job_id, "succeeded")]
