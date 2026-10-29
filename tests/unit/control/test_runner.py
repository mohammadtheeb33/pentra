"""The control worker's process runner streams output and honors cancel and timeout."""

import os
import sys
from pathlib import Path

from apps.control_worker.runner import run_process


async def run(
    code: str, *, cancel_after: int | None = None, limit: float = 30
) -> tuple[object, str]:
    chunks: list[str] = []
    checks = 0

    async def output(chunk: str) -> None:
        chunks.append(chunk)

    async def should_cancel() -> bool:
        nonlocal checks
        checks += 1
        return cancel_after is not None and checks >= cancel_after

    outcome = await run_process(
        [sys.executable, "-c", code],
        cwd=Path.cwd(),
        env=os.environ,
        timeout_seconds=limit,
        on_output=output,
        should_cancel=should_cancel,
        poll_seconds=0.2,
    )
    return outcome, "".join(chunks)


async def test_output_is_captured_and_exit_status_reported() -> None:
    outcome, text = await run("print('trained 42 vectors'); import sys; sys.exit(0)")
    assert outcome.succeeded  # type: ignore[attr-defined]
    assert "trained 42 vectors" in text
    failed, _ = await run("import sys; sys.exit(3)")
    assert failed.returncode == 3  # type: ignore[attr-defined]
    assert not failed.succeeded  # type: ignore[attr-defined]


async def test_secrets_echoed_by_a_tool_are_redacted() -> None:
    _, text = await run("print('postgresql://user:hunter2-secret@db.example:5432/adis')")
    assert "hunter2-secret" not in text


async def test_cancellation_and_timeout_stop_the_process() -> None:
    cancelled, _ = await run("import time; time.sleep(60)", cancel_after=2)
    assert cancelled.cancelled  # type: ignore[attr-defined]
    timed_out, _ = await run("import time; time.sleep(60)", limit=0.6)
    assert timed_out.timed_out  # type: ignore[attr-defined]
