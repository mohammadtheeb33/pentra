"""Run one child process for a job: stream its output, honor cancellation and a timeout.

Commands are argument vectors (never a shell string), so no request parameter can be
interpreted by a shell. Output is redacted before it is stored, in case a tool echoes a
credential.
"""

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from packages.observability.redaction import redact_text

OutputSink = Callable[[str], Awaitable[None]]
CancelCheck = Callable[[], Awaitable[bool]]
TERMINATE_GRACE_SECONDS = 10.0


@dataclass(frozen=True, slots=True)
class RunOutcome:
    """How a child process ended."""

    returncode: int | None
    cancelled: bool = False
    timed_out: bool = False

    @property
    def succeeded(self) -> bool:
        """Exited by itself with status 0."""
        return self.returncode == 0 and not self.cancelled and not self.timed_out


async def run_process(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout_seconds: float,
    on_output: OutputSink,
    should_cancel: CancelCheck,
    poll_seconds: float = 2.0,
) -> RunOutcome:
    """Run ``argv`` to completion, flushing its output every ``poll_seconds``."""
    process = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd),
        env=dict(env),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    pending: list[str] = []

    async def read() -> None:
        assert process.stdout is not None  # noqa: S101 - PIPE was requested above
        async for raw in process.stdout:
            pending.append(raw.decode("utf-8", errors="replace"))

    reader = asyncio.create_task(read())

    async def flush() -> None:
        if pending:
            chunk = "".join(pending)
            pending.clear()
            await on_output(redact_text(chunk))

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    cancelled = timed_out = False
    try:
        while True:
            try:
                await asyncio.wait_for(asyncio.shield(process.wait()), timeout=poll_seconds)
                break
            except TimeoutError:
                pass
            await flush()
            if await should_cancel():
                cancelled = True
                break
            if loop.time() >= deadline:
                timed_out = True
                break
        if cancelled or timed_out:
            await stop_process(process)
    finally:
        with contextlib.suppress(asyncio.TimeoutError, asyncio.CancelledError):
            await asyncio.wait_for(reader, timeout=5)
        await flush()
    return RunOutcome(process.returncode, cancelled=cancelled, timed_out=timed_out)


async def stop_process(process: asyncio.subprocess.Process) -> None:
    """Terminate, then kill after a grace period."""
    if process.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        process.terminate()
    try:
        await asyncio.wait_for(process.wait(), timeout=TERMINATE_GRACE_SECONDS)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        await process.wait()
