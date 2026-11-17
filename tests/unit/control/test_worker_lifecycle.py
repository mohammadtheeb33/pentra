"""The control worker runs detection lifecycle jobs in the runtime image (Step 2.12)."""

import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest

from apps.control_worker.runner import RunOutcome
from apps.control_worker.worker import JobFailedError
from tests.unit.control.test_worker_loop import _worker

NETWORK = str(uuid4())


def _fake_run(
    jobs: Path, report: dict[str, Any] | None, *, fail: bool, seen: list[list[str]]
) -> Callable[..., Awaitable[RunOutcome]]:
    """``_run`` that records the command and writes ``report`` where the job's would be."""

    async def run(job_id: UUID, argv: list[str], *, limit_seconds: float) -> RunOutcome:
        seen.append(argv)
        assert argv[argv.index("--report") + 1] == f"/jobs/{job_id}/report.json"
        if report is not None:
            (jobs / str(job_id) / "report.json").write_text(json.dumps(report), encoding="utf-8")
        if fail:
            raise JobFailedError("command exited with status 2; see the output")
        return RunOutcome(returncode=0)

    return run


@pytest.mark.parametrize("fail", [False, True])
async def test_a_lifecycle_job_runs_in_the_runtime_and_keeps_its_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    worker = _worker(tmp_path, monkeypatch)
    seen: list[list[str]] = []
    report = (
        {"ok": False, "error": "BASELINE_NOT_REPRESENTATIVE (SLOT_LOSS)", "report": {"x": 1}}
        if fail
        else {"ok": True, "bundle_id": "b"}
    )
    jobs = worker.settings.work_dir / "jobs"
    monkeypatch.setattr(worker, "_run", _fake_run(jobs, report, fail=fail, seen=seen))
    job_id = uuid4()
    params = {"network_id": NETWORK, "mode": "shadow"}
    if fail:
        with pytest.raises(JobFailedError) as failure:
            await worker.execute(
                job_id, "set_detection_mode", params, actor="admin", reason="back to shadow"
            )
        assert str(failure.value) == "BASELINE_NOT_REPRESENTATIVE (SLOT_LOSS)"
        assert failure.value.result == report
    else:
        assert (
            await worker.execute(
                job_id, "set_detection_mode", params, actor="admin", reason="back to shadow"
            )
            == report
        )
    job = json.loads(
        (worker.settings.work_dir / "jobs" / str(job_id) / "job.json").read_text(encoding="utf-8")
    )
    assert job == {
        "kind": "set_detection_mode",
        "params": params,
        "actor": "admin",
        "reason": "back to shadow",
    }
    assert "ml.training.network_lifecycle" in seen[0]
    assert worker.settings.control_runtime_service in seen[0]


async def test_a_crash_without_a_report_stays_a_plain_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = _worker(tmp_path, monkeypatch)
    jobs = worker.settings.work_dir / "jobs"
    monkeypatch.setattr(worker, "_run", _fake_run(jobs, None, fail=True, seen=[]))
    with pytest.raises(JobFailedError) as failure:
        await worker.execute(
            uuid4(), "monitor_detection", {"network_id": NETWORK}, actor="a", reason="scheduled"
        )
    assert failure.value.result is None
