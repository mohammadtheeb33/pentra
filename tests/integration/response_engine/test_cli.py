"""The operator commands, run as real processes: ``python -m apps.response_engine ...``.

Each command's stdout is its JSON result alone (it can be piped), its log lines go to
stderr, and the exit code says whether it was refused.
"""

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from packages.database import Database
from tests.integration.response_engine.support import (
    FaultyLab,
    audit_events,
    build_engine,
    lab_settings,
    make_decision,
    response_for,
)

pytestmark = pytest.mark.integration


async def cli(*arguments: str) -> tuple[int, str, str]:
    """Run one command with production logging (JSON at INFO); exit code, stdout, stderr."""
    environment = {
        **os.environ,
        "LOG_LEVEL": "INFO",
        "RESPONSE_OPERATORS": '{"alice": "analyst", "victor": "viewer"}',
    }
    # The current directory is the fixture's temporary one: no developer .env is read.
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "apps.response_engine",
        *arguments,
        env=environment,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(process.communicate(), timeout=60)
    assert process.returncode is not None
    return process.returncode, out.decode(), err.decode()


def json_lines(text: str) -> list[dict[str, Any]]:
    """Every non-empty line, parsed (the log stream)."""
    return [json.loads(line) for line in text.splitlines() if line.strip()]


async def test_operator_commands_print_only_their_result(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    await build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab()).run_once()
    response = await response_for(migrated_database, decision.decision_id)

    code, out, err = await cli("list", "--status", "pending_approval")
    assert code == 0
    listed = json.loads(out)  # the whole of stdout is one JSON document
    assert [item["response_id"] for item in listed] == [str(response.id)]
    assert "database engine created" in {line["message"] for line in json_lines(err)}

    code, out, _ = await cli("show", str(response.id))
    assert code == 0
    shown = json.loads(out)
    assert (shown["status"], shown["lineage"]["decision_id"]) == (
        "pending_approval",
        str(decision.decision_id),
    )
    assert [entry["event"] for entry in shown["audit"]][:2] == [
        "response.requested",
        "response.validated",
    ]


async def test_operator_decisions_through_the_cli(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    await build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab()).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    reason = "Lab drill reviewed in the runbook"

    code, out, err = await cli("approve", str(response.id), "--actor", "victor", "--reason", reason)
    assert (code, out) == (1, "")  # refused: a viewer cannot approve
    refusal = [line for line in json_lines(err) if line["message"] == "response command refused"]
    assert refusal
    assert "responses:approve" in str(refusal[0]["reason"])

    code, out, _ = await cli("approve", str(response.id), "--actor", "alice", "--reason", reason)
    assert code == 0
    assert json.loads(out) == {"id": str(response.id), "status": "approved"}
    assert (await response_for(migrated_database, decision.decision_id)).approved_by == "alice"

    code, out, _ = await cli("cancel", str(response.id), "--actor", "alice", "--reason", reason)
    assert code == 0
    assert json.loads(out)["status"] == "cancelled"
    events = await audit_events(migrated_database, response.id)
    assert events[-4:] == [
        "approval.requested",
        "authorization.denied",
        "approval.approved",
        "response.cancelled",
    ]
