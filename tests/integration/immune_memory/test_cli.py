"""The immune memory commands, run as real processes: ``python -m apps.immune_engine memory``.

Each command's stdout is its JSON result alone and its log lines go to stderr. ``rebuild``
reports drift between an aggregate and its evidence without changing anything, and
repairs it (one revision later, audited) only with ``--apply``.
"""

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text

from packages.database import Database
from packages.database.models import AuditLogRecord
from packages.threats import ThreatStatus
from tests.integration.immune_memory.test_learning import HOSTS, contain, memory_of
from tests.integration.response_engine.support import FaultyLab, set_threat_status

pytestmark = pytest.mark.integration


async def memory_cli(*arguments: str) -> tuple[int, Any, str]:
    """Run ``memory <arguments>``; exit code, parsed stdout (or ``None``), stderr."""
    environment = {
        **os.environ,
        "LOG_LEVEL": "INFO",
        "IMMUNE_MEMORY_SETTLE_SECONDS": "0",
        "IMMUNE_MEMORY_CACHE_ENABLED": "false",
        "RESPONSE_OPERATORS": '{"olivia": "admin", "alice": "analyst"}',
    }
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "apps.immune_engine",
        "memory",
        *arguments,
        env=environment,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(process.communicate(), timeout=120)
    assert process.returncode is not None
    return process.returncode, json.loads(out) if out.strip() else None, err.decode()


async def test_learn_rebuild_and_show(migrated_database: Database, tmp_path: Path) -> None:
    item = await contain(migrated_database, tmp_path, FaultyLab(HOSTS), host=HOSTS[0])
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)

    code, learned, err = await memory_cli("learn")
    assert code == 0
    assert (learned["evaluated"], learned["learned"], learned["errors"]) == (1, 1, 0)
    logs = [json.loads(line) for line in err.splitlines() if line.strip()]
    assert any(line.get("action") == "memory_learned" for line in logs)

    code, report, _ = await memory_cli("rebuild")
    assert code == 0
    assert report == {"applied": False, "memories": 1, "consistent": 1, "differences": []}

    # Drift the aggregate behind the learner's back (a valid row, a wrong count).
    async with migrated_database.transaction() as session:
        await session.execute(
            text("UPDATE adis.immune_memory SET block_successes = 0, revision = revision + 1")
        )
    code, report, _ = await memory_cli("rebuild")
    assert code == 0
    assert (report["consistent"], len(report["differences"])) == (0, 1)
    (difference,) = report["differences"]
    assert difference["stored"]["actions"]["block"] == {"samples": 1, "successes": 0}
    assert difference["recomputed"]["actions"]["block"] == {"samples": 1, "successes": 1}
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert memory.revision == 2  # a report changes nothing

    # A correction is an operator's decision (ADIS-P45-008): who, why, and allowed to.
    code, out, _ = await memory_cli("rebuild", "--apply")
    assert (code, out) == (2, None)  # refused before anything runs
    for actor in ("alice", "mallory"):  # an analyst; someone unknown
        code, out, err = await memory_cli(
            "rebuild", "--apply", "--actor", actor, "--reason", "Drift found during the audit"
        )
        assert (code, out) == (1, None)
        assert "memory_command_failed" in err
    unchanged = await memory_of(migrated_database, item.threat_id)
    assert unchanged is not None
    assert unchanged.revision == 2
    code, report, _ = await memory_cli(
        "rebuild", "--apply", "--actor", "olivia", "--reason", "Drift found during the audit"
    )
    assert code == 0
    assert report["applied"] is True
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert memory.revision == 3
    assert memory.aggregate.actions["block"].successes == 1
    async with migrated_database.session() as session:
        rebuilt = [
            (row.actor_type, row.actor_id, row.event_metadata["reason"])
            for row in (
                await session.execute(
                    select(AuditLogRecord).where(AuditLogRecord.event_type == "memory.rebuilt")
                )
            ).scalars()
        ]
    assert rebuilt == [("operator", "olivia", "Drift found during the audit")]
    code, report, _ = await memory_cli("rebuild")
    assert (code, report["consistent"]) == (0, 1)

    code, shown, _ = await memory_cli("show", "--threat", str(item.threat_id))
    assert code == 0
    assert shown["memory"]["revision"] == 3
    assert shown["threats"] == [str(item.threat_id)]
    (encounter,) = shown["encounters"]
    assert (encounter["action"], encounter["action_outcome"], encounter["action_success"]) == (
        "block",
        "verified_success",
        True,
    )
    code, by_digest, _ = await memory_cli("show", "--fingerprint", shown["fingerprint"]["value"])
    assert (code, by_digest["memory"]) == (0, shown["memory"])


async def test_bad_targets_are_refused(migrated_database: Database) -> None:
    code, out, err = await memory_cli("show", "--fingerprint", "not-a-digest")
    assert (code, out) == (1, None)
    assert "memory_command_failed" in err
    code, out, _ = await memory_cli("show", "--threat", "00000000-0000-0000-0000-000000000001")
    assert (code, out) == (1, None)
