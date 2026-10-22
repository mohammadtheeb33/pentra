"""Persistent read positions, so a restarted collector neither repeats nor skips events."""

import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger(__name__)

_FORMAT_VERSION = 1


class CheckpointStore:
    """JSON file holding the last handled record ID of every channel.

    Writes go to a temporary file that then replaces the real one, so a crash never leaves
    a half-written checkpoint behind.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, int]:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        try:
            channels = json.loads(text)["channels"]
            record_ids = {str(name): int(entry["record_id"]) for name, entry in channels.items()}
            if any(record_id < 0 for record_id in record_ids.values()):
                raise ValueError("negative record_id")
            return record_ids
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            backup = self.path.with_name(self.path.name + ".corrupt")
            os.replace(self.path, backup)
            logger.error(
                "Checkpoint file %s is unreadable (%s). Moved it to %s; collection restarts "
                "from the newest events.",
                self.path,
                exc,
                backup,
            )
            return {}

    def save(self, record_ids: dict[str, int]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        updated_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        data = {
            "version": _FORMAT_VERSION,
            "channels": {
                name: {"record_id": record_id, "updated_at": updated_at}
                for name, record_id in sorted(record_ids.items())
            },
        }
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)
