"""Opaque keyset cursors for threat pages and a threat's event pages."""

import base64
import binascii
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Self
from uuid import UUID

MAX_CURSOR_LENGTH: Final = 256


class InvalidCursorError(ValueError):
    """A cursor that this service did not issue (or that was altered)."""


@dataclass(frozen=True, slots=True)
class PageCursor:
    """The position after the last row of a page: its sort time and id.

    Threat pages sort on ``(last_seen, id)``; event pages on ``(timestamp, id)``. Keyset
    positions keep every page equally cheap, and rows written meanwhile never shift a
    page. The encoded form is opaque to clients.
    """

    at: datetime
    id: UUID

    def __post_init__(self) -> None:
        if self.at.tzinfo is None:
            raise ValueError("cursor times must be timezone-aware")

    def encode(self) -> str:
        """The URL-safe string a client passes back."""
        raw = json.dumps({"at": self.at.isoformat(), "id": str(self.id)}, separators=(",", ":"))
        return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")

    @classmethod
    def decode(cls, text: str) -> Self:
        """Parse :meth:`encode` output.

        Raises:
            InvalidCursorError: When ``text`` is not a cursor this service issued.
        """
        if not text or len(text) > MAX_CURSOR_LENGTH:
            raise InvalidCursorError("invalid cursor")
        try:
            raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
            data = json.loads(raw)
            if not isinstance(data, dict) or set(data) != {"at", "id"}:
                raise InvalidCursorError("invalid cursor")
            return cls(at=datetime.fromisoformat(data["at"]), id=UUID(data["id"]))
        except (binascii.Error, UnicodeDecodeError, TypeError, ValueError):
            raise InvalidCursorError("invalid cursor") from None
