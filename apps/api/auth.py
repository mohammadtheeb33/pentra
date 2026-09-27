"""Ingestion client authentication: bearer tokens from ``API_INGEST_TOKENS``.

This is deliberately minimal and replaceable (see ARCHITECTURE.md OD-16): each client
holds a random token, and the server keeps only SHA-256 digests in memory. Tokens are
never logged.
"""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final
from uuid import UUID

from fastapi.security import HTTPBearer

bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="IngestToken",
    description="Per-client ingestion token from API_INGEST_TOKENS.",
)


AGENT_CLIENT_PREFIX: Final = "agent-"


@dataclass(frozen=True, slots=True)
class IngestClient:
    """An authenticated ingestion client.

    A client id of the form ``agent-<uuid>`` is **bound** to that agent: every event it
    submits must carry ``agent_id`` equal to the UUID, so one agent's token cannot write
    (or pre-empt the event ids of) another agent's telemetry.
    """

    client_id: str

    @property
    def bound_agent_id(self) -> UUID | None:
        """The agent this client may speak for, or ``None`` for unbound clients."""
        if not self.client_id.startswith(AGENT_CLIENT_PREFIX):
            return None
        try:
            return UUID(self.client_id.removeprefix(AGENT_CLIENT_PREFIX))
        except ValueError:
            return None


class TokenAuthenticator:
    """Resolves bearer tokens to clients."""

    def __init__(self, credentials: Mapping[str, str]) -> None:
        """Index ``{client_id: token}`` by token digest; the tokens are not retained."""
        self._clients = {_digest(token): client for client, token in credentials.items()}

    def authenticate(self, token: str) -> IngestClient | None:
        """The client owning ``token``, or ``None``."""
        client_id = self._clients.get(_digest(token))
        return None if client_id is None else IngestClient(client_id)


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()
