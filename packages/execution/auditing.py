"""Audit entries about responses, built the same way by the engine and operator commands."""

from collections.abc import Mapping
from typing import Any, Protocol
from uuid import UUID

from packages.security.audit import AuditEntry, AuditEventType, AuditResourceType
from packages.security.authorization import Principal


class ResponseView(Protocol):
    """The fields of a stored response an audit entry refers to."""

    @property
    def id(self) -> UUID:
        """The response id."""

    @property
    def decision_id(self) -> UUID:
        """The decision it answers."""

    @property
    def threat_id(self) -> UUID | None:
        """The threat it belongs to, if any."""

    @property
    def host_id(self) -> str:
        """The host (and target)."""

    @property
    def trace_id(self) -> str:
        """The trace of the request that started the chain."""


def response_entry(
    event_type: AuditEventType,
    response: ResponseView,
    principal: Principal,
    *,
    config_version: str | None,
    before: str | None = None,
    after: str | None = None,
    metadata: Mapping[str, Any] | None = None,
    resource_type: AuditResourceType = "response",
    resource_id: str | None = None,
) -> AuditEntry:
    """An entry about ``response``, with its lineage ids and the status change, if any."""
    return AuditEntry(
        event_type=event_type,
        actor_type=principal.actor_type,
        actor_id=principal.actor_id,
        resource_type=resource_type,
        resource_id=resource_id or str(response.id),
        trace_id=response.trace_id,
        threat_id=response.threat_id,
        decision_id=response.decision_id,
        response_id=response.id,
        host_id=response.host_id,
        before_state=None if before is None else {"status": before},
        after_state=None if after is None else {"status": after},
        metadata=dict(metadata or {}),
        config_version=config_version,
    )
