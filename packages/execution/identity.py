"""Deterministic identities: the same decision always yields the same response.

- ``response_id = uuid5(decision_id/generation)``: a re-scan, a retry or a second worker
  finds the existing response (UNIQUE ``(decision_id, generation)``).
- ``idempotency_key = sha256(decision_id | action | target | generation)`` (UNIQUE): a
  duplicate request for the same decision, action and target collides on it.
- ``execution_id`` names the lab control a response creates; the controller's ``apply``
  and ``remove`` are idempotent on it, which makes crash recovery possible.
- Effect records (defensive event, alert, notification, monitoring request) have ids
  derived from the response, so a repeated effect inserts nothing.

``generation`` is 1 for the response the engine creates from a decision; a deliberate
re-request of the same decision (not offered yet) would take the next generation.
"""

import hashlib
from typing import Final
from uuid import UUID, uuid5

from packages.execution.contracts import ActionType, EffectName, ResponseTarget

RESPONSE_NAMESPACE: Final = UUID("5d1f6c2a-93b4-4e70-8a2d-0c7e9b14f6a3")
FIRST_GENERATION: Final = 1


def response_id(decision_id: UUID, generation: int = FIRST_GENERATION) -> UUID:
    """The response of a decision (one per generation)."""
    if generation < FIRST_GENERATION:
        raise ValueError("generations start at 1")
    return uuid5(RESPONSE_NAMESPACE, f"{decision_id}/{generation}")


def idempotency_key(
    decision_id: UUID,
    action: ActionType,
    target: ResponseTarget,
    generation: int = FIRST_GENERATION,
) -> str:
    """The idempotency key of a response request (64 hex characters)."""
    material = f"{decision_id}|{action}|{target.key}|{generation}"
    return hashlib.sha256(material.encode()).hexdigest()


def execution_id(response: UUID) -> str:
    """The id of the lab control a response creates."""
    return f"adis-response-{response}"


def effect_record_id(response: UUID, effect: EffectName) -> UUID:
    """The id of the record an internal effect writes for a response."""
    return uuid5(RESPONSE_NAMESPACE, f"{response}/{effect}")


def notification_id(response: UUID, kind: str, provider: str) -> UUID:
    """The id of one notification (one per response, kind and provider)."""
    return uuid5(RESPONSE_NAMESPACE, f"{response}/notification/{kind}/{provider}")
