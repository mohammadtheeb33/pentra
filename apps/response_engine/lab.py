"""The lab controller: the only infrastructure a high-impact action can change.

``LabController`` is the adapter protocol for the four high-impact actions (rate limit,
block, isolation, honeypot). Its mutating methods require a
:class:`~packages.execution.safety.MutationPermit` naming the same action, target,
execution id and purpose, which only the central safety gate can issue; a missing or
mismatching permit is refused. ``apply`` and ``remove`` are idempotent on the execution
id, so a retry or a recovery after a crash never applies a control twice.

``SimulatedLabController`` models a lab's network controls as data. It knows only its
inventory (the allowlisted lab targets), persists its state atomically to a JSON file, and
never runs a command, opens a socket or starts a container. What a control means in the
lab is documented in docs/RESPONSE_ENGINE.md §5.5; a controller for a real isolated lab
would implement the same protocol and inherit every gate.
"""

import asyncio
import json
import os
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal, Protocol

from pydantic import BaseModel, ConfigDict, JsonValue

from packages.execution.errors import (
    IntegrityError,
    PermanentActionError,
    TransientInfrastructureError,
)
from packages.execution.safety import MutationPermit

ControlAction = Literal["rate_limit", "deploy_honeypot", "block", "isolate"]
CONTROL_ACTIONS: Final[tuple[ControlAction, ...]] = (
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
)
STATE_VERSION: Final = 1


class LabUnavailableError(TransientInfrastructureError):
    """The lab controller cannot be reached or did not answer in time."""


class UnknownLabTargetError(PermanentActionError):
    """The target is not part of the lab's inventory."""


class LabControl(BaseModel):
    """One control a response placed on a lab target."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    execution_id: str
    action: ControlAction
    target_id: str
    parameters: dict[str, JsonValue]
    status: Literal["applied", "partial"]
    applied_at: datetime
    expires_at: datetime | None = None

    def active(self, now: datetime) -> bool:
        """Whether the control is in force at ``now`` (a temporary block lapses)."""
        return self.status == "applied" and (self.expires_at is None or self.expires_at > now)


class TargetState(BaseModel):
    """What the lab observes on one target: the controls in force on it."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    target_id: str
    observed_at: datetime
    controls: tuple[LabControl, ...]

    def facet(self, action: ControlAction) -> list[str]:
        """The execution ids of the active controls of ``action`` (the pre-state unit)."""
        return sorted(
            control.execution_id
            for control in self.controls
            if control.action == action and control.active(self.observed_at)
        )

    def summary(self) -> dict[str, JsonValue]:
        """The observable effect of every active control, for evidence and alerts."""
        active = [c for c in self.controls if c.active(self.observed_at)]
        honeypots: list[JsonValue] = [
            *sorted(
                str(c.parameters.get("template")) for c in active if c.action == "deploy_honeypot"
            )
        ]
        limits = [
            limit
            for c in active
            if c.action == "rate_limit"
            and isinstance(limit := c.parameters.get("limit_per_minute"), int)
        ]
        return {
            "target_id": self.target_id,
            "rate_limit_per_minute": min(limits) if limits else None,
            "inbound_blocked": any(c.action == "block" for c in active),
            "isolated": any(c.action == "isolate" for c in active),
            "honeypots": honeypots,
            "controls": len(active),
        }


class LabController(Protocol):
    """Adapter protocol of a lab (see the module documentation)."""

    @property
    def name(self) -> str:
        """The controller's name, recorded with every result."""

    async def describe(self, target_id: str) -> TargetState:
        """The target's current state.

        Raises:
            UnknownLabTargetError: The target is not in the lab.
            LabUnavailableError: The lab cannot answer now.
        """

    async def apply(
        self,
        permit: MutationPermit,
        *,
        action: ControlAction,
        target_id: str,
        execution_id: str,
        parameters: dict[str, JsonValue],
    ) -> LabControl:
        """Place a control (idempotent on ``execution_id``); refuses without a permit."""

    async def find(self, execution_id: str) -> LabControl | None:
        """The control a response placed, if it exists."""

    async def remove(
        self, permit: MutationPermit, *, action: ControlAction, target_id: str, execution_id: str
    ) -> bool:
        """Remove a control (idempotent); ``False`` if it was not there."""


def check_permit(
    permit: object,
    *,
    action: ControlAction,
    target_id: str,
    execution_id: str,
    purpose: Literal["apply", "rollback"],
) -> None:
    """Refuse a mutation without the matching permit from the safety gate.

    Raises:
        IntegrityError: No permit, or one issued for something else.
    """
    if not isinstance(permit, MutationPermit):
        raise IntegrityError("lab mutations need a permit from the safety gate")
    permit.require(action=action, target_id=target_id, execution_id=execution_id, purpose=purpose)


class SimulatedLabController:
    """A file-backed model of an isolated lab's network controls (no I/O beyond its file).

    Args:
        targets: The lab inventory: the only targets it knows (the allowlist).
        state_path: Where the state survives restarts; ``None`` keeps it in memory.
        clock: Time source (UTC).
    """

    def __init__(
        self,
        targets: Iterable[str],
        *,
        state_path: Path | None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._targets = frozenset(targets)
        self._path = state_path
        self._clock = clock
        self._lock = asyncio.Lock()
        self._controls: dict[str, LabControl] = self._load()

    @property
    def name(self) -> str:
        """``simulated``."""
        return "simulated"

    async def describe(self, target_id: str) -> TargetState:
        """See :meth:`LabController.describe`."""
        self._known(target_id)
        async with self._lock:
            controls = tuple(c for c in self._controls.values() if c.target_id == target_id)
        return TargetState(target_id=target_id, observed_at=self._clock(), controls=controls)

    async def apply(
        self,
        permit: MutationPermit,
        *,
        action: ControlAction,
        target_id: str,
        execution_id: str,
        parameters: dict[str, JsonValue],
    ) -> LabControl:
        """See :meth:`LabController.apply`."""
        check_permit(
            permit, action=action, target_id=target_id, execution_id=execution_id, purpose="apply"
        )
        self._known(target_id)
        async with self._lock:
            existing = self._controls.get(execution_id)
            if existing is not None:
                if (existing.action, existing.target_id) != (action, target_id):
                    raise IntegrityError("the execution id names another control")
                return existing
            now = self._clock()
            duration = parameters.get("duration_seconds")
            control = LabControl(
                execution_id=execution_id,
                action=action,
                target_id=target_id,
                parameters=dict(parameters),
                status="applied",
                applied_at=now,
                expires_at=now + timedelta(seconds=duration) if isinstance(duration, int) else None,
            )
            self._controls[execution_id] = control
            await self._save()
            return control

    async def find(self, execution_id: str) -> LabControl | None:
        """See :meth:`LabController.find`."""
        async with self._lock:
            return self._controls.get(execution_id)

    async def remove(
        self, permit: MutationPermit, *, action: ControlAction, target_id: str, execution_id: str
    ) -> bool:
        """See :meth:`LabController.remove`."""
        check_permit(
            permit,
            action=action,
            target_id=target_id,
            execution_id=execution_id,
            purpose="rollback",
        )
        self._known(target_id)
        async with self._lock:
            existing = self._controls.pop(execution_id, None)
            if existing is None:
                return False
            await self._save()
            return True

    def _known(self, target_id: str) -> None:
        if target_id not in self._targets:
            raise UnknownLabTargetError("the target is not part of the lab")

    def _load(self) -> dict[str, LabControl]:
        if self._path is None or not self._path.exists():
            return {}
        document = json.loads(self._path.read_text(encoding="utf-8"))
        if document.get("version") != STATE_VERSION:
            raise IntegrityError("unsupported lab state file version")
        controls = [LabControl.model_validate(item) for item in document.get("controls", [])]
        return {control.execution_id: control for control in controls}

    async def _save(self) -> None:
        if self._path is None:
            return
        document = {
            "version": STATE_VERSION,
            "controls": [c.model_dump(mode="json") for c in self._controls.values()],
        }
        await asyncio.to_thread(_write_atomically, self._path, json.dumps(document, indent=2))


def _write_atomically(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
