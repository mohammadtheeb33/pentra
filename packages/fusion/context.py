"""Detection context entries: reviewed exceptions for known benign behavior (Step 2.21-e).

A university has machines whose normal work looks like an attack: the vulnerability
scanner sweeps every subnet, the backup server sends terabytes, the monitoring host
contacts everything on admin ports. Without context each one alerts every day; muting
them wholesale would hide an attack on them. An entry is the narrow exception:

* it mutes **one evidence class** (``scan_sweep``, ``exfil_volume``...) of **one entity**;
  every other class of that entity is decided in full;
* ``internal_only`` entries apply only while the window has no external target
  (``out_external_peers_5m == 0``): the scanner sweeping the campus is muted, the scanner
  sweeping the internet is not. Feature sets without that feature never satisfy it;
* every entry has an owner, a written reason and an expiry (at most 180 days), and it is
  active only in ``[created_at, expires_at)`` and before its revocation, by event time,
  so a replay of the same window decides the same.

Muted evidence is stored with the result (``suppressed``) and counted, never dropped
silently; it neither raises the level nor builds accumulated risk.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Literal
from uuid import UUID

from packages.fusion.incidents import BehaviorClass

TargetScope = Literal["internal_only", "any"]
CONTEXT_CLASSES: Final[frozenset[BehaviorClass]] = frozenset(
    {"scan_sweep", "credential", "exfil_volume", "flood_burst", "beaconing", "anomaly_other"}
)
"""Classes an entry may mute: the danger rules' classes (models and known threats never)."""
MAX_CONTEXT_DAYS: Final = 180
EXTERNAL_TARGETS: Final = "out_external_peers_5m"
"""The feature that tells a window with external targets (feature set 5.0)."""


@dataclass(frozen=True, slots=True)
class ContextEntry:
    """One stored entry, as fusion reads it."""

    id: UUID
    entity: str
    evidence_class: BehaviorClass
    target_scope: TargetScope
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.evidence_class not in CONTEXT_CLASSES:
            raise ValueError("a context entry mutes one danger evidence class")
        if (
            not self.created_at
            < self.expires_at
            <= self.created_at + timedelta(days=MAX_CONTEXT_DAYS)
        ):
            raise ValueError("a context entry expires after its creation, within 180 days")

    def active(self, at: datetime) -> bool:
        """Whether the entry applies to a window observed at ``at`` (event time)."""
        return self.created_at <= at < self.expires_at and (
            self.revoked_at is None or at < self.revoked_at
        )


def suppressed_classes(
    entries: Iterable[ContextEntry],
    entity: str,
    at: datetime,
    features: Mapping[str, int | float],
) -> dict[str, UUID]:
    """The classes muted for ``entity`` at ``at``: class -> the entry muting it.

    When two entries mute one class the earliest-created wins (a stable choice).
    """
    internal = EXTERNAL_TARGETS in features and features[EXTERNAL_TARGETS] == 0
    muted: dict[str, ContextEntry] = {}
    for entry in entries:
        if entry.entity != entity or not entry.active(at):
            continue
        if entry.target_scope == "internal_only" and not internal:
            continue
        current = muted.get(entry.evidence_class)
        if current is None or (entry.created_at, str(entry.id)) < (
            current.created_at,
            str(current.id),
        ):
            muted[entry.evidence_class] = entry
    return {name: entry.id for name, entry in sorted(muted.items())}
