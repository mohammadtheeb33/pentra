"""The graded labels of one network's vectors, read from PostgreSQL (annex F-a).

Two sources, both read through the vector's event:

* ``event_labels``: ``analyst`` → ``confirmed``, ``lab_scenario`` → ``synthetic``
  (``dataset`` labels belong to public-dataset experiments and are not read); the group
  is the label's ``source:source_ref``;
* Phase 3 threat verdicts: the events of a threat an analyst handled as real
  (``contained``, ``resolved``) are ``confirmed`` malicious, those of a ``false_positive``
  threat ``confirmed`` benign; the group is the threat.

An explicit event label wins over a threat verdict; when the two disagree on the class,
the vector is left out and counted as a conflict (never guessed).
"""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database.models import (
    EventLabelRecord,
    FeatureVectorRecord,
    ThreatEventRecord,
    ThreatRecord,
)
from packages.known_threat.labels import Grade, Label

GRADE_OF_SOURCE: dict[str, Grade] = {"analyst": "confirmed", "lab_scenario": "synthetic"}
REAL_THREAT = ("contained", "resolved")


@dataclass(frozen=True, slots=True)
class StoredLabels:
    """The labels found, keyed by vector, and how many conflicted."""

    labels: dict[UUID, Label]
    conflicts: int


def _window(since: datetime, until: datetime, network_id: UUID, feature_set: str) -> list[object]:
    return [
        FeatureVectorRecord.network_id == network_id,
        FeatureVectorRecord.feature_schema_version == feature_set,
        FeatureVectorRecord.window_end >= since,
        FeatureVectorRecord.window_end < until,
    ]


async def network_labels(
    session: AsyncSession,
    network_id: UUID,
    since: datetime,
    until: datetime,
    feature_set: str,
) -> StoredLabels:
    """Every graded label of the network's vectors of ``feature_set`` in ``[since, until)``."""
    found: dict[UUID, Label] = {}
    explicit = await session.execute(
        select(
            FeatureVectorRecord.id,
            EventLabelRecord.label,
            EventLabelRecord.source,
            EventLabelRecord.source_ref,
        )
        .join(EventLabelRecord, EventLabelRecord.event_id == FeatureVectorRecord.event_id)
        .where(
            *_window(since, until, network_id, feature_set),  # type: ignore[arg-type]
            EventLabelRecord.source.in_(tuple(GRADE_OF_SOURCE)),
        )
    )
    for vector_id, label, source, reference in explicit:
        found[vector_id] = Label(
            vector_id=vector_id,
            malicious=label == "malicious",
            grade=GRADE_OF_SOURCE[source],
            group=f"{source}:{reference}",
        )
    verdicts = await session.execute(
        select(FeatureVectorRecord.id, ThreatRecord.id, ThreatRecord.status)
        .join(ThreatEventRecord, ThreatEventRecord.event_id == FeatureVectorRecord.event_id)
        .join(ThreatRecord, ThreatRecord.id == ThreatEventRecord.threat_id)
        .where(
            *_window(since, until, network_id, feature_set),  # type: ignore[arg-type]
            ThreatRecord.status.in_((*REAL_THREAT, "false_positive")),
        )
        .order_by(FeatureVectorRecord.id, ThreatRecord.id)
    )
    conflicts: set[UUID] = set()
    for vector_id, threat_id, status in verdicts:
        malicious = status in REAL_THREAT
        current = found.get(vector_id)
        if current is None:
            found[vector_id] = Label(
                vector_id=vector_id,
                malicious=malicious,
                grade="confirmed",
                group=f"threat:{threat_id}",
            )
        elif current.malicious != malicious:
            conflicts.add(vector_id)
    for vector_id in conflicts:
        found.pop(vector_id, None)
    return StoredLabels(labels=found, conflicts=len(conflicts))
