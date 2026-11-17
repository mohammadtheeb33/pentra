"""Graded labels, their training weights and the label card (pre-registration annex F-a).

* ``confirmed``: analyst ``event_labels`` and Phase 3 threat verdicts; weight 1;
* ``synthetic``: ``lab_scenario`` ``event_labels`` (safe lab injection);
  ``KNOWN_SYNTHETIC_LABEL_WEIGHT``;
* ``weak``: a danger rule fired on an unlabelled vector (not reviewed);
  ``KNOWN_WEAK_LABEL_WEIGHT`` (0);
* ``presumed_benign``: an unlabelled vector of the declared clean period;
  ``KNOWN_PRESUMED_BENIGN_WEIGHT``.

A weak label is never a positive by default: with weight 0 it leaves training and is only
counted. Each label belongs to a **group** (a threat, a lab scenario run, or the vector
itself) that never straddles a split boundary.
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Final, Literal
from uuid import UUID

Grade = Literal["confirmed", "synthetic", "weak", "presumed_benign"]
GRADES: Final[tuple[Grade, ...]] = ("confirmed", "synthetic", "weak", "presumed_benign")


@dataclass(frozen=True, slots=True)
class Label:
    """One vector's label: class, grade and the group it must not be split from."""

    vector_id: UUID
    malicious: bool
    grade: Grade
    group: str


@dataclass(frozen=True, slots=True)
class LabelWeights:
    """Training weight per grade (``confirmed`` always weighs 1)."""

    synthetic: float
    weak: float
    presumed_benign: float

    def of(self, grade: Grade) -> float:
        """The weight of ``grade``."""
        if grade == "confirmed":
            return 1.0
        weight: float = getattr(self, grade)
        return weight


def card(labels: Iterable[Label]) -> dict[str, Any]:
    """Counts per grade and class, and the distinct malicious groups per grade."""
    rows: Counter[tuple[str, str]] = Counter()
    groups: dict[str, set[str]] = {grade: set() for grade in GRADES}
    for label in labels:
        rows[(label.grade, "malicious" if label.malicious else "benign")] += 1
        if label.malicious:
            groups[label.grade].add(label.group)
    return {
        grade: {
            "malicious": rows[(grade, "malicious")],
            "benign": rows[(grade, "benign")],
            "malicious_groups": len(groups[grade]),
        }
        for grade in GRADES
    }
