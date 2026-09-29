"""Threat request/response schemas: strict validation, explicit updates, bounded metadata."""

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from packages.events.canonical.v1 import SeverityHint
from packages.threats import (
    MAX_METADATA_BYTES,
    MAX_METADATA_KEYS,
    InvalidCursorError,
    PageCursor,
    Threat,
    ThreatCreate,
    ThreatEventsAdd,
    ThreatPage,
    ThreatSeverity,
    ThreatStatus,
    ThreatStatusUpdate,
    ThreatUpdate,
)

NOW = datetime(2026, 9, 27, 12, 0, tzinfo=UTC)


def create(**changes: object) -> dict[str, object]:
    """A valid creation body with ``changes`` applied."""
    return {
        "first_event_id": str(uuid4()),
        "threat_type": "brute_force",
        "severity": "high",
        "anomaly_score": 0.91,
        "confidence": 0.8,
        **changes,
    }


# -------------------------------------------------------------------------- vocabulary


def test_statuses_are_the_five_lifecycle_states() -> None:
    assert [status.value for status in ThreatStatus] == [
        "open",
        "investigating",
        "contained",
        "resolved",
        "false_positive",
    ]


def test_severity_uses_the_canonical_scale() -> None:
    assert [level.value for level in ThreatSeverity] == [level.value for level in SeverityHint]


# ------------------------------------------------------------------------------ create


def test_a_minimal_creation_defaults_to_an_unknown_unclustered_threat() -> None:
    request = ThreatCreate.model_validate(create())
    assert request.known_threat is False
    assert request.cluster_id is None
    assert request.metadata == {}
    assert request.severity is ThreatSeverity.HIGH


def test_creation_accepts_every_optional_field() -> None:
    cluster = uuid4()
    request = ThreatCreate.model_validate(
        create(known_threat=True, cluster_id=str(cluster), metadata={"rule": "r1", "n": [1, 2]})
    )
    assert (request.known_threat, request.cluster_id) == (True, cluster)


@pytest.mark.parametrize("threat_type", ["anomaly", "brute_force", "lateral.movement", "a" * 64])
def test_threat_types_are_lower_case_identifiers(threat_type: str) -> None:
    assert ThreatCreate.model_validate(create(threat_type=threat_type)).threat_type == threat_type


@pytest.mark.parametrize(
    "change",
    [
        {"threat_type": ""},
        {"threat_type": "Brute_Force"},
        {"threat_type": "1st"},
        {"threat_type": "has space"},
        {"threat_type": "a" * 65},
        {"severity": "severe"},
        {"severity": "HIGH"},
        {"anomaly_score": float("nan")},
        {"anomaly_score": 1.01},
        {"anomaly_score": -0.01},
        {"anomaly_score": True},
        {"anomaly_score": "0.9"},
        {"confidence": float("inf")},
        {"confidence": None},
        {"known_threat": "yes"},
        {"known_threat": 1},
        {"cluster_id": "not-a-uuid"},
        {"first_event_id": "not-a-uuid"},
        {"status": "resolved"},  # a new threat is always open
        {"host_id": "web-1"},  # derived from the first event
        {"event_count": 5},  # derived from the linked events
        {"first_seen": NOW.isoformat()},  # derived from the linked events
        {"unexpected": 1},
    ],
)
def test_invalid_creations_are_rejected(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ThreatCreate.model_validate(create(**change))


@pytest.mark.parametrize(
    "missing", ["first_event_id", "threat_type", "severity", "anomaly_score", "confidence"]
)
def test_required_creation_fields(missing: str) -> None:
    body = create()
    del body[missing]
    with pytest.raises(ValidationError):
        ThreatCreate.model_validate(body)


# ---------------------------------------------------------------------------- metadata


def test_metadata_accepts_nested_finite_json() -> None:
    metadata = {"rule": "ssh", "sources": ["10.0.0.1"], "detail": {"attempts": 12, "ok": False}}
    assert ThreatCreate.model_validate(create(metadata=metadata)).metadata == metadata


@pytest.mark.parametrize(
    "metadata",
    [
        {f"k{i}": i for i in range(MAX_METADATA_KEYS + 1)},
        {"": 1},
        {"k" * 65: 1},
        {"blob": "x" * MAX_METADATA_BYTES},
        {"value": float("nan")},
        {"nested": {"value": float("inf")}},
        ["not", "an", "object"],
        "text",
    ],
)
def test_metadata_is_a_bounded_json_object(metadata: object) -> None:
    with pytest.raises(ValidationError):
        ThreatCreate.model_validate(create(metadata=metadata))


def test_metadata_limits_are_inclusive() -> None:
    at_keys = {f"k{i}": i for i in range(MAX_METADATA_KEYS)}
    assert len(ThreatCreate.model_validate(create(metadata=at_keys)).metadata) == MAX_METADATA_KEYS
    padding = MAX_METADATA_BYTES - len(json.dumps({"b": ""}, separators=(",", ":")))
    at_size = {"b": "x" * padding}
    assert ThreatCreate.model_validate(create(metadata=at_size)).metadata == at_size


def test_validation_errors_do_not_echo_values() -> None:
    with pytest.raises(ValidationError) as error:
        ThreatCreate.model_validate(create(severity="secret-value-123"))
    assert "secret-value-123" not in str(error.value)


# ------------------------------------------------------------------------------ update


def test_an_update_reports_only_the_fields_sent() -> None:
    update = ThreatUpdate.model_validate({"severity": "critical", "cluster_id": None})
    assert update.changes() == {"cluster_id": None, "severity": ThreatSeverity.CRITICAL}


def test_an_update_must_change_something() -> None:
    with pytest.raises(ValidationError, match="at least one field"):
        ThreatUpdate.model_validate({})


@pytest.mark.parametrize(
    "field", ["threat_type", "severity", "anomaly_score", "confidence", "known_threat", "metadata"]
)
def test_only_the_cluster_may_be_cleared(field: str) -> None:
    with pytest.raises(ValidationError, match="cannot be null"):
        ThreatUpdate.model_validate({field: None})


@pytest.mark.parametrize(
    "change",
    [
        {"status": "resolved"},  # has its own request
        {"host_id": "other"},
        {"first_event_id": str(uuid4())},
        {"event_count": 2},
        {"last_seen": NOW.isoformat()},
        {"anomaly_score": 2.0},
        {"metadata": {"value": float("nan")}},
    ],
)
def test_identity_aggregates_and_status_cannot_be_updated_here(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ThreatUpdate.model_validate(change)


@pytest.mark.parametrize("status", list(ThreatStatus))
def test_every_status_can_be_requested(status: ThreatStatus) -> None:
    assert ThreatStatusUpdate.model_validate({"status": status.value}).status is status


@pytest.mark.parametrize("status", ["closed", "Open", "", None])
def test_unknown_statuses_are_rejected(status: object) -> None:
    with pytest.raises(ValidationError):
        ThreatStatusUpdate.model_validate({"status": status})


# ---------------------------------------------------------------------- linking events


def test_events_to_link_are_bounded_and_distinct() -> None:
    ids = [uuid4() for _ in range(3)]
    assert ThreatEventsAdd.model_validate({"event_ids": ids}).event_ids == tuple(ids)
    assert (
        len(ThreatEventsAdd.model_validate({"event_ids": [uuid4() for _ in range(1000)]}).event_ids)
        == 1000
    )
    for invalid in ([], [uuid4() for _ in range(1001)], [ids[0], ids[0]], ["x"]):
        with pytest.raises(ValidationError):
            ThreatEventsAdd.model_validate({"event_ids": invalid})


# ---------------------------------------------------------------------------- response


def stored(**changes: object) -> dict[str, object]:
    return {
        "id": uuid4(),
        "first_event_id": uuid4(),
        "host_id": "web-1",
        "threat_type": "brute_force",
        "status": "open",
        "severity": "high",
        "anomaly_score": 0.9,
        "confidence": 0.8,
        "first_seen": NOW,
        "last_seen": NOW + timedelta(minutes=5),
        "event_count": 3,
        "cluster_id": None,
        "known_threat": False,
        "metadata": {"rule": "r1"},
        "created_at": NOW,
        "updated_at": NOW,
        **changes,
    }


def test_a_threat_round_trips_through_json() -> None:
    threat = Threat.model_validate(stored())
    assert Threat.model_validate_json(threat.model_dump_json()) == threat
    page = ThreatPage(items=(threat,), next_cursor=None)
    assert ThreatPage.model_validate_json(page.model_dump_json()) == page


def test_a_stored_threat_holds_at_least_one_event() -> None:
    with pytest.raises(ValidationError):
        Threat.model_validate(stored(event_count=0))


# ----------------------------------------------------------------------------- cursors


def test_cursors_round_trip_opaquely() -> None:
    cursor = PageCursor(at=NOW, id=uuid4())
    encoded = cursor.encode()
    assert PageCursor.decode(encoded) == cursor
    assert "=" not in encoded
    assert str(cursor.id) not in encoded


@pytest.mark.parametrize(
    "text",
    [
        "",
        "!!!",
        "x" * 300,
        base64.urlsafe_b64encode(b"[]").decode(),
        base64.urlsafe_b64encode(b'{"at": "2026-09-27T12:00:00+00:00"}').decode(),
        base64.urlsafe_b64encode(
            b'{"at": "yesterday", "id": "00000000-0000-0000-0000-000000000000"}'
        ).decode(),
        base64.urlsafe_b64encode(
            b'{"at": "2026-09-27T12:00:00", "id": "00000000-0000-0000-0000-000000000000"}'
        ).decode(),
        base64.urlsafe_b64encode(b'{"at": "2026-09-27T12:00:00+00:00", "id": "nope"}').decode(),
        base64.urlsafe_b64encode(b"\xff\xfe").decode(),
    ],
)
def test_foreign_or_altered_cursors_are_rejected(text: str) -> None:
    with pytest.raises(InvalidCursorError):
        PageCursor.decode(text)


def test_cursor_times_must_be_aware() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        PageCursor(at=datetime(2026, 9, 27), id=uuid4())
