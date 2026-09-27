"""The Phase 1 verification's own logic: generator, metrics, percentiles and report."""

import json
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import SecretStr

from packages.events.canonical import CanonicalEventError, from_envelope, parse_canonical_event
from packages.kafka import DeserializationError, deserialize_envelope
from tests.e2e.phase1.generator import CATEGORIES, TelemetryGenerator
from tests.e2e.phase1.ledger import (
    DeadLetterSeen,
    Observations,
    Outcome,
    ScenarioResult,
    Submission,
    metrics,
    percentile,
)
from tests.e2e.phase1.report import render_json, render_markdown
from tests.e2e.phase1.verification import VerificationConfig, VerificationRun

ALLOWED_NETWORKS = [
    ip_network("10.20.0.0/24"),
    ip_network("198.51.100.0/24"),
    ip_network("203.0.113.0/24"),
]


def _generator() -> TelemetryGenerator:
    return TelemetryGenerator("p1-test-run")


# ------------------------------------------------------------------------ generator


def test_events_cycle_through_every_category_and_are_canonical() -> None:
    events = _generator().events(9, "batch")

    assert [event.category for event in events] == list(CATEGORIES) * 3
    for event in events:
        parsed = parse_canonical_event(event.document)
        assert parsed.event_id == event.event_id
        verification = parsed.metadata["verification"]
        assert isinstance(verification, dict)
        assert (verification["run"], verification["scenario"]) == ("p1-test-run", "batch")


def test_generated_addresses_stay_in_private_and_documentation_ranges() -> None:
    for event in _generator().events(60, "batch"):
        for name in ("src_ip", "dst_ip"):
            if name in event.document:
                address = ip_address(str(event.document[name]))
                assert any(address in network for network in ALLOWED_NETWORKS)


def test_invalid_events_fail_on_the_named_field() -> None:
    for invalid in _generator().invalid_events("invalid"):
        with pytest.raises(CanonicalEventError) as caught:
            parse_canonical_event(invalid.document)
        assert any(invalid.field_name in issue for issue in caught.value.issues), invalid.reason


def test_poison_records_are_poison_for_the_normalizer() -> None:
    not_json, invalid_payload, mismatch = _generator().poison_records("invalid")

    with pytest.raises(DeserializationError):
        deserialize_envelope(not_json.value)
    for record in (invalid_payload, mismatch):
        with pytest.raises(CanonicalEventError):
            from_envelope(deserialize_envelope(record.value))
    for record in (not_json, invalid_payload, mismatch):
        assert record.marker.encode() in record.value


# -------------------------------------------------------------------------- metrics


@pytest.mark.parametrize(
    ("values", "q", "expected"),
    [
        ([float(value) for value in range(1, 11)], 50, 5.5),
        ([float(value) for value in range(1, 11)], 95, 9.55),
        ([42.0], 95, 42.0),
        ([3.0, 1.0, 2.0], 0, 1.0),
        ([3.0, 1.0, 2.0], 100, 3.0),
    ],
)
def test_percentile_interpolates_linearly(values: list[float], q: float, expected: float) -> None:
    assert percentile(values, q) == pytest.approx(expected)


def test_percentile_of_nothing_is_none() -> None:
    assert percentile([], 50) is None


def _scenario() -> tuple[ScenarioResult, Observations]:
    first, second, rejected = uuid4(), uuid4(), uuid4()
    result = ScenarioResult("demo", "Demo", poison_markers=["m-1"])
    result.submissions = [
        Submission(first, "demo", "system", False, 10.0, Outcome.ACCEPTED, accepted_at=10.02),
        Submission(second, "demo", "network", False, 10.0, Outcome.ACCEPTED, accepted_at=10.04),
        Submission(first, "demo", "system", True, 11.0, Outcome.ACCEPTED, accepted_at=11.01),
        Submission(rejected, "demo", None, False, 12.0, Outcome.REJECTED, status=422),
    ]
    observations = Observations(
        published={first: [10.2, 10.9], second: [10.4]},
        dead_letters=[
            DeadLetterSeen("m-1", "adis.network.events", "DeserializationError", "g"),
            DeadLetterSeen("", "adis.auth.events", "CanonicalEventError", "g"),
        ],
        stored={first: 1, second: 1},
    )
    return result, observations


def test_metrics_count_what_happened() -> None:
    result, observations = _scenario()

    values = metrics([result], observations)

    assert (values.sent, values.accepted, values.normalized, values.stored) == (5, 3, 2, 2)
    assert (values.duplicates, values.failed, values.dead_lettered) == (1, 1, 1)
    assert (values.extra_rows, values.extra_publications) == (0, 1)
    assert values.e2e_latencies_ms == pytest.approx((200.0, 400.0))
    assert values.accept_latencies_ms == pytest.approx((20.0, 40.0))
    assert values.e2e_p50 == pytest.approx(300.0)


# --------------------------------------------------------------------------- report


def _run(tmp_path: Path) -> VerificationRun:
    result, observations = _scenario()
    result.check("demo check", True, "ok")
    config = VerificationConfig(
        bootstrap_servers="localhost:9092",
        database_url=SecretStr("postgresql://user:secret@127.0.0.1/db"),
        kafka_container="kafka",
        database_container="postgres",
        run_dir=tmp_path,
    )
    run = VerificationRun("p1-test-run", datetime(2026, 9, 25, tzinfo=UTC), config)
    run.scenarios.append(result)
    run.observations = observations
    return run


def test_markdown_report_has_every_requested_metric(tmp_path: Path) -> None:
    report = render_markdown(_run(tmp_path))

    assert "**Result: PASS.**" in report
    for column in (
        "Sent",
        "Accepted",
        "Normalized",
        "Stored",
        "Duplicates",
        "Failed",
        "Dead-lettered",
        "Latency p50",
        "Latency p95",
    ):
        assert column in report
    assert "| Demo | 5 | 3 | 2 | 2 | 1 | 1 | 1 | 300 ms | 390 ms |" in report
    assert "secret" not in report


def test_json_report_is_machine_readable(tmp_path: Path) -> None:
    document = json.loads(render_json(_run(tmp_path)))

    assert document["passed"] is True
    assert document["totals"]["latency_p95_ms"] == pytest.approx(390.0)
    assert document["scenarios"][0]["checks"] == [
        {"name": "demo check", "passed": True, "detail": "ok"}
    ]
    assert "secret" not in json.dumps(document)
