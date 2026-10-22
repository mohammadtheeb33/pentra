"""Shared fixtures for the flow collector tests (SYNTHETIC lab data, see fixtures/README.txt)."""

import json
from pathlib import Path

import pytest

from adis.collectors.base_config import read_toml
from adis.collectors.flowcollector.config import FlowCollectorConfig
from adis.collectors.flowcollector.normalize import ExporterInfo, normalize_flow, parse_line

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).parent / "fixtures" / "goflow2_synthetic_lab.jsonl"
LAB_LINES = FIXTURE.read_text(encoding="utf-8").splitlines()
LAB_EXPORTERS = {
    "127.0.0.11": ExporterInfo("lab-edge-router", "router", "SYNTHETIC lab - internet edge"),
    "127.0.0.12": ExporterInfo("lab-core-switch", "switch", "SYNTHETIC lab - core"),
    "127.0.0.13": ExporterInfo("lab-branch-firewall", "firewall", "SYNTHETIC lab - branch"),
    "127.0.0.14": ExporterInfo("lab-access-router", "router", "SYNTHETIC lab - building B"),
}


def raw(index: int) -> dict:
    return json.loads(LAB_LINES[index])


def normalized(line: str | int, exporter: ExporterInfo | None = None) -> dict:
    text = LAB_LINES[line] if isinstance(line, int) else line
    record = parse_line(text)
    return normalize_flow(record, exporter or LAB_EXPORTERS[record.exporter_address])


def lab_events() -> list[dict]:
    """The fixture as the collector would publish it: authorized, without duplicates."""
    events, seen = [], set()
    for line in LAB_LINES:
        record = parse_line(line)
        if record.exporter_address not in LAB_EXPORTERS:
            continue
        event = normalized(line)
        if event["event_uid"] not in seen:
            seen.add(event["event_uid"])
            events.append(event)
    return events


def lab_config(**overrides) -> FlowCollectorConfig:
    data = read_toml(ROOT / "config" / "flow_collector.toml")
    data.update(
        {
            "batch_max_wait_seconds": 0.01,
            "retry_initial_seconds": 0.01,
            "retry_max_seconds": 0.02,
            "status_interval_seconds": 1,
        }
    )
    data.update(overrides)
    return FlowCollectorConfig.model_validate(data)


@pytest.fixture
def lab_lines() -> list[str]:
    return list(LAB_LINES)
