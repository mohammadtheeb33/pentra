"""Network flow summaries over the SYNTHETIC lab flows."""

import json
from pathlib import Path

import pytest

from adis.collectors.base_config import read_toml
from adis.flowsummary.__main__ import main as summary_main
from adis.flowsummary.aggregate import SummaryEngine, observation_from_event, summarize_events
from adis.flowsummary.config import SummaryConfig

from .conftest import ROOT, lab_events


def lab_summary_config(**overrides) -> SummaryConfig:
    data = read_toml(ROOT / "config" / "flow_summary.toml") | overrides
    return SummaryConfig.model_validate(data)


def five_minutes(summaries: list[dict]) -> dict:
    (summary,) = [s for s in summaries if s["window"]["seconds"] == 300]
    return summary


def test_one_and_five_minute_windows_are_produced():
    summaries = summarize_events(lab_events(), lab_summary_config())

    assert sorted({s["window"]["seconds"] for s in summaries}) == [60, 300]
    minutes = [s for s in summaries if s["window"]["seconds"] == 60]
    assert sum(s["data"]["records_counted"] for s in minutes) == 17


def test_the_same_flow_seen_by_two_exporters_is_counted_once():
    summary = five_minutes(summarize_events(lab_events(), lab_summary_config()))

    assert summary["data"]["records_in_window"] == 18
    assert summary["data"]["overlapping_observations_suppressed"] == 1
    assert summary["overview"]["flows"] == 17
    # the edge router has the higher priority, so its unsampled record is the one counted
    assert summary["coverage"]["per_exporter_counted"]["lab-core-switch"]["flows"] == 6
    assert summary["coverage"]["per_exporter_counted"]["lab-edge-router"]["flows"] == 6


def test_priority_decides_which_exporter_is_counted():
    config = lab_summary_config(exporter_priority={"lab-core-switch": 99})
    summary = five_minutes(summarize_events(lab_events(), config))

    assert summary["coverage"]["per_exporter_counted"]["lab-core-switch"]["flows"] == 7
    assert summary["coverage"]["per_exporter_counted"]["lab-edge-router"]["flows"] == 5


def test_overlap_removal_can_be_switched_off():
    config = lab_summary_config(dedup_across_exporters=False)
    summary = five_minutes(summarize_events(lab_events(), config))

    assert summary["data"]["overlapping_observations_suppressed"] == 0
    assert summary["overview"]["flows"] == 18


def test_sampled_counts_are_scaled_only_in_estimates():
    summary = five_minutes(summarize_events(lab_events(), lab_summary_config()))
    core = summary["coverage"]["per_exporter_counted"]["lab-core-switch"]

    assert core["bytes_estimated"] == core["bytes_observed"] * 100
    assert core["packets_estimated"] == core["packets_observed"] * 100
    assert summary["counting"]["sampled_records"] == 6
    assert summary["counting"]["unknown_sampling_records"] == 9  # edge router + v5 router


def test_bidirectional_records_count_both_directions():
    summary = five_minutes(summarize_events(lab_events(), lab_summary_config()))
    hosts = {h["ip"]: h for h in summary["device_communication"]["most_active_hosts"]}

    assert hosts["10.40.0.13"]["bytes_sent_observed"] == 4_000
    assert hosts["10.40.0.13"]["bytes_received_observed"] == 60_000
    assert summary["counting"]["bidirectional_records"] == 2


def test_segments_protocols_and_ports():
    summary = five_minutes(summarize_events(lab_events(), lab_summary_config()))
    zones = summary["segments"]["internal_external"]

    assert sum(zone["flows"] for zone in zones.values()) == 17
    assert set(zones) == {"internal_to_internal", "internal_to_external", "external_to_internal"}
    assert summary["protocols"]["tcp"]["flows"] == 14
    assert summary["protocols"]["udp"]["flows"] == 2
    assert summary["protocols"]["icmp"]["flows"] == 1
    assert summary["top_talkers"]["destination_ports"][0] == {
        "transport": "tcp", "port": 443, "flows": 5,
    }  # fmt: skip
    vlans = {row["vlan"] for row in summary["segments"]["by_vlan"]}
    assert {"110", "120", "not_exported"} <= vlans
    subnets = {row["from"] for row in summary["segments"]["between_subnets"]}
    assert "students (synthetic)" in subnets


def test_duplicate_events_are_counted_once():
    events = lab_events()
    summary = five_minutes(summarize_events(events + events[:2], lab_summary_config()))

    assert summary["data"]["duplicate_events_skipped"] == 2
    assert summary["overview"]["flows"] == 17


def test_addresses_can_be_truncated_or_pseudonymized(monkeypatch):
    truncated = five_minutes(
        summarize_events(lab_events(), lab_summary_config(anonymization={"mode": "truncate"}))
    )
    ips = [row["ip"] for row in truncated["top_talkers"]["sources_by_bytes"]]
    assert all(ip.endswith(("/24", "/48")) for ip in ips)

    monkeypatch.setenv("ADIS_SUMMARY_HASH_KEY", "test-only-key")
    hashed = [
        five_minutes(
            summarize_events(lab_events(), lab_summary_config(anonymization={"mode": "hash"}))
        )
        for _ in range(2)
    ]
    first = hashed[0]["top_talkers"]["sources_by_bytes"]
    assert all(row["ip"].startswith("ip-") for row in first)
    assert first == hashed[1]["top_talkers"]["sources_by_bytes"]  # stable with the same key
    assert "10.10.0.21" not in json.dumps(hashed[0])


def test_follow_mode_closes_windows_and_reports_late_flows():
    config = lab_summary_config(window_seconds=[60], allowed_lateness_seconds=0)
    engine = SummaryEngine(config)
    events = sorted(lab_events(), key=lambda e: e["metadata"]["flow_end"])
    for event in events:
        engine.add(event)

    closed = engine.close_ready()
    assert [s["window"]["start"] for s in closed] == ["2026-10-10T14:36:00Z"]
    engine.add(events[0])  # belongs to the window already reported
    engine.add({**events[-1], "event_uid": "00000000-0000-0000-0000-00000000abcd"})
    (last,) = engine.close_all()
    assert last["data"]["late_events_after_window_closed"] == 1


def test_only_configured_sources_and_categories_are_used():
    config = lab_summary_config()
    flow = lab_events()[0]

    assert observation_from_event({**flow, "source": "pcap"}, config) is None
    assert observation_from_event({**flow, "category": "auth_events"}, config) is None
    with_pcap = lab_summary_config(include_sources=["pcap"])
    assert observation_from_event({**flow, "source": "pcap"}, with_pcap).sampling_interval == 1


def test_command_line_reads_an_events_file(tmp_path, capsys):
    path = tmp_path / "events.jsonl"
    path.write_text("\n".join(json.dumps(e) for e in lab_events()), encoding="utf-8")
    out_dir = tmp_path / "out"

    code = summary_main([
        "--config", str(ROOT / "config" / "flow_summary.toml"),
        "--input", str(path), "--output-dir", str(out_dir),
    ])  # fmt: skip

    assert code == 0
    assert len(list(out_dir.glob("flow-summary-*.json"))) == 3
    assert "18 events read" in capsys.readouterr().err


@pytest.mark.parametrize("windows", [[5], [100_000], []])
def test_window_lengths_are_validated(windows):
    with pytest.raises(ValueError):
        SummaryConfig(window_seconds=windows)


def test_summary_files_can_be_limited(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("\n".join(json.dumps(e) for e in lab_events()), encoding="utf-8")
    config = tmp_path / "summary.toml"
    config.write_text(
        (ROOT / "config" / "flow_summary.toml").read_text(encoding="utf-8").replace(
            "max_summary_files = 0", "max_summary_files = 1"
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    summary_main(["--config", str(config), "--input", str(path), "--output-dir", str(out_dir)])

    assert len(list(Path(out_dir).glob("*.json"))) == 1
