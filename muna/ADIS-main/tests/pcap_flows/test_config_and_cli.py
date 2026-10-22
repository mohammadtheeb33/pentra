import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from adis.collectors.pcap.__main__ import EXIT_BAD_INPUT, main
from adis.collectors.pcap.config import PcapConfig, load_pcap_config

from .conftest import FIXTURES

REPO_CONFIG = Path(__file__).resolve().parents[2] / "config" / "pcap.toml"


def test_shipped_config_file_matches_the_built_in_defaults():
    assert load_pcap_config(REPO_CONFIG) == PcapConfig()


@pytest.mark.parametrize(
    "text",
    [
        "idle_timeout_seconds = 0",
        'allowed_networks = ["not-a-network"]',
        'allowed_networks = ["10.0.0.1/8"]',  # host bits set
        "capture_payloads = true",
    ],
)
def test_invalid_configuration_is_rejected(tmp_path, text):
    path = tmp_path / "pcap.toml"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValidationError):
        load_pcap_config(path)


def test_cli_dry_run_prints_every_flow(capsys):
    code = main(
        [str(FIXTURES / "lab_sample.pcapng"), "--dry-run", "--sensor", "adis-lab-sensor",
         "--config", str(REPO_CONFIG)]
    )

    assert code == 0
    printed = capsys.readouterr().out
    decoder, position, events = json.JSONDecoder(), 0, []
    while position < len(printed):
        if printed[position].isspace():
            position += 1
            continue
        event, position = decoder.raw_decode(printed, position)
        events.append(event)
    assert len(events) == 13
    assert {event["category"] for event in events} == {"network_flows"}
    assert {event["hostname"] for event in events} == {"adis-lab-sensor"}


def test_cli_reports_files_that_are_not_captures(tmp_path):
    bogus = tmp_path / "notes.pcap"
    bogus.write_text("hello", encoding="utf-8")

    assert main([str(bogus), "--dry-run", "--config", str(REPO_CONFIG)]) == EXIT_BAD_INPUT
