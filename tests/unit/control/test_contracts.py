"""Control-plane requests are closed, validated models; unsafe or incoherent ones fail."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from packages.control.contracts import (
    AutoencoderTrainParams,
    NetworkProfileInput,
    TrainParams,
    canonical_params,
    first_error,
    parse_params,
    source_settings,
)

START = datetime(2026, 10, 1, tzinfo=UTC)


def plan(**changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "since": START.isoformat(),
        "train_until": (START + timedelta(days=8)).isoformat(),
        "validation_until": (START + timedelta(days=11)).isoformat(),
        "test_until": (START + timedelta(days=14)).isoformat(),
        "model_name": "network",
        "model_version": "20261029-v1",
    }
    values.update(changes)
    return values


def profile(**changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "name": "office-lan",
        "source_kind": "syslog",
        "cidrs": ["10.20.0.0/16"],
        "settings": {"udp_listen": "127.0.0.1:5514", "allowed_senders": ["10.20.0.0/16"]},
        "authorization_note": "Owned by us; approved by the IT manager on 2026-10-28",
        "authorized": True,
    }
    values.update(changes)
    return values


def test_training_split_needs_increasing_cutoffs_wider_than_the_embargo() -> None:
    TrainParams.model_validate(plan())
    with pytest.raises(ValidationError, match="strictly increase"):
        TrainParams.model_validate(plan(train_until=START.isoformat()))
    with pytest.raises(ValidationError, match="exceed the embargo"):
        TrainParams.model_validate(
            plan(validation_until=(START + timedelta(days=8, hours=12)).isoformat())
        )
    with pytest.raises(ValidationError):
        TrainParams.model_validate(plan(since="2026-10-01T00:00:00"))  # naive time


def test_stored_parameters_are_canonical_and_closed() -> None:
    stored = canonical_params("train_isolation_forest", plan())
    assert stored["require_calendar_coverage"] is True
    assert stored["max_vectors"] == 100_000
    assert stored["since"].startswith("2026-10-01T00:00:00")
    with pytest.raises(ValidationError):
        canonical_params("train_isolation_forest", plan(command="rm -rf /"))
    with pytest.raises(ValueError, match="unknown job kind"):
        parse_params("run_anything", {})


def test_autoencoder_training_requires_a_reviewed_normal_cohort() -> None:
    with pytest.raises(ValidationError):
        AutoencoderTrainParams.model_validate(plan())
    with pytest.raises(ValidationError, match="duplicate"):
        AutoencoderTrainParams.model_validate(plan(normal_hosts=["ws-1", "ws-1"]))
    assert AutoencoderTrainParams.model_validate(plan(normal_hosts=["ws-1"])).normal_hosts == [
        "ws-1"
    ]


def test_only_pipeline_services_can_be_controlled() -> None:
    parse_params("service_action", {"service": "fusion", "action": "restart"})
    for service in ("kafka", "postgres-test", "fusion; rm -rf /"):
        with pytest.raises(ValidationError):
            parse_params("service_action", {"service": service, "action": "stop"})
    with pytest.raises(ValidationError):
        parse_params("service_action", {"service": "fusion", "action": "exec"})


def test_novelty_budgets_must_decrease() -> None:
    window = {"since": START.isoformat(), "until": (START + timedelta(days=7)).isoformat()}
    parse_params("learn_novelty_baseline", window)
    with pytest.raises(ValidationError, match="decrease"):
        parse_params("learn_novelty_baseline", {**window, "budgets": [0.001, 0.01, 0.0001]})


def test_a_network_needs_explicit_authorization_and_valid_collector_settings() -> None:
    stored = NetworkProfileInput.model_validate(profile()).stored_settings()
    assert stored["deployment"] == "this_host"
    assert stored["tcp_listen"] == ""
    with pytest.raises(ValidationError):
        NetworkProfileInput.model_validate(profile(authorized=False))
    with pytest.raises(ValidationError):
        NetworkProfileInput.model_validate(profile(authorization_note="ok"))
    with pytest.raises(ValidationError):
        NetworkProfileInput.model_validate(profile(name="Office LAN"))
    with pytest.raises(ValidationError):
        NetworkProfileInput.model_validate(profile(cidrs=["not-a-network"]))
    with pytest.raises(ValidationError):
        NetworkProfileInput.model_validate(profile(settings={"allowed_senders": []}))


def test_promiscuous_capture_needs_the_monitored_networks() -> None:
    capture = {"interface": "Ethernet", "promiscuous": True}
    with pytest.raises(ValidationError, match="promiscuous"):
        NetworkProfileInput.model_validate(
            profile(source_kind="live_capture", settings=capture, cidrs=[])
        )
    NetworkProfileInput.model_validate(profile(source_kind="live_capture", settings=capture))


def test_netflow_takes_exactly_one_input_and_cidrs_are_normalized() -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        NetworkProfileInput.model_validate(
            profile(source_kind="netflow", settings={"exporters": ["edge=10.0.0.1"]})
        )
    stored = NetworkProfileInput.model_validate(
        profile(cidrs=["10.20.5.7/16"], settings={"allowed_senders": ["10.20.0.9/16"]})
    )
    assert stored.cidrs == ["10.20.0.0/16"]
    assert stored.stored_settings()["allowed_senders"] == ["10.20.0.0/16"]


def test_stored_settings_are_revalidated_and_errors_are_short() -> None:
    with pytest.raises(ValidationError) as caught:
        source_settings("pcap", {"files": [], "deployment": "this_host"})
    assert first_error(caught.value).startswith("files:")
    with pytest.raises(ValueError, match="unknown source kind"):
        source_settings("telnet", {})
