"""Lab ground truth: deterministic, safe, correctly labelled, and kept away from detection."""

import ast
import json
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Network, ip_address
from pathlib import Path
from typing import Final

import httpx2
import pytest

from ml.datasets.lab_scenarios import (
    LabScenarioConfig,
    generate,
    lab_agent_id,
    parse_tokens,
    post_events,
    write_run,
)
from ml.datasets.labels import read_labels
from packages.events.canonical import AuthenticationEvent, NetworkFlowEvent
from packages.features import MAX_AGGREGATION_WINDOW

REPO: Final = Path(__file__).resolve().parents[3]
START: Final = datetime(2026, 1, 5, tzinfo=UTC)
CONFIG: Final = LabScenarioConfig(
    run_id="lab-test", start=START, duration_minutes=240, hosts=4, attacks=8, seed=3
)
ALLOWED: Final = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
)


def test_a_run_is_deterministic() -> None:
    first, second = generate(CONFIG), generate(CONFIG)

    assert [event.event_id for event in first.events] == [e.event_id for e in second.events]
    assert first.labels == second.labels
    assert first.attacks == second.attacks
    assert generate(CONFIG.model_copy(update={"seed": 4})).events != first.events


def test_every_address_is_private_or_documentation() -> None:
    for event in generate(CONFIG).events:
        assert isinstance(event, AuthenticationEvent | NetworkFlowEvent)
        for address in (event.src_ip, event.dst_ip):
            assert address is not None
            assert any(ip_address(str(address)) in network for network in ALLOWED)


def test_the_telemetry_carries_no_label() -> None:
    for event in generate(CONFIG).events:
        assert set(event.metadata) == {"simulated", "lab_run"}


def test_every_event_is_labelled_by_the_attack_window_rule() -> None:
    run = generate(CONFIG)
    labels = {label.event_id: label for label in run.labels}

    assert len(labels) == len(run.events)
    for event in run.events:
        label = labels[event.event_id]
        inside = [
            attack
            for attack in run.attacks
            if attack.host_id == event.host_id
            and attack.start <= event.timestamp <= attack.end + MAX_AGGREGATION_WINDOW
        ]
        assert label.host_id == event.host_id
        assert label.label == ("malicious" if inside else "benign")
        assert label.scenario == (inside[0].kind if inside else "benign")
        assert (label.source, label.source_ref) == ("lab_scenario", "lab-test")


def test_attacks_respect_the_attack_free_period_and_each_host_keeps_them_apart() -> None:
    run = generate(CONFIG.model_copy(update={"attack_free_minutes": 60, "attacks": 6}))

    assert all(attack.start >= START + timedelta(minutes=60) for attack in run.attacks)
    for attack in run.attacks:
        others = [a for a in run.attacks if a.host_id == attack.host_id and a is not attack]
        for other in others:
            assert other.start > attack.end + MAX_AGGREGATION_WINDOW or (
                attack.start > other.end + MAX_AGGREGATION_WINDOW
            )


def test_lab_agents_keep_their_ids_across_runs() -> None:
    first = generate(CONFIG)
    second = generate(CONFIG.model_copy(update={"run_id": "lab-other", "seed": 9}))

    assert {e.agent_id for e in first.events} == {e.agent_id for e in second.events}
    assert str(lab_agent_id("lab-host-01")) in {e.agent_id for e in first.events}


def test_a_run_is_written_once_and_its_labels_read_back(tmp_path: Path) -> None:
    run = generate(CONFIG)

    write_run(run, tmp_path)

    assert read_labels(tmp_path / "labels.jsonl") == list(run.labels)
    lines = (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(run.events)
    assert json.loads((tmp_path / "attacks.json").read_text())["events"] == len(run.events)
    with pytest.raises(FileExistsError):
        write_run(run, tmp_path)


def test_a_bad_label_line_is_named_without_its_value(tmp_path: Path) -> None:
    path = tmp_path / "labels.jsonl"
    path.write_text('{"event_id": "not-a-uuid-secret-value"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="line 1") as error:
        read_labels(path)

    assert "secret-value" not in str(error.value)


def test_tokens_are_one_for_all_or_one_per_host() -> None:
    assert parse_tokens("abc") == "abc"
    assert parse_tokens("lab-host-01=t1,lab-host-02=t2") == {
        "lab-host-01": "t1",
        "lab-host-02": "t2",
    }
    with pytest.raises(ValueError, match="host=token"):
        parse_tokens("lab-host-01=t1,broken")


async def test_posting_groups_events_by_host_token_and_retries_unavailability() -> None:
    seen: list[tuple[str, int]] = []
    unavailable = {"left": 1}

    def handler(request: httpx2.Request) -> httpx2.Response:
        if unavailable["left"]:
            unavailable["left"] -= 1
            return httpx2.Response(503, headers={"Retry-After": "0"})
        body = json.loads(request.content)
        seen.append((request.headers["Authorization"], len(body["events"])))
        return httpx2.Response(
            202, json={"accepted_count": len(body["events"]), "rejected_count": 0}
        )

    documents = [{"host_id": "a"}, {"host_id": "b"}, {"host_id": "a"}]
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as client:
        accepted = await post_events(
            documents, url="http://api.test", tokens={"a": "ta", "b": "tb"}, client=client
        )

    assert accepted == 3
    assert sorted(seen) == [("Bearer ta", 2), ("Bearer tb", 1)]


async def test_posting_stops_on_rejected_events() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(202, json={"accepted_count": 0, "rejected_count": 1})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as client:
        with pytest.raises(RuntimeError, match="rejected 1"):
            await post_events([{"host_id": "a"}], url="http://api.test", tokens="t", client=client)


# ------------------------------------------------------------------- no label leakage

DETECTION: Final = (
    "packages/features",
    "packages/detection",
    "packages/autoencoder",
    "packages/statistical",
    "packages/fusion",
    "ml/training",
    "apps/feature_generator",
    "apps/detector",
)
LABEL_MODULES: Final = (
    "packages.calibration",
    "ml.datasets.labels",
    "ml.datasets.lab_scenarios",
    "ml.evaluation.calibration",
    "packages.database.repositories.calibration",
    "packages.database.models.calibration",
)


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


@pytest.mark.parametrize("root", DETECTION)
def test_nothing_that_extracts_features_scores_or_trains_can_read_labels(root: str) -> None:
    for path in sorted((REPO / root).rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for module in _imports(path):
            assert not any(
                module == label or module.startswith(f"{label}.") for label in LABEL_MODULES
            ), f"{path.relative_to(REPO)} imports {module}"
        for name in ("EventLabelRecord", "LabelRepository", "event_labels"):
            assert name not in text, f"{path.relative_to(REPO)} mentions {name}"
