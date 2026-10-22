"""Topic routing, and consistency between the Python routing and deploy/kafka/compose.yaml."""

import re
from pathlib import Path

import pytest

from adis.common.schema import EventCategory
from adis.kafka.topics import CATEGORY_TOPICS, TOPICS, topic_for

COMPOSE_FILE = Path(__file__).resolve().parents[1] / "deploy" / "kafka" / "compose.yaml"


def test_topics_are_the_three_named_in_the_specification():
    assert TOPICS == ("system_logs", "auth_events", "network_flows")


@pytest.mark.parametrize(
    ("category", "topic"),
    [
        (EventCategory.SYSTEM_LOGS, "system_logs"),
        (EventCategory.AUTH_EVENTS, "auth_events"),
        (EventCategory.NETWORK_FLOWS, "network_flows"),
        (EventCategory.USER_BEHAVIOR, "auth_events"),
    ],
)
def test_category_routing(category, topic):
    assert topic_for(category) == topic


def test_every_category_routes_to_a_known_topic():
    assert set(CATEGORY_TOPICS) == set(EventCategory)
    assert set(CATEGORY_TOPICS.values()) == set(TOPICS)


def test_compose_creates_exactly_the_routed_topics():
    match = re.search(r"for topic in ([\w ]+); do", COMPOSE_FILE.read_text(encoding="utf-8"))

    assert match is not None
    assert set(match.group(1).split()) == set(TOPICS)


def test_compose_publishes_kafka_on_localhost_only():
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    mappings = re.findall(r'^\s*-\s*"([^"]*\d+:\d+)"\s*$', text, flags=re.MULTILINE)

    assert mappings == ["127.0.0.1:9092:9092"]


def test_compose_disables_automatic_topic_creation():
    assert 'KAFKA_AUTO_CREATE_TOPICS_ENABLE: "false"' in COMPOSE_FILE.read_text(encoding="utf-8")
