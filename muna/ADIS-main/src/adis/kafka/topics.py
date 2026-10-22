"""Kafka topics used in ADIS Phase 1, and how event categories map onto them.

The three topics are the ones named in the project specification (adis.pdf, section 2,
step 1). ``user_behavior`` has no topic of its own: the specification lists user behaviour
as coming from "authentication and access logs" (section 2, step 3), so those events go to
``auth_events``. They keep ``"category": "user_behavior"`` in the message body and in the
``adis-category`` record header, so consumers can still tell them apart.

The same topic names are created by ``deploy/kafka/compose.yaml``.
"""

from collections.abc import Mapping
from types import MappingProxyType

from adis.common.schema import EventCategory

SYSTEM_LOGS = "system_logs"
AUTH_EVENTS = "auth_events"
NETWORK_FLOWS = "network_flows"

TOPICS: tuple[str, ...] = (SYSTEM_LOGS, AUTH_EVENTS, NETWORK_FLOWS)

CATEGORY_TOPICS: Mapping[EventCategory, str] = MappingProxyType(
    {
        EventCategory.SYSTEM_LOGS: SYSTEM_LOGS,
        EventCategory.AUTH_EVENTS: AUTH_EVENTS,
        EventCategory.NETWORK_FLOWS: NETWORK_FLOWS,
        EventCategory.USER_BEHAVIOR: AUTH_EVENTS,
    }
)


def topic_for(category: EventCategory) -> str:
    """Kafka topic that events of ``category`` are published to."""
    return CATEGORY_TOPICS[category]
