"""Entity windows are keyed by their address (Step 2.22): fusion workers can scale out.

With one consumer group of several window fusion workers, Kafka gives every window of
one address to the same worker in order, so corroboration and accumulated risk read the
address's earlier decisions before its next one.
"""

import asyncio
from typing import Any

from apps.feature_generator.publisher import KafkaWindowVectorPublisher
from packages.kafka import FEATURE_WINDOWS_TOPIC
from tests.unit.fusion.window_samples import window


class _Producer:
    def __init__(self) -> None:
        self.sent: list[tuple[object, str | None]] = []

    async def publish(self, topic: object, envelope: Any, *, key: str | None = None) -> None:  # noqa: ANN401 - envelope
        self.sent.append((topic, key))


def test_every_window_is_keyed_by_its_entity() -> None:
    producer = _Producer()
    publisher = KafkaWindowVectorPublisher(
        producer,  # type: ignore[arg-type]
        producer_name="adis-feature-generator",
        timeout_seconds=5,
    )
    vectors = [
        window(minute, entity=entity)
        for minute in range(3)
        for entity in ("ip:10.20.0.5", "ip:10.20.0.6")
    ]
    asyncio.run(publisher.publish(vectors))

    assert {topic for topic, _ in producer.sent} == {FEATURE_WINDOWS_TOPIC}
    assert sorted(key or "" for _, key in producer.sent) == sorted(v.host_id for v in vectors)
