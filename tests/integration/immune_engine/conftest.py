"""Real database and Kafka fixtures; missing infrastructure follows the repository policy."""

from tests.integration.database.conftest import database, database_settings, migrated_database
from tests.integration.kafka.conftest import kafka_settings, producer, topics, unique_group

__all__ = [
    "database",
    "database_settings",
    "kafka_settings",
    "migrated_database",
    "producer",
    "topics",
    "unique_group",
]
