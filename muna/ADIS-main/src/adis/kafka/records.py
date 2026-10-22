"""How a normalized event is written to a Kafka record.

* value: the normalized event as UTF-8 JSON, exactly as the API returns it.
* key: the hostname, so all events from one host go to the same partition, in order.
* headers: event_uid, category and schema name, readable without parsing the value.
"""

from adis.common.schema import NormalizedSecurityEvent

SCHEMA_NAME = "adis.security_event.v1"

HEADER_EVENT_UID = "adis-event-uid"
HEADER_CATEGORY = "adis-category"
HEADER_SCHEMA = "adis-schema"
HEADER_CONTENT_TYPE = "content-type"


def event_value(event: NormalizedSecurityEvent) -> bytes:
    return event.model_dump_json().encode("utf-8")


def event_key(event: NormalizedSecurityEvent) -> bytes:
    return event.hostname.encode("utf-8")


def event_headers(event: NormalizedSecurityEvent) -> list[tuple[str, bytes]]:
    return [
        (HEADER_EVENT_UID, str(event.event_uid).encode("ascii")),
        (HEADER_CATEGORY, event.category.value.encode("ascii")),
        (HEADER_SCHEMA, SCHEMA_NAME.encode("ascii")),
        (HEADER_CONTENT_TYPE, b"application/json"),
    ]
