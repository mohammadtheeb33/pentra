import ipaddress

import pytest
from fastapi.testclient import TestClient

from adis.common.schema import EventCategory
from adis.gateway.examples import load_examples
from adis.kafka.topics import topic_for

VALID = load_examples("valid")
INVALID = load_examples("invalid")
EXPECTED_INVALID_ERROR = {
    "unsupported_category": "unsupported_category",
    "secret_in_metadata": "sensitive_metadata",
    "windows_event_id_as_event_uid": "event_uid_format",
    "timestamp_without_timezone": "timestamp_timezone",
}
DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]


def test_valid_examples_cover_every_category() -> None:
    assert {event["category"] for event in VALID.values()} == {c.value for c in EventCategory}


def test_every_invalid_example_has_an_expected_error() -> None:
    assert set(INVALID) == set(EXPECTED_INVALID_ERROR)


@pytest.mark.parametrize("name", sorted(VALID))
def test_valid_example_is_accepted(client: TestClient, name: str) -> None:
    response = client.post("/api/security-event", json=VALID[name])

    assert response.status_code == 200, response.json()
    assert response.json()["status"] == "published"
    assert response.json()["kafka"]["topic"] == topic_for(EventCategory(VALID[name]["category"]))


@pytest.mark.parametrize("name", sorted(INVALID))
def test_invalid_example_is_rejected(client: TestClient, name: str) -> None:
    response = client.post("/api/security-event", json=INVALID[name])

    assert response.status_code == 422
    types = [detail["type"] for detail in response.json()["error"]["details"]]
    assert EXPECTED_INVALID_ERROR[name] in types


def test_examples_use_documentation_addresses_only() -> None:
    for event in [*VALID.values(), *INVALID.values()]:
        for field in ("source_ip", "destination_ip"):
            if field in event:
                address = ipaddress.ip_address(event[field])
                assert any(address in net for net in DOCUMENTATION_NETWORKS), event[field]


def test_examples_are_offered_in_swagger(client: TestClient) -> None:
    operation = client.get("/openapi.json").json()["paths"]["/api/security-event"]["post"]
    examples = operation["requestBody"]["content"]["application/json"]["examples"]

    assert set(VALID) <= set(examples)
    assert {f"invalid_{name}" for name in INVALID} <= set(examples)
