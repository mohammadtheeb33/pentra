"""API validation tests for POST /api/security-event."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from adis.common.config import Settings
from adis.gateway.main import create_app

ENDPOINT = "/api/security-event"
NORMALIZED_FIELDS = [
    "event_uid",
    "timestamp",
    "source",
    "hostname",
    "event_type",
    "category",
    "source_ip",
    "destination_ip",
    "username",
    "severity",
    "metadata",
]
SECRET_MARKER = "S3CRET-VALUE-MARKER"


def error_types(response: Any) -> list[str]:
    return [detail["type"] for detail in response.json()["error"]["details"]]


def error_fields(response: Any) -> list[str]:
    return [detail["field"] for detail in response.json()["error"]["details"]]


def accepted_event(client: TestClient, payload: dict[str, Any]) -> dict[str, Any]:
    response = client.post(ENDPOINT, json=payload)
    assert response.status_code == 200, response.json()
    return response.json()["event"]


def assert_rejected(response: Any, status_code: int = 422) -> dict[str, Any]:
    assert response.status_code == status_code, response.text
    body = response.json()
    assert body["status"] == "rejected"
    assert body["error"]["code"]
    assert body["error"]["message"]
    return body


class TestAcceptedEvents:
    def test_accepted_event_is_reported_as_published(self, client, valid_event):
        response = client.post(ENDPOINT, json=valid_event)

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "published"
        assert body["published"] is True
        assert body["kafka"]["topic"] == "auth_events"

    def test_normalized_event_has_exactly_the_documented_fields(self, client, valid_event):
        assert list(accepted_event(client, valid_event)) == NORMALIZED_FIELDS

    def test_event_uid_is_generated_when_missing(self, client, valid_event):
        first = UUID(accepted_event(client, valid_event)["event_uid"])
        second = UUID(accepted_event(client, valid_event)["event_uid"])

        assert first.version == 4
        assert first != second

    def test_supplied_event_uid_is_kept_in_canonical_form(self, client, valid_event):
        valid_event["event_uid"] = "6F1C2A52-9A8E-4C1B-8A4E-2F0D8B7E5C31"

        event = accepted_event(client, valid_event)

        assert event["event_uid"] == "6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31"

    def test_windows_event_id_stays_in_metadata_separate_from_event_uid(self, client, valid_event):
        event = accepted_event(client, valid_event)

        assert event["metadata"]["windows_event_id"] == 4625
        assert event["metadata"]["windows_record_id"] == 88213
        assert UUID(event["event_uid"])
        assert "4625" not in event["event_uid"]

    def test_timestamp_with_offset_is_converted_to_utc(self, client, valid_event):
        valid_event["timestamp"] = "2026-10-10T00:14:03.512+03:00"

        assert accepted_event(client, valid_event)["timestamp"] == "2026-10-09T21:14:03.512000Z"

    def test_names_are_normalized(self, client, valid_event):
        valid_event.update(
            hostname=" WIN-LAB-01.Lab.Local. ",
            source=" Windows_EventLog ",
            event_type="Logon Failure",
            category=" AUTH_EVENTS ",
            severity="HIGH",
        )

        event = accepted_event(client, valid_event)

        assert event["hostname"] == "win-lab-01.lab.local"
        assert event["source"] == "windows_eventlog"
        assert event["event_type"] == "logon_failure"
        assert event["category"] == "auth_events"
        assert event["severity"] == "high"

    def test_ip_addresses_are_normalized(self, client, valid_event):
        valid_event.update(source_ip="2001:DB8:0:0::1", destination_ip=" 192.0.2.10 ")

        event = accepted_event(client, valid_event)

        assert event["source_ip"] == "2001:db8::1"
        assert event["destination_ip"] == "192.0.2.10"

    def test_optional_fields_may_be_omitted(self, client, valid_event):
        required = ("timestamp", "source", "hostname", "event_type", "category")
        minimal = {field: valid_event[field] for field in required}

        event = accepted_event(client, minimal)

        assert event["source_ip"] is None
        assert event["destination_ip"] is None
        assert event["username"] is None
        assert event["severity"] is None
        assert event["metadata"] == {}

    @pytest.mark.parametrize(
        "category", ["system_logs", "auth_events", "network_flows", "user_behavior"]
    )
    def test_every_supported_category_is_accepted(self, client, valid_event, category):
        valid_event["category"] = category

        assert accepted_event(client, valid_event)["category"] == category

    def test_timestamp_slightly_ahead_of_the_gateway_clock_is_accepted(self, client, valid_event):
        valid_event["timestamp"] = (datetime.now(UTC) + timedelta(seconds=60)).isoformat()

        accepted_event(client, valid_event)

    def test_json_with_charset_parameter_is_accepted(self, client, valid_event):
        response = client.post(
            ENDPOINT,
            content=json.dumps(valid_event),
            headers={"content-type": "application/json; charset=utf-8"},
        )

        assert response.status_code == 200


class TestRejectedFields:
    @pytest.mark.parametrize("category", ["authentication", "", "AUTH-EVENTS", 5, None, ["x"]])
    def test_unsupported_category_is_rejected(self, client, valid_event, category):
        valid_event["category"] = category

        body = assert_rejected(client.post(ENDPOINT, json=valid_event))

        detail = body["error"]["details"][0]
        assert detail["field"] == "category"
        assert detail["type"] == "unsupported_category"
        assert "system_logs, auth_events, network_flows, user_behavior" in detail["message"]

    def test_missing_required_fields_are_all_reported(self, client):
        body = assert_rejected(client.post(ENDPOINT, json={}))

        details = body["error"]["details"]
        assert {d["field"] for d in details} == {
            "timestamp",
            "source",
            "hostname",
            "event_type",
            "category",
        }
        assert {d["type"] for d in details} == {"missing"}

    @pytest.mark.parametrize(
        ("timestamp", "expected_type"),
        [
            ("2026-10-09T21:14:03", "timestamp_timezone"),
            ("2026-10-09", "timestamp_format"),
            (1760000000, "timestamp_format"),
            ("1760000000", "timestamp_format"),
            ("yesterday", "timestamp_format"),
            (None, "timestamp_format"),
        ],
    )
    def test_invalid_timestamp_is_rejected(self, client, valid_event, timestamp, expected_type):
        valid_event["timestamp"] = timestamp

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == [expected_type]

    def test_impossible_date_is_rejected(self, client, valid_event):
        valid_event["timestamp"] = "2026-13-45T10:00:00Z"

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_fields(response) == ["timestamp"]

    def test_timestamp_far_in_the_future_is_rejected(self, client, valid_event):
        valid_event["timestamp"] = (datetime.now(UTC) + timedelta(hours=2)).isoformat()

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["timestamp_in_future"]

    @pytest.mark.parametrize(
        ("event_uid", "expected_type"),
        [
            ("4625", "event_uid_format"),
            ("not-a-uuid", "event_uid_format"),
            (4625, "event_uid_type"),
            ("00000000-0000-0000-0000-000000000000", "event_uid_nil"),
        ],
    )
    def test_invalid_event_uid_is_rejected(self, client, valid_event, event_uid, expected_type):
        valid_event["event_uid"] = event_uid

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == [expected_type]

    def test_windows_event_id_as_event_uid_points_to_metadata(self, client, valid_event):
        valid_event["event_uid"] = "4625"

        message = client.post(ENDPOINT, json=valid_event).json()["error"]["details"][0]["message"]

        assert "metadata.windows_event_id" in message

    @pytest.mark.parametrize("field", ["event_id", "EventID", "EventRecordID"])
    def test_top_level_windows_ids_are_rejected_with_a_hint(self, client, valid_event, field):
        valid_event[field] = 4625

        body = assert_rejected(client.post(ENDPOINT, json=valid_event))

        detail = body["error"]["details"][0]
        assert detail["type"] == "extra_forbidden"
        assert "metadata.windows_event_id" in detail["hint"]

    def test_unknown_field_lists_the_allowed_fields(self, client, valid_event):
        valid_event["process_name"] = "cmd.exe"

        detail = assert_rejected(client.post(ENDPOINT, json=valid_event))["error"]["details"][0]

        assert detail["message"] == "Unknown field 'process_name'."
        assert "event_uid" in detail["hint"]
        assert "metadata" in detail["hint"]

    @pytest.mark.parametrize("value", ["999.1.1.1", "localhost", 3232235777, "", "192.0.2.1/24"])
    def test_invalid_ip_address_is_rejected(self, client, valid_event, value):
        valid_event["destination_ip"] = value

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["ip_address"]
        assert error_fields(response) == ["destination_ip"]

    @pytest.mark.parametrize("hostname", ["bad host", "host!", "-leading", "a..b", "", 42])
    def test_invalid_hostname_is_rejected(self, client, valid_event, hostname):
        valid_event["hostname"] = hostname

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_fields(response) == ["hostname"]

    @pytest.mark.parametrize("event_type", ["4625", "logon/failure", "", "_private"])
    def test_invalid_event_type_is_rejected(self, client, valid_event, event_type):
        valid_event["event_type"] = event_type

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_fields(response) == ["event_type"]

    def test_invalid_source_is_rejected(self, client, valid_event):
        valid_event["source"] = "windows event log!"

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["source_format"]

    def test_unsupported_severity_is_rejected(self, client, valid_event):
        valid_event["severity"] = "urgent"

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["unsupported_severity"]

    def test_username_with_control_characters_is_rejected(self, client, valid_event):
        valid_event["username"] = "lab\x00user"

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["username_format"]

    def test_non_string_values_are_not_coerced(self, client, valid_event):
        valid_event["source"] = 123

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["string_type"]

    def test_several_problems_are_reported_together(self, client, valid_event):
        valid_event.update(category="authentication", source_ip="not-an-ip", severity="urgent")

        body = assert_rejected(client.post(ENDPOINT, json=valid_event))

        assert body["error"]["message"] == "The event failed validation (3 problems)."
        assert {d["field"] for d in body["error"]["details"]} == {
            "category",
            "source_ip",
            "severity",
        }

    def test_errors_do_not_echo_submitted_values(self, client, valid_event):
        valid_event["category"] = f"authentication-{SECRET_MARKER}"

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert SECRET_MARKER not in response.text
        assert all("input" not in detail for detail in response.json()["error"]["details"])


class TestMetadata:
    @pytest.mark.parametrize(
        "metadata",
        [
            {"password": SECRET_MARKER},
            {"Password": SECRET_MARKER},
            {"new_password": SECRET_MARKER},
            {"api_key": SECRET_MARKER},
            {"X-Api-Key": SECRET_MARKER},
            {"client_secret": SECRET_MARKER},
            {"token": SECRET_MARKER},
            {"session_token": SECRET_MARKER},
            {"authorization": f"Bearer {SECRET_MARKER}"},
            {"cookie": SECRET_MARKER},
            {"NTHash": SECRET_MARKER},
            {"credentials": {"user": "lab.user01", "value": SECRET_MARKER}},
            {"auth": {"refresh_token": SECRET_MARKER}},
            {"items": [{"ok": 1}, {"private_key": SECRET_MARKER}]},
        ],
    )
    def test_secret_like_keys_are_rejected_without_echoing_them(
        self, client, valid_event, metadata
    ):
        valid_event["metadata"] = metadata

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["sensitive_metadata"]
        assert SECRET_MARKER not in response.text

    def test_nested_secret_is_reported_by_path(self, client, valid_event):
        valid_event["metadata"] = {"auth": {"refresh_token": SECRET_MARKER}}

        detail = client.post(ENDPOINT, json=valid_event).json()["error"]["details"][0]

        assert "metadata.auth.refresh_token" in detail["message"]

    @pytest.mark.parametrize(
        "key",
        [
            "token_elevation_type",
            "elevated_token",
            "authentication_package",
            "auth_method",
            "password_last_set",
            "PasswordLastSet",
            "key_length",
        ],
    )
    def test_ordinary_fields_that_resemble_secrets_are_accepted(self, client, valid_event, key):
        valid_event["metadata"][key] = "value"

        assert accepted_event(client, valid_event)["metadata"][key] == "value"

    @pytest.mark.parametrize("value", ["4625", -1, 65536, True, 4625.5, None, [4625]])
    def test_invalid_windows_event_id_is_rejected(self, client, valid_event, value):
        valid_event["metadata"]["windows_event_id"] = value

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["windows_event_id"]

    @pytest.mark.parametrize("value", [-5, "88213", 1.5])
    def test_invalid_windows_record_id_is_rejected(self, client, valid_event, value):
        valid_event["metadata"]["windows_record_id"] = value

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["windows_record_id"]

    @pytest.mark.parametrize("value", ["", "   ", 7, "x" * 257])
    def test_invalid_windows_channel_is_rejected(self, client, valid_event, value):
        valid_event["metadata"]["windows_channel"] = value

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["windows_channel"]

    @pytest.mark.parametrize("metadata", [["a", "b"], "text", 5])
    def test_metadata_must_be_an_object(self, client, valid_event, metadata):
        valid_event["metadata"] = metadata

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_fields(response) == ["metadata"]

    @pytest.mark.parametrize("key", ["", "k" * 129, "bad\nkey"])
    def test_invalid_metadata_keys_are_rejected(self, client, valid_event, key):
        valid_event["metadata"] = {key: 1}

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["metadata_key"]

    def test_metadata_at_the_depth_limit_is_accepted(self, client, valid_event):
        # metadata itself is level 1, so this is 5 levels: exactly the default limit.
        valid_event["metadata"] = {"a": {"b": {"c": {"d": {"e": 1}}}}}

        accepted_event(client, valid_event)

    def test_metadata_beyond_the_depth_limit_is_rejected(self, client, valid_event):
        valid_event["metadata"] = {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}}

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["metadata_too_deep"]

    def test_oversized_metadata_is_rejected(self, client, valid_event):
        valid_event["metadata"] = {"notes": "x" * 20_000}

        response = client.post(ENDPOINT, json=valid_event)

        assert_rejected(response)
        assert error_types(response) == ["metadata_too_large"]

    def test_metadata_limits_follow_settings(self, valid_event):
        app = create_app(Settings(_env_file=None, max_metadata_depth=2))

        with TestClient(app) as client:
            valid_event["metadata"] = {"a": {"b": 1}}
            assert client.post(ENDPOINT, json=valid_event).status_code == 200
            valid_event["metadata"] = {"a": {"b": {"c": 1}}}
            assert error_types(client.post(ENDPOINT, json=valid_event)) == ["metadata_too_deep"]


class TestRequestFormat:
    def test_malformed_json_returns_400(self, client):
        response = client.post(
            ENDPOINT, content=b'{"category": ', headers={"content-type": "application/json"}
        )

        body = assert_rejected(response, 400)
        assert body["error"]["code"] == "malformed_json"
        assert body["error"]["details"][0]["type"] == "json_invalid"

    def test_json_array_body_is_rejected(self, client, valid_event):
        body = assert_rejected(client.post(ENDPOINT, json=[valid_event]))

        assert "must be a JSON object" in body["error"]["details"][0]["message"]

    def test_empty_body_is_rejected(self, client):
        response = client.post(ENDPOINT, content=b"", headers={"content-type": "application/json"})

        body = assert_rejected(response)
        assert body["error"]["details"][0]["message"] == "A JSON request body is required."

    @pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded"])
    def test_non_json_content_type_returns_415(self, client, valid_event, content_type):
        response = client.post(
            ENDPOINT, content=json.dumps(valid_event), headers={"content-type": content_type}
        )

        body = assert_rejected(response, 415)
        assert body["error"]["code"] == "unsupported_media_type"

    def test_missing_content_type_returns_415(self, client, valid_event):
        response = client.post(ENDPOINT, content=json.dumps(valid_event).encode())

        assert_rejected(response, 415)

    def test_oversized_body_is_rejected_by_content_length(self, client, valid_event):
        valid_event["metadata"]["notes"] = "x" * 70_000

        body = assert_rejected(client.post(ENDPOINT, json=valid_event), 413)

        assert body["error"]["code"] == "payload_too_large"

    def test_oversized_chunked_body_is_rejected_while_streaming(self, client, valid_event):
        valid_event["metadata"]["notes"] = "x" * 70_000
        payload = json.dumps(valid_event).encode()

        def chunks() -> Iterator[bytes]:
            for start in range(0, len(payload), 8192):
                yield payload[start : start + 8192]

        response = client.post(
            ENDPOINT, content=chunks(), headers={"content-type": "application/json"}
        )

        body = assert_rejected(response, 413)
        assert body["error"]["code"] == "payload_too_large"

    def test_wrong_method_returns_structured_405(self, client):
        body = assert_rejected(client.get(ENDPOINT), 405)

        assert body["error"]["code"] == "method_not_allowed"

    def test_unknown_path_returns_structured_404(self, client):
        body = assert_rejected(client.get("/api/does-not-exist"), 404)

        assert body["error"]["code"] == "not_found"

    def test_unexpected_errors_hide_internal_details(self, settings):
        app = create_app(settings)

        @app.get("/boom")
        async def boom() -> None:
            raise RuntimeError("internal-detail-that-must-not-leak")

        with TestClient(app, raise_server_exceptions=False) as client:
            response = client.get("/boom")

        assert response.status_code == 500
        assert response.json() == {
            "status": "error",
            "error": {"code": "internal_error", "message": "Internal server error.", "details": []},
        }
