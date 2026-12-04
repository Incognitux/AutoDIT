"""Unit tests for heuristic data fingerprints, schema diffing, and path resolution."""

from unittest.mock import MagicMock, patch

import pytest

from autodit.models import Endpoint, RoleContext, ScanConfig
from autodit.scanner.checks.data import DataExposureCheck
from autodit.scanner.fingerprints import (
    find_high_entropy_strings,
    find_sensitive_matches,
    inspect_payload_for_sensitive_keys,
    is_valid_luhn,
    shannon_entropy,
)
from autodit.scanner.http_client import DEFAULT_UUID_PLACEHOLDER, resolve_path_params


@pytest.mark.parametrize(
    ("sample", "expected_match"),
    [
        ("SSN number is 123-45-6789 here", "ssn"),
        ("Hash: $2b$12$e8kPj91gK.9uL128.9s1abcde12345678901234567890123", "password_hash"),
        ("Internal db identifier usr_sec_00984a123 detected", "internal_db_id"),
        ("Contact admin@example.org for details", "email"),
        ("Call support at +1-555-234-5678", "phone"),
        ("Call support at (555) 234-5678", "phone"),
        ("Stripe key sk_live_51H8abcdef1234567890XYZ", "api_key"),
        ("GitHub token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456", "api_key"),
        ("Card 4532-0151-1283-0366 charged", "credit_card"),
    ],
)
def test_fingerprints_positive_matches(sample: str, expected_match: str) -> None:
    matches = find_sensitive_matches(sample)
    assert expected_match in matches


@pytest.mark.parametrize(
    "clean_sample",
    [
        "Regular username is john_doe",
        "Phone number format 1234567890",
        "Order ID 984712 and zip 10001",
        "Public API status OK",
        "Invalid card 4532-0151-1283-0367 rejected",
        "Repeated digits 1111111111111111 ignored",
        "Version v2.4.12 build 20261203",
    ],
)
def test_fingerprints_negative_matches(clean_sample: str) -> None:
    matches = find_sensitive_matches(clean_sample)
    assert matches == []


def test_luhn_and_entropy_helpers() -> None:
    assert is_valid_luhn("4532015112830366")
    assert not is_valid_luhn("4532015112830367")
    assert not is_valid_luhn("0000000000000000")

    assert shannon_entropy("") == 0.0
    assert find_high_entropy_strings('{"secret": "aB9kL2mP8qR4tV7wX1zY5cD3fG6hJ0nM"}') == [
        "high_entropy_secret"
    ]
    assert find_high_entropy_strings('{"message": "StandardStatusResponseText"}') == []
    assert find_high_entropy_strings('{"url": "https://localhost:5050/api/v1/health"}') == []


def test_inspect_payload_keys() -> None:
    payload = '{"username": "geralt", "password_hash": "secret", "ssn": "000-00-0000"}'
    detected = inspect_payload_for_sensitive_keys(payload)
    assert "password_hash" in detected
    assert "ssn" in detected

    clean_payload = '{"username": "geralt", "email": "geralt@example.com"}'
    clean_detected = inspect_payload_for_sensitive_keys(clean_payload)
    assert clean_detected == []


def test_resolve_path_params_by_schema_type() -> None:
    resolved = resolve_path_params(
        "/api/v1/orgs/{org_id}/users/{username}/items/{item_uuid}",
        parameters=[
            {"name": "org_id", "in": "path", "schema": {"type": "integer"}},
            {"name": "username", "in": "path", "schema": {"type": "string"}},
            {"name": "item_uuid", "in": "path", "schema": {"type": "string", "format": "uuid"}},
        ],
    )
    assert resolved == f"/api/v1/orgs/1/users/test/items/{DEFAULT_UUID_PLACEHOLDER}"


def test_data_check_schema_diffing_flags_undeclared_and_allows_declared() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/accounts/{account_slug}",
        parameters=[{"name": "account_slug", "in": "path", "schema": {"type": "string"}}],
        response_schemas={
            "200": {
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "integer"},
                                "username": {"type": "string"},
                                "email": {"type": "string"},
                            },
                        }
                    }
                }
            }
        },
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    clean_resp = MagicMock()
    clean_resp.status_code = 200
    clean_resp.text = '{"id": 1, "username": "alice", "email": "alice@example.com"}'

    with patch(
        "autodit.scanner.http_client.requests.Session.request",
        return_value=clean_resp,
    ) as mock_req:
        assert DataExposureCheck().run(endpoint, config) == []
        assert mock_req.call_args[0][1].endswith("/api/v1/accounts/test")

    leaky_resp = MagicMock()
    leaky_resp.status_code = 200
    leaky_resp.text = (
        '{"id": 1, "username": "alice", "email": "alice@example.com", "internal_note": "vip"}'
    )
    with patch("autodit.scanner.http_client.requests.Session.request", return_value=leaky_resp):
        findings = DataExposureCheck().run(endpoint, config)

    assert len(findings) == 1
    assert "undeclared_field:internal_note" in findings[0].description


def test_luhn_ignores_unix_ms_timestamp_and_entropy_handles_base64_padding() -> None:
    # 1733223456782 passes raw Luhn math but starts with '1' (not ISO 7812 card prefix)
    assert not is_valid_luhn("1733223456782")
    assert find_sensitive_matches('{"timestamp": 1733223456782}') == []

    # Base64-padded high-entropy secret ending with '=='
    assert find_high_entropy_strings('{"key": "xK9mP2vQ8rL4nT7wZ1bC6yF=="}') == [
        "high_entropy_secret"
    ]

    # Prose containing word 'secret' without key-value delimiter should not false-positive
    assert inspect_payload_for_sensitive_keys("This secret message is plain text.") == []


def test_data_check_uses_role_headers_when_endpoint_requires_auth() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/protected/profile", auth_required=True)
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        roles=[RoleContext(name="user", token="secret-user-jwt", privilege="user")],
    )

    def _fake_request(_self: object, _method: str, _url: str, **kwargs: object) -> MagicMock:
        headers = kwargs.get("headers") or {}
        resp = MagicMock()
        if not headers:
            resp.status_code = 401
            resp.text = '{"error": "Unauthorized"}'
            return resp
        resp.status_code = 200
        resp.text = '{"username": "alice", "ssn": "123-45-6789"}'
        return resp

    with patch("autodit.scanner.http_client.requests.Session.request", new=_fake_request):
        findings = DataExposureCheck().run(endpoint, config)

    assert len(findings) == 1
    assert findings[0].evidence.request_headers == {"Authorization": "[REDACTED]"}


def test_data_check_handles_plain_text_response_even_with_json_content_type() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/logout",
        response_schemas={"200": {"description": "Logged out"}},
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "application/json"}
    mock_resp.text = "User logged out"

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        findings = DataExposureCheck().run(endpoint, config)

    assert findings == []


def test_hex_entropy_schemaless_email_and_oneof_204_edge_cases() -> None:
    # 64-char hex secret is caught; UUID and low-diversity hex are ignored
    hex_secret = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert find_high_entropy_strings(f'{{"hmac": "{hex_secret}"}}') == ["high_entropy_secret"]
    assert find_high_entropy_strings('{"uuid": "550e8400-e29b-41d4-a716-446655440000"}') == []
    assert find_high_entropy_strings('{"zeros": "00000000000000000000000000000000"}') == []

    # Email leak is NOT suppressed when endpoint has an unspecified object schema
    schemaless_ep = Endpoint(
        method="GET",
        path="/api/v1/profile",
        response_schemas={"200": {"content": {"application/json": {"schema": {"type": "object"}}}}},
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")
    resp = MagicMock()
    resp.status_code = 200
    resp.text = '{"username": "alice", "email": "alice@example.com"}'
    with patch("autodit.scanner.http_client.requests.Session.request", return_value=resp):
        findings = DataExposureCheck().run(schemaless_ep, config)
    assert len(findings) == 1
    assert "email" in findings[0].description

    # oneOf schema properties are respected and 204 No Content passes cleanly
    oneof_ep = Endpoint(
        method="DELETE",
        path="/api/v1/items/{id}",
        response_schemas={
            "200": {
                "content": {
                    "application/json": {
                        "schema": {
                            "oneOf": [
                                {"type": "object", "properties": {"deleted": {"type": "boolean"}}},
                                {"type": "object", "properties": {"id": {"type": "integer"}}},
                            ]
                        }
                    }
                }
            }
        },
    )
    resp_204 = MagicMock()
    resp_204.status_code = 204
    resp_204.text = ""
    resp_204.headers = {"content-type": "application/json"}
    with patch("autodit.scanner.http_client.requests.Session.request", return_value=resp_204):
        assert DataExposureCheck().run(oneof_ep, config) == []
