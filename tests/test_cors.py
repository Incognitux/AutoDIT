"""Unit tests for CORS-001 permissive CORS policy detection."""

from unittest.mock import MagicMock, patch

from autodit.models import Endpoint, ScanConfig, Severity
from autodit.scanner.checks.cors import UNTRUSTED_ORIGIN, CorsCheck


def _mock_response(status_code: int, headers: dict[str, str]) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers
    resp.text = "{}"
    return resp


def test_cors_flags_wildcard_with_credentials_as_high() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/profile")
    config = ScanConfig(target_url="http://127.0.0.1:5050")
    resp = _mock_response(
        200,
        {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
    )
    with patch("autodit.scanner.http_client.requests.Session.request", return_value=resp):
        findings = CorsCheck().run(endpoint, config)

    assert len(findings) == 1
    assert findings[0].check_id == "CORS-001"
    assert findings[0].severity == Severity.HIGH
    assert "Access-Control-Allow-Credentials: true" in findings[0].description


def test_cors_flags_reflected_origin_and_null_origin() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/items")
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    reflected_resp = _mock_response(200, {"Access-Control-Allow-Origin": UNTRUSTED_ORIGIN})
    with patch("autodit.scanner.http_client.requests.Session.request", return_value=reflected_resp):
        findings = CorsCheck().run(endpoint, config)
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM

    null_resp = _mock_response(200, {"Access-Control-Allow-Origin": "null"})
    with patch("autodit.scanner.http_client.requests.Session.request", return_value=null_resp):
        null_findings = CorsCheck().run(endpoint, config)
    assert len(null_findings) == 1
    assert null_findings[0].severity == Severity.MEDIUM


def test_cors_negative_on_allowlisted_or_public_wildcard_without_credentials() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/items")
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    for safe_headers in (
        {},
        {"Access-Control-Allow-Origin": "https://app.example.com"},
        {"Access-Control-Allow-Origin": "*"},
    ):
        resp = _mock_response(200, safe_headers)
        with patch("autodit.scanner.http_client.requests.Session.request", return_value=resp):
            assert CorsCheck().run(endpoint, config) == []


def test_cors_ignores_missing_routes() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/missing")
    config = ScanConfig(target_url="http://127.0.0.1:5050")
    resp = _mock_response(404, {"Access-Control-Allow-Origin": UNTRUSTED_ORIGIN})

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=resp):
        assert CorsCheck().run(endpoint, config) == []
