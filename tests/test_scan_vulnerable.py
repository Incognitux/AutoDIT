"""Integration tests asserting exact expected finding set against vulnerable routes."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from autodit.ingestion.parser import parse_openapi_spec
from autodit.models import Endpoint, ScanConfig
from autodit.reporting.prioritizer import prioritize_findings
from autodit.reporting.renderers import render_json, render_markdown
from autodit.scanner.checks.auth import AuthCheck
from autodit.scanner.checks.data import DataExposureCheck
from autodit.scanner.checks.rate import RateLimitCheck
from autodit.scanner.engine import run_scan


def test_auth_check_on_vulnerable_dashboard() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/admin/dashboard",
        auth_required=True,
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"message": "Welcome to the admin dashboard"}'

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        check = AuthCheck()
        findings = check.run(endpoint, config)

    assert len(findings) == 1
    assert findings[0].check_id == "AUTH-001"
    assert "Broken Authentication" in findings[0].title


def test_data_exposure_on_vulnerable_user_profile() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/users/{user_id}",
        auth_required=False,
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = (
        '{"id": 1, "username": "geralt", "ssn": "123-45-6789", '
        '"password_hash": "$2b$12$e8kPj91gK.9uL128.9s1abcde12345678901234567890123"}'
    )

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        check = DataExposureCheck()
        findings = check.run(endpoint, config)

    assert len(findings) == 1
    assert findings[0].check_id == "DATA-001"
    assert "Excessive Data Exposure" in findings[0].title


def test_rate_limit_on_vulnerable_login() -> None:
    endpoint = Endpoint(
        method="POST",
        path="/api/v1/login",
        auth_required=False,
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050", allow_state_changing=True)

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"token": "mock-jwt-token"}'

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        check = RateLimitCheck()
        findings = check.run(endpoint, config)

    assert len(findings) == 1
    assert findings[0].check_id == "RATE-001"
    assert "Missing Rate Limiting" in findings[0].title


def test_live_scan_vulnerable_routes_exact_findings_and_determinism(
    vuln_api_url: str,
    sample_spec_path: Path,
) -> None:
    endpoints = [
        ep
        for ep in parse_openapi_spec(sample_spec_path)
        if not ep.path.startswith("/api/v1/hardened/")
    ]
    config = ScanConfig(
        target_url=vuln_api_url,
        spec_path=sample_spec_path,
        allow_state_changing=True,
        rate_limit_burst=5,
    )

    first_run = prioritize_findings(run_scan(endpoints, config))
    second_run = prioritize_findings(run_scan(endpoints, config))

    expected_pairs = {
        ("AUTH-001", "GET /api/v1/admin/dashboard"),
        ("HEADERS-001", "GET /api/v1/admin/dashboard"),
        ("RATE-001", "GET /api/v1/admin/dashboard"),
        ("DATA-001", "GET /api/v1/users/{user_id}"),
        ("HEADERS-001", "GET /api/v1/users/{user_id}"),
        ("RATE-001", "GET /api/v1/users/{user_id}"),
        ("RATE-001", "POST /api/v1/login"),
    }
    observed_pairs = {(f.check_id, f.endpoint) for f in first_run}
    assert observed_pairs == expected_pairs
    assert len(first_run) == len(expected_pairs)

    severities = {(f.check_id, f.endpoint): f.severity.value for f in first_run}
    assert severities[("AUTH-001", "GET /api/v1/admin/dashboard")] == "HIGH"
    assert severities[("HEADERS-001", "GET /api/v1/admin/dashboard")] == "HIGH"
    assert severities[("RATE-001", "GET /api/v1/admin/dashboard")] == "HIGH"
    assert severities[("DATA-001", "GET /api/v1/users/{user_id}")] == "MEDIUM"
    assert severities[("HEADERS-001", "GET /api/v1/users/{user_id}")] == "MEDIUM"
    assert severities[("RATE-001", "GET /api/v1/users/{user_id}")] == "MEDIUM"
    assert severities[("RATE-001", "POST /api/v1/login")] == "LOW"

    # Byte-identical determinism across consecutive live runs
    assert render_json(first_run) == render_json(second_run)
    assert render_markdown(first_run) == render_markdown(second_run)
