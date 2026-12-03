"""Integration tests asserting zero findings against hardened routes."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from autodit.ingestion.parser import parse_openapi_spec
from autodit.models import Endpoint, RoleContext, ScanConfig
from autodit.reporting.prioritizer import prioritize_findings
from autodit.scanner.checks.auth import AuthCheck
from autodit.scanner.checks.data import DataExposureCheck
from autodit.scanner.checks.rate import RateLimitCheck
from autodit.scanner.engine import run_scan


def test_auth_check_on_hardened_dashboard() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/hardened/admin/dashboard",
        auth_required=True,
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = '{"error": "Unauthorized"}'

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        check = AuthCheck()
        findings = check.run(endpoint, config)

    # Hardened route rejects unauthenticated request, producing ZERO findings
    assert findings == []


def test_data_exposure_on_hardened_user_profile() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/hardened/users/{user_id}",
        auth_required=False,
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
                                "role": {"type": "string"},
                            },
                        }
                    }
                }
            }
        },
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = (
        '{"id": 1, "username": "geralt", "email": "geralt@example.com", "role": "user"}'
    )

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        check = DataExposureCheck()
        findings = check.run(endpoint, config)

    # Hardened payload contains no sensitive leaks, producing ZERO findings
    assert findings == []


def test_rate_limit_on_hardened_endpoint() -> None:
    endpoint = Endpoint(
        method="POST",
        path="/api/v1/hardened/login",
        auth_required=False,
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050", allow_state_changing=True)

    mock_resp = MagicMock()
    mock_resp.status_code = 429
    mock_resp.text = '{"error": "Too Many Requests"}'

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        check = RateLimitCheck()
        findings = check.run(endpoint, config)

    # 429 returned triggers rate limit enforcement, producing ZERO findings
    assert findings == []


def test_live_scan_hardened_routes_produce_zero_findings(
    vuln_api_url: str,
    sample_spec_path: Path,
) -> None:
    hardened_endpoints = [
        ep for ep in parse_openapi_spec(sample_spec_path) if ep.path.startswith("/api/v1/hardened/")
    ]
    assert len(hardened_endpoints) == 3

    config = ScanConfig(
        target_url=vuln_api_url,
        spec_path=sample_spec_path,
        allow_state_changing=True,
        rate_limit_burst=15,
        roles=[RoleContext(name="admin", token="valid-admin-token", privilege="admin")],
    )

    findings = prioritize_findings(run_scan(hardened_endpoints, config))
    assert findings == []
